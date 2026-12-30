
"""
Exact nonce replay tracking (Python port of dp_nonce_set.h/.c, matching
the sharding strategy used in the C/Go/Rust ports).

The C/Go/Rust ports use a hand-rolled open-addressing uint64 hash set for
speed. In Python, the built-in `set` is a highly optimized C-level hash
table already, so it is the faithful "same strategy, native primitive"
port rather than re-implementing open addressing in pure Python (which
would only be slower).

Thread-safety note (added alongside the multithreaded fast-verify path):
this set is the one piece of state in DpFastVerifier / DpEngine that is
*genuinely* shared and mutated across every call in a session, by
design -- replay detection only means something if all callers, on
whatever thread, see the same "have I seen this nonce before" answer.
That makes it fundamentally different from the HMAC scratch-state
problem: there is no per-thread copy that avoids the sharing, because
the sharing *is* the feature. So instead of trying to make this
lock-free, we make the locked region as small as possible: a single
dict/set membership test-and-insert, guarded by one lock. All the
actual cryptographic work (HMAC compute, AES-GCM decrypt) happens
*outside* this lock, so contention here is just a hash lookup + insert,
not a crypto operation.

Sharding, and why it matters less here than in C/Go/Rust: the set is
split into _SHARDS independently locked `set` objects, exactly like the
other ports -- a nonce's 64-bit mix hash picks its shard, so a given
nonce always lands in exactly one shard and the accept/reject decision
any caller sees is identical to a single-lock set. Under CPython's GIL,
though, this buys less than it does in C/Go/Rust: only one thread runs
Python bytecode at a time regardless of how many locks exist, so
sharding does not unlock genuine multi-core parallelism the way it does
under pthreads/goroutines/native threads. What it still does help with:
reducing how long any one thread holds *a* lock, and avoiding false
contention between callers whose nonces happen to hash to different
shards when threads interleave around I/O (e.g. between network reads,
where the GIL *is* released). If your Python deployment gets its
parallelism from multiple processes instead of threads (the common way
to route around the GIL), each process has its own DpNonceSet already
and this sharding is moot -- it only matters for a single process
fielding many verifier threads.

contains_and_add() is the operation callers should use for the actual
accept/reject decision -- it performs the check and the insert as one
atomic step, closing the check-then-act race that a separate
contains() + add() would have under concurrency (two threads could
both pass contains()==False for the same nonce before either calls
add(), and both would incorrectly accept a replayed packet). The plain
contains() is kept for read-only/diagnostic use (e.g. tests) where that
race doesn't matter.
"""
import threading

_SHARDS = 16


def _mix64(x: int) -> int:
    x &= 0xFFFFFFFFFFFFFFFF
    x = ((x ^ (x >> 33)) * 0xFF51AFD7ED558CCD) & 0xFFFFFFFFFFFFFFFF
    x = ((x ^ (x >> 33)) * 0xC4CEB9FE1A85EC53) & 0xFFFFFFFFFFFFFFFF
    return x ^ (x >> 33)


def _shard_index(nonce: int) -> int:
    return _mix64(nonce) >> (64 - 4)  # top 4 bits, _SHARDS == 16


class _Shard:
    __slots__ = ("seen", "lock")

    def __init__(self) -> None:
        self.seen: set[int] = set()
        self.lock = threading.Lock()


class DpNonceSet:
    __slots__ = ("_shards",)

    def __init__(self):
        self._shards = tuple(_Shard() for _ in range(_SHARDS))

    def _shard_for(self, nonce: int) -> "_Shard":
        return self._shards[_shard_index(nonce)]

    def contains(self, nonce: int) -> bool:
        shard = self._shard_for(nonce)
        with shard.lock:
            return nonce in shard.seen

    def add(self, nonce: int) -> None:
        shard = self._shard_for(nonce)
        with shard.lock:
            shard.seen.add(nonce)

    def contains_and_add(self, nonce: int) -> bool:
        """Atomically checks membership and inserts if absent.

        Returns True if the nonce had already been seen (caller should
        reject as a replay). Returns False if this call is the one that
        inserted it (caller should proceed to accept)."""
        shard = self._shard_for(nonce)
        with shard.lock:
            if nonce in shard.seen:
                return True
            shard.seen.add(nonce)
            return False

    def __len__(self) -> int:
        return sum(len(shard.seen) for shard in self._shards)

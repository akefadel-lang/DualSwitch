package doublepulse

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// NonceBloomFilter is an optional, opt-in Bloom filter for nonce replay
// tracking at very large scale. NOT used by FastVerifier's hot path
// (which uses a plain map, faster for typical session sizes) -- this
// exists purely as a memory/scale trade for deployments tracking so
// many nonces a map would no longer fit comfortably in memory.
type NonceBloomFilter struct {
	bits []byte
	mask uint64
}

// NewNonceBloomFilter creates a filter with sizeBits bits (must be a
// power of two).
func NewNonceBloomFilter(sizeBits uint64) (*NonceBloomFilter, error) {
	if sizeBits == 0 || sizeBits&(sizeBits-1) != 0 {
		return nil, errors.New("doublepulse: size_bits must be a power of 2")
	}
	return &NonceBloomFilter{bits: make([]byte, sizeBits/8), mask: sizeBits - 1}, nil
}

func (f *NonceBloomFilter) hashes(nonce uint64) (uint64, uint64) {
	x := nonce
	x = (x ^ (x >> 33)) * 0xFF51AFD7ED558CCD
	x = (x ^ (x >> 33)) * 0xC4CEB9FE1A85EC53
	h1 := x ^ (x >> 33)
	h2 := h1 * 0x9E3779B97F4A7C15
	return h1 & f.mask, h2 & f.mask
}

// Add records nonce in the filter.
func (f *NonceBloomFilter) Add(nonce uint64) {
	i1, i2 := f.hashes(nonce)
	f.bits[i1>>3] |= 1 << (i1 & 7)
	f.bits[i2>>3] |= 1 << (i2 & 7)
}

// MightContain reports whether nonce was possibly added before (may
// false-positive, never false-negative).
func (f *NonceBloomFilter) MightContain(nonce uint64) bool {
	i1, i2 := f.hashes(nonce)
	return f.bits[i1>>3]&(1<<(i1&7)) != 0 && f.bits[i2>>3]&(1<<(i2&7)) != 0
}

// Record, Challenge, Bundle, VerifyResult mirror the Python engine's
// small data holders.
type Record struct {
	UserID     string
	ReceiverID string
}

type Challenge struct {
	Nonce uint64
}

type Bundle struct {
	Nonce      uint64
	Ciphertext []byte
	AAD        []byte
}

type VerifyResult struct {
	Accepted bool
	Reason   string
}

// cachedAEAD pairs an AES-256-GCM AEAD with the key it was built from, so
// callers can check "is this still the right key" before reusing it.
// Immutable once constructed -- only the *pointer* to one of these is ever
// swapped (atomically), never a field inside it, so a reader that loaded a
// pointer can keep using the struct it points to safely even if another
// goroutine replaces the pointer a moment later.
type cachedAEAD struct {
	key  []byte
	aead cipher.AEAD
}

// getGCM returns a cipher.AEAD for key, reusing *cache if its key still
// matches. This avoids an aes.NewCipher+cipher.NewGCM allocation (plus
// GHASH table setup) on every single Build/Verify call in the common case
// where the same session key is used across many consecutive packets --
// that repeated allocation, multiplied across every worker goroutine
// under concurrent load, feeds the garbage collector rather than the
// crypto work itself.
//
// Deliberately lock-free: cache is a single atomic slot, not a mutex-
// guarded map. Concurrent calls with the *same* key just race to read the
// same cached pointer (safe: AEADs are reusable across goroutines, see
// Block240Receiver's aead field for the same reasoning). Concurrent calls
// with *different* keys may each build their own AEAD and race to store
// it; the loser's work is simply not reused this time, which is a missed
// cache hit, not a correctness issue -- every caller still gets an AEAD
// constructed from its own correct key.
func getGCM(cache *atomic.Pointer[cachedAEAD], key []byte) (cipher.AEAD, error) {
	if c := cache.Load(); c != nil && bytesEqual(c.key, key) {
		return c.aead, nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	cache.Store(&cachedAEAD{key: keyCopy, aead: gcm})
	return gcm, nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Engine is the core AES-GCM + PBKDF2 build/verify path, plus handshake
// wiring that populates FastVerifier for the low-latency per-packet
// path.
type Engine struct {
	usedNonces   *nonceSet
	nonceCounter uint16

	// BloomFilter is nil by default; see NonceBloomFilter docs.
	BloomFilter *NonceBloomFilter

	// FastVerifier is populated after HandshakeFinish().
	FastVerifier *FastVerifier

	handshakeInitiator *HandshakeInitiator

	// buildAEAD/verifyAEAD cache the AES-GCM AEAD for the most recently
	// used key on each direction (kept separate since a caller could in
	// principle build and verify with different keys on the same
	// Engine). See getGCM.
	buildAEAD  atomic.Pointer[cachedAEAD]
	verifyAEAD atomic.Pointer[cachedAEAD]
}

// NewEngine constructs an empty Engine.
func NewEngine() *Engine {
	return &Engine{usedNonces: newNonceSet()}
}

// Enroll is a standalone-mode stub (no persistent storage) matching the
// Python engine's enroll().
func (e *Engine) Enroll(userID, _pw, receiverID string, _salt []byte) *Record {
	return &Record{UserID: userID, ReceiverID: receiverID}
}

// HandshakeStart begins an X25519 handshake, returning this side's
// public key bytes to send to the peer.
func (e *Engine) HandshakeStart() ([32]byte, error) {
	e.FastVerifier = nil
	e.handshakeInitiator = nil
	initiator, err := NewHandshakeInitiator()
	if err != nil {
		return [32]byte{}, err
	}
	e.handshakeInitiator = initiator
	return initiator.PublicBytes(), nil
}

// HandshakeFinish completes the handshake, deriving keys and
// initializing e.FastVerifier.
func (e *Engine) HandshakeFinish(peerPublicBytes [32]byte) (HandshakeKeys, error) {
	if e.handshakeInitiator == nil {
		return HandshakeKeys{}, errors.New("doublepulse: HandshakeStart() must be called first")
	}
	keys, err := e.handshakeInitiator.Complete(peerPublicBytes)
	e.handshakeInitiator = nil
	if err != nil {
		return HandshakeKeys{}, err
	}
	e.FastVerifier = NewFastVerifier(keys.HMACKeyA[:], keys.HMACKeyB[:])
	return keys, nil
}

// NewChallenge generates a unique 64-bit nonce: upper bits timestamp(ms),
// lower 16 bits a per-engine counter.
func (e *Engine) NewChallenge(_record *Record) Challenge {
	timestamp := uint64(time.Now().UnixMilli())
	e.nonceCounter++
	nonce := (timestamp << 16) | uint64(e.nonceCounter)
	return Challenge{Nonce: nonce}
}

// Build creates a DualSwitch packet using AES-256-GCM + HMAC-A/B. Only
// the v6 suite identifier is implemented today.
func (e *Engine) Build(record *Record, pw string, challenge Challenge, encKey, hmacKeyA, hmacKeyB []byte, algoSuite uint8) (*Bundle, []byte, error) {
	if algoSuite != ALGOSuite {
		return nil, nil, fmt.Errorf("doublepulse: algo_suite %d is not yet implemented; only suite 2 (AES-256-GCM + commitment-HMAC-SHA256) is currently supported", algoSuite)
	}

	gcm, err := getGCM(&e.buildAEAD, encKey)
	if err != nil {
		return nil, nil, err
	}

	nonceBytes := make([]byte, 12)
	binary.LittleEndian.PutUint64(nonceBytes[:8], challenge.Nonce)

	aad := []byte(record.UserID)
	ciphertext := gcm.Seal(nil, nonceBytes, []byte(pw), aad)

	pkt := BuildDualSwitchVersioned(challenge.Nonce, ciphertext, hmacKeyA, hmacKeyB, VERSION, algoSuite)

	return &Bundle{Nonce: challenge.Nonce, Ciphertext: ciphertext, AAD: aad}, pkt, nil
}

// Verify checks AES-GCM decryption + replay protection.
//
// Safe to call concurrently on the same *Engine from multiple
// goroutines: aes.NewCipher/cipher.NewGCM are constructed fresh every
// call (no shared mutable state there), and the replay decision goes
// through nonceSet.ContainsAndAdd rather than a separate
// contains-then-insert, so two goroutines decrypting the same replayed
// bundle concurrently can't both come back accepted.
func (e *Engine) Verify(challenge Challenge, bundle *Bundle, encKey []byte) VerifyResult {
	if bundle.Nonce != challenge.Nonce {
		return VerifyResult{false, "Rejected: Nonce mismatch"}
	}
	if e.usedNonces.Contains(bundle.Nonce) {
		// Cheap early-out only, not the correctness check -- see below.
		return VerifyResult{false, "Rejected: Replay detected"}
	}

	gcm, err := getGCM(&e.verifyAEAD, encKey)
	if err != nil {
		return VerifyResult{false, fmt.Sprintf("Rejected: %v", err)}
	}

	nonceBytes := make([]byte, 12)
	binary.LittleEndian.PutUint64(nonceBytes[:8], bundle.Nonce)

	if _, err := gcm.Open(nil, nonceBytes, bundle.Ciphertext, bundle.AAD); err != nil {
		return VerifyResult{false, fmt.Sprintf("Rejected: Decryption failed: %v", err)}
	}
	if e.usedNonces.ContainsAndAdd(bundle.Nonce) {
		return VerifyResult{false, "Rejected: Replay detected"}
	}
	return VerifyResult{true, "Accepted"}
}

// DeriveEncryptionKey derives an AES-GCM key using PBKDF2-HMAC-SHA256,
// 480,000 iterations (NIST 2024 recommendation), from a 16-byte salt.
func DeriveEncryptionKey(password string, salt []byte) ([]byte, error) {
	if len(salt) != 16 {
		return nil, errors.New("doublepulse: salt must be 16 bytes")
	}
	return pbkdf2SHA256([]byte(password), salt, 480_000, 32)
}

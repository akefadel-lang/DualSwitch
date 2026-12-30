
"""
Optional, opt-in Bloom filter for nonce replay tracking at very large
scale (Python port of dp_bloom.h/.c). NOT used by the fast path -- a
plain hash set (dp_nonce_set.py) is faster for typical session sizes.
"""

MASK64 = (1 << 64) - 1


def _mix64(x: int) -> int:
    x &= MASK64
    x = ((x ^ (x >> 33)) * 0xFF51AFD7ED558CCD) & MASK64
    x = ((x ^ (x >> 33)) * 0xC4CEB9FE1A85EC53) & MASK64
    return x ^ (x >> 33)


def _bloom_hashes(nonce: int, mask: int):
    a = _mix64(nonce)
    b = (a * 0x9E3779B97F4A7C15) & MASK64
    return a & mask, b & mask


class DpBloom:
    def __init__(self, size_bits: int):
        if size_bits == 0 or (size_bits & (size_bits - 1)) != 0:
            raise ValueError("size_bits must be a power of two")
        self.mask = size_bits - 1
        self.size_bytes = size_bits // 8
        self.bits = bytearray(self.size_bytes)

    def add(self, nonce: int) -> None:
        h1, h2 = _bloom_hashes(nonce, self.mask)
        self.bits[h1 >> 3] |= 1 << (h1 & 7)
        self.bits[h2 >> 3] |= 1 << (h2 & 7)

    def might_contain(self, nonce: int) -> bool:
        h1, h2 = _bloom_hashes(nonce, self.mask)
        return bool(self.bits[h1 >> 3] & (1 << (h1 & 7))) and bool(self.bits[h2 >> 3] & (1 << (h2 & 7)))



#include "dp_bloom.h"

#include <stdlib.h>

static void bloom_hashes(uint64_t nonce, uint64_t mask, uint64_t *h1, uint64_t *h2) {
    uint64_t x = nonce;
    x = (x ^ (x >> 33)) * 0xFF51AFD7ED558CCDULL;
    x = (x ^ (x >> 33)) * 0xC4CEB9FE1A85EC53ULL;
    uint64_t a = x ^ (x >> 33);
    uint64_t b = (a * 0x9E3779B97F4A7C15ULL);
    *h1 = a & mask;
    *h2 = b & mask;
}

int dp_bloom_init(dp_bloom_t *b, uint64_t size_bits) {
    if (size_bits == 0 || (size_bits & (size_bits - 1)) != 0) return -1; /* not power of 2 */
    b->mask = size_bits - 1;
    b->size_bytes = (size_t)(size_bits / 8);
    b->bits = (uint8_t *)calloc(b->size_bytes, 1);
    return b->bits ? 0 : -1;
}

void dp_bloom_free(dp_bloom_t *b) {
    free(b->bits);
    b->bits = NULL;
    b->size_bytes = 0;
    b->mask = 0;
}

void dp_bloom_add(dp_bloom_t *b, uint64_t nonce) {
    uint64_t h1, h2;
    bloom_hashes(nonce, b->mask, &h1, &h2);
    b->bits[h1 >> 3] |= (uint8_t)(1u << (h1 & 7));
    b->bits[h2 >> 3] |= (uint8_t)(1u << (h2 & 7));
}

int dp_bloom_might_contain(const dp_bloom_t *b, uint64_t nonce) {
    uint64_t h1, h2;
    bloom_hashes(nonce, b->mask, &h1, &h2);
    return (b->bits[h1 >> 3] & (1u << (h1 & 7))) && (b->bits[h2 >> 3] & (1u << (h2 & 7)));
}


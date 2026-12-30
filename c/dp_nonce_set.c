
#include "dp_nonce_set.h"

#include <stdlib.h>
#include <string.h>

static uint64_t mix64(uint64_t x) {
    x = (x ^ (x >> 33)) * 0xFF51AFD7ED558CCDULL;
    x = (x ^ (x >> 33)) * 0xC4CEB9FE1A85EC53ULL;
    return x ^ (x >> 33);
}

/* Shard index comes from the top bits of the mix, slot index (inside
 * insert_raw/contains_unlocked, via the shard's own capacity mask) from
 * the low bits -- same 64-bit hash, two independent bit ranges, so shard
 * choice and in-shard placement don't correlate. */
static unsigned shard_index(uint64_t nonce) {
    return (unsigned)(mix64(nonce) >> (64 - 4)); /* top 4 bits, DP_NONCE_SET_SHARDS == 16 */
}

static size_t round_up_pow2(size_t v, size_t min_v) {
    size_t p = min_v;
    while (p < v) p <<= 1;
    return p;
}

static int shard_init(dp_nonce_set_shard_t *sh, size_t capacity) {
    memset(sh, 0, sizeof(*sh));
    sh->capacity = capacity;
    sh->slots = (uint64_t *)calloc(sh->capacity, sizeof(uint64_t));
    sh->present = (uint8_t *)calloc(sh->capacity, sizeof(uint8_t));
    if (!sh->slots || !sh->present) {
        free(sh->slots);
        free(sh->present);
        memset(sh, 0, sizeof(*sh));
        return -1;
    }
    if (pthread_mutex_init(&sh->lock, NULL) != 0) {
        free(sh->slots);
        free(sh->present);
        memset(sh, 0, sizeof(*sh));
        return -1;
    }
    return 0;
}

static void shard_free(dp_nonce_set_shard_t *sh) {
    if (sh->capacity != 0) {
        pthread_mutex_destroy(&sh->lock);
    }
    free(sh->slots);
    free(sh->present);
    memset(sh, 0, sizeof(*sh));
}

int dp_nonce_set_init(dp_nonce_set_t *s, size_t initial_capacity) {
    if (!s || initial_capacity < 8 ||
        (initial_capacity & (initial_capacity - 1)) != 0) {
        return -1;
    }

    memset(s, 0, sizeof(*s));
    size_t per_shard = round_up_pow2(
        (initial_capacity + DP_NONCE_SET_SHARDS - 1) / DP_NONCE_SET_SHARDS, 8);

    unsigned i;
    for (i = 0; i < DP_NONCE_SET_SHARDS; i++) {
        if (shard_init(&s->shards[i], per_shard) != 0) {
            unsigned j;
            for (j = 0; j < i; j++) shard_free(&s->shards[j]);
            memset(s, 0, sizeof(*s));
            return -1;
        }
    }
    return 0;
}

void dp_nonce_set_free(dp_nonce_set_t *s) {
    if (!s) return;
    unsigned i;
    for (i = 0; i < DP_NONCE_SET_SHARDS; i++) shard_free(&s->shards[i]);
    memset(s, 0, sizeof(*s));
}

static int insert_raw(uint64_t *slots, uint8_t *present, size_t capacity, uint64_t nonce) {
    size_t mask = capacity - 1;
    size_t i = (size_t)(mix64(nonce) & mask);
    for (;;) {
        if (!present[i]) { slots[i] = nonce; present[i] = 1; return 1; }
        if (slots[i] == nonce) return 0;
        i = (i + 1) & mask;
    }
}

static int grow(dp_nonce_set_shard_t *sh) {
    size_t new_cap;
    if (sh->capacity > SIZE_MAX / 2) return -1;
    new_cap = sh->capacity * 2;
    uint64_t *new_slots = (uint64_t *)calloc(new_cap, sizeof(uint64_t));
    uint8_t *new_present = (uint8_t *)calloc(new_cap, sizeof(uint8_t));
    if (!new_slots || !new_present) { free(new_slots); free(new_present); return -1; }

    for (size_t i = 0; i < sh->capacity; i++) {
        if (sh->present[i]) insert_raw(new_slots, new_present, new_cap, sh->slots[i]);
    }
    free(sh->slots);
    free(sh->present);
    sh->slots = new_slots;
    sh->present = new_present;
    sh->capacity = new_cap;
    return 0;
}

/* Unlocked lookup, used internally once the caller already holds sh->lock. */
static int contains_unlocked(const dp_nonce_set_shard_t *sh, uint64_t nonce) {
    size_t mask = sh->capacity - 1;
    size_t i = (size_t)(mix64(nonce) & mask);
    for (;;) {
        if (!sh->present[i]) return 0;
        if (sh->slots[i] == nonce) return 1;
        i = (i + 1) & mask;
    }
}

int dp_nonce_set_contains(dp_nonce_set_t *s, uint64_t nonce) {
    dp_nonce_set_shard_t *sh = &s->shards[shard_index(nonce)];
    pthread_mutex_lock(&sh->lock);
    int r = contains_unlocked(sh, nonce);
    pthread_mutex_unlock(&sh->lock);
    return r;
}

int dp_nonce_set_add(dp_nonce_set_t *s, uint64_t nonce) {
    dp_nonce_set_shard_t *sh = &s->shards[shard_index(nonce)];
    pthread_mutex_lock(&sh->lock);
    int rc = 0;
    if (sh->count + 1 >= sh->capacity - (sh->capacity / 4)) {
        if (grow(sh) != 0) rc = -1;
    }
    if (rc == 0 && insert_raw(sh->slots, sh->present, sh->capacity, nonce)) sh->count++;
    pthread_mutex_unlock(&sh->lock);
    return rc;
}

int dp_nonce_set_contains_and_add(dp_nonce_set_t *s, uint64_t nonce) {
    dp_nonce_set_shard_t *sh = &s->shards[shard_index(nonce)];
    pthread_mutex_lock(&sh->lock);

    if (contains_unlocked(sh, nonce)) {
        pthread_mutex_unlock(&sh->lock);
        return 1; /* already seen -- reject as replay */
    }

    if (sh->count + 1 >= sh->capacity - (sh->capacity / 4)) {
        if (grow(sh) != 0) {
            pthread_mutex_unlock(&sh->lock);
            return -1; /* internal error, nonce NOT inserted */
        }
    }
    if (insert_raw(sh->slots, sh->present, sh->capacity, nonce)) sh->count++;

    pthread_mutex_unlock(&sh->lock);
    return 0; /* this call inserted it -- caller may accept */
}

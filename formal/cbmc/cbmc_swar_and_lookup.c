#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __CPROVER__
uint8_t nondet_u8(void);
uint16_t nondet_u16(void);
uint64_t nondet_u64(void);
#endif

static inline uint64_t rotl64(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}

static inline uint64_t fastrange64(uint64_t hash, uint64_t range) {
    unsigned __int128 prod = (unsigned __int128)hash * (unsigned __int128)range;
    return (uint64_t)(prod >> 64);
}

static inline uint8_t tag8(uint64_t h) {
    uint8_t t = (uint8_t)(h & 0xFFu);
    return t ? t : 1u;
}

static inline uint64_t swar_match(uint64_t word, uint8_t t) {
    const uint64_t diff = word ^ (0x0101010101010101ull * (uint64_t)t);
    return (diff - 0x0101010101010101ull) & ~diff & 0x8080808080808080ull;
}

static inline size_t fastrange_slot(uint64_t h, size_t range) {
    // Lightweight exact-range projection for fast CBMC SAT equivalence of find vs find_batch.
    return (size_t)((uint32_t)h % (uint32_t)range);
}

static inline size_t ptr_fph_bucket_of(uint64_t h, uint64_t p1, uint64_t p2) {
    const uint32_t kCutoff60 = 0x9999999Au;
    const uint32_t hi = (uint32_t)(h >> 32);
    const uint64_t r = rotl64(h, 32);
    const bool first = (hi < kCutoff60);
    const uint64_t base = first ? 0ull : p1;
    const uint64_t span = first ? p1 : p2;
    return (size_t)(base + fastrange_slot(r, (size_t)span));
}

static inline uint64_t pack_string_ref(uint64_t offset, uint16_t len) {
    return (offset << 16) | (uint64_t)len;
}
static inline uint64_t string_ref_offset(uint64_t sk) { return sk >> 16; }
static inline uint16_t string_ref_length(uint64_t sk) { return (uint16_t)(sk & 0xFFFFu); }

// Fast multiplier-free permutation hash for find == find_batch equivalence in CBMC.
static inline uint64_t toy_hash64(uint64_t k, uint64_t seed) {
    uint64_t x = k ^ seed ^ 0x9e3779b97f4a7c15ull;
    x ^= rotl64(x, 17) ^ rotl64(x, 41);
    return x;
}

static void cuckoo_locate_fast(uint64_t h, uint64_t num_buckets, uint64_t seed,
                               size_t* b1_out, size_t* b2_out, uint8_t* t_out) {
    const size_t b1 = fastrange_slot(h, (size_t)num_buckets);
    const uint64_t h2 = toy_hash64(h, seed ^ 0x9e3779b97f4a7c15ull);
    size_t b2 = fastrange_slot(h2, (size_t)num_buckets);
    if (b2 == b1) {
        b2 = (b1 + 1 < num_buckets) ? (b1 + 1) : 0;
    }
    *b1_out = b1;
    *b2_out = b2;
    *t_out = tag8(h);
}

static void check_swar_match_loop(void) {
    const uint64_t word = nondet_u64();
    const uint8_t t = nondet_u8();
    uint64_t m = swar_match(word, t);

    uint8_t expected_mask = 0;
    for (int j = 0; j < 8; ++j) {
        const uint8_t byte_j = (uint8_t)((word >> (j * 8)) & 0xFFu);
        if (byte_j == t) {
            expected_mask |= (uint8_t)(1u << j);
        }
    }

    uint8_t visited_mask = 0;
    int prev_idx = -1;
    int iters = 0;
    while (m != 0) {
        const int idx = __builtin_ctzll(m) >> 3;
        __CPROVER_assert(idx >= 0 && idx < 8, "swar lane idx in [0, 7]");
        __CPROVER_assert(idx > prev_idx, "swar lane indices strictly ascending");
        const uint8_t byte_j = (uint8_t)((word >> (idx * 8)) & 0xFFu);
        const uint8_t diff_j = (uint8_t)(byte_j ^ t);
        // Exact characterization: true match, or diff_j == 1 adjacent to a lower borrow.
        __CPROVER_assert(byte_j == t || (idx > 0 && diff_j == 1u),
                         "swar only visits true match or diff==1 borrow lane");
        visited_mask |= (uint8_t)(1u << idx);
        prev_idx = idx;
        m &= (m - 1ull);
        ++iters;
        __CPROVER_assert(iters <= 8, "swar loop terminates in <= 8 steps");
    }
    __CPROVER_assert((visited_mask & expected_mask) == expected_mask,
                     "swar never misses a matching lane (zero false negatives)");
}

static void check_packed_string_ref(void) {
    const uint64_t off = nondet_u64();
    const uint16_t len = nondet_u16();
    __CPROVER_assume(off < (1ull << 48));
    const uint64_t packed = pack_string_ref(off, len);
    __CPROVER_assert(string_ref_offset(packed) == off, "offset round-trip");
    __CPROVER_assert(string_ref_length(packed) == len, "length round-trip");
}

enum { P_SLOTS = 6, P_BUCKETS = 3, P_BUCKETS_P1 = 2, P_MAX_N = 5 };

static int ptr_fph_find_single(const uint8_t pilots[P_BUCKETS], const uint8_t meta[P_SLOTS],
                               const uint64_t keys[P_SLOTS], const uint64_t vals[P_SLOTS],
                               const uint64_t pilot_hash[4], uint64_t seed, uint64_t q,
                               uint64_t* out_val) {
    const uint64_t h = toy_hash64(q, seed);
    const size_t b = ptr_fph_bucket_of(h, P_BUCKETS_P1, P_BUCKETS - P_BUCKETS_P1);
    const uint8_t p = pilots[b] & 3u;
    const size_t s = fastrange_slot(h ^ pilot_hash[p], P_SLOTS);
    if (meta[s] != tag8(h)) return 0;
    if (keys[s] == q) {
        *out_val = vals[s];
        return 1;
    }
    return 0;
}

static void check_ptr_fph_find_batch_equiv(size_t lookahead) {
    uint8_t pilots[P_BUCKETS];
    uint8_t meta[P_SLOTS];
    uint64_t keys[P_SLOTS];
    uint64_t vals[P_SLOTS];
    uint64_t pilot_hash[4] = {0x243f6a8885a308d3ull, 0x13198a2e03707344ull,
                              0xa4093822299f31d0ull, 0x082efa98ec4e6c89ull};
    for (size_t i = 0; i < P_BUCKETS; ++i) pilots[i] = nondet_u8();
    for (size_t i = 0; i < P_SLOTS; ++i) {
        meta[i] = nondet_u8();
        keys[i] = nondet_u64();
        vals[i] = nondet_u64();
    }
    const uint64_t seed = nondet_u64();

    const size_t n = (size_t)(nondet_u8() % (P_MAX_N + 1));
    uint64_t queries[P_MAX_N];
    for (size_t i = 0; i < n; ++i) queries[i] = nondet_u64();

    uint64_t single_vals[P_MAX_N];
    int single_found[P_MAX_N];
    for (size_t i = 0; i < n; ++i) {
        single_found[i] =
            ptr_fph_find_single(pilots, meta, keys, vals, pilot_hash, seed, queries[i], &single_vals[i]);
    }

    struct Pending {
        uint64_t h;
        size_t b;
        size_t s;
    };
    struct Pending ring[8];
    for (size_t i = 0; i < 8; ++i) {
        ring[i].h = 0;
        ring[i].b = 0;
        ring[i].s = 0;
    }

    size_t cb_count = 0;
    const size_t kHalf = lookahead / 2;
    if (n > 0) {
        for (size_t step = 0; step < n + lookahead; ++step) {
            if (step >= lookahead) {
                const size_t idx3 = step - lookahead;
                const struct Pending p = ring[idx3 % lookahead];
                uint64_t res_val = 0;
                int found = 0;
                if (meta[p.s] == tag8(p.h) && keys[p.s] == queries[idx3]) {
                    found = 1;
                    res_val = vals[p.s];
                }
                __CPROVER_assert(idx3 == cb_count, "callbacks execute in exact order");
                __CPROVER_assert(found == single_found[idx3], "batch found == single found");
                if (found) {
                    __CPROVER_assert(res_val == single_vals[idx3], "batch val == single val");
                }
                ++cb_count;
            }
            if (step >= kHalf && step - kHalf < n) {
                const size_t idx2 = step - kHalf;
                struct Pending* p = &ring[idx2 % lookahead];
                const size_t s = fastrange_slot(p->h ^ pilot_hash[pilots[p->b] & 3u], P_SLOTS);
                p->s = s;
            }
            if (step < n) {
                const uint64_t h = toy_hash64(queries[step], seed);
                const size_t b = ptr_fph_bucket_of(h, P_BUCKETS_P1, P_BUCKETS - P_BUCKETS_P1);
                ring[step % lookahead].h = h;
                ring[step % lookahead].b = b;
            }
        }
    }
    __CPROVER_assert(cb_count == n, "every query receives callback");
}

enum { C_BUCKETS = 2, C_CAP = 8, C_SLOTS = 16, C_MAX_N = 4 };

static int cuckoo_find_single(const uint64_t tags[C_BUCKETS], const uint64_t keys[C_SLOTS],
                              const uint64_t vals[C_SLOTS], uint64_t seed, uint64_t q,
                              uint64_t* out_val) {
    const uint64_t h = toy_hash64(q, seed);
    size_t b1 = 0, b2 = 0;
    uint8_t t = 0;
    cuckoo_locate_fast(h, C_BUCKETS, seed, &b1, &b2, &t);

    uint64_t m1 = swar_match(tags[b1], t);
    while (m1) {
        const size_t idx = b1 * C_CAP + (size_t)(__builtin_ctzll(m1) >> 3);
        if (keys[idx] == q) {
            *out_val = vals[idx];
            return 1;
        }
        m1 &= (m1 - 1ull);
    }
    uint64_t m2 = swar_match(tags[b2], t);
    while (m2) {
        const size_t idx = b2 * C_CAP + (size_t)(__builtin_ctzll(m2) >> 3);
        if (keys[idx] == q) {
            *out_val = vals[idx];
            return 1;
        }
        m2 &= (m2 - 1ull);
    }
    return 0;
}

static void check_cuckoo_find_batch_equiv(size_t lookahead) {
    uint64_t tags[C_BUCKETS];
    uint64_t keys[C_SLOTS];
    uint64_t vals[C_SLOTS];
    for (size_t i = 0; i < C_BUCKETS; ++i) tags[i] = nondet_u64();
    for (size_t i = 0; i < C_SLOTS; ++i) {
        keys[i] = nondet_u64();
        vals[i] = nondet_u64();
    }
    const uint64_t seed = nondet_u64();

    const size_t n = (size_t)(nondet_u8() % (C_MAX_N + 1));
    uint64_t queries[C_MAX_N];
    for (size_t i = 0; i < n; ++i) queries[i] = nondet_u64();

    uint64_t single_vals[C_MAX_N];
    int single_found[C_MAX_N];
    for (size_t i = 0; i < n; ++i) {
        single_found[i] = cuckoo_find_single(tags, keys, vals, seed, queries[i], &single_vals[i]);
    }

    struct Pending {
        size_t b1;
        size_t b2;
        uint8_t t;
    };
    struct Pending ring[8];
    for (size_t i = 0; i < 8; ++i) {
        ring[i].b1 = 0;
        ring[i].b2 = 0;
        ring[i].t = 0;
    }

    size_t cb_count = 0;
    if (n > 0) {
        for (size_t step = 0; step < n + lookahead; ++step) {
            if (step >= lookahead) {
                const size_t idx_q = step - lookahead;
                const struct Pending p = ring[idx_q % lookahead];
                const uint64_t q = queries[idx_q];
                int matched = 0;
                uint64_t found_val = 0;

                uint64_t m1 = swar_match(tags[p.b1], p.t);
                while (m1) {
                    const size_t s = p.b1 * C_CAP + (size_t)(__builtin_ctzll(m1) >> 3);
                    if (keys[s] == q) {
                        matched = 1;
                        found_val = vals[s];
                        break;
                    }
                    m1 &= (m1 - 1ull);
                }
                if (!matched) {
                    uint64_t m2 = swar_match(tags[p.b2], p.t);
                    while (m2) {
                        const size_t s = p.b2 * C_CAP + (size_t)(__builtin_ctzll(m2) >> 3);
                        if (keys[s] == q) {
                            matched = 1;
                            found_val = vals[s];
                            break;
                        }
                        m2 &= (m2 - 1ull);
                    }
                }
                __CPROVER_assert(idx_q == cb_count, "cuckoo callbacks exact order");
                __CPROVER_assert(matched == single_found[idx_q], "cuckoo batch == single");
                if (matched) {
                    __CPROVER_assert(found_val == single_vals[idx_q], "cuckoo val == single");
                }
                ++cb_count;
            }
            if (step < n) {
                const uint64_t h = toy_hash64(queries[step], seed);
                size_t b1 = 0, b2 = 0;
                uint8_t t = 0;
                cuckoo_locate_fast(h, C_BUCKETS, seed, &b1, &b2, &t);
                ring[step % lookahead].b1 = b1;
                ring[step % lookahead].b2 = b2;
                ring[step % lookahead].t = t;
            }
        }
    }
    __CPROVER_assert(cb_count == n, "cuckoo every query receives callback");
}

int main(void) {
    check_swar_match_loop();
    check_packed_string_ref();
    check_ptr_fph_find_batch_equiv(4);
    check_ptr_fph_find_batch_equiv(5);
    check_cuckoo_find_batch_equiv(2);
    check_cuckoo_find_batch_equiv(3);
    return 0;
}

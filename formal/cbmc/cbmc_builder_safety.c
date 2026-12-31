#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef __CPROVER__
uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
uint64_t nondet_u64(void);
#endif

enum { kMaxItems = 3 };

static inline uint8_t tag8(uint64_t h) {
    uint8_t t = (uint8_t)(h & 0xFFu);
    return t ? t : 1u;
}

static inline uint64_t swar_match(uint64_t word, uint8_t t) {
    const uint64_t diff = word ^ (0x0101010101010101ull * (uint64_t)t);
    return (diff - 0x0101010101010101ull) & ~diff & 0x8080808080808080ull;
}

// Symbolic slot routing table per item & pilot removes 72x 128-bit multiplies from CBMC SAT while remaining strictly more general (arbitrary hash->slot routing, equal keys equal slots).
static inline uint64_t route_unused_guard(uint64_t x) { return x; }

// Bounded PtrFph builder check (mirroring fixed has_conflict + uint64_t score + duplicate rejection).
static void verify_ptr_fph_builder(void) {
    enum { kBuckets = 2, kBucketsP1 = 1, kSlots = 6, kPilots = 4, kMaxEvicts = 4 };
    static const uint64_t kPilotHash[kPilots] = {
        0x243f6a8885a308d3ull, 0x13198a2e03707344ull,
        0xa4093822299f31d0ull, 0x082efa98ec4e6c89ull};

    const size_t n = (size_t)(nondet_u8() % (kMaxItems + 1));
    uint64_t item_keys[kMaxItems];
    uint64_t item_vals[kMaxItems];
    for (size_t i = 0; i < n; ++i) {
        item_keys[i] = nondet_u64();
        item_vals[i] = nondet_u64();
    }

    // Nondeterministic but key-consistent hash map & pilot routing: equal keys get identical routes.
    uint64_t item_hashes[kMaxItems];
    uint32_t item_buckets[kMaxItems];
    size_t item_pilot_slot[kMaxItems][kPilots];
    for (size_t i = 0; i < n; ++i) {
        item_hashes[i] = nondet_u64();
        item_buckets[i] = nondet_u8() % kBuckets;
        for (size_t p = 0; p < kPilots; ++p) {
            item_pilot_slot[i][p] = nondet_u8() % kSlots;
        }
        for (size_t j = 0; j < i; ++j) {
            if (item_keys[i] == item_keys[j]) {
                __CPROVER_assume(item_hashes[i] == item_hashes[j]);
                __CPROVER_assume(item_buckets[i] == item_buckets[j]);
                for (size_t p = 0; p < kPilots; ++p) {
                    __CPROVER_assume(item_pilot_slot[i][p] == item_pilot_slot[j][p]);
                }
            }
        }
    }
    (void)kPilotHash;
    (void)kBucketsP1;

    uint32_t bucket_counts[kBuckets] = {0, 0};
    for (size_t i = 0; i < n; ++i) {
        bucket_counts[item_buckets[i]]++;
    }

    uint64_t bucket_offsets[kBuckets + 1] = {0, 0, 0};
    bucket_offsets[1] = bucket_counts[0];
    bucket_offsets[2] = bucket_counts[0] + bucket_counts[1];

    uint64_t cursor[kBuckets] = {bucket_offsets[0], bucket_offsets[1]};
    size_t grouped_idx[kMaxItems];
    uint64_t grouped_h[kMaxItems];
    for (size_t i = 0; i < n; ++i) {
        const uint32_t b = item_buckets[i];
        const size_t pos = (size_t)cursor[b]++;
        grouped_idx[pos] = i;
        grouped_h[pos] = item_hashes[i];
    }

    bool has_dup = false;
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = i + 1; j < n; ++j) {
            if (item_keys[i] == item_keys[j]) has_dup = true;
        }
    }

    // Duplicate detection in PtrFphBuilder::Build
    bool detected_dup = false;
    for (uint32_t b = 0; b < kBuckets; ++b) {
        const uint32_t sz = bucket_counts[b];
        if (sz <= 1) continue;
        const size_t base = (size_t)bucket_offsets[b];
        for (uint32_t i = 0; i < sz; ++i) {
            for (uint32_t j = i + 1; j < sz; ++j) {
                if (grouped_h[base + i] == grouped_h[base + j] &&
                    item_keys[grouped_idx[base + i]] == item_keys[grouped_idx[base + j]]) {
                    detected_dup = true;
                }
            }
        }
    }
    __CPROVER_assert(detected_dup == has_dup, "PtrFph detects all and only true duplicates");
    if (detected_dup) return;

    int32_t owner[kSlots];
    for (size_t s = 0; s < kSlots; ++s) owner[s] = -1;
    uint8_t pilots[kBuckets] = {0, 0};
    uint8_t in_queue[kBuckets] = {0, 0};
    uint64_t recent_evict_epoch[kBuckets] = {0, 0};
    for (uint32_t b = 0; b < kBuckets; ++b) {
        if (bucket_counts[b] > 0) in_queue[b] = 1;
    }

    uint64_t evict_count = 0;
    uint64_t epoch = 1;
    bool failed = false;

    // Bounded loop matching max_evicts + initial kBuckets steps
    for (int iter = 0; iter < kBuckets + kMaxEvicts; ++iter) {
        int32_t b = -1;
        uint32_t best_sz = 0;
        for (uint32_t cand = 0; cand < kBuckets; ++cand) {
            if (in_queue[cand] && bucket_counts[cand] > best_sz) {
                best_sz = bucket_counts[cand];
                b = (int32_t)cand;
            }
        }
        if (b == -1) break;
        in_queue[b] = 0;

        const uint32_t sz = bucket_counts[b];
        const size_t base = (size_t)bucket_offsets[b];
        uint8_t chosen_pilot = 0;
        uint8_t best_pilot = 0;
        bool found_free = false;
        uint64_t best_score = UINT64_MAX;
        size_t cand_slots[kMaxItems];

        for (uint8_t p = 0; p < kPilots; ++p) {
            bool self_collide = false;
            bool has_conflict = false;
            uint64_t score = 0;
            for (uint32_t i = 0; i < sz; ++i) {
                const size_t s = item_pilot_slot[grouped_idx[base + i]][p];
                cand_slots[i] = s;
                for (uint32_t j = 0; j < i; ++j) {
                    if (cand_slots[j] == s) {
                        self_collide = true;
                        break;
                    }
                }
                if (self_collide) break;
                const int32_t own = owner[s];
                if (own != -1) {
                    has_conflict = true;
                    const uint64_t osz = bucket_counts[own];
                    const uint64_t pen =
                        osz * osz + ((recent_evict_epoch[own] + 4 >= epoch) ? 10000ull : 0ull);
                    score = (UINT64_MAX - score < pen) ? UINT64_MAX : (score + pen);
                }
            }
            if (self_collide) continue;
            if (!has_conflict) {
                chosen_pilot = p;
                found_free = true;
                break;
            }
            if (score < best_score) {
                best_score = score;
                best_pilot = p;
            }
        }

        if (!found_free) {
            if (best_score == UINT64_MAX || evict_count >= kMaxEvicts) {
                failed = true;
                break;
            }
            chosen_pilot = best_pilot;
            for (uint32_t i = 0; i < sz; ++i) {
                const size_t s = item_pilot_slot[grouped_idx[base + i]][chosen_pilot];
                const int32_t own = owner[s];
                if (own != -1 && !in_queue[own]) {
                    ++evict_count;
                    const uint32_t ob = (uint32_t)own;
                    const uint8_t op = pilots[ob];
                    const size_t obase = (size_t)bucket_offsets[ob];
                    for (uint32_t j = 0; j < bucket_counts[ob]; ++j) {
                        owner[item_pilot_slot[grouped_idx[obase + j]][op]] = -1;
                    }
                    in_queue[ob] = 1;
                    recent_evict_epoch[ob] = epoch;
                }
            }
        }

        pilots[b] = chosen_pilot;
        for (uint32_t i = 0; i < sz; ++i) {
            const size_t s = item_pilot_slot[grouped_idx[base + i]][chosen_pilot];
            __CPROVER_assert(owner[s] == -1, "target slot cleared before assignment");
            owner[s] = b;
        }
        ++epoch;
    }

    if (in_queue[0] || in_queue[1]) failed = true;
    if (!failed) {
        uint8_t meta[kSlots] = {0};
        uint64_t slot_keys[kSlots] = {0};
        uint64_t slot_vals[kSlots] = {0};
        for (uint32_t b = 0; b < kBuckets; ++b) {
            const uint8_t pb = pilots[b];
            const size_t base = (size_t)bucket_offsets[b];
            for (uint32_t i = 0; i < bucket_counts[b]; ++i) {
                const size_t item_i = grouped_idx[base + i];
                const size_t s = item_pilot_slot[item_i][pb];
                __CPROVER_assert(meta[s] == 0, "PtrFph no duplicate write to same slot");
                meta[s] = tag8(grouped_h[base + i]);
                slot_keys[s] = item_keys[item_i];
                slot_vals[s] = item_vals[item_i];
            }
        }
        // Lookup soundness & completeness for every inserted key
        for (size_t i = 0; i < n; ++i) {
            const uint64_t h = item_hashes[i];
            const uint8_t p = pilots[item_buckets[i]];
            const size_t s = item_pilot_slot[i][p];
            __CPROVER_assert(meta[s] == tag8(h), "inserted key tag matches");
            __CPROVER_assert(slot_keys[s] == item_keys[i], "inserted key found");
            __CPROVER_assert(slot_vals[s] == item_vals[i], "inserted val preserved");
        }
        // Any absent key probing any slot returns NOT FOUND.
        const uint64_t miss_k = nondet_u64();
        bool actually_absent = true;
        for (size_t i = 0; i < n; ++i) {
            if (item_keys[i] == miss_k) actually_absent = false;
        }
        if (actually_absent) {
            const uint64_t mh = nondet_u64();
            const size_t ms = nondet_u8() % kSlots;
            const bool found = (meta[ms] == tag8(mh)) && (slot_keys[ms] == miss_k);
            __CPROVER_assert(!found, "absent key cannot match occupied slot");
        }
    }
}

// Bounded Cuckoo builder check (exact SWAR placement, duplicate rejection, kickout conservation).
static void verify_cuckoo_builder(void) {
    enum { kBuckets = 2, kCap = 2, kSlots = 4, kMaxKicks = 4 };
    const size_t n = (size_t)(nondet_u8() % (kMaxItems + 1));

    uint64_t item_keys[kMaxItems];
    uint64_t item_vals[kMaxItems];
    uint64_t item_h[kMaxItems];
    size_t item_b1[kMaxItems];
    size_t item_b2[kMaxItems];
    uint8_t item_t[kMaxItems];

    for (size_t i = 0; i < n; ++i) {
        item_keys[i] = nondet_u64();
        item_vals[i] = nondet_u64();
        item_h[i] = nondet_u64();
        item_b1[i] = nondet_u8() & 1u;
        item_b2[i] = 1u - item_b1[i];
        item_t[i] = tag8(item_h[i]);
        for (size_t j = 0; j < i; ++j) {
            if (item_keys[i] == item_keys[j]) {
                __CPROVER_assume(item_h[i] == item_h[j]);
                __CPROVER_assume(item_b1[i] == item_b1[j]);
                __CPROVER_assume(item_b2[i] == item_b2[j]);
            }
        }
    }

    uint64_t tags[kBuckets] = {0, 0};
    uint64_t keys[kSlots] = {0};
    uint64_t vals[kSlots] = {0};
    uint64_t slot_hashes[kSlots] = {0};
    size_t slot_b1[kSlots] = {0};
    size_t slot_b2[kSlots] = {0};

    bool failed = false;
    bool dup_rejected = false;

    for (size_t i = 0; i < n; ++i) {
        uint64_t k = item_keys[i];
        uint64_t v = item_vals[i];
        uint64_t cur_h = item_h[i];
        size_t b1 = item_b1[i];
        size_t b2 = item_b2[i];
        uint8_t t = item_t[i];

        // Duplicate check across both buckets using SWAR match
        for (size_t pass = 0; pass < 2; ++pass) {
            const size_t b = (pass == 0) ? b1 : b2;
            uint64_t m = swar_match(tags[b], t);
            while (m) {
                const size_t idx = b * kCap + (size_t)(__builtin_ctzll(m) >> 3);
                if (keys[idx] == k) {
                    dup_rejected = true;
                    break;
                }
                m &= (m - 1ull);
            }
            if (dup_rejected) break;
        }
        if (dup_rejected) break;

        bool placed = false;
        for (size_t j = 0; j < kCap; ++j) {
            if (((tags[b1] >> (j * 8)) & 0xFFu) == 0) {
                const size_t s = b1 * kCap + j;
                tags[b1] = (tags[b1] & ~(0xFFull << (j * 8))) | ((uint64_t)t << (j * 8));
                slot_hashes[s] = cur_h;
                slot_b1[s] = b1;
                slot_b2[s] = b2;
                keys[s] = k;
                vals[s] = v;
                placed = true;
                break;
            }
        }
        if (placed) continue;
        for (size_t j = 0; j < kCap; ++j) {
            if (((tags[b2] >> (j * 8)) & 0xFFu) == 0) {
                const size_t s = b2 * kCap + j;
                tags[b2] = (tags[b2] & ~(0xFFull << (j * 8))) | ((uint64_t)t << (j * 8));
                slot_hashes[s] = cur_h;
                slot_b1[s] = b1;
                slot_b2[s] = b2;
                keys[s] = k;
                vals[s] = v;
                placed = true;
                break;
            }
        }
        if (placed) continue;

        size_t cur_b = (nondet_u8() & 1u) ? b1 : b2;
        size_t cur_other_b = (cur_b == b1) ? b2 : b1;
        for (int step = 0; step < kMaxKicks; ++step) {
            const size_t slot = nondet_u8() % kCap;
            const size_t s = cur_b * kCap + slot;
            tags[cur_b] = (tags[cur_b] & ~(0xFFull << (slot * 8))) | ((uint64_t)t << (slot * 8));

            const uint64_t kicked_h = slot_hashes[s];
            const size_t kicked_b1 = slot_b1[s];
            const size_t kicked_b2 = slot_b2[s];
            const uint64_t kicked_k = keys[s];
            const uint64_t kicked_v = vals[s];

            slot_hashes[s] = cur_h;
            slot_b1[s] = (cur_b < cur_other_b) ? cur_b : cur_other_b;
            slot_b2[s] = 1u - slot_b1[s];
            keys[s] = k;
            vals[s] = v;

            cur_h = kicked_h;
            k = kicked_k;
            v = kicked_v;
            t = tag8(cur_h);
            const size_t next_b = (cur_b == kicked_b1) ? kicked_b2 : kicked_b1;
            const size_t next_other = (next_b == kicked_b1) ? kicked_b2 : kicked_b1;

            for (size_t j = 0; j < kCap; ++j) {
                if (((tags[next_b] >> (j * 8)) & 0xFFu) == 0) {
                    const size_t ns = next_b * kCap + j;
                    tags[next_b] =
                        (tags[next_b] & ~(0xFFull << (j * 8))) | ((uint64_t)t << (j * 8));
                    slot_hashes[ns] = cur_h;
                    slot_b1[ns] = kicked_b1;
                    slot_b2[ns] = kicked_b2;
                    keys[ns] = k;
                    vals[ns] = v;
                    placed = true;
                    break;
                }
            }
            if (placed) break;
            cur_b = next_b;
            cur_other_b = next_other;
        }
        if (!placed) {
            failed = true;
            break;
        }
    }

    bool has_dup = false;
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = i + 1; j < n; ++j) {
            if (item_keys[i] == item_keys[j]) has_dup = true;
        }
    }

    if (!failed && !dup_rejected) {
        __CPROVER_assert(!has_dup, "successful Cuckoo build implies all keys unique");
        for (size_t i = 0; i < n; ++i) {
            int found = 0;
            uint64_t got_v = 0;
            uint64_t m1 = swar_match(tags[item_b1[i]], item_t[i]);
            while (m1) {
                const size_t idx = item_b1[i] * kCap + (size_t)(__builtin_ctzll(m1) >> 3);
                if (keys[idx] == item_keys[i]) {
                    found = 1;
                    got_v = vals[idx];
                    break;
                }
                m1 &= (m1 - 1ull);
            }
            if (!found) {
                uint64_t m2 = swar_match(tags[item_b2[i]], item_t[i]);
                while (m2) {
                    const size_t idx = item_b2[i] * kCap + (size_t)(__builtin_ctzll(m2) >> 3);
                    if (keys[idx] == item_keys[i]) {
                        found = 1;
                        got_v = vals[idx];
                        break;
                    }
                    m2 &= (m2 - 1ull);
                }
            }
            __CPROVER_assert(found == 1, "Cuckoo inserted key must be found");
            __CPROVER_assert(got_v == item_vals[i], "Cuckoo inserted val must match");
        }
    }
}

int main(void) {
    verify_ptr_fph_builder();
    verify_cuckoo_builder();
    return 0;
}

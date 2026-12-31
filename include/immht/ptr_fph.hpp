#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <queue>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#include "immht/format.hpp"
#include "immht/hash.hpp"
#include "immht/status.hpp"

namespace immht {
namespace detail {

consteval std::array<uint64_t, 256> make_pilot_table() noexcept {
    std::array<uint64_t, 256> tbl{};
    uint64_t x = 0x243f6a8885a308d3ull;
    for (size_t i = 0; i < 256; ++i) {
        x += 0x9e3779b97f4a7c15ull;
        uint64_t z = x;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
        tbl[i] = z ^ (z >> 31);
    }
    return tbl;
}

inline constexpr std::array<uint64_t, 256> kPilotHash = make_pilot_table();

[[nodiscard]] inline size_t ptr_fph_bucket_of(uint64_t h, uint64_t num_buckets_p1,
                                              uint64_t num_buckets_p2) noexcept {
    constexpr uint32_t kCutoff60 = 0x9999999Au;
    const uint32_t hi = static_cast<uint32_t>(h >> 32);
    const uint64_t r = std::rotl(h, 32);
    const bool first = (hi < kCutoff60);
    const uint64_t base = first ? 0 : num_buckets_p1;
    const uint64_t span = first ? num_buckets_p1 : num_buckets_p2;
    return static_cast<size_t>(base + fastrange64(r, span));
}

/// Zero-copy read-only view for EngineType::kPtrFph (unified Meta8, zero Sentinel).
template <SlotInt SlotKey, ValidSlotVal SlotVal, bool UseSoA, HashId CompileTimeHash = HashId::kAuto>
class PtrFphView {
public:
    using Accessor = ConstSlotAccessor<SlotKey, SlotVal, UseSoA>;

    static StatusOr<PtrFphView> Attach(std::string_view bytes) noexcept {
        auto validated_res =
            validate_blob<SlotKey, SlotVal, EngineType::kPtrFph, UseSoA, CompileTimeHash>(bytes);
        if (!validated_res) {
            return validated_res.status();
        }
        const auto& [hdr, off] = validated_res.value();

        PtrFphView view;
        view.num_items_ = hdr.num_items;
        view.num_slots_ = hdr.num_slots;
        view.num_buckets_ = hdr.num_buckets;
        view.num_buckets_p1_ = hdr.num_buckets_p1;
        view.num_buckets_p2_ = hdr.num_buckets - hdr.num_buckets_p1;
        view.seed_ = hdr.seed;
        view.total_bytes_ = hdr.total_bytes;
        view.checksum_ = hdr.checksum;
        view.hash_id_ = static_cast<HashId>(hdr.hash_id);

        const char* base = bytes.data();
        view.pilots_ = reinterpret_cast<const uint8_t*>(base + off.meta_or_tags_off);
        view.meta_ = reinterpret_cast<const uint8_t*>(base + off.second_meta_off);
        view.slots_.primary = base + off.primary_slots_off;
        if constexpr (UseSoA && !std::is_void_v<SlotVal>) {
            view.slots_.secondary = base + off.secondary_vals_off;
        }
        return view;
    }

    [[nodiscard]] inline auto find_direct(SlotKey key) const noexcept {
        const uint64_t h = rapid_mix64(static_cast<uint64_t>(key), seed_);
        const size_t b = ptr_fph_bucket_of(h, num_buckets_p1_, num_buckets_p2_);
        const size_t s = static_cast<size_t>(fastrange64(h ^ kPilotHash[pilots_[b]], num_slots_));
        if constexpr (std::is_void_v<SlotVal>) {
            if (meta_[s] != tag8(h)) {
                return false;
            }
            return slots_.key_at(s) == key;
        } else {
            if (meta_[s] != tag8(h)) {
                return static_cast<const SlotVal*>(nullptr);
            }
            return (slots_.key_at(s) == key) ? slots_.val_ptr_at(s) : nullptr;
        }
    }

    template <class QueryKey, class KProj>
    [[nodiscard]] inline auto find_projected(const QueryKey& query,
                                             const KProj& kproj) const noexcept {
        const uint64_t h = hash_query_key_with_id<CompileTimeHash>(query, seed_, hash_id_);
        const size_t b = ptr_fph_bucket_of(h, num_buckets_p1_, num_buckets_p2_);
        const size_t s = static_cast<size_t>(fastrange64(h ^ kPilotHash[pilots_[b]], num_slots_));
        if constexpr (std::is_void_v<SlotVal>) {
            if (meta_[s] != tag8(h)) {
                return false;
            }
            return kproj(slots_.key_at(s)) == query;
        } else {
            if (meta_[s] != tag8(h)) {
                return static_cast<const SlotVal*>(nullptr);
            }
            return (kproj(slots_.key_at(s)) == query) ? slots_.val_ptr_at(s) : nullptr;
        }
    }

    // Unified 3-stage software-pipelined batch lookup (Prefetch pilots -> Prefetch meta+slot -> Verify).
    template <size_t Lookahead = 16, class QueryKey, class KProj, class Callback>
    inline void find_batch_clean(std::span<const QueryKey> queries, const KProj& kproj,
                                 Callback&& cb) const noexcept {
        static_assert(Lookahead >= 4 && Lookahead <= 64, "Lookahead must be in [4, 64]");
        const size_t n = queries.size();
        if (n == 0) {
            return;
        }
        constexpr size_t kHalf = Lookahead / 2;
        struct Pending {
            uint64_t h = 0;
            size_t b = 0;
            size_t s = 0;
        };
        std::array<Pending, Lookahead> ring{};

        for (size_t step = 0; step < n + Lookahead; ++step) {
            if (step >= Lookahead) {
                const size_t idx3 = step - Lookahead;
                const auto& p = ring[idx3 % Lookahead];
                if constexpr (std::is_void_v<SlotVal>) {
                    const bool found =
                        (meta_[p.s] == tag8(p.h)) && (kproj(slots_.key_at(p.s)) == queries[idx3]);
                    cb(idx3, found);
                } else {
                    const SlotVal* res = nullptr;
                    if (meta_[p.s] == tag8(p.h) && kproj(slots_.key_at(p.s)) == queries[idx3]) {
                        res = slots_.val_ptr_at(p.s);
                    }
                    cb(idx3, res);
                }
            }
            if (step >= kHalf && step - kHalf < n) {
                const size_t idx2 = step - kHalf;
                auto& p = ring[idx2 % Lookahead];
                const size_t s =
                    static_cast<size_t>(fastrange64(p.h ^ kPilotHash[pilots_[p.b]], num_slots_));
                p.s = s;
                __builtin_prefetch(&meta_[s], 0, 1);
                if constexpr (UseSoA) {
                    const auto* keys = static_cast<const SlotKey*>(slots_.primary);
                    __builtin_prefetch(&keys[s], 0, 1);
                    if constexpr (!std::is_void_v<SlotVal>) {
                        const auto* vals =
                            static_cast<const typename Accessor::ValStorage*>(slots_.secondary);
                        __builtin_prefetch(&vals[s], 0, 1);
                    }
                } else {
                    const auto* entries = static_cast<const typename Accessor::AoSEntry*>(slots_.primary);
                    __builtin_prefetch(&entries[s], 0, 1);
                }
            }
            if (step < n) {
                const uint64_t h =
                    hash_query_key_with_id<CompileTimeHash>(queries[step], seed_, hash_id_);
                const size_t b = ptr_fph_bucket_of(h, num_buckets_p1_, num_buckets_p2_);
                ring[step % Lookahead].h = h;
                ring[step % Lookahead].b = b;
                __builtin_prefetch(&pilots_[b], 0, 1);
            }
        }
    }

    [[nodiscard]] uint64_t size() const noexcept { return num_items_; }
    [[nodiscard]] uint64_t slot_count() const noexcept { return num_slots_; }
    [[nodiscard]] uint64_t bucket_count() const noexcept { return num_buckets_; }
    [[nodiscard]] double load_factor() const noexcept {
        return static_cast<double>(num_items_) / static_cast<double>(num_slots_);
    }
    [[nodiscard]] uint64_t seed() const noexcept { return seed_; }
    [[nodiscard]] HashId hash_id() const noexcept { return hash_id_; }
    [[nodiscard]] uint64_t total_bytes() const noexcept { return total_bytes_; }
    [[nodiscard]] uint64_t checksum() const noexcept { return checksum_; }

private:
    const uint8_t* pilots_ = nullptr;
    const uint8_t* meta_ = nullptr;
    Accessor slots_{};
    uint64_t num_items_ = 0;
    uint64_t num_slots_ = 0;
    uint64_t num_buckets_ = 0;
    uint64_t num_buckets_p1_ = 0;
    uint64_t num_buckets_p2_ = 0;
    uint64_t seed_ = 0;
    uint64_t total_bytes_ = 0;
    uint64_t checksum_ = 0;
    HashId hash_id_ = HashId::kRapidMix64;
};

/// Offline builder for EngineType::kPtrFph (supports direct/projected keys, Map/Set, AoS/SoA).
template <SlotInt SlotKey, ValidSlotVal SlotVal, bool UseSoA>
class PtrFphBuilder {
public:
    template <class ItemRange, class KProj>
    static StatusOr<std::string> Build(const ItemRange& items, const KProj& kproj,
                                       double target_lf, double lambda, uint64_t seed_base,
                                       HashId hash_id) {
        if (target_lf <= 0.0 || target_lf > 0.99 || lambda <= 0.1 ||
            !hash_id_supported_on_platform(hash_id)) {
            return Status::Error(StatusCode::kInvalidArgument, "invalid PtrFph build parameters");
        }

        const uint64_t n = static_cast<uint64_t>(items.size());
        uint64_t num_slots = 1;
        uint64_t num_buckets = 2;
        uint64_t num_buckets_p1 = 1;
        if (n > 0) {
            num_slots = std::max<uint64_t>(4, static_cast<uint64_t>(std::ceil(n / target_lf)));
            num_buckets = std::max<uint64_t>(2, static_cast<uint64_t>(std::ceil(n / lambda)));
            num_buckets_p1 = std::max<uint64_t>(
                1, std::min<uint64_t>(num_buckets - 1,
                                      static_cast<uint64_t>(std::llround(num_buckets * 0.30))));
        }
        const uint64_t num_buckets_p2 = num_buckets - num_buckets_p1;

        auto layout_res = compute_layout<SlotKey, SlotVal, EngineType::kPtrFph, UseSoA>(
            num_slots, num_buckets);
        if (!layout_res) {
            return layout_res.status();
        }
        const LayoutOffsets& off = layout_res.value();

        std::string blob(static_cast<size_t>(off.total_bytes), '\0');
        char* base = blob.data();
        auto* pilots = reinterpret_cast<uint8_t*>(base + off.meta_or_tags_off);
        auto* meta = reinterpret_cast<uint8_t*>(base + off.second_meta_off);
        MutableSlotAccessor<SlotKey, SlotVal, UseSoA> slots;
        slots.primary = base + off.primary_slots_off;
        if constexpr (UseSoA && !std::is_void_v<SlotVal>) {
            slots.secondary = base + off.secondary_vals_off;
        }

        auto write_header = [&](uint64_t chosen_seed) noexcept {
            TableHeader hdr{};
            std::memcpy(hdr.magic, kMagic, sizeof(kMagic));
            hdr.version = kFormatVersion;
            hdr.engine_type = static_cast<uint8_t>(EngineType::kPtrFph);
            hdr.hash_id = static_cast<uint8_t>(hash_id);
            hdr.key_size = sizeof(SlotKey);
            hdr.val_size = slot_val_size<SlotVal>();
            hdr.flags = static_cast<uint8_t>((UseSoA ? kFlagSoA : 0u) | kFlagLittleEndian);
            hdr.reserved0 = 0;
            hdr.num_items = n;
            hdr.num_slots = num_slots;
            hdr.num_buckets = num_buckets;
            hdr.num_buckets_p1 = num_buckets_p1;
            hdr.seed = chosen_seed;
            hdr.total_bytes = off.total_bytes;
            finalize_table_header(base, hdr);
        };

        if (n == 0) {
            write_header(seed_base);
            return blob;
        }

        struct ItemInfo {
            uint64_t item_idx;
            uint64_t h;
        };

        auto extract_key = [](const auto& item) noexcept -> const SlotKey& {
            if constexpr (std::is_void_v<SlotVal>) {
                return item;
            } else {
                return item.first;
            }
        };

        std::mt19937_64 rng(999u ^ seed_base);
        std::vector<uint32_t> bucket_counts(num_buckets, 0);
        std::vector<uint64_t> item_hashes(n, 0);
        std::vector<uint32_t> item_buckets(n, 0);
        std::vector<uint64_t> bucket_offsets(num_buckets + 1, 0);
        std::vector<ItemInfo> grouped(n);
        std::vector<int32_t> owner(num_slots, -1);
        std::vector<uint8_t> in_queue(num_buckets, 0);
        std::vector<uint64_t> recent_evict_epoch(num_buckets, 0);
        std::vector<size_t> cand_slots;
        cand_slots.reserve(64);

        for (uint64_t attempt = 0; attempt < 16; ++attempt) {
            const uint64_t seed = seed_base + attempt * 0x9e3779b97f4a7c15ull;
            std::fill(bucket_counts.begin(), bucket_counts.end(), 0u);
            for (uint64_t i = 0; i < n; ++i) {
                const auto q = kproj(extract_key(items[i]));
                const uint64_t h = hash_query_key_with_id<HashId::kAuto>(q, seed, hash_id);
                item_hashes[i] = h;
                const uint32_t b = static_cast<uint32_t>(
                    ptr_fph_bucket_of(h, num_buckets_p1, num_buckets_p2));
                item_buckets[i] = b;
                bucket_counts[b]++;
            }

            bucket_offsets[0] = 0;
            for (uint64_t b = 0; b < num_buckets; ++b) {
                bucket_offsets[b + 1] = bucket_offsets[b] + bucket_counts[b];
            }
            std::vector<uint64_t> cursor = bucket_offsets;
            for (uint64_t i = 0; i < n; ++i) {
                const uint32_t b = item_buckets[i];
                grouped[cursor[b]++] = ItemInfo{i, item_hashes[i]};
            }

            // Detect duplicate keys (they share the exact same hash within the same bucket).
            for (uint64_t b = 0; b < num_buckets; ++b) {
                const uint32_t sz = bucket_counts[b];
                if (sz <= 1) {
                    continue;
                }
                const ItemInfo* b_items = grouped.data() + bucket_offsets[b];
                for (uint32_t i = 0; i < sz; ++i) {
                    for (uint32_t j = i + 1; j < sz; ++j) {
                        if (b_items[i].h == b_items[j].h &&
                            kproj(extract_key(items[b_items[i].item_idx])) ==
                                kproj(extract_key(items[b_items[j].item_idx]))) {
                            return Status::Error(StatusCode::kDuplicateKey,
                                                 "duplicate key detected in PtrFph build");
                        }
                    }
                }
            }

            struct QItem {
                uint32_t sz;
                uint32_t neg_tie;
                uint32_t b;
                bool operator<(const QItem& o) const noexcept {
                    return (sz != o.sz) ? (sz < o.sz) : (neg_tie < o.neg_tie);
                }
            };
            std::priority_queue<QItem> pq;
            std::fill(in_queue.begin(), in_queue.end(), 0u);
            for (uint32_t b = 0; b < static_cast<uint32_t>(num_buckets); ++b) {
                if (bucket_counts[b] > 0) {
                    in_queue[b] = 1;
                    pq.push({bucket_counts[b], static_cast<uint32_t>(num_buckets - b), b});
                }
            }

            std::fill(owner.begin(), owner.end(), -1);
            std::fill(recent_evict_epoch.begin(), recent_evict_epoch.end(), 0ull);
            std::memset(pilots, 0, num_buckets);

            uint64_t evict_count = 0;
            const uint64_t max_evicts = 25ull * num_buckets + 2000ull;
            uint64_t epoch = 1;
            bool failed = false;

            while (!pq.empty()) {
                const auto [sz, _, b] = pq.top();
                pq.pop();
                if (!in_queue[b]) {
                    continue;
                }
                in_queue[b] = 0;
                const ItemInfo* b_items = grouped.data() + bucket_offsets[b];
                uint8_t chosen_pilot = 0;
                uint8_t best_pilot = 0;
                bool found_free = false;
                uint32_t best_score = std::numeric_limits<uint32_t>::max();
                const size_t start_p = static_cast<size_t>(rng() & 255u);

                for (size_t off_p = 0; off_p < 256; ++off_p) {
                    const uint8_t p = static_cast<uint8_t>((start_p + off_p) & 255u);
                    const uint64_t ph = kPilotHash[p];
                    cand_slots.resize(sz);
                    bool self_collide = false;
                    uint32_t score = 0;
                    for (uint32_t i = 0; i < sz; ++i) {
                        const size_t s = static_cast<size_t>(fastrange64(b_items[i].h ^ ph, num_slots));
                        cand_slots[i] = s;
                        for (uint32_t j = 0; j < i; ++j) {
                            if (cand_slots[j] == s) {
                                self_collide = true;
                                break;
                            }
                        }
                        if (self_collide) {
                            break;
                        }
                        const int32_t own = owner[s];
                        if (own != -1) {
                            const uint32_t osz = bucket_counts[own];
                            score += osz * osz;
                            if (recent_evict_epoch[own] + 4 >= epoch) {
                                score += 10000u;
                            }
                        }
                    }
                    if (self_collide) {
                        continue;
                    }
                    if (score == 0) {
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
                    if (best_score == std::numeric_limits<uint32_t>::max() || evict_count >= max_evicts) {
                        failed = true;
                        break;
                    }
                    chosen_pilot = best_pilot;
                    const uint64_t ph = kPilotHash[chosen_pilot];
                    for (uint32_t i = 0; i < sz; ++i) {
                        const size_t s = static_cast<size_t>(fastrange64(b_items[i].h ^ ph, num_slots));
                        const int32_t own = owner[s];
                        if (own != -1 && !in_queue[own]) {
                            ++evict_count;
                            const uint32_t ob = static_cast<uint32_t>(own);
                            const uint64_t oph = kPilotHash[pilots[ob]];
                            const ItemInfo* o_items = grouped.data() + bucket_offsets[ob];
                            for (uint32_t j = 0; j < bucket_counts[ob]; ++j) {
                                owner[static_cast<size_t>(fastrange64(o_items[j].h ^ oph, num_slots))] = -1;
                            }
                            in_queue[ob] = 1;
                            recent_evict_epoch[ob] = epoch;
                            pq.push({bucket_counts[ob], static_cast<uint32_t>(rng()), ob});
                        }
                    }
                }

                pilots[b] = chosen_pilot;
                const uint64_t ph = kPilotHash[chosen_pilot];
                for (uint32_t i = 0; i < sz; ++i) {
                    owner[static_cast<size_t>(fastrange64(b_items[i].h ^ ph, num_slots))] =
                        static_cast<int32_t>(b);
                }
                ++epoch;
            }

            if (!failed) {
                std::memset(meta, 0, num_slots);
                for (uint64_t b = 0; b < num_buckets; ++b) {
                    const uint64_t ph = kPilotHash[pilots[b]];
                    const ItemInfo* b_items = grouped.data() + bucket_offsets[b];
                    for (uint32_t i = 0; i < bucket_counts[b]; ++i) {
                        const size_t s = static_cast<size_t>(fastrange64(b_items[i].h ^ ph, num_slots));
                        const auto& item = items[b_items[i].item_idx];
                        meta[s] = tag8(b_items[i].h);
                        if constexpr (std::is_void_v<SlotVal>) {
                            slots.write_key(s, item);
                        } else {
                            slots.write_entry(s, item.first, item.second);
                        }
                    }
                }
                write_header(seed);
                return blob;
            }
        }

        return Status::Error(StatusCode::kBuildFailed, "PtrFph failed to converge after 16 seeds");
    }
};

}  // namespace detail
}  // namespace immht

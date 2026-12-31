#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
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

[[nodiscard]] inline uint64_t swar_match(uint64_t word, uint8_t t) noexcept {
    const uint64_t diff = word ^ (0x0101010101010101ull * t);
    return (diff - 0x0101010101010101ull) & ~diff & 0x8080808080808080ull;
}

[[nodiscard]] inline std::tuple<size_t, size_t, uint8_t> cuckoo_locate(uint64_t h,
                                                                      uint64_t num_buckets,
                                                                      uint64_t seed) noexcept {
    const size_t b1 = static_cast<size_t>(fastrange64(h, num_buckets));
    const uint64_t h2 = rapid_mix(h, seed ^ 0x9e3779b97f4a7c15ull);
    size_t b2 = static_cast<size_t>(fastrange64(h2, num_buckets));
    if (b2 == b1) {
        b2 = (b1 + 1 < num_buckets) ? (b1 + 1) : 0;
    }
    return {b1, b2, tag8(h)};
}

/// Zero-copy read-only view for TableKind::kCuckoo (2-choice 8-slot buckets, SWAR Meta8).
template <SlotKeyType SlotKey, SlotValueType Value, bool UseSoA>
class CuckooView {
public:
    static constexpr size_t kBucketCap = 8;
    using Accessor = ConstSlotAccessor<SlotKey, Value, UseSoA>;

    static StatusOr<CuckooView> Attach(std::string_view table) noexcept {
        auto validated_res =
            validate_table<SlotKey, Value, TableKind::kCuckoo, UseSoA>(table);
        if (!validated_res) {
            return validated_res.status();
        }
        const auto& [hdr, off] = validated_res.value();

        CuckooView view;
        view.num_items_ = hdr.num_items;
        view.num_slots_ = hdr.num_slots;
        view.num_buckets_ = hdr.num_buckets;
        view.seed_ = hdr.seed;
        view.total_bytes_ = hdr.total_bytes;
        view.checksum_ = hdr.checksum;
        view.hash_func_ = static_cast<HashFunc>(hdr.hash_func);

        const char* base = table.data();
        view.tags_ = reinterpret_cast<const uint64_t*>(base + off.meta_or_tags_off);
        view.slots_.primary = base + off.primary_slots_off;
        if constexpr (UseSoA && !std::is_void_v<Value>) {
            view.slots_.secondary = base + off.secondary_vals_off;
        }
        return view;
    }

    template <class Key, class KeyOfFn = std::identity>
    [[nodiscard]] inline auto find(const Key& key, const KeyOfFn& key_of = {}) const noexcept {
        const uint64_t h = hash_key(key, seed_, hash_func_);
        const auto [b1, b2, t] = cuckoo_locate(h, num_buckets_, seed_);

        uint64_t m1 = swar_match(tags_[b1], t);
        while (m1) {
            const size_t idx = b1 * kBucketCap + static_cast<size_t>(std::countr_zero(m1) >> 3);
            if (key_of(slots_.key_at(idx)) == key) {
                if constexpr (std::is_void_v<Value>) {
                    return true;
                } else {
                    return slots_.val_ptr_at(idx);
                }
            }
            m1 &= (m1 - 1);
        }

        uint64_t m2 = swar_match(tags_[b2], t);
        while (m2) {
            const size_t idx = b2 * kBucketCap + static_cast<size_t>(std::countr_zero(m2) >> 3);
            if (key_of(slots_.key_at(idx)) == key) {
                if constexpr (std::is_void_v<Value>) {
                    return true;
                } else {
                    return slots_.val_ptr_at(idx);
                }
            }
            m2 &= (m2 - 1);
        }

        if constexpr (std::is_void_v<Value>) {
            return false;
        } else {
            return static_cast<const Value*>(nullptr);
        }
    }

    template <size_t Lookahead = 16, class Key, class KeyOfFn, class Callback>
    inline void find_batch(std::span<const Key> keys, const KeyOfFn& key_of,
                           Callback&& cb) const noexcept {
        static_assert(Lookahead >= 2 && Lookahead <= 64, "Lookahead must be in [2, 64]");
        const size_t n = keys.size();
        if (n == 0) {
            return;
        }

        struct Pending {
            size_t b1 = 0;
            size_t b2 = 0;
            uint8_t t = 0;
        };
        std::array<Pending, Lookahead> ring{};

        auto prefetch_bucket = [&](size_t b) noexcept {
            __builtin_prefetch(&tags_[b], 0, 1);
            if constexpr (UseSoA) {
                const auto* keys_arr = static_cast<const SlotKey*>(slots_.primary);
                __builtin_prefetch(&keys_arr[b * kBucketCap], 0, 1);
            } else {
                const auto* entries = static_cast<const typename Accessor::AoSEntry*>(slots_.primary);
                __builtin_prefetch(&entries[b * kBucketCap], 0, 1);
            }
        };

        for (size_t step = 0; step < n + Lookahead; ++step) {
            if (step >= Lookahead) {
                const size_t idx_q = step - Lookahead;
                const auto& p = ring[idx_q % Lookahead];
                const auto& q = keys[idx_q];
                bool matched = false;
                size_t found_slot = 0;

                uint64_t m1 = swar_match(tags_[p.b1], p.t);
                while (m1) {
                    const size_t s = p.b1 * kBucketCap + static_cast<size_t>(std::countr_zero(m1) >> 3);
                    if (key_of(slots_.key_at(s)) == q) {
                        matched = true;
                        found_slot = s;
                        break;
                    }
                    m1 &= (m1 - 1);
                }
                if (!matched) {
                    uint64_t m2 = swar_match(tags_[p.b2], p.t);
                    while (m2) {
                        const size_t s =
                            p.b2 * kBucketCap + static_cast<size_t>(std::countr_zero(m2) >> 3);
                        if (key_of(slots_.key_at(s)) == q) {
                            matched = true;
                            found_slot = s;
                            break;
                        }
                        m2 &= (m2 - 1);
                    }
                }
                if constexpr (std::is_void_v<Value>) {
                    cb(idx_q, matched);
                } else {
                    cb(idx_q, matched ? slots_.val_ptr_at(found_slot) : nullptr);
                }
            }
            if (step < n) {
                const uint64_t h = hash_key(keys[step], seed_, hash_func_);
                const auto [b1, b2, t] = cuckoo_locate(h, num_buckets_, seed_);
                ring[step % Lookahead] = Pending{b1, b2, t};
                prefetch_bucket(b1);
                prefetch_bucket(b2);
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
    [[nodiscard]] HashFunc hash_func() const noexcept { return hash_func_; }
    [[nodiscard]] uint64_t total_bytes() const noexcept { return total_bytes_; }
    [[nodiscard]] uint64_t checksum() const noexcept { return checksum_; }

private:
    const uint64_t* tags_ = nullptr;
    Accessor slots_{};
    uint64_t num_items_ = 0;
    uint64_t num_slots_ = 0;
    uint64_t num_buckets_ = 0;
    uint64_t seed_ = 0;
    uint64_t total_bytes_ = 0;
    uint64_t checksum_ = 0;
    HashFunc hash_func_ = HashFunc::kRapidMix64;
};

/// Offline builder for TableKind::kCuckoo.
template <SlotKeyType SlotKey, SlotValueType Value, bool UseSoA>
class CuckooBuilder {
public:
    static constexpr size_t kBucketCap = 8;

    template <class ItemRange, class KeyOfFn>
    static StatusOr<std::string> Build(const ItemRange& items, const KeyOfFn& key_of,
                                       double target_lf, uint64_t seed_base, HashFunc hash_func) {
        if (!std::isfinite(target_lf) || target_lf <= 0.0 || target_lf > 0.99 ||
            !is_supported(hash_func)) {
            return Status::Error(StatusCode::kInvalidArgument, "invalid Cuckoo build parameters");
        }

        const uint64_t n = static_cast<uint64_t>(items.size());
        uint64_t num_buckets = 2;
        if (n > 0) {
            const uint64_t min_slots =
                std::max<uint64_t>(16, static_cast<uint64_t>(std::ceil(n / target_lf)));
            num_buckets = std::max<uint64_t>(2, (min_slots + kBucketCap - 1) / kBucketCap);
        }
        const uint64_t num_slots = num_buckets * kBucketCap;

        auto layout_res =
            compute_layout<SlotKey, Value, TableKind::kCuckoo, UseSoA>(num_slots, num_buckets);
        if (!layout_res) {
            return layout_res.status();
        }
        const LayoutOffsets& off = layout_res.value();

        std::string table(static_cast<size_t>(off.total_bytes), '\0');
        char* base = table.data();
        auto* tags = reinterpret_cast<uint64_t*>(base + off.meta_or_tags_off);
        MutableSlotAccessor<SlotKey, Value, UseSoA> mslots;
        mslots.primary = base + off.primary_slots_off;
        if constexpr (UseSoA && !std::is_void_v<Value>) {
            mslots.secondary = base + off.secondary_vals_off;
        }
        ConstSlotAccessor<SlotKey, Value, UseSoA> cslots;
        cslots.primary = mslots.primary;
        cslots.secondary = mslots.secondary;

        auto write_header = [&](uint64_t chosen_seed) noexcept {
            TableHeader hdr{};
            std::memcpy(hdr.magic, kMagic, sizeof(kMagic));
            hdr.version = kFormatVersion;
            hdr.table_kind = static_cast<uint8_t>(TableKind::kCuckoo);
            hdr.hash_func = static_cast<uint8_t>(hash_func);
            hdr.key_size = sizeof(SlotKey);
            hdr.val_size = slot_value_size<Value>();
            hdr.flags = static_cast<uint8_t>((UseSoA ? kFlagSoA : 0u) | kFlagLittleEndian);
            hdr.reserved0 = 0;
            hdr.num_items = n;
            hdr.num_slots = num_slots;
            hdr.num_buckets = num_buckets;
            hdr.num_buckets_p1 = 0;
            hdr.seed = chosen_seed;
            hdr.total_bytes = off.total_bytes;
            finalize_table_header(base, hdr);
        };

        if (n == 0) {
            write_header(seed_base);
            return table;
        }

        auto get_tag = [&](size_t b, size_t j) noexcept -> uint8_t {
            return static_cast<uint8_t>((tags[b] >> (j * 8)) & 0xFFu);
        };
        auto set_tag = [&](size_t b, size_t j, uint8_t t) noexcept {
            tags[b] = (tags[b] & ~(0xFFull << (j * 8))) | (static_cast<uint64_t>(t) << (j * 8));
        };
        auto check_dup_in_bucket = [&](size_t b, uint64_t h, uint8_t t, const auto& q) noexcept {
            uint64_t m = swar_match(tags[b], t);
            while (m) {
                const size_t idx = b * kBucketCap + static_cast<size_t>(std::countr_zero(m) >> 3);
                if (key_of(cslots.key_at(idx)) == q) {
                    return true;
                }
                m &= (m - 1);
            }
            (void)h;
            return false;
        };

        std::mt19937_64 rng(888u ^ seed_base);
        std::vector<uint64_t> slot_hashes(num_slots, 0);
        using ValStorage = typename SlotStorage<SlotKey, Value, UseSoA>::ValStorage;

        for (uint64_t attempt = 0; attempt < 32; ++attempt) {
            const uint64_t seed = seed_base + attempt * 0x517cc1b727220a95ull;
            std::memset(tags, 0, num_buckets * sizeof(uint64_t));
            bool failed = false;

            for (uint64_t i = 0; i < n; ++i) {
                SlotKey k{};
                ValStorage v{};
                if constexpr (std::is_void_v<Value>) {
                    k = items[i];
                } else {
                    k = items[i].first;
                    v = items[i].second;
                }

                const auto q = key_of(k);
                uint64_t cur_h = hash_key(q, seed, hash_func);
                auto [b1, b2, t] = cuckoo_locate(cur_h, num_buckets, seed);

                if (check_dup_in_bucket(b1, cur_h, t, q) || check_dup_in_bucket(b2, cur_h, t, q)) {
                    return Status::Error(StatusCode::kDuplicateKey,
                                         "duplicate key detected in Cuckoo build");
                }

                bool placed = false;
                for (size_t j = 0; j < kBucketCap; ++j) {
                    if (get_tag(b1, j) == 0) {
                        const size_t s = b1 * kBucketCap + j;
                        set_tag(b1, j, t);
                        slot_hashes[s] = cur_h;
                        if constexpr (std::is_void_v<Value>) {
                            mslots.write_key(s, k);
                        } else {
                            mslots.write_entry(s, k, v);
                        }
                        placed = true;
                        break;
                    }
                }
                if (placed) {
                    continue;
                }
                for (size_t j = 0; j < kBucketCap; ++j) {
                    if (get_tag(b2, j) == 0) {
                        const size_t s = b2 * kBucketCap + j;
                        set_tag(b2, j, t);
                        slot_hashes[s] = cur_h;
                        if constexpr (std::is_void_v<Value>) {
                            mslots.write_key(s, k);
                        } else {
                            mslots.write_entry(s, k, v);
                        }
                        placed = true;
                        break;
                    }
                }
                if (placed) {
                    continue;
                }

                size_t cur_b = (rng() & 1u) ? b1 : b2;
                for (int step = 0; step < 1500; ++step) {
                    const size_t slot = static_cast<size_t>(rng() % kBucketCap);
                    const size_t s = cur_b * kBucketCap + slot;

                    set_tag(cur_b, slot, t);
                    std::swap(cur_h, slot_hashes[s]);

                    SlotKey kicked_k = cslots.key_at(s);
                    if constexpr (std::is_void_v<Value>) {
                        mslots.write_key(s, k);
                    } else {
                        ValStorage kicked_v = *cslots.val_ptr_at(s);
                        mslots.write_entry(s, k, v);
                        v = kicked_v;
                    }
                    k = kicked_k;

                    const auto [nb1, nb2, nt] = cuckoo_locate(cur_h, num_buckets, seed);
                    t = nt;
                    const size_t next_b = (cur_b == nb1) ? nb2 : nb1;
                    for (size_t j = 0; j < kBucketCap; ++j) {
                        if (get_tag(next_b, j) == 0) {
                            const size_t ns = next_b * kBucketCap + j;
                            set_tag(next_b, j, t);
                            slot_hashes[ns] = cur_h;
                            if constexpr (std::is_void_v<Value>) {
                                mslots.write_key(ns, k);
                            } else {
                                mslots.write_entry(ns, k, v);
                            }
                            placed = true;
                            break;
                        }
                    }
                    if (placed) {
                        break;
                    }
                    cur_b = next_b;
                }
                if (!placed) {
                    failed = true;
                    break;
                }
            }

            if (!failed) {
                write_header(seed);
                return table;
            }
        }

        return Status::Error(StatusCode::kBuildFailed, "Cuckoo failed to converge after 32 seeds");
    }
};

}  // namespace detail
}  // namespace immht

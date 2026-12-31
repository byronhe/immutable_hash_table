#pragma once

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include "immht/cuckoo_tag8.hpp"
#include "immht/format.hpp"
#include "immht/hash.hpp"
#include "immht/ptr_fph.hpp"
#include "immht/status.hpp"

namespace immht {

/// Packed 64-bit SlotKey encoding a 48-bit Arena offset and 16-bit byte length.
struct PackedStringRef {
    static constexpr uint64_t pack(uint64_t offset, uint16_t len) noexcept {
        return (offset << 16) | static_cast<uint64_t>(len);
    }
    static constexpr uint64_t offset(uint64_t slot_key) noexcept { return slot_key >> 16; }
    static constexpr uint16_t length(uint64_t slot_key) noexcept {
        return static_cast<uint16_t>(slot_key & 0xFFFFu);
    }
};

/// Callable mapping a SlotKey to its logical Key (std::identity for direct integer keys).
template <class Fn, class SlotKey>
concept KeyOf = requires(const Fn& fn, SlotKey slot_key) {
    { fn(slot_key) };
};

/// Optional builder configuration; target_load_factor == 0 uses each TableKind default (0.96 / 0.95).
struct BuildOptions {
    double target_load_factor = 0.0;
    double ptr_fph_lambda = 2.6;
    uint64_t seed_base = 0;
    std::optional<HashFunc> hash_func = std::nullopt;
};

namespace detail {

template <SlotKeyType SlotKey, SlotValueType Value, TableKind Kind, bool UseSoA>
struct TableTraits;

template <SlotKeyType SlotKey, SlotValueType Value, bool UseSoA>
struct TableTraits<SlotKey, Value, TableKind::kPtrFph, UseSoA> {
    using View = PtrFphView<SlotKey, Value, UseSoA>;
    using Builder = PtrFphBuilder<SlotKey, Value, UseSoA>;
};

template <SlotKeyType SlotKey, SlotValueType Value, bool UseSoA>
struct TableTraits<SlotKey, Value, TableKind::kCuckoo, UseSoA> {
    using View = CuckooView<SlotKey, Value, UseSoA>;
    using Builder = CuckooBuilder<SlotKey, Value, UseSoA>;
};

template <class KeyT>
[[nodiscard]] inline StatusOr<HashFunc> resolve_build_hash_func(
    std::optional<HashFunc> requested) noexcept {
    if constexpr (ByteSlice<KeyT>) {
        if (!requested.has_value()) {
            return default_string_hash_func();
        }
        const HashFunc func = *requested;
        if (func == HashFunc::kRapidMix64 || !is_supported(func)) {
            return Status::Error(StatusCode::kInvalidArgument,
                                 "requested HashFunc not valid for byte-slice keys on this platform");
        }
        return func;
    } else {
        if (!requested.has_value() || *requested == HashFunc::kRapidMix64) {
            return HashFunc::kRapidMix64;
        }
        return Status::Error(StatusCode::kInvalidArgument,
                             "integer SlotKey requires std::nullopt or HashFunc::kRapidMix64");
    }
}

}  // namespace detail

/// Zero-copy read-only view over an attached static Table.
template <SlotKeyType SlotKey, SlotValueType Value = void, TableKind Kind = TableKind::kPtrFph,
          Layout TableLayout = Layout::kAuto>
class ImmutableMapView {
public:
    static constexpr bool kUseSoA = detail::resolve_use_soa<SlotKey, Value, TableLayout>();
    using ImplView = typename detail::TableTraits<SlotKey, Value, Kind, kUseSoA>::View;

    /// Validates headers, alignment, bounds, and full-table checksum, attaching zero-copy to table bytes.
    [[nodiscard]] static StatusOr<ImmutableMapView> Attach(std::string_view table) noexcept {
        auto res = ImplView::Attach(table);
        if (!res) {
            return res.status();
        }
        return ImmutableMapView(res.value());
    }

    /// Direct integer SlotKey lookup (Key == SlotKey).
    [[nodiscard]] inline auto find(SlotKey key) const noexcept {
        return impl_.find(key);
    }

    /// External Key lookup using KeyOf callable (SlotKey -> Key).
    template <class Key, KeyOf<SlotKey> KeyOfFn>
    [[nodiscard]] inline auto find(const Key& key, const KeyOfFn& key_of) const noexcept {
        return impl_.find(key, key_of);
    }

    /// Software-pipelined batch lookup for external Keys via KeyOf.
    template <size_t Lookahead = 16, class Key, KeyOf<SlotKey> KeyOfFn, class Callback>
    inline void find_batch(std::span<const Key> keys, const KeyOfFn& key_of,
                           Callback&& cb) const noexcept {
        impl_.template find_batch<Lookahead>(keys, key_of, std::forward<Callback>(cb));
    }

    /// Software-pipelined batch lookup for direct integer SlotKeys.
    template <size_t Lookahead = 16, class Callback>
    inline void find_batch(std::span<const SlotKey> keys, Callback&& cb) const noexcept {
        impl_.template find_batch<Lookahead>(keys, std::identity{}, std::forward<Callback>(cb));
    }

    [[nodiscard]] uint64_t size() const noexcept { return impl_.size(); }
    [[nodiscard]] uint64_t slot_count() const noexcept { return impl_.slot_count(); }
    [[nodiscard]] uint64_t bucket_count() const noexcept { return impl_.bucket_count(); }
    [[nodiscard]] double load_factor() const noexcept { return impl_.load_factor(); }
    [[nodiscard]] uint64_t seed() const noexcept { return impl_.seed(); }
    [[nodiscard]] HashFunc hash_func() const noexcept { return impl_.hash_func(); }
    [[nodiscard]] uint64_t total_bytes() const noexcept { return impl_.total_bytes(); }
    [[nodiscard]] uint64_t checksum() const noexcept { return impl_.checksum(); }
    [[nodiscard]] constexpr TableKind table_kind() const noexcept { return Kind; }
    [[nodiscard]] constexpr bool is_soa() const noexcept { return kUseSoA; }

private:
    explicit ImmutableMapView(ImplView impl) noexcept : impl_(impl) {}
    ImplView impl_;
};

/// Read-only Set view alias (Value = void, SoA layout).
template <SlotKeyType SlotKey, TableKind Kind = TableKind::kPtrFph>
using ImmutableSetView = ImmutableMapView<SlotKey, void, Kind, Layout::kSoA>;

/// Offline builder producing serialized std::string Tables for ImmutableMapView / ImmutableSetView.
template <SlotKeyType SlotKey, SlotValueType Value = void, TableKind Kind = TableKind::kPtrFph,
          Layout TableLayout = Layout::kAuto>
class ImmutableMapBuilder {
public:
    static constexpr bool kUseSoA = detail::resolve_use_soa<SlotKey, Value, TableLayout>();
    using ImplBuilder = typename detail::TableTraits<SlotKey, Value, Kind, kUseSoA>::Builder;

    /// Builds a direct integer Map Table.
    [[nodiscard]] static StatusOr<std::string> Build(
        std::span<const std::pair<SlotKey, Value>> items, const BuildOptions& opts = {})
        requires(!std::is_void_v<Value>) {
        return Build(items, std::identity{}, opts);
    }

    /// Builds an Arena-backed Map Table using KeyOf (SlotKey -> Key).
    template <KeyOf<SlotKey> KeyOfFn>
    [[nodiscard]] static StatusOr<std::string> Build(
        std::span<const std::pair<SlotKey, Value>> items, const KeyOfFn& key_of,
        const BuildOptions& opts = {})
        requires(!std::is_void_v<Value>) {
        using KeyT = std::invoke_result_t<const KeyOfFn&, SlotKey>;
        auto hf = detail::resolve_build_hash_func<KeyT>(opts.hash_func);
        if (!hf) {
            return hf.status();
        }
        return build_impl(items, key_of, opts, hf.value());
    }

    /// Builds a direct integer Set Table (Value = void).
    [[nodiscard]] static StatusOr<std::string> Build(std::span<const SlotKey> keys,
                                                     const BuildOptions& opts = {})
        requires(std::is_void_v<Value>) {
        return Build(keys, std::identity{}, opts);
    }

    /// Builds an Arena-backed Set Table (Value = void) using KeyOf (SlotKey -> Key).
    template <KeyOf<SlotKey> KeyOfFn>
    [[nodiscard]] static StatusOr<std::string> Build(std::span<const SlotKey> keys,
                                                     const KeyOfFn& key_of,
                                                     const BuildOptions& opts = {})
        requires(std::is_void_v<Value>) {
        using KeyT = std::invoke_result_t<const KeyOfFn&, SlotKey>;
        auto hf = detail::resolve_build_hash_func<KeyT>(opts.hash_func);
        if (!hf) {
            return hf.status();
        }
        return build_impl(keys, key_of, opts, hf.value());
    }

private:
    template <class ItemRange, class KeyOfFn>
    static StatusOr<std::string> build_impl(const ItemRange& items, const KeyOfFn& key_of,
                                            const BuildOptions& opts, HashFunc hash_func) {
        if constexpr (Kind == TableKind::kPtrFph) {
            const double lf =
                (opts.target_load_factor > 0.0) ? opts.target_load_factor : 0.96;
            return ImplBuilder::Build(items, key_of, lf, opts.ptr_fph_lambda, opts.seed_base,
                                      hash_func);
        } else {
            const double lf =
                (opts.target_load_factor > 0.0) ? opts.target_load_factor : 0.95;
            return ImplBuilder::Build(items, key_of, lf, opts.seed_base, hash_func);
        }
    }
};

/// Offline Set builder alias (Value = void, SoA layout).
template <SlotKeyType SlotKey, TableKind Kind = TableKind::kPtrFph>
using ImmutableSetBuilder = ImmutableMapBuilder<SlotKey, void, Kind, Layout::kSoA>;

}  // namespace immht

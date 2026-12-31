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

/// Packed 64-bit KeyHandle encoding a 48-bit Arena offset and 16-bit byte length.
struct PackedStringRef {
    static constexpr uint64_t pack(uint64_t offset, uint16_t len) noexcept {
        return (offset << 16) | static_cast<uint64_t>(len);
    }
    static constexpr uint64_t offset(uint64_t handle) noexcept { return handle >> 16; }
    static constexpr uint16_t length(uint64_t handle) noexcept {
        return static_cast<uint16_t>(handle & 0xFFFFu);
    }
};

/// Constraint for key projectors (lambdas or std::function) mapping SlotKey -> QueryKey.
template <class Fn, class SlotKey>
concept KeyProjector = requires(const Fn& fn, SlotKey handle) {
    { fn(handle) };
};

/// Constraint for optional value projectors mapping const SlotVal& -> UserVal.
template <class Fn, class SlotVal>
concept ValueProjector =
    (!std::is_void_v<SlotVal>) && requires(const Fn& fn, const SlotVal& v) {
        { fn(v) };
    };

/// Optional builder configuration; target_load_factor == 0 uses each engine's default (0.96 / 0.95).
struct BuildOptions {
    double target_load_factor = 0.0;
    double ptr_fph_lambda = 2.6;
    uint64_t seed_base = 0;
    HashId hash_id = HashId::kAuto;
};

namespace detail {

template <SlotInt SlotKey, ValidSlotVal SlotVal, EngineType Engine, bool UseSoA,
          HashId CompileTimeHash = HashId::kAuto>
struct EngineTraits;

template <SlotInt SlotKey, ValidSlotVal SlotVal, bool UseSoA, HashId CompileTimeHash>
struct EngineTraits<SlotKey, SlotVal, EngineType::kPtrFph, UseSoA, CompileTimeHash> {
    using View = PtrFphView<SlotKey, SlotVal, UseSoA, CompileTimeHash>;
    using Builder = PtrFphBuilder<SlotKey, SlotVal, UseSoA>;
};

template <SlotInt SlotKey, ValidSlotVal SlotVal, bool UseSoA, HashId CompileTimeHash>
struct EngineTraits<SlotKey, SlotVal, EngineType::kCuckooTag8, UseSoA, CompileTimeHash> {
    using View = CuckooTag8View<SlotKey, SlotVal, UseSoA, CompileTimeHash>;
    using Builder = CuckooTag8Builder<SlotKey, SlotVal, UseSoA>;
};

template <class ProjectedT>
[[nodiscard]] inline StatusOr<HashId> resolve_build_hash_id(HashId requested) noexcept {
    if constexpr (ByteSliceKey<ProjectedT>) {
        if (requested == HashId::kAuto) {
            return default_string_hash_id();
        }
        if (requested == HashId::kRapidMix64 || !hash_id_supported_on_platform(requested)) {
            return Status::Error(StatusCode::kInvalidArgument,
                                 "requested HashId not valid for byte-slice keys on this platform");
        }
        return requested;
    } else {
        if (requested == HashId::kAuto || requested == HashId::kRapidMix64) {
            return HashId::kRapidMix64;
        }
        return Status::Error(StatusCode::kInvalidArgument,
                             "integer SlotKey requires HashId::kAuto or HashId::kRapidMix64");
    }
}

}  // namespace detail

/// Zero-copy read-only view over an attached static hash table blob.
template <SlotInt SlotKey, ValidSlotVal SlotVal = void, EngineType Engine = EngineType::kPtrFph,
          LayoutMode Layout = LayoutMode::kAuto, HashId CompileTimeHash = HashId::kAuto>
class ImmutableMapView {
public:
    static constexpr bool kUseSoA = resolve_use_soa<SlotKey, SlotVal, Layout>();
    using ImplView =
        typename detail::EngineTraits<SlotKey, SlotVal, Engine, kUseSoA, CompileTimeHash>::View;

    /// Validates headers/alignment/bounds and full-table checksum, attaching zero-copy to user bytes.
    [[nodiscard]] static StatusOr<ImmutableMapView> Attach(
        std::string_view table_bytes) noexcept {
        auto res = ImplView::Attach(table_bytes);
        if (!res) {
            return res.status();
        }
        return ImmutableMapView(res.value());
    }

    /// Direct integer key lookup: returns const SlotVal* (or bool when SlotVal is void).
    [[nodiscard]] inline auto find(SlotKey key) const noexcept {
        return impl_.find_direct(key);
    }

    /// Projected QueryKey lookup using lambda/std::function key projector and optional value projector.
    template <class QueryKey, KeyProjector<SlotKey> KProj, class ValProj = std::identity>
    [[nodiscard]] inline auto find(const QueryKey& query, const KProj& kproj,
                                   const ValProj& vproj = {}) const noexcept {
        if constexpr (std::is_void_v<SlotVal>) {
            static_assert(std::same_as<std::remove_cvref_t<ValProj>, std::identity>,
                          "Set view (SlotVal = void) does not support a ValueProjector");
            return impl_.find_projected(query, kproj);
        } else if constexpr (std::same_as<std::remove_cvref_t<ValProj>, std::identity>) {
            return impl_.find_projected(query, kproj);
        } else {
            static_assert(ValueProjector<ValProj, SlotVal>,
                          "ValProj must accept const SlotVal&");
            using ResultT = std::invoke_result_t<const ValProj&, const SlotVal&>;
            const SlotVal* ptr = impl_.find_projected(query, kproj);
            if (!ptr) {
                return std::optional<ResultT>(std::nullopt);
            }
            return std::optional<ResultT>(std::invoke(vproj, *ptr));
        }
    }

    /// Software-pipelined batch lookup for projected QueryKeys.
    template <size_t Lookahead = 16, class QueryKey, KeyProjector<SlotKey> KProj, class Callback>
    inline void find_batch(std::span<const QueryKey> queries, const KProj& kproj,
                           Callback&& cb) const noexcept {
        impl_.template find_batch_clean<Lookahead>(queries, kproj, std::forward<Callback>(cb));
    }

    /// Software-pipelined batch lookup for direct integer SlotKeys.
    template <size_t Lookahead = 16, class Callback>
    inline void find_batch(std::span<const SlotKey> keys, Callback&& cb) const noexcept {
        impl_.template find_batch_clean<Lookahead>(keys, std::identity{},
                                                   std::forward<Callback>(cb));
    }

    [[nodiscard]] uint64_t size() const noexcept { return impl_.size(); }
    [[nodiscard]] uint64_t slot_count() const noexcept { return impl_.slot_count(); }
    [[nodiscard]] uint64_t bucket_count() const noexcept { return impl_.bucket_count(); }
    [[nodiscard]] double load_factor() const noexcept { return impl_.load_factor(); }
    [[nodiscard]] uint64_t seed() const noexcept { return impl_.seed(); }
    [[nodiscard]] HashId hash_id() const noexcept { return impl_.hash_id(); }
    [[nodiscard]] uint64_t total_bytes() const noexcept { return impl_.total_bytes(); }
    [[nodiscard]] uint64_t checksum() const noexcept { return impl_.checksum(); }
    [[nodiscard]] constexpr EngineType engine_type() const noexcept { return Engine; }
    [[nodiscard]] constexpr bool is_soa() const noexcept { return kUseSoA; }

private:
    explicit ImmutableMapView(ImplView impl) noexcept : impl_(impl) {}
    ImplView impl_;
};

/// Read-only Set view alias (SlotVal = void, SoA layout).
template <SlotInt SlotKey, EngineType Engine = EngineType::kPtrFph,
          HashId CompileTimeHash = HashId::kAuto>
using ImmutableSetView = ImmutableMapView<SlotKey, void, Engine, LayoutMode::kSoA, CompileTimeHash>;

/// Offline builder producing serialized std::string blobs for ImmutableMapView / ImmutableSetView.
template <SlotInt SlotKey, ValidSlotVal SlotVal = void, EngineType Engine = EngineType::kPtrFph,
          LayoutMode Layout = LayoutMode::kAuto>
class ImmutableMapBuilder {
public:
    static constexpr bool kUseSoA = resolve_use_soa<SlotKey, SlotVal, Layout>();
    using ImplBuilder = typename detail::EngineTraits<SlotKey, SlotVal, Engine, kUseSoA>::Builder;

    /// Builds a direct integer Map blob.
    [[nodiscard]] static StatusOr<std::string> Build(
        std::span<const std::pair<SlotKey, SlotVal>> items, BuildOptions opts = {})
        requires(!std::is_void_v<SlotVal>) {
        return Build(items, std::identity{}, opts);
    }

    /// Builds a projected Map blob (for external string/struct Arena keys).
    template <KeyProjector<SlotKey> KProj>
    [[nodiscard]] static StatusOr<std::string> Build(
        std::span<const std::pair<SlotKey, SlotVal>> items, const KProj& kproj,
        BuildOptions opts = {})
        requires(!std::is_void_v<SlotVal>) {
        using ProjectedT = std::invoke_result_t<const KProj&, SlotKey>;
        auto hid = detail::resolve_build_hash_id<ProjectedT>(opts.hash_id);
        if (!hid) {
            return hid.status();
        }
        return build_impl(items, kproj, opts, hid.value());
    }

    /// Builds a direct integer Set blob (SlotVal = void).
    [[nodiscard]] static StatusOr<std::string> Build(std::span<const SlotKey> keys,
                                                     BuildOptions opts = {})
        requires(std::is_void_v<SlotVal>) {
        return Build(keys, std::identity{}, opts);
    }

    /// Builds a projected Set blob (SlotVal = void, external string/struct Arena keys).
    template <KeyProjector<SlotKey> KProj>
    [[nodiscard]] static StatusOr<std::string> Build(std::span<const SlotKey> keys,
                                                     const KProj& kproj, BuildOptions opts = {})
        requires(std::is_void_v<SlotVal>) {
        using ProjectedT = std::invoke_result_t<const KProj&, SlotKey>;
        auto hid = detail::resolve_build_hash_id<ProjectedT>(opts.hash_id);
        if (!hid) {
            return hid.status();
        }
        return build_impl(keys, kproj, opts, hid.value());
    }

private:
    template <class ItemRange, class KProj>
    static StatusOr<std::string> build_impl(const ItemRange& items, const KProj& kproj,
                                          BuildOptions opts, HashId hash_id) {
        if constexpr (Engine == EngineType::kPtrFph) {
            const double lf =
                (opts.target_load_factor > 0.0) ? opts.target_load_factor : 0.96;
            return ImplBuilder::Build(items, kproj, lf, opts.ptr_fph_lambda, opts.seed_base,
                                      hash_id);
        } else {
            const double lf =
                (opts.target_load_factor > 0.0) ? opts.target_load_factor : 0.95;
            return ImplBuilder::Build(items, kproj, lf, opts.seed_base, hash_id);
        }
    }
};

/// Offline Set builder alias (SlotVal = void, SoA layout).
template <SlotInt SlotKey, EngineType Engine = EngineType::kPtrFph>
using ImmutableSetBuilder = ImmutableMapBuilder<SlotKey, void, Engine, LayoutMode::kSoA>;

}  // namespace immht

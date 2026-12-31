#if defined(__AES__)
#error "test_mixed_march_noaes.cpp must be compiled without __AES__ (-mno-aes)"
#endif

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "immht/imm_map.hpp"

static_assert(IMMHT_HAS_GXHASH == 1, "x86-64 builds compile gxhash via target(\"aes\")");

namespace {

void build_test_dataset(std::string& arena,
                        std::vector<std::pair<uint64_t, uint64_t>>& items,
                        std::vector<std::string_view>& keys) {
    arena.clear();
    items.clear();
    keys.clear();
    constexpr size_t kN = 128;
    std::vector<std::pair<uint64_t, uint64_t>> spans;
    spans.reserve(kN);
    for (size_t i = 0; i < kN; ++i) {
        const std::string s = "mixed_march_key_" + std::to_string(i);
        const uint64_t off = arena.size();
        arena.append(s);
        spans.emplace_back(immht::PackedStringRef::pack(off, static_cast<uint16_t>(s.size())),
                           static_cast<uint64_t>(i * 17 + 3));
    }
    const char* base = arena.data();
    items = spans;
    for (const auto& [handle, val] : items) {
        keys.emplace_back(base + immht::PackedStringRef::offset(handle),
                          immht::PackedStringRef::length(handle));
    }
}

template <immht::EngineType Engine>
immht::StatusOr<std::string> build_for_engine(immht::BuildOptions opts) {
    std::string arena;
    std::vector<std::pair<uint64_t, uint64_t>> items;
    std::vector<std::string_view> keys;
    build_test_dataset(arena, items, keys);
    const char* base = arena.data();
    auto proj = [base](uint64_t h) noexcept -> std::string_view {
        return {base + immht::PackedStringRef::offset(h), immht::PackedStringRef::length(h)};
    };
    return immht::ImmutableMapBuilder<uint64_t, uint64_t, Engine>::Build(items, proj, opts);
}

template <immht::EngineType Engine>
immht::StatusCode lookup_live_view_impl(
    const immht::ImmutableMapView<uint64_t, uint64_t, Engine>& view) {
    std::string arena;
    std::vector<std::pair<uint64_t, uint64_t>> items;
    std::vector<std::string_view> keys;
    build_test_dataset(arena, items, keys);
    const char* base = arena.data();
    auto proj = [base](uint64_t h) noexcept -> std::string_view {
        return {base + immht::PackedStringRef::offset(h), immht::PackedStringRef::length(h)};
    };
    for (size_t i = 0; i < keys.size(); ++i) {
        const uint64_t* v = view.find(keys[i], proj);
        if (!v || *v != static_cast<uint64_t>(i * 17 + 3)) {
            return immht::StatusCode::kBuildFailed;
        }
    }
    if (view.find(std::string_view("mixed_march_missing_key"), proj) != nullptr) {
        return immht::StatusCode::kBuildFailed;
    }
    return immht::StatusCode::kOk;
}

template <immht::EngineType Engine>
immht::StatusCode attach_and_verify_for_engine(std::string_view blob) {
    auto view_res = immht::ImmutableMapView<uint64_t, uint64_t, Engine>::Attach(blob);
    if (!view_res) {
        return view_res.status().code;
    }
    return lookup_live_view_impl(view_res.value());
}

}  // namespace

immht::HashId noaes_default_hash_id() noexcept {
    return immht::default_string_hash_id();
}

immht::StatusOr<std::string> noaes_build_strings(immht::EngineType engine,
                                                 immht::BuildOptions opts) {
    if (engine == immht::EngineType::kPtrFph) {
        return build_for_engine<immht::EngineType::kPtrFph>(opts);
    }
    return build_for_engine<immht::EngineType::kCuckooTag8>(opts);
}

immht::StatusCode noaes_attach_and_verify(immht::EngineType engine,
                                          std::string_view blob) noexcept {
    if (engine == immht::EngineType::kPtrFph) {
        return attach_and_verify_for_engine<immht::EngineType::kPtrFph>(blob);
    }
    return attach_and_verify_for_engine<immht::EngineType::kCuckooTag8>(blob);
}

immht::StatusCode noaes_lookup_in_ptr_view(
    const immht::ImmutableMapView<uint64_t, uint64_t, immht::EngineType::kPtrFph>& view) {
    return lookup_live_view_impl(view);
}

immht::StatusCode noaes_lookup_in_cuckoo_view(
    const immht::ImmutableMapView<uint64_t, uint64_t, immht::EngineType::kCuckooTag8>& view) {
    return lookup_live_view_impl(view);
}

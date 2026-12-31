#if !defined(__AES__)
#error "test_mixed_march_aes.cpp must be compiled with __AES__ (-maes)"
#endif

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "immht/imm_map.hpp"

static_assert(IMMHT_HAS_GXHASH == 1);

immht::HashId noaes_default_hash_id() noexcept;
immht::StatusOr<std::string> noaes_build_strings(immht::EngineType engine,
                                                 immht::BuildOptions opts);
immht::StatusCode noaes_attach_and_verify(immht::EngineType engine,
                                          std::string_view blob) noexcept;
immht::StatusCode noaes_lookup_in_ptr_view(
    const immht::ImmutableMapView<uint64_t, uint64_t, immht::EngineType::kPtrFph>& view);
immht::StatusCode noaes_lookup_in_cuckoo_view(
    const immht::ImmutableMapView<uint64_t, uint64_t, immht::EngineType::kCuckooTag8>& view);

namespace {

#define REQUIRE(cond)                                                                      \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond);        \
            std::abort();                                                                  \
        }                                                                                  \
    } while (0)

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
immht::StatusOr<std::string> aes_build_strings(immht::BuildOptions opts) {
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
immht::StatusCode aes_attach_and_verify(std::string_view blob) {
    std::string arena;
    std::vector<std::pair<uint64_t, uint64_t>> items;
    std::vector<std::string_view> keys;
    build_test_dataset(arena, items, keys);
    const char* base = arena.data();
    auto proj = [base](uint64_t h) noexcept -> std::string_view {
        return {base + immht::PackedStringRef::offset(h), immht::PackedStringRef::length(h)};
    };
    auto view_res = immht::ImmutableMapView<uint64_t, uint64_t, Engine>::Attach(blob);
    if (!view_res) {
        return view_res.status().code;
    }
    const auto& view = view_res.value();
    for (size_t i = 0; i < keys.size(); ++i) {
        const uint64_t* v = view.find(keys[i], proj);
        if (!v || *v != static_cast<uint64_t>(i * 17 + 3)) {
            return immht::StatusCode::kBuildFailed;
        }
    }
    if (view.find(std::string_view("mixed_march_missing_key"), proj) != nullptr) {
        return immht::StatusCode::kBuildFailed;
    }
    // Pass live ImmutableMapView directly across TU boundary (-maes -> -mno-aes).
    if constexpr (Engine == immht::EngineType::kPtrFph) {
        return noaes_lookup_in_ptr_view(view);
    } else {
        return noaes_lookup_in_cuckoo_view(view);
    }
}

template <immht::EngineType Engine>
void verify_engine() {
    const immht::HashId expected_auto =
        immht::cpu_supports_aes() ? immht::HashId::kGxHash64 : immht::HashId::kRapidHash64;

    // 1. Both TUs agree on runtime hardware capabilities & produce identical default blobs.
    {
        auto b_aes = aes_build_strings<Engine>(immht::BuildOptions{});
        auto b_noaes = noaes_build_strings(Engine, immht::BuildOptions{});
        REQUIRE(b_aes.ok() && b_noaes.ok());
        REQUIRE(static_cast<immht::HashId>(b_aes.value()[offsetof(immht::TableHeader, hash_id)]) ==
                expected_auto);
        REQUIRE(static_cast<immht::HashId>(b_noaes.value()[offsetof(immht::TableHeader, hash_id)]) ==
                expected_auto);
        REQUIRE(aes_attach_and_verify<Engine>(b_aes.value()) == immht::StatusCode::kOk);
        REQUIRE(noaes_attach_and_verify(Engine, b_aes.value()) == immht::StatusCode::kOk);
        REQUIRE(aes_attach_and_verify<Engine>(b_noaes.value()) == immht::StatusCode::kOk);
        REQUIRE(noaes_attach_and_verify(Engine, b_noaes.value()) == immht::StatusCode::kOk);
    }

    // 2. Explicit kRapidHash64 from either TU works across both TUs.
    {
        immht::BuildOptions opts;
        opts.hash_id = immht::HashId::kRapidHash64;
        auto b_aes = aes_build_strings<Engine>(opts);
        auto b_noaes = noaes_build_strings(Engine, opts);
        REQUIRE(b_aes.ok() && b_noaes.ok());
        REQUIRE(static_cast<immht::HashId>(b_aes.value()[offsetof(immht::TableHeader, hash_id)]) ==
                immht::HashId::kRapidHash64);
        REQUIRE(aes_attach_and_verify<Engine>(b_noaes.value()) == immht::StatusCode::kOk);
        REQUIRE(noaes_attach_and_verify(Engine, b_aes.value()) == immht::StatusCode::kOk);
    }

    // 3. Explicit kGxHash64 works across both TUs when runtime AES is supported.
    if (immht::cpu_supports_aes()) {
        immht::BuildOptions opts;
        opts.hash_id = immht::HashId::kGxHash64;
        auto b_noaes = noaes_build_strings(Engine, opts);
        REQUIRE(b_noaes.ok());
        REQUIRE(aes_attach_and_verify<Engine>(b_noaes.value()) == immht::StatusCode::kOk);
        REQUIRE(noaes_attach_and_verify(Engine, b_noaes.value()) == immht::StatusCode::kOk);
    }
}

}  // namespace

int main() {
    REQUIRE(immht::default_string_hash_id() == noaes_default_hash_id());

    verify_engine<immht::EngineType::kPtrFph>();
    verify_engine<immht::EngineType::kCuckooTag8>();

    std::printf("[test_mixed_march] Mixed -maes / -mno-aes target(\"aes\") single-ABI PASSED.\n");
    return 0;
}

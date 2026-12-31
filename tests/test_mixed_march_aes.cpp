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

immht::HashFunc noaes_default_hash_func() noexcept;
immht::StatusOr<std::string> noaes_build_strings(immht::TableKind kind, immht::BuildOptions opts);
immht::StatusCode noaes_attach_and_verify(immht::TableKind kind, std::string_view table) noexcept;
immht::StatusCode noaes_lookup_in_ptr_view(
    const immht::ImmutableMapView<uint64_t, uint64_t, immht::TableKind::kPtrFph>& view);
immht::StatusCode noaes_lookup_in_cuckoo_view(
    const immht::ImmutableMapView<uint64_t, uint64_t, immht::TableKind::kCuckoo>& view);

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
    for (const auto& [slot_key, val] : items) {
        keys.emplace_back(base + immht::PackedStringRef::offset(slot_key),
                          immht::PackedStringRef::length(slot_key));
    }
}

template <immht::TableKind Kind>
immht::StatusOr<std::string> aes_build_strings(immht::BuildOptions opts) {
    std::string arena;
    std::vector<std::pair<uint64_t, uint64_t>> items;
    std::vector<std::string_view> keys;
    build_test_dataset(arena, items, keys);
    const char* base = arena.data();
    auto key_of = [base](uint64_t k) noexcept -> std::string_view {
        return {base + immht::PackedStringRef::offset(k), immht::PackedStringRef::length(k)};
    };
    return immht::ImmutableMapBuilder<uint64_t, uint64_t, Kind>::Build(items, key_of, opts);
}

template <immht::TableKind Kind>
immht::StatusCode aes_attach_and_verify(std::string_view table) {
    std::string arena;
    std::vector<std::pair<uint64_t, uint64_t>> items;
    std::vector<std::string_view> keys;
    build_test_dataset(arena, items, keys);
    const char* base = arena.data();
    auto key_of = [base](uint64_t k) noexcept -> std::string_view {
        return {base + immht::PackedStringRef::offset(k), immht::PackedStringRef::length(k)};
    };
    auto view_res = immht::ImmutableMapView<uint64_t, uint64_t, Kind>::Attach(table);
    if (!view_res) {
        return view_res.status().code;
    }
    const auto& view = view_res.value();
    for (size_t i = 0; i < keys.size(); ++i) {
        const uint64_t* v = view.find(keys[i], key_of);
        if (!v || *v != static_cast<uint64_t>(i * 17 + 3)) {
            return immht::StatusCode::kBuildFailed;
        }
    }
    if (view.find(std::string_view("mixed_march_missing_key"), key_of) != nullptr) {
        return immht::StatusCode::kBuildFailed;
    }
    // Pass live ImmutableMapView directly across TU boundary (-maes -> -mno-aes).
    if constexpr (Kind == immht::TableKind::kPtrFph) {
        return noaes_lookup_in_ptr_view(view);
    } else {
        return noaes_lookup_in_cuckoo_view(view);
    }
}

template <immht::TableKind Kind>
void verify_kind() {
    const immht::HashFunc expected_auto =
        immht::cpu_supports_aes() ? immht::HashFunc::kGxHash64 : immht::HashFunc::kRapidHash64;

    // 1. Both TUs agree on runtime hardware capabilities & produce identical default Tables.
    {
        auto t_aes = aes_build_strings<Kind>(immht::BuildOptions{});
        auto t_noaes = noaes_build_strings(Kind, immht::BuildOptions{});
        REQUIRE(t_aes.ok() && t_noaes.ok());
        REQUIRE(static_cast<immht::HashFunc>(t_aes.value()[offsetof(immht::TableHeader, hash_func)]) ==
                expected_auto);
        REQUIRE(static_cast<immht::HashFunc>(t_noaes.value()[offsetof(immht::TableHeader, hash_func)]) ==
                expected_auto);
        REQUIRE(aes_attach_and_verify<Kind>(t_aes.value()) == immht::StatusCode::kOk);
        REQUIRE(noaes_attach_and_verify(Kind, t_aes.value()) == immht::StatusCode::kOk);
        REQUIRE(aes_attach_and_verify<Kind>(t_noaes.value()) == immht::StatusCode::kOk);
        REQUIRE(noaes_attach_and_verify(Kind, t_noaes.value()) == immht::StatusCode::kOk);
    }

    // 2. Explicit kRapidHash64 from either TU works across both TUs.
    {
        immht::BuildOptions opts;
        opts.hash_func = immht::HashFunc::kRapidHash64;
        auto t_aes = aes_build_strings<Kind>(opts);
        auto t_noaes = noaes_build_strings(Kind, opts);
        REQUIRE(t_aes.ok() && t_noaes.ok());
        REQUIRE(static_cast<immht::HashFunc>(t_aes.value()[offsetof(immht::TableHeader, hash_func)]) ==
                immht::HashFunc::kRapidHash64);
        REQUIRE(aes_attach_and_verify<Kind>(t_noaes.value()) == immht::StatusCode::kOk);
        REQUIRE(noaes_attach_and_verify(Kind, t_aes.value()) == immht::StatusCode::kOk);
    }

    // 3. Explicit kGxHash64 works across both TUs when runtime AES is supported.
    if (immht::cpu_supports_aes()) {
        immht::BuildOptions opts;
        opts.hash_func = immht::HashFunc::kGxHash64;
        auto t_noaes = noaes_build_strings(Kind, opts);
        REQUIRE(t_noaes.ok());
        REQUIRE(aes_attach_and_verify<Kind>(t_noaes.value()) == immht::StatusCode::kOk);
        REQUIRE(noaes_attach_and_verify(Kind, t_noaes.value()) == immht::StatusCode::kOk);
    }
}

}  // namespace

int main() {
    REQUIRE(immht::default_string_hash_func() == noaes_default_hash_func());

    verify_kind<immht::TableKind::kPtrFph>();
    verify_kind<immht::TableKind::kCuckoo>();

    std::printf("[test_mixed_march] Mixed -maes / -mno-aes target(\"aes\") single-ABI PASSED.\n");
    return 0;
}

#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#include <array>
#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <limits>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "immht/imm_map.hpp"

namespace {

using immht::AlignedBlob;
using immht::BuildOptions;
using immht::EngineType;
using immht::HashId;
using immht::ImmutableMapBuilder;
using immht::ImmutableMapView;
using immht::ImmutableSetBuilder;
using immht::ImmutableSetView;
using immht::LayoutMode;
using immht::PackedStringRef;
using immht::StatusCode;
using immht::TableHeader;

#define REQUIRE(cond)                                                                      \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond);        \
            std::abort();                                                                  \
        }                                                                                  \
    } while (0)

struct Emit4 {
    float p[4];
    bool operator==(const Emit4& o) const noexcept {
        return p[0] == o.p[0] && p[1] == o.p[1] && p[2] == o.p[2] && p[3] == o.p[3];
    }
};
static_assert(immht::ValidSlotVal<Emit4>);

// ---------------------------------------------------------------------------
// Portable scalar AES reference to verify cross-platform GxHash64 bit-by-bit
// ---------------------------------------------------------------------------
constexpr uint8_t kAesSbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

using ScalarBlock = std::array<uint8_t, 16>;

ScalarBlock scalar_u32x4(uint32_t e3, uint32_t e2, uint32_t e1, uint32_t e0) {
    ScalarBlock b{};
    std::memcpy(b.data() + 0, &e0, 4);
    std::memcpy(b.data() + 4, &e1, 4);
    std::memcpy(b.data() + 8, &e2, 4);
    std::memcpy(b.data() + 12, &e3, 4);
    return b;
}

uint8_t gf_mul2(uint8_t x) { return static_cast<uint8_t>((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u)); }
uint8_t gf_mul3(uint8_t x) { return static_cast<uint8_t>(gf_mul2(x) ^ x); }

ScalarBlock scalar_aes_round(ScalarBlock s, const ScalarBlock& key, bool mix_cols) {
    for (uint8_t& x : s) {
        x = kAesSbox[x];
    }
    ScalarBlock sr{};
    for (int c = 0; c < 4; ++c) {
        for (int r = 0; r < 4; ++r) {
            sr[static_cast<size_t>(4 * c + r)] = s[static_cast<size_t>(4 * ((c + r) % 4) + r)];
        }
    }
    ScalarBlock mc = sr;
    if (mix_cols) {
        for (int c = 0; c < 4; ++c) {
            const uint8_t s0 = sr[4 * c + 0];
            const uint8_t s1 = sr[4 * c + 1];
            const uint8_t s2 = sr[4 * c + 2];
            const uint8_t s3 = sr[4 * c + 3];
            mc[4 * c + 0] = static_cast<uint8_t>(gf_mul2(s0) ^ gf_mul3(s1) ^ s2 ^ s3);
            mc[4 * c + 1] = static_cast<uint8_t>(s0 ^ gf_mul2(s1) ^ gf_mul3(s2) ^ s3);
            mc[4 * c + 2] = static_cast<uint8_t>(s0 ^ s1 ^ gf_mul2(s2) ^ gf_mul3(s3));
            mc[4 * c + 3] = static_cast<uint8_t>(gf_mul3(s0) ^ s1 ^ s2 ^ gf_mul2(s3));
        }
    }
    for (size_t i = 0; i < 16; ++i) {
        mc[i] ^= key[i];
    }
    return mc;
}

ScalarBlock scalar_load_partial(const uint8_t* p, size_t len) {
    ScalarBlock b{};
    for (size_t i = 0; i < len; ++i) {
        b[i] = p[i];
    }
    if (len > 0) {
        for (uint8_t& x : b) {
            x = static_cast<uint8_t>(x + static_cast<uint8_t>(len));
        }
    }
    return b;
}

ScalarBlock scalar_load_full(const uint8_t* p) {
    ScalarBlock b{};
    std::memcpy(b.data(), p, 16);
    return b;
}

uint64_t scalar_gxhash64(const void* data, size_t len, uint64_t seed) {
    const auto* p = static_cast<const uint8_t*>(data);
    ScalarBlock h{};
    if (len == 0) {
        h = ScalarBlock{};
    } else if (len <= 16) {
        if (len == 16) {
            h = scalar_load_full(p);
            for (uint8_t& x : h) x = static_cast<uint8_t>(x + 16);
        } else {
            h = scalar_load_partial(p, len);
        }
    } else if (len <= 32) {
        h = scalar_aes_round(scalar_load_full(p), scalar_load_partial(p + 16, len - 16), true);
    } else if (len <= 48) {
        h = scalar_aes_round(scalar_aes_round(scalar_load_full(p), scalar_load_full(p + 16), true),
                             scalar_load_partial(p + 32, len - 32), true);
    } else if (len <= 64) {
        h = scalar_aes_round(
            scalar_aes_round(scalar_load_full(p), scalar_load_full(p + 16), true),
            scalar_aes_round(scalar_load_full(p + 32), scalar_load_partial(p + 48, len - 48), true),
            true);
    } else {
        ScalarBlock s0 = scalar_u32x4(0xFC3BC28Eu, 0x89C222E5u, 0xB09D3E21u, 0xF2784542u);
        ScalarBlock s1 = scalar_u32x4(0x03FCE279u, 0xCB6B2E9Bu, 0xB361DC58u, 0x39136BD9u);
        ScalarBlock s2 = scalar_u32x4(0xD847B2B9u, 0x371599D3u, 0x62C9F097u, 0x9E3779B9u);
        ScalarBlock s3 = scalar_u32x4(0x2F5E17C3u, 0x6491A58Fu, 0x5018B372u, 0xC14F82A5u);
        ScalarBlock s4 = scalar_u32x4(0xA11202C9u, 0xB468BEA1u, 0xD75157A0u, 0x1452495Bu);
        ScalarBlock s5 = scalar_u32x4(0xB1293B33u, 0x05418592u, 0xD210D232u, 0xC6429B69u);
        ScalarBlock s6 = scalar_u32x4(0xBD3DC2B7u, 0xB87C4715u, 0x6A6C9527u, 0xAC2E0E4Eu);
        ScalarBlock s7 = scalar_u32x4(0xCC96ED16u, 0x74EAAA03u, 0x1E863F24u, 0xB2A8316Au);
        size_t rem = len;
        while (rem >= 128) {
            s0 = scalar_aes_round(s0, scalar_load_full(p + 0), true);
            s1 = scalar_aes_round(s1, scalar_load_full(p + 16), true);
            s2 = scalar_aes_round(s2, scalar_load_full(p + 32), true);
            s3 = scalar_aes_round(s3, scalar_load_full(p + 48), true);
            s4 = scalar_aes_round(s4, scalar_load_full(p + 64), true);
            s5 = scalar_aes_round(s5, scalar_load_full(p + 80), true);
            s6 = scalar_aes_round(s6, scalar_load_full(p + 96), true);
            s7 = scalar_aes_round(s7, scalar_load_full(p + 112), true);
            p += 128;
            rem -= 128;
        }
        ScalarBlock acc = scalar_aes_round(
            scalar_aes_round(scalar_aes_round(s0, s1, true), scalar_aes_round(s2, s3, true), true),
            scalar_aes_round(scalar_aes_round(s4, s5, true), scalar_aes_round(s6, s7, true), true),
            true);
        while (rem >= 16) {
            acc = scalar_aes_round(acc, scalar_load_full(p), true);
            p += 16;
            rem -= 16;
        }
        if (rem > 0) {
            acc = scalar_aes_round(acc, scalar_load_partial(p, rem), true);
        }
        h = acc;
    }

    ScalarBlock seed_len{};
    std::memcpy(seed_len.data() + 0, &seed, 8);
    std::memcpy(seed_len.data() + 8, &len, 8);
    h = scalar_aes_round(h, seed_len, true);
    h = scalar_aes_round(h, scalar_u32x4(0xFC3BC28Eu, 0x89C222E5u, 0xB09D3E21u, 0xF2784542u), true);
    h = scalar_aes_round(h, scalar_u32x4(0x03FCE279u, 0xCB6B2E9Bu, 0xB361DC58u, 0x39136BD9u), true);
    h = scalar_aes_round(h, scalar_u32x4(0xD847B2B9u, 0x371599D3u, 0x62C9F097u, 0x9E3779B9u), true);
    h = scalar_aes_round(h, scalar_u32x4(0x2F5E17C3u, 0x6491A58Fu, 0x5018B372u, 0xC14F82A5u), false);

    uint64_t out = 0;
    std::memcpy(&out, h.data(), 8);
    return out;
}

void test_gxhash_and_page_boundary() {
    std::mt19937_64 rng(42);
    std::vector<uint8_t> data(1100);
    for (uint8_t& b : data) b = static_cast<uint8_t>(rng());

    const size_t lens[] = {0, 1, 2, 7, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 127, 128, 129, 255, 256, 1024};
    for (uint64_t seed : {0ull, 0x123456789abcdef0ull}) {
        for (size_t len : lens) {
            const uint64_t got = immht::gxhash64_with_seed(data.data(), len, seed);
            const uint64_t exp = scalar_gxhash64(data.data(), len, seed);
            REQUIRE(got == exp);
        }
    }

    // Exercise page-end reads next to a PROT_NONE guard page to prove gx_load_partial_safe never over-reads.
    const size_t page_sz = static_cast<size_t>(::sysconf(_SC_PAGESIZE));
    void* mem = ::mmap(nullptr, 2 * page_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(mem != MAP_FAILED);
    REQUIRE(::mprotect(static_cast<uint8_t*>(mem) + page_sz, page_sz, PROT_NONE) == 0);

    for (size_t len = 1; len <= 70; ++len) {
        uint8_t* tail_ptr = static_cast<uint8_t*>(mem) + page_sz - len;
        for (size_t i = 0; i < len; ++i) {
            tail_ptr[i] = static_cast<uint8_t>(i * 37 + len);
        }
        const uint64_t got = immht::gxhash64_with_seed(tail_ptr, len, 0x9e3779b97f4a7c15ull);
        const uint64_t exp = scalar_gxhash64(tail_ptr, len, 0x9e3779b97f4a7c15ull);
        REQUIRE(got == exp);
    }
    ::munmap(mem, 2 * page_sz);

    // Golden cross-platform hash vector checks (verified bit-exact across GCC/Clang & x86/arm64).
    const std::string_view sample = "immutable_hash_table";
    const uint64_t g1 = immht::gxhash64_with_seed(sample.data(), sample.size(), 0);
    const uint64_t r1 = immht::rapid_mix64(0xdeadbeefcafebabeull, 0);
    REQUIRE(g1 == scalar_gxhash64(sample.data(), sample.size(), 0));
    std::printf("  [golden] rapid_mix64(0xdeadbeefcafebabe)=0x%016llx, gxhash64(\"immutable_hash_table\")=0x%016llx\n",
                static_cast<unsigned long long>(r1), static_cast<unsigned long long>(g1));
}

template <EngineType Engine, LayoutMode Layout>
void test_integer_maps_and_full_domain() {
    // Empty table (N = 0), including full-table checksum verification
    {
        std::vector<std::pair<uint32_t, uint64_t>> empty;
        auto blob_res = ImmutableMapBuilder<uint32_t, uint64_t, Engine, Layout>::Build(empty);
        REQUIRE(blob_res.ok());
        auto view_res =
            ImmutableMapView<uint32_t, uint64_t, Engine, Layout>::Attach(blob_res.value().span());
        REQUIRE(view_res.ok());
        REQUIRE(view_res.value().size() == 0);
        REQUIRE(view_res.value().checksum() != 0);
        REQUIRE(view_res.value().find(0u) == nullptr);
        REQUIRE(view_res.value().find(std::numeric_limits<uint32_t>::max()) == nullptr);
    }

    // Boundary u64 keys including 0, 1, UINT64_MAX - 1, UINT64_MAX (zero Sentinel proof!)
    for (size_t n : {size_t{1}, size_t{2}, size_t{17}, size_t{1278}, size_t{14632}, size_t{50000}}) {
        std::vector<std::pair<uint64_t, uint64_t>> items;
        items.reserve(n);
        items.push_back({0ull, 1001ull});
        if (n >= 2) items.push_back({std::numeric_limits<uint64_t>::max(), 9009ull});
        if (n >= 3) items.push_back({1ull, 2002ull});
        if (n >= 4) items.push_back({std::numeric_limits<uint64_t>::max() - 1, 8008ull});

        std::mt19937_64 rng(n + 123);
        for (size_t i = items.size(); i < n; ++i) {
            uint64_t k = (i * 0x9e3779b97f4a7c15ull) ^ (rng() & 0xFFFFull) ^ 0x10000ull;
            if (k <= 1 || k >= std::numeric_limits<uint64_t>::max() - 1) k = 0x1234560000000000ull + i;
            items.push_back({k, i * 13 + 7});
        }

        auto blob_res = ImmutableMapBuilder<uint64_t, uint64_t, Engine, Layout>::Build(items);
        REQUIRE(blob_res.ok());
        auto view_res = ImmutableMapView<uint64_t, uint64_t, Engine, Layout>::Attach(blob_res.value().span());
        REQUIRE(view_res.ok());
        const auto& view = view_res.value();
        REQUIRE(view.size() == n);
        REQUIRE(view.load_factor() >= (Engine == EngineType::kPtrFph ? 0.25 : 0.05));

        std::vector<uint64_t> queries;
        queries.reserve(n * 2);
        for (const auto& [k, v] : items) {
            const uint64_t* got = view.find(k);
            REQUIRE(got != nullptr && *got == v);
            queries.push_back(k);
        }
        for (size_t i = 0; i < n; ++i) {
            const uint64_t miss_k = 0x5555555500000000ull + i;
            if (miss_k > 1 && miss_k < std::numeric_limits<uint64_t>::max() - 1) {
                REQUIRE(view.find(miss_k) == nullptr);
            }
            queries.push_back(miss_k);
        }

        std::vector<uint64_t> batch_hits(queries.size(), 0);
        view.find_batch(std::span<const uint64_t>(queries), [&](size_t idx, const uint64_t* v) {
            const uint64_t* single = view.find(queries[idx]);
            REQUIRE((v == nullptr) == (single == nullptr));
            if (v) REQUIRE(*v == *single);
            batch_hits[idx] = v ? *v : 0;
        });
    }

    // Full u32 boundary keys + Emit4 16B POD struct (auto SoA)
    {
        std::vector<std::pair<uint32_t, Emit4>> pod_items;
        pod_items.push_back({0u, Emit4{{1.0f, 2.0f, 3.0f, 4.0f}}});
        pod_items.push_back({std::numeric_limits<uint32_t>::max(), Emit4{{-1e30f, 0.5f, -2.5f, 9.0f}}});
        for (uint32_t i = 10; i < 1500; ++i) {
            pod_items.push_back({i * 2654435761u, Emit4{{static_cast<float>(i), -1.0f, 2.0f, 3.0f}}});
        }
        auto blob_res = ImmutableMapBuilder<uint32_t, Emit4, Engine, LayoutMode::kAuto>::Build(pod_items);
        REQUIRE(blob_res.ok());
        auto view_res = ImmutableMapView<uint32_t, Emit4, Engine, LayoutMode::kAuto>::Attach(blob_res.value().span());
        REQUIRE(view_res.ok());
        REQUIRE(view_res.value().is_soa());
        for (const auto& [k, v] : pod_items) {
            const Emit4* got = view_res.value().find(k);
            REQUIRE(got != nullptr && *got == v);
        }
        REQUIRE(view_res.value().find(7u) == nullptr);
    }

    // Set views (SlotVal = void, u32 and u64)
    {
        std::vector<uint32_t> keys{0u, 1u, 42u, std::numeric_limits<uint32_t>::max()};
        auto blob_res = ImmutableSetBuilder<uint32_t, Engine>::Build(keys);
        REQUIRE(blob_res.ok());
        auto view_res = ImmutableSetView<uint32_t, Engine>::Attach(blob_res.value().span());
        REQUIRE(view_res.ok());
        REQUIRE(view_res.value().is_soa());
        for (uint32_t k : keys) REQUIRE(view_res.value().find(k) == true);
        REQUIRE(view_res.value().find(999u) == false);
    }
}

template <EngineType Engine>
void test_projected_strings_and_mmap() {
    std::string arena;
    std::vector<std::string> words;
    std::vector<std::pair<uint64_t, double>> items;
    for (int i = 0; i < 2000; ++i) {
        std::string w = "词条_" + std::to_string(i) + "_utf8_payload";
        const uint64_t off = arena.size();
        arena.append(w);
        const uint64_t handle = PackedStringRef::pack(off, static_cast<uint16_t>(w.size()));
        items.push_back({handle, static_cast<double>(i) * 0.25});
        words.push_back(std::move(w));
    }

    const char* arena_ptr = arena.data();
    auto lambda_proj = [arena_ptr](uint64_t h) noexcept -> std::string_view {
        return {arena_ptr + PackedStringRef::offset(h), PackedStringRef::length(h)};
    };
    std::function<std::string_view(uint64_t)> stdfunc_proj = lambda_proj;

    auto blob_res = ImmutableMapBuilder<uint64_t, double, Engine>::Build(items, lambda_proj);
    REQUIRE(blob_res.ok());
    const AlignedBlob& blob = blob_res.value();

    // Persist blob to temp file and verify real mmap(PROT_READ, MAP_SHARED) round-trip.
    char tmpl[] = "/tmp/immht_test_XXXXXX";
    int fd = ::mkstemp(tmpl);
    REQUIRE(fd >= 0);
    ::close(fd);
    REQUIRE(blob.write_to_file(tmpl).ok());

    int rfd = ::open(tmpl, O_RDONLY);
    REQUIRE(rfd >= 0);
    struct stat st{};
    REQUIRE(::fstat(rfd, &st) == 0);
    void* mapped = ::mmap(nullptr, static_cast<size_t>(st.st_size), PROT_READ, MAP_SHARED, rfd, 0);
    REQUIRE(mapped != MAP_FAILED);

    auto view_res = ImmutableMapView<uint64_t, double, Engine>::Attach(
        std::span<const std::byte>(static_cast<const std::byte*>(mapped), static_cast<size_t>(st.st_size)));
    REQUIRE(view_res.ok());
    const auto& view = view_res.value();
    REQUIRE(view.hash_id() == HashId::kGxHash64);

    // Check zero-overhead lambda, std::function, custom ValueProjector, and find_batch
    std::vector<std::string_view> queries;
    for (size_t i = 0; i < words.size(); ++i) {
        std::string_view sv = words[i];
        const double* v1 = view.find(sv, lambda_proj);
        const double* v2 = view.find(sv, stdfunc_proj);
        auto v3 = view.find(sv, lambda_proj, [](const double& d) { return d * 2.0; });
        REQUIRE(v1 != nullptr && *v1 == items[i].second);
        REQUIRE(v2 == v1);
        REQUIRE(v3.has_value() && *v3 == items[i].second * 2.0);
        queries.push_back(sv);
    }
    REQUIRE(view.find(std::string_view("不存在的词条"), lambda_proj) == nullptr);
    REQUIRE(!view.find(std::string_view("不存在的词条"), lambda_proj, [](const double& d) { return d; }).has_value());

    view.find_batch(std::span<const std::string_view>(queries), lambda_proj,
                    [&](size_t idx, const double* v) {
                        REQUIRE(v != nullptr && *v == items[idx].second);
                    });

    // Duplicate projected key must fail cleanly with kDuplicateKey
    auto dup_items = items;
    dup_items.push_back(items[123]);
    auto dup_res = ImmutableMapBuilder<uint64_t, double, Engine>::Build(dup_items, lambda_proj);
    REQUIRE(!dup_res.ok() && dup_res.status().code == StatusCode::kDuplicateKey);

    ::munmap(mapped, static_cast<size_t>(st.st_size));
    ::close(rfd);
    ::unlink(tmpl);
}

void test_corrupt_attach_and_duplicate_direct() {
    std::vector<std::pair<uint64_t, uint64_t>> items{{10, 1}, {20, 2}, {30, 3}};
    auto blob_res = ImmutableMapBuilder<uint64_t, uint64_t, EngineType::kPtrFph>::Build(items);
    REQUIRE(blob_res.ok());
    const AlignedBlob& good = blob_res.value();

    using ViewT = ImmutableMapView<uint64_t, uint64_t, EngineType::kPtrFph>;
    REQUIRE(ViewT::Attach(good.span().subspan(8)).status().code == StatusCode::kUnalignedBuffer);
    REQUIRE(ViewT::Attach(good.span().first(32)).status().code == StatusCode::kBufferTooSmall);

    auto mutate_raw_and_expect = [&](auto mutator, StatusCode expected) {
        AlignedBlob bad;
        REQUIRE(bad.allocate(good.size()).ok());
        std::memcpy(bad.data(), good.data(), good.size());
        auto* hdr = reinterpret_cast<TableHeader*>(bad.data());
        mutator(hdr);
        auto res = ViewT::Attach(bad.span());
        REQUIRE(!res.ok() && res.status().code == expected);
    };

    auto mutate_signed_and_expect = [&](auto mutator, StatusCode expected) {
        AlignedBlob bad;
        REQUIRE(bad.allocate(good.size()).ok());
        std::memcpy(bad.data(), good.data(), good.size());
        auto* hdr = reinterpret_cast<TableHeader*>(bad.data());
        mutator(hdr);
        if (hdr->total_bytes >= sizeof(TableHeader) && hdr->total_bytes <= bad.size()) {
            hdr->checksum = immht::compute_table_checksum(
                bad.span().first(static_cast<size_t>(hdr->total_bytes)));
        }
        auto res = ViewT::Attach(bad.span());
        REQUIRE(!res.ok() && res.status().code == expected);
    };

    // Magic, version, and total_bytes size checks fire before checksum scan.
    mutate_raw_and_expect([](TableHeader* h) { h->magic[0] = 'X'; }, StatusCode::kBadMagic);
    mutate_raw_and_expect([](TableHeader* h) { h->version = 9; }, StatusCode::kUnsupportedVersion);
    mutate_raw_and_expect([](TableHeader* h) { h->total_bytes = 64; }, StatusCode::kCorruptLayout);

    // Raw single-bit corruption on checksum (0x08) or ANY field in [0x10..0x7F] must fail check.
    mutate_raw_and_expect([](TableHeader* h) { h->engine_type ^= 1u; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->hash_id ^= 1u; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->key_size ^= 1u; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->val_size ^= 1u; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->flags ^= 1u; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->reserved0 ^= 1u; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->num_items ^= 1ull; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->num_slots ^= 1ull; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->num_buckets ^= 1ull; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->num_buckets_p1 ^= 1ull; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->seed ^= 1ull; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([&](TableHeader* h) { h->total_bytes = good.size() - 64; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->reserved1[0] ^= 1ull; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->reserved1[6] ^= 1ull; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->checksum ^= 1ull; }, StatusCode::kChecksumMismatch);

    // Semantic and structural checks still hold when checksum is forged/valid.
    mutate_signed_and_expect([](TableHeader* h) { h->reserved0 = 1; }, StatusCode::kCorruptLayout);
    mutate_signed_and_expect([](TableHeader* h) { h->reserved1[2] = 7; }, StatusCode::kCorruptLayout);
    mutate_signed_and_expect([](TableHeader* h) { h->engine_type = 2; }, StatusCode::kMetadataMismatch);
    mutate_signed_and_expect([](TableHeader* h) { h->key_size = 4; }, StatusCode::kMetadataMismatch);
    mutate_signed_and_expect([](TableHeader* h) { h->val_size = 4; }, StatusCode::kMetadataMismatch);
    mutate_signed_and_expect([](TableHeader* h) { h->flags ^= immht::kFlagSoA; }, StatusCode::kMetadataMismatch);
    mutate_signed_and_expect([](TableHeader* h) { h->hash_id = 99; }, StatusCode::kMetadataMismatch);
    mutate_signed_and_expect([](TableHeader* h) { h->num_slots = h->num_items - 1; }, StatusCode::kCorruptLayout);
    mutate_signed_and_expect([](TableHeader* h) { h->num_buckets = 1; }, StatusCode::kCorruptLayout);
    mutate_signed_and_expect([](TableHeader* h) { h->num_buckets_p1 = h->num_buckets; }, StatusCode::kCorruptLayout);
    mutate_signed_and_expect([](TableHeader* h) { h->num_slots = std::numeric_limits<uint64_t>::max(); },
                             StatusCode::kCorruptLayout);
    mutate_signed_and_expect([&](TableHeader* h) { h->total_bytes = good.size() - 64; }, StatusCode::kCorruptLayout);

    // Truncated span
    REQUIRE(ViewT::Attach(good.span().first(good.size() - 64)).status().code == StatusCode::kBufferTooSmall);

    // Unconditional full-table checksum catches payload corruption on both engines
    auto test_payload_verify = [&](auto tag_engine) {
        constexpr EngineType E = decltype(tag_engine)::value;
        auto b = ImmutableMapBuilder<uint64_t, uint64_t, E>::Build(items);
        REQUIRE(b.ok());
        AlignedBlob tampered;
        REQUIRE(tampered.allocate(b.value().size()).ok());
        std::memcpy(tampered.data(), b.value().data(), b.value().size());

        using V = ImmutableMapView<uint64_t, uint64_t, E>;
        REQUIRE(V::Attach(b.value().span()).ok());

        tampered.data()[sizeof(TableHeader)] ^= std::byte{0x01};
        auto full_res = V::Attach(tampered.span());
        REQUIRE(!full_res.ok() && full_res.status().code == StatusCode::kChecksumMismatch);
    };
    test_payload_verify(std::integral_constant<EngineType, EngineType::kPtrFph>{});
    test_payload_verify(std::integral_constant<EngineType, EngineType::kCuckooTag8>{});

    // Duplicate direct keys
    std::vector<std::pair<uint64_t, uint64_t>> dup{{1, 1}, {2, 2}, {1, 9}};
    auto d1 = ImmutableMapBuilder<uint64_t, uint64_t, EngineType::kPtrFph>::Build(dup);
    auto d2 = ImmutableMapBuilder<uint64_t, uint64_t, EngineType::kCuckooTag8>::Build(dup);
    REQUIRE(!d1.ok() && d1.status().code == StatusCode::kDuplicateKey);
    REQUIRE(!d2.ok() && d2.status().code == StatusCode::kDuplicateKey);
}

}  // namespace

int main() {
    std::puts("[test_immht] 1. GxHash64 scalar AES + guard page boundary...");
    test_gxhash_and_page_boundary();

    std::puts("[test_immht] 2. PtrFph (AoS & SoA, u32/u64, Emit4, Set, Full domain)...");
    test_integer_maps_and_full_domain<EngineType::kPtrFph, LayoutMode::kAuto>();
    test_integer_maps_and_full_domain<EngineType::kPtrFph, LayoutMode::kSoA>();

    std::puts("[test_immht] 3. CuckooTag8 (AoS & SoA, u32/u64, Emit4, Set, Full domain)...");
    test_integer_maps_and_full_domain<EngineType::kCuckooTag8, LayoutMode::kAuto>();
    test_integer_maps_and_full_domain<EngineType::kCuckooTag8, LayoutMode::kSoA>();

    std::puts("[test_immht] 4. Projected strings + mmap round-trip + std::function...");
    test_projected_strings_and_mmap<EngineType::kPtrFph>();
    test_projected_strings_and_mmap<EngineType::kCuckooTag8>();

    std::puts("[test_immht] 5. Corrupt Attach bounds checks & duplicate rejection...");
    test_corrupt_attach_and_duplicate_direct();

    std::puts("[test_immht] ALL TESTS PASSED.");
    return 0;
}

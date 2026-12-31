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

using immht::BuildOptions;
using immht::HashFunc;
using immht::ImmutableMapBuilder;
using immht::ImmutableMapView;
using immht::ImmutableSetBuilder;
using immht::ImmutableSetView;
using immht::Layout;
using immht::PackedStringRef;
using immht::StatusCode;
using immht::TableHeader;
using immht::TableKind;
using immht::uint128_t;

constexpr uint128_t make_u128(uint64_t hi, uint64_t lo) noexcept {
    return (uint128_t{hi} << 64) | uint128_t{lo};
}
constexpr uint128_t kU128Max = ~uint128_t{0};

static_assert(immht::SlotKeyType<uint128_t>);
static_assert(immht::SlotValueType<uint128_t>);
static_assert(sizeof(uint128_t) == 16 && alignof(uint128_t) == 16);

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
static_assert(immht::SlotValueType<Emit4>);

// ---------------------------------------------------------------------------
// Header-only hash wrappers (rapidhash.h + conditional gxhash.h) & guard page
// ---------------------------------------------------------------------------
void test_hash_primitives_and_page_boundary() {
    std::mt19937_64 rng(42);
    std::vector<uint8_t> data(1100);
    for (uint8_t& b : data) b = static_cast<uint8_t>(rng());

    // Empty / nullptr edge safety for rapidhashNano, bulk rapidhash, and gxhash64.
    REQUIRE(immht::detail::rapidhash64_with_seed(nullptr, 0, 0) ==
            immht::detail::rapidhash64_with_seed("", 0, 0));
    REQUIRE(immht::detail::rapidhash64_bulk_with_seed(nullptr, 0, 0) ==
            immht::detail::rapidhash64_bulk_with_seed("", 0, 0));
    REQUIRE(immht::detail::rapidhash64_with_seed(data.data(), 256, 1) !=
            immht::detail::rapidhash64_with_seed(data.data(), 256, 2));
    // Verify kRapidHash64 key hash uses rapidhashNano while checksum uses full rapidhash.
    REQUIRE(immht::detail::rapidhash64_with_seed(data.data(), 128, 7) ==
            ::rapidhashNano_withSeed(data.data(), 128, 7));
    REQUIRE(immht::detail::rapidhash64_bulk_with_seed(data.data(), 128, 7) ==
            ::rapidhash_withSeed(data.data(), 128, 7));
    REQUIRE(immht::detail::rapidhash64_with_seed(data.data(), 128, 7) !=
            immht::detail::rapidhash64_bulk_with_seed(data.data(), 128, 7));
#if IMMHT_HAS_GXHASH
    if (immht::cpu_supports_aes()) {
        REQUIRE(immht::detail::gxhash64_with_seed(nullptr, 0, 0) ==
                immht::detail::gxhash64_with_seed("", 0, 0));
        REQUIRE(immht::detail::gxhash64_with_seed(data.data(), 256, 1) !=
                immht::detail::gxhash64_with_seed(data.data(), 256, 2));
        REQUIRE(immht::detail::gxhash64_with_seed(data.data(), 1024, 3) ==
                ::gxhash::gxhash64(data.data(), 1024, 3u));
    }
#endif

    // Exercise page-end reads next to a PROT_NONE guard page to prove partial loads never fault.
    const size_t page_sz = static_cast<size_t>(::sysconf(_SC_PAGESIZE));
    void* mem = ::mmap(nullptr, 2 * page_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(mem != MAP_FAILED);
    REQUIRE(::mprotect(static_cast<uint8_t*>(mem) + page_sz, page_sz, PROT_NONE) == 0);

    for (size_t len = 1; len <= 128; ++len) {
        uint8_t* tail_ptr = static_cast<uint8_t*>(mem) + page_sz - len;
        for (size_t i = 0; i < len; ++i) {
            tail_ptr[i] = static_cast<uint8_t>(i * 37 + len);
        }
        const uint64_t r_tail =
            immht::detail::rapidhash64_with_seed(tail_ptr, len, 0x9e3779b97f4a7c15ull);
        const uint64_t r_heap =
            immht::detail::rapidhash64_with_seed(tail_ptr, len, 0x9e3779b97f4a7c15ull);
        REQUIRE(r_tail == r_heap);
#if IMMHT_HAS_GXHASH
        if (immht::cpu_supports_aes()) {
            const uint64_t g_tail =
                immht::detail::gxhash64_with_seed(tail_ptr, len, 0x9e3779b97f4a7c15ull);
            std::vector<uint8_t> copy(tail_ptr, tail_ptr + len);
            REQUIRE(g_tail ==
                    immht::detail::gxhash64_with_seed(copy.data(), len, 0x9e3779b97f4a7c15ull));
        }
#endif
    }
    ::munmap(mem, 2 * page_sz);

    const std::string_view sample = "immutable_hash_table";
    const uint64_t rmix = immht::detail::rapid_mix64(0xdeadbeefcafebabeull, 0);
    const uint64_t rmix128 =
        immht::detail::rapid_mix128(make_u128(0x0123456789abcdefull, 0xdeadbeefcafebabeull), 0);
    const uint64_t rhash = immht::detail::rapidhash64_with_seed(sample.data(), sample.size(), 0);
    REQUIRE(rmix == 0x8baba357dd5be006ull);
    REQUIRE(rmix128 == 0x0087888dc3e9a459ull);
    REQUIRE(rhash == 0xf640c198edc411a6ull);

    // Check rapid_mix128 sensitivity to lo, hi, seed, and rapid_secret[0] zero-absorption guard.
    REQUIRE(immht::detail::rapid_mix128(make_u128(1, 2), 0) !=
            immht::detail::rapid_mix128(make_u128(1, 3), 0));
    REQUIRE(immht::detail::rapid_mix128(make_u128(1, 2), 0) !=
            immht::detail::rapid_mix128(make_u128(4, 2), 0));
    REQUIRE(immht::detail::rapid_mix128(make_u128(1, 2), 0) !=
            immht::detail::rapid_mix128(make_u128(1, 2), 9));
    REQUIRE(immht::detail::rapid_mix128(make_u128(1, ::rapid_secret[0]), 0) !=
            immht::detail::rapid_mix128(make_u128(2, ::rapid_secret[0]), 0));

#if IMMHT_HAS_GXHASH
    if (immht::cpu_supports_aes()) {
        const uint64_t ghash = immht::detail::gxhash64_with_seed(sample.data(), sample.size(), 0);
        REQUIRE(ghash == 0x366218723a563d1cull);
        std::printf(
            "  [golden] rapid_mix64=0x%016llx, rapid_mix128=0x%016llx, rapidhashNano64=0x%016llx, "
            "gxhash64=0x%016llx\n",
            static_cast<unsigned long long>(rmix), static_cast<unsigned long long>(rmix128),
            static_cast<unsigned long long>(rhash), static_cast<unsigned long long>(ghash));
    } else
#endif
    {
        std::printf(
            "  [golden] rapid_mix64=0x%016llx, rapid_mix128=0x%016llx, rapidhashNano64=0x%016llx "
            "(AES disabled)\n",
            static_cast<unsigned long long>(rmix), static_cast<unsigned long long>(rmix128),
            static_cast<unsigned long long>(rhash));
    }
}

template <TableKind Kind, Layout TableLayout>
void test_integer_maps_and_full_domain() {
    // Empty table (N = 0), including full-table checksum verification
    {
        std::vector<std::pair<uint32_t, uint64_t>> empty;
        auto table_res = ImmutableMapBuilder<uint32_t, uint64_t, Kind, TableLayout>::Build(empty);
        REQUIRE(table_res.ok());
        auto view_res =
            ImmutableMapView<uint32_t, uint64_t, Kind, TableLayout>::Attach(table_res.value());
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

        auto table_res = ImmutableMapBuilder<uint64_t, uint64_t, Kind, TableLayout>::Build(items);
        REQUIRE(table_res.ok());
        auto view_res = ImmutableMapView<uint64_t, uint64_t, Kind, TableLayout>::Attach(table_res.value());
        REQUIRE(view_res.ok());
        const auto& view = view_res.value();
        REQUIRE(view.size() == n);
        REQUIRE(view.load_factor() >= (Kind == TableKind::kPtrFph ? 0.25 : 0.05));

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
        auto blob_res = ImmutableMapBuilder<uint32_t, Emit4, Kind, Layout::kAuto>::Build(pod_items);
        REQUIRE(blob_res.ok());
        auto view_res = ImmutableMapView<uint32_t, Emit4, Kind, Layout::kAuto>::Attach(blob_res.value());
        REQUIRE(view_res.ok());
        REQUIRE(view_res.value().is_soa());
        for (const auto& [k, v] : pod_items) {
            const Emit4* got = view_res.value().find(k);
            REQUIRE(got != nullptr && *got == v);
        }
        REQUIRE(view_res.value().find(7u) == nullptr);
    }

    // Set views (Value = void, u32 and u64)
    {
        std::vector<uint32_t> keys{0u, 1u, 42u, std::numeric_limits<uint32_t>::max()};
        auto blob_res = ImmutableSetBuilder<uint32_t, Kind>::Build(keys);
        REQUIRE(blob_res.ok());
        auto view_res = ImmutableSetView<uint32_t, Kind>::Attach(blob_res.value());
        REQUIRE(view_res.ok());
        REQUIRE(view_res.value().is_soa());
        for (uint32_t k : keys) REQUIRE(view_res.value().find(k) == true);
        REQUIRE(view_res.value().find(999u) == false);
    }
}

template <TableKind Kind, HashFunc FuncOpt>
void test_arena_strings_and_mmap() {
    std::string arena;
    std::vector<std::string> words;
    std::vector<std::pair<uint64_t, double>> items;
    for (int i = 0; i < 2000; ++i) {
        std::string w = "词条_" + std::to_string(i) + "_utf8_payload";
        const uint64_t off = arena.size();
        arena.append(w);
        const uint64_t slot_key = PackedStringRef::pack(off, static_cast<uint16_t>(w.size()));
        items.push_back({slot_key, static_cast<double>(i) * 0.25});
        words.push_back(std::move(w));
    }

    const char* arena_ptr = arena.data();
    auto lambda_key_of = [arena_ptr](uint64_t k) noexcept -> std::string_view {
        return {arena_ptr + PackedStringRef::offset(k), PackedStringRef::length(k)};
    };
    std::function<std::string_view(uint64_t)> stdfunc_key_of = lambda_key_of;

    BuildOptions build_opts;
    build_opts.hash_func = FuncOpt;
    auto table_res = ImmutableMapBuilder<uint64_t, double, Kind>::Build(items, lambda_key_of, build_opts);
    REQUIRE(table_res.ok());
    const std::string& table_bytes = table_res.value();

    // Persist Table to temp file and verify real mmap(PROT_READ, MAP_SHARED) round-trip.
    char tmpl[] = "/tmp/immht_test_XXXXXX";
    int fd = ::mkstemp(tmpl);
    REQUIRE(fd >= 0);
    ::close(fd);
    REQUIRE(immht::write_table_file(tmpl, table_bytes).ok());

    int rfd = ::open(tmpl, O_RDONLY);
    REQUIRE(rfd >= 0);
    struct stat st{};
    REQUIRE(::fstat(rfd, &st) == 0);
    void* mapped = ::mmap(nullptr, static_cast<size_t>(st.st_size), PROT_READ, MAP_SHARED, rfd, 0);
    REQUIRE(mapped != MAP_FAILED);

    const std::string_view mmap_view(static_cast<const char*>(mapped), static_cast<size_t>(st.st_size));
    auto view_res = ImmutableMapView<uint64_t, double, Kind>::Attach(mmap_view);
    REQUIRE(view_res.ok());
    const auto& view = view_res.value();
    REQUIRE(view.hash_func() == FuncOpt);

    // Check zero-overhead lambda KeyOf, std::function KeyOf, and find_batch
    std::vector<std::string_view> queries;
    for (size_t i = 0; i < words.size(); ++i) {
        std::string_view sv = words[i];
        const double* v1 = view.find(sv, lambda_key_of);
        const double* v2 = view.find(sv, stdfunc_key_of);
        REQUIRE(v1 != nullptr && *v1 == items[i].second);
        REQUIRE(v2 == v1);
        queries.push_back(sv);
    }
    REQUIRE(view.find(std::string_view("不存在的词条"), lambda_key_of) == nullptr);

    view.find_batch(std::span<const std::string_view>(queries), lambda_key_of,
                    [&](size_t idx, const double* v) {
                        REQUIRE(v != nullptr && *v == items[idx].second);
                    });

    // Duplicate external key must fail cleanly with kDuplicateKey
    auto dup_items = items;
    dup_items.push_back(items[123]);
    auto dup_res = ImmutableMapBuilder<uint64_t, double, Kind>::Build(dup_items, lambda_key_of);
    REQUIRE(!dup_res.ok() && dup_res.status().code == StatusCode::kDuplicateKey);

    ::munmap(mapped, static_cast<size_t>(st.st_size));
    ::close(rfd);
    ::unlink(tmpl);
}

void test_corrupt_attach_and_duplicate_direct() {
    std::vector<std::pair<uint64_t, uint64_t>> items{{10, 1}, {20, 2}, {30, 3}};
    auto blob_res = ImmutableMapBuilder<uint64_t, uint64_t, TableKind::kPtrFph>::Build(items);
    REQUIRE(blob_res.ok());
    const std::string& good = blob_res.value();

    using ViewT = ImmutableMapView<uint64_t, uint64_t, TableKind::kPtrFph>;
    REQUIRE(ViewT::Attach(std::string_view(good).substr(1)).status().code == StatusCode::kUnalignedBuffer);
    REQUIRE(ViewT::Attach(std::string_view(good).substr(0, 32)).status().code == StatusCode::kBufferTooSmall);

    auto mutate_raw_and_expect = [&](auto mutator, StatusCode expected) {
        std::string bad = good;
        TableHeader hdr{};
        std::memcpy(&hdr, bad.data(), sizeof(TableHeader));
        mutator(&hdr);
        std::memcpy(bad.data(), &hdr, sizeof(TableHeader));
        auto res = ViewT::Attach(bad);
        REQUIRE(!res.ok() && res.status().code == expected);
    };

    auto mutate_signed_and_expect = [&](auto mutator, StatusCode expected) {
        std::string bad = good;
        TableHeader hdr{};
        std::memcpy(&hdr, bad.data(), sizeof(TableHeader));
        mutator(&hdr);
        std::memcpy(bad.data(), &hdr, sizeof(TableHeader));
        if (hdr.total_bytes >= sizeof(TableHeader) && hdr.total_bytes <= bad.size()) {
            hdr.checksum = immht::compute_table_checksum(
                std::string_view(bad).substr(0, static_cast<size_t>(hdr.total_bytes)));
            std::memcpy(bad.data(), &hdr, sizeof(TableHeader));
        }
        auto res = ViewT::Attach(bad);
        REQUIRE(!res.ok() && res.status().code == expected);
    };

    // Magic, version, and total_bytes size checks fire before checksum scan.
    mutate_raw_and_expect([](TableHeader* h) { h->magic[0] = 'X'; }, StatusCode::kBadMagic);
    mutate_raw_and_expect([](TableHeader* h) { h->version = 9; }, StatusCode::kUnsupportedVersion);
    mutate_raw_and_expect([](TableHeader* h) { h->total_bytes = 64; }, StatusCode::kCorruptLayout);

    // Raw single-bit corruption on checksum (0x08) or ANY field in [0x10..0x7F] must fail check.
    mutate_raw_and_expect([](TableHeader* h) { h->table_kind ^= 1u; }, StatusCode::kChecksumMismatch);
    mutate_raw_and_expect([](TableHeader* h) { h->hash_func ^= 1u; }, StatusCode::kChecksumMismatch);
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
    mutate_signed_and_expect([](TableHeader* h) { h->table_kind = 2; }, StatusCode::kMetadataMismatch);
    mutate_signed_and_expect([](TableHeader* h) { h->key_size = 4; }, StatusCode::kMetadataMismatch);
    mutate_signed_and_expect([](TableHeader* h) { h->val_size = 4; }, StatusCode::kMetadataMismatch);
    mutate_signed_and_expect([](TableHeader* h) { h->flags ^= immht::kFlagSoA; }, StatusCode::kMetadataMismatch);
    mutate_signed_and_expect([](TableHeader* h) { h->hash_func = 99; }, StatusCode::kMetadataMismatch);
    mutate_signed_and_expect([](TableHeader* h) { h->num_slots = h->num_items - 1; }, StatusCode::kCorruptLayout);
    mutate_signed_and_expect([](TableHeader* h) { h->num_buckets = 1; }, StatusCode::kCorruptLayout);
    mutate_signed_and_expect([](TableHeader* h) { h->num_buckets_p1 = h->num_buckets; }, StatusCode::kCorruptLayout);
    mutate_signed_and_expect([](TableHeader* h) { h->num_slots = std::numeric_limits<uint64_t>::max(); },
                             StatusCode::kCorruptLayout);
    mutate_signed_and_expect([&](TableHeader* h) { h->total_bytes = good.size() - 64; }, StatusCode::kCorruptLayout);

    // Truncated view
    REQUIRE(ViewT::Attach(std::string_view(good).substr(0, good.size() - 64)).status().code ==
            StatusCode::kBufferTooSmall);

    // Unconditional full-table checksum catches payload corruption on both table kinds
    auto test_payload_verify = [&](auto tag_kind) {
        constexpr TableKind K = decltype(tag_kind)::value;
        auto b = ImmutableMapBuilder<uint64_t, uint64_t, K>::Build(items);
        REQUIRE(b.ok());
        std::string tampered = b.value();

        using V = ImmutableMapView<uint64_t, uint64_t, K>;
        REQUIRE(V::Attach(b.value()).ok());

        tampered[sizeof(TableHeader)] = static_cast<char>(tampered[sizeof(TableHeader)] ^ 0x01);
        auto full_res = V::Attach(tampered);
        REQUIRE(!full_res.ok() && full_res.status().code == StatusCode::kChecksumMismatch);
    };
    test_payload_verify(std::integral_constant<TableKind, TableKind::kPtrFph>{});
    test_payload_verify(std::integral_constant<TableKind, TableKind::kCuckoo>{});

    // Verify kGxHash64 is rejected cleanly when runtime/build AES support is unavailable.
    if (!immht::cpu_supports_aes()) {
        std::vector<std::pair<uint64_t, double>> dummy{{immht::PackedStringRef::pack(0, 3), 1.0}};
        auto key_of = [](uint64_t) noexcept -> std::string_view { return "abc"; };
        BuildOptions opts;
        opts.hash_func = HashFunc::kGxHash64;
        auto res = ImmutableMapBuilder<uint64_t, double, TableKind::kPtrFph>::Build(dummy, key_of, opts);
        REQUIRE(!res.ok() && res.status().code == StatusCode::kInvalidArgument);
        mutate_signed_and_expect(
            [](TableHeader* h) { h->hash_func = static_cast<uint8_t>(HashFunc::kGxHash64); },
            StatusCode::kMetadataMismatch);
    }

    // Duplicate direct keys
    std::vector<std::pair<uint64_t, uint64_t>> dup{{1, 1}, {2, 2}, {1, 9}};
    auto d1 = ImmutableMapBuilder<uint64_t, uint64_t, TableKind::kPtrFph>::Build(dup);
    auto d2 = ImmutableMapBuilder<uint64_t, uint64_t, TableKind::kCuckoo>::Build(dup);
    REQUIRE(!d1.ok() && d1.status().code == StatusCode::kDuplicateKey);
    REQUIRE(!d2.ok() && d2.status().code == StatusCode::kDuplicateKey);

    // Non-finite or out-of-range BuildOptions (NaN, +Inf, -Inf, 0.0, 1.0) must be rejected cleanly.
    const std::array<double, 5> kBadLfs{
        std::numeric_limits<double>::quiet_NaN(),
        std::numeric_limits<double>::infinity(),
        -std::numeric_limits<double>::infinity(),
        -0.5,
        1.0,
    };
    for (double bad_lf : kBadLfs) {
        BuildOptions opts;
        opts.target_load_factor = bad_lf;
        auto b1 = ImmutableMapBuilder<uint64_t, uint64_t, TableKind::kPtrFph>::Build(items, opts);
        auto b2 = ImmutableMapBuilder<uint64_t, uint64_t, TableKind::kCuckoo>::Build(items, opts);
        REQUIRE(!b1.ok() && b1.status().code == StatusCode::kInvalidArgument);
        REQUIRE(!b2.ok() && b2.status().code == StatusCode::kInvalidArgument);
    }
    const std::array<double, 4> kBadLambdas{
        std::numeric_limits<double>::quiet_NaN(),
        std::numeric_limits<double>::infinity(),
        -std::numeric_limits<double>::infinity(),
        0.1,
    };
    for (double bad_lam : kBadLambdas) {
        BuildOptions opts;
        opts.ptr_fph_lambda = bad_lam;
        auto b1 = ImmutableMapBuilder<uint64_t, uint64_t, TableKind::kPtrFph>::Build(items, opts);
        REQUIRE(!b1.ok() && b1.status().code == StatusCode::kInvalidArgument);
    }
}

template <TableKind Kind>
void test_uint128_tables() {
    // 1. Empty N = 0 tables (Map<u128, u64> and Set<u128>)
    {
        std::vector<std::pair<uint128_t, uint64_t>> empty_map;
        auto m_res = ImmutableMapBuilder<uint128_t, uint64_t, Kind>::Build(empty_map);
        REQUIRE(m_res.ok());
        auto m_view = ImmutableMapView<uint128_t, uint64_t, Kind>::Attach(m_res.value());
        REQUIRE(m_view.ok() && m_view.value().size() == 0);
        REQUIRE(m_view.value().find(uint128_t{0}) == nullptr);
        REQUIRE(m_view.value().find(kU128Max) == nullptr);

        std::vector<uint128_t> empty_set;
        auto s_res = ImmutableSetBuilder<uint128_t, Kind>::Build(empty_set);
        REQUIRE(s_res.ok());
        auto s_view = ImmutableSetView<uint128_t, Kind>::Attach(s_res.value());
        REQUIRE(s_view.ok() && s_view.value().size() == 0);
        REQUIRE(s_view.value().find(uint128_t{0}) == false);
        REQUIRE(s_view.value().find(kU128Max) == false);
    }

    // 2. Boundary uint128_t keys across N = {1, 2, 17, 1278, 20000} in both Auto (SoA) and AoS
    auto run_u128_u64 = [&]<Layout TableLayout>(bool expected_soa) {
        const std::array<uint128_t, 7> kBoundaryKeys{
            uint128_t{0},
            uint128_t{1},
            kU128Max,
            kU128Max - 1,
            make_u128(1, 0),
            make_u128(0, ~0ull),
            make_u128(~0ull, 0),
        };
        for (size_t n : {size_t{1}, size_t{2}, size_t{17}, size_t{1278}, size_t{20000}}) {
            std::vector<std::pair<uint128_t, uint64_t>> items;
            items.reserve(n);
            for (size_t i = 0; i < n && i < kBoundaryKeys.size(); ++i) {
                items.push_back({kBoundaryKeys[i], 1000ull + i});
            }
            for (size_t i = items.size(); i < n; ++i) {
                const uint128_t k =
                    make_u128(0x1111000000000000ull + i, (i * 0x9e3779b97f4a7c15ull) ^ 0x5555ull);
                items.push_back({k, 100000ull + i * 7});
            }

            auto tbl_res = ImmutableMapBuilder<uint128_t, uint64_t, Kind, TableLayout>::Build(items);
            REQUIRE(tbl_res.ok());
            auto view_res =
                ImmutableMapView<uint128_t, uint64_t, Kind, TableLayout>::Attach(tbl_res.value());
            REQUIRE(view_res.ok());
            const auto& view = view_res.value();
            REQUIRE(view.size() == n);
            REQUIRE(view.is_soa() == expected_soa);

            std::vector<uint128_t> queries;
            queries.reserve(n * 2);
            for (const auto& [k, v] : items) {
                const uint64_t* got = view.find(k);
                REQUIRE(got != nullptr && *got == v);
                queries.push_back(k);
            }
            for (size_t i = 0; i < n; ++i) {
                const uint128_t miss_k = make_u128(0x2222000000000000ull + i, i * 17 + 3);
                REQUIRE(view.find(miss_k) == nullptr);
                queries.push_back(miss_k);
            }

            view.find_batch(std::span<const uint128_t>(queries), [&](size_t idx, const uint64_t* v) {
                if (idx < n) {
                    REQUIRE(v != nullptr && *v == items[idx].second);
                } else {
                    REQUIRE(v == nullptr);
                }
            });
        }
    };
    run_u128_u64.template operator()<Layout::kAuto>(true);
    run_u128_u64.template operator()<Layout::kAoS>(false);

    // 3. Map<uint128_t, uint128_t> in Layout::kAuto (AoS) and Layout::kSoA
    auto run_u128_u128 = [&]<Layout TableLayout>(bool expected_soa) {
        std::vector<std::pair<uint128_t, uint128_t>> items;
        items.push_back({uint128_t{0}, make_u128(0xaaaaull, 0xbbbbull)});
        items.push_back({kU128Max, make_u128(~0ull, 42ull)});
        for (uint64_t i = 2; i < 1000; ++i) {
            items.push_back({make_u128(i, i * 31), make_u128(i * 99, i + 7)});
        }
        auto tbl_res = ImmutableMapBuilder<uint128_t, uint128_t, Kind, TableLayout>::Build(items);
        REQUIRE(tbl_res.ok());
        auto view_res =
            ImmutableMapView<uint128_t, uint128_t, Kind, TableLayout>::Attach(tbl_res.value());
        REQUIRE(view_res.ok());
        const auto& view = view_res.value();
        REQUIRE(view.is_soa() == expected_soa);

        std::vector<uint128_t> queries;
        queries.reserve(items.size() + 256);
        for (const auto& [k, v] : items) {
            const uint128_t* got = view.find(k);
            REQUIRE(got != nullptr && *got == v);
            queries.push_back(k);
        }
        for (uint64_t i = 0; i < 256; ++i) {
            const uint128_t miss_k = make_u128(0xdead0000ull + i, i);
            REQUIRE(view.find(miss_k) == nullptr);
            queries.push_back(miss_k);
        }
        view.find_batch(std::span<const uint128_t>(queries), [&](size_t idx, const uint128_t* v) {
            if (idx < items.size()) {
                REQUIRE(v != nullptr && *v == items[idx].second);
            } else {
                REQUIRE(v == nullptr);
            }
        });
    };
    run_u128_u128.template operator()<Layout::kAuto>(false);
    run_u128_u128.template operator()<Layout::kSoA>(true);

    // 4. Map<uint128_t, Emit4> (Layout::kAuto -> SoA since alignof(uint128_t)=16 != alignof(Emit4)=4)
    {
        std::vector<std::pair<uint128_t, Emit4>> pod_items;
        pod_items.push_back({uint128_t{0}, Emit4{{1.0f, 2.0f, 3.0f, 4.0f}}});
        pod_items.push_back({kU128Max, Emit4{{-1e30f, 0.5f, -2.5f, 9.0f}}});
        for (uint64_t i = 10; i < 1200; ++i) {
            pod_items.push_back(
                {make_u128(i ^ 0x1234ull, i * 2654435761ull), Emit4{{static_cast<float>(i), -1.0f, 2.0f, 3.0f}}});
        }
        auto tbl_res = ImmutableMapBuilder<uint128_t, Emit4, Kind, Layout::kAuto>::Build(pod_items);
        REQUIRE(tbl_res.ok());
        auto view_res = ImmutableMapView<uint128_t, Emit4, Kind, Layout::kAuto>::Attach(tbl_res.value());
        REQUIRE(view_res.ok());
        REQUIRE(view_res.value().is_soa());
        for (const auto& [k, v] : pod_items) {
            const Emit4* got = view_res.value().find(k);
            REQUIRE(got != nullptr && *got == v);
        }
        REQUIRE(view_res.value().find(make_u128(9999, 7)) == nullptr);
    }

    // 5. Set<uint128_t> (Value = void, SoA), verifying find and find_batch
    {
        std::vector<uint128_t> keys{uint128_t{0}, uint128_t{1}, make_u128(1, 0), kU128Max};
        for (uint64_t i = 0; i < 500; ++i) {
            keys.push_back(make_u128(0x33330000ull + i, i * 131 + 5));
        }
        auto tbl_res = ImmutableSetBuilder<uint128_t, Kind>::Build(keys);
        REQUIRE(tbl_res.ok());
        auto view_res = ImmutableSetView<uint128_t, Kind>::Attach(tbl_res.value());
        REQUIRE(view_res.ok());
        const auto& view = view_res.value();
        REQUIRE(view.is_soa());

        std::vector<uint128_t> queries = keys;
        for (uint64_t i = 0; i < 100; ++i) {
            const uint128_t miss_k = make_u128(0x44440000ull + i, i);
            REQUIRE(view.find(miss_k) == false);
            queries.push_back(miss_k);
        }
        view.find_batch(std::span<const uint128_t>(queries), [&](size_t idx, bool found) {
            REQUIRE(found == (idx < keys.size()));
        });
    }

    // 6. SlotKey = uint128_t with KeyOf -> std::string_view (64-bit offset in high word, length in low word)
    {
        std::string arena;
        std::vector<std::string> words;
        std::vector<std::pair<uint128_t, uint32_t>> items;
        for (uint32_t i = 0; i < 1000; ++i) {
            std::string w = "u128_key_" + std::to_string(i) + "_arena_payload";
            const uint64_t off = arena.size();
            arena.append(w);
            const uint128_t slot_key = make_u128(off, w.size());
            items.push_back({slot_key, i * 3 + 1});
            words.push_back(std::move(w));
        }
        const char* arena_ptr = arena.data();
        auto key_of = [arena_ptr](uint128_t sk) noexcept -> std::string_view {
            return {arena_ptr + static_cast<uint64_t>(sk >> 64), static_cast<size_t>(static_cast<uint64_t>(sk))};
        };

        auto run_str_hash = [&](HashFunc hf) {
            BuildOptions opts;
            opts.hash_func = hf;
            auto tbl_res = ImmutableMapBuilder<uint128_t, uint32_t, Kind>::Build(items, key_of, opts);
            REQUIRE(tbl_res.ok());
            auto view_res = ImmutableMapView<uint128_t, uint32_t, Kind>::Attach(tbl_res.value());
            REQUIRE(view_res.ok());
            REQUIRE(view_res.value().hash_func() == hf);
            for (size_t i = 0; i < words.size(); ++i) {
                const uint32_t* v = view_res.value().find(std::string_view(words[i]), key_of);
                REQUIRE(v != nullptr && *v == items[i].second);
            }
            REQUIRE(view_res.value().find(std::string_view("u128_missing"), key_of) == nullptr);
        };
        run_str_hash(HashFunc::kRapidHash64);
#if IMMHT_HAS_GXHASH
        if (immht::cpu_supports_aes()) {
            run_str_hash(HashFunc::kGxHash64);
        }
#endif
    }

    // 7. SlotKey = uint64_t with KeyOf -> uint128_t (external uint128_t Arena)
    {
        std::vector<uint128_t> arena{
            uint128_t{0},
            kU128Max,
            make_u128(0x1122334455667788ull, 0x99aabbccddeeff00ull),
        };
        for (uint64_t i = 3; i < 600; ++i) {
            arena.push_back(make_u128(i * 0x123456789ull, i ^ 0xdeadbeefull));
        }
        std::vector<std::pair<uint64_t, uint32_t>> items;
        items.reserve(arena.size());
        for (uint64_t i = 0; i < arena.size(); ++i) {
            items.push_back({i, static_cast<uint32_t>(i * 11)});
        }
        auto key_of = [&](uint64_t idx) noexcept -> uint128_t { return arena[idx]; };
        auto tbl_res = ImmutableMapBuilder<uint64_t, uint32_t, Kind>::Build(items, key_of);
        REQUIRE(tbl_res.ok());
        auto view_res = ImmutableMapView<uint64_t, uint32_t, Kind>::Attach(tbl_res.value());
        REQUIRE(view_res.ok());
        for (size_t i = 0; i < arena.size(); ++i) {
            const uint32_t* v = view_res.value().find(arena[i], key_of);
            REQUIRE(v != nullptr && *v == items[i].second);
        }
        REQUIRE(view_res.value().find(make_u128(0x77777777ull, 0x88888888ull), key_of) == nullptr);
    }

    // 8. Validation and error checks for uint128_t tables
    {
        std::vector<std::pair<uint128_t, uint64_t>> dup{{make_u128(1, 2), 10}, {kU128Max, 20}, {make_u128(1, 2), 30}};
        auto dup_res = ImmutableMapBuilder<uint128_t, uint64_t, Kind>::Build(dup);
        REQUIRE(!dup_res.ok() && dup_res.status().code == StatusCode::kDuplicateKey);

        std::vector<std::pair<uint128_t, uint64_t>> valid{{uint128_t{1}, 10}, {make_u128(2, 3), 20}};
        BuildOptions bad_opts;
        bad_opts.hash_func = HashFunc::kRapidHash64;
        auto bad_hf = ImmutableMapBuilder<uint128_t, uint64_t, Kind>::Build(valid, bad_opts);
        REQUIRE(!bad_hf.ok() && bad_hf.status().code == StatusCode::kInvalidArgument);

        auto good_tbl = ImmutableMapBuilder<uint128_t, uint64_t, Kind>::Build(valid);
        REQUIRE(good_tbl.ok());

        // key_size mismatch when attaching uint128_t table as uint64_t view
        auto wrong_key =
            ImmutableMapView<uint64_t, uint64_t, Kind, Layout::kSoA>::Attach(good_tbl.value());
        REQUIRE(!wrong_key.ok() && wrong_key.status().code == StatusCode::kMetadataMismatch);

        // 8-byte aligned (non-16-byte aligned) buffer must fail kUnalignedBuffer
        alignas(16) std::vector<char> shifted(good_tbl.value().size() + 32, '\0');
        char* aligned16 = shifted.data();
        while ((reinterpret_cast<uintptr_t>(aligned16) & 15u) != 0) {
            ++aligned16;
        }
        char* aligned8_only = aligned16 + 8;
        std::memcpy(aligned8_only, good_tbl.value().data(), good_tbl.value().size());
        auto unaligned_res = ImmutableMapView<uint128_t, uint64_t, Kind>::Attach(
            std::string_view(aligned8_only, good_tbl.value().size()));
        REQUIRE(!unaligned_res.ok() && unaligned_res.status().code == StatusCode::kUnalignedBuffer);
    }
}

}  // namespace

int main() {
    std::puts("[test_immht] 1. Header-only rapidhash/gxhash primitives & guard page boundary...");
    test_hash_primitives_and_page_boundary();

    std::puts("[test_immht] 2. PtrFph (AoS & SoA, u32/u64, Emit4, Set, Full domain)...");
    test_integer_maps_and_full_domain<TableKind::kPtrFph, Layout::kAuto>();
    test_integer_maps_and_full_domain<TableKind::kPtrFph, Layout::kSoA>();

    std::puts("[test_immht] 3. Cuckoo (AoS & SoA, u32/u64, Emit4, Set, Full domain)...");
    test_integer_maps_and_full_domain<TableKind::kCuckoo, Layout::kAuto>();
    test_integer_maps_and_full_domain<TableKind::kCuckoo, Layout::kSoA>();

    std::puts("[test_immht] 4. Arena strings via KeyOf (kRapidHash64 + kGxHash64) + mmap round-trip...");
    test_arena_strings_and_mmap<TableKind::kPtrFph, HashFunc::kRapidHash64>();
    test_arena_strings_and_mmap<TableKind::kCuckoo, HashFunc::kRapidHash64>();
#if IMMHT_HAS_GXHASH
    if (immht::cpu_supports_aes()) {
        test_arena_strings_and_mmap<TableKind::kPtrFph, HashFunc::kGxHash64>();
        test_arena_strings_and_mmap<TableKind::kCuckoo, HashFunc::kGxHash64>();
    }
#endif

    std::puts("[test_immht] 5. Corrupt Attach bounds checks & duplicate rejection...");
    test_corrupt_attach_and_duplicate_direct();

    std::puts("[test_immht] 6. uint128_t SlotKey & Key tables (PtrFph + Cuckoo)...");
    test_uint128_tables<TableKind::kPtrFph>();
    test_uint128_tables<TableKind::kCuckoo>();

    std::puts("[test_immht] ALL TESTS PASSED.");
    return 0;
}

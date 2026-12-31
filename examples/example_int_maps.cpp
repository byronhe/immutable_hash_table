#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <limits>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "immht/imm_map.hpp"

namespace {

using immht::uint128_t;

constexpr uint128_t make_u128(uint64_t hi, uint64_t lo) noexcept {
    return (uint128_t{hi} << 64) | uint128_t{lo};
}

template <immht::SlotKeyType K, immht::SlotKeyType V, immht::TableKind Kind>
void demo_int_map(const char* label, const std::vector<std::pair<K, V>>& items, K miss_key) {
    auto built = immht::ImmutableMapBuilder<K, V, Kind, immht::Layout::kAuto>::Build(items).value();
    auto view = immht::ImmutableMapView<K, V, Kind, immht::Layout::kAuto>::Attach(built).value();

    for (const auto& [k, expected] : items) {
        const V* got = view.find(k);
        if (!got || *got != expected) {
            std::cerr << label << ": lookup mismatch!\n";
            std::exit(1);
        }
    }
    if (view.find(miss_key) != nullptr) {
        std::cerr << label << ": unexpected hit on miss_key!\n";
        std::exit(1);
    }

    std::cout << std::left << std::setw(28) << label
              << " layout=" << (view.is_soa() ? "SoA" : "AoS")
              << "  N=" << std::setw(6) << view.size()
              << " LF=" << std::fixed << std::setprecision(3) << view.load_factor()
              << "  B/key=" << std::setprecision(2)
              << static_cast<double>(view.total_bytes()) / view.size() << "\n";
}

}  // namespace

int main() {
    std::cout << "=== immht Integer-to-Integer Map Examples ===\n\n";

    // 1. uint32_t -> uint32_t (AoS)
    {
        std::vector<std::pair<uint32_t, uint32_t>> items{
            {0u, 11u}, {1u, 22u}, {std::numeric_limits<uint32_t>::max(), 99u}};
        for (uint32_t i = 10; i < 1010; ++i) items.push_back({i * 2654435761u, i ^ 0x5555u});
        demo_int_map<uint32_t, uint32_t, immht::TableKind::kPtrFph>("u32 -> u32 (PtrFph)", items, 777u);
    }

    // 2. uint32_t -> uint64_t (SoA)
    {
        std::vector<std::pair<uint32_t, uint64_t>> items{
            {0u, 1000ull}, {std::numeric_limits<uint32_t>::max(), 999999999999ull}};
        for (uint32_t i = 10; i < 1010; ++i) items.push_back({i * 17u, uint64_t{i} * 1000003ull});
        demo_int_map<uint32_t, uint64_t, immht::TableKind::kPtrFph>("u32 -> u64 (PtrFph)", items, 888u);
    }

    // 3. uint64_t -> uint32_t (SoA)
    {
        std::vector<std::pair<uint64_t, uint32_t>> items{
            {0ull, 1u}, {std::numeric_limits<uint64_t>::max(), 42u}};
        for (uint64_t i = 10; i < 1010; ++i) items.push_back({i * 0x9e3779b97f4a7c15ull, static_cast<uint32_t>(i)});
        demo_int_map<uint64_t, uint32_t, immht::TableKind::kCuckoo>("u64 -> u32 (Cuckoo)", items, 999ull);
    }

    // 4. uint64_t -> uint64_t (AoS) with mmap round-trip + find_batch<16>
    {
        std::vector<std::pair<uint64_t, uint64_t>> items{
            {0ull, 101ull}, {std::numeric_limits<uint64_t>::max(), 202ull}};
        for (uint64_t i = 10; i < 1010; ++i) items.push_back({i * 0x517cc1b727220a95ull, i * 13});
        auto bytes = immht::ImmutableMapBuilder<uint64_t, uint64_t, immht::TableKind::kPtrFph>::Build(items).value();

        char tmpl[] = "/tmp/immht_ex_imap_XXXXXX";
        int wfd = ::mkstemp(tmpl);
        ::close(wfd);
        immht::write_table_file(tmpl, bytes);
        int rfd = ::open(tmpl, O_RDONLY);
        struct stat st {};
        ::fstat(rfd, &st);
        void* mapped = ::mmap(nullptr, static_cast<size_t>(st.st_size), PROT_READ, MAP_SHARED, rfd, 0);
        auto view = immht::ImmutableMapView<uint64_t, uint64_t, immht::TableKind::kPtrFph>::Attach(
                        std::string_view(static_cast<const char*>(mapped), static_cast<size_t>(st.st_size)))
                        .value();

        std::vector<uint64_t> batch_q{0ull, std::numeric_limits<uint64_t>::max(), 1234567ull};
        view.find_batch<16>(std::span<const uint64_t>(batch_q), [&](size_t idx, const uint64_t* v) {
            if ((idx < 2 && !v) || (idx == 2 && v != nullptr)) std::exit(1);
        });
        std::cout << std::left << std::setw(28) << "u64 -> u64 (PtrFph mmap)"
                  << " layout=" << (view.is_soa() ? "SoA" : "AoS")
                  << "  N=" << std::setw(6) << view.size()
                  << " LF=" << std::fixed << std::setprecision(3) << view.load_factor()
                  << "  B/key=" << std::setprecision(2)
                  << static_cast<double>(view.total_bytes()) / view.size() << "\n";

        ::munmap(mapped, static_cast<size_t>(st.st_size));
        ::close(rfd);
        ::unlink(tmpl);
    }

    // 5. uint128_t -> uint64_t (SoA)
    {
        std::vector<std::pair<uint128_t, uint64_t>> items{
            {uint128_t{0}, 10ull}, {~uint128_t{0}, 20ull}, {make_u128(1, 0), 30ull}};
        for (uint64_t i = 10; i < 1010; ++i) items.push_back({make_u128(i, i * 0x9e37ull), i});
        demo_int_map<uint128_t, uint64_t, immht::TableKind::kPtrFph>(
            "u128 -> u64 (PtrFph)", items, make_u128(0xdeadull, 0xbeefull));
    }

    // 6. uint128_t -> uint128_t (AoS)
    {
        std::vector<std::pair<uint128_t, uint128_t>> items{
            {uint128_t{0}, make_u128(1, 2)}, {~uint128_t{0}, make_u128(3, 4)}};
        for (uint64_t i = 10; i < 1010; ++i) {
            items.push_back({make_u128(i * 3, i * 7), make_u128(i * 11, i * 13)});
        }
        demo_int_map<uint128_t, uint128_t, immht::TableKind::kCuckoo>(
            "u128 -> u128 (Cuckoo)", items, make_u128(0xdeadull, 0xbeefull));
    }

    std::cout << "\nAll integer-to-integer map examples verified.\n";
    return 0;
}

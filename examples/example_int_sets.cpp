#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <limits>
#include <span>
#include <string_view>
#include <vector>

#include "immht/imm_map.hpp"

namespace {

using immht::uint128_t;

constexpr uint128_t make_u128(uint64_t hi, uint64_t lo) noexcept {
    return (uint128_t{hi} << 64) | uint128_t{lo};
}

}  // namespace

int main() {
    std::cout << "=== immht Integer-to-void Set Examples ===\n\n";

    // 1. Set<uint32_t> (PtrFph, SoA, zero Sentinel including 0 and UINT32_MAX)
    {
        std::vector<uint32_t> keys{0u, 1u, 42u, std::numeric_limits<uint32_t>::max()};
        for (uint32_t i = 100; i < 2100; ++i) keys.push_back(i * 2654435761u);

        auto bytes = immht::ImmutableSetBuilder<uint32_t, immht::TableKind::kPtrFph>::Build(keys).value();
        auto view = immht::ImmutableSetView<uint32_t, immht::TableKind::kPtrFph>::Attach(bytes).value();
        for (uint32_t k : keys) {
            if (!view.find(k)) return 1;
        }
        if (view.find(777u)) return 1;
        std::cout << "Set<u32>  (PtrFph)  layout=" << (view.is_soa() ? "SoA" : "AoS")
                  << " N=" << view.size() << " LF=" << std::fixed << std::setprecision(3)
                  << view.load_factor() << " B/key=" << std::setprecision(2)
                  << static_cast<double>(view.total_bytes()) / view.size() << "\n";
    }

    // 2. Set<uint64_t> (Cuckoo, mmap round-trip + find_batch<16>)
    {
        std::vector<uint64_t> keys{0ull, std::numeric_limits<uint64_t>::max()};
        for (uint64_t i = 100; i < 2100; ++i) keys.push_back(i * 0x9e3779b97f4a7c15ull);

        auto bytes = immht::ImmutableSetBuilder<uint64_t, immht::TableKind::kCuckoo>::Build(keys).value();
        char tmpl[] = "/tmp/immht_ex_iset_XXXXXX";
        int wfd = ::mkstemp(tmpl);
        ::close(wfd);
        immht::write_table_file(tmpl, bytes);
        int rfd = ::open(tmpl, O_RDONLY);
        struct stat st {};
        ::fstat(rfd, &st);
        void* mapped = ::mmap(nullptr, static_cast<size_t>(st.st_size), PROT_READ, MAP_SHARED, rfd, 0);
        auto view = immht::ImmutableSetView<uint64_t, immht::TableKind::kCuckoo>::Attach(
                        std::string_view(static_cast<const char*>(mapped), static_cast<size_t>(st.st_size)))
                        .value();

        size_t hits = 0;
        view.find_batch<16>(std::span<const uint64_t>(keys), [&](size_t, bool found) { hits += found; });
        if (hits != keys.size() || view.find(1234567ull)) return 1;
        std::cout << "Set<u64>  (Cuckoo)  layout=" << (view.is_soa() ? "SoA" : "AoS")
                  << " N=" << view.size() << " LF=" << std::fixed << std::setprecision(3)
                  << view.load_factor() << " B/key=" << std::setprecision(2)
                  << static_cast<double>(view.total_bytes()) / view.size()
                  << " (mmap verified)\n";

        ::munmap(mapped, static_cast<size_t>(st.st_size));
        ::close(rfd);
        ::unlink(tmpl);
    }

    // 3. Set<uint128_t> (PtrFph, 128-bit UUID/digest membership)
    {
        std::vector<uint128_t> keys{uint128_t{0}, ~uint128_t{0}, make_u128(1, 0)};
        for (uint64_t i = 100; i < 2100; ++i) {
            keys.push_back(make_u128(i ^ 0x123456789abcdef0ull, i * 0x517cc1b727220a95ull));
        }

        auto bytes = immht::ImmutableSetBuilder<uint128_t, immht::TableKind::kPtrFph>::Build(keys).value();
        auto view = immht::ImmutableSetView<uint128_t, immht::TableKind::kPtrFph>::Attach(bytes).value();
        for (uint128_t k : keys) {
            if (!view.find(k)) return 1;
        }
        if (view.find(make_u128(0xdeadbeefull, 0xcafebabeull))) return 1;
        std::cout << "Set<u128> (PtrFph)  layout=" << (view.is_soa() ? "SoA" : "AoS")
                  << " N=" << view.size() << " LF=" << std::fixed << std::setprecision(3)
                  << view.load_factor() << " B/key=" << std::setprecision(2)
                  << static_cast<double>(view.total_bytes()) / view.size() << "\n";
    }

    std::cout << "\nAll integer-to-void set examples verified.\n";
    return 0;
}

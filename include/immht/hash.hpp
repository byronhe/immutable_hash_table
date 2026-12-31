#pragma once

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#elif defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#else
#error "immht requires x86_64 (AES-NI) or aarch64/arm64 (ARMv8 Crypto + NEON)"
#endif

#if defined(__GNUC__) || defined(__clang__)
#define IMMHT_ALWAYS_INLINE inline __attribute__((always_inline))
#else
#define IMMHT_ALWAYS_INLINE inline
#endif

namespace immht {

/// Hash function identifier persisted in TableHeader.hash_id.
enum class HashId : uint8_t {
    kRapidMix64 = 1,
    kGxHash64 = 2,
};

inline constexpr uint64_t kRapidSecret0 = 0x2d358dccaa6c78a5ull;
inline constexpr uint64_t kRapidSecret1 = 0x8bb84b93962eacc9ull;

/// 64x64 -> 128 bit multiply-xor mixer matching rapidhash's rapid_mix.
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t rapid_mix(uint64_t a, uint64_t b) noexcept {
    __extension__ using u128 = unsigned __int128;
    u128 prod = static_cast<u128>(a) * static_cast<u128>(b);
    return static_cast<uint64_t>(prod) ^ static_cast<uint64_t>(prod >> 64);
}

/// Default integer hash function (HashId::kRapidMix64) for u32/u64 keys.
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t rapid_mix64(uint64_t x, uint64_t seed = 0) noexcept {
    return rapid_mix(x ^ seed ^ kRapidSecret0, kRapidSecret1);
}

/// Maps 64-bit hash into [0, range) using the high bits of a 128-bit product.
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t fastrange64(uint64_t hash, uint64_t range) noexcept {
    __extension__ using u128 = unsigned __int128;
    return static_cast<uint64_t>((static_cast<u128>(hash) * static_cast<u128>(range)) >> 64);
}

/// Extracts non-zero 8-bit fingerprint from low bits (disjoint from fastrange64 high bits).
[[nodiscard]] constexpr uint8_t tag8(uint64_t h) noexcept {
    uint8_t t = static_cast<uint8_t>(h & 0xFFu);
    return t ? t : 1u;
}

namespace detail {

#if defined(__x86_64__) || defined(_M_X64)
using AesBlock = __m128i;

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock make_u32x4(uint32_t e3, uint32_t e2, uint32_t e1, uint32_t e0) noexcept {
    return _mm_set_epi32(static_cast<int>(e3), static_cast<int>(e2),
                         static_cast<int>(e1), static_cast<int>(e0));
}

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock make_u64x2(uint64_t hi, uint64_t lo) noexcept {
    return _mm_set_epi64x(static_cast<long long>(hi), static_cast<long long>(lo));
}

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock make_zero_block() noexcept { return _mm_setzero_si128(); }

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock load_unaligned(const uint8_t* p) noexcept {
    return _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
}

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock load_aligned(const uint8_t* p) noexcept {
    return _mm_load_si128(reinterpret_cast<const __m128i*>(p));
}

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock bit_and(AesBlock a, AesBlock b) noexcept { return _mm_and_si128(a, b); }

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock add_len_bytes(AesBlock a, uint8_t len) noexcept {
    return _mm_add_epi8(a, _mm_set1_epi8(static_cast<char>(len)));
}

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock aesenc(AesBlock state, AesBlock key) noexcept {
    return _mm_aesenc_si128(state, key);
}

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock aesenclast(AesBlock state, AesBlock key) noexcept {
    return _mm_aesenclast_si128(state, key);
}

[[nodiscard]] IMMHT_ALWAYS_INLINE std::pair<uint64_t, uint64_t> block_to_u64x2(AesBlock b) noexcept {
    uint64_t lo = static_cast<uint64_t>(_mm_cvtsi128_si64(b));
    uint64_t hi = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(b, 8)));
    return {lo, hi};
}

#elif defined(__aarch64__) || defined(_M_ARM64)
using AesBlock = uint8x16_t;

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock make_u32x4(uint32_t e3, uint32_t e2, uint32_t e1, uint32_t e0) noexcept {
    const uint32x4_t v = {e0, e1, e2, e3};
    return vreinterpretq_u8_u32(v);
}

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock make_u64x2(uint64_t hi, uint64_t lo) noexcept {
    const uint64x2_t v = {lo, hi};
    return vreinterpretq_u8_u64(v);
}

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock make_zero_block() noexcept { return vdupq_n_u8(0); }

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock load_unaligned(const uint8_t* p) noexcept { return vld1q_u8(p); }

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock load_aligned(const uint8_t* p) noexcept { return vld1q_u8(p); }

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock bit_and(AesBlock a, AesBlock b) noexcept { return vandq_u8(a, b); }

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock add_len_bytes(AesBlock a, uint8_t len) noexcept {
    return vaddq_u8(a, vdupq_n_u8(len));
}

// Match x86 _mm_aesenc_si128(ShiftRows -> SubBytes -> MixColumns -> AddRoundKey):
// vaeseq_u8 does AddRoundKey -> ShiftRows -> SubBytes, so pass zero key then XOR round key after vaesmcq_u8.
[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock aesenc(AesBlock state, AesBlock key) noexcept {
    return veorq_u8(vaesmcq_u8(vaeseq_u8(state, vdupq_n_u8(0))), key);
}

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock aesenclast(AesBlock state, AesBlock key) noexcept {
    return veorq_u8(vaeseq_u8(state, vdupq_n_u8(0)), key);
}

[[nodiscard]] IMMHT_ALWAYS_INLINE std::pair<uint64_t, uint64_t> block_to_u64x2(AesBlock b) noexcept {
    const uint64x2_t v = vreinterpretq_u64_u8(b);
    return {vgetq_lane_u64(v, 0), vgetq_lane_u64(v, 1)};
}
#endif

// Exact in-bounds partial load for 1..15 bytes: never reads past ptr + len, avoiding both
// ASan out-of-bounds reports on heap/rodata strings and GCC -Warray-bounds warnings.
[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock gx_load_partial_safe(const uint8_t* ptr, size_t len) noexcept {
    if (len == 0) {
        return make_zero_block();
    }
    uint64_t lo = 0;
    uint64_t hi = 0;
    if (len >= 8) {
        std::memcpy(&lo, ptr, 8);
        if (len > 8) {
            uint64_t raw_hi = 0;
            std::memcpy(&raw_hi, ptr + len - 8, 8);
            hi = raw_hi >> ((16u - len) * 8u);
        }
    } else if (len >= 4) {
        uint32_t a = 0;
        uint32_t b = 0;
        std::memcpy(&a, ptr, 4);
        std::memcpy(&b, ptr + len - 4, 4);
        const uint64_t tail = (static_cast<uint64_t>(b) >> ((8u - len) * 8u)) << 32u;
        lo = static_cast<uint64_t>(a) | tail;
    } else {
        uint32_t v = ptr[0];
        if (len >= 2) {
            v |= static_cast<uint32_t>(ptr[1]) << 8u;
        }
        if (len == 3) {
            v |= static_cast<uint32_t>(ptr[2]) << 16u;
        }
        lo = v;
    }
    return add_len_bytes(make_u64x2(hi, lo), static_cast<uint8_t>(len));
}

[[nodiscard]] IMMHT_ALWAYS_INLINE AesBlock gx_compress_many(const uint8_t* p, size_t len) noexcept {
    if (len <= 16) {
        if (len == 16) {
            return add_len_bytes(load_unaligned(p), 16);
        }
        return gx_load_partial_safe(p, len);
    }
    if (len <= 32) {
        AesBlock v0 = load_unaligned(p);
        AesBlock v1 = gx_load_partial_safe(p + 16, len - 16);
        return aesenc(v0, v1);
    }
    if (len <= 48) {
        AesBlock v0 = load_unaligned(p);
        AesBlock v1 = load_unaligned(p + 16);
        AesBlock v2 = gx_load_partial_safe(p + 32, len - 32);
        return aesenc(aesenc(v0, v1), v2);
    }
    if (len <= 64) {
        AesBlock v0 = load_unaligned(p);
        AesBlock v1 = load_unaligned(p + 16);
        AesBlock v2 = load_unaligned(p + 32);
        AesBlock v3 = gx_load_partial_safe(p + 48, len - 48);
        return aesenc(aesenc(v0, v1), aesenc(v2, v3));
    }

    AesBlock s0 = make_u32x4(0xFC3BC28Eu, 0x89C222E5u, 0xB09D3E21u, 0xF2784542u);
    AesBlock s1 = make_u32x4(0x03FCE279u, 0xCB6B2E9Bu, 0xB361DC58u, 0x39136BD9u);
    AesBlock s2 = make_u32x4(0xD847B2B9u, 0x371599D3u, 0x62C9F097u, 0x9E3779B9u);
    AesBlock s3 = make_u32x4(0x2F5E17C3u, 0x6491A58Fu, 0x5018B372u, 0xC14F82A5u);
    AesBlock s4 = make_u32x4(0xA11202C9u, 0xB468BEA1u, 0xD75157A0u, 0x1452495Bu);
    AesBlock s5 = make_u32x4(0xB1293B33u, 0x05418592u, 0xD210D232u, 0xC6429B69u);
    AesBlock s6 = make_u32x4(0xBD3DC2B7u, 0xB87C4715u, 0x6A6C9527u, 0xAC2E0E4Eu);
    AesBlock s7 = make_u32x4(0xCC96ED16u, 0x74EAAA03u, 0x1E863F24u, 0xB2A8316Au);

    size_t rem = len;
    while (rem >= 128) {
        s0 = aesenc(s0, load_unaligned(p + 0));
        s1 = aesenc(s1, load_unaligned(p + 16));
        s2 = aesenc(s2, load_unaligned(p + 32));
        s3 = aesenc(s3, load_unaligned(p + 48));
        s4 = aesenc(s4, load_unaligned(p + 64));
        s5 = aesenc(s5, load_unaligned(p + 80));
        s6 = aesenc(s6, load_unaligned(p + 96));
        s7 = aesenc(s7, load_unaligned(p + 112));
        p += 128;
        rem -= 128;
    }

    AesBlock acc = aesenc(aesenc(aesenc(s0, s1), aesenc(s2, s3)),
                          aesenc(aesenc(s4, s5), aesenc(s6, s7)));
    while (rem >= 16) {
        acc = aesenc(acc, load_unaligned(p));
        p += 16;
        rem -= 16;
    }
    if (rem > 0) {
        acc = aesenc(acc, gx_load_partial_safe(p, rem));
    }
    return acc;
}

}  // namespace detail

/// 128-bit AES hash (x86 AES-NI and arm64 ARMv8 Crypto bit-exact), returning {lo64, hi64}.
[[nodiscard]] IMMHT_ALWAYS_INLINE std::pair<uint64_t, uint64_t> gxhash128_with_seed(const void* data, size_t len,
                                                                       uint64_t seed = 0) noexcept {
    const auto* p = static_cast<const uint8_t*>(data);
    detail::AesBlock h = (len == 0) ? detail::make_zero_block() : detail::gx_compress_many(p, len);
    h = detail::aesenc(h, detail::make_u64x2(static_cast<uint64_t>(len), seed));
    h = detail::aesenc(h, detail::make_u32x4(0xFC3BC28Eu, 0x89C222E5u, 0xB09D3E21u, 0xF2784542u));
    h = detail::aesenc(h, detail::make_u32x4(0x03FCE279u, 0xCB6B2E9Bu, 0xB361DC58u, 0x39136BD9u));
    h = detail::aesenc(h, detail::make_u32x4(0xD847B2B9u, 0x371599D3u, 0x62C9F097u, 0x9E3779B9u));
    h = detail::aesenclast(h, detail::make_u32x4(0x2F5E17C3u, 0x6491A58Fu, 0x5018B372u, 0xC14F82A5u));
    return detail::block_to_u64x2(h);
}

/// 64-bit AES hash (HashId::kGxHash64) for strings and byte slices.
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t gxhash64_with_seed(const void* data, size_t len,
                                                 uint64_t seed = 0) noexcept {
    return gxhash128_with_seed(data, len, seed).first;
}

/// Trait identifying byte-slice / string-like query keys routed to HashId::kGxHash64.
template <class Q>
concept ByteSliceKey =
    std::convertible_to<const Q&, std::string_view> ||
    std::convertible_to<const Q&, std::span<const std::byte>> ||
    std::convertible_to<const Q&, std::span<const uint8_t>> ||
    std::convertible_to<const Q&, std::span<const char>>;

/// Dispatches the compile-time default HashId for a given QueryKey type.
template <class Q>
[[nodiscard]] constexpr HashId default_hash_id_for_query() noexcept {
    if constexpr (ByteSliceKey<Q>) {
        return HashId::kGxHash64;
    } else {
        return HashId::kRapidMix64;
    }
}

/// Evaluates the table hash on any supported QueryKey (u32, u64, string_view, span).
template <class Q>
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t hash_query_key(const Q& q, uint64_t seed = 0) noexcept {
    using Decayed = std::remove_cvref_t<Q>;
    if constexpr (std::same_as<Decayed, uint32_t> || std::same_as<Decayed, uint64_t>) {
        return rapid_mix64(static_cast<uint64_t>(q), seed);
    } else if constexpr (std::convertible_to<const Q&, std::string_view>) {
        std::string_view sv = q;
        return gxhash64_with_seed(sv.data(), sv.size(), seed);
    } else if constexpr (std::convertible_to<const Q&, std::span<const std::byte>>) {
        std::span<const std::byte> sp = q;
        return gxhash64_with_seed(sp.data(), sp.size(), seed);
    } else if constexpr (std::convertible_to<const Q&, std::span<const uint8_t>>) {
        std::span<const uint8_t> sp = q;
        return gxhash64_with_seed(sp.data(), sp.size(), seed);
    } else {
        static_assert(std::convertible_to<const Q&, std::span<const char>>,
                      "Unsupported QueryKey type: expected uint32_t, uint64_t, string_view, or byte span");
        std::span<const char> sp = q;
        return gxhash64_with_seed(sp.data(), sp.size(), seed);
    }
}

}  // namespace immht

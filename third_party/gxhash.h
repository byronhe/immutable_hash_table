#ifndef GXHASH_H
#define GXHASH_H

#include <cstddef>
#include <cstdint>
#include <cstring>

#if defined(__SANITIZE_ADDRESS__)
#define GXHASH_UNDER_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define GXHASH_UNDER_ASAN 1
#else
#define GXHASH_UNDER_ASAN 0
#endif
#else
#define GXHASH_UNDER_ASAN 0
#endif

#if defined(__AES__)
#include <immintrin.h>
#elif defined(__ARM_NEON) || defined(__ARM_NEON__) || defined(__aarch64__)
#include <arm_neon.h>
#endif

#if defined(__GNUC__) || defined(__clang__)
#define GXHASH_INLINE inline __attribute__((always_inline))
#else
#define GXHASH_INLINE inline
#endif

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Warray-bounds"
#pragma GCC diagnostic ignored "-Wstringop-overread"
#endif

namespace gxhash {
namespace detail {

#if defined(__AES__)

#if defined(HAVE_AVX2) && defined(__VAES__)
using state = __m256i;

GXHASH_INLINE state create_empty() noexcept {
    return _mm256_setzero_si256();
}

GXHASH_INLINE state load_unaligned(const state* p) noexcept {
    return _mm256_loadu_si256(p);
}

GXHASH_INLINE bool check_same_page(const state* ptr) noexcept {
    const uintptr_t address = reinterpret_cast<uintptr_t>(ptr);
    const uintptr_t offset_within_page = address & 0xFFFu;
    return offset_within_page <= (4096u - sizeof(state) - 1u);
}

GXHASH_INLINE state get_partial_safe(const uint8_t* data, size_t len) noexcept {
    uint8_t buffer[sizeof(state)] = {0};
    if (len > 0) {
        std::memcpy(buffer, data, len);
    }
    return _mm256_loadu_si256(reinterpret_cast<const state*>(buffer));
}

GXHASH_INLINE state get_partial(const state* p, intptr_t len) noexcept {
    state partial;
#if !GXHASH_UNDER_ASAN
    if (check_same_page(p)) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        const state indices = _mm256_set_epi8(
            31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16,
            15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
#else
        const state indices = _mm256_set_epi8(
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31);
#endif
        const state mask = _mm256_cmpgt_epi8(_mm256_set1_epi8(static_cast<char>(len)), indices);
        partial = _mm256_and_si256(_mm256_loadu_si256(p), mask);
    } else
#endif
    {
        partial = get_partial_safe(reinterpret_cast<const uint8_t*>(p), static_cast<size_t>(len));
    }

    // Prevents padded zeroes from introducing bias
    return _mm256_add_epi32(partial, _mm256_set1_epi32(static_cast<int>(len)));
}

GXHASH_INLINE state compress(state a, state b) noexcept {
    const state keys_1 = _mm256_set_epi32(
        static_cast<int>(0xFC3BC28Eu), static_cast<int>(0x89C222E5u),
        static_cast<int>(0xB09D3E21u), static_cast<int>(0xF2784542u),
        static_cast<int>(0x4155EE07u), static_cast<int>(0xC897CCE2u),
        static_cast<int>(0x780AF2C3u), static_cast<int>(0x8A72B781u));
    const state keys_2 = _mm256_set_epi32(
        static_cast<int>(0x03FCE279u), static_cast<int>(0xCB6B2E9Bu),
        static_cast<int>(0xB361DC58u), static_cast<int>(0x39136BD9u),
        static_cast<int>(0x7A83D76Bu), static_cast<int>(0xB1E8F9F0u),
        static_cast<int>(0x028925A8u), static_cast<int>(0x3B9A4E71u));

    b = _mm256_aesenc_epi128(b, keys_1);
    b = _mm256_aesenc_epi128(b, keys_2);

    return _mm256_aesenclast_epi128(a, b);
}

GXHASH_INLINE state compress_fast(state a, state b) noexcept {
    return _mm256_aesenc_epi128(a, b);
}

GXHASH_INLINE state finalize(state hash, uint32_t seed) noexcept {
    const state keys_1 = _mm256_set_epi32(
        static_cast<int>(0x713B01D0u), static_cast<int>(0x8F2F35DBu),
        static_cast<int>(0xAF163956u), static_cast<int>(0x85459F85u),
        static_cast<int>(0xB49D3E21u), static_cast<int>(0xF2784542u),
        static_cast<int>(0x2155EE07u), static_cast<int>(0xC197CCE2u));
    const state keys_2 = _mm256_set_epi32(
        static_cast<int>(0x1DE09647u), static_cast<int>(0x92CFA39Cu),
        static_cast<int>(0x3DD99ACAu), static_cast<int>(0xB89C054Fu),
        static_cast<int>(0xCB6B2E9Bu), static_cast<int>(0xC361DC58u),
        static_cast<int>(0x39136BD9u), static_cast<int>(0x7A83D76Fu));
    const state keys_3 = _mm256_set_epi32(
        static_cast<int>(0xC78B122Bu), static_cast<int>(0x5544B1B7u),
        static_cast<int>(0x689D2B7Du), static_cast<int>(0xD0012E32u),
        static_cast<int>(0xE2784542u), static_cast<int>(0x4155EE07u),
        static_cast<int>(0xC897CCE2u), static_cast<int>(0x780BF2C2u));

    hash = _mm256_aesenc_epi128(hash, _mm256_set1_epi32(static_cast<int>(seed)));
    hash = _mm256_aesenc_epi128(hash, keys_1);
    hash = _mm256_aesenc_epi128(hash, keys_2);
    hash = _mm256_aesenclast_epi128(hash, keys_3);

    return hash;
}

#else  // 128-bit SSE + AES-NI
using state = __m128i;

GXHASH_INLINE state create_empty() noexcept {
    return _mm_setzero_si128();
}

GXHASH_INLINE state load_unaligned(const state* p) noexcept {
    return _mm_loadu_si128(p);
}

GXHASH_INLINE bool check_same_page(const state* ptr) noexcept {
    const uintptr_t address = reinterpret_cast<uintptr_t>(ptr);
    const uintptr_t offset_within_page = address & 0xFFFu;
    return offset_within_page <= (4096u - sizeof(state) - 1u);
}

GXHASH_INLINE state get_partial_safe(const uint8_t* data, size_t len) noexcept {
    uint8_t buffer[sizeof(state)] = {0};
    if (len > 0) {
        std::memcpy(buffer, data, len);
    }
    return _mm_loadu_si128(reinterpret_cast<const state*>(buffer));
}

GXHASH_INLINE state get_partial(const state* p, int len) noexcept {
    state partial;
#if !GXHASH_UNDER_ASAN
    if (check_same_page(p)) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        const state indices = _mm_set_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
#else
        const state indices = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
#endif
        const state mask = _mm_cmpgt_epi8(_mm_set1_epi8(static_cast<char>(len)), indices);
        const state d = _mm_loadu_si128(p);
        partial = _mm_and_si128(d, mask);
    } else
#endif
    {
        partial = get_partial_safe(reinterpret_cast<const uint8_t*>(p), static_cast<size_t>(len));
    }

    // Prevents padded zeroes from introducing bias
    return _mm_add_epi8(partial, _mm_set1_epi8(static_cast<char>(len)));
}

GXHASH_INLINE state compress(state a, state b) noexcept {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    const state keys_1 = _mm_set_epi32(
        static_cast<int>(0xF2784542u), static_cast<int>(0xB09D3E21u),
        static_cast<int>(0x89C222E5u), static_cast<int>(0xFC3BC28Eu));
    const state keys_2 = _mm_set_epi32(
        static_cast<int>(0x39136BD9u), static_cast<int>(0xB361DC58u),
        static_cast<int>(0xCB6B2E9Bu), static_cast<int>(0x03FCE279u));
#else
    const state keys_1 = _mm_set_epi32(
        static_cast<int>(0xFC3BC28Eu), static_cast<int>(0x89C222E5u),
        static_cast<int>(0xB09D3E21u), static_cast<int>(0xF2784542u));
    const state keys_2 = _mm_set_epi32(
        static_cast<int>(0x03FCE279u), static_cast<int>(0xCB6B2E9Bu),
        static_cast<int>(0xB361DC58u), static_cast<int>(0x39136BD9u));
#endif

    b = _mm_aesenc_si128(b, keys_1);
    b = _mm_aesenc_si128(b, keys_2);

    return _mm_aesenclast_si128(a, b);
}

GXHASH_INLINE state compress_fast(state a, state b) noexcept {
    return _mm_aesenc_si128(a, b);
}

GXHASH_INLINE state finalize(state hash, uint32_t seed) noexcept {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    const state keys_1 = _mm_set_epi32(
        static_cast<int>(0xE37845F2u), static_cast<int>(0xB09D2F61u),
        static_cast<int>(0x89F216D5u), static_cast<int>(0x5A3BC47Eu));
    const state keys_2 = _mm_set_epi32(
        static_cast<int>(0x3D423129u), static_cast<int>(0xDE3A74DBu),
        static_cast<int>(0x6EA75BBAu), static_cast<int>(0xE7554D6Fu));
    const state keys_3 = _mm_set_epi32(
        static_cast<int>(0x444DF600u), static_cast<int>(0x790FC729u),
        static_cast<int>(0xA735B3F2u), static_cast<int>(0xC992E848u));
#else
    const state keys_1 = _mm_set_epi32(
        static_cast<int>(0x5A3BC47Eu), static_cast<int>(0x89F216D5u),
        static_cast<int>(0xB09D2F61u), static_cast<int>(0xE37845F2u));
    const state keys_2 = _mm_set_epi32(
        static_cast<int>(0xE7554D6Fu), static_cast<int>(0x6EA75BBAu),
        static_cast<int>(0xDE3A74DBu), static_cast<int>(0x3D423129u));
    const state keys_3 = _mm_set_epi32(
        static_cast<int>(0xC992E848u), static_cast<int>(0xA735B3F2u),
        static_cast<int>(0x790FC729u), static_cast<int>(0x444DF600u));
#endif

    hash = _mm_aesenc_si128(hash, _mm_set1_epi32(static_cast<int>(seed + 0xC992E848u)));
    hash = _mm_aesenc_si128(hash, keys_1);
    hash = _mm_aesenc_si128(hash, keys_2);
    hash = _mm_aesenclast_si128(hash, keys_3);

    return hash;
}
#endif  // HAVE_AVX2 && __VAES__

#elif defined(__ARM_NEON) || defined(__ARM_NEON__) || defined(__aarch64__)
using state = int8x16_t;

GXHASH_INLINE state create_empty() noexcept {
    return vdupq_n_s8(0);
}

GXHASH_INLINE state load_unaligned(const state* p) noexcept {
    return vld1q_s8(reinterpret_cast<const int8_t*>(p));
}

GXHASH_INLINE bool check_same_page(const state* ptr) noexcept {
    const uintptr_t address = reinterpret_cast<uintptr_t>(ptr);
    const uintptr_t offset_within_page = address & 0xFFFu;
    return offset_within_page <= (4096u - sizeof(state) - 1u);
}

GXHASH_INLINE state get_partial_safe(const uint8_t* data, size_t len) noexcept {
    uint8_t buffer[sizeof(state)] = {0};
    if (len > 0) {
        std::memcpy(buffer, data, len);
    }
    return vld1q_s8(reinterpret_cast<const int8_t*>(buffer));
}

GXHASH_INLINE state get_partial(const state* p, int len) noexcept {
    int8x16_t partial;
#if !GXHASH_UNDER_ASAN
    if (check_same_page(p)) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        static constexpr int8_t indices[] = {15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0};
#else
        static constexpr int8_t indices[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
#endif
        const uint8x16_t mask = vcgtq_s8(vdupq_n_s8(static_cast<int8_t>(len)), vld1q_s8(indices));
        partial = vandq_s8(load_unaligned(p), vreinterpretq_s8_u8(mask));
    } else
#endif
    {
        partial = get_partial_safe(reinterpret_cast<const uint8_t*>(p), static_cast<size_t>(len));
    }

    // Prevents padded zeroes from introducing bias
    return vreinterpretq_s8_u8(
        vaddq_u8(vreinterpretq_u8_s8(partial), vdupq_n_u8(static_cast<uint8_t>(len))));
}

GXHASH_INLINE uint8x16_t aes_encrypt(uint8x16_t data, uint8x16_t keys) noexcept {
    const uint8x16_t encrypted = vaeseq_u8(data, vdupq_n_u8(0));
    const uint8x16_t mixed = vaesmcq_u8(encrypted);
    return veorq_u8(mixed, keys);
}

GXHASH_INLINE uint8x16_t aes_encrypt_last(uint8x16_t data, uint8x16_t keys) noexcept {
    const uint8x16_t encrypted = vaeseq_u8(data, vdupq_n_u8(0));
    return veorq_u8(encrypted, keys);
}

GXHASH_INLINE state compress(state a, state b) noexcept {
    static constexpr uint32_t keys_1[4] = {0xFC3BC28Eu, 0x89C222E5u, 0xB09D3E21u, 0xF2784542u};
    static constexpr uint32_t keys_2[4] = {0x03FCE279u, 0xCB6B2E9Bu, 0xB361DC58u, 0x39136BD9u};

    uint8x16_t bu = vreinterpretq_u8_s8(b);
    bu = aes_encrypt(bu, vreinterpretq_u8_u32(vld1q_u32(keys_1)));
    bu = aes_encrypt(bu, vreinterpretq_u8_u32(vld1q_u32(keys_2)));

    return vreinterpretq_s8_u8(aes_encrypt_last(vreinterpretq_u8_s8(a), bu));
}

GXHASH_INLINE state compress_fast(state a, state b) noexcept {
    return vreinterpretq_s8_u8(aes_encrypt(vreinterpretq_u8_s8(a), vreinterpretq_u8_s8(b)));
}

GXHASH_INLINE state finalize(state hash, uint32_t seed) noexcept {
    static constexpr uint32_t keys_1[4] = {0x5A3BC47Eu, 0x89F216D5u, 0xB09D2F61u, 0xE37845F2u};
    static constexpr uint32_t keys_2[4] = {0xE7554D6Fu, 0x6EA75BBAu, 0xDE3A74DBu, 0x3D423129u};
    static constexpr uint32_t keys_3[4] = {0xC992E848u, 0xA735B3F2u, 0x790FC729u, 0x444DF600u};

    uint8x16_t hu = vreinterpretq_u8_s8(hash);
    hu = aes_encrypt(hu, vreinterpretq_u8_u32(vdupq_n_u32(seed + 0xC992E848u)));
    hu = aes_encrypt(hu, vreinterpretq_u8_u32(vld1q_u32(keys_1)));
    hu = aes_encrypt(hu, vreinterpretq_u8_u32(vld1q_u32(keys_2)));
    hu = aes_encrypt_last(hu, vreinterpretq_u8_u32(vld1q_u32(keys_3)));

    return vreinterpretq_s8_u8(hu);
}
#endif

#if defined(__AES__) || defined(__ARM_NEON) || defined(__ARM_NEON__) || defined(__aarch64__)
GXHASH_INLINE state gxhash_impl(const uint8_t* input, int len, uint32_t seed) noexcept {
    constexpr int VECTOR_SIZE = static_cast<int>(sizeof(state));
    const state* p = reinterpret_cast<const state*>(input);
    const state* v = p;
    state hash_vector = create_empty();

    if (len <= VECTOR_SIZE) {
        hash_vector = get_partial(v, len);
    } else {
        int remaining_blocks_count = len / VECTOR_SIZE;
        constexpr int UNROLL_FACTOR = 8;
        if (len >= VECTOR_SIZE * UNROLL_FACTOR) {
            const int unrollable_blocks_count =
                (len / (VECTOR_SIZE * UNROLL_FACTOR)) * UNROLL_FACTOR;
            const state* end_address = v + unrollable_blocks_count;

            while (v < end_address) {
                state v0 = load_unaligned(v++);
                const state v1 = load_unaligned(v++);
                const state v2 = load_unaligned(v++);
                const state v3 = load_unaligned(v++);
                const state v4 = load_unaligned(v++);
                const state v5 = load_unaligned(v++);
                const state v6 = load_unaligned(v++);
                const state v7 = load_unaligned(v++);

                v0 = compress_fast(v0, v1);
                v0 = compress_fast(v0, v2);
                v0 = compress_fast(v0, v3);
                v0 = compress_fast(v0, v4);
                v0 = compress_fast(v0, v5);
                v0 = compress_fast(v0, v6);
                v0 = compress_fast(v0, v7);

                hash_vector = compress(hash_vector, v0);
            }

            remaining_blocks_count -= unrollable_blocks_count;
        }

        const state* end_address = v + remaining_blocks_count;
        while (v < end_address) {
            const state v0 = load_unaligned(v++);
            hash_vector = compress(hash_vector, v0);
        }

        const int remaining_bytes = len % VECTOR_SIZE;
        if (remaining_bytes > 0) {
            const state partial_vector = get_partial(v, remaining_bytes);
            hash_vector = compress(hash_vector, partial_vector);
        }
    }

    return finalize(hash_vector, seed);
}
#endif

}  // namespace detail

#if defined(__AES__) || defined(__ARM_NEON) || defined(__ARM_NEON__) || defined(__aarch64__)
[[nodiscard]] GXHASH_INLINE uint32_t gxhash32(const uint8_t* input, int len, uint32_t seed) noexcept {
    const detail::state full_hash = detail::gxhash_impl(input, len, seed);
    uint32_t out = 0;
    std::memcpy(&out, &full_hash, sizeof(out));
    return out;
}

[[nodiscard]] GXHASH_INLINE uint64_t gxhash64(const uint8_t* input, int len, uint32_t seed) noexcept {
    const detail::state full_hash = detail::gxhash_impl(input, len, seed);
    uint64_t out = 0;
    std::memcpy(&out, &full_hash, sizeof(out));
    return out;
}
#endif

}  // namespace gxhash

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

#endif  // GXHASH_H

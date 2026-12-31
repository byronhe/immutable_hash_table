#pragma once

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <type_traits>

#include <rapidhash.h>

#if defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(__ARM_NEON) || \
    defined(__ARM_NEON__)
#define IMMHT_HAS_GXHASH 1
#include <gxhash.h>
#if defined(__linux__) && defined(__aarch64__)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif
#else
#define IMMHT_HAS_GXHASH 0
#endif

#if defined(__GNUC__) || defined(__clang__)
#define IMMHT_ALWAYS_INLINE inline __attribute__((always_inline))
#else
#define IMMHT_ALWAYS_INLINE inline
#endif

namespace immht {

/// Hash function identifier persisted in TableHeader.hash_id.
enum class HashId : uint8_t {
    kAuto = 0,
    kRapidMix64 = 1,
    kRapidHash64 = 2,
    kGxHash64 = 3,
};

/// Maps 64-bit hash into [0, range) using the high bits of a 128-bit product.
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t fastrange64(uint64_t hash, uint64_t range) noexcept {
    __extension__ using u128 = unsigned __int128;
    return static_cast<uint64_t>((static_cast<u128>(hash) * static_cast<u128>(range)) >> 64);
}

/// Extracts non-zero 8-bit fingerprint from low bits (disjoint from fastrange64 high bits).
[[nodiscard]] constexpr uint8_t tag8(uint64_t h) noexcept {
    const uint8_t t = static_cast<uint8_t>(h & 0xFFu);
    return t ? t : 1u;
}

/// Default integer hash function (HashId::kRapidMix64) wrapping vendored rapidhash.h rapid_mix.
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t rapid_mix64(uint64_t x, uint64_t seed = 0) noexcept {
    return ::rapid_mix(x ^ seed ^ rapid_secret[0], rapid_secret[1]);
}

/// Portable short/medium byte-slice hash (HashId::kRapidHash64) wrapping vendored rapidhashNano_withSeed.
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t rapidhash64_with_seed(const void* data, size_t len,
                                                                 uint64_t seed = 0) noexcept {
    static constexpr uint8_t kEmpty = 0;
    const void* ptr = (len == 0 && data == nullptr) ? &kEmpty : data;
    return ::rapidhashNano_withSeed(ptr, len, seed);
}

/// Portable bulk byte-slice hash for multi-MB table checksums wrapping vendored rapidhash_withSeed.
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t rapidhash64_bulk_with_seed(const void* data, size_t len,
                                                                      uint64_t seed = 0) noexcept {
    static constexpr uint8_t kEmpty = 0;
    const void* ptr = (len == 0 && data == nullptr) ? &kEmpty : data;
    return ::rapidhash_withSeed(ptr, len, seed);
}

#if IMMHT_HAS_GXHASH
/// Hardware-AES byte-slice hash (HashId::kGxHash64) wrapping header-only third_party/gxhash.h.
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t gxhash64_with_seed(const void* data, size_t len,
                                                              uint64_t seed = 0) noexcept {
    static constexpr uint8_t kEmptyPad[16]{};
    const uint8_t* ptr = (len == 0 || data == nullptr) ? kEmptyPad : static_cast<const uint8_t*>(data);
    const uint32_t seed32 = static_cast<uint32_t>(seed ^ (seed >> 32));
    return ::gxhash::gxhash64(ptr, static_cast<int>(len), seed32);
}
#endif

/// Returns true if the host CPU supports hardware AES acceleration at runtime (or enabled in build).
[[nodiscard]] inline bool cpu_supports_aes() noexcept {
#if !IMMHT_HAS_GXHASH
    return false;
#elif defined(__x86_64__) || defined(_M_X64)
    static const bool supported = []() noexcept {
#if defined(__GNUC__) && !defined(__clang__)
        __builtin_cpu_init();
#endif
        return __builtin_cpu_supports("aes") != 0;
    }();
    return supported;
#elif defined(__APPLE__) && defined(__aarch64__)
    return true;
#elif defined(__linux__) && defined(__aarch64__)
    static const bool supported = []() noexcept {
        return (::getauxval(AT_HWCAP) & HWCAP_AES) != 0;
    }();
    return supported;
#elif defined(__ARM_FEATURE_CRYPTO)
    return true;
#else
    return false;
#endif
}

/// Returns true if hash_id is a valid persisted hash function supported on this host CPU.
[[nodiscard]] inline bool hash_id_supported_on_platform(HashId id) noexcept {
    switch (id) {
        case HashId::kRapidMix64:
        case HashId::kRapidHash64:
            return true;
        case HashId::kGxHash64:
            return cpu_supports_aes();
        default:
            return false;
    }
}

/// Returns the default string/byte-slice hash chosen via runtime hardware AES detection.
[[nodiscard]] inline HashId default_string_hash_id() noexcept {
    return cpu_supports_aes() ? HashId::kGxHash64 : HashId::kRapidHash64;
}

/// Trait identifying byte-slice / string-like query keys.
template <class Q>
concept ByteSliceKey = std::convertible_to<const Q&, std::string_view>;

/// Dispatches the default HashId for a given QueryKey type.
template <class Q>
[[nodiscard]] inline HashId default_hash_id_for_query() noexcept {
    if constexpr (ByteSliceKey<Q>) {
        return default_string_hash_id();
    } else {
        return HashId::kRapidMix64;
    }
}

/// Evaluates hash_id on QueryKey (uint32_t, uint64_t, or std::string_view).
template <class Q>
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t hash_query_key_with_id(const Q& q, uint64_t seed,
                                                                  HashId hash_id) noexcept {
    using Decayed = std::remove_cvref_t<Q>;
    if constexpr (std::same_as<Decayed, uint32_t> || std::same_as<Decayed, uint64_t>) {
        return rapid_mix64(static_cast<uint64_t>(q), seed);
    } else {
        static_assert(std::convertible_to<const Q&, std::string_view>,
                      "Unsupported QueryKey type: expected uint32_t, uint64_t, or std::string_view");
        const std::string_view sv = q;
#if IMMHT_HAS_GXHASH
        if (hash_id == HashId::kGxHash64) {
            return gxhash64_with_seed(sv.data(), sv.size(), seed);
        }
#else
        (void)hash_id;
#endif
        return rapidhash64_with_seed(sv.data(), sv.size(), seed);
    }
}

/// Evaluates default hash for QueryKey with seed = 0 (or custom seed).
template <class Q>
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t hash_query_key(const Q& q, uint64_t seed = 0) noexcept {
    return hash_query_key_with_id(q, seed, default_hash_id_for_query<Q>());
}

}  // namespace immht

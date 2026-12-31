#pragma once

#include <concepts>
#include <cstddef>
#include <cstdint>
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

#if defined(__SIZEOF_INT128__)
__extension__ using uint128_t = unsigned __int128;
#else
#error "immht requires 128-bit integer support (__int128)"
#endif

/// 64-bit hash function persisted in TableHeader.hash_func.
enum class HashFunc : uint8_t {
    kRapidMix64 = 1,
    kRapidHash64 = 2,
    kGxHash64 = 3,
};

/// Returns true if the host CPU supports hardware AES acceleration at runtime.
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

/// Returns true if func is a valid persisted HashFunc supported on this host CPU.
[[nodiscard]] inline bool is_supported(HashFunc func) noexcept {
    switch (func) {
        case HashFunc::kRapidMix64:
        case HashFunc::kRapidHash64:
            return true;
        case HashFunc::kGxHash64:
            return cpu_supports_aes();
        default:
            return false;
    }
}

/// Returns the default HashFunc for byte-slice keys based on runtime hardware AES detection.
[[nodiscard]] inline HashFunc default_string_hash_func() noexcept {
    return cpu_supports_aes() ? HashFunc::kGxHash64 : HashFunc::kRapidHash64;
}

namespace detail {

template <class T>
concept ByteSlice = std::convertible_to<const T&, std::string_view>;

[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t fastrange64(uint64_t hash, uint64_t range) noexcept {
    return static_cast<uint64_t>((static_cast<uint128_t>(hash) * static_cast<uint128_t>(range)) >> 64);
}

[[nodiscard]] constexpr uint8_t tag8(uint64_t h) noexcept {
    const uint8_t t = static_cast<uint8_t>(h & 0xFFu);
    return t ? t : 1u;
}

[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t rapid_mix64(uint64_t x, uint64_t seed = 0) noexcept {
    return ::rapid_mix(x ^ seed ^ rapid_secret[0], rapid_secret[1]);
}

[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t rapid_mix128(uint128_t x, uint64_t seed = 0) noexcept {
    const uint64_t lo = static_cast<uint64_t>(x);
    const uint64_t hi = static_cast<uint64_t>(x >> 64);
    const uint64_t m = ::rapid_mix(lo ^ seed ^ rapid_secret[0], rapid_secret[1]);
    return ::rapid_mix(m ^ hi ^ rapid_secret[2], rapid_secret[3]);
}

[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t rapidhash64_with_seed(const void* data, size_t len,
                                                                 uint64_t seed = 0) noexcept {
    static constexpr uint8_t kEmpty = 0;
    const void* ptr = (len == 0 && data == nullptr) ? &kEmpty : data;
    return ::rapidhashNano_withSeed(ptr, len, seed);
}

[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t rapidhash64_bulk_with_seed(const void* data, size_t len,
                                                                      uint64_t seed = 0) noexcept {
    static constexpr uint8_t kEmpty = 0;
    const void* ptr = (len == 0 && data == nullptr) ? &kEmpty : data;
    return ::rapidhash_withSeed(ptr, len, seed);
}

#if IMMHT_HAS_GXHASH
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t gxhash64_with_seed(const void* data, size_t len,
                                                              uint64_t seed = 0) noexcept {
    static constexpr uint8_t kEmptyPad[16]{};
    const uint8_t* ptr = (len == 0 || data == nullptr) ? kEmptyPad : static_cast<const uint8_t*>(data);
    const uint32_t seed32 = static_cast<uint32_t>(seed ^ (seed >> 32));
    return ::gxhash::gxhash64(ptr, static_cast<int>(len), seed32);
}
#endif

template <class Key>
[[nodiscard]] inline HashFunc default_hash_func() noexcept {
    if constexpr (ByteSlice<Key>) {
        return default_string_hash_func();
    } else {
        return HashFunc::kRapidMix64;
    }
}

template <class Key>
[[nodiscard]] IMMHT_ALWAYS_INLINE uint64_t hash_key(const Key& key, uint64_t seed,
                                                    HashFunc func) noexcept {
    using Decayed = std::remove_cvref_t<Key>;
    if constexpr (std::same_as<Decayed, uint32_t> || std::same_as<Decayed, uint64_t>) {
        (void)func;
        return rapid_mix64(static_cast<uint64_t>(key), seed);
    } else if constexpr (std::same_as<Decayed, uint128_t>) {
        (void)func;
        return rapid_mix128(key, seed);
    } else {
        static_assert(std::convertible_to<const Key&, std::string_view>,
                      "Unsupported Key type: expected uint32_t, uint64_t, uint128_t, or std::string_view");
        const std::string_view sv = key;
#if IMMHT_HAS_GXHASH
        if (func == HashFunc::kGxHash64) {
            return gxhash64_with_seed(sv.data(), sv.size(), seed);
        }
#else
        (void)func;
#endif
        return rapidhash64_with_seed(sv.data(), sv.size(), seed);
    }
}

}  // namespace detail
}  // namespace immht

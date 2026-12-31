#pragma once

#include <bit>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <span>
#include <type_traits>
#include <vector>

#include "immht/hash.hpp"
#include "immht/status.hpp"

namespace immht {

/// Storage engine selector persisted in TableHeader.engine_type.
enum class EngineType : uint8_t {
    kPtrFph = 1,
    kCuckooTag8 = 2,
};

/// Slot layout policy (auto switches to SoA when SlotVal is void or differs in size/align from SlotKey).
enum class LayoutMode : uint8_t {
    kAuto = 0,
    kAoS = 1,
    kSoA = 2,
};

inline constexpr uint8_t kMagic[8] = {'I', 'M', 'M', 'H', 'T', 'B', '1', '\0'};
inline constexpr uint8_t kFormatVersion = 1;
inline constexpr uint8_t kFlagSoA = 1u << 0;
inline constexpr uint8_t kFlagLittleEndian = 1u << 1;
inline constexpr uint64_t kTableChecksumSeed = 0x696d6d68745f636bull;

/// Physical integer key constraint for slots.
template <class T>
concept SlotInt = std::same_as<T, uint32_t> || std::same_as<T, uint64_t>;

/// Constraint for slot values (void for Set views, or trivially copyable POD <= 65535B).
template <class T>
concept ValidSlotVal =
    std::is_void_v<T> ||
    (std::is_trivially_copyable_v<T> && sizeof(T) > 0 && sizeof(T) <= 65535 && alignof(T) <= 64);

/// Returns 0 for void Set values or sizeof(SlotVal) for map values without triggering sizeof(void).
template <class SlotVal>
consteval uint16_t slot_val_size() noexcept {
    if constexpr (std::is_void_v<SlotVal>) {
        return 0u;
    } else {
        return static_cast<uint16_t>(sizeof(SlotVal));
    }
}

/// Resolves whether a type/layout combination uses Structure-of-Arrays (SoA).
template <SlotInt SlotKey, ValidSlotVal SlotVal, LayoutMode Layout>
consteval bool resolve_use_soa() noexcept {
    if constexpr (std::is_void_v<SlotVal>) {
        static_assert(Layout != LayoutMode::kAoS, "Set view (SlotVal = void) requires SoA or Auto layout");
        return true;
    } else if constexpr (Layout == LayoutMode::kSoA) {
        return true;
    } else if constexpr (Layout == LayoutMode::kAoS) {
        return false;
    } else {
        return (sizeof(SlotKey) != sizeof(SlotVal)) || (alignof(SlotKey) != alignof(SlotVal));
    }
}

/// Self-contained 128-byte header at offset 0 of every immutable hash table blob.
struct alignas(64) TableHeader {
    uint8_t magic[8];
    uint64_t checksum;
    uint8_t version;
    uint8_t engine_type;
    uint8_t hash_id;
    uint8_t key_size;
    uint16_t val_size;
    uint8_t flags;
    uint8_t reserved0;
    uint64_t num_items;
    uint64_t num_slots;
    uint64_t num_buckets;
    uint64_t num_buckets_p1;
    uint64_t seed;
    uint64_t total_bytes;
    uint64_t reserved1[7];
};

static_assert(sizeof(TableHeader) == 128);
static_assert(std::is_trivially_copyable_v<TableHeader>);
static_assert(offsetof(TableHeader, magic) == 0x00);
static_assert(offsetof(TableHeader, checksum) == 0x08);
static_assert(offsetof(TableHeader, version) == 0x10);
static_assert(offsetof(TableHeader, engine_type) == 0x11);
static_assert(offsetof(TableHeader, hash_id) == 0x12);
static_assert(offsetof(TableHeader, key_size) == 0x13);
static_assert(offsetof(TableHeader, val_size) == 0x14);
static_assert(offsetof(TableHeader, flags) == 0x16);
static_assert(offsetof(TableHeader, reserved0) == 0x17);
static_assert(offsetof(TableHeader, num_items) == 0x18);
static_assert(offsetof(TableHeader, num_slots) == 0x20);
static_assert(offsetof(TableHeader, num_buckets) == 0x28);
static_assert(offsetof(TableHeader, num_buckets_p1) == 0x30);
static_assert(offsetof(TableHeader, seed) == 0x38);
static_assert(offsetof(TableHeader, total_bytes) == 0x40);
static_assert(offsetof(TableHeader, reserved1) == 0x48);

inline constexpr size_t kChecksumDataOffset = offsetof(TableHeader, version);
static_assert(kChecksumDataOffset == 0x10);

/// Computes single 64-bit GxHash64 digest over the contiguous range [0x10 .. blob.size()).
[[nodiscard]] inline uint64_t compute_table_checksum(std::span<const std::byte> blob) noexcept {
    const auto covered = blob.subspan(kChecksumDataOffset);
    return gxhash64_with_seed(covered.data(), covered.size(), kTableChecksumSeed);
}

/// Zeroes reserved fields, computes full-table checksum over [0x10..total_bytes), and writes TableHeader to base.
inline void finalize_table_header(std::byte* base, TableHeader& hdr) noexcept {
    hdr.reserved0 = 0;
    for (uint64_t& r : hdr.reserved1) {
        r = 0;
    }
    hdr.checksum = 0;
    std::memcpy(base, &hdr, sizeof(TableHeader));
    hdr.checksum =
        compute_table_checksum(std::span<const std::byte>(base, static_cast<size_t>(hdr.total_bytes)));
    std::memcpy(base + offsetof(TableHeader, checksum), &hdr.checksum, sizeof(hdr.checksum));
}

/// Interleaved AoS entry used when SlotKey and SlotVal are stored side by side.
template <class SlotKey, class SlotVal>
struct AoSSlot {
    SlotKey k;
    SlotVal v;
};

/// Dummy placeholder for CuckooTag8 bucket when UseSoA = true so type traits remain well-formed.
template <class SlotKey, class SlotVal, bool UseSoA>
struct SlotStorage {
    using ValStorage = std::conditional_t<std::is_void_v<SlotVal>, uint8_t, SlotVal>;
    using AoSEntry = AoSSlot<SlotKey, ValStorage>;
};

/// Non-owning read-only accessor abstracting AoS and SoA slot indexing.
template <class SlotKey, class SlotVal, bool UseSoA>
struct ConstSlotAccessor {
    using ValStorage = std::conditional_t<std::is_void_v<SlotVal>, uint8_t, SlotVal>;
    using AoSEntry = AoSSlot<SlotKey, ValStorage>;

    const void* primary = nullptr;   // AoSEntry* if !UseSoA, SlotKey* if UseSoA
    const void* secondary = nullptr; // nullptr if !UseSoA or void, ValStorage* otherwise

    [[nodiscard]] inline const SlotKey& key_at(size_t idx) const noexcept {
        if constexpr (UseSoA) {
            return static_cast<const SlotKey*>(primary)[idx];
        } else {
            return static_cast<const AoSEntry*>(primary)[idx].k;
        }
    }

    [[nodiscard]] inline const SlotVal* val_ptr_at(size_t idx) const noexcept {
        if constexpr (std::is_void_v<SlotVal>) {
            return nullptr;
        } else if constexpr (UseSoA) {
            return &static_cast<const ValStorage*>(secondary)[idx];
        } else {
            return &static_cast<const AoSEntry*>(primary)[idx].v;
        }
    }
};

/// Non-owning mutable accessor abstracting AoS and SoA slot writes during table build.
template <class SlotKey, class SlotVal, bool UseSoA>
struct MutableSlotAccessor {
    using ValStorage = std::conditional_t<std::is_void_v<SlotVal>, uint8_t, SlotVal>;
    using AoSEntry = AoSSlot<SlotKey, ValStorage>;

    void* primary = nullptr;
    void* secondary = nullptr;

    inline void write_key(size_t idx, SlotKey k) const noexcept {
        if constexpr (UseSoA) {
            static_cast<SlotKey*>(primary)[idx] = k;
        } else {
            static_cast<AoSEntry*>(primary)[idx].k = k;
        }
    }

    template <class V = SlotVal>
    inline void write_entry(size_t idx, SlotKey k, const V& v) const noexcept
        requires(!std::is_void_v<V>) {
        if constexpr (UseSoA) {
            static_cast<SlotKey*>(primary)[idx] = k;
            static_cast<ValStorage*>(secondary)[idx] = v;
        } else {
            static_cast<AoSEntry*>(primary)[idx] = AoSEntry{k, v};
        }
    }
};

/// Computed 64-byte-aligned byte offsets for all sections inside a table blob.
struct LayoutOffsets {
    uint64_t meta_or_tags_off = sizeof(TableHeader);
    uint64_t second_meta_off = sizeof(TableHeader);  // Only used by PtrFph (meta[num_slots])
    uint64_t primary_slots_off = sizeof(TableHeader);
    uint64_t secondary_vals_off = 0;
    uint64_t total_bytes = sizeof(TableHeader);
};

[[nodiscard]] inline bool checked_align_up_64(uint64_t x, uint64_t& out) noexcept {
    if (__builtin_add_overflow(x, 63ull, &out)) {
        return false;
    }
    out &= ~63ull;
    return true;
}

[[nodiscard]] inline bool checked_mul_u64(uint64_t a, uint64_t b, uint64_t& out) noexcept {
    return !__builtin_mul_overflow(a, b, &out);
}

[[nodiscard]] inline bool checked_add_u64(uint64_t a, uint64_t b, uint64_t& out) noexcept {
    return !__builtin_add_overflow(a, b, &out);
}

/// Computes overflow-checked section offsets for a given engine, slot count, and bucket count.
template <SlotInt SlotKey, ValidSlotVal SlotVal, EngineType Engine, bool UseSoA>
[[nodiscard]] inline StatusOr<LayoutOffsets> compute_layout(uint64_t num_slots,
                                                            uint64_t num_buckets) noexcept {
    using Accessor = SlotStorage<SlotKey, SlotVal, UseSoA>;
    LayoutOffsets off;
    uint64_t cursor = sizeof(TableHeader);

    if constexpr (Engine == EngineType::kPtrFph) {
        off.meta_or_tags_off = cursor;
        uint64_t pilots_aligned = 0;
        if (!checked_align_up_64(num_buckets, pilots_aligned) ||
            !checked_add_u64(cursor, pilots_aligned, cursor)) {
            return Status::Error(StatusCode::kCorruptLayout, "pilots size overflow");
        }
        off.second_meta_off = cursor;
        uint64_t meta_aligned = 0;
        if (!checked_align_up_64(num_slots, meta_aligned) ||
            !checked_add_u64(cursor, meta_aligned, cursor)) {
            return Status::Error(StatusCode::kCorruptLayout, "meta size overflow");
        }
    } else {
        off.meta_or_tags_off = cursor;
        uint64_t tags_bytes = 0;
        uint64_t tags_aligned = 0;
        if (!checked_mul_u64(num_buckets, sizeof(uint64_t), tags_bytes) ||
            !checked_align_up_64(tags_bytes, tags_aligned) ||
            !checked_add_u64(cursor, tags_aligned, cursor)) {
            return Status::Error(StatusCode::kCorruptLayout, "tags size overflow");
        }
        off.second_meta_off = cursor;
    }

    off.primary_slots_off = cursor;
    if constexpr (!UseSoA) {
        uint64_t slots_bytes = 0;
        uint64_t slots_aligned = 0;
        if (!checked_mul_u64(num_slots, sizeof(typename Accessor::AoSEntry), slots_bytes) ||
            !checked_align_up_64(slots_bytes, slots_aligned) ||
            !checked_add_u64(cursor, slots_aligned, cursor)) {
            return Status::Error(StatusCode::kCorruptLayout, "AoS slots size overflow");
        }
        off.secondary_vals_off = 0;
    } else {
        uint64_t keys_bytes = 0;
        uint64_t keys_aligned = 0;
        if (!checked_mul_u64(num_slots, sizeof(SlotKey), keys_bytes) ||
            !checked_align_up_64(keys_bytes, keys_aligned) ||
            !checked_add_u64(cursor, keys_aligned, cursor)) {
            return Status::Error(StatusCode::kCorruptLayout, "SoA keys size overflow");
        }
        if constexpr (!std::is_void_v<SlotVal>) {
            off.secondary_vals_off = cursor;
            uint64_t vals_bytes = 0;
            uint64_t vals_aligned = 0;
            if (!checked_mul_u64(num_slots, sizeof(SlotVal), vals_bytes) ||
                !checked_align_up_64(vals_bytes, vals_aligned) ||
                !checked_add_u64(cursor, vals_aligned, cursor)) {
                return Status::Error(StatusCode::kCorruptLayout, "SoA vals size overflow");
            }
        }
    }

    off.total_bytes = cursor;
    return off;
}

/// Validates a serialized table span and verifies the full-table checksum before attaching.
template <SlotInt SlotKey, ValidSlotVal SlotVal, EngineType Engine, bool UseSoA>
[[nodiscard]] inline StatusOr<LayoutOffsets> validate_blob(std::span<const std::byte> bytes) noexcept {
    if (bytes.size() < sizeof(TableHeader)) {
        return Status::Error(StatusCode::kBufferTooSmall, "buffer smaller than 128-byte TableHeader");
    }
    if ((reinterpret_cast<uintptr_t>(bytes.data()) & 63u) != 0) {
        return Status::Error(StatusCode::kUnalignedBuffer, "table base pointer must be 64-byte aligned");
    }

    TableHeader hdr{};
    std::memcpy(&hdr, bytes.data(), sizeof(TableHeader));

    if (std::memcmp(hdr.magic, kMagic, sizeof(kMagic)) != 0) {
        return Status::Error(StatusCode::kBadMagic, "invalid TableHeader magic");
    }
    if (hdr.version != kFormatVersion) {
        return Status::Error(StatusCode::kUnsupportedVersion, "unsupported format version");
    }
    if (hdr.total_bytes < sizeof(TableHeader)) {
        return Status::Error(StatusCode::kCorruptLayout, "header total_bytes smaller than TableHeader");
    }
    if (hdr.total_bytes > bytes.size()) {
        return Status::Error(StatusCode::kBufferTooSmall, "buffer smaller than TableHeader total_bytes");
    }
    if (compute_table_checksum(bytes.first(static_cast<size_t>(hdr.total_bytes))) != hdr.checksum) {
        return Status::Error(StatusCode::kChecksumMismatch, "full-table checksum mismatch");
    }
    if (hdr.reserved0 != 0) {
        return Status::Error(StatusCode::kCorruptLayout, "non-zero reserved0 byte in TableHeader");
    }
    for (uint64_t r : hdr.reserved1) {
        if (r != 0) {
            return Status::Error(StatusCode::kCorruptLayout, "non-zero reserved1 field in TableHeader");
        }
    }
    if (hdr.engine_type != static_cast<uint8_t>(Engine)) {
        return Status::Error(StatusCode::kMetadataMismatch, "engine_type mismatch");
    }
    if (hdr.hash_id != static_cast<uint8_t>(HashId::kRapidMix64) &&
        hdr.hash_id != static_cast<uint8_t>(HashId::kGxHash64)) {
        return Status::Error(StatusCode::kMetadataMismatch, "unknown hash_id");
    }
    if (hdr.key_size != sizeof(SlotKey)) {
        return Status::Error(StatusCode::kMetadataMismatch, "key_size mismatch");
    }
    constexpr uint16_t kExpectedValSize = slot_val_size<SlotVal>();
    if (hdr.val_size != kExpectedValSize) {
        return Status::Error(StatusCode::kMetadataMismatch, "val_size mismatch");
    }
    const uint8_t expected_flags =
        static_cast<uint8_t>((UseSoA ? kFlagSoA : 0u) | kFlagLittleEndian);
    if (hdr.flags != expected_flags) {
        return Status::Error(StatusCode::kMetadataMismatch, "layout or endian flags mismatch");
    }
    if (hdr.num_slots < hdr.num_items || hdr.num_slots == 0) {
        return Status::Error(StatusCode::kCorruptLayout, "invalid num_slots vs num_items");
    }
    if (hdr.num_buckets < 2) {
        return Status::Error(StatusCode::kCorruptLayout, "num_buckets must be >= 2");
    }

    if constexpr (Engine == EngineType::kPtrFph) {
        if (hdr.num_buckets_p1 == 0 || hdr.num_buckets_p1 >= hdr.num_buckets) {
            return Status::Error(StatusCode::kCorruptLayout, "invalid PtrFph num_buckets_p1 split");
        }
    } else {
        if (hdr.num_buckets_p1 != 0) {
            return Status::Error(StatusCode::kCorruptLayout, "CuckooTag8 num_buckets_p1 must be 0");
        }
        uint64_t expected_slots = 0;
        if (!checked_mul_u64(hdr.num_buckets, 8ull, expected_slots) || hdr.num_slots != expected_slots) {
            return Status::Error(StatusCode::kCorruptLayout, "CuckooTag8 num_slots != num_buckets * 8");
        }
    }

    auto layout_res = compute_layout<SlotKey, SlotVal, Engine, UseSoA>(hdr.num_slots, hdr.num_buckets);
    if (!layout_res) {
        return layout_res.status();
    }
    const LayoutOffsets& off = layout_res.value();
    if (off.total_bytes != hdr.total_bytes) {
        return Status::Error(StatusCode::kCorruptLayout, "header total_bytes disagrees with layout");
    }
    return off;
}

/// RAII owning 64-byte-aligned byte container produced by table builders.
class AlignedBlob {
public:
    AlignedBlob() noexcept = default;
    ~AlignedBlob() { std::free(ptr_); }

    AlignedBlob(const AlignedBlob&) = delete;
    AlignedBlob& operator=(const AlignedBlob&) = delete;

    AlignedBlob(AlignedBlob&& other) noexcept : ptr_(other.ptr_), size_(other.size_) {
        other.ptr_ = nullptr;
        other.size_ = 0;
    }

    AlignedBlob& operator=(AlignedBlob&& other) noexcept {
        if (this != &other) {
            std::free(ptr_);
            ptr_ = other.ptr_;
            size_ = other.size_;
            other.ptr_ = nullptr;
            other.size_ = 0;
        }
        return *this;
    }

    /// Allocates zero-initialized memory rounded up to a 64-byte multiple.
    Status allocate(size_t n) noexcept {
        uint64_t padded = 0;
        if (!checked_align_up_64(n == 0 ? 64u : n, padded) || padded > SIZE_MAX) {
            return Status::Error(StatusCode::kCorruptLayout, "allocation size overflow");
        }
        void* p = std::aligned_alloc(64, static_cast<size_t>(padded));
        if (!p) {
            return Status::Error(StatusCode::kBuildFailed, "aligned_alloc failed");
        }
        std::memset(p, 0, static_cast<size_t>(padded));
        std::free(ptr_);
        ptr_ = static_cast<std::byte*>(p);
        size_ = static_cast<size_t>(padded);
        return Status::Ok();
    }

    [[nodiscard]] std::byte* data() noexcept { return ptr_; }
    [[nodiscard]] const std::byte* data() const noexcept { return ptr_; }
    [[nodiscard]] size_t size() const noexcept { return size_; }

    [[nodiscard]] std::span<std::byte> mutable_span() noexcept { return {ptr_, size_}; }
    [[nodiscard]] std::span<const std::byte> span() const noexcept { return {ptr_, size_}; }

    [[nodiscard]] std::vector<std::byte> to_vector() const {
        return std::vector<std::byte>(ptr_, ptr_ + size_);
    }

    /// Writes the raw aligned table blob to disk for direct mmap() loading.
    Status write_to_file(const char* path) const {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out) {
            return Status::Error(StatusCode::kInvalidArgument, "failed to open output file");
        }
        out.write(reinterpret_cast<const char*>(ptr_), static_cast<std::streamsize>(size_));
        if (!out.good()) {
            return Status::Error(StatusCode::kBuildFailed, "failed while writing blob to file");
        }
        return Status::Ok();
    }

private:
    std::byte* ptr_ = nullptr;
    size_t size_ = 0;
};

}  // namespace immht

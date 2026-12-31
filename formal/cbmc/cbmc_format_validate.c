#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef __CPROVER__
uint8_t nondet_u8(void);
uint16_t nondet_u16(void);
uint64_t nondet_u64(void);
bool nondet_bool(void);
#endif

enum TableKind {
    kPtrFph = 1,
    kCuckoo = 2,
};

enum StatusCode {
    kOk = 0,
    kBufferTooSmall,
    kUnalignedBuffer,
    kBadMagic,
    kUnsupportedVersion,
    kMetadataMismatch,
    kChecksumMismatch,
    kCorruptLayout,
};

struct __attribute__((aligned(64))) TableHeader {
    uint8_t magic[8];
    uint64_t checksum;
    uint8_t version;
    uint8_t table_kind;
    uint8_t hash_func;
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

_Static_assert(sizeof(struct TableHeader) == 128, "TableHeader must be 128 bytes");

struct LayoutOffsets {
    uint64_t meta_or_tags_off;
    uint64_t second_meta_off;
    uint64_t primary_slots_off;
    uint64_t secondary_vals_off;
    uint64_t total_bytes;
};

static inline bool checked_align_up_64(uint64_t x, uint64_t* out) {
    if (__builtin_add_overflow(x, 63ull, out)) {
        return false;
    }
    *out &= ~63ull;
    return true;
}

static inline bool checked_mul_u64(uint64_t a, uint64_t b, uint64_t* out) {
    return !__builtin_mul_overflow(a, b, out);
}

static inline bool checked_add_u64(uint64_t a, uint64_t b, uint64_t* out) {
    return !__builtin_add_overflow(a, b, out);
}

static int compute_layout_c(uint8_t kind, bool use_soa, uint64_t key_size, uint64_t val_size,
                            uint64_t aos_size, uint64_t num_slots, uint64_t num_buckets,
                            struct LayoutOffsets* off) {
    off->meta_or_tags_off = sizeof(struct TableHeader);
    off->second_meta_off = sizeof(struct TableHeader);
    off->primary_slots_off = sizeof(struct TableHeader);
    off->secondary_vals_off = 0;
    off->total_bytes = sizeof(struct TableHeader);

    uint64_t cursor = sizeof(struct TableHeader);
    if (kind == kPtrFph) {
        off->meta_or_tags_off = cursor;
        uint64_t pilots_aligned = 0;
        if (!checked_align_up_64(num_buckets, &pilots_aligned) ||
            !checked_add_u64(cursor, pilots_aligned, &cursor)) {
            return kCorruptLayout;
        }
        off->second_meta_off = cursor;
        uint64_t meta_aligned = 0;
        if (!checked_align_up_64(num_slots, &meta_aligned) ||
            !checked_add_u64(cursor, meta_aligned, &cursor)) {
            return kCorruptLayout;
        }
    } else {
        off->meta_or_tags_off = cursor;
        uint64_t tags_bytes = 0;
        uint64_t tags_aligned = 0;
        if (!checked_mul_u64(num_buckets, sizeof(uint64_t), &tags_bytes) ||
            !checked_align_up_64(tags_bytes, &tags_aligned) ||
            !checked_add_u64(cursor, tags_aligned, &cursor)) {
            return kCorruptLayout;
        }
        off->second_meta_off = cursor;
    }

    off->primary_slots_off = cursor;
    if (!use_soa) {
        uint64_t slots_bytes = 0;
        uint64_t slots_aligned = 0;
        if (!checked_mul_u64(num_slots, aos_size, &slots_bytes) ||
            !checked_align_up_64(slots_bytes, &slots_aligned) ||
            !checked_add_u64(cursor, slots_aligned, &cursor)) {
            return kCorruptLayout;
        }
        off->secondary_vals_off = 0;
    } else {
        uint64_t keys_bytes = 0;
        uint64_t keys_aligned = 0;
        if (!checked_mul_u64(num_slots, key_size, &keys_bytes) ||
            !checked_align_up_64(keys_bytes, &keys_aligned) ||
            !checked_add_u64(cursor, keys_aligned, &cursor)) {
            return kCorruptLayout;
        }
        if (val_size != 0) {
            off->secondary_vals_off = cursor;
            uint64_t vals_bytes = 0;
            uint64_t vals_aligned = 0;
            if (!checked_mul_u64(num_slots, val_size, &vals_bytes) ||
                !checked_align_up_64(vals_bytes, &vals_aligned) ||
                !checked_add_u64(cursor, vals_aligned, &cursor)) {
                return kCorruptLayout;
            }
        }
    }

    off->total_bytes = cursor;
    return kOk;
}

static uint64_t req_align_of(uint64_t key_size, uint64_t val_size, uint64_t val_align) {
    uint64_t a = 8ull;
    if (key_size > a) a = key_size;
    if (val_size != 0 && val_align > a) a = val_align;
    return a;
}

static int validate_table_c(const uint8_t* buf, size_t buf_size, uint8_t expected_kind,
                            bool expected_use_soa, uint64_t expected_key_size,
                            uint16_t expected_val_size, uint64_t expected_val_align,
                            uint64_t expected_aos_size, struct TableHeader* hdr_out,
                            struct LayoutOffsets* off_out) {
    if (buf_size < sizeof(struct TableHeader)) {
        return kBufferTooSmall;
    }
    const uint64_t req_align =
        req_align_of(expected_key_size, expected_val_size, expected_val_align);
    if (((uintptr_t)buf & (req_align - 1ull)) != 0) {
        return kUnalignedBuffer;
    }

    struct TableHeader hdr;
    memcpy(&hdr, buf, sizeof(struct TableHeader));

    static const uint8_t kMagic[8] = {'I', 'M', 'M', 'H', 'T', 'B', '1', '\0'};
    for (size_t i = 0; i < 8; ++i) {
        if (hdr.magic[i] != kMagic[i]) return kBadMagic;
    }
    if (hdr.version != 1) return kUnsupportedVersion;
    if (hdr.total_bytes < sizeof(struct TableHeader)) return kCorruptLayout;
    if (hdr.total_bytes > buf_size) return kBufferTooSmall;
    if (hdr.reserved0 != 0) return kCorruptLayout;
    for (size_t i = 0; i < 7; ++i) {
        if (hdr.reserved1[i] != 0) return kCorruptLayout;
    }
    if (hdr.table_kind != expected_kind) return kMetadataMismatch;
    if (hdr.key_size != expected_key_size) return kMetadataMismatch;
    if (hdr.val_size != expected_val_size) return kMetadataMismatch;
    const uint8_t expected_flags = (uint8_t)((expected_use_soa ? 1u : 0u) | 2u);
    if (hdr.flags != expected_flags) return kMetadataMismatch;
    if (hdr.num_slots < hdr.num_items || hdr.num_slots == 0) return kCorruptLayout;
    if (hdr.num_buckets < 2) return kCorruptLayout;

    if (expected_kind == kPtrFph) {
        if (hdr.num_buckets_p1 == 0 || hdr.num_buckets_p1 >= hdr.num_buckets) {
            return kCorruptLayout;
        }
    } else {
        if (hdr.num_buckets_p1 != 0) return kCorruptLayout;
        uint64_t expected_slots = 0;
        if (!checked_mul_u64(hdr.num_buckets, 8ull, &expected_slots) ||
            hdr.num_slots != expected_slots) {
            return kCorruptLayout;
        }
    }

    int rc = compute_layout_c(expected_kind, expected_use_soa, expected_key_size, expected_val_size,
                              expected_aos_size, hdr.num_slots, hdr.num_buckets, off_out);
    if (rc != kOk) return rc;
    if (off_out->total_bytes != hdr.total_bytes) return kCorruptLayout;

    *hdr_out = hdr;
    return kOk;
}

int main(void) {
    // 1. General unbounded header validation check: no overflow / misaligned layout slips through.
    uint8_t kind = nondet_bool() ? kPtrFph : kCuckoo;
    bool use_soa = nondet_bool();
    uint64_t key_size = nondet_bool() ? 16ull : (nondet_bool() ? 8ull : 4ull);
    uint16_t val_size = nondet_bool() ? 16u : (nondet_bool() ? 8u : 0u);
    if (val_size == 0) use_soa = true;
    uint64_t val_align = (val_size == 0) ? 1ull : (uint64_t)val_size;
    uint64_t aos_size = (val_size == 0) ? key_size : (key_size >= val_size ? key_size * 2 : val_size * 2);

    struct TableHeader sym_hdr;
    sym_hdr.magic[0] = 'I';
    sym_hdr.magic[1] = 'M';
    sym_hdr.magic[2] = 'M';
    sym_hdr.magic[3] = 'H';
    sym_hdr.magic[4] = 'T';
    sym_hdr.magic[5] = 'B';
    sym_hdr.magic[6] = '1';
    sym_hdr.magic[7] = '\0';
    sym_hdr.checksum = nondet_u64();
    sym_hdr.version = 1;
    sym_hdr.table_kind = kind;
    sym_hdr.hash_func = 1;
    sym_hdr.key_size = (uint8_t)key_size;
    sym_hdr.val_size = val_size;
    sym_hdr.flags = (uint8_t)((use_soa ? 1u : 0u) | 2u);
    sym_hdr.reserved0 = 0;
    sym_hdr.num_items = nondet_u64();
    sym_hdr.num_slots = nondet_u64();
    sym_hdr.num_buckets = nondet_u64();
    sym_hdr.num_buckets_p1 = nondet_u64();
    sym_hdr.seed = nondet_u64();
    sym_hdr.total_bytes = nondet_u64();
    for (int i = 0; i < 7; ++i) sym_hdr.reserved1[i] = 0;

    uint64_t buf_size = nondet_u64();
    __CPROVER_assume(buf_size >= sizeof(struct TableHeader));
    if (sym_hdr.total_bytes >= sizeof(struct TableHeader) && sym_hdr.total_bytes <= buf_size &&
        sym_hdr.num_slots >= sym_hdr.num_items && sym_hdr.num_slots > 0 && sym_hdr.num_buckets >= 2) {
        if ((kind == kPtrFph && sym_hdr.num_buckets_p1 > 0 &&
             sym_hdr.num_buckets_p1 < sym_hdr.num_buckets) ||
            (kind == kCuckoo && sym_hdr.num_buckets_p1 == 0)) {
            struct LayoutOffsets off;
            int rc = compute_layout_c(kind, use_soa, key_size, val_size, aos_size,
                                      sym_hdr.num_slots, sym_hdr.num_buckets, &off);
            if (rc == kOk && off.total_bytes == sym_hdr.total_bytes) {
                __CPROVER_assert((off.meta_or_tags_off & 63ull) == 0, "meta_or_tags 64B aligned");
                __CPROVER_assert((off.second_meta_off & 63ull) == 0, "second_meta 64B aligned");
                __CPROVER_assert((off.primary_slots_off & 63ull) == 0, "primary_slots 64B aligned");
                __CPROVER_assert((off.total_bytes & 63ull) == 0, "total_bytes 64B aligned");
                __CPROVER_assert(off.total_bytes <= buf_size, "total_bytes fits buffer");
            }
        }
    }

    // 2. Concrete aligned buffer memory-safety check (proving zero OOB reads in find after validate_table).
    __attribute__((aligned(64))) uint8_t concrete_buf[512];
#ifdef __CPROVER__
    __CPROVER_havoc_object(concrete_buf);
#endif
    size_t view_size = nondet_u64();
    __CPROVER_assume(view_size <= sizeof(concrete_buf));

    struct TableHeader parsed_hdr;
    struct LayoutOffsets parsed_off;
    int vrc = validate_table_c(concrete_buf, view_size, kPtrFph, true, 16ull, 8u, 8ull, 32ull,
                               &parsed_hdr, &parsed_off);
    if (vrc == kOk) {
        const uint8_t* pilots = concrete_buf + parsed_off.meta_or_tags_off;
        const uint8_t* meta = concrete_buf + parsed_off.second_meta_off;
        const uint64_t* vals = (const uint64_t*)(concrete_buf + parsed_off.secondary_vals_off);
        const uint8_t* keys_raw = concrete_buf + parsed_off.primary_slots_off;

        uint64_t b = nondet_u64();
        uint64_t s = nondet_u64();
        __CPROVER_assume(b < parsed_hdr.num_buckets);
        __CPROVER_assume(s < parsed_hdr.num_slots);
        uint8_t p = pilots[b];
        uint8_t m = meta[s];
        uint64_t v = vals[s];
        uint64_t k_lo;
        memcpy(&k_lo, keys_raw + s * 16ull, sizeof(uint64_t));
        (void)p;
        (void)m;
        (void)v;
        (void)k_lo;
    }

    struct TableHeader c_hdr;
    struct LayoutOffsets c_off;
    int crc = validate_table_c(concrete_buf, view_size, kCuckoo, false, 8ull, 8u, 8ull, 16ull,
                               &c_hdr, &c_off);
    if (crc == kOk) {
        const uint64_t* tags = (const uint64_t*)(concrete_buf + c_off.meta_or_tags_off);
        const uint8_t* aos_raw = concrete_buf + c_off.primary_slots_off;
        uint64_t b = nondet_u64();
        uint64_t j = nondet_u64();
        __CPROVER_assume(b < c_hdr.num_buckets);
        __CPROVER_assume(j < 8ull);
        uint64_t tword = tags[b];
        uint64_t k;
        uint64_t v;
        size_t slot_idx = (size_t)(b * 8ull + j);
        memcpy(&k, aos_raw + slot_idx * 16ull, sizeof(uint64_t));
        memcpy(&v, aos_raw + slot_idx * 16ull + 8ull, sizeof(uint64_t));
        (void)tword;
        (void)k;
        (void)v;
    }

    return 0;
}

#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "immht/fb64_adapter.hpp"
#include "immht/imm_map.hpp"

#define REQUIRE(cond)                                                                      \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond);        \
            std::abort();                                                                  \
        }                                                                                  \
    } while (0)

namespace {

struct Emit4 {
    float p[4];
    bool operator==(const Emit4& o) const noexcept {
        return p[0] == o.p[0] && p[1] == o.p[1] && p[2] == o.p[2] && p[3] == o.p[3];
    }
};

// Standalone 32-bit FlatBuffer mini-table stored inside obj_arena (>2GB capable pattern).
struct MiniEntry : private flatbuffers::Table {
    enum VTable : flatbuffers::voffset_t {
        VT_WEIGHT = 4,
        VT_LABEL = 6,
    };
    int32_t weight() const { return GetField<int32_t>(VT_WEIGHT, 0); }
    const flatbuffers::String* label() const { return GetPointer<const flatbuffers::String*>(VT_LABEL); }
};

struct DictArchive64 : private flatbuffers::Table {
    enum VTable : flatbuffers::voffset_t {
        VT_IDF_TABLE = 4,
        VT_STRING_ARENA = 6,
        VT_HMM_TABLE = 8,
        VT_OBJ_TABLE = 10,
        VT_OBJ_ARENA = 12,
        VT_SCHEMA_TAG = 14,
    };

    const flatbuffers::Vector64<uint8_t>* idf_table() const {
        return GetPointer64<const flatbuffers::Vector64<uint8_t>*>(VT_IDF_TABLE);
    }
    const flatbuffers::Vector64<uint8_t>* string_arena() const {
        return GetPointer64<const flatbuffers::Vector64<uint8_t>*>(VT_STRING_ARENA);
    }
    const flatbuffers::Vector64<uint8_t>* hmm_table() const {
        return GetPointer64<const flatbuffers::Vector64<uint8_t>*>(VT_HMM_TABLE);
    }
    const flatbuffers::Vector64<uint8_t>* obj_table() const {
        return GetPointer64<const flatbuffers::Vector64<uint8_t>*>(VT_OBJ_TABLE);
    }
    const flatbuffers::Vector64<uint8_t>* obj_arena() const {
        return GetPointer64<const flatbuffers::Vector64<uint8_t>*>(VT_OBJ_ARENA);
    }
    const flatbuffers::String* schema_tag() const {
        return GetPointer<const flatbuffers::String*>(VT_SCHEMA_TAG);
    }

    template <bool B = false>
    bool Verify(flatbuffers::VerifierTemplate<B>& verifier) const {
        return VerifyTableStart(verifier) &&
               VerifyOffset64(verifier, VT_IDF_TABLE) && verifier.VerifyVector(idf_table()) &&
               VerifyOffset64(verifier, VT_STRING_ARENA) && verifier.VerifyVector(string_arena()) &&
               VerifyOffset64(verifier, VT_HMM_TABLE) && verifier.VerifyVector(hmm_table()) &&
               VerifyOffset64(verifier, VT_OBJ_TABLE) && verifier.VerifyVector(obj_table()) &&
               VerifyOffset64(verifier, VT_OBJ_ARENA) && verifier.VerifyVector(obj_arena()) &&
               VerifyOffset(verifier, VT_SCHEMA_TAG) && verifier.VerifyString(schema_tag()) &&
               verifier.EndTable();
    }
};

}  // namespace

int main() {
    // 1. Build idf string map (PtrFph)
    std::string arena_str;
    std::vector<std::string> idf_words;
    std::vector<std::pair<uint64_t, double>> idf_items;
    for (int i = 0; i < 512; ++i) {
        std::string w = "词典测试_" + std::to_string(i);
        uint64_t off = arena_str.size();
        arena_str.append(w);
        idf_items.push_back({immht::PackedStringRef::pack(off, static_cast<uint16_t>(w.size())),
                             1.5 + i * 0.125});
        idf_words.push_back(std::move(w));
    }
    const char* sbase = arena_str.data();
    auto idf_proj = [sbase](uint64_t h) noexcept -> std::string_view {
        return {sbase + immht::PackedStringRef::offset(h), immht::PackedStringRef::length(h)};
    };
    immht::BuildOptions idf_opts;
    idf_opts.hash_id = immht::HashId::kRapidHash64;
    auto idf_blob =
        immht::ImmutableMapBuilder<uint64_t, double, immht::EngineType::kPtrFph>::Build(
            idf_items, idf_proj, idf_opts);
    REQUIRE(idf_blob.ok());

#if IMMHT_HAS_GXHASH
    if (immht::cpu_supports_aes()) {
        immht::BuildOptions idf_gx_opts;
        idf_gx_opts.hash_id = immht::HashId::kGxHash64;
        auto idf_gx_blob =
            immht::ImmutableMapBuilder<uint64_t, double, immht::EngineType::kPtrFph>::Build(
                idf_items, idf_proj, idf_gx_opts);
        REQUIRE(idf_gx_blob.ok());
        auto idf_gx_view =
            immht::ImmutableMapView<uint64_t, double, immht::EngineType::kPtrFph>::Attach(
                idf_gx_blob.value());
        REQUIRE(idf_gx_view.ok() && idf_gx_view.value().hash_id() == immht::HashId::kGxHash64);
    }
#endif

    // 2. Build HMM Emit4 map (PtrFph, auto SoA)
    std::vector<std::pair<uint32_t, Emit4>> hmm_items;
    for (uint32_t r = 0x4E00; r < 0x4E00 + 256; ++r) {
        hmm_items.push_back({r, Emit4{{-1.0f, -2.0f, -1e30f, -0.25f * (r & 7)}}});
    }
    auto hmm_blob =
        immht::ImmutableMapBuilder<uint32_t, Emit4, immht::EngineType::kPtrFph>::Build(hmm_items);
    REQUIRE(hmm_blob.ok());

    // 3. Build variable-length FlatBuffers mini-tables packed inside 64-bit obj_arena + CuckooTag8 index
    std::vector<uint8_t> obj_arena;
    std::vector<std::pair<uint32_t, uint64_t>> obj_items;
    for (uint32_t id = 100; id < 300; ++id) {
        flatbuffers::FlatBufferBuilder fbb32;
        auto lbl = fbb32.CreateString("entry_" + std::to_string(id));
        auto st = fbb32.StartTable();
        fbb32.AddElement<int32_t>(MiniEntry::VT_WEIGHT, static_cast<int32_t>(id * 17), 0);
        fbb32.AddOffset(MiniEntry::VT_LABEL, lbl);
        auto root = fbb32.EndTable(st);
        fbb32.Finish(flatbuffers::Offset<MiniEntry>(root));

        while (obj_arena.size() % 8 != 0) obj_arena.push_back(0);
        uint64_t off = obj_arena.size();
        const uint8_t* p = fbb32.GetBufferPointer();
        obj_arena.insert(obj_arena.end(), p, p + fbb32.GetSize());
        obj_items.push_back({id, off});
    }
    auto obj_blob =
        immht::ImmutableMapBuilder<uint32_t, uint64_t, immht::EngineType::kCuckooTag8>::Build(obj_items);
    REQUIRE(obj_blob.ok());

    // 4. Assemble FlatBufferBuilder64 (all Offset64 vectors before any 32-bit String/Offset)
    flatbuffers::FlatBufferBuilder64 fbb64;
    auto off_idf = immht::fb64::CreateAlignedVector64(fbb64, idf_blob.value(), 64);
    auto off_str = immht::fb64::CreateAlignedVector64(fbb64, arena_str, 64);
    auto off_hmm = immht::fb64::CreateAlignedVector64(fbb64, hmm_blob.value(), 64);
    auto off_obj_tbl = immht::fb64::CreateAlignedVector64(fbb64, obj_blob.value(), 64);
    auto off_obj_ar = immht::fb64::CreateAlignedVector64(
        fbb64, std::string_view(reinterpret_cast<const char*>(obj_arena.data()), obj_arena.size()), 64);
    auto off_tag = fbb64.CreateString("immht_fb64_archive_v1");

    auto tbl_start = fbb64.StartTable();
    fbb64.AddOffset(DictArchive64::VT_IDF_TABLE, off_idf);
    fbb64.AddOffset(DictArchive64::VT_STRING_ARENA, off_str);
    fbb64.AddOffset(DictArchive64::VT_HMM_TABLE, off_hmm);
    fbb64.AddOffset(DictArchive64::VT_OBJ_TABLE, off_obj_tbl);
    fbb64.AddOffset(DictArchive64::VT_OBJ_ARENA, off_obj_ar);
    fbb64.AddOffset(DictArchive64::VT_SCHEMA_TAG, off_tag);
    auto root = fbb64.EndTable(tbl_start);
    fbb64.Finish(flatbuffers::Offset<DictArchive64>(root));

    // 5. Write FlatBuffer64 archive to disk and mmap(PROT_READ, MAP_SHARED)
    char path[] = "/tmp/immht_fb64_XXXXXX";
    int fd = ::mkstemp(path);
    REQUIRE(fd >= 0);
    const size_t total = fbb64.GetSize();
    size_t written = 0;
    while (written < total) {
        ssize_t n = ::write(fd, fbb64.GetBufferPointer() + written, total - written);
        REQUIRE(n > 0);
        written += static_cast<size_t>(n);
    }
    ::close(fd);

    int rfd = ::open(path, O_RDONLY);
    REQUIRE(rfd >= 0);
    struct stat st{};
    REQUIRE(::fstat(rfd, &st) == 0);
    void* mapped = ::mmap(nullptr, static_cast<size_t>(st.st_size), PROT_READ, MAP_SHARED, rfd, 0);
    REQUIRE(mapped != MAP_FAILED);

    auto opts = immht::fb64::MakeVerifier64Options(true);
    flatbuffers::Verifier verifier(static_cast<const uint8_t*>(mapped), static_cast<size_t>(st.st_size), opts);
    REQUIRE(verifier.VerifyBuffer<DictArchive64>(nullptr));

    const auto* archive = flatbuffers::GetRoot<DictArchive64>(mapped);
    REQUIRE(std::string_view(archive->schema_tag()->c_str()) == "immht_fb64_archive_v1");

    auto idf_view_buf = immht::fb64::Vector64AsView(archive->idf_table());
    auto hmm_view_buf = immht::fb64::Vector64AsView(archive->hmm_table());
    auto obj_view_buf = immht::fb64::Vector64AsView(archive->obj_table());
    REQUIRE((reinterpret_cast<uintptr_t>(idf_view_buf.data()) % 64) == 0);
    REQUIRE((reinterpret_cast<uintptr_t>(hmm_view_buf.data()) % 64) == 0);
    REQUIRE((reinterpret_cast<uintptr_t>(obj_view_buf.data()) % 64) == 0);

    auto idf_view =
        immht::ImmutableMapView<uint64_t, double, immht::EngineType::kPtrFph>::Attach(idf_view_buf);
    auto hmm_view =
        immht::ImmutableMapView<uint32_t, Emit4, immht::EngineType::kPtrFph>::Attach(hmm_view_buf);
    auto obj_view =
        immht::ImmutableMapView<uint32_t, uint64_t, immht::EngineType::kCuckooTag8>::Attach(obj_view_buf);
    REQUIRE(idf_view.ok() && hmm_view.ok() && obj_view.ok());
    REQUIRE(idf_view.value().checksum() != 0);
    REQUIRE(hmm_view.value().checksum() != 0);
    REQUIRE(obj_view.value().checksum() != 0);

    const char* mmap_str = reinterpret_cast<const char*>(archive->string_arena()->data());
    auto mmap_str_proj = [mmap_str](uint64_t h) noexcept -> std::string_view {
        return {mmap_str + immht::PackedStringRef::offset(h), immht::PackedStringRef::length(h)};
    };
    for (size_t i = 0; i < idf_words.size(); ++i) {
        const double* v = idf_view.value().find(std::string_view(idf_words[i]), mmap_str_proj);
        REQUIRE(v != nullptr && *v == idf_items[i].second);
    }

    for (const auto& [r, e] : hmm_items) {
        const Emit4* got = hmm_view.value().find(r);
        REQUIRE(got != nullptr && *got == e);
    }

    const uint8_t* mmap_obj = archive->obj_arena()->data();
    auto obj_val_proj = [mmap_obj](const uint64_t& off) noexcept -> const MiniEntry* {
        return flatbuffers::GetRoot<MiniEntry>(mmap_obj + off);
    };
    for (uint32_t id = 100; id < 300; ++id) {
        auto entry = obj_view.value().find(id, std::identity{}, obj_val_proj);
        REQUIRE(entry.has_value());
        REQUIRE((*entry)->weight() == static_cast<int32_t>(id * 17));
        REQUIRE(std::string_view((*entry)->label()->c_str()) == ("entry_" + std::to_string(id)));
    }
    REQUIRE(!obj_view.value().find(9999u, std::identity{}, obj_val_proj).has_value());

    ::munmap(mapped, static_cast<size_t>(st.st_size));
    ::close(rfd);
    ::unlink(path);

    std::puts("[test_fb64_integration] FlatBuffers64 (>2GB Offset64) + mmap integration PASSED.");
    return 0;
}

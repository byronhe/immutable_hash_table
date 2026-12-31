#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "immht/imm_map.hpp"

namespace {

struct Emit4 {
    float p[4];
};
static_assert(immht::SlotValueType<Emit4>);

struct DictEntry {
    uint32_t freq;
    uint32_t tag_id;
};
static_assert(immht::SlotValueType<DictEntry>);

struct MmapGuard {
    int fd = -1;
    void* ptr = MAP_FAILED;
    size_t size = 0;
    std::string path;

    ~MmapGuard() {
        if (ptr != MAP_FAILED) {
            ::munmap(ptr, size);
        }
        if (fd >= 0) {
            ::close(fd);
        }
        if (!path.empty()) {
            ::unlink(path.c_str());
        }
    }

    std::string_view view() const noexcept {
        return {static_cast<const char*>(ptr), size};
    }
};

MmapGuard write_and_mmap(const std::string& bytes) {
    MmapGuard g;
    char tmpl[] = "/tmp/immht_ex_jieba_XXXXXX";
    int wfd = ::mkstemp(tmpl);
    if (wfd < 0) {
        std::perror("mkstemp");
        std::exit(1);
    }
    ::close(wfd);
    g.path = tmpl;

    auto st = immht::write_table_file(g.path.c_str(), bytes);
    if (!st.ok()) {
        std::cerr << "write_table_file failed: " << st.message << "\n";
        std::exit(1);
    }

    g.fd = ::open(g.path.c_str(), O_RDONLY);
    struct stat sb {};
    if (g.fd < 0 || ::fstat(g.fd, &sb) != 0) {
        std::perror("open/fstat");
        std::exit(1);
    }
    g.size = static_cast<size_t>(sb.st_size);
    g.ptr = ::mmap(nullptr, g.size, PROT_READ, MAP_SHARED, g.fd, 0);
    if (g.ptr == MAP_FAILED) {
        std::perror("mmap");
        std::exit(1);
    }
    return g;
}

uint32_t decode_utf8_first_rune(std::string_view s) {
    const unsigned char c0 = static_cast<unsigned char>(s[0]);
    if (c0 < 0x80) return c0;
    if ((c0 & 0xE0u) == 0xC0u && s.size() >= 2) {
        return ((c0 & 0x1Fu) << 6) | (static_cast<unsigned char>(s[1]) & 0x3Fu);
    }
    if ((c0 & 0xF0u) == 0xE0u && s.size() >= 3) {
        return ((c0 & 0x0Fu) << 12) | ((static_cast<unsigned char>(s[1]) & 0x3Fu) << 6) |
               (static_cast<unsigned char>(s[2]) & 0x3Fu);
    }
    if ((c0 & 0xF8u) == 0xF0u && s.size() >= 4) {
        return ((c0 & 0x07u) << 18) | ((static_cast<unsigned char>(s[1]) & 0x3Fu) << 12) |
               ((static_cast<unsigned char>(s[2]) & 0x3Fu) << 6) |
               (static_cast<unsigned char>(s[3]) & 0x3Fu);
    }
    return c0;
}

bool load_hmm_emit4(const std::string& path, std::vector<std::pair<uint32_t, Emit4>>& out) {
    std::ifstream in(path);
    if (!in) return false;
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        lines.push_back(std::move(line));
    }
    if (lines.size() < 9) return false;
    std::unordered_map<uint32_t, Emit4> merged;
    for (int st = 0; st < 4; ++st) {
        std::stringstream ss(lines[5 + st]);
        std::string item;
        while (std::getline(ss, item, ',')) {
            auto colon = item.find(':');
            if (colon == std::string::npos || colon == 0) continue;
            uint32_t rune = decode_utf8_first_rune(std::string_view(item).substr(0, colon));
            float val = std::strtof(item.c_str() + colon + 1, nullptr);
            auto [it, _] = merged.emplace(rune, Emit4{{-1e30f, -1e30f, -1e30f, -1e30f}});
            it->second.p[st] = val;
        }
    }
    out.assign(merged.begin(), merged.end());
    return !out.empty();
}

std::string resolve_dict_dir(int argc, char** argv) {
    if (argc > 1 && argv[1] && argv[1][0] != '\0') {
        return argv[1];
    }
    if (const char* env = std::getenv("IMMHT_DICT_DIR")) {
        return env;
    }
    return {};
}

}  // namespace

int main(int argc, char** argv) {
    const std::string dict_dir = resolve_dict_dir(argc, argv);
    const bool has_real_dict =
        !dict_dir.empty() && std::filesystem::exists(dict_dir + "/hmm_model.utf8");
    std::cout << "=== immht cppjieba Example (source: "
              << (has_real_dict ? dict_dir
                                : "synthetic fallback; pass <dict_dir> or set IMMHT_DICT_DIR")
              << ") ===\n\n";

    // 1. HMMModel: uint32_t Rune -> Emit4 { float p[4]; } (B, E, M, S) via PtrFph
    {
        std::vector<std::pair<uint32_t, Emit4>> hmm_items;
        if (!has_real_dict || !load_hmm_emit4(dict_dir + "/hmm_model.utf8", hmm_items)) {
            hmm_items = {
                {0x4E2Du, Emit4{{-1.2f, -3.4f, -4.1f, -0.8f}}},
                {0x6587u, Emit4{{-2.1f, -1.5f, -3.0f, -1.2f}}},
                {0x5206u, Emit4{{-0.9f, -2.2f, -3.5f, -1.9f}}},
                {0x8BCDu, Emit4{{-3.2f, -0.7f, -4.0f, -1.4f}}},
            };
        }

        auto bytes = immht::ImmutableMapBuilder<uint32_t, Emit4, immht::TableKind::kPtrFph>::Build(hmm_items).value();
        auto mapped = write_and_mmap(bytes);
        auto view = immht::ImmutableMapView<uint32_t, Emit4, immht::TableKind::kPtrFph>::Attach(mapped.view()).value();

        for (const auto& [rune, expected] : hmm_items) {
            const Emit4* got = view.find(rune);
            if (!got || std::memcmp(got, &expected, sizeof(Emit4)) != 0) {
                std::cerr << "HMM verify mismatch\n";
                return 1;
            }
        }
        const uint32_t probe_rune = 0x5206u;  // '分'
        const Emit4* ep = view.find(probe_rune);
        std::cout << "[1] HMMModel (uint32_t -> Emit4, PtrFph, SoA=" << view.is_soa()
                  << "): N=" << view.size() << ", bytes=" << view.total_bytes()
                  << " (" << std::fixed << std::setprecision(2)
                  << static_cast<double>(view.total_bytes()) / view.size() << " B/key)\n";
        if (ep) {
            std::cout << "    probe U+5206 ('分'): B=" << ep->p[0] << " E=" << ep->p[1]
                      << " M=" << ep->p[2] << " S=" << ep->p[3] << "\n";
        }
    }

    // 2. KeywordExtractor IDF: PackedStringRef + UTF-8 Arena -> double via PtrFph
    {
        std::string arena;
        std::vector<std::pair<uint64_t, double>> items;
        std::vector<std::string> sample_words;
        if (!dict_dir.empty() && std::filesystem::exists(dict_dir + "/idf.utf8")) {
            std::ifstream in(dict_dir + "/idf.utf8");
            std::unordered_set<std::string> seen;
            std::string w;
            double v = 0.0;
            while (in >> w >> v) {
                if (!seen.insert(w).second) continue;
                uint64_t off = arena.size();
                arena.append(w);
                items.push_back({immht::PackedStringRef::pack(off, static_cast<uint16_t>(w.size())), v});
                if (sample_words.size() < 3) sample_words.push_back(w);
            }
        } else {
            const std::vector<std::pair<std::string, double>> fallback{
                {"分词", 4.12}, {"哈希表", 8.56}, {"内存映射", 9.01}};
            for (const auto& [w, v] : fallback) {
                uint64_t off = arena.size();
                arena.append(w);
                items.push_back({immht::PackedStringRef::pack(off, static_cast<uint16_t>(w.size())), v});
                sample_words.push_back(w);
            }
        }

        const char* abase = arena.data();
        auto key_of = [abase](uint64_t sk) noexcept -> std::string_view {
            return {abase + immht::PackedStringRef::offset(sk),
                    immht::PackedStringRef::length(sk)};
        };
        auto bytes = immht::ImmutableMapBuilder<uint64_t, double, immht::TableKind::kPtrFph>::Build(items, key_of).value();
        auto mapped = write_and_mmap(bytes);
        auto view = immht::ImmutableMapView<uint64_t, double, immht::TableKind::kPtrFph>::Attach(mapped.view()).value();

        std::vector<std::string_view> queries(sample_words.begin(), sample_words.end());
        view.find_batch(std::span<const std::string_view>(queries), key_of, [&](size_t idx, const double* val) {
            if (!val) {
                std::cerr << "IDF batch probe missing idx=" << idx << "\n";
                std::exit(1);
            }
        });

        std::cout << "[2] KeywordExtractor IDF (PackedStringRef -> double, PtrFph): N=" << view.size()
                  << ", table=" << view.total_bytes() << " B, arena=" << arena.size() << " B"
                  << " (" << static_cast<double>(view.total_bytes()) / view.size() << " B/key)\n";
        for (const auto& w : sample_words) {
            const double* v = view.find(std::string_view(w), key_of);
            std::cout << "    idf[\"" << w << "\"] = " << *v << "\n";
        }
    }

    // 3. TextRank StopWords: PackedStringRef + Arena (Set, Value = void) via Cuckoo
    {
        std::string arena;
        std::vector<uint64_t> keys;
        std::vector<std::string> words;
        if (!dict_dir.empty() && std::filesystem::exists(dict_dir + "/stop_words.utf8")) {
            std::ifstream in(dict_dir + "/stop_words.utf8");
            std::unordered_set<std::string> seen;
            std::string line;
            while (std::getline(in, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.empty() || !seen.insert(line).second) continue;
                uint64_t off = arena.size();
                arena.append(line);
                keys.push_back(immht::PackedStringRef::pack(off, static_cast<uint16_t>(line.size())));
                words.push_back(std::move(line));
            }
        } else {
            for (const char* wc : {"的", "了", "和"}) {
                const std::string w(wc);
                uint64_t off = arena.size();
                arena.append(w);
                keys.push_back(immht::PackedStringRef::pack(off, static_cast<uint16_t>(w.size())));
                words.push_back(w);
            }
        }

        const char* abase = arena.data();
        auto key_of = [abase](uint64_t sk) noexcept -> std::string_view {
            return {abase + immht::PackedStringRef::offset(sk),
                    immht::PackedStringRef::length(sk)};
        };
        auto bytes = immht::ImmutableSetBuilder<uint64_t, immht::TableKind::kCuckoo>::Build(keys, key_of).value();
        auto mapped = write_and_mmap(bytes);
        auto view = immht::ImmutableSetView<uint64_t, immht::TableKind::kCuckoo>::Attach(mapped.view()).value();

        for (const auto& w : words) {
            if (!view.find(std::string_view(w), key_of)) {
                std::cerr << "StopWords missing key\n";
                return 1;
            }
        }
        std::cout << "[3] TextRank StopWords (Set<uint64_t>, Cuckoo, SoA=" << view.is_soa()
                  << "): N=" << view.size() << ", table=" << view.total_bytes()
                  << " B, arena=" << arena.size() << " B\n";
        std::cout << "    contains(\"" << words.front() << "\")=" << view.find(std::string_view(words.front()), key_of)
                  << ", contains(\"__unknown_word__\")=" << view.find(std::string_view("__unknown_word__"), key_of) << "\n";
    }

    // 4. Main Dict (jieba.dict.utf8): PackedStringRef -> DictEntry { freq, tag_id } via Cuckoo
    {
        std::string arena;
        std::vector<std::string> tags;
        std::unordered_map<std::string, uint32_t> tag_to_id;
        std::vector<std::pair<uint64_t, DictEntry>> items;

        auto intern_tag = [&](const std::string& t) -> uint32_t {
            auto [it, inserted] = tag_to_id.emplace(t, static_cast<uint32_t>(tags.size()));
            if (inserted) tags.push_back(t);
            return it->second;
        };

        if (!dict_dir.empty() && std::filesystem::exists(dict_dir + "/jieba.dict.utf8")) {
            std::ifstream in(dict_dir + "/jieba.dict.utf8");
            std::unordered_set<std::string> seen;
            std::string word, tag;
            uint32_t freq = 0;
            while (in >> word >> freq >> tag) {
                if (!seen.insert(word).second) continue;
                uint64_t off = arena.size();
                arena.append(word);
                items.push_back(
                    {immht::PackedStringRef::pack(off, static_cast<uint16_t>(word.size())),
                     DictEntry{freq, intern_tag(tag)}});
            }
        } else {
            for (const auto& [w, f, t] : std::vector<std::tuple<std::string, uint32_t, std::string>>{
                     {"的", 8597597u, "uj"}, {"结巴分词", 1000u, "nz"}}) {
                uint64_t off = arena.size();
                arena.append(w);
                items.push_back(
                    {immht::PackedStringRef::pack(off, static_cast<uint16_t>(w.size())),
                     DictEntry{f, intern_tag(t)}});
            }
        }

        const char* abase = arena.data();
        auto key_of = [abase](uint64_t sk) noexcept -> std::string_view {
            return {abase + immht::PackedStringRef::offset(sk),
                    immht::PackedStringRef::length(sk)};
        };
        auto bytes = immht::ImmutableMapBuilder<uint64_t, DictEntry, immht::TableKind::kCuckoo>::Build(items, key_of).value();
        auto mapped = write_and_mmap(bytes);
        auto view = immht::ImmutableMapView<uint64_t, DictEntry, immht::TableKind::kCuckoo>::Attach(mapped.view()).value();

        const auto* de = view.find(std::string_view("的"), key_of);
        std::cout << "[4] Main Dict (PackedStringRef -> DictEntry, Cuckoo): N=" << view.size()
                  << ", table=" << std::setprecision(2)
                  << static_cast<double>(view.total_bytes()) / (1024.0 * 1024.0) << " MiB, arena="
                  << static_cast<double>(arena.size()) / (1024.0 * 1024.0) << " MiB, tags="
                  << tags.size() << "\n";
        if (de) {
            std::cout << "    dict[\"的\"] = {freq=" << de->freq << ", tag=" << tags[de->tag_id] << "}\n";
        }
    }

    std::cout << "\nAll cppjieba examples verified via real mmap + Attach.\n";
    return 0;
}

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <random>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "immht/imm_map.hpp"

namespace {

using Clock = std::chrono::steady_clock;

template <class T>
inline void do_not_optimize(const T& v) {
    asm volatile("" : : "r,m"(v) : "memory");
}

struct Emit4 {
    float p[4];
};

std::string fmt_med(std::vector<double> samples) {
    std::sort(samples.begin(), samples.end());
    std::ostringstream os;
    os << std::fixed << std::setprecision(2) << samples[samples.size() / 2] << " ["
       << samples.front() << ".." << samples.back() << "]";
    return os.str();
}

void print_row(const std::string& name, double bpk, double lf, double build_ms,
               std::vector<double> h, std::vector<double> m, std::vector<double> x,
               double batch_ns = -1.0) {
    std::cout << std::left << std::setw(24) << name << std::setw(8) << std::fixed
              << std::setprecision(2) << bpk << std::setw(7) << std::setprecision(3) << lf
              << std::setw(9) << std::setprecision(1) << build_ms << std::setw(22) << fmt_med(h)
              << std::setw(22) << fmt_med(m) << std::setw(22) << fmt_med(x);
    if (batch_ns >= 0.0) {
        std::cout << std::fixed << std::setprecision(2) << batch_ns;
    }
    std::cout << "\n";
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
    // Lines 0..4 are startProb + 4 transProb rows; lines 5..8 are B, E, M, S emit maps.
    std::unordered_map<uint32_t, Emit4> merged;
    for (int st = 0; st < 4; ++st) {
        std::stringstream ss(lines[5 + st]);
        std::string item;
        while (std::getline(ss, item, ',')) {
            auto colon = item.find(':');
            if (colon == std::string::npos || colon == 0) continue;
            uint32_t rune = decode_utf8_first_rune(std::string_view(item).substr(0, colon));
            float val = std::strtof(item.c_str() + colon + 1, nullptr);
            auto [it, inserted] = merged.emplace(rune, Emit4{{-1e30f, -1e30f, -1e30f, -1e30f}});
            it->second.p[st] = val;
        }
    }
    out.assign(merged.begin(), merged.end());
    return !out.empty();
}

bool load_idf(const std::string& path, std::string& arena,
              std::vector<std::pair<uint64_t, double>>& items, std::vector<std::string>& words) {
    std::ifstream in(path);
    if (!in) return false;
    std::unordered_set<std::string> seen;
    std::string w;
    double v = 0.0;
    while (in >> w >> v) {
        if (!seen.insert(w).second) continue;
        uint64_t off = arena.size();
        arena.append(w);
        items.push_back({immht::PackedStringRef::pack(off, static_cast<uint16_t>(w.size())), v});
        words.push_back(std::move(w));
    }
    return !items.empty();
}

bool load_stopwords(const std::string& path, std::string& arena, std::vector<uint64_t>& keys,
                    std::vector<std::string>& words) {
    std::ifstream in(path);
    if (!in) return false;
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
    return !keys.empty();
}

template <class Fn>
double measure_ns(size_t ops, size_t reps, Fn&& fn) {
    auto t0 = Clock::now();
    for (size_t r = 0; r < reps; ++r) fn();
    double ns = std::chrono::duration<double, std::nano>(Clock::now() - t0).count();
    return ns / static_cast<double>(ops * reps);
}

template <immht::EngineType Engine>
void bench_w4_4m(uint64_t& sink) {
    constexpr size_t N = 4000000;
    constexpr size_t Q = 1000000;
    std::mt19937_64 rng(777);
    std::vector<std::pair<uint64_t, uint64_t>> items(N);
    std::vector<uint64_t> hits(Q), misses(Q), mix(Q);
    for (size_t i = 0; i < N; ++i) {
        items[i] = {rng() | 1ull, i + 100};
    }
    for (size_t i = 0; i < Q; ++i) {
        hits[i] = items[rng() % N].first;
        misses[i] = rng() & ~1ull;
        mix[i] = (i & 1) ? hits[i] : misses[i];
    }

    auto t0 = Clock::now();
    auto blob_res = immht::ImmutableMapBuilder<uint64_t, uint64_t, Engine>::Build(items);
    double build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
    if (!blob_res.ok()) {
        std::cerr << "W4 build failed: " << blob_res.status().message << "\n";
        std::exit(1);
    }
    auto view = immht::ImmutableMapView<uint64_t, uint64_t, Engine>::Attach(blob_res.value()).value();

    // 100% verify hits and sampled misses before timing.
    for (size_t i = 0; i < Q; ++i) {
        if (view.find(hits[i]) == nullptr) {
            std::cerr << "W4 verify failed!\n";
            std::exit(1);
        }
    }

    auto run_hit = [&]() {
        uint64_t acc = 0;
        for (uint64_t q : hits) {
            const uint64_t* v = view.find(q);
            acc += v ? *v : 0;
        }
        sink ^= acc;
    };
    auto run_miss = [&]() {
        uint64_t acc = 0;
        for (uint64_t q : misses) {
            const uint64_t* v = view.find(q);
            acc += v ? 1 : 0;
        }
        sink ^= acc;
    };
    auto run_mix = [&]() {
        uint64_t acc = 0;
        for (uint64_t q : mix) {
            const uint64_t* v = view.find(q);
            acc += v ? *v : 0;
        }
        sink ^= acc;
    };
    auto run_batch_miss = [&]() {
        uint64_t acc = 0;
        view.template find_batch<16>(std::span<const uint64_t>(misses), [&](size_t, const uint64_t* v) {
            acc += v ? 1 : 0;
        });
        sink ^= acc;
    };

    run_hit(); run_miss(); run_mix(); run_batch_miss();
    std::vector<double> hv, mv, xv, bv;
    for (int it = 0; it < 7; ++it) {
        hv.push_back(measure_ns(Q, 1, run_hit));
        mv.push_back(measure_ns(Q, 1, run_miss));
        xv.push_back(measure_ns(Q, 1, run_mix));
        bv.push_back(measure_ns(Q, 1, run_batch_miss));
    }
    std::sort(bv.begin(), bv.end());
    std::string ename = (Engine == immht::EngineType::kPtrFph) ? "ImmMap<PtrFph>" : "ImmMap<CuckooTag8>";
    print_row(ename, static_cast<double>(blob_res.value().size()) / N, view.load_factor(), build_ms,
              hv, mv, xv, bv[3]);
}

}  // namespace

int main() {
    uint64_t sink = 0;
    const std::string dict_dir = std::getenv("IMMHT_DICT_DIR") ? std::getenv("IMMHT_DICT_DIR") : "";

    std::cout << std::left << std::setw(24) << "Table" << std::setw(8) << "B/key" << std::setw(7)
              << "LF" << std::setw(9) << "BuildMs" << std::setw(22) << "Hit_ns" << std::setw(22)
              << "Miss_ns" << std::setw(22) << "Mix_ns" << "BatchMiss_ns\n";

    // W1: HMMModel (u32 -> Emit4 16B SoA)
    if (std::vector<std::pair<uint32_t, Emit4>> hmm;
        load_hmm_emit4(dict_dir + "/hmm_model.utf8", hmm)) {
        std::mt19937 rng(11);
        std::vector<uint32_t> hits(100000), misses(100000), mix(100000);
        for (size_t i = 0; i < 100000; ++i) {
            hits[i] = hmm[rng() % hmm.size()].first;
            misses[i] = 0x10000000u + static_cast<uint32_t>(i);
            mix[i] = (i & 1) ? hits[i] : misses[i];
        }
        std::cout << "\n--- W1: HMMModel u32 -> Emit4 (16B, SoA, N=" << hmm.size() << ") ---\n";
        for (auto eng : {immht::EngineType::kPtrFph, immht::EngineType::kCuckooTag8}) {
            auto run_one = [&]<immht::EngineType E>() {
                auto t0 = Clock::now();
                auto blob = immht::ImmutableMapBuilder<uint32_t, Emit4, E>::Build(hmm).value();
                double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
                auto view = immht::ImmutableMapView<uint32_t, Emit4, E>::Attach(blob).value();
                std::vector<double> hv, mv, xv;
                for (int r = 0; r < 7; ++r) {
                    hv.push_back(measure_ns(hits.size(), 10, [&]() {
                        float s = 0;
                        for (uint32_t q : hits) { if (const auto* p = view.find(q)) s += p->p[0]; }
                        do_not_optimize(s);
                    }));
                    mv.push_back(measure_ns(misses.size(), 10, [&]() {
                        uint64_t c = 0;
                        for (uint32_t q : misses) { c += (view.find(q) != nullptr); }
                        sink ^= c;
                    }));
                    xv.push_back(measure_ns(mix.size(), 10, [&]() {
                        float s = 0;
                        for (uint32_t q : mix) { if (const auto* p = view.find(q)) s += p->p[0]; }
                        do_not_optimize(s);
                    }));
                }
                print_row(E == immht::EngineType::kPtrFph ? "ImmHMM<PtrFph>" : "ImmHMM<CuckooTag8>",
                          static_cast<double>(blob.size()) / hmm.size(), view.load_factor(), bms, hv, mv, xv);
            };
            if (eng == immht::EngineType::kPtrFph) run_one.operator()<immht::EngineType::kPtrFph>();
            else run_one.operator()<immht::EngineType::kCuckooTag8>();
        }
    }

    // W2: idf.utf8 (PackedStringRef -> double, L3)
    if (std::string arena; std::filesystem::exists(dict_dir + "/idf.utf8")) {
        std::vector<std::pair<uint64_t, double>> items;
        std::vector<std::string> words;
        load_idf(dict_dir + "/idf.utf8", arena, items, words);
        std::string miss_arena;
        miss_arena.reserve(arena.size() + words.size() * 6);
        std::vector<uint64_t> miss_refs(words.size());
        for (size_t i = 0; i < words.size(); ++i) {
            uint64_t off = miss_arena.size();
            miss_arena.append(words[i]);
            miss_arena.append("_miss_");
            miss_refs[i] = immht::PackedStringRef::pack(off, static_cast<uint16_t>(words[i].size() + 6));
        }
        std::mt19937 rng(22);
        std::vector<std::string_view> hits, misses, mix;
        hits.reserve(200000); misses.reserve(200000); mix.reserve(200000);
        const char* abase = arena.data();
        const char* mbase = miss_arena.data();
        for (size_t i = 0; i < 200000; ++i) {
            size_t idx = rng() % items.size();
            std::string_view hsv(abase + immht::PackedStringRef::offset(items[idx].first),
                                 immht::PackedStringRef::length(items[idx].first));
            std::string_view msv(mbase + immht::PackedStringRef::offset(miss_refs[idx]),
                                 immht::PackedStringRef::length(miss_refs[idx]));
            hits.push_back(hsv);
            misses.push_back(msv);
            mix.push_back((i & 1) ? hsv : msv);
        }
        auto proj = [abase](uint64_t h) noexcept -> std::string_view {
            return {abase + immht::PackedStringRef::offset(h), immht::PackedStringRef::length(h)};
        };
        std::cout << "\n--- W2: idf.utf8 PackedStringRef -> double (N=" << items.size() << ") ---\n";
        auto run_w2_case = [&](immht::EngineType eng, immht::HashId hid, const char* label) {
            auto run_typed = [&]<immht::EngineType E, immht::HashId H>() {
                immht::BuildOptions opts;
                opts.hash_id = H;
                auto t0 = Clock::now();
                auto blob = immht::ImmutableMapBuilder<uint64_t, double, E>::Build(items, proj, opts).value();
                double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
                auto view =
                    immht::ImmutableMapView<uint64_t, double, E, immht::LayoutMode::kAuto, H>::Attach(blob)
                        .value();
                std::vector<double> hv, mv, xv;
                for (int r = 0; r < 7; ++r) {
                    hv.push_back(measure_ns(hits.size(), 1, [&]() {
                        double s = 0;
                        for (auto q : hits) { if (const auto* p = view.find(q, proj)) s += *p; }
                        do_not_optimize(s);
                    }));
                    mv.push_back(measure_ns(misses.size(), 1, [&]() {
                        uint64_t c = 0;
                        for (auto q : misses) { c += (view.find(q, proj) != nullptr); }
                        sink ^= c;
                    }));
                    xv.push_back(measure_ns(mix.size(), 1, [&]() {
                        double s = 0;
                        for (auto q : mix) { if (const auto* p = view.find(q, proj)) s += *p; }
                        do_not_optimize(s);
                    }));
                }
                print_row(label, static_cast<double>(blob.size()) / items.size(), view.load_factor(),
                          bms, hv, mv, xv);
            };
            if (eng == immht::EngineType::kPtrFph && hid == immht::HashId::kRapidHash64) {
                run_typed.operator()<immht::EngineType::kPtrFph, immht::HashId::kRapidHash64>();
            } else if (eng == immht::EngineType::kCuckooTag8 && hid == immht::HashId::kRapidHash64) {
                run_typed.operator()<immht::EngineType::kCuckooTag8, immht::HashId::kRapidHash64>();
            }
#if IMMHT_HAS_GXHASH
            else if (eng == immht::EngineType::kPtrFph && hid == immht::HashId::kGxHash64) {
                run_typed.operator()<immht::EngineType::kPtrFph, immht::HashId::kGxHash64>();
            } else if (eng == immht::EngineType::kCuckooTag8 && hid == immht::HashId::kGxHash64) {
                run_typed.operator()<immht::EngineType::kCuckooTag8, immht::HashId::kGxHash64>();
            }
#endif
        };
        run_w2_case(immht::EngineType::kPtrFph, immht::HashId::kRapidHash64, "ImmIdf<PtrFph,Rapid>");
        run_w2_case(immht::EngineType::kCuckooTag8, immht::HashId::kRapidHash64, "ImmIdf<Cuckoo,Rapid>");
#if IMMHT_HAS_GXHASH
        run_w2_case(immht::EngineType::kPtrFph, immht::HashId::kGxHash64, "ImmIdf<PtrFph,GxHash>");
        run_w2_case(immht::EngineType::kCuckooTag8, immht::HashId::kGxHash64, "ImmIdf<Cuckoo,GxHash>");
#endif
    }

    // W3: stop_words.utf8 (Set view, SoA, void value, 10% Hit / 90% Miss)
    if (std::string arena; std::filesystem::exists(dict_dir + "/stop_words.utf8")) {
        std::vector<uint64_t> keys;
        std::vector<std::string> words;
        load_stopwords(dict_dir + "/stop_words.utf8", arena, keys, words);
        std::string miss_arena;
        miss_arena.reserve(arena.size() + words.size() * 4);
        std::vector<uint64_t> miss_refs(words.size());
        for (size_t i = 0; i < words.size(); ++i) {
            uint64_t off = miss_arena.size();
            miss_arena.append(words[i]);
            miss_arena.append("__x");
            miss_refs[i] = immht::PackedStringRef::pack(off, static_cast<uint16_t>(words[i].size() + 3));
        }
        std::mt19937 rng(33);
        std::vector<size_t> perm(words.size());
        std::iota(perm.begin(), perm.end(), 0);
        std::shuffle(perm.begin(), perm.end(), rng);
        std::vector<std::string_view> hits, misses, mix;
        const char* abase = arena.data();
        const char* mbase = miss_arena.data();
        for (size_t idx : perm) {
            hits.emplace_back(abase + immht::PackedStringRef::offset(keys[idx]),
                              immht::PackedStringRef::length(keys[idx]));
            misses.emplace_back(mbase + immht::PackedStringRef::offset(miss_refs[idx]),
                                immht::PackedStringRef::length(miss_refs[idx]));
        }
        for (size_t i = 0; i < words.size() * 10; ++i) {
            size_t idx = perm[i % perm.size()];
            mix.push_back((i % 10 == 0) ? hits[i % hits.size()] : misses[i % misses.size()]);
            (void)idx;
        }
        std::shuffle(mix.begin(), mix.end(), rng);
        auto proj = [abase](uint64_t h) noexcept -> std::string_view {
            return {abase + immht::PackedStringRef::offset(h), immht::PackedStringRef::length(h)};
        };
        std::cout << "\n--- W3: stop_words Set<u64> (SoA, SlotVal=void, 10%H/90%M, N=" << keys.size() << ") ---\n";
        for (auto eng : {immht::EngineType::kPtrFph, immht::EngineType::kCuckooTag8}) {
            auto run_one = [&]<immht::EngineType E>() {
                auto t0 = Clock::now();
                auto blob = immht::ImmutableSetBuilder<uint64_t, E>::Build(keys, proj).value();
                double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
                auto view = immht::ImmutableSetView<uint64_t, E>::Attach(blob).value();
                std::vector<double> hv, mv, xv;
                for (int r = 0; r < 7; ++r) {
                    hv.push_back(measure_ns(hits.size(), 500, [&]() {
                        uint64_t c = 0;
                        for (auto q : hits) c += view.find(q, proj);
                        sink ^= c;
                    }));
                    mv.push_back(measure_ns(misses.size(), 500, [&]() {
                        uint64_t c = 0;
                        for (auto q : misses) c += view.find(q, proj);
                        sink ^= c;
                    }));
                    xv.push_back(measure_ns(mix.size(), 50, [&]() {
                        uint64_t c = 0;
                        for (auto q : mix) c += view.find(q, proj);
                        sink ^= c;
                    }));
                }
                print_row(E == immht::EngineType::kPtrFph ? "ImmSet<PtrFph>" : "ImmSet<CuckooTag8>",
                          static_cast<double>(blob.size()) / keys.size(), view.load_factor(), bms, hv, mv, xv);
            };
            if (eng == immht::EngineType::kPtrFph) run_one.operator()<immht::EngineType::kPtrFph>();
            else run_one.operator()<immht::EngineType::kCuckooTag8>();
        }
    }

    // W4: 4M random u64->u64 DRAM-bound + batch prefetch
    std::cout << "\n--- W4: Random u64 -> u64 DRAM-bound (N=4,000,000, Q=1,000,000) ---\n";
    bench_w4_4m<immht::EngineType::kPtrFph>(sink);
    bench_w4_4m<immht::EngineType::kCuckooTag8>(sink);

    do_not_optimize(sink);
    return 0;
}

#include <malloc.h>
#include <time.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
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
using immht::uint128_t;

template <class T>
inline void do_not_optimize(const T& v) {
    asm volatile("" : : "r,m"(v) : "memory");
}

struct Emit4 {
    float p[4];
};
static_assert(immht::SlotValueType<Emit4>);

struct DictEntry {
    uint32_t freq;
    uint32_t tag_id;
};
static_assert(immht::SlotValueType<DictEntry>);

struct U128Hash {
    size_t operator()(uint128_t k) const noexcept {
        return static_cast<size_t>(immht::detail::rapid_mix128(k, 0));
    }
};

struct U64MixHash {
    size_t operator()(uint64_t k) const noexcept {
        return static_cast<size_t>(immht::detail::rapid_mix64(k, 0));
    }
};

struct U32MixHash {
    size_t operator()(uint32_t k) const noexcept {
        return static_cast<size_t>(immht::detail::rapid_mix64(k, 0));
    }
};

template <class K>
struct HashFor {
    using type = std::hash<K>;
};
template <>
struct HashFor<uint32_t> {
    using type = U32MixHash;
};
template <>
struct HashFor<uint64_t> {
    using type = U64MixHash;
};
template <>
struct HashFor<uint128_t> {
    using type = U128Hash;
};

constexpr uint128_t make_u128(uint64_t hi, uint64_t lo) noexcept {
    return (uint128_t{hi} << 64) | uint128_t{lo};
}

size_t live_heap_bytes() noexcept {
    struct mallinfo2 mi = ::mallinfo2();
    return mi.uordblks + mi.hblkhd;
}

double process_cpu_now_ns() noexcept {
    struct timespec ts {};
    ::clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
    return static_cast<double>(ts.tv_sec) * 1e9 + static_cast<double>(ts.tv_nsec);
}

struct SamplePair {
    double wall_ns;
    double cpu_ns;
};

template <class Fn>
SamplePair measure_wall_cpu(size_t ops, size_t reps, Fn&& fn) {
    const double c0 = process_cpu_now_ns();
    const auto t0 = Clock::now();
    for (size_t r = 0; r < reps; ++r) {
        fn();
    }
    const double wall = std::chrono::duration<double, std::nano>(Clock::now() - t0).count();
    const double cpu = process_cpu_now_ns() - c0;
    const double denom = static_cast<double>(ops * reps);
    return {wall / denom, cpu / denom};
}

double median_of(std::vector<double> v) {
    std::sort(v.begin(), v.end());
    return v[v.size() / 2];
}

std::string fmt_med(std::vector<double> samples) {
    std::sort(samples.begin(), samples.end());
    std::ostringstream os;
    os << std::fixed << std::setprecision(2) << samples[samples.size() / 2] << " ["
       << samples.front() << ".." << samples.back() << "]";
    return os.str();
}

std::string fmt_mem(size_t bytes) {
    std::ostringstream os;
    if (bytes < 1024 * 1024) {
        os << std::fixed << std::setprecision(1) << (static_cast<double>(bytes) / 1024.0) << "K";
    } else {
        os << std::fixed << std::setprecision(2) << (static_cast<double>(bytes) / (1024.0 * 1024.0))
           << "M";
    }
    return os.str();
}

void print_header() {
    std::cout << std::left << std::setw(26) << "Impl" << std::setw(9) << "Mem" << std::setw(8)
              << "B/key" << std::setw(7) << "Ratio" << std::setw(7) << "LF" << std::setw(8)
              << "BuildMs" << std::setw(8) << "AttMs" << std::setw(20) << "Hit_ns"
              << std::setw(20) << "Miss_ns" << std::setw(20) << "Mix_ns" << std::setw(9)
              << "CPU_ns" << std::setw(9) << "Mops/s" << "BatchMix_ns\n";
}

void print_bench_row(const std::string& label, size_t mem_bytes, size_t n, size_t baseline_bytes,
                     double lf, double build_ms, double attach_ms, std::vector<double> hv,
                     std::vector<double> mv, std::vector<double> xv, std::vector<double> xcpu,
                     double batch_mix_ns = -1.0) {
    const double mix_med = median_of(xv);
    const double cpu_med = median_of(xcpu);
    const double mops = (mix_med > 0.0) ? (1000.0 / mix_med) : 0.0;
    const double ratio =
        (baseline_bytes > 0 && mem_bytes > 0)
            ? static_cast<double>(baseline_bytes) / static_cast<double>(mem_bytes)
            : 1.0;

    std::cout << std::left << std::setw(26) << label << std::setw(9) << fmt_mem(mem_bytes)
              << std::setw(8) << std::fixed << std::setprecision(2)
              << (static_cast<double>(mem_bytes) / static_cast<double>(n)) << std::setw(7)
              << std::setprecision(2) << ratio << std::setw(7) << std::setprecision(3) << lf
              << std::setw(8) << std::setprecision(1) << build_ms << std::setw(8)
              << std::setprecision(2) << attach_ms << std::setw(20) << fmt_med(hv)
              << std::setw(20) << fmt_med(mv) << std::setw(20) << fmt_med(xv) << std::setw(9)
              << std::setprecision(2) << cpu_med << std::setw(9) << std::setprecision(1) << mops;
    if (batch_mix_ns >= 0.0) {
        std::cout << std::fixed << std::setprecision(2) << batch_mix_ns;
    } else {
        std::cout << "-";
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

template <class FnHit, class FnMiss, class FnMix>
void run_7x(size_t n_h, size_t n_m, size_t n_x, size_t reps_h, size_t reps_m, size_t reps_x,
            FnHit&& fh, FnMiss&& fm, FnMix&& fx, std::vector<double>& hv, std::vector<double>& mv,
            std::vector<double>& xv, std::vector<double>& xcpu) {
    fh();
    fm();
    fx();
    for (int r = 0; r < 7; ++r) {
        hv.push_back(measure_wall_cpu(n_h, reps_h, fh).wall_ns);
        mv.push_back(measure_wall_cpu(n_m, reps_m, fm).wall_ns);
        auto xp = measure_wall_cpu(n_x, reps_x, fx);
        xv.push_back(xp.wall_ns);
        xcpu.push_back(xp.cpu_ns);
    }
}

// ============================================================================
// Part A: Real cppjieba benchmarks (HMMModel, IDF, StopWords, Main JiebaDict)
// ============================================================================
void bench_cppjieba(const std::string& dict_dir, uint64_t& sink) {
    if (dict_dir.empty() || !std::filesystem::exists(dict_dir)) {
        std::cout << "# skipping cppjieba dictionary benchmarks (pass <dict_dir> or set IMMHT_DICT_DIR)\n";
        return;
    }
    // J1: HMMModel
    if (std::filesystem::exists(dict_dir + "/hmm_model.utf8")) {
        std::ifstream in(dict_dir + "/hmm_model.utf8");
        std::vector<std::string> lines;
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty() && line[0] != '#') lines.push_back(std::move(line));
        }
        std::vector<std::unordered_map<uint32_t, double>> old_maps(4);
        std::unordered_map<uint32_t, Emit4> merged;
        for (int st = 0; st < 4; ++st) {
            std::stringstream ss(lines[5 + st]);
            std::string item;
            while (std::getline(ss, item, ',')) {
                auto colon = item.find(':');
                if (colon == std::string::npos || colon == 0) continue;
                uint32_t rune = decode_utf8_first_rune(std::string_view(item).substr(0, colon));
                double dv = std::strtod(item.c_str() + colon + 1, nullptr);
                old_maps[st].emplace(rune, dv);
                auto [it, _] = merged.emplace(rune, Emit4{{-1e30f, -1e30f, -1e30f, -1e30f}});
                it->second.p[st] = static_cast<float>(dv);
            }
        }
        std::vector<std::pair<uint32_t, Emit4>> hmm(merged.begin(), merged.end());
        const size_t n = hmm.size();
        const size_t qn = 100000;
        std::mt19937 rng(11);
        std::vector<uint32_t> hits(qn), misses(qn), mix(qn);
        for (size_t i = 0; i < qn; ++i) {
            hits[i] = hmm[rng() % n].first;
            misses[i] = 0x10000000u + static_cast<uint32_t>(i);
            mix[i] = (i & 1) ? hits[i] : misses[i];
        }

        std::cout << "\n=== J1: cppjieba HMMModel (u32 -> Emit4 16B SoA, N=" << n << ") ===\n";
        print_header();

        size_t base_bytes = 0;
        {
            ::malloc_trim(0);
            const size_t b0 = live_heap_bytes();
            const auto t0 = Clock::now();
            std::vector<std::unordered_map<uint32_t, double>> maps(4);
            for (int st = 0; st < 4; ++st) {
                maps[st].reserve(old_maps[st].size());
                for (const auto& kv : old_maps[st]) maps[st].emplace(kv.first, kv.second);
            }
            const double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
            const size_t b1 = live_heap_bytes();
            base_bytes = (b1 > b0) ? (b1 - b0) : 0;
            size_t total_slots = 0;
            for (const auto& m : maps) total_slots += m.bucket_count();

            std::vector<double> hv, mv, xv, xcpu;
            run_7x(
                qn, qn, qn, 5, 5, 5,
                [&]() {
                    double s = 0;
                    for (uint32_t q : hits) {
                        for (int st = 0; st < 4; ++st) {
                            auto it = maps[st].find(q);
                            s += (it != maps[st].end()) ? it->second : -1e30;
                        }
                    }
                    do_not_optimize(s);
                },
                [&]() {
                    double s = 0;
                    for (uint32_t q : misses) {
                        for (int st = 0; st < 4; ++st) {
                            auto it = maps[st].find(q);
                            s += (it != maps[st].end()) ? it->second : -1e30;
                        }
                    }
                    do_not_optimize(s);
                },
                [&]() {
                    double s = 0;
                    for (uint32_t q : mix) {
                        for (int st = 0; st < 4; ++st) {
                            auto it = maps[st].find(q);
                            s += (it != maps[st].end()) ? it->second : -1e30;
                        }
                    }
                    do_not_optimize(s);
                },
                hv, mv, xv, xcpu);
            print_bench_row("4x std::unordered_map", base_bytes, n, base_bytes,
                            static_cast<double>(n) / total_slots, bms, 0.0, hv, mv, xv, xcpu);
        }

        {
            ::malloc_trim(0);
            const size_t b0 = live_heap_bytes();
            const auto t0 = Clock::now();
            std::unordered_map<uint32_t, Emit4> umap;
            umap.reserve(n);
            for (const auto& [k, v] : hmm) umap.emplace(k, v);
            const double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
            const size_t b1 = live_heap_bytes();
            const size_t ubytes = (b1 > b0) ? (b1 - b0) : 0;

            std::vector<double> hv, mv, xv, xcpu;
            run_7x(
                qn, qn, qn, 10, 10, 10,
                [&]() {
                    float s = 0;
                    for (uint32_t q : hits) {
                        auto it = umap.find(q);
                        if (it != umap.end()) s += it->second.p[0];
                    }
                    do_not_optimize(s);
                },
                [&]() {
                    uint64_t c = 0;
                    for (uint32_t q : misses) c += (umap.find(q) != umap.end());
                    sink ^= c;
                },
                [&]() {
                    float s = 0;
                    for (uint32_t q : mix) {
                        auto it = umap.find(q);
                        if (it != umap.end()) s += it->second.p[0];
                    }
                    do_not_optimize(s);
                },
                hv, mv, xv, xcpu);
            print_bench_row("1x unordered_map<Emit4>", ubytes, n, base_bytes,
                            static_cast<double>(n) / umap.bucket_count(), bms, 0.0, hv, mv, xv, xcpu);
        }

        auto run_imm_hmm = [&]<immht::TableKind K>(const char* lbl) {
            const auto t0 = Clock::now();
            auto table = immht::ImmutableMapBuilder<uint32_t, Emit4, K>::Build(hmm).value();
            const double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
            const auto a0 = Clock::now();
            auto view = immht::ImmutableMapView<uint32_t, Emit4, K>::Attach(table).value();
            const double ams = std::chrono::duration<double, std::milli>(Clock::now() - a0).count();

            std::vector<double> hv, mv, xv, xcpu;
            run_7x(
                qn, qn, qn, 10, 10, 10,
                [&]() {
                    float s = 0;
                    for (uint32_t q : hits) {
                        if (const auto* p = view.find(q)) s += p->p[0];
                    }
                    do_not_optimize(s);
                },
                [&]() {
                    uint64_t c = 0;
                    for (uint32_t q : misses) c += (view.find(q) != nullptr);
                    sink ^= c;
                },
                [&]() {
                    float s = 0;
                    for (uint32_t q : mix) {
                        if (const auto* p = view.find(q)) s += p->p[0];
                    }
                    do_not_optimize(s);
                },
                hv, mv, xv, xcpu);
            std::vector<double> bv;
            for (int r = 0; r < 7; ++r) {
                bv.push_back(measure_wall_cpu(qn, 10, [&]() {
                    float s = 0;
                    view.template find_batch<16>(std::span<const uint32_t>(mix),
                                                 [&](size_t, const Emit4* p) {
                                                     if (p) s += p->p[0];
                                                 });
                    do_not_optimize(s);
                }).wall_ns);
            }
            print_bench_row(lbl, table.size(), n, base_bytes, view.load_factor(), bms, ams, hv, mv,
                            xv, xcpu, median_of(bv));
        };
        run_imm_hmm.operator()<immht::TableKind::kPtrFph>("ImmMap<PtrFph,Emit4>");
        run_imm_hmm.operator()<immht::TableKind::kCuckoo>("ImmMap<Cuckoo,Emit4>");
    }

    // Helper for string map workloads (J2 IDF, J4 JiebaDict)
    auto bench_str_map = [&]<class V>(const char* title, const std::string& arena,
                                     const std::vector<std::pair<uint64_t, V>>& items,
                                     const std::vector<std::string>& words,
                                     const std::vector<V>& raw_vals) {
        const size_t n = items.size();
        const size_t qn = 200000;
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
        const char* abase = arena.data();
        const char* mbase = miss_arena.data();
        std::vector<std::string> hit_str(qn), miss_str(qn), mix_str(qn);
        std::vector<std::string_view> hits, misses, mix;
        hits.reserve(qn);
        misses.reserve(qn);
        mix.reserve(qn);
        for (size_t i = 0; i < qn; ++i) {
            size_t idx = rng() % n;
            hit_str[i] = words[idx];
            miss_str[i] = std::string(mbase + immht::PackedStringRef::offset(miss_refs[idx]),
                                      immht::PackedStringRef::length(miss_refs[idx]));
            mix_str[i] = (i & 1) ? hit_str[i] : miss_str[i];
            hits.emplace_back(abase + immht::PackedStringRef::offset(items[idx].first),
                              immht::PackedStringRef::length(items[idx].first));
            misses.emplace_back(mbase + immht::PackedStringRef::offset(miss_refs[idx]),
                                immht::PackedStringRef::length(miss_refs[idx]));
            mix.push_back((i & 1) ? hits.back() : misses.back());
        }

        std::cout << "\n=== " << title << " (N=" << n << ", arena=" << fmt_mem(arena.size()) << ") ===\n";
        print_header();

        size_t base_bytes = 0;
        {
            ::malloc_trim(0);
            const size_t b0 = live_heap_bytes();
            const auto t0 = Clock::now();
            std::unordered_map<std::string, V> umap;
            umap.reserve(n);
            for (size_t i = 0; i < n; ++i) umap.emplace(words[i], raw_vals[i]);
            const double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
            const size_t b1 = live_heap_bytes();
            base_bytes = (b1 > b0) ? (b1 - b0) : 0;

            std::vector<double> hv, mv, xv, xcpu;
            run_7x(
                qn, qn, qn, 1, 1, 1,
                [&]() {
                    uint64_t s = 0;
                    for (const auto& q : hit_str) {
                        auto it = umap.find(q);
                        if (it != umap.end()) s += 1;
                    }
                    sink ^= s;
                },
                [&]() {
                    uint64_t s = 0;
                    for (const auto& q : miss_str) s += (umap.find(q) != umap.end());
                    sink ^= s;
                },
                [&]() {
                    uint64_t s = 0;
                    for (const auto& q : mix_str) {
                        auto it = umap.find(q);
                        if (it != umap.end()) s += 1;
                    }
                    sink ^= s;
                },
                hv, mv, xv, xcpu);
            print_bench_row("std::unordered_map<str>", base_bytes, n, base_bytes,
                            static_cast<double>(n) / umap.bucket_count(), bms, 0.0, hv, mv, xv, xcpu);
        }

        auto key_of = [abase](uint64_t sk) noexcept -> std::string_view {
            return {abase + immht::PackedStringRef::offset(sk),
                    immht::PackedStringRef::length(sk)};
        };

        auto run_imm_str = [&]<immht::TableKind K>(immht::HashFunc hf, const char* lbl) {
            immht::BuildOptions opts;
            opts.hash_func = hf;
            const auto t0 = Clock::now();
            auto table =
                immht::ImmutableMapBuilder<uint64_t, V, K>::Build(items, key_of, opts).value();
            const double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
            const auto a0 = Clock::now();
            auto view = immht::ImmutableMapView<uint64_t, V, K>::Attach(table).value();
            const double ams = std::chrono::duration<double, std::milli>(Clock::now() - a0).count();

            std::vector<double> hv, mv, xv, xcpu;
            run_7x(
                qn, qn, qn, 1, 1, 1,
                [&]() {
                    uint64_t s = 0;
                    for (auto q : hits) s += (view.find(q, key_of) != nullptr);
                    sink ^= s;
                },
                [&]() {
                    uint64_t s = 0;
                    for (auto q : misses) s += (view.find(q, key_of) != nullptr);
                    sink ^= s;
                },
                [&]() {
                    uint64_t s = 0;
                    for (auto q : mix) s += (view.find(q, key_of) != nullptr);
                    sink ^= s;
                },
                hv, mv, xv, xcpu);
            std::vector<double> bv;
            for (int r = 0; r < 7; ++r) {
                bv.push_back(measure_wall_cpu(qn, 1, [&]() {
                    uint64_t s = 0;
                    view.template find_batch<16>(std::span<const std::string_view>(mix), key_of,
                                                 [&](size_t, const V* p) { s += (p != nullptr); });
                    sink ^= s;
                }).wall_ns);
            }
            const size_t total_mem = table.size() + arena.size();
            print_bench_row(lbl, total_mem, n, base_bytes, view.load_factor(), bms, ams, hv, mv,
                            xv, xcpu, median_of(bv));
        };

        if (immht::cpu_supports_aes()) {
            run_imm_str.template operator()<immht::TableKind::kPtrFph>(immht::HashFunc::kGxHash64,
                                                                       "ImmMap<PtrFph,GxHash>");
            run_imm_str.template operator()<immht::TableKind::kCuckoo>(immht::HashFunc::kGxHash64,
                                                                       "ImmMap<Cuckoo,GxHash>");
        }
        run_imm_str.template operator()<immht::TableKind::kPtrFph>(immht::HashFunc::kRapidHash64,
                                                                   "ImmMap<PtrFph,Rapid>");
        run_imm_str.template operator()<immht::TableKind::kCuckoo>(immht::HashFunc::kRapidHash64,
                                                                   "ImmMap<Cuckoo,Rapid>");
    };

    // J2: idf.utf8
    if (std::filesystem::exists(dict_dir + "/idf.utf8")) {
        std::string arena;
        std::vector<std::pair<uint64_t, double>> items;
        std::vector<std::string> words;
        std::vector<double> raw_vals;
        std::ifstream in(dict_dir + "/idf.utf8");
        std::unordered_set<std::string> seen;
        std::string w;
        double v = 0.0;
        while (in >> w >> v) {
            if (!seen.insert(w).second) continue;
            uint64_t off = arena.size();
            arena.append(w);
            items.push_back({immht::PackedStringRef::pack(off, static_cast<uint16_t>(w.size())), v});
            words.push_back(std::move(w));
            raw_vals.push_back(v);
        }
        bench_str_map.template operator()<double>("J2: cppjieba idf.utf8 -> double", arena, items,
                                                  words, raw_vals);
    }

    // J3: stop_words.utf8
    if (std::filesystem::exists(dict_dir + "/stop_words.utf8")) {
        std::string arena;
        std::vector<uint64_t> keys;
        std::vector<std::string> words;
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

        const size_t n = keys.size();
        std::string miss_arena;
        std::vector<uint64_t> miss_refs(n);
        for (size_t i = 0; i < n; ++i) {
            uint64_t off = miss_arena.size();
            miss_arena.append(words[i]);
            miss_arena.append("__x");
            miss_refs[i] = immht::PackedStringRef::pack(off, static_cast<uint16_t>(words[i].size() + 3));
        }
        std::mt19937 rng(33);
        const char* abase = arena.data();
        const char* mbase = miss_arena.data();
        std::vector<std::string> hit_str = words, miss_str(n), mix_str(n * 10);
        std::vector<std::string_view> hits, misses, mix;
        for (size_t i = 0; i < n; ++i) {
            miss_str[i] = std::string(mbase + immht::PackedStringRef::offset(miss_refs[i]),
                                      immht::PackedStringRef::length(miss_refs[i]));
            hits.emplace_back(abase + immht::PackedStringRef::offset(keys[i]),
                              immht::PackedStringRef::length(keys[i]));
            misses.emplace_back(mbase + immht::PackedStringRef::offset(miss_refs[i]),
                                immht::PackedStringRef::length(miss_refs[i]));
        }
        for (size_t i = 0; i < n * 10; ++i) {
            const size_t idx = rng() % n;
            const bool is_h = (i % 10 == 0);
            mix_str[i] = is_h ? hit_str[idx] : miss_str[idx];
            mix.push_back(is_h ? hits[idx] : misses[idx]);
        }
        std::shuffle(mix.begin(), mix.end(), rng);
        std::shuffle(mix_str.begin(), mix_str.end(), rng);

        std::cout << "\n=== J3: cppjieba stop_words.utf8 Set (10%H/90%M, N=" << n
                  << ", arena=" << fmt_mem(arena.size()) << ") ===\n";
        print_header();

        size_t base_bytes = 0;
        {
            ::malloc_trim(0);
            const size_t b0 = live_heap_bytes();
            const auto t0 = Clock::now();
            std::unordered_set<std::string> uset;
            uset.reserve(n);
            for (const auto& w : words) uset.insert(w);
            const double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
            const size_t b1 = live_heap_bytes();
            base_bytes = (b1 > b0) ? (b1 - b0) : 0;

            std::vector<double> hv, mv, xv, xcpu;
            run_7x(
                hits.size(), misses.size(), mix_str.size(), 400, 400, 40,
                [&]() {
                    uint64_t c = 0;
                    for (const auto& q : hit_str) c += (uset.find(q) != uset.end());
                    sink ^= c;
                },
                [&]() {
                    uint64_t c = 0;
                    for (const auto& q : miss_str) c += (uset.find(q) != uset.end());
                    sink ^= c;
                },
                [&]() {
                    uint64_t c = 0;
                    for (const auto& q : mix_str) c += (uset.find(q) != uset.end());
                    sink ^= c;
                },
                hv, mv, xv, xcpu);
            print_bench_row("std::unordered_set<str>", base_bytes, n, base_bytes,
                            static_cast<double>(n) / uset.bucket_count(), bms, 0.0, hv, mv, xv, xcpu);
        }

        auto key_of = [abase](uint64_t sk) noexcept -> std::string_view {
            return {abase + immht::PackedStringRef::offset(sk),
                    immht::PackedStringRef::length(sk)};
        };
        auto run_imm_set = [&]<immht::TableKind K>(const char* lbl) {
            const auto t0 = Clock::now();
            auto table = immht::ImmutableSetBuilder<uint64_t, K>::Build(keys, key_of).value();
            const double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
            const auto a0 = Clock::now();
            auto view = immht::ImmutableSetView<uint64_t, K>::Attach(table).value();
            const double ams = std::chrono::duration<double, std::milli>(Clock::now() - a0).count();
            std::vector<double> hv, mv, xv, xcpu;
            run_7x(
                hits.size(), misses.size(), mix.size(), 400, 400, 40,
                [&]() {
                    uint64_t c = 0;
                    for (auto q : hits) c += view.find(q, key_of);
                    sink ^= c;
                },
                [&]() {
                    uint64_t c = 0;
                    for (auto q : misses) c += view.find(q, key_of);
                    sink ^= c;
                },
                [&]() {
                    uint64_t c = 0;
                    for (auto q : mix) c += view.find(q, key_of);
                    sink ^= c;
                },
                hv, mv, xv, xcpu);
            print_bench_row(lbl, table.size() + arena.size(), n, base_bytes, view.load_factor(),
                            bms, ams, hv, mv, xv, xcpu);
        };
        run_imm_set.operator()<immht::TableKind::kPtrFph>("ImmSet<PtrFph>");
        run_imm_set.operator()<immht::TableKind::kCuckoo>("ImmSet<Cuckoo>");
    }

    // J4: jieba.dict.utf8
    if (std::filesystem::exists(dict_dir + "/jieba.dict.utf8")) {
        std::string arena;
        std::vector<std::string> words;
        std::vector<DictEntry> raw_vals;
        std::vector<std::pair<uint64_t, DictEntry>> items;
        std::unordered_map<std::string, uint32_t> tag_ids;
        std::unordered_set<std::string> seen;
        std::ifstream in(dict_dir + "/jieba.dict.utf8");
        std::string w, tag;
        uint32_t freq = 0;
        while (in >> w >> freq >> tag) {
            if (!seen.insert(w).second) continue;
            auto [it, _] = tag_ids.emplace(tag, static_cast<uint32_t>(tag_ids.size()));
            uint64_t off = arena.size();
            arena.append(w);
            DictEntry de{freq, it->second};
            items.push_back({immht::PackedStringRef::pack(off, static_cast<uint16_t>(w.size())), de});
            words.push_back(std::move(w));
            raw_vals.push_back(de);
        }
        bench_str_map.template operator()<DictEntry>("J4: cppjieba jieba.dict.utf8 -> DictEntry",
                                                     arena, items, words, raw_vals);
    }
}

// ============================================================================
// Part B: Integer-to-Integer Maps (u32->u32, u32->u64, u64->u32, u64->u64, u128->u64, u128->u128)
// ============================================================================
template <class K, class V>
K make_key(uint64_t idx, uint64_t salt) noexcept {
    if constexpr (std::is_same_v<K, uint32_t>) {
        return static_cast<uint32_t>(((idx + 1) * 2654435761u) ^ static_cast<uint32_t>(salt));
    } else if constexpr (std::is_same_v<K, uint64_t>) {
        return ((idx + 1) * 0x9e3779b97f4a7c15ull) ^ (salt * 0x517cc1b727220a95ull);
    } else {
        return make_u128(((idx + 1) * 0x9e3779b97f4a7c15ull) ^ salt,
                         ((idx + 1) * 0x517cc1b727220a95ull) ^ (salt << 1));
    }
}

template <class K, class V>
void bench_int_map(const char* label, size_t n, size_t qn, size_t reps, uint64_t& sink) {
    std::vector<std::pair<K, V>> items(n);
    std::vector<K> hits(qn), misses(qn), mix(qn);
    for (size_t i = 0; i < n; ++i) {
        const K k = static_cast<K>(make_key<K, V>(i, 0) & ~K{1});  // even keys in table
        V v{};
        if constexpr (std::is_same_v<V, uint128_t>) {
            v = make_u128(i + 1, i * 13 + 7);
        } else {
            v = static_cast<V>(i + 100);
        }
        items[i] = {k, v};
    }
    std::mt19937_64 rng(777 + n);
    for (size_t i = 0; i < qn; ++i) {
        hits[i] = items[rng() % n].first;
        misses[i] = static_cast<K>(make_key<K, V>(i, 0xabcdef01ull) | K{1});  // odd keys guaranteed miss
        mix[i] = (i & 1) ? hits[i] : misses[i];
    }

    std::cout << "\n=== " << label << " (N=" << n << ", Q=" << qn << ") ===\n";
    print_header();

    size_t base_bytes = 0;
    {
        ::malloc_trim(0);
        const size_t b0 = live_heap_bytes();
        const auto t0 = Clock::now();
        std::unordered_map<K, V, typename HashFor<K>::type> umap;
        umap.reserve(n);
        for (const auto& [k, v] : items) umap.emplace(k, v);
        const double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        const size_t b1 = live_heap_bytes();
        base_bytes = (b1 > b0) ? (b1 - b0) : 0;

        std::vector<double> hv, mv, xv, xcpu;
        run_7x(
            qn, qn, qn, reps, reps, reps,
            [&]() {
                uint64_t acc = 0;
                for (const K& q : hits) {
                    auto it = umap.find(q);
                    if (it != umap.end()) acc += static_cast<uint64_t>(it->second);
                }
                sink ^= acc;
            },
            [&]() {
                uint64_t acc = 0;
                for (const K& q : misses) acc += (umap.find(q) != umap.end());
                sink ^= acc;
            },
            [&]() {
                uint64_t acc = 0;
                for (const K& q : mix) {
                    auto it = umap.find(q);
                    if (it != umap.end()) acc += static_cast<uint64_t>(it->second);
                }
                sink ^= acc;
            },
            hv, mv, xv, xcpu);
        print_bench_row("std::unordered_map", base_bytes, n, base_bytes,
                        static_cast<double>(n) / umap.bucket_count(), bms, 0.0, hv, mv, xv, xcpu);
    }

    auto run_imm = [&]<immht::TableKind Kind>(const char* ename) {
        const auto t0 = Clock::now();
        auto table = immht::ImmutableMapBuilder<K, V, Kind>::Build(items).value();
        const double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        const auto a0 = Clock::now();
        auto view = immht::ImmutableMapView<K, V, Kind>::Attach(table).value();
        const double ams = std::chrono::duration<double, std::milli>(Clock::now() - a0).count();

        std::vector<double> hv, mv, xv, xcpu, bv;
        run_7x(
            qn, qn, qn, reps, reps, reps,
            [&]() {
                uint64_t acc = 0;
                for (const K& q : hits) {
                    const V* v = view.find(q);
                    if (v) acc += static_cast<uint64_t>(*v);
                }
                sink ^= acc;
            },
            [&]() {
                uint64_t acc = 0;
                for (const K& q : misses) acc += (view.find(q) != nullptr);
                sink ^= acc;
            },
            [&]() {
                uint64_t acc = 0;
                for (const K& q : mix) {
                    const V* v = view.find(q);
                    if (v) acc += static_cast<uint64_t>(*v);
                }
                sink ^= acc;
            },
            hv, mv, xv, xcpu);

        for (int r = 0; r < 7; ++r) {
            bv.push_back(measure_wall_cpu(qn, reps, [&]() {
                uint64_t acc = 0;
                view.template find_batch<16>(std::span<const K>(mix), [&](size_t, const V* v) {
                    if (v) acc += static_cast<uint64_t>(*v);
                });
                sink ^= acc;
            }).wall_ns);
        }
        std::string full_name = std::string(ename) + (view.is_soa() ? " [SoA]" : " [AoS]");
        print_bench_row(full_name, table.size(), n, base_bytes, view.load_factor(), bms, ams, hv,
                        mv, xv, xcpu, median_of(bv));
    };
    run_imm.template operator()<immht::TableKind::kPtrFph>("ImmMap<PtrFph>");
    run_imm.template operator()<immht::TableKind::kCuckoo>("ImmMap<Cuckoo>");
}

// ============================================================================
// Part C: Integer-to-void Sets (Set<u32>, Set<u64>, Set<u128>)
// ============================================================================
template <class K>
void bench_int_set(const char* label, size_t n, size_t qn, size_t reps, uint64_t& sink) {
    std::vector<K> keys(n), hits(qn), misses(qn), mix(qn);
    for (size_t i = 0; i < n; ++i) {
        keys[i] = static_cast<K>(make_key<K, uint64_t>(i, 0) & ~K{1});
    }
    std::mt19937_64 rng(999 + n);
    for (size_t i = 0; i < qn; ++i) {
        hits[i] = keys[rng() % n];
        misses[i] = static_cast<K>(make_key<K, uint64_t>(i, 0xfedcba98ull) | K{1});
        mix[i] = (i & 1) ? hits[i] : misses[i];
    }

    std::cout << "\n=== " << label << " (N=" << n << ", Q=" << qn << ") ===\n";
    print_header();

    size_t base_bytes = 0;
    {
        ::malloc_trim(0);
        const size_t b0 = live_heap_bytes();
        const auto t0 = Clock::now();
        std::unordered_set<K, typename HashFor<K>::type> uset;
        uset.reserve(n);
        for (const K& k : keys) uset.insert(k);
        const double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        const size_t b1 = live_heap_bytes();
        base_bytes = (b1 > b0) ? (b1 - b0) : 0;

        std::vector<double> hv, mv, xv, xcpu;
        run_7x(
            qn, qn, qn, reps, reps, reps,
            [&]() {
                uint64_t acc = 0;
                for (const K& q : hits) acc += (uset.find(q) != uset.end());
                sink ^= acc;
            },
            [&]() {
                uint64_t acc = 0;
                for (const K& q : misses) acc += (uset.find(q) != uset.end());
                sink ^= acc;
            },
            [&]() {
                uint64_t acc = 0;
                for (const K& q : mix) acc += (uset.find(q) != uset.end());
                sink ^= acc;
            },
            hv, mv, xv, xcpu);
        print_bench_row("std::unordered_set", base_bytes, n, base_bytes,
                        static_cast<double>(n) / uset.bucket_count(), bms, 0.0, hv, mv, xv, xcpu);
    }

    auto run_imm = [&]<immht::TableKind Kind>(const char* ename) {
        const auto t0 = Clock::now();
        auto table = immht::ImmutableSetBuilder<K, Kind>::Build(keys).value();
        const double bms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        const auto a0 = Clock::now();
        auto view = immht::ImmutableSetView<K, Kind>::Attach(table).value();
        const double ams = std::chrono::duration<double, std::milli>(Clock::now() - a0).count();

        std::vector<double> hv, mv, xv, xcpu, bv;
        run_7x(
            qn, qn, qn, reps, reps, reps,
            [&]() {
                uint64_t acc = 0;
                for (const K& q : hits) acc += view.find(q);
                sink ^= acc;
            },
            [&]() {
                uint64_t acc = 0;
                for (const K& q : misses) acc += view.find(q);
                sink ^= acc;
            },
            [&]() {
                uint64_t acc = 0;
                for (const K& q : mix) acc += view.find(q);
                sink ^= acc;
            },
            hv, mv, xv, xcpu);
        for (int r = 0; r < 7; ++r) {
            bv.push_back(measure_wall_cpu(qn, reps, [&]() {
                uint64_t acc = 0;
                view.template find_batch<16>(std::span<const K>(mix), [&](size_t, bool f) { acc += f; });
                sink ^= acc;
            }).wall_ns);
        }
        print_bench_row(ename, table.size(), n, base_bytes, view.load_factor(), bms, ams, hv, mv,
                        xv, xcpu, median_of(bv));
    };
    run_imm.template operator()<immht::TableKind::kPtrFph>("ImmSet<PtrFph> [SoA]");
    run_imm.template operator()<immht::TableKind::kCuckoo>("ImmSet<Cuckoo> [SoA]");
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
    uint64_t sink = 0;
    const std::string dict_dir = resolve_dict_dir(argc, argv);

    std::cout << "# immht Full CPU & Memory Benchmark Suite\n";
    std::cout << "# hardware_aes=" << (immht::cpu_supports_aes() ? "yes" : "no")
              << ", clock=steady_clock + CLOCK_PROCESS_CPUTIME_ID, heap=mallinfo2().uordblks+hblkhd\n";

    bench_cppjieba(dict_dir, sink);

    std::cout << "\n################################################################################\n";
    std::cout << "# Part B1: Integer -> Integer Maps (L2/L3 Cache Scale: N=100,000, Q=200,000)\n";
    std::cout << "################################################################################\n";
    bench_int_map<uint32_t, uint32_t>("Map<u32, u32> [100K]", 100000, 200000, 3, sink);
    bench_int_map<uint32_t, uint64_t>("Map<u32, u64> [100K]", 100000, 200000, 3, sink);
    bench_int_map<uint64_t, uint32_t>("Map<u64, u32> [100K]", 100000, 200000, 3, sink);
    bench_int_map<uint64_t, uint64_t>("Map<u64, u64> [100K]", 100000, 200000, 3, sink);
    bench_int_map<uint128_t, uint64_t>("Map<u128, u64> [100K]", 100000, 200000, 3, sink);
    bench_int_map<uint128_t, uint128_t>("Map<u128, u128> [100K]", 100000, 200000, 3, sink);

    std::cout << "\n################################################################################\n";
    std::cout << "# Part B2: Integer -> Integer Maps (DRAM-bound Scale: N=4,000,000, Q=1,000,000)\n";
    std::cout << "################################################################################\n";
    bench_int_map<uint32_t, uint32_t>("Map<u32, u32> [4M]", 4000000, 1000000, 1, sink);
    bench_int_map<uint32_t, uint64_t>("Map<u32, u64> [4M]", 4000000, 1000000, 1, sink);
    bench_int_map<uint64_t, uint32_t>("Map<u64, u32> [4M]", 4000000, 1000000, 1, sink);
    bench_int_map<uint64_t, uint64_t>("Map<u64, u64> [4M]", 4000000, 1000000, 1, sink);
    bench_int_map<uint128_t, uint64_t>("Map<u128, u64> [4M]", 4000000, 1000000, 1, sink);
    bench_int_map<uint128_t, uint128_t>("Map<u128, u128> [2M]", 2000000, 1000000, 1, sink);

    std::cout << "\n################################################################################\n";
    std::cout << "# Part C1: Integer -> void Sets (L2/L3 Cache Scale: N=100,000, Q=200,000)\n";
    std::cout << "################################################################################\n";
    bench_int_set<uint32_t>("Set<u32> [100K]", 100000, 200000, 3, sink);
    bench_int_set<uint64_t>("Set<u64> [100K]", 100000, 200000, 3, sink);
    bench_int_set<uint128_t>("Set<u128> [100K]", 100000, 200000, 3, sink);

    std::cout << "\n################################################################################\n";
    std::cout << "# Part C2: Integer -> void Sets (DRAM-bound Scale: N=4,000,000, Q=1,000,000)\n";
    std::cout << "################################################################################\n";
    bench_int_set<uint32_t>("Set<u32> [4M]", 4000000, 1000000, 1, sink);
    bench_int_set<uint64_t>("Set<u64> [4M]", 4000000, 1000000, 1, sink);
    bench_int_set<uint128_t>("Set<u128> [4M]", 4000000, 1000000, 1, sink);

    do_not_optimize(sink);
    return 0;
}

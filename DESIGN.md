# 静态只读不可变哈希表调研与架构设计

## 0. 术语、缩写与基准指标定义

本章提前定义全文 (第 1 至 9 节) 首次出现的所有缩写、架构术语、工作负载代号与性能评测指标。

### 0.1 数据结构、内存布局与文件格式术语

| 术语 / 缩写 | 全称与含义 |
| :--- | :--- |
| `mmap` | 内存映射文件 (`memory-mapped file`), 将磁盘文件只读映射到进程虚拟地址空间, 零解析拷贝直接访问. |
| `Blob` | 连续无指针的自包含二进制数据块 (`Binary Large Object`). |
| `Arena` | 紧凑只读字节缓冲池, 连续存放变长字符串或序列化对象, 哈希表槽位仅存其偏移句柄. |
| `KV` | 键值对 (`Key-Value`). |
| `SlotKey` / `Value` | 物理写入 `Slot` 中的整数键 (`uint32_t`, `uint64_t` 或 `immht::uint128_t`) 与值 (`uint32_t`, `uint64_t`, `void` 或定长 `POD` 结构体). |
| `Key` | 传入 `find()` 并送入 `HashFunc` 计算的逻辑键 (直接表中 `Key == SlotKey`, 外部词典表中通过 `KeyOf` 从 `Arena` 还原为 `std::string_view`). |
| `KeyOf` | 可调用对象, 将 `SlotKey` 映射为逻辑 `Key` (直接整型表默认为 `std::identity`). |
| `TableKind` / `HashFunc` / `Layout` | 三项正交设计轴: 哈希表算法 (`kPtrFph`, `kCuckoo`), 散列函数 (`kRapidMix64`, `kRapidHash64`, `kGxHash64`), 槽存储排布 (`kAuto`, `kAoS`, `kSoA`). |
| `PackedStringRef` | 将 48 位字节偏移与 16 位长度打包进 1 个 `uint64_t` 的紧凑字符串句柄. |
| `POD` | 平凡可拷贝定长结构体 (`Plain Old Data`, 在 C++20 中满足 `std::is_trivially_copyable`). |
| `AoS` / `SoA` | 结构体数组 (`Array of Structures`, `{key, val}` 交错存放) 与数组结构体 (`Structure of Arrays`, `keys[]` 与 `vals[]` 独立连续存放). |
| `LF` / `mlf` | 有效装载因子 (`Load Factor`, 即 `num_items / num_slots`) 与动态哈希表最大装载因子阈值 (`max_load_factor`). |
| `Sentinel` / `tombstones` | 哨兵键 (部分无元数据哈希表用于标记空槽的保留键值) 与墓碑标记 (动态开放寻址表删除元素后的占位状态). |
| `Vector64` / `offset64` / `IDL` | FlatBuffers 支持超过 2GB 单缓冲区的 64 位偏移向量与 64 位偏移模式; `IDL` 为接口定义语言 (`Interface Definition Language`, 即 `.fbs` 定义文件). |
| `u8` / `u16` / `u32` / `u64` | `uint8_t`, `uint16_t`, `uint32_t`, `uint64_t` 无符号整数类型简写. |

### 0.2 算法引擎、硬件指令与领域术语

| 术语 / 缩写 | 全称与含义 |
| :--- | :--- |
| `SOTA` | 当前业界前沿或最优方案 (`State of the Art`). |
| `MPHF` / `FPH` / `pilot` | 最小完美哈希函数 (`Minimal Perfect Hash Function`), 快速完美哈希 (`Fast Perfect Hashing`), 以及桶级 8 位扰动种子参数 `pilot` (用于无冲突路由桶内所有键到主槽). |
| `PtrFph` (`StaticPtrFphMeta` / `StaticPtrFphNoMeta`) | 基于 PtrHash 与 MetaFPH 设计的静态完美哈希引擎; `Meta` (`Meta8`) 表示每槽带 1 字节非零指纹 (`0` 表示空槽), `NoMeta` 表示不含指纹数组的对比原型. |
| `CuckooTag8` (`StaticCuckooTag8`) | 静态 2-choice 分桶布谷鸟哈希引擎, 每桶 8 槽并把 8 个 1 字节指纹打包为 `uint64_t`. |
| `tag` / `tag8` / `H2` | 从哈希值提取的短指纹字节 (`tag8` 为 `1..255` 非零 8 位指纹, `H2` 为 SwissTable 中存入控制字节的高位短指纹), 用于访问主槽前过滤未命中. |
| `fastrange` / `fastrange64` | 使用 128 位乘法高 64 位 `((unsigned __int128)h * M) >> 64` 将 64 位哈希映射到 `[0, M)`, 替代整数取模. |
| `SIMD` / `SWAR` | 单指令多数据并行 (`Single Instruction, Multiple Data`) 与寄存器内模拟 SIMD (`SIMD Within A Register`, 用 64 位整数位运算并行比对 8 个字节). |
| `SSE2` / `SSE4.2` / `AVX2` / `BMI2` | x86-64 向量与位操作指令集扩展. |
| `AES` / `AES-NI` / `VAES` / `NEON` | 高级加密标准硬件指令 (`Advanced Encryption Standard`); `AES-NI` 为 x86-64 128 位硬件 AES 指令, `VAES` 为 256/512 位向量 AES 扩展, `NEON` 为 ARMv8/arm64 128 位向量指令集. |
| `GPR` / `XMM` | x86-64 通用整数寄存器 (`General-Purpose Register`) 与 128 位向量寄存器. |
| `L1` / `L2` / `L3` / `DRAM` / `KVM` | CPU 一级、二级、三级缓存, 主内存 (`Dynamic Random Access Memory`), 以及 Linux 内核虚拟机 (`Kernel-based Virtual Machine`). |
| `HMM` / `Rune` / `B, E, M, S` / `Viterbi` / `IDF` | `cppjiebadat` 中文分词领域术语; `HMM` 为隐马尔可夫模型 (`Hidden Markov Model`), `Rune` 为 `uint32_t` Unicode 码点, `B/E/M/S` 分别为词首 (`Begin`), 词尾 (`End`), 词中 (`Middle`), 单字词 (`Single`) 四种状态, `Viterbi` 为求解最可能状态序列的动态规划算法, `IDF` 为逆文档频率 (`Inverse Document Frequency`). |
| `M1` 至 `M4` | 第 9 节工程实现与验收里程碑编号 (`Milestone 1` 至 `Milestone 4`). |

### 0.3 基准测试工作负载编号 (`W1` 至 `W4`)

| 编号 | 全称与测试负载说明 |
| :--- | :--- |
| `W1` | `Workload 1`, 使用 `hmm_model.utf8` 的 `emitProbS` 整型键值表 (`uint32_t -> uint64_t`, `N = 14,519`, L2 缓存驻留). |
| `W2` | `Workload 2`, 使用 `idf.utf8` 中文词典 (`PackedStringRef` `uint64_t -> double`, `N = 258,826`, L3 缓存驻留, 测试变长 `std::string_view` 查找). |
| `W3` | `Workload 3`, 使用 `stop_words.utf8` 停用词集合 (`PackedStringRef` `uint64_t`, `N = 1,278`, L1/L2 缓存驻留, 10% 命中与 90% 未命中). |
| `W4` | `Workload 4`, 大规模随机整型表 (`uint64_t -> uint64_t`, `N = 4,000,000`, `Q = 1,000,000`, 超出 64MB L3 缓存, DRAM 主存受限). |

### 0.4 基准测试指标与统计缩写

| 指标 / 缩写 | 全称与统计含义 |
| :--- | :--- |
| `N` / `Q` | 哈希表内存储的唯一键总数 (`num_items`) 与单轮测试查询样本总数. |
| `B/key` | 平均每个有效键占用的哈希表总字节数 (`Bytes per key`, 含元数据与空槽, 不含外部字符串 `Arena` 原文). |
| `MetaB` | 平均每个有效键占用的元数据字节数 (`Metadata Bytes per key`, 如 `pilots[]` 与 `meta[]` 或 `tags[]`). |
| `Prb(H/M)` / `Prb(M)` | 平均每次命中 (`H`, Hit) 或未命中 (`M`, Miss) 查找探测的桶、组或槽位数 (`Probes per lookup`). `Prb(M)` 特指未命中时的平均探测次数 (完美哈希 `kPtrFph` 恒为 `1.00`, 双选布谷鸟 `kCuckooTag8` 未命中恒查两桶即 `2.00`). |
| `Cmp(H/M)` / `Cmp(Miss)` | 平均每次命中或未命中查找触发的完整键比较次数 (`Key Comparisons per lookup`, 含字符串 `Arena` 解引用). `Cmp(Miss) = 0.00` 表示未命中在 8 位指纹层即被完全拦截. |
| `Hit_ns` / `Miss_ns` / `Mix_ns` / `Mix50_ns` / `Mix10H90M_ns` (`Mix10/90`) | 单次查找平均耗时, 单位纳秒 (`ns/op` 或 `ns/key`). `Hit` 为 100% 命中, `Miss` 为 100% 未命中, `Mix50` 为 50% 命中加 50% 未命中混合, `Mix10H90M` (`Mix10/90`) 为 10% 命中加 90% 未命中混合. |
| `med [min..max]` | 7 次交替采样的中位数与 `[最小值..最大值]` 区间. |
| `EmptyFrac` / `MaxBkt` / `UniqH2` / `H2_Chi2` / `SeqChi2` | 哈希分布质量指标. `EmptyFrac` 为空桶比例 (理想随机分布为 `e^-1 ≈ 0.3679`), `MaxBkt` 为最大单桶键数, `UniqH2` 为高 8 位指纹覆盖的不同桶数 (满覆盖 256), `H2_Chi2` 与 `SeqChi2` 分别为 256 桶与顺序整数输入的卡方统计量 (`χ²`, 衡量均匀性). |
| `avg` / `p50` / `p95` / `A/B` | 算术平均值, 50 分位数 (中位数), 95 分位数, 以及固定其余变量仅替换单一组件的对照实验 (`A/B`). |

## 1. 需求分析与设计目标

本设计面向 C++20 (`xmake` 构建, 支持 Linux x86-64 与 macOS aarch64/arm64) 静态只读 `mmap` 哈希表格式与零拷贝查询库, 可嵌入任意外部文件格式或 FlatBuffers `Vector64` 中, 实现只读映射后直接执行 `find` 查询, 省去运行时文件解析与动态 `insert` 建表开销.

### 1.1 核心约束与功能范围

- **平台与工具链约束**. 目标平台限定为 **Linux x86-64** (`-march=haswell -maes`, 或本机 `-march=native -mtune=znver2` 以规避 KVM 下 `g++ 12.3.1` 误探测为 `bdver4` 的问题) 与 **macOS aarch64/arm64** (Apple Silicon, ARMv8 AES + NEON, 128B 缓存行, 16KB 内存页). 两平台均假定硬件 AES 指令可用.
- **键值类型与定长小结构体**. 物理槽键 `SlotKey` 支持 `uint32_t`, `uint64_t` 与 `immht::uint128_t` (全值域 `2^32` / `2^64` / `2^128`, 不保留隐式禁用键); 物理槽值 `SlotVal` 支持 `uint32_t`, `uint64_t`, `void` (`ImmutableSetView`), 以及任意固定大小的 `trivially_copyable` POD 结构体 (例如 `struct Emit4 { float p[4]; }` 16B).
- **外部对象与字符串投影**. 通过模板参数与 C++20 concepts 接收用户传入的 `lambda` 或 `std::function`, 将 `SlotKey` / `SlotVal` 映射为 `std::string_view` 或自定义结构体视图, 例如把 64 位 `KeyHandle` 打包为 `(offset << 16) | len` 后指向外部只读数据区段. 查询阶段直接对 `QueryKey` 计算哈希, 仅在指纹命中后触发投影与精确比较.
- **容器解耦与 FlatBuffers `offset64` (>2GB) 支持**. 本设计只定义自包含的 64 字节对齐哈希表二进制块格式 (`TableHeader` 128B + 引擎数组), 不绑定特定外层文件头; 该哈希表块可裸存为独立文件, 也可嵌入用户已有二进制格式或 `FlatBuffers` (v25.9.23) 的 `Vector64` (>2GB) 字段中.
- **优先目标**. 第一优先级为极限 `find` 查询延迟与吞吐 (命中, 未命中, 混合读写); 第二优先级为高装载因子 (`0.95`–`0.96`) 下的紧凑内存占用.

### 1.2 典型目标负载画像 (`cppjiebadat`)

基于 `cppjiebadat` 词典目录 (`hmm_model.utf8`, `idf.utf8`, `stop_words.utf8`) 与源码结构 实测统计, 目标数据规模覆盖 L1/L2 驻留到 L3 驻留三级工作集:

| 组件 | 原数据结构与源文件 | 词典文件与规模 | 重设计后键值形态 | 查询特征 |
| --- | --- | --- | --- | --- |
| `HMMModel` | 4 个 `std::unordered_map<Rune, double>` (`HMMModel.hpp`) | `hmm_model.utf8` (`B`: 6,857, `E`: 7,439, `M`: 6,409, `S`: 14,519, 合计 35,224; 四态并集 **14,632 个唯一 Rune**, 5,271 个全出现) | 单表 `uint32_t` -> `struct Emit4 { float p[4]; }` (16B) | L1/L2 驻留, `Viterbi` 从每字 4 次查表合并为 1 次查表 |
| `KeywordExtractor` | `std::unordered_map<std::string, double>` + `std::unordered_set<std::string>` (`KeywordExtractor.hpp`) | `idf.utf8` (258,826 行; 词长 `min=6B`, `p50=9B`, `p95=12B`, `max=48B`, 字符总字节 2,165,046B) | `uint64_t` (`PackedStringRef`) -> `double` (`uint64_t` 位表示) | L3 驻留, IDF 查询命中为主, 停用词查询约 90% 未命中 |
| `TextRankExtractor` | `std::unordered_set<std::string>` (`TextRankExtractor.hpp`) | `stop_words.utf8` (1,534 行, 去重后 1,278 词) | `uint64_t` (`PackedStringRef`) 集合 (`Val = void`) | L1/L2 驻留, 约 10% 命中 / 90% 未命中 |

---

## 2. SOTA 哈希表调研与架构对比

### 2.1 业界基准测试结论综述

- **Jackson Allan (`c_cpp_hash_tables_benchmark`)**. 对比动态开放寻址表在不同装载因子与负载大小下的表现: 分离元数据字节组探测 (`boost::unordered_flat_map`, `absl::flat_hash_map`) 在高装载因子与高频未命中场景下表现最稳健; `ankerl::unordered_dense` 因底层为连续键值数组而遍历最快, 但随机查找存在索引到数组的两跳开销; `emhash` 在小整数键上极快; 所有现代扁平表均强依赖高熵哈希散布位.
- **renzibei (`hashtable-bench`)**. 对比读多写少场景与混合负载: `fph::MetaFphMap` 通过离线构建无冲突完美哈希加 1 字节指纹元数据, 在纯查找与未命中快速拒绝上具有明显优势, 代价是建表耗时比传统扁平表高一个数量级.
- **PTHash 与 PtrHash (静态 MPHF SOTA)**. PTHash 与其继任者 PtrHash 专为静态不可变集合设计: PtrHash 将可变长编码替换为固定 `uint8_t` 8 位 pilot 配列, 利用桶大小倾斜与 Cuckoo 式驱逐把额外索引元数据压缩到约 2.4–3.0 bits/key, 并通过批处理预取 (`index_stream`) 将 DRAM 受限的大表查询吞吐推近单次随机内存读取硬件极限.

### 2.2 八个本地参考库源码调研对比

| 库与本地路径 | 探测与布局机制 | 元数据开销 | SIMD / 位数 | 最大装载因子 | 能否直接 `mmap` | 对本设计的启发 |
| --- | --- | --- | --- | --- | --- | --- |
| `fph::MetaFphMap` / `DynamicFphMap` (`fph-table`) | 两级分段桶 + 试探种子参数 (`bucket_p_array_`) 消除主槽碰撞, `MetaFphMap` 增设 1B `meta_data_` | ~1.5–2B/slot (参数 + 1B meta) | 标量单槽直达 (`GetSlotPosBySeed0And1Hash`) | 构建上限 `0.98`, 动态默认 `0.60` | 否 (多段堆分配与指针成员) | 单次直接定位主槽, 无探测循环; `Meta` 过滤可让未命中零主槽访问 |
| `ska::flat_hash_map` / `bytell_hash_map` (`flat_hash_map`) | `bytell`: 1B `metadata` (低 7 位编码 126 级固定跳跃表 `jump_distances` + 直接命中位) | 1B/slot | 标量字节判断 | `0.9375` | 否 (标准容器堆分配) | 跳跃表消除长探测链, 但静态场景下仍保留探测链不如完美哈希或双选 Cuckoo |
| `boost::unordered_flat_map` (`boost 1.89.0`) | 16B `group15`: 15 个 1B tag + 1B 8-bit 溢出布隆过滤器 (`is_not_overflowed`), 独立 `slots` 数组 | 16B/15 slots (1.07B/slot) | SSE2 (`_mm_cmpeq_epi8`) | `0.875` (`7/8`, `mlf` 控制) | 否 (含分配器与非偏移指针) | 溢出布隆位在 1 组之内终止大多数未命中探测; `fastrange` 替代取模 |
| `ankerl::unordered_dense` (`unordered_dense`) | 紧凑 `std::vector<value_type>` 存储元素, 独立 Robin Hood 桶索引 `(dist_and_fingerprint, value_idx)` | 8B/bucket (约 10–12B/key) | 标量位移与计数 | `0.80` | 否 (`std::vector` 指针) | 分离键索引与数据区适合遍历, 但随机查找多一次指针/数组跳转 |
| `folly::F14ValueMap` / `F14FastMap` (`folly/container`) | 16B chunk 头部 (14 个 1B tag + 2B hosted/outbound 溢出计数) + 14 个内联槽位 | 2B/chunk + 14 tag/chunk | SSE2 (x86-64) / NEON | `12/14` (`0.857`) | 否 (内部 `F14Table` 指针) | Chunk 头与槽位紧凑打包在同一或相邻缓存行内, 减少 L1/DRAM 读取次数 |
| `absl::flat_hash_map` (`abseil-cpp`) | `ctrl_t` 1B/slot (`kEmpty`/`kDeleted`/`H2` 7-bit) + 尾随克隆区 + 内联 `slots` | 1B/slot + 15B clones | SSE2 16B 组扫描 | `0.875` (`7/8`) | 否 (需链接 `raw_hash_set.cc` 且带堆指针) | 分离控制字节提高未命中密度, 但动态删除 tombstones 在静态表中可完全去除 |
| `emhash::HashMap7` (`emhash/hash_table7.hpp`) | 前置位图 `_bitmask` + 带内联链式偏移的桶数组 (`next` 索引混合存储) | ~1 bit/slot (`_bitmask`) + 槽内索引 | 标量位运算 | `0.80` (默认) | 否 (内部裸指针与重分配) | 极小整数键无 SIMD 开销下吞吐极高, 但链式探测在超高装载因子下尾部延迟上升 |
| `libcuckoo::cuckoohash_map` (`libcuckoo`) | 并发分桶 Cuckoo (`DEFAULT_SLOT_PER_BUCKET = 4`), `bucket_container` 含锁与部分哈希 tag | 槽位内 tag + 自旋锁元数据 | 标量循环桶内槽 | 动态触发扩容 | 否 (并发指针与原子锁结构) | 离线静态构建可省去并发锁与动态踢出重试开销, 直接保留 2 桶有界访存 |

### 2.3 "不可变"释放的四项架构红利

动态哈希表必须为运行期 `insert` 和 `erase` 付出结构代价; 静态只读不可变格式可直接消除这些成本:

1. **零 tombstones 与零扩容预留**. `load_factor` 可稳定推高至 `0.95`–`0.96`, 相比动态 `boost::unordered_flat_map` (实测有效 `LF = 0.473`–`0.527`) 减少约 45%–50% 内存占用.
2. **离线重算换取运行时无条件直达**. 构建期可消耗数十至数千毫秒搜索完美哈希 pilot 参数或离线 Cuckoo 位置, 使运行时查询退化为 1 次算术定位或至多 2 桶确定性访问.
3. **消除指针与虚表, 原生支持偏移地址与 `SoA/AoS` 裁剪**. 所有内部索引均相对于文件基址或区段基址计算, `mmap(PROT_READ)` 后立即可用; 当 `sizeof(Key) != sizeof(Val)` 时可自动切换 `SoA` 消除结构体内 4B 对齐填充.
4. **原生支持多读线程无锁共享**. 静态只读区段无任何写操作与原子锁竞争, 多进程或多线程共享同一 `mmap` 物理页零额外内存拷贝.

---

## 3. 哈希函数调研与实测选型

### 3.1 测试方法与环境 (`bench_hash`)

依据 `benchmark-checklist`, 测试在单核绑定 (`taskset -c 0`) 下进行, 先校验确定性与累加防优化输出 (`global_sink`), 每组执行 1 次预热后连续 7 次交替采样 (`7 alternating runs`), 报告中位数与最小/最大区间 (`med [min..max]`).
- **平台**: AMD EPYC 7K62 (x86-64, 32 逻辑核, 64MB L3), `g++ 12.3.1` 与 `clang++ 17.0.6`, 编译选项 `-O3 -march=haswell -maes -DNDEBUG` (覆盖本机 `-march=native` 支持的 `AVX2`, `BMI2`, `AES-NI`, `SSE4.2`).
- **特别说明**: 本次在 `bench_hash` 与 `bench_table_aes` 中额外补充了 128-bit SSE + AES-NI 实现的 `GxHash64` (Haswell 兼容, 不依赖 VAES) 以及 `aesenc_u64_2r`/`3r` 整数混合实测. `AquaHash::LargeKeyAlgorithm` 在 `g++ 12.3.1` 下因上游 `aquahash.h:101` 将 `__m128i` 误写为 `__m128` 而编译报错, 故 `AquaHash64` 仅在 `clang++ 17.0.6` 中测得数据.
- **数据集**: 真实 `idf.utf8` (N=258,826, `avg=8.4B`), L2 暖态固定长度随机字节切片 (`8B`, `16B`, `32B`, `64B`, `256B`, `1024B`, 每组 4,096 键), 真实 `hmm_model.utf8` `emitProbS` `Rune` (`uint32_t`, N=14,519), 以及 L2 暖态步长 `uint64_t` (N=16,384) 与顺序 `uint64_t` (N=100,000).

### 3.2 字符串哈希实测结果 (GCC 12.3.1 vs Clang 17.0.6)

#### A. GCC 12.3.1 (`-O3 -march=haswell -maes`, 7 alternating runs, `ns/key`)

| 哈希函数 | `idf.utf8` 吞吐 | `idf.utf8` 延迟 | `8B` 吞吐 / 延迟 | `16B` 吞吐 / 延迟 | `32B` 吞吐 / 延迟 | `64B` 吞吐 / 延迟 | `256B` 吞吐 (GB/s) | `1024B` 吞吐 (GB/s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GxHash64` (AES) | **5.51 [5.44..5.65]** | 33.26 [32.94..33.37] | 3.11 / 20.53 | **2.59 / 20.00** | **3.49** / 22.30 | **4.30** / 25.92 (14.88) | **8.06 (31.75)** | **19.91 (51.44)** |
| `rapidhash` | 8.75 [8.52..9.01] | 30.05 [29.58..30.27] | 3.54 / 16.11 | 3.54 / 16.16 | 4.27 / 17.88 | 6.29 / 23.75 (10.18) | 16.63 (15.39) | 50.94 (20.10) |
| `rapidhashMicro` | 8.78 [8.57..9.00] | 30.08 [29.57..30.12] | 3.61 / 16.13 | 3.46 / 16.09 | 4.50 / 17.95 | 6.37 / 23.97 (10.04) | 14.88 (17.21) | 47.23 (21.68) |
| `rapidhashNano` | 7.61 [7.57..7.83] | 29.98 [29.85..30.21] | **2.94 / 16.05** | 2.85 / **15.96** | 3.91 / 17.95 | 5.79 / 21.72 (11.06) | 14.62 (17.51) | 49.05 (20.88) |
| `XXH3_64bits` | 7.62 [7.50..7.77] | 30.95 [30.55..31.25] | 3.07 / 17.38 | 2.99 / 17.00 | 4.20 / **17.49** | 6.00 / **20.88** (10.67) | 15.15 (16.89) | 35.51 (28.84) |
| `wyhash_final4` | 6.40 [6.24..6.59] | 29.24 [29.03..29.37] | 3.74 / 17.41 | 3.69 / 17.46 | 3.86 / 17.59 | 5.88 / 21.31 (10.88) | 14.55 (17.59) | 49.13 (20.84) |
| `ankerl_wyhash` | 6.21 [6.07..6.63] | **29.08 [28.93..29.28]** | 3.57 / 17.16 | 3.57 / 17.18 | 3.62 / 17.59 | 5.47 / 21.62 (11.69) | 14.39 (17.79) | 49.61 (20.64) |
| `MetroHash64` | 12.62 [12.54..12.83] | 33.98 [33.73..34.15] | 5.13 / 19.28 | 6.44 / 21.72 | 11.96 / 30.32 | 14.43 / 34.03 (4.44) | 27.69 (9.25) | 78.27 (13.08) |
| `MeowHash64` (AES) | 17.71 [17.36..17.99] | 41.55 [40.97..41.75] | 12.63 / 28.96 | 12.24 / 28.15 | 13.30 / 27.33 | 13.84 / 30.23 (4.63) | 18.60 (13.76) | 38.15 (26.84) |

#### B. Clang 17.0.6 (`-O3 -march=haswell -maes`, 7 alternating runs, `ns/key`)

| 哈希函数 | `idf.utf8` 吞吐 | `idf.utf8` 延迟 | `8B` 吞吐 / 延迟 | `32B` 吞吐 / 延迟 | `64B` 吞吐 / 延迟 | `256B` 吞吐 (GB/s) | `1024B` 吞吐 (GB/s) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `rapidhash` | 8.32 [8.19..8.46] | 25.21 [24.97..26.17] | 3.01 / 11.57 | 3.89 / 13.17 | 5.96 / 19.11 | 13.86 (18.46) | 43.04 (23.79) |
| `rapidhashMicro` | 7.46 [7.31..8.19] | 24.97 [24.82..31.81] | 2.58 / 11.49 | 3.98 / 13.07 | 5.61 / 19.08 | 12.99 (19.71) | 45.66 (22.43) |
| `rapidhashNano` | 7.22 [7.06..7.60] | 25.02 [24.85..31.33] | **2.57 / 11.31** | 3.58 / **12.88** | 5.20 / 16.49 | 13.47 (19.00) | 48.68 (21.04) |
| `XXH3_64bits` | 7.54 [7.43..7.68] | 26.46 [26.26..27.28] | 3.05 / 12.96 | 3.72 / 14.85 | 5.48 / 17.65 | 13.58 (18.84) | 34.25 (29.90) |
| `wyhash_final4` | **6.10 [6.02..6.49]** | 24.82 [24.71..25.26] | 3.46 / 12.89 | **3.40** / 13.02 | **5.13 / 16.38** | 13.29 (19.26) | 48.32 (21.19) |
| `ankerl_wyhash` | 6.33 [6.29..7.89] | **24.67 [24.41..25.49]** | 3.59 / 12.74 | 4.15 / 12.99 | 5.36 / 16.53 | 13.46 (19.02) | 48.40 (21.16) |
| `AquaHash64` (AES) | 10.51 [10.40..10.73] | 30.31 [30.11..33.30] | 3.54 / 13.62 | 6.58 / 16.65 | 5.20 / 19.55 | **6.96 (36.76)** | **19.86 (51.55)** |

#### C. `idf.utf8` (N=258,826) 分布质量实测 (理想空桶率 `e^-1 = 0.3679`)

所有候选函数均填满 256 个高字节指纹桶 (`UniqH2 = 256`):
- `GxHash64`: `EmptyFrac = 0.3672`, `MaxBkt = 8`, `H2_Chi2 = 241.9`.
- `rapidhash` / `rapidhashMicro` / `rapidhashNano`: `EmptyFrac = 0.3677`, `MaxBkt = 8`, `H2_Chi2 = 258.2`.
- `XXH3_64bits`: `EmptyFrac = 0.3672`, `MaxBkt = 8`, `H2_Chi2 = 234.7`.
- `ankerl_wyhash`: `EmptyFrac = 0.3685`, `MaxBkt = 8`, `H2_Chi2 = 254.7`.
- `MetroHash64`: `EmptyFrac = 0.3682`, `MaxBkt = 9`, `H2_Chi2 = 284.0`.

### 3.3 整数哈希实测结果 (N=16,384 L2 暖态, 7 alternating runs)

| 整数哈希 | GCC 吞吐 / 延迟 (ns) | Clang 吞吐 / 延迟 (ns) | HMM `Rune` (`Empty`/`Max`/`Chi2`) | 顺序 `u64` (`Empty`/`Max`/`Chi2`) |
| --- | --- | --- | --- | --- |
| `ankerl_wyhash` | **1.59 [1.57..1.62]** / **6.28** | 1.95 / **4.41** | 0.2162 / 3 / 63.9 | 0.1199 / 2 / 0.5 |
| `rapid_mix_1` | 1.92 [1.89..1.96] / 6.62 | **1.59 [1.57..1.63]** / 4.73 | 0.3787 / 5 / 110.9 | 0.3707 / 6 / 9.3 |
| `aesenc_u64_2r` | 1.61 [1.57..1.62] / 9.41 | - | 0.3437 / 5 / 65.6 | 0.2375 / 4 / 0.2 |
| `aesenc_u64_3r` | 1.62 [1.59..1.69] / 10.67 | - | 0.3646 / 8 / 68.6 | 0.3697 / 7 / 0.2 |
| `splitmix64` | 1.95 / 8.80 | 1.96 / 6.93 | 0.3712 / 7 / 275.7 | 0.3661 / 7 / 244.1 |
| `murmur3_fmix64` | 1.94 / 8.48 | 1.71 / 6.61 | 0.3663 / 7 / 248.7 | 0.3664 / 7 / 217.8 |
| `rapidhashNano_u64` | 1.94 / 8.25 | 1.94 / 6.35 | 0.3679 / 8 / 284.8 | 0.3687 / 7 / 237.3 |
| `crc32_mix` | 1.94 / 8.49 | 2.16 / 6.34 | 0.3693 / 7 / 257.3 | 0.3685 / 7 / 278.2 |
| `xxh3_u64` | 3.89 / 12.32 | 2.21 / 7.93 | 0.3648 / 7 / 273.7 | 0.3681 / 8 / 243.1 |

注: `ankerl_wyhash` (`wyhash::hash(uint64_t)`), `rapid_mix_1` (`rapid_mix(x ^ s0, s1)`) 与 `aesenc_u64_2r/3r` 对顺序整数呈现低差异序列特性 (`SeqChi2 = 0.2–9.3`, 分布均匀性高于真随机). 但 `aesenc_u64` 单键延迟 (`9.41–10.67 ns`) 高于 GPR 整数乘法 (`6.28–6.62 ns`), 因 GPR 到 XMM 域转换 (`vmovq`) 及多轮 `aesenc` 串行流水延迟更高.

### 3.4 端到端查表哈希 A/B 实测 (`bench_table_aes`)

为验证哈希函数微基准差异是否转化为实际查表收益, 本次在 W1–W4 上对 `StaticPtrFphMeta` 与 `StaticCuckooTag8` 进行端到端 A/B 对照 (`GCC 12.3.1 -O3 -march=haswell -maes`, 7 alternating runs, `ns/op`):

| 工作负载 | 引擎 + 哈希方案 | 建表 (ms) | `Hit_ns` (med [min..max]) | `Miss_ns` (med [min..max]) | `Mix_ns` (med [min..max]) |
| --- | --- | --- | --- | --- | --- |
| W1 (`u32->u64`, N=14,519) | `PtrFphMeta + rapid_mix_1` | 3.0 | **6.56 [6.35..6.67]** | **3.46 [3.42..3.58]** | **12.09 [11.86..12.59]** |
| W1 (`u32->u64`, N=14,519) | `PtrFphMeta + aesenc_u64_2r` | 2.9 | 7.33 [7.18..7.56] | 7.44 [7.39..7.49] | 14.80 [14.60..15.06] |
| W1 (`u32->u64`, N=14,519) | `PtrFphMeta + aesenc_u64_3r` | 2.9 | 8.02 [7.95..8.36] | 7.78 [7.71..7.83] | 15.81 [15.47..16.34] |
| W2 (`idf.utf8`, N=258,826) | `PtrFphMeta + rapidhashNano` | 71.5 | 31.86 [30.19..34.38] | 18.03 [17.73..18.68] | **39.78 [37.32..40.69]** |
| W2 (`idf.utf8`, N=258,826) | `PtrFphMeta + GxHash64` | 70.0 | **31.50 [30.44..36.94]** | **16.83 [16.45..16.99]** | 40.28 [38.31..45.15] |
| W2 (`idf.utf8`, N=258,826) | `CuckooTag8 + rapidhashNano` | 11.6 | 36.13 [35.33..38.27] | 17.50 [17.33..18.51] | 37.89 [34.45..46.84] |
| W2 (`idf.utf8`, N=258,826) | `CuckooTag8 + GxHash64` | 15.2 | 36.83 [35.66..41.04] | 17.34 [16.51..19.18] | **36.75 [35.26..45.72]** |
| W3 (`stop_words`, N=1,278, Mix10/90) | `PtrFphMeta + rapidhashNano` | 0.3 | **10.30 [10.19..10.55]** | 5.00 [4.95..5.10] | 13.54 [13.40..13.63] |
| W3 (`stop_words`, N=1,278, Mix10/90) | `PtrFphMeta + GxHash64` | 0.2 | 12.58 [12.42..12.69] | **4.68 [4.62..4.85]** | 13.90 [13.80..13.94] |
| W3 (`stop_words`, N=1,278, Mix10/90) | `CuckooTag8 + GxHash64` | 0.0 | 15.58 [15.39..15.81] | 7.67 [7.46..7.81] | **10.68 [10.44..10.73]** |
| W4 (`u64->u64`, N=4M, Q=1M) | `PtrFphMeta + rapid_mix_1` | 3424.1 | 37.54 [36.84..37.98] | **9.97 [9.69..11.61]** | 37.55 [36.26..38.02] |
| W4 (`u64->u64`, N=4M, Q=1M) | `PtrFphMeta + aesenc_u64_2r` | 3351.7 | **33.62 [32.81..34.27]** | 10.91 [10.56..11.09] | **34.99 [34.43..35.81]** |
| W4 (`u64->u64`, N=4M, Q=1M) | `PtrFphNoMeta + rapid_mix_1` | 3378.0 | 33.91 [33.27..34.34] | 29.70 [29.03..30.46] | 41.62 [41.02..42.05] |
| W4 (`u64->u64`, N=4M, Q=1M) | `PtrFphNoMeta + aesenc_u64_2r` | 3231.5 | **31.37 [30.56..31.85]** | **27.75 [27.05..28.48]** | 42.90 [42.54..43.36] |

### 3.5 锁定哈希函数选型与位域划分不变量

为保持代码极简并实现全库 100% header-only 免 LTO 满血内联, 字符串哈希基于上游 `rapidhash.h` 与转为纯头文件的 `gxhash.h`, 正式库收敛保留 **3 个哈希函数**:

1. **整数键专用 (`HashFunc::kRapidMix64 = 1`)**: 直接调用上游 `rapidhash.h` 的 `rapid_mix(k ^ seed ^ rapid_secret[0], rapid_secret[1])`. 在 L2 驻留整数表 (W1) 中凭借无跨域 GPR 乘法 (`mulx` on x86-64, `mul`+`umulh` on arm64) 击败 `aesenc_u64_2r` (Miss 延迟 `3.46` vs `7.44 ns`, 领先 **2.15 倍**; Hit `6.56` vs `7.33 ns`), 且两条平台指令输出严格比特一致.
2. **可移植与无 AES 字节切片/字符串哈希 (`HashFunc::kRapidHash64 = 2`)**: 直接调用上游 `rapidhash.h` 的 `rapidhashNano_withSeed(data, len, seed)`. 纯 GPR 64x64->128 位乘法混合, 针对绝大多数 `<512B` 词典/实体短字符串优化 (相比宽循环版 `rapidhash_withSeed` 在 `idf.utf8` 快约 `0.4–1.3 ns/key`), 无 AES 指令依赖 (`-mno-aes` 或无 AES 宿主机正常可用), 并且是 x86-64 与 arm64 跨平台共享二进制词典的推荐选项. `TableHeader::checksum` 全表多 MB 摘要则单独采用 `rapidhash_withSeed` (112B 宽循环).
3. **硬件 AES 字符串加速哈希 (`HashFunc::kGxHash64 = 3`)**: 将上游 `smhasher/gxhash.{h,c}` 合并为纯内联头文件 `third_party/gxhash.h` (x86-64 统一采用 128-bit AES-NI 并标注 `__attribute__((target("aes")))`, ARM64 Linux 标注 `target("+crypto")`). 无需在头文件中用 `#ifdef __AES__` 裁剪分支, 从而保证开启或关闭 `-maes` 编译的不同 `.cpp` 链接进同一个二进制时类型与符号完全一致 (**零 ODR 冲突**, 且 `-maes` 编译单元仍可完全内联执行); `Build()` 与 `Attach()` 通过运行期 `cpu_supports_aes()` 检测宿主硬件 AES 能力 (若宿主机不支持硬件 AES, 则 `Build()` 默认选 `kRapidHash64`, `Attach()` 遇到 `kGxHash64` 返回 `StatusCode::kMetadataMismatch`). 需注意 `gxhash64` 接受 `int len` 上限, 因此**跨架构共享或无 AES 硬件场景**应显式指定 `HashFunc::kRapidHash64`.
4. **强制位域隔离不变量**: `fastrange64(h, M) = ((unsigned __int128)h * M) >> 64` 消耗哈希值**最高位** `[64 - log2(M) .. 63]`. 因此任何 8 位指纹 `tag8(h)` **必须**取低 8 位 (`uint8_t t = h & 0xFF; return t ? t : 1;`), 若错用 `h >> 56`, 将导致同桶键的 `tag8` 高度重合 (本次原型实测初期即因此出现组内平均 10–48 次冗余键比较, 修正后降至 1.02–1.07 次).

### 3.6 Linux x86-64 与 macOS aarch64/arm64 跨平台兼容设计

两平台均为小端序且原生支持 `__int128`, 本设计从指令与内存对齐两方面保证二进制文件可直接在 Linux x86-64 与 macOS arm64 之间互通:

- **128-bit AES 逐字节等价映射**: x86-64 的 `_mm_aesenc_si128(state, key)` 执行 `ShiftRows -> SubBytes -> MixColumns -> AddRoundKey`, 而 ARMv8 `vaeseq_u8(data, key)` 先执行 `AddRoundKey` 再执行 `SubBytes -> ShiftRows`, 且不包含 `MixColumns`. 因此 arm64 必须写为 `veorq_u8(vaesmcq_u8(vaeseq_u8(state, vzero)), key)` 才与 `_mm_aesenc_si128(state, key)` 严格比特等价, 末轮对应 `veorq_u8(vaeseq_u8(state, vzero), key)` 等价于 `_mm_aesenclast_si128(state, key)`. (不采用 256-bit VAES 也是为了兼容 Apple Silicon 与 Haswell 的 128-bit AES 宽度.)
- **热路径零 x86 专有依赖**: 最终选定的 `PtrFph` 与 `CuckooTag8` 引擎仅使用标准 C++20 位运算 (`std::rotl`, `std::countr_zero`, `unsigned __int128`) 与 64 位整数 `SWAR` (`swar_match`), 不依赖 AVX2/SSE2 内联指令, 在 Apple Silicon 上可无修改全速运行.
- **页边界与缓存行安全**: `GxHash64` 的短字符串部分加载保护以 4KB (`4096B`) 为页边界阈值 (`(ptr & 4095) <= 4080`). macOS arm64 采用 16KB 页 (4KB 的整数倍), 该保护在 arm64 上天然安全. 数据区按 64B 对齐满足 x86-64 64B 缓存行, 且在 arm64 128B 缓存行上同样无跨行撕裂风险.

---

## 4. 静态不可变哈希表候选方案设计与实测对比

### 4.1 四种静态原型与六种动态基线

在 `bench_table` 中, 所有静态原型均托管在单块 64B 对齐连续字节缓冲区内, 使用 `fastrange64` 消除 2 的幂容量膨胀:
1. **`StaticBoostGroup15`**: 16B 对齐控制块 (`15` 个 1B tag + 1B 8-bit 溢出布隆过滤) + 分离 `slots`, 目标 `LF = 0.90`.
2. **`StaticAvx2Group30`**: 32B 对齐控制块 (`30` 个 1B tag + `uint16_t` 16-bit 溢出布隆) + 分离 `slots`, 目标 `LF = 0.92`.
3. **`StaticCuckooInt_AVX2` & `StaticCuckooTag8`**: 离线 2-choice 分桶 Cuckoo (`LF = 0.95`). `Int_AVX2` 版在整数键 (`u32` 每桶 8 槽 / `u64` 每桶 4 槽) 下使用 `_mm256_cmpeq_epi32/64` 实现零 tag 字节搜索; `Tag8` 版将 8 个 1B 指纹打包为单个 `uint64_t`, 通过 4 条 SWAR 指令并行过滤后再访问桶槽.
4. **`StaticPtrFphMeta` & `StaticPtrFphNoMeta`**: 借鉴 PtrHash 与 MetaFPH, 采用 60/30 分段线性无分支桶倾斜 (`bucket_of`) + `uint8_t pilots[]` (桶均键数 `lambda = 2.6`, 约 `0.38 B/key`) + 256 项 L1 常驻 `kPilotHash[256]` + 离线堆排序与驱逐建表 (`LF = 0.96`). `Meta` 版额外携带 `uint8_t meta[num_slots]` (`1.05 B/key`) 用于未命中零主槽拦截; `NoMeta` 版针对整数键省去 `meta[]` 与一次依赖访存.

动态基线 (`std::unordered_map`, `boost::unordered_flat_map`, `ankerl::unordered_dense::map`, `emhash7::HashMap`, `ska::bytell_hash_map`, `fph::MetaFphMap`) 均调优至同一快速哈希函数并预留容量 (`reserve(N)` 或 `Build` + `mlf=0.90`). 需诚实标注: W2/W3 中动态基线与建表键共用 `uint64_t` 打包引用 (`ArenaStrEqual` 在 `a == b` 时有整数相等短路), 而静态原型测试的是用户向 `find(std::string_view)` 传入外部字符串视图并触发投影比对的真实路径 (`a == b` 无法短路, 必须比对文本内容), 因此静态原型 W2 命中负载更接近真实调用场景.

### 4.2 硬件基线标定与四组工作负载实测数据 (7 alternating runs, `ns/op`)

**硬件 DRAM 极限标定 (128MB 数组 > 64MB L3, `taskset -c 0`)**:
- 随机指针链式依赖延迟 (`dependent pointer-chase`): **121.18 [120.20..123.90] ns/access**
- 随机独立读吞吐 (`independent load throughput`): **9.38 [9.34..9.51] ns/access**

#### W1: `hmm_model.utf8` `emitProbS` (`uint32_t -> uint64_t`, N=14,519, L2 驻留)

| 表实现 | `B/key` | `MetaB` | 有效 `LF` | 建表 (ms) | `Prb(H/M)` | `Cmp(H/M)` | `Hit_ns` (med [min..max]) | `Miss_ns` (med [min..max]) | `Mix50_ns` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `std::unordered_map` | 32.36 | 0.00 | 0.957 | 1.0 | - | - | 28.35 [28.09..29.19] | 36.79 [36.44..37.72] | 40.18 |
| `boost::unordered_flat` | 36.11 | 0.00 | 0.473 | 0.3 | - | - | 4.91 [4.74..5.15] | 3.07 [3.02..3.29] | 9.79 |
| `ankerl::unordered_dense` | 34.05 | 0.00 | 0.443 | 0.3 | - | - | 5.22 [5.11..5.43] | 3.73 [3.63..3.84] | **9.19** |
| `fph::MetaFphMap` | 47.12 | 0.00 | 0.886 | 4.2 | - | - | **4.56 [4.52..4.79]** | **3.03 [2.90..3.14]** | 10.08 |
| `StaticBoostGroup15` | 18.97 | 1.19 | 0.900 | 0.4 | 1.19/1.40 | 1.04/0.09 | 7.33 [7.04..7.44] | 9.23 [9.20..9.33] | 15.43 |
| `StaticAvx2Group30` | 18.59 | 1.16 | 0.918 | 0.4 | 1.07/1.17 | 1.07/0.15 | 6.52 [6.42..6.67] | 6.88 [6.84..7.48] | 14.08 |
| `StaticCuckooInt_AVX2` | **16.85** | 0.00 | 0.950 | 0.5 | 1.42/2.00 | 11.38/16.00 | 10.91 [10.81..11.25] | 3.91 [3.73..4.06] | **11.43** |
| `StaticCuckooTag8` | 17.90 | 1.05 | 0.950 | 0.5 | 1.41/2.00 | 1.02/0.07 | 9.88 [9.60..10.34] | 5.12 [5.02..5.34] | 11.90 |
| `StaticPtrFphMeta` | 18.10 | 1.43 | **0.960** | 3.0 | **1.00/1.00** | **1.00/0.00** | 6.88 [6.71..7.12] | **3.48 [3.30..3.76]** | 12.56 |
| `StaticPtrFphNoMeta` | 17.05 | 0.38 | **0.960** | 2.7 | **1.00/1.00** | 1.00/1.00 | **6.14 [6.08..6.30]** | 3.57 [3.39..3.65] | 13.74 |

#### W2: `idf.utf8` (`packed u64 -> std::string_view`, N=258,826, L3 驻留)

| 表实现 | `B/key` | `MetaB` | 有效 `LF` | 建表 (ms) | `Prb(H/M)` | `Cmp(H/M)` | `Hit_ns` (med [min..max]) | `Miss_ns` (med [min..max]) | `Mix50_ns` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `std::unordered_map<std::string>` (现状) | 64.57 | 0.00 | 0.934 | 38.1 | - | - | 147.82 [127.33..152.01] | 114.04 [107.16..137.92] | 134.99 |
| `std::unordered_map` | 32.57 | 0.00 | 0.934 | 31.4 | - | - | 76.06 [67.04..94.61] | 120.49 [101.34..140.57] | 131.45 |
| `boost::unordered_flat` | 32.41 | 0.00 | 0.527 | 8.4 | - | - | **23.85 [22.99..27.00]** | **14.42 [13.88..19.41]** | **33.33** |
| `ankerl::unordered_dense` | 32.20 | 0.00 | 0.494 | 9.4 | - | - | 41.61 [35.68..45.29] | 17.44 [16.20..29.59] | 45.29 |
| `ska::bytell_hash_map` | 34.44 | 0.00 | 0.494 | 15.1 | - | - | 33.56 [29.13..35.09] | 41.10 [35.81..46.33] | 49.72 |
| `fph::MetaFphMap` | 68.52 | 0.00 | 0.494 | 111.0 | - | - | 34.25 [33.29..42.58] | 16.28 [16.04..16.78] | 40.74 |
| `StaticBoostGroup15` | 18.96 | 1.19 | 0.900 | **10.4** | 1.21/1.97 | 1.04/0.11 | **36.77 [34.53..40.22]** | 26.49 [25.52..42.20] | 43.22 |
| `StaticAvx2Group30` | 18.55 | 1.16 | 0.920 | 11.1 | 1.12/1.59 | 1.07/0.18 | 37.34 [35.13..42.34] | 27.94 [26.36..48.75] | 45.36 |
| `StaticCuckooTag8` | **17.90** | 1.05 | 0.950 | 14.6 | 1.28/2.00 | 1.02/0.06 | 37.93 [35.97..52.55] | 18.30 [17.22..19.60] | **37.47** |
| `StaticPtrFphMeta` | 18.09 | 1.43 | **0.960** | 76.5 | **1.00/1.00** | **1.00/0.00** | 39.40 [38.18..44.62] | **17.77 [17.70..18.09]** | 46.16 |

#### W3: `stop_words.utf8` (`packed u64 -> std::string_view`, N=1,278, 10% Hit / 90% Miss)

| 表实现 | `B/key` | `Hit_ns` | `Miss_ns` | `Mix10H90M_ns` |
| --- | --- | --- | --- | --- |
| `std::unordered_map` | 32.07 | 20.89 | 28.90 | 50.69 [50.31..51.19] |
| `boost::unordered_flat` | 25.64 | 6.49 | 4.70 | 10.40 [10.14..10.58] |
| `fph::MetaFphMap` | 59.57 | 6.78 | 5.37 | **9.65 [9.48..10.40]** |
| `StaticBoostGroup15` | 19.08 | 12.88 | 8.62 | 20.96 [20.67..21.05] |
| `StaticAvx2Group30` | 18.88 | 12.85 | 6.96 | 17.74 [17.63..17.98] |
| `StaticCuckooTag8` | **18.03** | 12.50 | 6.16 | **11.75 [11.54..11.94]** |
| `StaticPtrFphMeta` | 18.13 | **10.31** | **5.14** | 13.61 [13.54..13.83] |

#### W4: 大规模随机整数 (`uint64_t -> uint64_t`, N=4,000,000, Q=1,000,000, DRAM 受限)

| 表实现 | `B/key` | `MetaB` | 有效 `LF` | 建表 (ms) | `Prb(H/M)` | `Cmp(H/M)` | `Hit_ns` (med [min..max]) | `Miss_ns` (med [min..max]) | `Mix50_ns` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `std::unordered_map` | 32.05 | 0.00 | 0.994 | 981.7 | - | - | 99.92 [98.22..106.16] | 104.55 [102.09..107.14] | 135.11 |
| `boost::unordered_flat` | 33.55 | 0.00 | 0.509 | 223.3 | - | - | 33.28 [32.04..55.60] | 10.70 [9.31..11.73] | 36.27 |
| `ankerl::unordered_dense` | 32.78 | 0.00 | 0.477 | 189.5 | - | - | 46.29 [45.70..67.77] | 29.77 [29.65..30.88] | 47.80 |
| `emhash7::HashMap` | 50.59 | 0.00 | 0.477 | 242.3 | - | - | 30.46 [30.09..30.71] | 25.85 [25.34..28.88] | **34.52** |
| `ska::bytell_hash_map` | 35.65 | 0.00 | 0.477 | 393.7 | - | - | **30.27 [29.08..32.71]** | 26.85 [26.31..28.16] | 37.36 |
| `fph::MetaFphMap` | 70.56 | 0.00 | 0.477 | 3574.6 | - | - | 41.10 [39.38..42.42] | 15.01 [14.40..16.37] | 41.41 |
| `StaticBoostGroup15` | 18.96 | 1.19 | 0.900 | **188.3** | 1.12/1.37 | 1.03/0.06 | 43.95 [42.52..46.20] | 16.00 [15.59..18.16] | **37.35** |
| `StaticAvx2Group30` | 18.55 | 1.16 | 0.920 | 223.1 | 1.06/1.17 | 1.06/0.11 | 45.75 [44.27..47.59] | 18.57 [18.09..18.86] | 39.32 |
| `StaticCuckooInt_AVX2` | **16.84** | 0.00 | 0.950 | 564.5 | 1.39/2.00 | 5.56/8.00 | 49.84 [48.75..52.32] | 31.94 [30.77..33.05] | 38.51 |
| `StaticCuckooTag8` | 17.89 | 1.05 | 0.950 | 295.1 | 1.24/2.00 | 1.02/0.05 | 51.15 [48.44..52.14] | 13.26 [13.05..13.75] | 39.01 |
| `StaticPtrFphMeta` | 18.09 | 1.43 | **0.960** | 3426.0 | **1.00/1.00** | **1.00/0.00** | 38.16 [36.83..41.24] | **10.00 [9.79..14.63]** | 37.89 |
| `StaticPtrFphNoMeta` | 17.05 | 0.38 | **0.960** | 3369.3 | **1.00/1.00** | 1.00/1.00 | **33.47 [32.81..35.22]** | 29.78 [28.69..31.19] | 41.43 |

#### 4.2.1 `folly::F14ValueMap` 与 `F14VectorMap` 补充实测 (`bench_f14`)

为弥补 `bench_table` 未直接链接 `folly` 的缺口, 本次在 `bench_f14` 中链接 `folly` (v2021.06.28.00) 的 `F14Table.cpp` 实测 `F14ValueMap` (`<= 24B` 键值等价于 `F14FastMap`) 与 `F14VectorMap`. 所有表统一使用 `rapid_mix_1` (W1/W4) 与 `GxHash64` (W2/W3), 且 W2/W3 对动态表启用真正的 `is_transparent` `find(std::string_view)` 异构比较 (消除整数短路, 7 alternating runs, `taskset -c 0`):

| 工作负载 | 表实现 | `B/key` | 有效 `LF` | 建表 (ms) | `Hit_ns` (med [min..max]) | `Miss_ns` (med [min..max]) | `Mix_ns` (med [min..max]) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| W1 (`u32->u64`, N=14,519) | `folly::F14ValueMap` | 36.11 | 0.591 | 0.4 | 4.91 [4.80..5.08] | 3.75 [3.57..3.78] | 10.43 [10.29..10.54] |
| W1 (`u32->u64`, N=14,519) | `folly::F14VectorMap` | 25.03 | 1.000 | 0.3 | 5.58 [5.22..5.83] | 3.77 [3.68..3.87] | 10.83 [10.77..10.90] |
| W1 (`u32->u64`, N=14,519) | `boost::unordered_flat` | 36.11 | 0.473 | 0.4 | **4.74 [4.64..4.90]** | **3.34 [3.24..3.73]** | **9.58 [9.49..9.91]** |
| W1 (`u32->u64`, N=14,519) | `StaticPtrFphNoMeta` | **17.05** | 0.960 | 2.9 | 6.12 [6.05..6.25] | 3.48 [3.44..3.65] | 13.88 [13.79..14.12] |
| W2 (`idf.utf8`, N=258,826) | `folly::F14ValueMap` | 32.41 | 0.658 | 11.6 | 36.92 [36.26..38.40] | 21.48 [20.31..24.57] | 47.69 [43.32..50.85] |
| W2 (`idf.utf8`, N=258,826) | `folly::F14VectorMap` | 24.10 | 1.000 | 10.1 | 43.07 [42.12..51.73] | 18.39 [16.93..20.03] | 47.73 [42.96..54.33] |
| W2 (`idf.utf8`, N=258,826) | `boost::unordered_flat` | 32.41 | 0.527 | 11.6 | 35.37 [34.14..41.27] | **13.46 [12.53..14.09]** | 39.74 [37.66..47.91] |
| W2 (`idf.utf8`, N=258,826) | `StaticPtrFphMeta` | 18.09 | 0.960 | 72.6 | **33.20 [32.00..38.64]** | 17.58 [16.98..18.11] | 41.18 [40.12..44.88] |
| W2 (`idf.utf8`, N=258,826) | `StaticCuckooTag8` | **17.90** | 0.950 | 13.4 | 38.15 [37.15..50.65] | 17.56 [16.79..18.88] | **37.31 [36.20..41.70]** |
| W3 (`stop_words`, N=1,278) | `folly::F14ValueMap` | 25.64 | 0.832 | 0.0 | 13.20 [13.05..13.44] | 5.31 [5.09..5.52] | 10.38 [10.28..10.45] |
| W3 (`stop_words`, N=1,278) | `folly::F14VectorMap` | 22.41 | 1.000 | 0.0 | 13.93 [13.77..14.21] | 6.09 [5.88..6.27] | 17.91 [17.80..18.05] |
| W3 (`stop_words`, N=1,278) | `boost::unordered_flat` | 25.64 | 0.666 | 0.0 | **12.77 [12.65..12.94]** | **4.62 [4.49..4.68]** | **7.88 [7.68..7.95]** |
| W3 (`stop_words`, N=1,278) | `StaticPtrFphMeta` | 18.13 | 0.959 | 0.2 | 13.35 [13.12..13.44] | 4.81 [4.68..4.89] | 14.38 [14.29..14.49] |
| W3 (`stop_words`, N=1,278) | `StaticCuckooTag8` | **18.03** | 0.945 | 0.0 | 15.62 [15.37..16.01] | 7.51 [7.41..7.71] | 10.49 [10.35..10.84] |
| W4 (`u64->u64`, N=4M, Q=1M) | `folly::F14ValueMap` | 33.55 | 0.636 | 294.3 | **33.61 [32.78..34.79]** | 24.09 [23.37..24.63] | **35.58 [34.23..36.52]** |
| W4 (`u64->u64`, N=4M, Q=1M) | `folly::F14VectorMap` | 24.39 | 1.000 | 250.6 | 62.18 [58.82..63.90] | 27.30 [26.31..35.63] | 48.68 [47.75..48.97] |
| W4 (`u64->u64`, N=4M, Q=1M) | `boost::unordered_flat` | 33.55 | 0.509 | 223.2 | 33.73 [32.83..34.80] | 11.10 [9.68..13.16] | 37.01 [35.25..38.02] |
| W4 (`u64->u64`, N=4M, Q=1M) | `StaticPtrFphMeta` | 18.09 | 0.960 | 3498.6 | 39.39 [37.48..41.37] | **10.14 [9.59..12.42]** | 38.71 [36.96..43.28] |
| W4 (`u64->u64`, N=4M, Q=1M) | `StaticPtrFphNoMeta` | **17.05** | 0.960 | 3424.6 | 34.01 [32.79..35.16] | 30.75 [29.21..31.66] | 42.94 [42.00..43.42] |

### 4.3 性能瓶颈与选型结论

1. **为什么 `StaticPtrFphMeta` 的 W4 Miss 达到 `10.00 ns`**. 硬件独立读吞吐极限为 `9.38 ns/access`. `StaticPtrFphMeta` 的 `pilots[]` (1.47MB) 全部常驻 L3 缓存, `meta[s]` 仅 1 次 DRAM 读 (`Cmp(Miss) = 0.00`), 因此直接逼近单次随机 DRAM 吞吐极限, 且比 `boost::unordered_flat` 与 `folly::F14ValueMap` 节省 46% 内存 (`18.09` vs `33.55 B/key`), 比 `fph::MetaFphMap` 节省 74% 内存 (`18.09` vs `70.56 B/key`).
2. **与 `folly::F14ValueMap` / `F14VectorMap` 的实测对比洞察**:
   - **真实异构字符串查找 (W2 `idf.utf8`)**: 在相同 `GxHash64` 与 `find(std::string_view)` 路径下, `StaticPtrFphMeta` 命中 (`33.20 ns`) 与未命中 (`17.58 ns`) 均**超越** `folly::F14ValueMap` (`36.92 / 21.48 ns`) 且内存少 44% (`18.09` vs `32.41 B/key`), 并小幅领先 `boost::unordered_flat` 命中 (`35.37 ns`).
   - **大表内存受限场景 (W4 4M 键)**: `F14ValueMap` 将 14 个 16B KV 内联在 240B chunk 中导致 Miss 常需读多条缓存行或探测第 2 块 (`24.09 ns`, 比 `PtrFphMeta` `10.14 ns` 慢 2.4 倍); `F14VectorMap` 虽把内存压至 `24.39 B/key`, 但每次命中多一次从 `uint32_t` 索引到 `values_` 的 DRAM 跳转 (`62.18 ns`, 比 `PtrFphNoMeta` `34.01 ns` 慢 1.83 倍, 内存仍多 43%).
3. **为什么不选用 `NoMeta` 模式**. 虽 `NoMeta` 省去 `meta[s]` 使 4M 键 W4 Hit 降至 `34.01 ns` (`17.05 B/key`), 但 W4 Miss 暴涨 3 倍 (`30.75` vs `10.14 ns`), Mix50 反而更慢 (`42.94` vs `38.71 ns`), L2 工作集 (W1) 下仅省 `15 KiB` 且 Mix50 更慢 (`13.88` vs `12.56 ns`). 此外无 `meta[s] == 0` 标记空槽还需额外处理哨兵键冲突. 因此正式设计统一采用 **`Meta8`**, 彻底消除模式分支与哨兵复杂度.
4. **为什么不选 `Group15`/`Group30` 与 `CuckooInt_AVX2` 作为默认引擎**. `Group15/30` 在高装载因子下需要线性探查溢出组, 探测数 `Prb(M) = 1.17–2.41`, 未命中明显落后于 `PtrFphMeta`; `CuckooInt_AVX2` 虽零元数据, 但无 tag 过滤导致 50% 概率触发第 2 桶的 DRAM 缓存行读取 (`W4 Miss = 31.94 ns` vs `PtrFphMeta 10.00 ns`).
5. **最终引擎决策**:
   - **默认主引擎 (`EngineType::kPtrFph = 1`, 统一 `Meta8`)**: 适用于全部整型与字符串场景, `Prb = 1.00/1.00`, `Cmp(Miss) = 0.00`, 支持单指令序列 `find_batch` 软件预取; `meta[s] == 0` 原生区分空槽, 无需保留任何哨兵键.
   - **极速构建备选引擎 (`EngineType::kCuckooTag8 = 2`)**: 仅比 `PtrFph` 慢几纳秒或持平 (`W2 Mix50 = 37.31 ns`, `W3 Mix10/90 = 10.49 ns`), `LF = 0.95`, 而 400 万键构建仅耗时 **295 ms** (比 `PtrFph` 快 **11.6 倍**), 适合频繁离线生成超大词表场景.
   - **槽位存储布局 (`LayoutFlags`)**: `sizeof(SlotKey) == sizeof(SlotVal)` 时使用 `AoS` 保持缓存行同址; `sizeof(SlotKey) != sizeof(SlotVal)` (如 `HMMModel` `uint32_t -> Emit4` `16B`) 或 `Set` 模式 (`SlotVal = void`) 时自动切换 `SoA` (`keys[]` 与 `vals[]` 分离 64B 对齐数组), 消除对齐填充并把 `HMMModel` 总体积压至约 `318 KiB`, `stop_words` 降至约 `9.5 B/key`.

### 4.4 落选算法缺点分析与中选引擎 (`kPtrFph` / `kCuckooTag8`) 对比

下表将落选容器及未改造原版与中选引擎 (`kPtrFph`, `kCuckooTag8`) 放在同一基准下对比. W2 (`idf.utf8`, N=258,826) 与 W4 (`u64->u64`, N=4,000,000) 数据分别取自第 4.2 节与第 4.2.1 节 (`bench_f14` 与 `bench_table`, 16B KV 实测值).

| 算法 / 容器 | W2 内存 (B/key) | W2 LF | W4 内存 (B/key) | W4 LF | W2 Hit / Miss (ns) | W4 Hit / Miss (ns) | 核心落选原因 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`kPtrFph` (中选主引擎)** | **18.09** | **0.960** | **18.09** | **0.960** | **33.20 / 17.58** | 39.39 / **10.14** | 静态极速首选. `Prb = 1.00`, `Cmp(Miss) = 0.00`, 直接零拷贝映射 |
| **`kCuckooTag8` (中选备选)** | **17.90** | **0.950** | **17.89** | **0.950** | 38.15 / **17.56** | 51.15 / 13.26 | 构建比 `kPtrFph` 快 11.6 倍 (`295.1 ms`), 双桶 `tag8` 过滤字符串 Miss |
| `boost::unordered_flat_map` | 32.41 | 0.527 | 33.55 | 0.509 | 35.37 / 13.46 | 33.73 / 11.10 | 动态堆分配与 2 的幂阶梯浪费近 45% 内存, 无 `mmap` 能力 |
| `StaticBoostGroup15` / `30` | 18.96 / 18.55 | 0.900 / 0.920 | 18.96 / 18.55 | 0.900 / 0.920 | - / 26.49, 27.94 | - / 16.00, 18.57 | 高 LF 下溢出链使 `Prb(M)` 升至 `1.17-2.41`, Miss 慢 1.6-2.6 倍 |
| `absl::flat_hash_map` | ~32-36 | <=0.875 | ~32-36 | <=0.875 | - | - | 2 的幂瑞士表易跌至 0.50 LF, 非纯头文件需编 `raw_hash_set.cc` |
| `folly::F14ValueMap` | 32.41 | 0.658 | 33.55 | 0.636 | 36.92 / 21.48 | 33.61 / 24.09 | 240B 大块导致 W4 Miss 达 `24.09 ns` (慢 2.4 倍), 内存多 85% |
| `folly::F14VectorMap` | 24.10 | 1.000 | 24.39 | 1.000 | 43.07 / 18.39 | 62.18 / 27.30 | `uint32_t` 索引二次跳转使 W4 Hit 达 `62.18 ns`, 内存仍多 35% |
| `ska::bytell_hash_map` | 34.44 | 0.494 | 35.65 | 0.477 | 33.56 / 41.10 | 30.27 / 26.85 | `1B` 元数据存 `jump_distances` 而非指纹, Miss 解引用字符串剧增 |
| `ska::flat_hash_map` | >32 | <=0.50 | >32 | <=0.50 | - | - | 无 1B 指纹过滤且用 `max_load_factor=0.5` Robin Hood, Miss 极慢 |
| `ankerl::unordered_dense` | 32.20 | 0.494 | 32.78 | 0.477 | 41.61 / 17.44 | 46.29 / 29.77 | 双层间接数组占双份内存 (`32.78 B/k`), W4 Miss 需两次 DRAM 跳读 |
| `emhash7::HashMap` | - | - | 50.59 | 0.477 | - | 30.46 / 25.85 | 每槽内联 `next` 链表字段致单槽体积 2.8 倍膨胀, 大表 Miss 慢 2.5 倍 |
| 原版 `fph::MetaFphMap` | 68.52 | 0.494 | 70.56 | 0.477 | 34.25 / 16.28 | 41.10 / 15.01 | 默认存储外部堆 `std::string` 并强制 2 的幂槽数组, 内存膨胀近 4 倍 |
| 原版 `libcuckoo` | >32 | <=0.93 | >32 | <=0.93 | - | - | 自旋锁数组与异或 `alt_index` 强制 2 的幂桶数, 内存阶梯浪费且非静态 |

1. **`boost::unordered_flat_map` 与 `absl::flat_hash_map` (及静态化 `Group15`/`Group30`)**
   - **2 的幂容量阶梯浪费近一半空间**. 动态瑞士表通过掩码路由组索引, 在 N=258,826 (`W2`) 与 N=4,000,000 (`W4`) 等刚好越过 2 的幂阈值场景下, 真实 `LF` 跌至 `0.473-0.527`, 内存升至 `32.41-36.11 B/key`, 几乎是 `kPtrFph` (`18.09 B/key`) 与 `kCuckooTag8` (`17.89 B/key`) 的两倍.
   - **依赖运行时堆分配, 无法零拷贝反序列化**. 两者的控字节与槽数组全部由动态分配器在堆上维护, 节点加载必须逐条插入并触发重哈希. 此外 `absl::flat_hash_map` 还强依赖编译 `raw_hash_set.cc` 里的全局探测逻辑与 `kEmpty` 常量, 且缺少 `boost::unordered_flat_map` 的 1 字节溢出布隆过滤器.
   - **即使强行静态化 (`StaticBoostGroup15`/`30`), 高装载下未命中探查仍显著变慢**. 把组数改成非 2 的幂并压到 `LF = 0.90-0.92` 后, 15/30 槽位组在溢出时必须线性探查后续溢出组 (`Prb(M)` 达 `1.17-2.41`). 这导致 W2 字符串 Miss 恶化至 `26.49` 与 `27.94 ns` (对比 `kPtrFph` `17.58 ns`), W4 Miss 恶化至 `16.00` 与 `18.57 ns` (对比 `kPtrFph` `10.14 ns`). 反观 `kPtrFph` 为静态完美哈希, 任何键只需查 1 个 `pilot` 与 1 个确定槽位 (`Prb = 1.00`), 没有探查链也没有 2 的幂对齐限制.

2. **`folly::F14ValueMap` 与 `folly::F14VectorMap`**
   - **动态 F14Chunk 无法序列化, 2 的幂掩码同样带来内存冗余**. `F14` 依赖运行时 `malloc` 分配 `F14Chunk` 与内部指针拓扑, 加载阶段不能直接 `mmap`. 在 2 的幂桶策略下, `F14ValueMap` 的 W2/W4 内存占 `32.41-33.55 B/key` (`LF = 0.636-0.658`), 比 `kPtrFph` 多出 79% 至 85%.
   - **`F14ValueMap` 240B 块跨多条缓存行, 大表 Miss 慢 2.4 倍**. 将 14 个 16B KV 与 16B 控制头内联后, 单个 `F14Chunk` 跨 4 条 64B 缓存行, 且高填充下 2 字节溢出计数常迫使探查第 2 个 chunk. W4 Miss 因此达到 `24.09 ns`, 明显慢于 `kPtrFph` (`10.14 ns`) 与 `kCuckooTag8` (`13.26 ns`); W2 字符串 Miss 也因更高溢出错配率达到 `21.48 ns` (慢于 `kPtrFph` 的 `17.58 ns`).
   - **`F14VectorMap` 二次索引跳转拖慢大表命中近 2 倍**. 虽然 `F14VectorMap` 把 W2/W4 内存压至 `24.10-24.39 B/key` (`LF = 1.000`), 但每次查找必须先在 chunk 读出 `uint32_t` 下标, 再跨 DRAM 跳转读取密集 `values_` 数组. W4 Hit 延迟高达 `62.18 ns`, 比 `kPtrFph` (`39.39 ns`) 慢 58%, 内存仍比 `kPtrFph` (`18.09 B/key`) 多 35%.

3. **`ska::flat_hash_map` 与 `ska::bytell_hash_map`**
   - **1B 元数据未能充当指纹过滤 (`bytell_hash_map`), 字符串 Miss 暴涨 2.3 倍**. `bytell_hash_map` 把每槽 1 字节 `metadata` 用于存储邻近链表的 `jump_distances[126]` 偏移, 而不是 hash tag. 一旦主槽非空, 探测必须顺链读取 `SlotKey` 并比较长度或解引用字符串 Arena. 实测 W2 字符串 Miss 高达 `41.10 ns`, 是 `kPtrFph` (`17.58 ns`) 与 `kCuckooTag8` (`17.56 ns`) 的 2.3 倍; W4 整型 Miss 也达到 `26.85 ns`, 慢于 `kPtrFph` (`10.14 ns`) 2.6 倍.
   - **`ska::flat_hash_map` 缺乏指纹过滤且默认半满退化**. 原版 `ska::flat_hash_map` 采用默认最大负载因子 0.5 的线性探查 Robin Hood 算法, 槽内只有距离字节而无指纹标记. 不仅在 2 的幂容量下常驻 50% 空槽, 每次哈希碰撞与未命中都直接触发键值解引用比对. 相比之下, `kPtrFph` 与 `kCuckooTag8` 的 8-bit `meta` 均直接存入非零指纹, 仅对空槽与单槽 `tag8` 做字节匹配, 实测将 W4 Miss 对比次数压到 `0.00` 和 `0.05`.

4. **`ankerl::unordered_dense` 与 `emhash::HashMap7`**
   - **`ankerl::unordered_dense` 双数组架构导致双倍内存与二次 DRAM 跳转**. 它把 KV 紧凑保存在 `std::vector` (`values_`), 再单独维护一个存放 `(fingerprint, bucket_index)` 的 Robin Hood 索引表 (`buckets_`). 这种设计虽然保留了迭代连续性, 但同时占用了索引与载荷两份容量 (`W2/W4 = 32.20-32.78 B/key`, 比 `kPtrFph` 多 78% 至 81%), 且 W4 Hit (`46.29 ns`) 与 Miss (`29.77 ns`) 都需先查 `buckets_` 再跳转读 `values_` 的长缓存链. `kPtrFph` 把 16B `SlotEntry` 直接按确定槽位平铺, `HMMModel` 在 `SoA` 下甚至可消掉 `AoS` 填充并只经历 1 次 `meta` 加 1 次槽读取.
   - **`emhash7::HashMap` 槽内联链表节点引发 2.8 倍空间膨胀与重 Miss**. `emhash7` 在每个 `PairT` 内嵌 `_bitmask` 与 `next` 链表索引, 并依赖运行时重定位插槽来消除碰撞. 单槽元数据开销与 2 的幂容量共同把 W4 内存推高至 `50.59 B/key` (达到 `kPtrFph` `18.09 B/key` 的 2.8 倍), W4 Miss 延迟达到 `25.85 ns` (慢于 `kPtrFph` `10.14 ns` 2.5 倍), 同时同样不具备零拷贝静态格式.

5. **未改造的 `fph::MetaFphMap` 与 `libcuckoo` 原库**
   - **原版 `fph::MetaFphMap` 未针对 Arena 与非 2 的幂改造时体积膨胀近 4 倍**. `fph::MetaFphMap` 的原始实现直接在哈希槽内保存 C++ `Key` 对象 (`std::string` 占 32B) 与动态 `table_`/`bucket_p_array_`, 并将 `slot_num` 强绑定为 2 的幂. 实测 W2 耗费 `68.52 B/key`, W4 耗费 `70.56 B/key` (为改造后 `kPtrFph` `18.09 B/key` 的 3.9 倍). 本文中选的 `kPtrFph` 保留了原版双段 `pilot` 完美哈希的核心数学优势 (`Prb = 1.00`), 同时做了三项关键重构. 第一, 把槽数改为精确上取整整数容量, 消除 2 的幂阶梯浪费并使默认装载因子稳定在 `0.96`. 第二, 用 `StringSlice64` 内联偏移取代堆分配对象, 并为异构键值提供 `SoA` 布局. 第三, 将 `pilots[]`, `meta[]`, `slots[]` 与 `arena[]` 打包进单个 64B 对齐的静态二进制块, 使构建期外的一切分配与重哈希彻底消失.
   - **原版 `libcuckoo` 为高并发锁表而非静态只读设计**. 原版 `libcuckoo` 每个 4 槽桶携带独立的自旋锁与 `occupied_[4]` 标志位, 且 `alt_index` 对哈希值的异或镜像要求桶数必须严格为 2 的幂 (`1ULL << hashpower`), 既在只读场景浪费锁状态内存又重现了 50% LF 阶梯掉坑. 本文中选的 `kCuckooTag8` 剥离了全部并发锁与 `occupied` 标记, 用统一 `meta = tag8 (1..255)` 编码空槽和指纹, 并把次候选桶切换为基于非 2 的幂桶数的精确对称双射 `b2 = (b1 +- step) mod num_buckets` (`step` 与 `num_buckets` 互质), 最终以 `LF = 0.95` 和 `17.89 B/key` 获得 400 万键 `295.1 ms` 的构建速度.

---

## 5. 自包含静态哈希表二进制格式规范

本库只定义**单张静态不可变哈希表自身**的自包含二进制布局, 不强加任何外层容器文件头 (`FileHeader` / `SectionEntry`). 该内部阵列 64 字节相对对齐的连续字节块 (`Blob`, 导出为 `std::string`) 可以直接裸写为独立文件, 也可以作为任意已有二进制文件 (例如 `DatTrie.hpp` 缓存文件) 的一段, 或嵌入 FlatBuffers `Vector64` 中, 调用方通过 `std::string_view` 零拷贝挂载即可.

### 5.1 哈希表 Blob 内存布局 (`TableHeader` + 引擎数组)

```text
+---------------------------------------------------------------+ +0x00 (64B aligned)
| TableHeader (128 bytes, little-endian)                        |
|  magic[8] = "IMMHTB1\0",  checksum(u64 @ 0x08)                |
|  version(u8), engine_type(u8), hash_id(u8), key_size(u8)      |
|  val_size(u16), flags(u8), reserved0(u8)                      |
|  num_items(u64), num_slots(u64), num_buckets(u64)             |
|  num_buckets_p1(u64), seed(u64), total_bytes(u64)             |
|  reserved1[7](u64)                                            |
+---------------------------------------------------------------+ +0x80 (128B aligned)
| [If PtrFph]   pilots[num_buckets] (uint8_t)     -> align 64B  |
|               meta[num_slots] (uint8_t, 0=空)   -> align 64B  |
| [If Cuckoo8]  tags[num_buckets] (uint64_t, 0=空)-> align 64B  |
+---------------------------------------------------------------+ (64B aligned)
| Slot Data:                                                    |
|  - AoS: struct { SlotKey k; SlotVal v; } slots[num_slots]     |
|  - SoA: keys[num_slots] (align 64B) + vals[num_slots] (64B)   |
+---------------------------------------------------------------+ total_bytes (64B padded)
```

`TableHeader` 精确字段布局 (`static_assert(sizeof(TableHeader) == 128)`):

| 偏移 | 字节数 | 字段名 | 说明 |
| --- | --- | --- | --- |
| `0x00` | 8 | `magic[8]` | 固定标识 `"IMMHTB1\0"` |
| `0x08` | 8 | `checksum` | 覆盖 `[0x10..total_bytes)` 连续区间 (全部头部可变字段与载荷) 的单次 `rapidhash_withSeed` 校验和 |
| `0x10` | 1 | `version` | 格式版本号 (`1`) |
| `0x11` | 1 | `table_kind` | `1 = kPtrFph`, `2 = kCuckoo` |
| `0x12` | 1 | `hash_func` | `1 = kRapidMix64`, `2 = kRapidHash64` (`rapidhashNano_withSeed`), `3 = kGxHash64` |
| `0x13` | 1 | `key_size` | `4` (`uint32_t`), `8` (`uint64_t`) 或 `16` (`immht::uint128_t`) |
| `0x14` | 2 | `val_size` | `0` (Set), `4` (`u32`), `8` (`u64`), 或定长 POD 结构体字节数 (如 `Emit4` 为 `16`) |
| `0x16` | 1 | `flags` | bit 0: `kSoA`, bit 1: `kLittleEndian (1)` |
| `0x17` | 1 | `reserved0` | 保留置 `0` |
| `0x18` | 8 | `num_items` | 有效键值对总数 |
| `0x20` | 8 | `num_slots` | 主槽容量 (`num_slots >= num_items`; 空表时 `num_items == 0`) |
| `0x28` | 8 | `num_buckets` | `PtrFph` 为 pilot 桶数; `CuckooTag8` 为 8-slot 桶数 |
| `0x30` | 8 | `num_buckets_p1` | `PtrFph` 第一分段桶数 (60% 键映射区); `CuckooTag8` 置 `0` |
| `0x38` | 8 | `seed` | 构建成功选定的 64 位哈希种子 |
| `0x40` | 8 | `total_bytes` | 整张哈希表 Blob 的精确字节数 (64B 对齐) |
| `0x48` | 56 | `reserved1[7]` | 保留置 `0` (兼容 Apple Silicon 128B 缓存行对齐并计入 `checksum`) |

### 5.2 全值域支持与 `Attach` 边界校验

- **零 Sentinel 全值域支持**: `PtrFph` 与 `CuckooTag8` 统一使用 1 字节指纹 `tag8(h) ∈ [1..255]` (`0` 专用于标识空槽). 因此 `SlotKey` 本身无需任何保留哨兵值, 天然支持完整 `2^32` / `2^64` 全值域, 也无需尾部 `sentinel_val` 或入口分支; 空表 (`num_items == 0`) 在 `find()` 入口判断或分配全零 1 槽 `meta[0] = 0` 即安全返回未命中.
- **边界与全表摘要校验 (`Attach` 阶段一次性执行, 查询热路径零冗余分支)**:
  1. 检查 `bytes.size() >= sizeof(TableHeader)` (128B) 且基址满足 `max(8, alignof(SlotVal))` 对齐要求 (`mmap` 页基址天然满足 64B 物理缓存行对齐; 内存中的 `std::string` 同样可直接挂载).
  2. 检查 `magic == "IMMHTB1\0"`、`version == 1`、`sizeof(TableHeader) <= total_bytes <= span.size()`.
  3. 无条件执行全表摘要校验: 以固定种子对 16B 对齐的 `[0x10..total_bytes)` 连续区间调用**单次** 64 位 `rapidhash_withSeed`, 若与 `checksum` 不一致立即返回 `StatusCode::kChecksumMismatch`, 防止静默损坏进入查询阶段.
  4. 检查 `reserved0 == 0`、`reserved1[0..6] == 0`, 且 `table_kind`, `hash_func` (是否被宿主机支持), `key_size`, `val_size`, `flags & kSoA` 与模板实参严格匹配.
  5. 检查 `num_slots >= num_items`, `num_buckets >= 2`, `num_buckets_p1 < num_buckets`, 以及各内部数组按对齐偏移计算的结束位置严格等于 `total_bytes`, 防止截断或畸形数据越界读取.

---

## 6. 术语定义, C++20 API 与零开销投影接口设计

### 6.1 核心术语定义 (完整术语表见 `CONTEXT.md`)

围绕三条正交轴 (`TableKind` / `HashFunc` / `Layout`) 收拢术语, 严格区分物理槽内整数 (`SlotKey`) 与参与散列判等的逻辑键 (`Key`), 统一通过 `KeyOf` (直接表为 `std::identity`) 消除 `direct`/`projected` 双重概念:

| 术语 | 含义与类型 | 选用理由 |
| --- | --- | --- |
| **`SlotKey`** (物理槽键) | 实际写入哈希表主槽中的整数 (`uint32_t`, `uint64_t` 或 `immht::uint128_t`) | 直接对应槽位存储空间与 `key_size` 字段, 语义比 `StoredKey` 更贴合扁平内存布局 |
| **`Value`** (物理槽值) | 实际写入哈希表主槽中的 `uint32_t`, `uint64_t`, `void` 或定长 POD 结构体 (如 `Emit4`) | 与 `SlotKey` 成对, 涵盖内联定长结构与外部偏移句柄两种用法 |
| **`Key`** (逻辑键) | 传入 `find()` 并送入 `HashFunc` 计算的逻辑键 (直接表中等于 `SlotKey`; 外部表中为 `std::string_view` 等视图) | 清晰区分“被哈希与判等的逻辑对象”和“槽内保存的物理整数”, 无需引入 `QueryKey`/`ByteSliceKey` |
| **`KeyOf`** (键提取器) | 可调用对象 `KeyOf<Fn, SlotKey>`, 将 `SlotKey` 映射为 `Key` (直接表默认 `std::identity`) | 对齐 C++ 容器惯例, 把直接查找与外部 `Arena` 查找统一为同一条代码路径 |

### 6.2 核心 Concepts 与基础类型

```cpp
namespace immht {

enum class TableKind : uint8_t { kPtrFph = 1, kCuckoo = 2 };
enum class HashFunc  : uint8_t { kRapidMix64 = 1, kRapidHash64 = 2, kGxHash64 = 3 };
enum class Layout    : uint8_t { kAuto = 0, kAoS = 1, kSoA = 2 };

template <class T>
concept SlotKeyType =
    std::same_as<T, uint32_t> || std::same_as<T, uint64_t> || std::same_as<T, uint128_t>;

template <class T>
concept SlotValueType = std::is_void_v<T> ||
    (std::is_trivially_copyable_v<T> && sizeof(T) <= 65535 && alignof(T) <= 64);

// 打包 SlotKey: 高 48 位偏移 (最大 256TB), 低 16 位长度 (最大 64KB)
struct PackedStringRef {
    static constexpr uint64_t pack(uint64_t offset, uint16_t len) noexcept {
        return (offset << 16) | static_cast<uint64_t>(len);
    }
    static constexpr uint64_t offset(uint64_t slot_key) noexcept { return slot_key >> 16; }
    static constexpr uint16_t length(uint64_t slot_key) noexcept { return static_cast<uint16_t>(slot_key & 0xFFFFu); }
};

template <class Fn, class SlotKey>
concept KeyOf = requires(const Fn& fn, SlotKey slot_key) {
    { fn(slot_key) }; // 例如返回 std::string_view 或 uint64_t/uint32_t 整数
};

struct BuildOptions {
    double target_load_factor = 0.0;
    double ptr_fph_lambda = 2.6;
    uint64_t seed_base = 0;
    std::optional<HashFunc> hash_func = std::nullopt; // 缺省时按运行期硬件能力自动选取
};

} // namespace immht
```

- **Lambda 与 `std::function` 统一支持**. 视图类与查询方法模板参数直接约束 `KeyOf`. 传入无捕获或小捕获 `lambda` 时编译器完全内联 (零虚表, 零堆分配); 若调用方出于接口抽象需要传入 `std::function<std::string_view(uint64_t)>`, 同样自动满足 concept 约束.
- **默认哈希分派**: 若 `Key` 可隐式转换为 `std::string_view` 且未显式指定 `BuildOptions::hash_func`, 由 `cpu_supports_aes()` 自动选取 `HashFunc::kGxHash64` 或 `HashFunc::kRapidHash64`; 若为 `uint32_t` / `uint64_t` / `immht::uint128_t`, 自动选取 `HashFunc::kRapidMix64`.

### 6.3 视图与构建器接口草图

```cpp
template <SlotKeyType SlotKey, SlotValueType Value = void, TableKind Kind = TableKind::kPtrFph,
          Layout TableLayout = Layout::kAuto>
class ImmutableMapView {
public:
    // 边界与全表摘要校验并零拷贝挂载; table 可来自 std::string, mmap 区段或 FlatBuffers Vector64
    [[nodiscard]] static StatusOr<ImmutableMapView> Attach(std::string_view table) noexcept;

    // 1) 直接整数键查询 (Value != void 返回 const Value*, Value == void 返回 bool)
    [[nodiscard]] auto find(SlotKey key) const noexcept;

    // 2) 逻辑 Key (如 std::string_view) + KeyOf (SlotKey -> Key)
    template <class Key, KeyOf<SlotKey> KeyOfFn>
    [[nodiscard]] auto find(const Key& key, const KeyOfFn& key_of) const noexcept;

    // 3) 批量预取查询 (重叠多次 L3/DRAM 读延迟, PtrFph 支持无分支流水预取)
    template <size_t Lookahead = 16, class Key, KeyOf<SlotKey> KeyOfFn, class Callback>
    void find_batch(std::span<const Key> keys, const KeyOfFn& key_of, Callback&& cb) const noexcept;

    [[nodiscard]] uint64_t size() const noexcept;
    [[nodiscard]] uint64_t slot_count() const noexcept;
    [[nodiscard]] double load_factor() const noexcept;
};
```

### 6.4 用户投影调用示例

```cpp
// 用户自行通过 open(O_RDONLY) + mmap 或 FlatBuffers Vector64 获取两段只读视图:
// std::string_view table_bytes, std::string_view string_arena
auto table = immht::ImmutableMapView<uint64_t, double>::Attach(table_bytes).value();

// 1. 零开销 lambda KeyOf (SlotKey -> std::string_view)
const char* arena_base = string_arena.data();
auto key_of = [arena_base](uint64_t slot_key) noexcept -> std::string_view {
    return {arena_base + immht::PackedStringRef::offset(slot_key),
            immht::PackedStringRef::length(slot_key)};
};
if (const double* idf = table.find(std::string_view("电子邮件"), key_of)) {
    use(*idf);
}

// 2. 也可无缝传入 std::function (如跨模块虚接口边界)
std::function<std::string_view(uint64_t)> fn_key_of = key_of;
auto res = table.find(std::string_view("分词"), fn_key_of);
```

---

## 7. FlatBuffers `offset64` (>2GB) 与外部文件格式集成

### 7.1 `test_fb64` 实测验证结论 (`FlatBuffers` v25.9.23)

在 `scratch/bench_proto/src/test_fb64.cpp` 实测 `FlatBufferBuilder64` 后确认以下四项工程事实:
1. **相对缓冲区 64B 对齐成立**. 调用 `fbb.ForceVectorAlignment64(len, sizeof(uint8_t), 64)` 后接 `fbb.CreateVector64(...)`, 生成总长 `12544` (`mod 64 == 0`), 两个 `Vector64<uint8_t>` 数据首址相对 `fbb.GetBufferPointer()` 偏移分别为 `128` 与 `4288` (`mod 64 == 0`).
2. **内存分配基址与 `mmap` 差异**. 构造期 `fbb.GetBufferPointer()` 堆内存地址 `buf_addr % 64 == 40`, 不保证 64B 对齐; 将 `fbb.GetBufferSpan()` 写入文件从 0 偏移 `mmap` 时, 页对齐地址 (4096B / 16384B) 自动使相对偏移对齐变成绝对 64B 物理对齐.
3. **验证器需显式开启 64 位上限**. `Verifier::Options` 默认 `max_size = FLATBUFFERS_MAX_BUFFER_SIZE` (2GB), 必须设置为 `FLATBUFFERS_MAX_64_BUFFER_SIZE` 才能通过 64 位缓冲区校验 (`verifier=PASS`).
4. **序列化顺序与嵌套约束**. `FlatBufferBuilder64` 要求所有 `Offset64` / `Vector64` 必须在任意 32 位 `Offset` 之前序列化; 此外 FlatBuffers IDL 不允许直接定义 `[MyTable] (vector64)` (64 位向量内不支持直接存放 Table).

### 7.2 两种典型嵌入集成方式

#### 方式 A: 嵌入 FlatBuffers `offset64` 文件

将自包含哈希表 Blob 存入 FlatBuffers64 的 `Vector64<ubyte>` (`force_align: 64`) 中, 负载可以是 `Vector64<MyStruct>` 定长结构体数组, 也可以是突破 2GB 的紧凑字符串 / Mini-FlatBuffers Arena:

```fbs
namespace immht.fb;

struct Emit4 {
  p0: float;
  p1: float;
  p2: float;
  p3: float;
}

table DictArchive64 {
  // 必须先序列化所有 offset64 / vector64 字段
  hash_table_blob: [ubyte] (vector64, force_align: 64);
  payload_arena:   [ubyte] (vector64, force_align: 64); // 存字符串或独立序列化的 32-bit FlatBuffer 片段 (>2GB)
  emit_structs:    [Emit4] (vector64, force_align: 16); // 可选: 外置定长 struct 数组, SlotVal 存下标
  // 之后才允许添加 32-bit 字段
  schema_tag:      string;
}

root_type DictArchive64;
```

- **定长自定义 struct**: `SlotVal` 存 `emit_structs` 下标, 投影函数返回 `const Emit4*` (或者如第 8 节所示, 直接将 `Emit4` 内联作为 `SlotVal` 存入哈希表槽位以减少一次间接寻址).
- **变长自定义 FlatBuffers `table` (>2GB)**: 规避 FlatBuffers 不支持 `[MyTable] (vector64)` 的限制, 把每个独立序列化的 `MyTable` (`fbb32.Finish(obj)`) 连续追加到 8B 对齐的 `payload_arena` 中, `SlotVal` 存储 `uint64_t` 字节偏移 (`offset64`), 用户投影调用 `flatbuffers::GetRoot<MyTable>(payload_arena->Data() + off)` 即可实现 >2GB 随机表零拷贝查询.

#### 方式 B: 嵌入任意用户自定义 `mmap` 文件

如 `cppjiebadat` 的 `DatTrie.hpp` 已有自定 `CacheFileHeader` + `DatMemElem[]` + `dat_array[]` 布局: 只需在用户文件格式中按 64 字节对齐追加本库导出的 `std::string` 哈希表 Blob, 并记录其 `(offset, size)`; `mmap` 打开文件后截取对应 `std::string_view` 传给 `ImmutableMapView::Attach(...)` 即可.

---

## 8. `cppjiebadat` 迁移落地方案

针对 `cppjiebadat` 当前启动解析文本词典并逐项 `insert` 构造的痛点, 迁移前后对比如下:

### 8.1 `HMMModel` 重设计: `uint32_t -> struct Emit4 { float p[4]; }`

通过扫描 `hmm_model.utf8`, 原 4 张表 (`B`: 6,857, `E`: 7,439, `M`: 6,409, `S`: 14,519, 总条目 35,224) 的汉字集合高度重叠: 四者并集仅有 **14,632 个唯一 `Rune`**, 其中 5,271 个同时出现在全部 4 个状态中.
将 `HMMModel` 重设计为单张 `uint32_t -> Emit4` 表 (`struct Emit4 { float p[4]; };`, 16B), 构建期将某汉字缺失状态的概率槽预填为 `-1e30f` (对应原 `MIN_DOUBLE` 回退逻辑):
- **查询路径从 4 次降为 1 次**: 原 `HMMSegment::Viterbi` 对每个字调用 4 次 `GetEmitProb(emitProbVec[y], rune, MIN_DOUBLE)`; 改用 `Emit4` 后只需对每个字执行 **1 次** `find(rune)`, 一次拿到 `p[0..3]` (若未命中则统一使用 `{MIN_DOUBLE, MIN_DOUBLE, MIN_DOUBLE, MIN_DOUBLE}`), 相比原 `4 * 28.35 ns ≈ 113 ns` 降至单次 `~6.6 ns` (预期提速 15x 以上).
- **两种落地形态对比 (`N = 14,632`, `PtrFph`, `LF = 0.96`, `num_slots = 15,242`, `num_buckets = 5,628`)**:
  - **形态 1 (推荐, 内联 `SoA`)**: `TableHeader` (128B) + `pilots` (5,632B) + `meta` (15,296B) + `keys[u32]` (60,992B) + `vals[Emit4]` (243,904B) = **`325,952 B` (`~318.3 KiB`)**. 相比原 4 张 `std::unordered_map<Rune, double>` (~`1.14 MB` 堆节点) 压缩 **3.6x**, 且零二次指针跳转.
  - **形态 2 (外置 `Emit4` 数组 / FlatBuffers `Vector64<Emit4>`)**: 哈希表 `uint32_t -> uint32_t` (`142,976 B`) + 外部 `Emit4[14,632]` (`234,112 B`) = **`377,088 B` (`~368.2 KiB`)**, 适合由 FlatBuffers IDL 统一托管 `Emit4` 结构体定义的场景.

### 8.2 全组件迁移总表

| 组件 | 现有实现与内存估测 | 静态不可变迁移方案 | 预计收益 (基于实测与布局核算) |
| --- | --- | --- | --- |
| `HMMModel` (`HMMModel.hpp`) | 4 张 `std::unordered_map<Rune, double>` (`35,224` 条, 约 `1.14 MB` 堆节点) | 单张 `ImmutableMapView<uint32_t, Emit4>` (`SoA`, `Meta8`) + 84B `startProb/transProb` 头 (`N = 14,632`) | 从 4 次查表合并为 **1 次** (`~6.6 ns`); 内存降至 `~318 KiB` (压缩 3.6x) |
| `KeywordExtractor` (`KeywordExtractor.hpp`) | `std::unordered_map<std::string, double>` (258,826 词, ~`16.7 MB` map + 字符串堆) | `ImmutableMapView<uint64_t, uint64_t>` (`PtrFph`, `GxHash64`, `4.68 MB`) + UTF-8 词表 Arena (`2.16 MB`), 写入 FlatBuffers64 或自定义文件 | 内存从 ~`18+ MB` 降至 `6.84 MB`; 热态 Hit/Miss 从 `147.8 / 114.0 ns` 降至 `33.2 / 17.6 ns` (4.5x–6.5x 提速) |
| `TextRankExtractor` (`TextRankExtractor.hpp`) | `std::unordered_set<std::string>` (`stop_words.utf8`, 1,278 唯一词) | `ImmutableSetView<uint64_t>` (`SlotVal=void`, `SoA`, `Meta8`, `GxHash64`, `CuckooTag8` 或 `PtrFph`) + UTF-8 Arena | 总尺寸仅约 `24 KB` (含词表文本), 90% 未命中混合延迟从 `50.7 ns` (`unordered_map`) 降至 `10.5–14.4 ns` |

注: `cppjiebadat` 原工程中 `DatTrie.hpp` 已采用 `open(O_RDONLY) + mmap(PROT_READ, MAP_SHARED)` 加载双数组 Trie 缓存文件; 将 `HMMModel`, `KeywordExtractor` 与 `TextRankExtractor` 迁移到自包含不可变哈希表 Blob 后, 可直接复用其现有缓存文件格式或统一迁入 FlatBuffers64, 实现全组件冷启动零解析加载.

---

## 9. 工程实现路线图与验证计划

### 9.1 建议仓库目录与 `xmake.lua` 结构

```text
immutable_hash_table/
├── xmake.lua                     # C++20 header-only; x86_64/arm64 通过 target("aes") 与运行期检测支持 GxHash64
├── third_party/
│   ├── rapidhash.h               # 原版上游 rapidhash V3 (未经修改拷贝, key 用 rapidhashNano, checksum 用 rapidhash)
│   └── gxhash.h                  # 基于 smhasher/gxhash.{h,c} 合并的 header-only inline C++20 版 (namespace gxhash)
├── include/immht/
│   ├── status.hpp                # StatusCode / Status / StatusOr 错误码与状态返回类型
│   ├── hash.hpp                  # 封装 third_party/rapidhash.h 与 gxhash.h, fastrange64, tag8
│   ├── format.hpp                # 128B TableHeader (含 rapidhash 全表校验和), Attach 校验, AoS/SoA 偏移计算
│   ├── ptr_fph.hpp               # PtrFphBuilder 离线构建器与 PtrFphView 只读查询视图 (+ find_batch)
│   ├── cuckoo.hpp                # CuckooBuilder 快速离线构建器与 CuckooView SWAR 只读查询视图
│   ├── imm_map.hpp               # ImmutableMapView / ImmutableSetView / ImmutableMapBuilder / PackedStringRef
│   └── fb64_adapter.hpp          # 可选 FlatBuffers64 (>2GB) Vector64 辅助封装
├── tests/                        # 单元测试, 跨平台 golden hash 向量, 畸形 Table 模糊测试, >2GB offset64 测试
└── benchmarks/                   # 可复现性能回归基准 (与 cppjiebadat 实测集对齐)
```

### 9.2 分阶段可验证里程碑

1. **M1: 二进制格式与跨平台哈希基元 (`hash.hpp`, `format.hpp`)**. 完成 128B `TableHeader` (含单一口径全表 `checksum`), `Attach` 边界与全表校验, 以及 x86-64 AES-NI 与 macOS arm64 AES+NEON 双后端 `GxHash64`; 门禁: `static_assert(sizeof(TableHeader) == 128)`, Linux x86-64 与 macOS arm64 输出逐比特一致的黄金测试向量, 畸形头/摘要错配/截断缓冲/非 64B 对齐指针均返回错误而非崩溃.
2. **M2: `PtrFph` 与 `Cuckoo` 引擎 (`ptr_fph.hpp`, `cuckoo.hpp`, `imm_map.hpp`)**. 实现 `AoS/SoA`, 定长 POD `Value` (如 `Emit4`), 全值域无哨兵查找与 `find_batch`; 门禁: 100% 往返验证覆盖 `N=0, 1, 1278, 14632, 258826, 4M`, 包含 `UINT32_MAX`/`UINT64_MAX` 边界键, `LF >= 0.95`.
3. **M3: 外部文件与 FlatBuffers64 联合验证 (`fb64_adapter.hpp`)**. 验证哈希表 Table 嵌入独立 `mmap` 文件及 `FlatBufferBuilder64` (>2.5GB 载荷) 后直接 `Attach`; 门禁: 跨平台构建的二进制文件可在 Linux x86-64 与 macOS arm64 互相挂载并通过 `Verifier` 与 `find` 校验.
4. **M4: `cppjiebadat` 集成与回归基准 (`benchmarks/`)**. 产出 `HMMModel` (`Emit4`), `idf`, `stop_words` 离线构建工具与只读加载对比基准; 门禁: 查询结果与原 `std::unordered_map` 100% 一致, 内存与延迟达到第 4 节及第 8 节指标.

---

## 附录: 验证产物索引

- 抛弃式原型与基准代码路径: `bench_proto/` (`xmake.lua`, `src/bench_hash.cpp`, `src/bench_table.cpp`, `src/bench_table_aes.cpp`, `src/bench_f14.cpp`, `src/test_fb64.cpp`). 该目录仅用于验证设计与测量数据, 不作为正式交付代码.

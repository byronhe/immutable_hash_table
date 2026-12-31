# Immutable Hash Table

零拷贝静态哈希表库, 用于在 C++20 中离线构建与只读内存映射 (`mmap`) 挂载自包含查找结构.

## 领域词汇表

### 核心模型

**Table**:
连续、无指针、64 字节对齐的二进制哈希表, 序列化后可直接只读内存映射 (`mmap`) 挂载.
_Avoid_: Blob, Archive, Buffer

**TableKind**:
用于定位槽位的静态哈希表数据结构与探测算法 (`kPtrFph` 或 `kCuckoo`).
_Avoid_: EngineType, Engine, HashType

**HashFunc**:
将键与种子映射为均匀分布 64 位无符号整数的散列函数 (`kRapidMix64`, `kRapidHash64` 或 `kGxHash64`).
_Avoid_: HashId, HashAlgo, Hasher

**Layout**:
键与值在槽位之间的物理存储排布策略 (`kAuto`, `kAoS` 或 `kSoA`).
_Avoid_: LayoutMode

### 槽位与键

**Slot**:
`Table` 中单个固定宽度的存储位置, 存放一个 `SlotKey` 与可选的定长值.

**SlotKey**:
物理存放在每个已占用 `Slot` 内的定宽无符号整数 (`uint32_t`, `uint64_t` 或 `immht::uint128_t`).
_Avoid_: KeyHandle, SlotInt

**Key**:
传入 `find` 并在构建与探测阶段参与散列和判等的逻辑键; 直接整型表与 `SlotKey` 相同, 外部词典表通过 `KeyOf` 从 `Arena` 解析.
_Avoid_: QueryKey, ByteSliceKey

**KeyOf**:
将 `SlotKey` 映射为逻辑 `Key` 的可调用对象 (键直接保存在 `SlotKey` 中时默认为 `std::identity`).
_Avoid_: KeyProjector, KeyResolver, ValueProjector, projected

**Arena**:
可选的外部连续字节缓冲池, 存放变长字符串或序列化对象, 由紧凑整数 `SlotKey` 偏移量引用.

### 生命周期

**Builder**:
离线构建器, 负责选择随机种子, 编排槽位, 计算全表校验和并序列化输出 `Table`.

**View**:
非拥有、只读的查询句柄, 由 `Attach` 在校验头部不变量、平台散列指令支持及全表完整性后创建.

# Immutable Hash Table

A zero-copy static hash table library for building and reading self-contained, memory-mappable lookup structures in C++20.

## Language

### Core Model

**Table**:
A contiguous, pointer-free, 64-byte-aligned binary hash table serialized for read-only memory mapping.
_Avoid_: Blob, Archive, Buffer

**TableKind**:
The static hash table data structure and probing algorithm used to locate slots (`kPtrFph` or `kCuckoo`).
_Avoid_: EngineType, Engine, HashType

**HashFunc**:
A 64-bit hash function mapping keys and a seed to uniformly distributed unsigned integers (`kRapidMix64`, `kRapidHash64`, or `kGxHash64`).
_Avoid_: HashId, HashAlgo, Hasher

**Layout**:
The physical storage arrangement of keys and values across slots (`kAuto`, `kAoS`, or `kSoA`).
_Avoid_: LayoutMode

### Slots and Keys

**Slot**:
A single fixed-width storage position in a Table holding one `SlotKey` and an optional fixed-size value.

**SlotKey**:
The fixed-width unsigned integer (`uint32_t`, `uint64_t`, or `immht::uint128_t`) physically stored inside each occupied Slot.
_Avoid_: KeyHandle, SlotInt

**Key**:
The logical lookup value passed to `find` and hashed during build and probe; identical to `SlotKey` for direct integer tables, or decoded from an external `Arena` via `KeyOf`.
_Avoid_: QueryKey, ByteSliceKey

**KeyOf**:
A callable mapping a `SlotKey` to its logical `Key` (`std::identity` when `Key` is stored directly in `SlotKey`).
_Avoid_: KeyProjector, KeyResolver, ValueProjector, projected

**Arena**:
An optional external contiguous buffer holding variable-length strings or objects referenced by compact integer `SlotKey` offsets.

### Lifecycle

**Builder**:
An offline constructor that selects a seed, arranges slots, computes the full-table checksum, and serializes a `Table`.

**View**:
A non-owning, read-only handle created by `Attach` after verifying header invariants, platform hash support, and full-table integrity.

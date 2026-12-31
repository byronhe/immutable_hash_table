#!/usr/bin/env python3
"""
Unbounded Z3 bit-vector and integer proofs for immutable_hash_table.

Every universal property is proved `unsat` by negating the specification over
symbolic 64-bit / 128-bit / unbounded integer domains. We use BV64/BV8 for
bitwise/SWAR/page-mask/alignment theorems and exact integer arithmetic (Int
over [0, 2^64)) where nonlinear 64x64->128 multiplications (fastrange64 and
checked_mul_u64) would otherwise trigger SAT bit-blaster blowup.

The final witness routine produces concrete `sat` counterexamples showing:
  1) the exact adjacent-byte borrow false positive of SWAR matching (safe in
     Cuckoo because full keys are compared on tag hits);
  2) the pre-fix uint32_t score wrap-around bug in PtrFphBuilder;
  3) the pre-fix static_cast<int>(len) negative wrap in gxhash64_with_seed.
"""

from __future__ import annotations

import sys
import time
from z3 import (
    And,
    BitVec,
    BitVecVal,
    Extract,
    Function,
    If,
    Int,
    IntSort,
    LShR,
    Not,
    Or,
    Solver,
    UGE,
    UGT,
    ULE,
    ULT,
    ZeroExt,
    sat,
    unsat,
)

U64 = 1 << 64
U48 = 1 << 48
U32 = 1 << 32


def must_be_unsat(name: str, solver: Solver) -> None:
    t0 = time.perf_counter()
    res = solver.check()
    dt = (time.perf_counter() - t0) * 1000.0
    if res != unsat:
        model = solver.model() if res == sat else None
        raise AssertionError(f"[FAIL] {name}: expected unsat, got {res} ({model})")
    print(f"[PASS] {name:<50} unsat ({dt:6.1f} ms)")


def z3_tag8_bv(h):
    low = Extract(7, 0, h)
    return If(low != BitVecVal(0, 8), low, BitVecVal(1, 8))


def int_fastrange64(h, m):
    # Exact mathematical equivalent of ((u128)h * (u128)m) >> 64 for 0 <= h, m < 2^64.
    return (h * m) / U64


def int_align_up_64(x):
    no_ovf = (x + 63) < U64
    val = ((x + 63) / 64) * 64
    return no_ovf, val


def int_checked_add_u64(a, b):
    return (a + b) < U64, (a + b)


def int_checked_mul_u64(a, b):
    return (a * b) < U64, (a * b)


def proof_fastrange64_bounds_and_monotonicity() -> None:
    s = Solver()
    h1 = Int("h1")
    h2 = Int("h2")
    m = Int("m")
    fr1 = int_fastrange64(h1, m)
    fr2 = int_fastrange64(h2, m)

    s.add(h1 >= 0, h1 < U64, h2 >= 0, h2 < U64, m >= 1, m < U64)
    s.add(
        Or(
            fr1 < 0,
            fr1 >= m,
            And(h1 <= h2, fr1 > fr2),
            int_fastrange64(0, m) != 0,
            int_fastrange64(U64 - 1, m) != m - 1,
        )
    )
    must_be_unsat("fastrange64_bounds_monotonic_extremes", s)


def proof_tag8_nonzero() -> None:
    s = Solver()
    h = BitVec("h", 64)
    t = z3_tag8_bv(h)
    s.add(t == BitVecVal(0, 8))
    must_be_unsat("tag8_never_zero", s)


def proof_swar_match_soundness_and_borrow_characterization() -> None:
    word = BitVec("word", 64)
    t = BitVec("t", 8)
    k_ones = BitVecVal(0x0101010101010101, 64)
    k_msbs = BitVecVal(0x8080808080808080, 64)

    diff = word ^ (k_ones * ZeroExt(56, t))
    res = (diff - k_ones) & (~diff) & k_msbs

    # 1) Non-MSB bits are always 0, lane 0 is exact iff, and NO lane ever suffers a false negative;
    #    any false positive at lane j > 0 can ONLY occur when diff_j == 1 (adjacent lower borrow).
    s = Solver()
    bad = [(res & (~k_msbs)) != BitVecVal(0, 64)]
    for j in range(8):
        byte_j = Extract(8 * j + 7, 8 * j, word)
        diff_j = Extract(8 * j + 7, 8 * j, diff)
        msb_j = Extract(8 * j + 7, 8 * j + 7, res)
        # Zero false negatives
        bad.append(And(byte_j == t, msb_j != BitVecVal(1, 1)))
        if j == 0:
            # Lane 0 has no borrow input, so it is exact (<=>).
            bad.append((msb_j == BitVecVal(1, 1)) != (byte_j == t))
        else:
            # Any false positive in lane j > 0 strictly requires diff_j == 1.
            bad.append(And(msb_j == BitVecVal(1, 1), byte_j != t, diff_j != BitVecVal(1, 8)))

    s.add(Or(*bad))
    must_be_unsat("swar_match_zero_fn_and_fp_diff1_only", s)


def proof_cuckoo_locate_distinct_and_inbounds() -> None:
    s = Solver()
    h = Int("h")
    seed = Int("seed")
    m = Int("m")
    # Uninterpreted mix function over [0, 2^64)
    rapid_mix = Function("rapid_mix", IntSort(), IntSort(), IntSort())
    h2 = rapid_mix(h, seed)

    s.add(h >= 0, h < U64, seed >= 0, seed < U64, m >= 2, m < U64)
    s.add(h2 >= 0, h2 < U64)

    b1 = int_fastrange64(h, m)
    b2_raw = int_fastrange64(h2, m)
    b2 = If(b2_raw == b1, If(b1 + 1 < m, b1 + 1, 0), b2_raw)

    # Note: b1 < m < 2^64 implies b1 + 1 < 2^64 (no BV64 wrap).
    s.add(Or((b1 + 1) >= U64, b1 < 0, b1 >= m, b2 < 0, b2 >= m, b1 == b2))
    must_be_unsat("cuckoo_locate_distinct_and_inbounds", s)


def proof_ptr_fph_bucket_of_bounds() -> None:
    s = Solver()
    hi = Int("hi")
    r = Int("r")
    m = Int("m")
    p1 = Int("p1")
    p2 = m - p1

    s.add(hi >= 0, hi < U32, r >= 0, r < U64, m >= 2, m < U64, p1 >= 1, p1 < m)
    first = hi < 0x9999999A
    base = If(first, 0, p1)
    span = If(first, p1, p2)
    off = int_fastrange64(r, span)
    ok_add, b = int_checked_add_u64(base, off)

    s.add(Or(Not(ok_add), b < 0, b >= m))
    must_be_unsat("ptr_fph_bucket_of_bounds_no_overflow", s)


def proof_packed_string_ref_bijection() -> None:
    s = Solver()
    off = BitVec("off", 64)
    length = BitVec("length", 16)
    sk = BitVec("sk", 64)

    def pack(o, l):
        return (o << BitVecVal(16, 64)) | ZeroExt(48, l)

    def get_off(x):
        return LShR(x, BitVecVal(16, 64))

    def get_len(x):
        return Extract(15, 0, x)

    packed = pack(off, length)
    roundtrip = pack(get_off(sk), get_len(sk))

    s.add(
        Or(
            And(
                ULT(off, BitVecVal(U48, 64)),
                Or(get_off(packed) != off, get_len(packed) != length),
            ),
            roundtrip != sk,
            UGE(get_off(sk), BitVecVal(U48, 64)),
        )
    )
    must_be_unsat("packed_string_ref_48_16_bijection", s)


def proof_layout_and_validate_table_memory_safety() -> None:
    configs = []
    for kind in ("kPtrFph", "kCuckoo"):
        for key_size in (4, 8, 16):
            for val_size, val_align in ((0, 1), (4, 4), (8, 8), (16, 4), (16, 16), (64, 64)):
                for use_soa in (True, False):
                    if val_size == 0 and not use_soa:
                        continue
                    configs.append((kind, key_size, val_size, val_align, use_soa))

    total_checked = 0
    t0 = time.perf_counter()
    for kind, key_size, val_size, val_align, use_soa in configs:
        s = Solver()
        num_items = Int("num_items")
        num_slots = Int("num_slots")
        num_buckets = Int("num_buckets")
        num_buckets_p1 = Int("num_buckets_p1")
        hdr_total_bytes = Int("hdr_total_bytes")
        table_size = Int("table_size")
        base_addr = Int("base_addr")
        b_idx = Int("b_idx")
        s_idx = Int("s_idx")
        j_idx = Int("j_idx")

        req_align = max(8, key_size, val_align)
        val_storage_size = 1 if val_size == 0 else val_size
        val_storage_align = 1 if val_size == 0 else val_align
        val_in_aos_off = ((key_size + val_storage_align - 1) // val_storage_align) * val_storage_align
        aos_align = max(key_size, val_storage_align)
        aos_size = ((val_in_aos_off + val_storage_size + aos_align - 1) // aos_align) * aos_align

        s.add(
            num_items >= 0, num_items < U64,
            num_slots > 0, num_slots < U64,
            num_buckets >= 2, num_buckets < U64,
            num_buckets_p1 >= 0, num_buckets_p1 < U64,
            hdr_total_bytes >= 128, hdr_total_bytes < U64,
            table_size >= 128, table_size < U64,
            base_addr >= 0, base_addr + table_size <= U64,
            base_addr % req_align == 0,
            hdr_total_bytes <= table_size,
            num_slots >= num_items,
        )

        if kind == "kPtrFph":
            s.add(num_buckets_p1 > 0, num_buckets_p1 < num_buckets)
        else:
            ok_mul_slots, exp_slots = int_checked_mul_u64(num_buckets, 8)
            s.add(num_buckets_p1 == 0, ok_mul_slots, num_slots == exp_slots)

        cursor = 128
        meta_or_tags_off = cursor
        if kind == "kPtrFph":
            ok_pa, pa = int_align_up_64(num_buckets)
            ok_c1, cursor = int_checked_add_u64(cursor, pa)
            second_meta_off = cursor
            ok_ma, ma = int_align_up_64(num_slots)
            ok_c2, cursor = int_checked_add_u64(cursor, ma)
            s.add(ok_pa, ok_c1, ok_ma, ok_c2)
        else:
            ok_tb, tb = int_checked_mul_u64(num_buckets, 8)
            ok_ta, ta = int_align_up_64(tb)
            ok_c1, cursor = int_checked_add_u64(cursor, ta)
            second_meta_off = cursor
            s.add(ok_tb, ok_ta, ok_c1)

        primary_slots_off = cursor
        if not use_soa:
            ok_sb, sb = int_checked_mul_u64(num_slots, aos_size)
            ok_sa, sa = int_align_up_64(sb)
            ok_c3, cursor = int_checked_add_u64(cursor, sa)
            secondary_vals_off = 0
            s.add(ok_sb, ok_sa, ok_c3)
        else:
            ok_kb, kb = int_checked_mul_u64(num_slots, key_size)
            ok_ka, ka = int_align_up_64(kb)
            ok_c3, cursor = int_checked_add_u64(cursor, ka)
            s.add(ok_kb, ok_ka, ok_c3)
            if val_size != 0:
                secondary_vals_off = cursor
                ok_vb, vb = int_checked_mul_u64(num_slots, val_size)
                ok_va, va = int_align_up_64(vb)
                ok_c4, cursor = int_checked_add_u64(cursor, va)
                s.add(ok_vb, ok_va, ok_c4)
            else:
                secondary_vals_off = 0

        s.add(cursor == hdr_total_bytes)
        s.add(b_idx >= 0, b_idx < num_buckets)
        if kind == "kPtrFph":
            s.add(s_idx >= 0, s_idx < num_slots)
        else:
            s.add(j_idx >= 0, j_idx < 8, s_idx == b_idx * 8 + j_idx)

        bad = [
            meta_or_tags_off % 64 != 0,
            second_meta_off % 64 != 0,
            primary_slots_off % 64 != 0,
            cursor % 64 != 0,
            second_meta_off < meta_or_tags_off,
            primary_slots_off < second_meta_off,
        ]
        if use_soa and val_size != 0:
            bad.append(secondary_vals_off % 64 != 0)
            bad.append(secondary_vals_off < primary_slots_off)

        if kind == "kPtrFph":
            p_off = meta_or_tags_off + b_idx
            m_off = second_meta_off + s_idx
            bad.extend([
                p_off < meta_or_tags_off,
                p_off + 1 > second_meta_off,
                p_off + 1 > table_size,
                m_off < second_meta_off,
                m_off + 1 > primary_slots_off,
                m_off + 1 > table_size,
            ])
        else:
            t_off = meta_or_tags_off + b_idx * 8
            bad.extend([
                t_off < meta_or_tags_off,
                t_off + 8 > primary_slots_off,
                t_off + 8 > table_size,
                (base_addr + t_off) % 8 != 0,
            ])

        if use_soa:
            k_off = primary_slots_off + s_idx * key_size
            upper_k = secondary_vals_off if val_size != 0 else cursor
            bad.extend([
                k_off < primary_slots_off,
                k_off + key_size > upper_k,
                k_off + key_size > table_size,
                (base_addr + k_off) % key_size != 0,
            ])
            if val_size != 0:
                v_off = secondary_vals_off + s_idx * val_size
                bad.extend([
                    v_off < secondary_vals_off,
                    v_off + val_size > cursor,
                    v_off + val_size > table_size,
                    (base_addr + v_off) % val_align != 0,
                ])
        else:
            e_off = primary_slots_off + s_idx * aos_size
            bad.extend([
                e_off < primary_slots_off,
                e_off + aos_size > cursor,
                e_off + aos_size > table_size,
                (base_addr + e_off) % key_size != 0,
                (base_addr + e_off + val_in_aos_off) % val_align != 0,
            ])

        s.add(Or(*bad))
        res = s.check()
        if res != unsat:
            raise AssertionError(
                f"[FAIL] layout_memory_safety {(kind, key_size, val_size, val_align, use_soa)}: "
                f"got {res} ({s.model() if res == sat else None})"
            )
        total_checked += 1

    dt = (time.perf_counter() - t0) * 1000.0
    print(f"[PASS] {'layout_validate_table_' + str(total_checked) + '_configs':<50} unsat ({dt:6.1f} ms)")


def proof_rapid_mix128_no_zero_absorption() -> None:
    s1 = BitVecVal(0x8BB84B93962EACC9, 64)
    s2 = BitVecVal(0x4B33A62ED433D4A3, 64)
    s3 = BitVecVal(0x4D5A2DA51DE1AA47, 64)

    # 1) s1 and s3 are odd -> multiplication by s3 mod 2^64 is bijective on BV64.
    s = Solver()
    x1 = BitVec("x1", 64)
    x2 = BitVec("x2", 64)
    s.add(
        Or(
            (s1 & BitVecVal(1, 64)) != BitVecVal(1, 64),
            (s3 & BitVecVal(1, 64)) != BitVecVal(1, 64),
            And(x1 != x2, (x1 * s3) == (x2 * s3)),
        )
    )
    must_be_unsat("rapid_mix128_odd_secret_bijective_mul64", s)

    # 2) For any round-1 output m (including m == 0 when lo == seed ^ s0), distinct hi1 != hi2
    #    produce strictly distinct round-2 multiplier inputs and strictly distinct products.
    s2_solver = Solver()
    m = BitVec("m", 64)
    hi1 = BitVec("hi1", 64)
    hi2 = BitVec("hi2", 64)
    in1 = m ^ hi1 ^ s2
    in2 = m ^ hi2 ^ s2
    s2_solver.add(hi1 != hi2)
    s2_solver.add(Or(in1 == in2, (in1 * s3) == (in2 * s3)))
    must_be_unsat("rapid_mix128_no_hi_absorption_for_any_m", s2_solver)


def proof_gxhash_check_same_page_safety() -> None:
    s = Solver()
    addr = BitVec("addr", 64)
    same_page = ULE(addr & BitVecVal(0xFFF, 64), BitVecVal(4096 - 16 - 1, 64))
    wide_end = ZeroExt(1, addr) + BitVecVal(15, 65)
    ok_end = Extract(64, 64, wide_end) == BitVecVal(0, 1)
    end_addr = Extract(63, 0, wide_end)

    s.add(same_page)
    s.add(
        Or(
            Not(ok_end),
            LShR(addr, BitVecVal(12, 64)) != LShR(end_addr, BitVecVal(12, 64)),
            LShR(addr, BitVecVal(14, 64)) != LShR(end_addr, BitVecVal(14, 64)),
        )
    )
    must_be_unsat("gxhash_check_same_page_4k_and_16k", s)


def proof_find_batch_ring_non_interference() -> None:
    s = Solver()
    L = Int("L")
    n = Int("n")
    i = Int("i")
    j = Int("j")
    k = Int("k")
    s.add(L >= 4, L <= 64, n >= 1, i >= 0, i < j, j < n, k >= 1, j - i == k * L)
    s.add(Not(And(i < i + L / 2, i + L / 2 < i + L, i + L <= j)))
    must_be_unsat("ptr_fph_find_batch_ring_non_interference", s)

    s2 = Solver()
    L2 = Int("L2")
    n2 = Int("n2")
    i2 = Int("i2")
    j2 = Int("j2")
    k2 = Int("k2")
    s2.add(L2 >= 2, L2 <= 64, n2 >= 1, i2 >= 0, i2 < j2, j2 < n2, k2 >= 1, j2 - i2 == k2 * L2)
    s2.add(Not(i2 + L2 <= j2))
    must_be_unsat("cuckoo_find_batch_ring_non_interference", s2)


def witness_counterexamples() -> None:
    # Witness 1: SWAR false-positive case when byte 0 == t and byte 1 == t ^ 1 (diff_1 == 1).
    s_fp = Solver()
    word = BitVec("word", 64)
    t = BitVec("t", 8)
    k_ones = BitVecVal(0x0101010101010101, 64)
    k_msbs = BitVecVal(0x8080808080808080, 64)
    diff = word ^ (k_ones * ZeroExt(56, t))
    res = (diff - k_ones) & (~diff) & k_msbs
    s_fp.add(t >= BitVecVal(1, 8))
    s_fp.add(Extract(15, 15, res) == BitVecVal(1, 1), Extract(15, 8, word) != t)
    assert s_fp.check() == sat
    m_fp = s_fp.model()
    print(
        f"[WITNESS] swar_match_adjacent_borrow_fp          sat "
        f"(t={m_fp[t].as_long()}, word=0x{m_fp[word].as_long():016x})"
    )

    # Witness 2: Pre-fix PtrFphBuilder uint32_t score wrap-around yields score == 0 despite conflict.
    s1 = Solver()
    osz = BitVec("osz", 32)
    s1.add(UGT(osz, BitVecVal(0, 32)), osz * osz == BitVecVal(0, 32))
    assert s1.check() == sat
    m1 = s1.model()
    osz_val = m1[osz].as_long()
    assert osz_val > 0 and ((osz_val * osz_val) & 0xFFFFFFFF) == 0
    print(f"[WITNESS] pre_fix_ptr_fph_u32_score_overflow        sat (osz={osz_val}, u32(osz^2)=0)")

    # Witness 3: Pre-fix static_cast<int>(len) wraps >= 2GB byte length negative.
    s2 = Solver()
    size_t_len = BitVec("len", 64)
    cast_i32 = Extract(31, 0, size_t_len)
    s2.add(UGE(size_t_len, BitVecVal(1 << 31, 64)), Extract(31, 31, cast_i32) == BitVecVal(1, 1))
    assert s2.check() == sat
    m2 = s2.model()
    print(
        f"[WITNESS] pre_fix_gxhash_len_i32_sign_wrap          sat "
        f"(size_t={m2[size_t_len].as_long()}, int32<0)"
    )


def main() -> int:
    t0 = time.perf_counter()
    proof_fastrange64_bounds_and_monotonicity()
    proof_tag8_nonzero()
    proof_swar_match_soundness_and_borrow_characterization()
    proof_cuckoo_locate_distinct_and_inbounds()
    proof_ptr_fph_bucket_of_bounds()
    proof_packed_string_ref_bijection()
    proof_layout_and_validate_table_memory_safety()
    proof_rapid_mix128_no_zero_absorption()
    proof_gxhash_check_same_page_safety()
    proof_find_batch_ring_non_interference()
    witness_counterexamples()
    dt = (time.perf_counter() - t0) * 1000.0
    print(f"All Z3 proofs + witnesses succeeded in {dt:.1f} ms.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

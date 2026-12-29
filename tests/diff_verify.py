#!/usr/bin/env python3
"""
Cross-tool differential verification & benchmark suite for blood-lz4 vs /opt/homebrew/bin/lz4.

Verifies:
  1. blood-lz4 (-1..-12, -B4..-B7, --content-size, --block-checksum, --no-frame-crc, --skippable)
     -> /opt/homebrew/bin/lz4 -d  == 100% byte-identical original
  2. /opt/homebrew/bin/lz4 (-1..-12, -B4..-B7, -BX, -BD, --content-size, --no-frame-crc)
     -> blood-lz4 -d              == 100% byte-identical original
  3. Multi-frame concatenation (mixed lz4 + blood-lz4 frames) & file-to-file CLI modes
  4. blood-lz4 -t integrity validation (accepts valid, rejects corrupt magic/HC/block-CRC/content-CRC/truncated)
  5. Compression ratio & MB/s throughput benchmarks vs /opt/homebrew/bin/lz4
"""

import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BLOOD_LZ4 = str(ROOT / "blood-lz4")
NATIVE_LZ4 = "/opt/homebrew/bin/lz4"


def run_pipe(cmd, data: bytes):
    return subprocess.run(cmd, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def gen_incompressible(size: int, seed: bytes = b"blood-lz4-rand") -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < size:
        out.extend(hashlib.sha256(seed + struct.pack("<Q", ctr)).digest())
        ctr += 1
    return bytes(out[:size])


def build_payloads() -> list[tuple[str, bytes]]:
    src_bytes = bytearray()
    for p in sorted((ROOT / "src").glob("*.blood")) + sorted((ROOT / "tests").glob("*.blood")):
        src_bytes.extend(p.read_bytes())

    macho_bytes = Path(NATIVE_LZ4).read_bytes()

    json_lines = "".join(
        f'{{"id":{i},"service":"blood-lz4","level":{(i % 12) + 1},"ok":true,'
        f'"payload":"The quick brown fox jumps over the lazy dog #{i % 37}"}}\n'
        for i in range(1200)
    ).encode()

    xml_lines = "".join(
        f'<entry ts="2026-12-29T00:{(i // 60) % 60:02d}:{i % 60:02d}Z" id="{i}">'
        f'<msg>Frame checksum verified for block {i % 64}</msg></entry>\n'
        for i in range(2000)
    ).encode()

    # Exact sliding-window boundary test (65535 and 65536 distances)
    marker = b"WINDOW_BOUNDARY_MARKER_0123456789ABCDEF!"
    mid_65535 = gen_incompressible(65535 - len(marker), b"win1")
    mid_65536 = gen_incompressible(65536 - len(marker), b"win2")
    window_edge = marker + mid_65535 + marker + mid_65536 + marker

    # Mixed multi-block 600KB (compressible + random + RLE)
    multi_block = (
        (b"ABCD1234" * 16384)
        + gen_incompressible(150_000, b"mb1")
        + (bytes(src_bytes) * 4)
        + (b"\x00" * 100_000)
        + gen_incompressible(100_000, b"mb2")
    )[:600_000]

    # Long literal runs + long match runs (>2000 bytes each)
    long_lit_match = (
        gen_incompressible(2500, b"llm1")
        + (b"Q" * 3000)
        + gen_incompressible(2200, b"llm2")
        + (b"XYZ" * 1200)
        + gen_incompressible(1800, b"llm3")
    )

    ascii_prose = (
        b"LZ4 is a lossless data compression algorithm focused on compression and decompression speed. "
        b"It belongs to the LZ77 family of byte-oriented compression schemes. "
        b"Reconstructed in pure Blood from ARM64 Mach-O /opt/homebrew/bin/lz4 using flex.\n"
    ) * 140

    all_byte_vals = bytes(range(256)) * 128 + bytes(i % 251 for i in range(32768))

    return [
        ("empty_0B", b""),
        ("single_1B", b"Z"),
        ("tiny_4B", b"LZ4!"),
        ("boundary_12B", b"aaaaaaaaaaaa"),
        ("boundary_13B_rle", b"aaaaaaaaaaaaa"),
        ("ascii_prose_33KB", ascii_prose),
        ("blood_source", bytes(src_bytes)),
        ("json_records_128KB", json_lines),
        ("repetitive_500KB", (b"A" * 180_000) + (b"01234567" * 20_000) + (b"\xFF\x00\xAA" * 53_333)),
        ("incompressible_256KB", gen_incompressible(256 * 1024, b"incomp")),
        ("multi_block_600KB", multi_block),
        ("real_macho_285KB", macho_bytes),
        ("sliding_window_edge_131KB", window_edge),
        ("all_byte_values_64KB", all_byte_vals),
        ("long_lit_match_13KB", long_lit_match),
        ("xml_log_corpus_250KB", xml_lines),
    ]


def verify_differential():
    payloads = build_payloads()
    total_checks = 0

    print(f"=== Differential Verification ({len(payloads)} payloads) ===")

    # 1. Direction A: blood-lz4 -> /opt/homebrew/bin/lz4 -d
    blood_flag_sets = [
        ["-1", "-c"],
        ["-2", "-c"],
        ["-3", "-c"],
        ["-6", "-c"],
        ["-9", "-c"],
        ["-12", "-c"],
        ["-1", "-B4", "--content-size", "--block-checksum", "-c"],
        ["-5", "-B5", "--no-frame-crc", "-c"],
        ["-9", "-B6", "--content-size", "-BX", "-c"],
        ["-1", "-B7", "--skippable=blood-lz4-meta", "-c"],
    ]

    for name, data in payloads:
        # Run full level matrix on representative & boundary payloads, and core flags on every payload
        flag_subset = blood_flag_sets if len(data) <= 300_000 else [
            ["-1", "-c"],
            ["-2", "-c"],
            ["-3", "-c"],
            ["-9", "-c"],
            ["-1", "-B4", "--content-size", "--block-checksum", "-c"],
            ["-5", "-B5", "--no-frame-crc", "-c"],
            ["-1", "-B7", "--skippable=blood-lz4-meta", "-c"],
        ]
        for flags in flag_subset:
            c = run_pipe([BLOOD_LZ4] + flags, data)
            assert c.returncode == 0, f"blood-lz4 {flags} failed on {name}: {c.stderr.decode()}"

            d_native = run_pipe([NATIVE_LZ4, "-d", "-c"], c.stdout)
            assert d_native.returncode == 0, (
                f"native lz4 -d failed on blood-lz4 {flags} output for {name}: {d_native.stderr.decode()}"
            )
            assert d_native.stdout == data, f"MISMATCH Direction A: {name} flags={flags}"

            # Also verify blood-lz4 -t accepts it
            t_blood = run_pipe([BLOOD_LZ4, "-t"], c.stdout)
            assert t_blood.returncode == 0, f"blood-lz4 -t rejected own output for {name} {flags}"
            total_checks += 1

    print(f"  [PASS] Direction A (blood-lz4 -> native lz4 -d & blood-lz4 -t): {total_checks} checks")

    # 2. Direction B: /opt/homebrew/bin/lz4 -> blood-lz4 -d
    dir_b_checks = 0
    native_flag_sets = [
        ["-1", "-c"],
        ["-3", "-c"],
        ["-6", "-c"],
        ["-9", "-c"],
        ["-12", "-c"],
        ["-1", "-B4", "--content-size", "-BX", "-c"],
        ["-4", "-B5", "--no-frame-crc", "-c"],
        ["-9", "-B6", "-BD", "--content-size", "-c"],  # Dependent blocks!
        ["-1", "-B4", "-BD", "-BX", "-c"],             # Dependent blocks + block checksums!
        ["-1", "-B7", "--content-size", "-c"],
    ]

    for name, data in payloads:
        for flags in native_flag_sets:
            c_native = run_pipe([NATIVE_LZ4] + flags, data)
            assert c_native.returncode == 0, f"native lz4 {flags} failed on {name}: {c_native.stderr.decode()}"

            d_blood = run_pipe([BLOOD_LZ4, "-d", "-c"], c_native.stdout)
            assert d_blood.returncode == 0, (
                f"blood-lz4 -d failed on native lz4 {flags} output for {name}: {d_blood.stderr.decode()}"
            )
            assert d_blood.stdout == data, f"MISMATCH Direction B: {name} flags={flags}"

            t_blood = run_pipe([BLOOD_LZ4, "-t"], c_native.stdout)
            assert t_blood.returncode == 0, f"blood-lz4 -t rejected native output for {name} {flags}"
            dir_b_checks += 1

    total_checks += dir_b_checks
    print(f"  [PASS] Direction B (native lz4 [-1..-12,-B4..-B7,-BX,-BD,--content-size,--no-frame-crc] -> blood-lz4 -d): {dir_b_checks} checks")

    # 3. Direction C: Multi-frame concatenation + File-to-file CLI + Determinism
    dir_c_checks = 0
    p1 = payloads[5][1]
    p2 = payloads[6][1]
    p3 = payloads[9][1][:8192]
    f1 = run_pipe([NATIVE_LZ4, "-9", "-B4", "-BD", "-c"], p1).stdout
    f2 = run_pipe([BLOOD_LZ4, "-6", "-B4", "--content-size", "--block-checksum", "--skippable=mid", "-c"], p2).stdout
    f3 = run_pipe([NATIVE_LZ4, "-1", "--no-frame-crc", "-c"], p3).stdout
    concat_stream = f1 + f2 + f3
    concat_expected = p1 + p2 + p3

    assert run_pipe([BLOOD_LZ4, "-d", "-c"], concat_stream).stdout == concat_expected
    assert run_pipe([NATIVE_LZ4, "-d", "-c"], concat_stream).stdout == concat_expected
    assert run_pipe([BLOOD_LZ4, "-t"], concat_stream).returncode == 0
    dir_c_checks += 3

    # Determinism check
    det1 = run_pipe([BLOOD_LZ4, "-9", "-c"], p2).stdout
    det2 = run_pipe([BLOOD_LZ4, "-9", "-c"], p2).stdout
    assert det1 == det2, "Non-deterministic output detected!"
    dir_c_checks += 1

    # File-to-file & auto-suffix & -f overwrite check
    with tempfile.TemporaryDirectory(prefix="blood_lz4_cli_") as tmp:
        tmp_p = Path(tmp)
        in_file = tmp_p / "sample.bin"
        out_lz4 = tmp_p / "sample.bin.lz4"
        restored = tmp_p / "restored.bin"
        in_file.write_bytes(p2)

        # Auto suffix compress: sample.bin -> sample.bin.lz4
        r = subprocess.run([BLOOD_LZ4, "-9", "--content-size", str(in_file)], capture_output=True)
        assert r.returncode == 0 and out_lz4.exists()

        # Refuses overwrite without -f
        r_no_f = subprocess.run([BLOOD_LZ4, str(in_file), str(out_lz4)], capture_output=True)
        assert r_no_f.returncode != 0

        # Succeeds with -f
        r_f = subprocess.run([BLOOD_LZ4, "-f", "-3", str(in_file), str(out_lz4)], capture_output=True)
        assert r_f.returncode == 0

        # Test file with -t
        r_t = subprocess.run([BLOOD_LZ4, "-t", str(out_lz4)], capture_output=True)
        assert r_t.returncode == 0

        # Decompress file-to-file
        r_d = subprocess.run([BLOOD_LZ4, "-d", str(out_lz4), str(restored)], capture_output=True)
        assert r_d.returncode == 0 and restored.read_bytes() == p2

        # Cross-verify file with native lz4 -t
        r_nt = subprocess.run([NATIVE_LZ4, "-t", str(out_lz4)], capture_output=True)
        assert r_nt.returncode == 0
        dir_c_checks += 6

    total_checks += dir_c_checks
    print(f"  [PASS] Direction C (multi-frame concat, determinism, file CLI): {dir_c_checks} checks")

    # 4. Direction D: Corruption rejection via blood-lz4 -t and blood-lz4 -d
    dir_d_checks = 0
    valid_frame = bytearray(
        run_pipe([BLOOD_LZ4, "-1", "-B4", "--content-size", "--block-checksum", "-c"], p1).stdout
    )

    corrupt_cases = [
        ("empty_input", b""),
        ("bad_magic", bytes([valid_frame[0] ^ 0xFF]) + bytes(valid_frame[1:])),
        ("bad_header_crc", bytes(valid_frame[:14]) + bytes([valid_frame[14] ^ 0x01]) + bytes(valid_frame[15:])),
        ("bad_block_crc", bytes(valid_frame[:24]) + bytes([valid_frame[24] ^ 0x40]) + bytes(valid_frame[25:])),
        ("bad_content_crc", bytes(valid_frame[:-1]) + bytes([valid_frame[-1] ^ 0x01])),
        ("truncated_tail", bytes(valid_frame[:-3])),
        ("random_garbage", gen_incompressible(256, b"garbage")),
    ]

    for cname, cdata in corrupt_cases:
        rt = run_pipe([BLOOD_LZ4, "-t"], cdata)
        assert rt.returncode != 0, f"blood-lz4 -t unexpectedly accepted corrupt case: {cname}"
        rd = run_pipe([BLOOD_LZ4, "-d", "-c"], cdata)
        assert rd.returncode != 0, f"blood-lz4 -d unexpectedly accepted corrupt case: {cname}"
        dir_d_checks += 2

    total_checks += dir_d_checks
    print(f"  [PASS] Direction D (corruption rejection via -t and -d): {dir_d_checks} checks")
    print(f"ALL {total_checks} DIFFERENTIAL CHECKS PASSED (100% byte-identical)!\n")
    return total_checks


def run_benchmarks():
    print("=== Throughput & Compression Ratio Benchmarks vs /opt/homebrew/bin/lz4 ===")
    src_bytes = bytearray()
    for p in sorted((ROOT / "src").glob("*.blood")) + sorted((ROOT / "tests").glob("*.blood")):
        src_bytes.extend(p.read_bytes())

    macho_bytes = Path(NATIVE_LZ4).read_bytes()

    corpora = [
        ("blood_code_32MB", (bytes(src_bytes) * ((32 * 1024 * 1024 // len(src_bytes)) + 1))[: 32 * 1024 * 1024], False),
        ("blood_code_8MB", (bytes(src_bytes) * ((8 * 1024 * 1024 // len(src_bytes)) + 1))[: 8 * 1024 * 1024], True),
        ("macho_bin_8MB", (macho_bytes * ((8 * 1024 * 1024 // len(macho_bytes)) + 1))[: 8 * 1024 * 1024], True),
        ("repetitive_8MB", ((b"LZ4_FRAME_BENCHMARK_PATTERN_0123456789\n" * 64) + (b"\x00" * 512)) * 2700, True),
        ("random_4MB", gen_incompressible(4 * 1024 * 1024, b"bench_rand"), True),
    ]

    header = (
        f"{'Corpus':<16} {'Size':>7} | "
        f"{'blood -1':>18} {'lz4 -1':>18} | "
        f"{'blood -9':>18} {'lz4 -9':>18} | "
        f"{'blood -d':>10} {'lz4 -d':>10}"
    )
    print(header)
    print("-" * len(header))

    with tempfile.TemporaryDirectory(prefix="blood_lz4_bench_") as tmp:
        tmp_p = Path(tmp)
        for cname, data, run_hc in corpora:
            in_path = tmp_p / f"{cname}.in"
            in_path.write_bytes(data)
            mb = len(data) / (1024 * 1024)

            def bench_cmd(cmd, out_path, iters=5):
                # Warmup
                subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                best = float("inf")
                for _ in range(iters):
                    t0 = time.perf_counter()
                    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    dt = time.perf_counter() - t0
                    if dt < best:
                        best = dt
                size = out_path.stat().st_size if out_path.exists() else 0
                return mb / best, (size / len(data)) * 100.0

            b1_out = tmp_p / f"{cname}.b1.lz4"
            n1_out = tmp_p / f"{cname}.n1.lz4"
            b9_out = tmp_p / f"{cname}.b9.lz4"
            n9_out = tmp_p / f"{cname}.n9.lz4"
            dec_b = tmp_p / f"{cname}.dec.b"
            dec_n = tmp_p / f"{cname}.dec.n"

            b1_mbs, b1_rat = bench_cmd([BLOOD_LZ4, "-f", "-1", str(in_path), str(b1_out)], b1_out, iters=7)
            n1_mbs, n1_rat = bench_cmd([NATIVE_LZ4, "-f", "-1", "--single-thread", str(in_path), str(n1_out)], n1_out, iters=7)
            if run_hc:
                b9_mbs, b9_rat = bench_cmd([BLOOD_LZ4, "-f", "-9", str(in_path), str(b9_out)], b9_out, iters=3)
                n9_mbs, n9_rat = bench_cmd([NATIVE_LZ4, "-f", "-9", "--single-thread", str(in_path), str(n9_out)], n9_out, iters=3)
                hc_str = f"{b9_rat:>5.1f}% {b9_mbs:>7.1f}MB/s {n9_rat:>5.1f}% {n9_mbs:>7.1f}MB/s"
            else:
                hc_str = f"{'—':>18} {'—':>18}"
            bd_mbs, _ = bench_cmd([BLOOD_LZ4, "-f", "-d", str(b1_out), str(dec_b)], dec_b, iters=7)
            nd_mbs, _ = bench_cmd([NATIVE_LZ4, "-f", "-d", str(b1_out), str(dec_n)], dec_n, iters=7)

            assert dec_b.read_bytes() == data
            assert dec_n.read_bytes() == data

            print(
                f"{cname:<16} {mb:>5.1f}MB | "
                f"{b1_rat:>5.1f}% {b1_mbs:>7.1f}MB/s {n1_rat:>5.1f}% {n1_mbs:>7.1f}MB/s | "
                f"{hc_str} | "
                f"{bd_mbs:>6.1f}MB/s {nd_mbs:>6.1f}MB/s"
            )


if __name__ == "__main__":
    verify_differential()
    run_benchmarks()

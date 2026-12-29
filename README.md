# blood-lz4

A standalone, zero-dependency **Pure-Blood LZ4 Frame, Block & HC Compression Engine + xxHash32** library and CLI, reconstructed directly by reverse-engineering the Apple Silicon ARM64 Mach-O binary `/opt/homebrew/bin/lz4` (v1.11.1) using [`AZGDO/flex`](https://github.com/AZGDO/flex).

- **100% Pure Blood (`blood 0.0.25`)** — zero C code, zero FFI, zero external packages.
- **246 KB** native release executable (`--release --opt 3 --lto thin`) — smaller than Homebrew's 285 KB C `lz4` binary.
- **Full LZ4 Frame Format v1.6.1** — independent & dependent (`-BD`) blocks, block sizes `64 KB` / `256 KB` / `1 MB` / `4 MB` (`-B4`..`-B7`), uncompressed block fallback (bit 31), optional content size (`--content-size`), per-block xxHash32 checksums (`-BX`), content xxHash32 checksums, header checksum `(xxh32(desc, 0) >> 8) & 0xff`, skippable frames (`0x184D2A50..0x184D2A5F`), multi-frame concatenation, and `EndMark`.
- **Fast + High-Compression Block Codecs** — fast hash-table compressor (`-1`..`-2`), LZ4-HC hash-chain + lazy-matching compressor (`-3`..`-12`), and bounds-checked LZ77 overlap-safe decompressor built on Blood's `std.bytes.SpareWriter.copy_within`, `load_u32_le`/`load_u64_le`, and `@overflow(wrap)`.
- **Bit-exact xxHash32** — one-shot & streaming (`Xxh32`), verified against official vectors and native `lz4` frame checksums.
- **100% Byte-Identical Interop** — 338/338 bidirectional differential checks pass against `/opt/homebrew/bin/lz4`.

---

## FLEX-Guided Reverse-Engineering Workflow

`blood-lz4` was reconstructed from `/opt/homebrew/bin/lz4` using [`AZGDO/flex`](https://github.com/AZGDO/flex)'s static analysis, ARM64 decompiler, and **FEAR Mode** (Blood workspace export):

```sh
flex info /opt/homebrew/bin/lz4
flex functions /opt/homebrew/bin/lz4
flex export /opt/homebrew/bin/lz4 --fear --out /tmp/flex-re-lz4 --jobs 4
(cd /tmp/flex-re-lz4 && blood check)
```

### Real `flex` Metrics on `/opt/homebrew/bin/lz4`

| Metric | Value |
|---|---|
| Target binary | `/opt/homebrew/bin/lz4` (lz4 v1.11.1, Mach-O 64, AArch64, Darwin) |
| Binary size | `285,824` bytes (`__TEXT,__text`: `0x2baf0` bytes) |
| Sections / Symbols / Exports / Imports | `10` / `710` / `208` / `88` (`83` stubs) |
| Function hints discovered | `1,254` |
| FEAR workspace output | `45` clustered modules (`mod_0000.blood`..`mod_0044.blood`), `159,434` lines of Blood |
| Functions & call-graph waves | `710` functions across `13` topological waves (wave `0..12`) |
| Explicit `fear_unknown` ops | `55` total (ARM64 NEON vector intrinsics; zero invented semantics) |
| FEAR `blood check` (`blood 0.0.25`) | **`ok: check`** (0 errors) |

### Key Recovered Symbols, Constants & Layouts

Decompiling the core entry points with `flex decompile /opt/homebrew/bin/lz4 --function <sym>` and inspecting `fear_rodata.blood` recovered the exact wire constants, state tables, and algorithms:

| Recovered Symbol | Address | Key Recovered Constants & Semantics |
|---|---|---|
| `_LZ4_XXH32`, `_LZ4_XXH32_reset`, `_XXH32_finalize` | `0x10001380c`, `0x10001396c`, `0x1000140c0` | Primes `0x9E3779B1`, `0x85EBCA77`, `0xC2B2AE3D`, `0x27D4EB2F`, `0x165667B1`; `seed - PRIME1` (`+ 0x61C8864F`); rotates `(13, 1, 7, 12, 18, 17, 11)` and avalanche shifts `(15, 13, 16)`. |
| `_LZ4_compressBound` | `0x100000a2c` | `LZ4_MAX_INPUT_SIZE = 0x7E000000`, bound formula `n + (n / 255) + 16`. |
| `_LZ4_compress_fast_extState`, `_LZ4_compress_fast_extState_fastReset` | `0x100000a64`, `0x100023028` | `0x4000`-byte hash table (`4096` `u32` entries, 12-bit hash), multiplier `0x9E3779B1`, `MAX_DISTANCE = 0xFFFF`, acceleration clamp `1..=65537`, skip trigger `accel << 6`. |
| `_LZ4_compress_HC_extStateHC`, `_LZ4_compress_HC_extStateHC_fastReset` | `0x100009fe8`, `0x100009d14` | `0x20000`-byte hash table (`32768` `u32` entries) + `0x20000`-byte chain table (`65536` `u16` entries), level clamp `1..=12` (default `9`). |
| `_LZ4_decompress_safe` | `0x100027d68` | Token nibble decoding, `0xFF` extended-length loop, safe bounds checks, match copy. |
| `_LZ4F_headerSize` | `0x100007498` | Frame magic `0x184D2204`, skippable magic `(m & 0xFFFFFFF0) == 0x184D2A50`, header size `7 + (FLG & 8) + ((FLG & 1) << 2)`. |
| `_LZ4F_getBlockSize` + `fear_rodata.blood` | `0x1000051e0`, `0x10002c980` | BlockSizeID `4..7` lookup table: `0x10000` (64 KB), `0x40000` (256 KB), `0x100000` (1 MB), `0x400000` (4 MB). |
| `_LZ4F_compressFrame`, `_LZ4F_compressEnd`, `_LZ4F_decompress` | `0x100006130`, `0x100005fa4`, `0x100007634` | Streaming `XXH32` block/content checksums, `EndMark = 0x00000000`, content-size validation. |

---

## Project Layout

```text
blood-lz4/
├── package.blood          # Standalone Blood 0.0.25 manifest (zero deps, caps: [.Fs, .Env, .Stdio])
├── src/
│   ├── errors.blood       # Lz4Error enum & human-readable messages
│   ├── xxhash32.blood     # One-shot xxh32() and streaming Xxh32
│   ├── block.blood        # compress_block, compress_block_hc, decompress_block, compress_bound
│   ├── frame.blood        # LZ4 Frame v1.6.1 compress_frame, decompress_frame, validate_frame, skippable frames
│   └── main.blood         # Full lz4-compatible CLI
└── tests/
    ├── lz4_tests.blood    # Pure-Blood unit test suite (`blood test`)
    └── diff_verify.py     # Cross-tool differential verification & benchmark suite vs /opt/homebrew/bin/lz4
```

---

## Build & Test

Requires **Blood `0.0.25`** (`export PATH="$HOME/.blood/bin:$PATH"`):

```sh
blood check
blood lint
blood test
blood build --release --opt 3 --lto thin -o ./blood-lz4
```

### Verification Results

- `blood check`: **`ok: check`**
- `blood lint`: **`ok: 0 lint findings`**
- `blood test`: **`16/16` unit tests passed** (xxHash32 official vectors & streaming splits, tiny `0..32B` boundary lengths, overlapping RLE matches `offset=1..17`, multi-byte `255` length chains, `>64 KB` sliding windows, HC ratio ordering, corrupt block/frame rejection, dependent `-BD` cross-block matches, skippable & multi-frame streams, CLI parser)
- `python3 tests/diff_verify.py`: **`338/338` differential checks passed (100% byte-identical)** across 16 diverse payloads (empty, 1B, 4B, 12B/13B MFLIMIT boundary, ASCII prose, Blood source, JSON, XML logs, 500 KB repetitive RLE, 256 KB incompressible SHA-256 stream, 600 KB multi-block, 285 KB real ARM64 Mach-O executable, 65535/65536 sliding-window edge, all byte values):
  - `154` checks: `blood-lz4` (`-1`, `-2`, `-3`, `-6`, `-9`, `-12`, `-B4..-B7`, `--content-size`, `--block-checksum`, `--no-frame-crc`, `--skippable`) → `/opt/homebrew/bin/lz4 -d` + `blood-lz4 -t`
  - `160` checks: `/opt/homebrew/bin/lz4` (`-1`, `-3`, `-6`, `-9`, `-12`, `-B4..-B7`, `-BX`, `-BD` dependent blocks, `--content-size`, `--no-frame-crc`) → `blood-lz4 -d` + `blood-lz4 -t`
  - `10` checks: mixed-producer multi-frame concatenation, byte-determinism, and file-to-file CLI (`-f`, auto `.lz4` suffix)
  - `14` checks: corruption rejection via `-t` and `-d` (empty, bad magic, header CRC, block CRC, content CRC, truncated tail, garbage)

---

## CLI Usage

```sh
# Compress & decompress files
./blood-lz4 input.bin output.lz4
./blood-lz4 -d output.lz4 restored.bin

# Auto .lz4 suffix & overwrite
./blood-lz4 -9 --content-size --block-checksum data.json
./blood-lz4 -df data.json.lz4

# Stdin / stdout piping (interoperates directly with standard lz4)
cat data.json | ./blood-lz4 -6 -B4 | /opt/homebrew/bin/lz4 -d > out.json
/opt/homebrew/bin/lz4 -9 -BD -BX -c data.json | ./blood-lz4 -d > out.json

# Integrity check (exit 0 on valid, non-zero on corrupt)
./blood-lz4 -t archive.lz4

# Prepend a standard 0x184D2A50 skippable metadata frame
./blood-lz4 --skippable="built-with-blood-lz4" input.bin output.lz4
```

### Library API (`namespace lz4`)

```blood
// xxHash32
let h = lz4.xxh32(data, 0)
let hasher = lz4.Xxh32.new(0)
hasher.update(chunk1)
hasher.update(chunk2)
let digest = hasher.digest()

// LZ4 Block (fast + HC + bounds-checked decompress)
let fast = lz4.compress_block(data, 1)
let hc   = lz4.compress_block_hc(data, 9)
let orig = lz4.decompress_block(hc, data.len())

// LZ4 Frame Format v1.6.1
let opts = lz4.FrameOptions {
    level: 9,
    block_size: .K256,
    block_checksum: true,
    content_checksum: true,
    content_size: true,
}
let framed   = lz4.compress_frame(data, opts)
let restored = lz4.decompress_frame(framed)
let summary  = lz4.validate_frame(framed)
```

---

## Benchmarks vs `/opt/homebrew/bin/lz4`

Measured on Apple Silicon (macOS ARM64) using `python3 tests/diff_verify.py` — full end-to-end file-to-file CLI invocations (process launch + disk read + xxHash32 + codec + disk write, single-threaded `--single-thread` on native `lz4` for apples-to-apples comparison, best of 7 runs for `-1`/`-d` and best of 3 runs for `-9`):

| Corpus | Size | `blood-lz4 -1` | `lz4 -1` | `blood-lz4 -9` | `lz4 -9` | `blood-lz4 -d` | `lz4 -d` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `blood_code_32MB` | 32.0 MB | **38.5%** · **309.5 MB/s** | 36.5% · 563.8 MB/s | — | — | **529.7 MB/s** | 1071.9 MB/s |
| `blood_code_8MB` | 8.0 MB | **38.4%** · **217.3 MB/s** | 36.5% · 419.8 MB/s | **24.6%** · **13.7 MB/s** | 24.1% · 33.0 MB/s | **305.0 MB/s** | 688.0 MB/s |
| `macho_bin_8MB` | 8.0 MB | **53.4%** · **205.3 MB/s** | 54.6% · 430.4 MB/s | **47.1%** · **31.4 MB/s** | 47.0% · 56.4 MB/s | **296.2 MB/s** | 730.9 MB/s |
| `repetitive_8MB` | 7.7 MB | **0.4%** · **448.1 MB/s** | 0.4% · 1175.8 MB/s | **0.4%** · **434.2 MB/s** | 0.4% · 1147.5 MB/s | **351.2 MB/s** | 1002.7 MB/s |
| `random_4MB` | 4.0 MB | **100.0%** · **212.1 MB/s** | 100.0% · 708.0 MB/s | **100.0%** · **36.5 MB/s** | 100.0% · 49.5 MB/s | **222.4 MB/s** | 597.1 MB/s |

Highlights:
- Pure safe Blood reaches **~55%** of hand-tuned C `lz4 -1` throughput on 32 MB source corpora and **~50%** of C `lz4 -d` decompression throughput (**529.7 MB/s** end-to-end with xxHash32 verification).
- On ARM64 Mach-O binaries (`macho_bin_8MB`), `blood-lz4 -1` beats C `lz4 -1` in compression ratio (**53.4%** vs **54.6%**), and `blood-lz4 -9` matches C `lz4 -9` within **0.1%** (**47.1%** vs **47.0%**) at **56%** of C speed.
- On repetitive data (`repetitive_8MB`), `blood-lz4 -9` matches C `lz4 -9`'s exact **0.4%** ratio at **434.2 MB/s**.

# Adversarial bundle matrix

`tools/emu/tamper_matrix.py` is the negative counterpart to the emulator REPL
gate. The happy path proves that a correctly signed bundle boots; this matrix
proves that **everything else is rejected before the jump**, through the real
SD-card path rather than a flash-injection stub.

Each case:

1. crafts exactly one file (or no file) on a fresh FAT32 card image,
2. boots the unmodified loader in esp-emu >= 1.1.0 with `--sd`, and
3. passes only if the expected fail-closed UART message appears **and** the log
   never contains `Ready to boot payload`, a MicroPython banner, or a REPL
   prompt.

A fresh virtual-eFuse blob is generated for every P4 case, so Secure Boot V2
first-burn behaviour is identical to a clean board. No loader source is patched.

## Case map

| Case | Crafted input | Loader branch | Expected UART |
|---|---|---|---|
| `control-valid` | baseline signed bundle | signature + platform + version pass | `Signature verification PASSED!` |
| `storage-missing` | card without the bundle | `stat()` fails (`storage_*.c`) | `not found. Halting.` |
| `storage-empty` | 0-byte file | `st_size == 0` | `Invalid firmware size: 0` |
| `storage-oversize` | 8 MiB + 1 byte | `st_size > MAX_FIRMWARE_SIZE` | `Invalid firmware size` |
| `storage-1byte` | 1 zero byte | `bundle_validate_min_size()` | `Bundle too small` |
| `storage-tiny` | 16 zero bytes | `bundle_validate_min_size()` | `Bundle too small` |
| `storage-raw-image` | raw ESP image | no `SECT` magic | `raw images are not accepted` |
| `hdr-magic` | main magic flipped | `magic != BL_SECT_MAGIC` | `No Specter section header` |
| `hdr-struct-crc` | struct CRC flipped | `blsect_validate_header()` | `Invalid Specter section header` |
| `hdr-zero-size` | `pl_size = 0` | `blsect_validate_header()` | `Invalid Specter section header` |
| `hdr-oob-size` | `pl_size = file size` | `bundle_validate_main_size()` | `Payload size out of bounds` |
| `hdr-truncated-main` | file cut inside payload | `bundle_validate_main_size()` | `Payload size out of bounds` |
| `policy-platform` | correctly signed other-target bundle | `strcmp(platform, EXPECTED_PLATFORM)` | `Invalid platform attribute` |
| `policy-downgrade` | correctly signed `pl_ver = 0` | `main_hdr->pl_ver < 1` | `Firmware downgrade detected` |
| `crypto-payload-flip` | one payload byte flipped | SHA-256 / secp256k1 multisig | `Signature verification failed` |
| `crypto-sig-flip` | one signature byte flipped | secp256k1 multisig | `Signature verification failed` |
| `struct-sig-missing` | bundle ends after main payload | `bundle_validate_sig_section()` | `Signature section out of bounds` |
| `struct-sig-magic` | signature magic corrupted | `blsect_is_signature()` | `Signature section missing or invalid` |
| `struct-sig-truncated` | signature header cut in half | `bundle_validate_sig_section()` | `Signature section out of bounds` |
| `struct-sig-size` | signature `pl_size` past EOF | `bundle_validate_sig_section()` | `Signature section out of bounds` |

The `policy-*` cases are not byte mutations: the payload is re-signed with the
test key via `tools/generate_signed_payload.py`, so they prove rejection of a
*cryptographically valid* bundle that violates policy rather than a bundle that
merely fails its CRC.

## Running

```bash
# build artifacts (loader + signed baseline + merged flash image)
PAYLOAD_BIN=build/<BOARD>/micropython.bin tools/emu/run_emu_ci.sh build s3

tools/emu/tamper_matrix.py \
    --target s3 \
    --flash  "$SCRATCH/emu_s3.bin" \
    --bundle "$SCRATCH/bundle_s3.bin" \
    --repo   "$SCRATCH" \
    --out    "$SCRATCH/tamper"
```

For P4, add `--p4-rom <esp32p4_rev0_rom.elf>` and point `--flash`/`--bundle` at
the P4 artifacts. `--cases a,b,c` runs a subset, `--list` prints the matrix, and
`--sd-mode sdmmc|sdspi` exercises the other host path on S3.

Every run writes `<out>/<case>.log` and `<out>/report.json`. The process exits
non-zero if any case fails, so it is CI-gated for both targets in
`.github/workflows/ci.yml` after the REPL check.

## Boundary

These cases stop at the point where the loader accepts a bundle for hand-off.
A bundle that is *correctly signed* but contains a malformed ESP image is a
different surface: parsing happens after the anti-phishing fill, which would
make each emulator case pay a multi-megabyte fill. That surface stays in the
host parser suite (`host_test/tests/test_esp_image.cpp`,
`test_bundle_bounds.cpp`), where it is cheap and sanitizer-friendly. The split
is deliberate: emulator cases cover trust decisions, host tests cover parser
arithmetic.

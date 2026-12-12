# Adversarial bundle matrix

`tools/emu/tamper_matrix.py` is the negative counterpart to the emulator REPL
gate. The happy path proves that a correctly signed bundle boots; this matrix
proves that **everything else is rejected before the jump**, through the real
SD-card path rather than a flash-injection stub.

Each case:

1. crafts the card contents for one case (usually one file, sometimes a
   directory, an unformatted volume, or two files) on a fresh FAT32 card image,
2. boots the unmodified loader in esp-emu >= 1.1.0 with `--sd`, and
3. passes only if the expected fail-closed UART message appears **and** the log
   never contains `Ready to boot payload`, a MicroPython banner, or a REPL
   prompt.

A fresh virtual-eFuse blob is generated for every P4 case, so Secure Boot V2
first-burn behaviour is identical to a clean board. No loader source is patched.

## Case map

### Baseline and storage layer

| Case | Crafted input | Loader branch | Expected UART |
|---|---|---|---|
| `control-valid` | baseline signed bundle | signature + platform + version pass | `Signature verification PASSED!` |
| `storage-missing` | card without the bundle | `stat()` fails (`storage_*.c`) | `not found. Halting.` |
| `storage-empty` | 0-byte file | `st_size == 0` | `Invalid firmware size: 0` |
| `storage-oversize` | 8 MiB + 1 byte | `st_size > MAX_FIRMWARE_SIZE` | `Invalid firmware size` |
| `storage-1byte` | 1 zero byte | `bundle_validate_min_size()` | `Bundle too small` |
| `storage-tiny` | 16 zero bytes | `bundle_validate_min_size()` | `Bundle too small` |
| `storage-raw-image` | raw ESP image | no `SECT` magic | `raw images are not accepted` |
| `storage-unformatted` | card image without a FAT superblock | `esp_vfs_fat_sdmmc_mount()` | `Failed to mount SD card` |
| `storage-dir` | directory at `/sdcard/<platform>.bin` | `stat()` reports size 0 | `Invalid firmware size: 0` |
| `storage-wrong-name` | bundle under a different filename | `stat()` fails | `not found. Halting.` |
| `storage-max-exact` | exactly 8 MiB (`MAX_FIRMWARE_SIZE`) | size guard passes, next check rejects | `PSRAM alloc failed` (S3) / `No Specter section header` (P4) |
| `storage-second-file` | valid bundle plus a hostile `evil.bin` | loader opens only the platform name | `Signature verification PASSED!` |

### Main header and section name

| Case | Crafted input | Loader branch | Expected UART |
|---|---|---|---|
| `hdr-magic` | main magic flipped | `magic != BL_SECT_MAGIC` | `No Specter section header` |
| `hdr-struct-crc` | struct CRC flipped | `blsect_validate_header()` | `Invalid Specter section header` |
| `hdr-struct-rev` | `struct_rev = 2` | `blsect_validate_header()` | `Invalid Specter section header` |
| `hdr-zero-size` | `pl_size = 0` | `blsect_validate_header()` | `Invalid Specter section header` |
| `hdr-proto-max-size` | `pl_size = 16 MiB + 1` | `BL_PAYLOAD_SIZE_MAX` | `Invalid Specter section header` |
| `hdr-ver-above-max` | `pl_ver = 0xFFFFFFFF` | `BL_VERSION_MAX` | `Invalid Specter section header` |
| `hdr-oob-size` | `pl_size = file size` | `bundle_validate_main_size()` | `Payload size out of bounds` |
| `hdr-truncated-main` | file cut inside payload | `bundle_validate_main_size()` | `Payload size out of bounds` |
| `hdr-name-digits` | name `1ain` | first byte must be a letter | `Invalid Specter section header` |
| `hdr-name-embedded-nul` | name `ma\0n` | non-zero bytes after the NUL | `Invalid Specter section header` |
| `hdr-name-not-terminated` | 16-letter name, no NUL | name must be terminated | `Invalid Specter section header` |
| `hdr-name-sign` | main section renamed `sign` | `blsect_is_payload()` is false | `Hash calculation failed` |

### Attribute list

| Case | Crafted input | Loader branch | Expected UART |
|---|---|---|---|
| `attr-overrun` | size byte runs past the 216-byte list | `validate_attributes()` | `Invalid Specter section header` |
| `attr-garbage-after-null` | `0xAA` bytes after the terminator | `validate_attributes()` | `Invalid Specter section header` |
| `attr-platform-missing` | no platform attribute | `blsect_get_attr_str()` fails | `Invalid platform attribute` |
| `attr-platform-embedded-nul` | platform value contains `\0` | `blsect_get_attr_str()` fails | `Invalid platform attribute` |
| `attr-platform-too-long` | 33-byte platform value | exceeds `BL_ATTR_STR_MAX` | `Invalid platform attribute` |

### Policy (re-signed, not corrupted)

The `policy-*` cases are not byte mutations: the payload is re-signed with the
test key via `tools/generate_signed_payload.py`, so they prove rejection of a
*cryptographically valid* bundle that violates policy rather than a bundle that
merely fails its CRC.

| Case | Crafted input | Loader branch | Expected UART |
|---|---|---|---|
| `policy-platform` | validly signed bundle for the other target | `strcmp(platform, EXPECTED_PLATFORM)` | `Invalid platform attribute` |
| `policy-downgrade` | validly signed `pl_ver = 0` | `main_hdr->pl_ver < 1` | `Firmware downgrade detected` |
| `policy-rollback-accepted` | v2 boots, then v1 on the same flash | anti-rollback not implemented yet (Silicon Lockdown track) | `Signature verification PASSED!` (both boots) |

### Signature and crypto

| Case | Crafted input | Loader branch | Expected UART |
|---|---|---|---|
| `crypto-payload-flip` | one payload byte flipped | SHA-256 / secp256k1 multisig | `Signature verification failed` |
| `crypto-sig-flip` | one signature byte flipped | secp256k1 multisig | `Signature verification failed` |
| `struct-sig-missing` | bundle ends after main payload | `bundle_validate_sig_section()` | `Signature section out of bounds` |
| `struct-sig-magic` | signature magic corrupted | `blsect_is_signature()` | `Signature section missing or invalid` |
| `struct-sig-truncated` | signature header cut in half | `bundle_validate_sig_section()` | `Signature section out of bounds` |
| `struct-sig-size` | signature `pl_size` past EOF | `bundle_validate_sig_section()` | `Signature section out of bounds` |
| `struct-sig-empty` | signature `pl_size = 0` | multisig parser gets no bytes | `Signature verification failed` |
| `struct-sig-name-boot` | valid magic, name `boot` | `blsect_is_signature()` | `Signature section missing or invalid` |
| `struct-sig-len-64` | signature truncated to 64 bytes | multisig parser | `Signature verification failed` |
| `struct-sig-transplant` | signature section from another valid bundle | hash covers the original header/payload | `Signature verification failed` |
| `struct-sig-wrong-key` | perfect bundle signed by a non-vendor key | `blsig_verify_multisig()` vs `vendor_keys[]` | `valid signature(s), need 1` |

### ESP image parser (post-verification)

These bundles are validly signed; the failure happens after the trust decision,
inside `esp_image_plan()`. Each payload is mutated and then re-signed, so the
loader genuinely reaches the parser. `preprovision=ok` seeds the anti-phishing
NVS digest (see below) so the case does not pay the multi-megabyte TRNG fill.

| Case | Crafted input | Loader branch | Expected UART |
|---|---|---|---|
| `image-bad-magic` | image magic set to `0x00` | `hdr.magic != 0xE9` | `Bad image magic` |
| `image-zero-segments` | `segment_count = 0` | header validation | `Bad segment count` |
| `image-many-segments` | `segment_count = 17` | `MAX_SEGMENT_COUNT` | `Bad segment count` |
| `image-seg-bad-length` | segment `data_len = 9 MiB` | `data_len > MAX_FIRMWARE_SIZE` | `bad length` |
| `image-seg-data-oob` | segment `data_len = 8 MiB - 1` | data extent past the loaded bundle | `data out of bounds` |
| `image-seg-bad-window` | segment load address `0x40000000` | target memory windows | `outside recognized S3 memory windows` / `... P4 memory windows` |
| `image-seg-jmp-zone` | segment load address `0x403A0000` | S3 JMP-zone overlap (out-of-window on P4) | `starts inside loader's JMP zone` / `outside recognized P4 memory windows` |
| `image-seg-jmp-collide` | segment starts below `0x403A0000`, ends inside it | S3 JMP-zone overlap (out-of-window on P4) | `collides with loader's JMP zone` / `outside recognized P4 memory windows` |
| `image-parse-into-sig` | one-segment header-only image | parser reads the signature section's first bytes as the segment header | `outside recognized S3 memory windows` / `... P4 memory windows` |

### Anti-phishing (post-verification)

`preprovision_flash()` parses the partition table out of the merged flash image
and writes the anti-phishing state (`APOK` magic + SHA-256 of `random_fill`) to
the `nvs` partition before boot, exactly as a provisioned device would hold it.
The loader then skips the fill and runs the real verification path.

| Case | Crafted input | Loader branch | Expected UART |
|---|---|---|---|
| `anti-phish-flash-tamper` | correct digest stored, one `random_fill` byte changed | `verify_anti_phishing_proof()` memcmp | `FLASH TAMPERED` |
| `anti-phish-wrong-hash` | digest that matches nothing | `verify_anti_phishing_proof()` memcmp | `Anti-phishing verification failed` |

### Accepted-behaviour pins

These cases pass on purpose: they freeze behaviour the current design accepts,
so a future hardening change (Silicon Lockdown) becomes an explicit, visible update
rather than a silent behavioural drift.

| Case | Pinned behaviour | Expected UART |
|---|---|---|
| `struct-trailing-garbage` | 1 KiB after the signature section is ignored | `Signature verification PASSED!` |
| `struct-trailing-bundle` | a second complete bundle appended after the first is ignored | `Signature verification PASSED!` |
| `struct-sig-rev-ignored` | signature-header `struct_rev` is never validated | `Signature verification PASSED!` |
| `hdr-pl-crc-wrong` | `pl_crc` is not read, but the signature covers the header | `Signature verification failed` |
| `policy-rollback-accepted` | v1 still boots after v2 (no anti-rollback yet) | `Signature verification PASSED!` |

## Harness mechanics

`Case` fields beyond `name`/`marker`/`make` are optional and default to the
original single-file behaviour:

| Field | Meaning |
|---|---|
| `expect_success` | positive case: the marker is the expected hand-off (e.g. `Signature verification PASSED!`) and the exit code is not required to be zero |
| `marker_by_target` | different expected UART per target (window/alloc messages) |
| `filename` | card filename override (or a callable) for wrong-name cases |
| `card_kind` | `file` (default), `none`, `dir`, or `unformatted` |
| `extra_files` | additional `(name, bytes)` files on the card |
| `preprovision` | `ok`, `tamper`, or `wrong-hash`: seed the NVS anti-phishing state |
| `sequence` | multi-boot steps sharing one flash image, persisted with `--save-state` |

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
`--sd-mode sdmmc|sdspi` exercises the other host path on S3. The case table is
validated before every run (and on demand with `--self-test`): duplicate names
or invalid field values fail immediately instead of after an emulator boot.

Every run writes `<out>/<case>.log` and `<out>/report.json`. The process exits
non-zero if any case fails, so it is CI-gated for both targets in
`.github/workflows/ci.yml` after the REPL check.

## Boundary

The matrix covers trust decisions *and* the post-verification parser and
anti-phishing paths on the emulator. The host parser suite
(`host_test/tests/test_esp_image.cpp`, `test_bundle_bounds.cpp`) also feeds
`esp_image_plan()` directly with malformed buffers, which is the cheap,
sanitizer-friendly way to exercise parser inputs that are awkward to wrap in a
signed bundle. A few arithmetic guards remain unreachable from any
shape-valid image — MMU/copy-table overflow (the 16-segment cap bounds it) and
`uint64` end-overflow inside a target window — and stay covered by inspection
rather than a test. Emulator cases remain the proof that every rejection branch
is reached with the real loader and fails closed.

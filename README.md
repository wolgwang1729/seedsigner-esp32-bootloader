# seedsigner-esp32-bootloader

Stateless secure bootloader for the SeedSigner ESP32 platform. Supports
**ESP32-P4** and **ESP32-S3** targets from a single unified codebase.

Boot chain:

1. **Secure Boot V2** — the 2nd-stage bootloader verifies the loader image
   against the eFuse-stored key digest on every boot.
2. **Loader** (`seedsigner_secure_loader.bin`) — mounts the SD card, reads
   `seedsigner_esp32p4.bin` or `seedsigner_esp32s3.bin`, verifies its
   secp256k1 multisig signature against `vendor_keys[]` (compiled in from
   `keys/<profile>/vendor_keys.c`), shows an anti-phishing proof, then loads
   and jumps to the MicroPython firmware from PSRAM.

Two independent key pairs protect this chain:

| Layer | Key | Purpose | Protects |
|---|---|---|---|
| 1 | RSA secure-boot signing key | bootloader image signing | loader image in flash |
| 2 | ECDSA secp256k1 payload key | payload bundle signing | SD-card firmware bundle |

Both private keys are gitignored and must be generated locally, never commit them.

## Demos

### ESP32-P4

[![ESP32-P4 Stateless Secure Boot Demo](https://img.youtube.com/vi/jkk55UFmpCI/maxresdefault.jpg)](https://www.youtube.com/watch?v=jkk55UFmpCI)

### ESP32-S3

[![ESP32-S3 Stateless Secure Boot Demo](https://img.youtube.com/vi/al7gvf-3Q34/maxresdefault.jpg)](https://www.youtube.com/watch?v=al7gvf-3Q34)

## Supported Targets

| Target | Board | PSRAM | Secure Boot | Status |
|---|---|---|---|---|
| **ESP32-P4** | Waveshare ESP32-P4 WiFi6 Touch LCD 4.3 | 32MB | V2 (RSA-3072) | Working |
| **ESP32-S3** | Waveshare ESP32-S3-Touch-LCD-3.5B (N8R8) / ESP32-S3-DEV-KIT-N8R8 | 8MB Octal | V2 (RSA-3072) | Working |

### ESP32-S3 SD Card Wiring

On ESP32-S3 modules with Octal PSRAM (`N8R8`), GPIOs 33–37 are reserved internally for the MSPI interface. The bootloader interfaces with an external MicroSD module (such as the standard HW-125 with level shifters or native SPI) over `SPI2_HOST` (SDSPI) with automatic SDMMC 1-bit fallback using the following pinout:

| ESP32-S3 Pin | Signal (SDSPI) | Signal (SDMMC) | MicroSD Module (HW-125) |
|---|---|---|---|
| **`GND`** (Pin 1) | `GND` | `GND` | **Pin 1 (`GND`)** |
| **`5V`** (Pin 2) | `VCC` (5V to LDO) | `VCC` | **Pin 2 (`VCC`)** |
| **`GPIO 12`** (Pin 5) | `CS` (Chip Select) | `D2` | **Pin 6 (`CS`)** |
| **`GPIO 11`** (Pin 6) | `SCK` (Clock) | `CLK` | **Pin 5 (`SCK`)** |
| **`GPIO 10`** (Pin 7) | `MOSI` (Host → Card) | `CMD` | **Pin 4 (`MOSI`)** |
| **`GPIO 9`** (Pin 8) | `MISO` (Card → Host) | `D0` | **Pin 3 (`MISO`)** |

![ESP32-S3 SD Card Circuit Diagram](assets/circuit_diagram_esp32s3.jpg)

## Prerequisites

- ESP-IDF v5.5 (`export.sh` sourced, or set `IDF_PATH`)
- Python deps for the payload tooling: `pip install ecdsa bech32`
- Docker (the MicroPython builder compiles inside its prebaked GHCR image)
- The pinned `seedsigner-micropython-builder` submodule (direct from
  <https://github.com/kdmukai/seedsigner-micropython-builder>, no fork) plus
  the stateless-boot overlay in `builder_overlay/` — see
  "Building the MicroPython firmware" below

## Layer 1: Secure-boot signing key (RSA)

```bash
# Both targets select Secure Boot V2 with the RSA-3072 scheme
# (CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME), so the key MUST be RSA-3072:
espsecure.py generate_signing_key --version 2 --scheme rsa3072 keys/local/secure_boot_signing_key.pem
```

> Modern esptool defaults `generate_signing_key` to ECDSA-P256. An ECDSA key
> makes the 2nd-stage bootloader reject every image with
> "RSA signing scheme selected but signature block generated for ECDSA scheme".

This key signs the bootloader and the loader image. Its digest is stored in the
eFuse and checked at every boot. `sdkconfig.defaults` already references it via
`CONFIG_SECURE_BOOT_SIGNING_KEY="keys/local/secure_boot_signing_key.pem"`.

> Dev note: this project uses virtual eFuses (`CONFIG_EFUSE_VIRTUAL=y`), so the
> key digest lives in the `efuse` flash partition, not burned silicon. Safe to
> iterate on real hardware.

## Layer 2: Vendor payload signing key (ECDSA secp256k1)

```bash
python3 tools/generate_vendor_key.py [--profile test|production]
```

This generates `keys/local/payload_signing_key.pem` (gitignored) and writes the matching
`vendor_keys[]` C file to `keys/<profile>/vendor_keys.c`. The loader verifies
the SD payload against this public key, so the two must match or the firmware
won't boot.

The key profile is a CMake cache variable that selects which keys file the
build compiles:

```bash
# test is the default profile (dev only)
idf.py build
# production keys (hold the private key offline!)
idf.py -DVENDOR_KEYS_PROFILE=production build
```

Pass `-D` to switch profiles — it rewrites `CMakeCache.txt` (a configure
dependency), so the change always takes effect. Do NOT rely on the
`VENDOR_KEYS_PROFILE` env var to switch: it is only read at configure time and
never retriggers a reconfigure, so it would silently keep the previously
configured profile. A divergent env var is called out as a build warning.

If you regenerate the key, `keys/<profile>/vendor_keys.c` is rewritten
automatically — just rebuild the loader. `tools/generate_signed_payload.py`
warns if the payload signing key doesn't match the compiled keys file.

## Building the MicroPython firmware (SD payload)

The builder is consumed **directly from upstream**
(<https://github.com/kdmukai/seedsigner-micropython-builder>) as the pinned
`seedsigner-micropython-builder` submodule of this repo — no fork. Everything
the stateless bootloader needs that upstream doesn't have (entry shims,
board configs, headless display guards, the `0002` MicroPython patch) lives
in `builder_overlay/`. `scripts/build_payload.sh` applies the overlay for the
duration of the Docker build and restores the sources on exit, including
failed builds. It requires a clean builder checkout and `flock` (util-linux).
CI does exactly this (`.github/workflows/ci.yml`, build-and-test job).

```bash
# 1. Init the builder submodule + its own submodules (selective, per upstream)
git submodule update --init seedsigner-micropython-builder
cd seedsigner-micropython-builder
git submodule update --init --recursive deps/micropython/upstream \
    deps/seedsigner-lvgl-screens deps/cUR deps/esp-secp256k1 \
    ports/esp32/board_common
git submodule update --init deps/seedsigner deps/embit
cd ..

# 2. Build one target from the bootloader repository root:
# ESP32-P4 (PRE_REV3 for rev1.3 silicon)
bash scripts/build_payload.sh esp32p4

# ESP32-S3 (no variants):
bash scripts/build_payload.sh esp32s3
```

The raw firmware lands at
`seedsigner-micropython-builder/build/<BOARD>/micropython.bin` (P4 with the
variant: `build/<BOARD>-PRE_REV3/micropython.bin`).

### ESP32-P4-Pico-M: SSD1306 and six buttons

After the builder setup above, initialize the optional runner pinned to
[PR #25](https://github.com/aphrodoe/seedsigner-constrained-ui-runner/pull/25).
Only its committed Python sources are staged. Local edits to the runner do
not enter a signed build. Use the same ESP-IDF v5.5 environment and signing
key as the loader.

```bash
git submodule update --init seedsigner-constrained-ui-runner

# Build only (same PRE_REV3 output path as the standard P4 build):
bash scripts/build_payload.sh esp32p4 --ui constrained

# Or build, sign, upload to the inserted FAT32 card and reset:
./run.sh --target esp32p4 --ui constrained --port /dev/ttyACM0 deploy
```

`deploy` requires an already flashed compatible stateless loader. It replaces
`seedsigner_esp32p4.bin` locally and on the card. It never flashes the loader
or generates keys. For manual SD copying, add `--sign` to the build-only
command. Signing in these flows stops if the key does not match the selected
vendor profile (default `test`).

The frozen `main.py` starts SeedSigner without a filesystem `config.json`.
Connect the SSD1306 (128×64, 0x3C, header below the display) to 3V3, GND,
SDA GPIO7 and SCL GPIO8. The `P4_PICO` profile uses 100 kHz I²C, 180°
rotation and active-low switches to GND:

| Back | Left | Enter | Right | Up | Down |
|---|---|---|---|---|---|
| GPIO16 | GPIO6 | GPIO15 | GPIO14 | GPIO4 | GPIO5 |

Constrained deployment skips the serial monitor. The OLED and buttons handle
the application UI. UART remains available for transfer, diagnostics, the
loader's anti-phishing proof and the MicroPython REPL. This option only
affects the P4 payload; omitting `--ui` preserves the standard build.

Run `python3 -B host_test/test_pico_ui.py` to check startup with simulated hardware.

## Signing the payload bundle

```bash
# For ESP32-P4 (default):
python3 tools/generate_signed_payload.py <micropython.bin> seedsigner_esp32p4.bin

# For ESP32-S3:
python3 tools/generate_signed_payload.py --platform seedsigner_esp32s3 \
    <micropython.bin> seedsigner_esp32s3.bin
```

Copy the resulting `.bin` to the **root of a FAT32 SD card** and insert it
into the board — or push it directly over UART with no card ejection (see below).

## Pushing the payload without ejecting the SD card (RAM uploader)

Ported from `specter-bootloader`'s `sd_uploader` idea: a tiny RAM-only app is
loaded into SRAM via `esptool load_ram` and streams the file to the SD card
over the same USB-UART cable (atomic `.part` + double SHA-256 readback publish,
per-chunk CRC-32; never touches flash/eFuses, never formats).

```bash
# ESP32-P4:
./run.sh --target esp32p4 upload-sd seedsigner_esp32p4.bin

# ESP32-S3:
./run.sh --target esp32s3 upload-sd seedsigner_esp32s3.bin

# Options: --port /dev/ttyUSB0 --baud 2000000 --name custom.bin
#          --no-monitor (skip the serial monitor at the end)
```

This builds `uploader/` for the target, `load_ram`s
`uploader/build/<target>/seedsigner_sd_uploader.bin`, uploads, verifies, and
releases — then resets the board into the flashed loader and opens the serial
monitor so you watch it boot the new payload (same ending as `run.sh ...
all`). Re-running with an unchanged file skips the transfer (`SKIPPED`) and
goes straight to reset + monitor.
`tools/sd_upload.py` also works standalone (`status|list|verify|remove|
release`; every command loads the RAM image first in the same process).
See [`uploader/README.md`](uploader/README.md).

## Flashing

```bash
# ESP32-S3:
bash run.sh --target esp32s3

# ESP32-P4 (default target):
bash run.sh --target esp32p4
```

This builds the loader, flashes the bootloader, partition table, and loader
(secure-boot signed) to the board at 921600 baud, and opens the serial monitor.
Default port is `/dev/ttyACM0`; override with `ESPPORT=...`. Wait for the
anti-phishing words and the MicroPython REPL prompt (`>>>`).

To flash without rebuilding: `bash run.sh --target <target> flash`

`monitor` and `upload-sd` use the last flashed build for the target when
available. An explicit `--flash-size` selects that size's build instead.
Without a matching local build, the serial monitor runs without address
decoding (115200 baud by default; override with `IDF_MONITOR_BAUD`).

### Testing before anti-phishing setup

On a fresh development board, defer the initial flash fill while testing a
signed payload. This is useful on 32 MiB boards where setup takes several
minutes. Use test keys and test data only.

```bash
# Build, flash and monitor. Repeat payload tests with upload-sd as usual.
bash run.sh --target esp32p4 --defer-anti-phishing

# When ready, flash the normal loader and wait for the four proof words.
bash run.sh --target esp32p4
```

The test loader warns on each boot with an erased proof record and leaves
`nvs` and `random_fill` untouched. It still verifies existing proofs and
halts on malformed records. Flash capacity and payload signature checks
remain active. Resetting or uploading a new payload keeps the installed
loader. After normal setup, subsequent boots verify the same proof.

For separate `build` and `flash` commands, pass `--defer-anti-phishing` to
both. Test builds use a separate directory with a `-deferred` suffix.

### Flash capacity and anti-phishing coverage

`run.sh` defaults to `--flash-size auto`. It reads the attached chip's capacity
with `esptool.py flash_id` **before building and signing**. Supported sizes are
`8MB`, `16MB` and `32MB`. Specify a size for an offline build:

```bash
bash run.sh --target esp32p4 --flash-size 32MB build
bash run.sh --target esp32p4 --flash-size 32MB flash
```

`flash` and `all` always check the physical capacity, even with an explicit
size. `all` checks again after building in case the board changed.
Detection failure, unsupported sizes and mismatches in either direction
stop the operation. `flash` requires a successful matching `run.sh` build.
It checks the build's local checksums for stale or mixed files and preserves
the signed image header. `upload-sd` does not change the flash layout.

Each target and size has its own `build/loader-<target>-<size>/` directory,
including `loader.defaults`, `sdkconfig`, `partitions.csv` and the binaries.
These builds use the repository defaults, independently of the root `sdkconfig`
and CMake cache. Set `VENDOR_KEYS_PROFILE` before configuring a fresh directory
if using a non-default key profile. Direct `idf.py` builds still default to
the checked-in 8 MiB layout.

Fixed partitions keep their offsets. `random_fill` spans every byte after
the factory slot through the end of physical flash (P4: from `0x230000`;
S3: from `0x220000`). The loader checks the physical end at startup and
halts on a layout mismatch. The proof covers this tail, not reserved regions
or unused space *inside* the factory slot. On a 32 MiB P4 the tail is
29.8125 MiB; allow several minutes for first provisioning. Each boot hashes
the entire tail. Virtual eFuses remain for development only.

**Migrating a previously provisioned board:** Changing the size invalidates
the stored proof. The loader never accepts a mismatched hash automatically.
Only for an intentional resize on a trusted board, remove the SD card, flash
the matching new loader, then reset the old proof sector once. For the P4
layout in this repository:

```bash
esptool.py --chip esp32p4 --port /dev/ttyACM0 erase_region 0x21000 0x1000
```

The S3 proof sector is at `0x11000`. This destroys the old proof. Power off,
reinsert the signed SD card and boot with stable power. Provisioning overwrites
the entire expanded tail, including any data previously stored there, and
generates new words. Never reset the proof to silence an unexplained tamper alert.

## Emulator test — full boot chain, no hardware (`tools/emu/`)

`tools/emu/run_emu_ci.sh` builds a scratch copy of this repo (loader source
unmodified), signs `PAYLOAD_BIN`, writes it to a FAT32 SD-card image at
`/sdcard/seedsigner_<target>.bin` — the exact path the loader opens — merges a
flash image containing only bootloader + partition table + signed loader, and
boots it in [esp-emu](https://github.com/espressif/esp-emulator) **1.1.0+** with
`--sd card.img`. This exercises the real SDMMC/SDSPI mount → read → unmount
security path (no flash-resident stub). It then injects CR-terminated
MicroPython commands and checks the SD-mount / loader-signature / banner / REPL
markers. The repo itself is never modified.

```bash
# one-shot local run (esp-emu >= 1.1.0 on PATH; ESP-IDF export sourced;
# mtools + dosfstools installed for mkfs.vfat/mcopy)
PAYLOAD_BIN=build/<BOARD>/micropython.bin tools/emu/run_emu_ci.sh all s3

# ESP32-P4 uses the rev-1.3 route matching the physical boards (rev0 ROM ELF +
# rev1.3 virtual eFuse; pre-v3 MicroPython images do not execute on esp-emu's
# default rev-3.1 model):
P4_REV0_ROM=<...>/esp32p4_rev0_rom.elf \
PAYLOAD_BIN=build/<BOARD>/micropython.bin tools/emu/run_emu_ci.sh all p4
```

`build`, `run`, and `all` can be split across steps/containers via `SCRATCH`
(the merged image `SCRATCH/emu_<t>.bin`, card image `SCRATCH/card_<t>.img`, and
log `SCRATCH/emu_<t>.log` land there). `EMU_SD_MODE=auto` selects SDSPI on S3
(CS = GPIO 12, matching the loader's primary path) and native SDMMC on P4;
override with `EMU_SD_MODE=sdmmc|sdspi` to test the other path. CI runs the same
script in the `emulator-repl` job of
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) for both targets.

## Adversarial bundle matrix — fail-closed proof, no hardware

The happy-path emulator run above proves a good bundle boots. The matrix proves
the other half of the security claim: **every malformed or hostile bundle is
rejected before the jump**. `tools/emu/tamper_matrix.py` writes one crafted file
at a time to a real FAT32 card image, boots the unmodified loader with
`--sd`, and asserts both the expected UART halt message and the absence of the
payload hand-off (`Ready to boot payload`, MicroPython).

```bash
# artifacts from: PAYLOAD_BIN=... tools/emu/run_emu_ci.sh build s3
tools/emu/tamper_matrix.py --target s3 \
    --flash  $SCRATCH/emu_s3.bin \
    --bundle $SCRATCH/bundle_s3.bin \
    --repo   $SCRATCH --out $SCRATCH/tamper

# P4 (rev-1.3 virtual-eFuse route; a fresh blob is generated per case)
tools/emu/tamper_matrix.py --target p4 --p4-rom esp32p4_rev0_rom.elf \
    --flash $SCRATCH/emu_p4.bin --bundle $SCRATCH/bundle_p4.bin \
    --repo $SCRATCH --out $SCRATCH/tamper
```

58 cases cover the pre-jump surface, the post-verification image parser, the
anti-phishing check, and a set of accepted-behaviour pins:

| Group | Cases |
|---|---|
| Storage | missing/empty/oversize/1-byte/16-byte/max-size file, raw ESP image, unformatted card, directory at the target path, wrong filename, hostile second file |
| Header | bad magic, struct-CRC/rev mismatch, `pl_size=0`, protocol-max size, version above max, out-of-bounds/truncated main payload, three invalid section names, renamed `sign` |
| Attributes | overrun, garbage after the terminator, platform missing / embedded NUL / too long |
| Policy | other-target bundle, `pl_ver=0` downgrade, v1-after-v2 acceptance (re-signed, not corrupted) |
| Crypto | payload byte flip, signature byte flip, empty/truncated/transplanted/wrong-key signature, mis-named signature section |
| Image | bad magic, bad segment count (0 and 17), bad segment length, out-of-bounds segment data, out-of-window/JMP-zone load addresses, parser reading into the signature section |
| Anti-phishing | `random_fill` byte flipped behind a correct digest, digest mismatch |
| Pins | trailing garbage/bundle ignored, signature `struct_rev` ignored, `pl_crc` not read, rollback still accepted |

Post-verification cases (`image-*`, `anti-phish-*`) run with the anti-phishing
NVS state pre-seeded, so the loader skips its multi-megabyte TRNG fill and the
real verification branch still executes. A case can also carry a multi-boot
`sequence` (shared flash with `--save-state`), a per-target marker, or a
different card shape. Each case leaves a UART log plus `report.json` in `--out`;
CI runs the matrix for both targets after the REPL gate. See
[`docs/tamper_matrix.md`](docs/tamper_matrix.md) for the case-to-branch map and
extension notes.

## Repository layout

See [`docs/code_structure.md`](docs/code_structure.md) for the module map and
boot-chain data flow. In short: `main/main.c` orchestrates; target-specific
modules in `main/targets/<chip>/` handle SD-card I/O (`storage_*.c`) and the
bare-metal MMU/copy/jump sequence (`jump_*.c`). `main/esp_image.c` parses the
ESP32 image into a load plan. Vendor keys are compiled in from
`keys/<profile>/`.

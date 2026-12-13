#!/usr/bin/env bash
# ==============================================================================
# run_emu_ci.sh — full stateless boot chain on esp-emu, down to a live
# MicroPython REPL, checked headlessly (CI variant of Phase_21's run_emu.sh).
#
# esp-emu 1.1.0+ models an SD card, so the loader runs *unmodified*: `build`
# signs PAYLOAD_BIN, drops it into a FAT32 card image as /sdcard/<platform>.bin,
# and merges only the bootloader + partition table + signed loader into the
# flash image. `run` boots with `--sd FILE`, injects CR-terminated MicroPython
# commands into the REPL, and `check_repl.py` fails the run unless every
# expected UART marker (SD mount/read, loader signature check, MicroPython
# banner, evaluated command output) is present in the log. The repo itself is
# never modified.
#
# Usage:
#   tools/emu/run_emu_ci.sh build s3|p4    # builds + signs + makes card image
#                                          # (idf.py, esptool, mtools, ecdsa/bech32)
#   tools/emu/run_emu_ci.sh assemble s3|p4 # merge + card image from pre-built
#                                          # artifacts (no idf.py build, no keys)
#   tools/emu/run_emu_ci.sh run   s3|p4    # boots the image with --sd (esp-emu
#                                          # on PATH) and checks the REPL
#   tools/emu/run_emu_ci.sh all   s3|p4    # build + run locally
#
# CI uses `assemble`: the build-and-test job already compiles the loader and
# signs the bundle, so the emulator job downloads those artifacts and only
# merges them + builds the SD image + writes the P4 eFuse blob. `build` is
# kept for standalone/local use where no pre-built artifacts exist.
#
# P4 uses the rev-1.3 route that matches the physical boards: production-
# defaults loader + `--rom` esp32p4_rev0_rom.elf + `--efuse` rev-1.3 blob.
# esp-emu's default P4 model is rev 3.1 / eco5, where pre-v3 images (the stock
# seedsigner-micropython-builder build) do not execute — see Phase 21 §4.6.
#
# Env:
#   REPO_ROOT    loader repo root (default: this script's ../..)
#   SCRATCH      scratch dir (default /tmp/emu_ci); `run` reads the artifacts
#                `build` wrote there, so the two must agree when split across
#                steps/containers
#   PAYLOAD_BIN  raw ESP image to sign & boot (required for build/all)
#   BOOTLOADER_BIN / PARTITION_BIN / LOADER_BIN / BUNDLE_BIN
#                pre-built artifacts to assemble (required for assemble;
#                BUNDLE_BIN is the already-signed bundle). Optional
#                SIGNING_KEY is copied into SCRATCH so tamper_matrix.py can
#                re-sign cases with the key the loader was built against.
#   P4_REV0_ROM  esp32p4_rev0_rom.elf (required for p4 run/all; build does not
#                need it)
#   EMU_TIMEOUT  esp-emu --timeout value (default 1500s; the full run includes
#                the anti-phishing flash fill, so it is much slower than the
#                old overlay that skipped it; --exit-on normally ends early)
#   EMU_CARD_SIZE_MB  size of the FAT32 SD-card image (default 64 MiB)
#   EMU_SD_MODE       auto (default: s3 -> SDSPI cs=12, p4 -> SDMMC slot),
#                     sdspi or sdmmc
#   EMU_SD_CS         SDSPI chip-select GPIO when sdspi mode is used (default 12)
#   EMU_INJECT / EMU_INJECT_TRIGGER / EMU_EXIT_ON  REPL probe overrides
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${REPO_ROOT:-$(cd "$SCRIPT_DIR/../.." && pwd)}"
SCRATCH="${SCRATCH:-/tmp/emu_ci}"
EMU_TIMEOUT="${EMU_TIMEOUT:-1500s}"
EMU_CARD_SIZE_MB="${EMU_CARD_SIZE_MB:-64}"
EMU_SD_MODE="${EMU_SD_MODE:-auto}"
EMU_SD_CS="${EMU_SD_CS:-12}"

# Injected REPL probe. The markers ('SYS esp32', 'CI-REPL 4') only appear after
# MicroPython *evaluates* the lines: the echoed input text does not contain
# them, so --exit-on cannot fire on an echo. The exit-on marker must come from
# the LAST line so the emulator does not exit before the earlier outputs are
# transmitted. Lines are CR-terminated because MicroPython's readline executes
# on '\r' (a terminal Enter sends '\n', which is swallowed — Phase 21 E6).
# The payload carries *literal* \r / \n escapes (esp-emu interprets them);
# ${VAR:-...} does NOT strip inline quotes, so defaults live in plain
# assignments that are expanded without any inline quoting.
EMU_INJECT_DEFAULT="import sys\r\nprint('SYS', sys.platform)\r\nprint('CI' + '-REPL', 2+2)\r\n"
EMU_INJECT="${EMU_INJECT:-$EMU_INJECT_DEFAULT}"
EMU_INJECT_TRIGGER_DEFAULT='>>> '
EMU_INJECT_TRIGGER="${EMU_INJECT_TRIGGER:-$EMU_INJECT_TRIGGER_DEFAULT}"
EMU_EXIT_ON_DEFAULT='CI-REPL 4'
EMU_EXIT_ON="${EMU_EXIT_ON:-$EMU_EXIT_ON_DEFAULT}"

log() { echo "[emu] $*"; }
die() { echo "[emu] ERROR: $*" >&2; exit 1; }

need_idf() {
    if ! command -v idf.py >/dev/null 2>&1; then
        # shellcheck disable=SC1091
        for candidate in \
            "${IDF_PATH:-__none__}/export.sh" \
            "$HOME/esp/esp-idf-v5.5/export.sh" \
            "$HOME/esp/esp-idf/export.sh"; do
            if [ -f "$candidate" ]; then
                . "$candidate" >/dev/null 2>&1 || true
                break
            fi
        done
    fi
    command -v idf.py >/dev/null 2>&1 || die "idf.py not found — source ESP-IDF export.sh first"
}

need_mtools() {
    command -v mkfs.vfat >/dev/null 2>&1 || die "mkfs.vfat not found — install dosfstools"
    command -v mcopy >/dev/null 2>&1 || die "mcopy not found — install mtools"
}

prep_scratch() {
    log "scratch copy: $REPO_ROOT -> $SCRATCH (repo itself untouched, loader unmodified)"
    rm -rf "$SCRATCH"; mkdir -p "$SCRATCH"
    local f
    for f in main components keys tools CMakeLists.txt partitions_esp32s3.csv \
             partitions_esp32p4.csv sdkconfig.defaults sdkconfig.defaults.esp32s3 \
             sdkconfig.defaults.esp32p4; do
    # keys/ (incl. keys/local/*.pem when present locally) is copied above
        if [ -e "$REPO_ROOT/$f" ]; then
            cp -r "$REPO_ROOT/$f" "$SCRATCH/"
        fi
    done
}

ensure_keys() {
    # A fresh CI checkout has neither key (both are gitignored). Generate a
    # matching pair the loader build and the payload signing both use.
    if [ ! -f "$SCRATCH/keys/local/payload_signing_key.pem" ]; then
        log "generating ephemeral payload signing key + keys/test/vendor_keys.c"
        ( cd "$SCRATCH" && python3 tools/generate_vendor_key.py --profile test -f )
    fi
    if [ ! -f "$SCRATCH/keys/local/secure_boot_signing_key.pem" ]; then
        # esptool's default is ECDSA-P256 (version 1); this repo selects
        # CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME, so the key MUST be RSA-3072
        # (--version 2) or the 2nd-stage bootloader rejects the app with
        # "RSA signing scheme selected but signature block generated for
        # ECDSA scheme" (S3 + P4 alike).
        log "generating ephemeral RSA-3072 secure boot signing key"
        mkdir -p "$SCRATCH/keys/local"
        espsecure.py generate_signing_key --version 2 "$SCRATCH/keys/local/secure_boot_signing_key.pem"
    fi
}

# Copy the signed bundle into SCRATCH, build the FAT32 card image with it at
# /<platform>.bin, merge bootloader+partition+loader into the flash image,
# and (P4) write a fresh rev-1.3 eFuse blob. Shared by `build` (freshly
# compiled/signed artifacts) and `assemble` (artifacts from the CI build job).
assemble_artifacts() {
    local t="$1" idf="$2" platform="$3" bl="$4" pt="$5" ld="$6"
    local bootloader_bin="$7" partition_bin="$8" loader_bin="$9" bundle="${10}"

    mkdir -p "$SCRATCH/tools"
    cp "$SCRIPT_DIR/../generate_signed_payload.py" "$SCRATCH/tools/"
    if [ -n "${SIGNING_KEY:-}" ]; then
        [ -f "$SIGNING_KEY" ] || die "Missing SIGNING_KEY: $SIGNING_KEY"
        mkdir -p "$SCRATCH/keys/local"
        if [ "$(readlink -f "$SIGNING_KEY")" != \
             "$(readlink -f "$SCRATCH/keys/local/payload_signing_key.pem")" ]; then
            cp "$SIGNING_KEY" "$SCRATCH/keys/local/payload_signing_key.pem"
        fi
    fi

    local bundle_dest="$SCRATCH/bundle_$t.bin"
    if [ "$(readlink -f "$bundle")" != "$(readlink -f "$bundle_dest")" ]; then
        cp "$bundle" "$bundle_dest"
    fi

    # FAT32 card image with the bundle at /sdcard/<platform>.bin — the exact
    # path the loader opens. mkfs.vfat (not mformat) writes a valid total-sector
    # count in the BPB, which IDF's FATFS requires to mount the volume.
    local card="$SCRATCH/card_$t.img"
    log "preparing FAT32 SD card ($EMU_CARD_SIZE_MB MiB) with /$platform.bin ..."
    truncate -s "${EMU_CARD_SIZE_MB}M" "$card"
    mkfs.vfat -F 32 "$card" >/dev/null
    mcopy -i "$card" "$bundle_dest" "::$platform.bin"

    log "merging flash image (bootloader + partition table + signed loader) ..."
    python3 -m esptool --chip "$idf" merge_bin -o "$SCRATCH/emu_$t.bin" \
        --flash_mode keep --flash_freq keep --flash_size keep \
        "$bl" "$bootloader_bin" \
        "$pt" "$partition_bin" \
        "$ld" "$loader_bin"

    if [ "$t" = "p4" ]; then
        # Fresh rev-1.3 virtual-eFuse blob = clean first-burn (esp-emu saves
        # eFuse state back on exit, so never reuse a blob across runs).
        python3 "$SCRIPT_DIR/make-efuse.py" --chip esp32p4 --chip-rev 1.3 \
            -o "$SCRATCH/efuse_p4_rev1.3.bin"
    fi
    log "merged image + SD card ready: $SCRATCH/emu_$t.bin, $card"
}

assemble_target() {
    local t="$1" idf="$2" platform="$3" bl="$4" pt="$5" ld="$6"
    local var
    for var in BOOTLOADER_BIN PARTITION_BIN LOADER_BIN BUNDLE_BIN; do
        [ -n "${!var:-}" ] || die "Set $var=<pre-built artifact> for assemble"
        [ -f "${!var}" ] || die "Missing $var: ${!var}"
    done
    need_mtools
    python3 -m esptool version >/dev/null 2>&1 \
        || die "python3 -m esptool unavailable — pip install esptool"
    log "assembling emulator image from pre-built artifacts for $idf (no loader build) ..."
    assemble_artifacts "$t" "$idf" "$platform" "$bl" "$pt" "$ld" \
        "$BOOTLOADER_BIN" "$PARTITION_BIN" "$LOADER_BIN" "$BUNDLE_BIN"
}

build_target() {
    local t="$1" idf="$2" platform="$3" bl="$4" pt="$5" ld="$6"
    [ -n "${PAYLOAD_BIN:-}" ] || die "Set PAYLOAD_BIN=<raw ESP image>"
    [ -f "$PAYLOAD_BIN" ] || die "Missing PAYLOAD_BIN: $PAYLOAD_BIN"
    need_idf
    need_mtools
    prep_scratch
    # E8: call_start_cpu0-path payloads need the 32-byte image-header staging
    # (dropped in 354e0bf, restored upstream in 0361736).
    grep -q "last_page_start" "$SCRATCH/main/esp_image.c" \
        || die "loader source predates the E8 header-staging fix (upstream 0361736)"
    ensure_keys

    local B="$SCRATCH/build-$t"
    log "building unmodified loader for $idf (real SD-card mount/read path) ..."
    idf.py -C "$SCRATCH" -B "$B" -D IDF_TARGET="$idf" -D "SDKCONFIG=$B/sdkconfig" \
        -D "SDKCONFIG_DEFAULTS=$SCRATCH/sdkconfig.defaults;$SCRATCH/sdkconfig.defaults.$idf" \
        reconfigure
    idf.py -C "$SCRATCH" -B "$B" build

    local bundle="$SCRATCH/bundle_$t.bin"
    log "signing payload: $(basename "$PAYLOAD_BIN")"
    python3 "$SCRATCH/tools/generate_signed_payload.py" --platform "$platform" \
        --profile test --key "$SCRATCH/keys/local/payload_signing_key.pem" \
        "$PAYLOAD_BIN" "$bundle"

    SIGNING_KEY="$SCRATCH/keys/local/payload_signing_key.pem" assemble_artifacts "$t" "$idf" \
        "$platform" "$bl" "$pt" "$ld" \
        "$B/bootloader/bootloader.bin" "$B/partition_table/partition-table.bin" \
        "$B/seedsigner_secure_loader.bin" "$bundle"
}

run_target() {
    local t="$1" idf="$2" psram="$3"
    command -v esp-emu >/dev/null 2>&1 || die "esp-emu not found on PATH"
    local fw="$SCRATCH/emu_$t.bin"
    [ -f "$fw" ] || die "missing $fw — run 'build $t' first"
    local card="$SCRATCH/card_$t.img"
    [ -f "$card" ] || die "missing $card — run 'build $t' first"
    local logf="$SCRATCH/emu_$t.log"

    # auto: S3's primary path is SDSPI (CS=GPIO 12); P4 uses native 4-bit SDMMC.
    local sd_spec="$card"
    if [ "$EMU_SD_MODE" = "sdspi" ] || \
       { [ "$EMU_SD_MODE" = "auto" ] && [ "$t" = "s3" ]; }; then
        sd_spec+=",cs=$EMU_SD_CS"
    fi

    local -a args=(--chip "$idf" --firmware "$fw" --psram-size "$psram"
                   --timeout "$EMU_TIMEOUT" --sd "$sd_spec"
                   --inject "$EMU_INJECT" --inject-on "$EMU_INJECT_TRIGGER"
                   --exit-on "$EMU_EXIT_ON")
    if [ "$t" = "p4" ]; then
        [ -n "${P4_REV0_ROM:-}" ] || die "Set P4_REV0_ROM=<esp32p4_rev0_rom.elf> for the rev-1.3 route"
        [ -f "$P4_REV0_ROM" ] || die "Missing P4_REV0_ROM: $P4_REV0_ROM"
        [ -f "$SCRATCH/efuse_p4_rev1.3.bin" ] || die "missing eFuse blob — run 'build p4' first"
        args+=(--rom "$P4_REV0_ROM" --efuse "$SCRATCH/efuse_p4_rev1.3.bin")
    fi

    log "booting $fw with SD card '$sd_spec' (timeout $EMU_TIMEOUT, exit-on '$EMU_EXIT_ON') ..."
    local rc
    set +e
    esp-emu "${args[@]}" 2>&1 | tee "$logf"
    rc=${PIPESTATUS[0]}
    set -e
    log "esp-emu exit code: $rc (log: $logf)"

    # The SD markers prove the bundle really came from the emulated card (the
    # mount/read/unmount security path), not a flash-resident stub. The banner's
    # version text varies with build provenance: a fresh CI builder checkout
    # has no git tags, so it reads "MicroPython <hash> ..." rather than
    # "MicroPython v1.27.0-...". Match only the stable prefix.
    python3 "$SCRIPT_DIR/check_repl.py" "$logf" \
        "SD card mounted" \
        "bytes from /sdcard/" \
        "Signature verification PASSED!" \
        "MicroPython " \
        "$EMU_EXIT_ON" \
        "SYS esp32"
}

TARGET="${2:-}"
case "$TARGET" in
    s3|esp32s3) TARGET=s3; TARGET_IDF=esp32s3; PLATFORM=seedsigner_esp32s3
                BL=0x0; PT=0x10000; LD=0x20000; PSRAM=8M ;;
    p4|esp32p4) TARGET=p4; TARGET_IDF=esp32p4; PLATFORM=seedsigner_esp32p4
                BL=0x2000; PT=0x20000; LD=0x30000; PSRAM=32M ;;
    *) die "usage: $0 {build|assemble|run|all} {s3|p4}";;
esac

case "${1:-}" in
    build) build_target "$TARGET" "$TARGET_IDF" "$PLATFORM" "$BL" "$PT" "$LD" ;;
    assemble) assemble_target "$TARGET" "$TARGET_IDF" "$PLATFORM" "$BL" "$PT" "$LD" ;;
    run)   run_target "$TARGET" "$TARGET_IDF" "$PSRAM" ;;
    all)   build_target "$TARGET" "$TARGET_IDF" "$PLATFORM" "$BL" "$PT" "$LD"
           run_target "$TARGET" "$TARGET_IDF" "$PSRAM" ;;
    *) die "usage: $0 {build|assemble|run|all} {s3|p4}";;
esac

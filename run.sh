#!/usr/bin/env bash
# ==============================================================================
# Build & Flash Loader Script
# Target  : ESP32-S3 or ESP32-P4 Stateless Secure Loader
# Payload : Specter-signed firmware bundle read from the SD card
#           (/sdcard/seedsigner_esp32s3.bin or /sdcard/seedsigner_esp32p4.bin).
# ==============================================================================
set -euo pipefail

log_info()    { echo -e "\033[1;34m[INFO]\033[0m $*"; }
log_success() { echo -e "\033[1;32m[PASS]\033[0m $*"; }
log_warn()    { echo -e "\033[1;33m[WARN]\033[0m $*"; }
log_error()   { echo -e "\033[1;31m[FAIL]\033[0m $*" >&2; }
log_step()    { echo -e "\n\033[1;35m=== $* ===\033[0m"; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
BOOTLOADER_DIR="$SCRIPT_DIR"

# ------------------------------------------------------------------------------
# Target Selection
# ------------------------------------------------------------------------------
TARGET="${TARGET:-esp32p4}"
ACTION="all"
UI=""
FLASH_SIZE=auto
DEFER_AP=OFF
BUILD_SUFFIX=""
UPLOAD_FILE=""
UPLOAD_NAME=""
UPLOAD_BAUD="${UPLOAD_BAUD:-921600}"
NO_MONITOR=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --defer-anti-phishing)
            DEFER_AP=ON
            BUILD_SUFFIX="-deferred"
            shift
            ;;
        --ui)
            UI="${2:?Expected default or constrained}"
            shift 2
            ;;
        --flash-size)
            FLASH_SIZE="${2:?Expected auto, 8MB, 16MB or 32MB}"
            shift 2
            ;;
        --target|-t)
            TARGET="$2"
            shift 2
            ;;
        --port|-p)
            ESPPORT="$2"
            shift 2
            ;;
        --baud)
            UPLOAD_BAUD="$2"
            shift 2
            ;;
        --name)
            UPLOAD_NAME="$2"
            shift 2
            ;;
        --no-monitor)
            NO_MONITOR=1
            shift
            ;;
        esp32s3|esp32p4)
            TARGET="$1"
            shift
            ;;
        build|flash|monitor|all|build-uploader|upload-sd|deploy)
            ACTION="$1"
            shift
            # upload-sd consumes an optional file argument: ./run.sh upload-sd <file>
            if [[ "$ACTION" == "upload-sd" && $# -gt 0 && "$1" != -* ]]; then
                UPLOAD_FILE="$1"
                shift
            fi
            ;;
        *)
            echo "Usage: $0 --target esp32p4 --ui constrained [--port PORT] deploy"
            echo "Usage: $0 [--target esp32s3|esp32p4] [--flash-size auto|8MB|16MB|32MB] [--defer-anti-phishing] [--port PORT] [--no-monitor] [build|flash|monitor|all|build-uploader|upload-sd [FILE] [--name SD_NAME] [--baud BAUD]]"
            echo "  --defer-anti-phishing: test only, defer initial setup (build, flash, all)"
            echo ""
            echo "  upload-sd pushes a payload straight to the board's SD card over UART"
            echo "  (RAM-only uploader, no card ejection), then resets into the loader"
            echo "  and opens the monitor. --no-monitor skips the monitor. Example:"
            echo "    $0 --target esp32p4 upload-sd seedsigner_esp32p4.bin"
            exit 1
            ;;
    esac
done

case "$TARGET" in esp32p4|esp32s3) ;; *) log_error "Unsupported target: $TARGET"; exit 1;; esac
if [[ -n $UI && $ACTION != deploy ]]; then
    log_error "--ui requires deploy (payload only)."
    exit 2
fi
if [[ $ACTION == deploy && -n $UPLOAD_NAME ]]; then
    log_error "deploy uses the loader's fixed SD filename; --name is for upload-sd."
    exit 2
fi
case "$FLASH_SIZE" in auto|8MB|16MB|32MB) ;; *) log_error "Unsupported flash size: $FLASH_SIZE"; exit 1;; esac
if [[ "$DEFER_AP" == ON ]]; then
    case "$ACTION" in
        build|flash|all) ;;
        *) log_error "--defer-anti-phishing requires build, flash or all"; exit 1 ;;
    esac
    if [[ "${VENDOR_KEYS_PROFILE:-test}" != test ]]; then
        log_error "Deferred anti-phishing setup requires test keys"; exit 1
    fi
    log_warn "TEST ONLY: initial anti-phishing setup deferred until a normal loader is flashed."
fi

log_info "Selected target: \033[1;32m$TARGET\033[0m | Action: \033[1;32m$ACTION\033[0m"

# ------------------------------------------------------------------------------
# ESP-IDF environment
# ------------------------------------------------------------------------------
if ! command -v idf.py >/dev/null 2>&1; then
    log_info "idf.py not in PATH — sourcing ESP-IDF..."
    for candidate in \
        "${IDF_PATH:-__none__}/export.sh" \
        "$HOME/esp/esp-idf-v5.5/export.sh" \
        "$HOME/esp/esp-idf/export.sh"; do
        [ -f "$candidate" ] && { . "$candidate" >/dev/null 2>&1 || true; break; }
    done
fi
if ! command -v idf.py >/dev/null 2>&1; then
    log_error "idf.py not found. Source ESP-IDF export.sh first."
    exit 1
fi

PORT="${ESPPORT:-/dev/ttyACM0}"
BAUD="${ESPBAUD:-921600}"

# ------------------------------------------------------------------------------
# Step 0: Pre-flight safety — Virtual eFuse Check
# ------------------------------------------------------------------------------
log_step "Step 0: Pre-Flight Safety Verification (Virtual eFuse Protection)"
check_virtual_efuse() {
    local cfg="$1"
    local label="$2"
    if [ -f "$cfg" ]; then
        if grep -Fxq "CONFIG_EFUSE_VIRTUAL=y" "$cfg"; then
            log_info "  - $label ($cfg): CONFIG_EFUSE_VIRTUAL=y verified."
        else
            log_error "CRITICAL SAFETY VIOLATION: CONFIG_EFUSE_VIRTUAL=y NOT set in $cfg!"
            log_error "Flashing aborted to prevent potential physical eFuse modification."
            exit 1
        fi
    else
        log_error "Config file $cfg not found. Build the matching loader first."
        exit 1
    fi
}
check_virtual_efuse "$BOOTLOADER_DIR/sdkconfig.defaults" "Bootloader (defaults)"

detect_capacity() {
    local report detected
    report=$(esptool.py --chip "$TARGET" --port "$PORT" flash_id) || {
        log_error "Cannot detect flash on $PORT: $report"; exit 1
    }
    detected=$(sed -nE 's/^Detected flash size: ([0-9]+MB)[[:space:]]*$/\1/p' <<< "$report")
    case "$detected" in
        8MB|16MB|32MB) ;;
        *) log_error "Unsupported or missing flash capacity: $report"; exit 1 ;;
    esac
    if [[ "$FLASH_SIZE" != auto && "$FLASH_SIZE" != "$detected" ]]; then
        log_error "Requested $FLASH_SIZE but device has $detected. Full coverage required."
        exit 1
    fi
    FLASH_SIZE="$detected"
    log_info "Detected $FLASH_SIZE on $PORT"
}

if [[ "$ACTION" == all || "$ACTION" == flash || ( "$ACTION" == build && "$FLASH_SIZE" == auto ) ]]; then
    detect_capacity
fi
BUILD_DIR="$(realpath -m "$BOOTLOADER_DIR/build/loader-$TARGET-$FLASH_SIZE$BUILD_SUFFIX")"
LAST_FLASH="$BOOTLOADER_DIR/build/last-flashed-$TARGET"
monitor_loader() {
    local dir="$BUILD_DIR"
    if [[ "$FLASH_SIZE" == auto ]]; then
        dir="$BOOTLOADER_DIR/build"
        if [[ -d "$LAST_FLASH" ]]; then dir="$LAST_FLASH"; fi
    fi
    cd "$BOOTLOADER_DIR"
    if [[ -f "$dir/project_description.json" && -s "$dir/seedsigner_secure_loader.elf" ]] &&
        grep -Fxq "CONFIG_IDF_TARGET=\"$TARGET\"" "$dir/sdkconfig" 2>/dev/null; then
        idf.py -B "$(realpath "$dir")" -p "$PORT" monitor
    else
        log_warn "No matching loader build. Monitoring without address decoding."
        python3 -m esp_idf_monitor --target "$TARGET" --port "$PORT" \
            --baud "${IDF_MONITOR_BAUD:-${MONITORBAUD:-115200}}" --disable-address-decoding
    fi
}

# ------------------------------------------------------------------------------
# Step 1b: Build RAM-only SD uploader (no flash writes, load_ram image)
# ------------------------------------------------------------------------------
build_uploader() {
    local ub_dir="$BOOTLOADER_DIR/uploader/build/$TARGET"
    local ub_bin="$ub_dir/seedsigner_sd_uploader.bin"
    log_step "Build SD uploader (RAM-only) for $TARGET"
    mkdir -p "$ub_dir"
    # sdkconfig.defaults already pins APP_BUILD_TYPE_RAM + SDU baud default;
    # UPLOAD_BAUD override is applied via a generated defaults fragment so the
    # host (--baud) and device (CONFIG_SDU_UART_BAUD) always agree.
    # NOTE: all -D paths are absolute: -C makes relative paths resolve under
    # uploader/ and silently breaks kconfgen otherwise. The fragment lives
    # OUTSIDE the build dir because `idf.py set-target` wipes it.
    local baud_defaults="$BOOTLOADER_DIR/uploader/.baud-$TARGET.defaults"
    echo "CONFIG_SDU_UART_BAUD=$UPLOAD_BAUD" > "$baud_defaults"
    local need_target=1
    if [ -f "$ub_dir/sdkconfig" ]; then
        cur=$(grep '^CONFIG_IDF_TARGET=' "$ub_dir/sdkconfig" | cut -d'"' -f2 || true)
        [ "$cur" = "$TARGET" ] && need_target=0
        # Baud change without target change still needs a reconfigure.
        cur_baud=$(grep '^CONFIG_SDU_UART_BAUD=' "$ub_dir/sdkconfig" | cut -d= -f2 || true)
        if [ "$cur_baud" != "$UPLOAD_BAUD" ]; then
            log_info "Baud change ($cur_baud -> $UPLOAD_BAUD): forcing reconfigure."
            rm -f "$ub_dir/CMakeCache.txt"
        fi
    fi
    if [ "$need_target" = "1" ]; then
        idf.py -C "$BOOTLOADER_DIR/uploader" -B "$ub_dir" \
            -D "SDKCONFIG=$ub_dir/sdkconfig" \
            -D "SDKCONFIG_DEFAULTS=$BOOTLOADER_DIR/uploader/sdkconfig.defaults;$BOOTLOADER_DIR/uploader/sdkconfig.defaults.$TARGET;$baud_defaults" \
            set-target "$TARGET"
    fi
    idf.py -C "$BOOTLOADER_DIR/uploader" -B "$ub_dir" build
    if [ ! -f "$ub_bin" ] || [ ! -s "$ub_bin" ]; then
        log_error "Missing uploader artifact: $ub_bin"
        exit 1
    fi
    log_success "Uploader ready: $ub_bin (${UPLOAD_BAUD} baud)."
}

if [[ "$ACTION" == "build-uploader" ]]; then
    build_uploader
    exit 0
fi

# ------------------------------------------------------------------------------
# Step 1c: Push a file to the SD card over UART (no ejection)
# ------------------------------------------------------------------------------
if [[ $ACTION == deploy ]]; then
    log_step "Build and sign $TARGET payload (${UI:-default})"
    bash "$SCRIPT_DIR/scripts/build_payload.sh" "$TARGET" --ui "${UI:-default}" --sign
    UPLOAD_FILE="$BOOTLOADER_DIR/seedsigner_${TARGET}.bin"
fi
if [[ "$ACTION" == "upload-sd" || $ACTION == deploy ]]; then
    if [ -z "$UPLOAD_FILE" ]; then
        # Default to the conventional signed payload for the target.
        UPLOAD_FILE="$BOOTLOADER_DIR/seedsigner_${TARGET}.bin"
    fi
    if [ ! -f "$UPLOAD_FILE" ]; then
        log_error "File not found: $UPLOAD_FILE"
        log_error "Sign one first, e.g.: python3 tools/generate_signed_payload.py <micropython.bin> $UPLOAD_FILE"
        exit 1
    fi
    build_uploader
    log_step "Upload $(basename "$UPLOAD_FILE") to SD via $PORT @ ${UPLOAD_BAUD} baud"
    if [ ! -e "$PORT" ]; then
        log_error "Port $PORT not found. Connect the board or set ESPPORT/--port."
        exit 1
    fi
    UP_ARGS=(--chip "$TARGET" --port "$PORT" --baud "$UPLOAD_BAUD"
             --uploader-bin "$BOOTLOADER_DIR/uploader/build/$TARGET/seedsigner_sd_uploader.bin"
             upload "$UPLOAD_FILE")
    if [ -n "$UPLOAD_NAME" ]; then
        UP_ARGS+=(--name "$UPLOAD_NAME")
    fi
    rc=0
    python3 "$BOOTLOADER_DIR/tools/sd_upload.py" "${UP_ARGS[@]}" || rc=$?
    if [ $rc -ne 0 ]; then
        log_error "SD upload failed (exit $rc). The card was not modified."
        exit $rc
    fi
    log_success "SD upload complete."
    if [[ $ACTION == deploy && ( $UI == constrained || $NO_MONITOR == 1 ) ]]; then
        log_step "Reset into the flashed loader"
        esptool.py --chip "$TARGET" --port "$PORT" \
            --before default_reset --after hard_reset chip_id ||
            log_warn "Automatic reset failed. Press RESET to boot the new payload."
        exit 0
    fi
    if [ "$NO_MONITOR" = "1" ]; then
        log_info "Skipping monitor (--no-monitor). Reset the board to boot the new payload."
        exit 0
    fi
    # The board is still running the RAM uploader: reset it into the flashed
    # loader so it boots the new payload, then follow the boot in the monitor
    # (same ending as the `all` action). Reset via ROM (works from any state).
    log_step "Reset into loader and monitor $PORT (Ctrl-] to exit)"
    esptool.py --chip "$TARGET" --port "$PORT" \
        --before default_reset --after hard_reset chip_id > /dev/null 2>&1 || true
    monitor_loader
    exit 0
fi

# ------------------------------------------------------------------------------
# Step 1: Set Target & Build Loader
# ------------------------------------------------------------------------------
BOOTLOADER_BIN="$BUILD_DIR/bootloader/bootloader.bin"
PARTITION_BIN="$BUILD_DIR/partition_table/partition-table.bin"
LOADER_BIN="$BUILD_DIR/seedsigner_secure_loader.bin"
loader_checksums() {
    sha256sum "$BUILD_DIR/sdkconfig" "$BUILD_DIR/partitions.csv" \
        "$BOOTLOADER_BIN" "$PARTITION_BIN" "$LOADER_BIN"
}
check_config() {
    local cfg="$BUILD_DIR/sdkconfig" setting
    check_virtual_efuse "$cfg" "Loader"
    for setting in "IDF_TARGET=\"$TARGET\"" "ESPTOOLPY_FLASHSIZE=\"$FLASH_SIZE\"" \
            "PARTITION_TABLE_FILENAME=\"$BUILD_DIR/partitions.csv\"" \
            SECURE_BOOT_V2_ENABLED=y EFUSE_VIRTUAL_KEEP_IN_FLASH=y; do
        grep -Fxq "CONFIG_$setting" "$cfg" || { log_error "Missing $setting in $cfg"; exit 1; }
    done
}
if [[ "$ACTION" == "build" || "$ACTION" == "all" ]]; then
    log_step "Step 1: Build $TARGET for $FLASH_SIZE"
    cd "$BOOTLOADER_DIR"
    rm -f "$BUILD_DIR/loader.sha256"
    python3 tools/flash_layout.py "$TARGET" "$FLASH_SIZE" "$BUILD_DIR"
    idf.py -B "$BUILD_DIR" -D "IDF_TARGET=$TARGET" -D "SDKCONFIG=$BUILD_DIR/sdkconfig" \
        -D "SDKCONFIG_DEFAULTS=$BUILD_DIR/loader.defaults" -D "DEFER_ANTI_PHISHING=$DEFER_AP" build
    check_config
    loader_checksums > "$BUILD_DIR/loader.sha256.tmp"
    mv "$BUILD_DIR/loader.sha256.tmp" "$BUILD_DIR/loader.sha256"
    log_success "Bootloader build artifacts verified for $TARGET."
fi

# ------------------------------------------------------------------------------
# Step 2: Flash
# ------------------------------------------------------------------------------
if [[ "$ACTION" == "flash" || "$ACTION" == "all" ]]; then
    log_step "Step 2: Flash to $PORT at ${BAUD} baud"
    if [ ! -e "$PORT" ]; then
        log_error "Port $PORT not found. Connect the board or set ESPPORT."
        exit 1
    fi

    # The board on this port may have changed while the loader was building.
    if [[ "$ACTION" == all ]]; then detect_capacity; fi
    check_config
    if ! loader_checksums | cmp -s - "$BUILD_DIR/loader.sha256"; then
        log_error "Missing or changed loader artifacts or checksums. Rebuild before flashing."
        exit 1
    fi

    if [ "$TARGET" == "esp32s3" ]; then
        BL_OFFSET="0x0"
        PTABLE_OFFSET="0x10000"
        LOADER_OFFSET="0x20000"
        FLASH_FREQ="80m"
    else
        BL_OFFSET="0x2000"
        PTABLE_OFFSET="0x20000"
        LOADER_OFFSET="0x30000"
        FLASH_FREQ="40m"
    fi

    esptool.py --chip "$TARGET" --port "$PORT" --baud "$BAUD" \
        --before default_reset --after hard_reset write_flash \
        --flash_mode keep --flash_freq keep --flash_size keep \
        "$BL_OFFSET" "$BOOTLOADER_BIN" \
        "$PTABLE_OFFSET" "$PARTITION_BIN" \
        "$LOADER_OFFSET" "$LOADER_BIN"

    ln -sfn "$BUILD_DIR" "$LAST_FLASH"
    log_success "Flash complete for $TARGET."
    if [ "$TARGET" == "esp32s3" ]; then
        log_warn "Next: ./run.sh --target esp32s3 upload-sd seedsigner_esp32s3.bin  (no card ejection needed)"
    else
        log_warn "Next: ./run.sh --target esp32p4 upload-sd seedsigner_esp32p4.bin  (no card ejection needed)"
    fi
fi

# ------------------------------------------------------------------------------
# Step 3: Monitor
# ------------------------------------------------------------------------------
if [[ "$ACTION" == "monitor" || "$ACTION" == "all" ]]; then
    log_step "Step 3: Serial monitor"
    monitor_loader
fi

exit 0

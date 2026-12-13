#!/usr/bin/env bash
# Apply (or restore) the stateless-boot overlay onto the pinned upstream
# seedsigner-micropython-builder submodule (kdmukai direct, no fork).
#
# Layout mirrors the bootloader's own target split (common + per-target):
#   builder_overlay/common/    target-independent pieces, always applied:
#     new_files/               machine_wdt.c (WDT-disabled-board guard)
#     patches/0002-*.patch     MicroPython boardctrl/uart edits, applied by
#                              the builder after its 0001 patch
#     patches/display_manager-headless.patch
#                              boot headless when no LCD (both targets)
#     patches/bindings-xtensa-literals.patch
#                              S3 Xtensa literal-pool fix (no-op on P4)
#     patches/board_common-stateless.patch
#                              headless display/touch fallbacks (both targets)
#     patches/builder-makefile-gitdir-mount.patch
#                              mount parent .git at /workspace/.git in the
#                              docker build so nested-submodule gitdir
#                              pointers resolve (required when the builder
#                              is a submodule; no-op for standalone clones)
#   builder_overlay/esp32p4/   P4-only: shim, board configs, 32MiB partitions,
#                              sdkconfig append block
#   builder_overlay/esp32s3/   S3-only: shim (entry.S), board configs,
#                              16MiB partitions, full sdkconfig.board
#
# Usage:
#   scripts/apply_builder_overlay.sh [BUILDER_DIR] [TARGET] [--restore]
#     BUILDER_DIR  default: seedsigner-micropython-builder (submodule)
#     TARGET       all (default) | esp32p4 | esp32s3
#     --restore    return the builder tree to its pinned state (all targets)
#
# Applying is idempotent and fail-closed: a patch that neither applies
# cleanly nor is already applied aborts (upstream drift — regenerate it,
# see builder_overlay/README.md).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OVERLAY_DIR="$REPO_ROOT/builder_overlay"
BOARDS_DIR="deps/micropython/mods/new_files/ports/esp32/boards"
PORT_DIR="deps/micropython/mods/new_files/ports/esp32"

BUILDER_DIR="$REPO_ROOT/seedsigner-micropython-builder"
TARGET="all"
MODE="apply"
for arg in "$@"; do
    case "$arg" in
        --restore) MODE="--restore" ;;
        esp32p4|esp32s3|all) TARGET="$arg" ;;
        *) BUILDER_DIR="$arg" ;;
    esac
done

[ -e "$BUILDER_DIR/.git" ] || {
    echo "ERROR: builder submodule not initialized at $BUILDER_DIR" >&2
    echo "Run: git submodule update --init seedsigner-micropython-builder" >&2
    exit 1
}

apply_patch_idempotent() {
    # $1 = repo dir to apply in, $2 = patch file, $3 = label
    if git -C "$1" apply --reverse --check "$2" 2>/dev/null; then
        echo "  skip (already applied): $3"
    elif git -C "$1" apply --check "$2" 2>/dev/null; then
        git -C "$1" apply "$2"
        echo "  applied: $3"
    else
        echo "ERROR: patch does not apply and is not already applied: $3" >&2
        echo "Upstream builder drifted — regenerate the patch (see builder_overlay/README.md)." >&2
        exit 1
    fi
}

apply_common() {
    echo "[overlay] common pieces"
    rsync -a "$OVERLAY_DIR/common/new_files/" "$BUILDER_DIR/"
    cp "$OVERLAY_DIR/common/patches/0002-stateless-boot.patch" \
       "$BUILDER_DIR/deps/micropython/mods/patches/0002-stateless-boot.patch"
    apply_patch_idempotent "$BUILDER_DIR" \
        "$OVERLAY_DIR/common/patches/display_manager-headless.patch" \
        "display_manager headless guard"
    apply_patch_idempotent "$BUILDER_DIR" \
        "$OVERLAY_DIR/common/patches/bindings-xtensa-literals.patch" \
        "bindings Xtensa literals (S3)"
    apply_patch_idempotent "$BUILDER_DIR" \
        "$OVERLAY_DIR/common/patches/builder-makefile-gitdir-mount.patch" \
        "builder Makefile gitdir mount (submodule-in-docker)"
    if [ ! -e "$BUILDER_DIR/ports/esp32/board_common/.git" ]; then
        git -C "$BUILDER_DIR" submodule update --init ports/esp32/board_common
    fi
    apply_patch_idempotent "$BUILDER_DIR/ports/esp32/board_common" \
        "$OVERLAY_DIR/common/patches/board_common-stateless.patch" \
        "board_common stateless headless"
}

apply_esp32p4() {
    echo "[overlay] esp32p4 pieces"
    rsync -a "$OVERLAY_DIR/esp32p4/new_files/" "$BUILDER_DIR/"
    local sdkconfig="$BUILDER_DIR/$BOARDS_DIR/WAVESHARE_ESP32_P4_WIFI6_TOUCH_LCD_43/sdkconfig.board"
    if grep -q "Phase 10 Hand-off configs" "$sdkconfig"; then
        echo "  skip (p4 sdkconfig already appended)"
    else
        printf '\n' >> "$sdkconfig"
        cat "$OVERLAY_DIR/esp32p4/sdkconfig.append" >> "$sdkconfig"
        echo "  appended p4 sdkconfig block"
    fi
}

apply_esp32s3() {
    echo "[overlay] esp32s3 pieces"
    rsync -a "$OVERLAY_DIR/esp32s3/new_files/" "$BUILDER_DIR/"
}

restore_all() {
    echo "[overlay] restoring builder at $BUILDER_DIR to its pin"
    git -C "$BUILDER_DIR" checkout -- .
    rm -rf "$BUILDER_DIR/$BOARDS_DIR/WAVESHARE_ESP32_P4_WIFI6_TOUCH_LCD_43/stateless_shim"
    rm -rf "$BUILDER_DIR/$BOARDS_DIR/WAVESHARE_ESP32_S3_TOUCH_LCD_35B/stateless_shim"
    rm -f  "$BUILDER_DIR/$PORT_DIR/machine_wdt.c"
    rm -f  "$BUILDER_DIR/deps/micropython/mods/patches/0002-stateless-boot.patch"
    if [ -e "$BUILDER_DIR/ports/esp32/board_common/.git" ]; then
        git -C "$BUILDER_DIR/ports/esp32/board_common" checkout -- .
    fi
    # If a build left the MicroPython submodule patched (dev-mode), clean it.
    if git -C "$BUILDER_DIR/deps/micropython/upstream" log --oneline -1 2>/dev/null \
       | grep -q "seedsigner-builder: applied patch"; then
        "$BUILDER_DIR/scripts/restore_micropython_clean.sh" "$BUILDER_DIR/deps"
    fi
    echo "[overlay] restored"
}

if [ "$MODE" = "--restore" ]; then
    restore_all
    exit 0
fi

echo "[overlay] applying (target=$TARGET) to builder at $BUILDER_DIR ($(git -C "$BUILDER_DIR" rev-parse --short HEAD))"
apply_common
case "$TARGET" in
    esp32p4) apply_esp32p4 ;;
    esp32s3) apply_esp32s3 ;;
    all)     apply_esp32p4; apply_esp32s3 ;;
esac

echo "[overlay] done. Build with:"
echo "  SS_APP_DIR=\$PWD/deps/seedsigner SS_EMBIT_DIR=\$PWD/deps/embit make -C $BUILDER_DIR docker-build-all BOARD=WAVESHARE_ESP32_P4_WIFI6_TOUCH_LCD_43 BOARD_VARIANT=PRE_REV3   # P4 (variant required: upstream defaults to rev3.x)"
echo "  SS_APP_DIR=\$PWD/deps/seedsigner SS_EMBIT_DIR=\$PWD/deps/embit make -C $BUILDER_DIR docker-build-all BOARD=WAVESHARE_ESP32_S3_TOUCH_LCD_35B                       # S3"

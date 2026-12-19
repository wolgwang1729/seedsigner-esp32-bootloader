#!/usr/bin/env bash
# Build the raw MicroPython payload with a temporary stateless-boot overlay.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
builder="$root/seedsigner-micropython-builder"
common="$builder/ports/esp32/board_common"
case "${1:-}" in
    esp32p4) board=WAVESHARE_ESP32_P4_WIFI6_TOUCH_LCD_43; variant=PRE_REV3 ;;
    esp32s3) board=WAVESHARE_ESP32_S3_TOUCH_LCD_35B; variant= ;;
    *) echo "Usage: bash scripts/build_payload.sh esp32p4|esp32s3" >&2; exit 2 ;;
esac

for repo in "$builder" "$common" "$builder/deps/micropython/upstream"; do
    if [[ ! -e "$repo/.git" ]]; then
        echo "Initialize the builder submodules first: missing $repo/.git" >&2
        exit 1
    fi
done
cd "$builder"
exec 9>"$(git rev-parse --absolute-git-dir)/overlay.lock"
flock -n 9 || { echo "Another payload build is running." >&2; exit 1; }
changes=$(git status --porcelain --ignore-submodules=none --untracked-files=normal)
if [[ -n "$changes" ]]; then
    echo "Builder has local changes. Save them before building:" >&2
    echo "$changes" >&2
    exit 1
fi

# Record just the overlay edits before make starts. A repository-wide checkout
# here could discard unrelated edits made while Docker was running.
tmp=$(mktemp -d)
record_overlay() (
    # Include new files in the reverse patch without touching the real index.
    # git apply will refuse to delete a file edited during the build.
    git -C "$common" diff --binary HEAD > "$tmp/common.patch"
    export GIT_INDEX_FILE="$tmp/index"
    git read-tree HEAD
    git add -A -- .
    git diff --cached --binary --ignore-submodules=all HEAD > "$tmp/builder.patch"
    touch "$tmp/ready"
)
restore() {
    local rc=$?
    trap - EXIT INT TERM HUP
    # A failed apply may already have copied files or patched one repository.
    if [[ ! -e "$tmp/ready" ]]; then record_overlay; fi
    echo "[overlay] restoring builder sources"
    for repo in builder common; do
        if [[ -s "$tmp/$repo.patch" ]]; then
            git -C "${!repo}" apply --reverse "$tmp/$repo.patch" || rc=1
        fi
    done
    rm -rf -- "$tmp"
    exit "$rc"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

bash "$root/scripts/apply_builder_overlay.sh" "$builder" "$1"
record_overlay
export SS_APP_DIR="${SS_APP_DIR:-$builder/deps/seedsigner}"
export SS_EMBIT_DIR="${SS_EMBIT_DIR:-$builder/deps/embit}"
make docker-build-all BOARD="$board" BOARD_VARIANT="$variant"

#!/usr/bin/env bash
# Called under build_payload.sh's lock and temporary overlay cleanup trap.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
runner=seedsigner-constrained-ui-runner
overlay="$root/builder_overlay/constrained_ui"
cd "$root/seedsigner-micropython-builder"
manifest="deps/micropython/mods/new_files/ports/esp32/boards/${1:?Missing board}/manifest.py"

# Stage only committed Python sources from the pinned runner, never its vendor tree.
pin=$(git -C "$root" rev-parse ":$runner")
if [[ ! -e "$root/$runner/.git" || $(git -C "$root/$runner" rev-parse HEAD) != "$pin" ]]; then
    echo "Initialize the pinned runner: git submodule update --init $runner" >&2
    exit 1
fi
echo "[overlay] P4 Pico OLED and GPIO buttons ($runner @ $pin)"
mkdir constrained_ui
git -C "$root/$runner" archive "$pin" 'src/*.py' mpy_launcher.py | tar -x -C constrained_ui
cp "$overlay/main.py" constrained_ui/
cat "$overlay/manifest.py" >> "$manifest"
git apply "$overlay/pico-startup.patch"

# Stateless-boot overlay for upstream seedsigner-micropython-builder

This branch consumes the builder **directly from `kdmukai/seedsigner-micropython-builder`**
(pinned submodule at `seedsigner-micropython-builder`, currently `33625b4`)
instead of the `wolgwang1729` fork. Everything the stateless bootloader needs
that upstream doesn't have lives here, applied by
`scripts/apply_builder_overlay.sh` (idempotent, fail-closed). Layout follows
the bootloader's own convention: `common/` pieces plus per-target
`esp32p4/` / `esp32s3/` pieces, selected with the script's TARGET argument
(`all` default, or one target — CI passes its matrix target).

For normal builds use `bash scripts/build_payload.sh esp32p4` or
`bash scripts/build_payload.sh esp32s3`. Both keep the generated binaries
and remove the overlay on exit. Direct use of `apply_builder_overlay.sh`
is for inspecting or developing the overlay and leaves it applied.
Its manual `--restore` option discards tracked edits in the builder and
`board_common`; save any local work first.

## Common (both targets)

| Path | What it is | Origin (former fork) |
|---|---|---|
| `common/new_files/…/ports/esp32/machine_wdt.c` | WDT-disabled-board guard | fork `56b9a86` |
| `common/patches/0002-stateless-boot.patch` | MicroPython `boardctrl_startup`: no NVS init, no VFS auto-create, hardcode 16 MiB flash; `uart.c`: de-static `uart_irq_handler`. Builder applies it **after** its `0001`. | fork edits to its `0001`, regenerated vs upstream `0001` |
| `common/patches/display_manager-headless.patch` | Boot headless when no LCD (`lvgl_disp == NULL`) | fork `02bdf7c` |
| `common/patches/bindings-xtensa-literals.patch` | `-mtext-section-literals` for `usermod_dm` (Xtensa l32r reach). Guarded by target regex inside the patch — no-op on P4. | fork s3-branch `7222c38` |
| `common/patches/board_common-stateless.patch` | Skip ST7701/GT911 init with no screen; NULL-panel LVGL guard; AXS15231B (S3) display/touch headless fallback. Rebases the fork's 3 `esp-board-common` commits onto pin `a0c231d`. | `wolgwang1729/esp-board-common` `5182161`, `151c6d8`, `6d3dd39` |
| `common/patches/builder-makefile-gitdir-mount.patch` | Mount the parent repo's `.git` at `/workspace/.git` in the builder's docker runs so the relative gitdir pointers of this repo + nested submodules (which live in `<parent>/.git/modules/…` when consumed as a submodule) resolve inside the container; without it `git` in the MicroPython submodule fails with "not a git repository" and the build aborts before compiling. No-op for a standalone clone. | new (submodule consumption) |

## ESP32-P4 (`esp32p4/`)

| Path | What it is | Origin |
|---|---|---|
| `…/boards/WAVESHARE_ESP32_P4_WIFI6_TOUCH_LCD_43/stateless_shim/` | P4 entry shim (`my_entry_point`, `--wrap` boot replay) | fork `e988eb1`, `bfc1178` |
| `…/mpconfigboard.cmake` / `.h` | Register shim component; `MP_TASK_COREID=0` | fork `e988eb1`. `chore(deps)` board_common pin is superseded by the patch above |
| `…/partitions-32MiB-waveshare.csv` | Factory at `0x140000` (matches loader flash layout) | fork `e988eb1` |
| `sdkconfig.append` | Phase-10 hand-off block appended to the P4 board sdkconfig | fork `e988eb1` |

## ESP32-S3 (`esp32s3/`)

| Path | What it is | Origin |
|---|---|---|
| `…/boards/WAVESHARE_ESP32_S3_TOUCH_LCD_35B/stateless_shim/` | Xtensa entry shim (`entry.S` + `stateless_shim.c`) | fork s3-branch `7222c38` |
| `…/mpconfigboard.cmake` / `.h` | Register shim component; `MP_TASK_COREID=0` | fork s3-branch `7222c38` |
| `…/sdkconfig.board` | Full replacement: stateless hand-off config (partition offset `0x10000`, single-core, no memtest/WDTs, SPIRAM malloc settings, LVGL TTF/BIDI for the 3.5B panel) | fork s3-branch `7222c38` |
| `…/partitions-16MiB-waveshare.csv` | Factory at `0x20000` | fork s3-branch `7222c38` |

Validated on both targets: P4 (2026-12-13, `BOARD_VARIANT=PRE_REV3` —
required, upstream defaults to rev3.x silicon) and S3 docker builds +
esp-emu full-chain PASS via `tools/emu/run_emu_ci.sh all <target>`.

## Bumping the builder pin

1. `git -C seedsigner-micropython-builder checkout <new-sha>`, commit the pin.
2. `scripts/apply_builder_overlay.sh --restore`, then re-apply. If a patch
   stops applying the script fails closed — regenerate it against the new
   pin (for `0002`: apply new `0001` to the MicroPython pin, re-edit
   `ports/esp32/main.c`/`uart.c`, diff — see the fork's `0001` edits in git
   history for the exact transformations; for `board_common`: rebase the
   three fork commits onto the new board_common pin and re-export).
3. Rebuild both targets and re-run the esp-emu gates before merging.

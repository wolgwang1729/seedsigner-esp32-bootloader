"""Run with python3 -m unittest tools.test_flash_layout (no device required)."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tools.flash_layout import ROOT, SIZES, generate


class FlashLayoutTests(unittest.TestCase):
    def test_build_flash_and_monitor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = root / "repo"
            alias = root / "linked"
            alias.symlink_to(repo, target_is_directory=True)
            for name in ("run.sh", "tools/flash_layout.py", "sdkconfig.defaults",
                         "sdkconfig.defaults.esp32p4", "partitions_esp32p4.csv"):
                (repo / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / name, repo / name)
            for name, body in {
                "idf.py": """
dir=$2
if [[ ${!#} == monitor ]]; then echo "$dir" > monitored; exit; fi
mkdir -p "$dir/bootloader" "$dir/partition_table"
cp "$dir/loader.defaults" "$dir/sdkconfig"
echo 'CONFIG_ESPTOOLPY_FLASHSIZE="32MB"' >> "$dir/sdkconfig"
sed -n 's/^CONFIG_PARTITION_TABLE_CUSTOM_FILENAME=/CONFIG_PARTITION_TABLE_FILENAME=/p' \
    "$dir/loader.defaults" >> "$dir/sdkconfig"
echo boot > "$dir/bootloader/bootloader.bin"
echo table > "$dir/partition_table/partition-table.bin"
echo loader > "$dir/seedsigner_secure_loader.bin"
echo symbols > "$dir/seedsigner_secure_loader.elf"
echo '{}' > "$dir/project_description.json"
""",
                "esptool.py": """
if [[ ${!#} == flash_id ]]; then
    echo "Detected flash size: $(head -1 probes)"
    sed -i '1d' probes
else
    echo "$*" >> writes
fi
""",
                "python3": """
if [[ $1 == -m && $2 == esp_idf_monitor ]]; then echo "$*" > monitored; exit; fi
exec "$PYTHON" "$@"
""",
            }.items():
                script = root / name
                script.write_text("#!/bin/bash\nset -eu\n" + body)
                script.chmod(0o755)

            def run(action, probes="", success=True, *, defer=False):
                (repo / "probes").write_text(probes)
                env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", PYTHON=sys.executable)
                result = subprocess.run(["bash", alias / "run.sh", "--target", "esp32p4",
                                         "--port", "/dev/null", action,
                                         *(["--defer-anti-phishing"] if defer else [])],
                                        cwd=repo, env=env,
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0 if success else 1, result.stderr)
                return result.stderr

            monitor = repo / "monitored"
            writes = repo / "writes"
            build = repo / "build/loader-esp32p4-32MB"
            run("monitor")
            self.assertIn("-m esp_idf_monitor", monitor.read_text())
            run("all", "32MB\n32MB\n", defer=True)
            self.assertEqual(monitor.read_text().strip(), f"{build}-deferred")
            writes.unlink()
            run("flash", "32MB\n", False)
            self.assertFalse(writes.exists())
            self.assertIn("Full coverage required", run("all", "32MB\n8MB\n", False))
            self.assertFalse(writes.exists())
            run("all", "32MB\n32MB\n")
            self.assertIn("write_flash --flash_mode keep --flash_freq keep --flash_size keep",
                          writes.read_text())
            monitor.unlink()
            run("monitor")
            self.assertEqual(monitor.read_text().strip(), str(build))
            run("flash", "32MB\n")
            self.assertEqual(len(writes.read_text().splitlines()), 2)
            writes.unlink()
            manifest = build / "loader.sha256"
            saved = manifest.read_text()
            manifest.write_text(saved.splitlines(keepends=True)[0])
            self.assertIn("checksums", run("flash", "32MB\n", False))
            manifest.write_text(saved)
            (build / "seedsigner_secure_loader.bin").write_text("changed")
            self.assertIn("checksums", run("flash", "32MB\n", False))
            (build / "sdkconfig").write_text("CONFIG_EFUSE_VIRTUAL=n\n")
            self.assertIn("SAFETY VIOLATION", run("flash", "32MB\n", False))
            self.assertFalse(writes.exists())

    def test_full_tail(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for target, start in (("esp32p4", 0x230000), ("esp32s3", 0x220000)):
                for size, capacity in SIZES.items():
                    with self.subTest(target=target, size=size):
                        generate(target, size, directory)
                        rows = (directory / "partitions.csv").read_text().splitlines()
                        fill = rows[-1].split(",")
                        self.assertEqual(fill[0], "random_fill")
                        self.assertEqual(int(fill[3], 0), start)
                        self.assertEqual(int(fill[4], 0) + start, capacity)
                        config = (directory / "loader.defaults").read_text()
                        self.assertIn(f"CONFIG_ESPTOOLPY_FLASHSIZE_{size}=y", config)
                        self.assertEqual(config.count("CONFIG_ESPTOOLPY_FLASHSIZE"), 1)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("run.sh", "tools/flash_layout.py", "sdkconfig.defaults",
                         "sdkconfig.defaults.esp32p4", "partitions_esp32p4.csv"):
                (root / name).parent.mkdir(exist_ok=True)
                shutil.copy(ROOT / name, root / name)
            for name, body in {
                "idf.py": 'echo "BUILD $*"; exit 42',
                "esptool.py": ('if [[ "$*" == *write_flash* ]]; then echo "$*" > writes; fi\n'
                               'echo "Detected flash size: $DETECTED"; exit "$STATUS"'),
            }.items():
                script = root / name
                script.write_text("#!/bin/bash\n" + body + "\n")
                script.chmod(0o755)

            def run(*args, detected="32MB", status="0"):
                env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}",
                           DETECTED=detected, STATUS=status)
                return subprocess.run(["bash", "run.sh", "--target", "esp32p4", *args],
                                      cwd=root, env=env, capture_output=True, text=True)

            auto = run("build")
            self.assertEqual(auto.returncode, 42)
            self.assertIn("loader-esp32p4-32MB", auto.stdout)
            self.assertIn("DEFER_ANTI_PHISHING=OFF", auto.stdout)
            deferred = run("build", "--defer-anti-phishing")
            self.assertIn("DEFER_ANTI_PHISHING=ON", deferred.stdout)
            self.assertIn("loader-esp32p4-32MB-deferred", deferred.stdout)
            self.assertEqual(run("upload-sd", "--defer-anti-phishing").returncode, 1)
            offline = run("--flash-size", "16MB", "build", status="1")
            self.assertEqual(offline.returncode, 42)
            self.assertIn("loader-esp32p4-16MB", offline.stdout)
            for size in ("4MB", "unknown", "64MB"):
                self.assertEqual(run("build", detected=size).returncode, 1)
            self.assertEqual(run("build", status="1").returncode, 1)
            for requested, actual in (("8MB", "32MB"), ("32MB", "8MB")):
                result = run("flash", "--flash-size", requested, detected=actual)
                self.assertEqual(result.returncode, 1)
                self.assertIn("Full coverage required", result.stderr)
            self.assertFalse((root / "writes").exists())

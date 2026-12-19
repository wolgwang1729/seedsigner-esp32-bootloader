"""Generate an ESP-IDF configuration and full-capacity partition table before signing."""

import argparse
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SIZES = {"8MB": 8 << 20, "16MB": 16 << 20, "32MB": 32 << 20}


def layout(target, size):
    # Keep the checked-in 8 MiB layouts authoritative for all fixed offsets.
    rows = []
    for line in (ROOT / f"partitions_{target}.csv").read_text().splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            rows.append([field.strip() for field in line.split(",")])
    factory, fill = rows[-2:]
    start = int(fill[3], 0)
    if (factory[0] != "factory" or fill[0] != "random_fill"
            or start != int(factory[3], 0) + int(factory[4], 0)
            or start % 4096 or start >= SIZES[size]):
        raise ValueError("Expected sector-aligned random_fill immediately after factory")
    fill[4] = hex(SIZES[size] - start)
    return "".join(",".join(row) + "\n" for row in rows)


def generate(target, size, directory):
    directory.mkdir(parents=True, exist_ok=True)
    table = directory / "partitions.csv"
    defaults = directory / "loader.defaults"
    config = (ROOT / "sdkconfig.defaults").read_text() + "\n"
    config += (ROOT / f"sdkconfig.defaults.{target}").read_text() + "\n"
    config = re.sub(r"^CONFIG_(?:ESPTOOLPY_FLASHSIZE|PARTITION_TABLE_CUSTOM_FILENAME).*?\n",
                    "", config, flags=re.MULTILINE)
    config += f'CONFIG_ESPTOOLPY_FLASHSIZE_{size}=y\n'
    config += f'CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="{table.resolve()}"\n'
    for path, contents in ((table, layout(target, size)), (defaults, config)):
        if not path.exists() or path.read_text() != contents:
            # Kconfig defaults do not override an existing sdkconfig.
            (directory / "sdkconfig").unlink(missing_ok=True)
            path.write_text(contents)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=("esp32p4", "esp32s3"))
    parser.add_argument("size", choices=SIZES)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    generate(args.target, args.size, args.directory)

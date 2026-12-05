#!/usr/bin/env python3
"""tamper_matrix.py - adversarial SD-bundle matrix for the stateless loader.

The emulator CI job (run_emu_ci.sh) proves the happy path: a correctly signed
bundle mounts from an emulated FAT32 card, verifies, and reaches MicroPython.
This tool proves the *other* half of the security claim: every malformed or
adversarial bundle is rejected before the jump, with the expected fail-closed
message on UART.

Each case writes one file to a fresh FAT32 card image, boots the real loader
(no source modifications, no flash-injection overlay) with esp-emu >= 1.1.0
`--sd`, and asserts that:

  * the expected halt/verification message appears, and
  * the loader never logs "Ready to boot payload" nor starts MicroPython.

Cases are generated from a valid signed bundle plus the test signing key:

  storage  missing file, empty file, oversize file, tiny file, raw image
  header   bad magic, bad struct CRC, zero payload size, out-of-bounds size
  policy   wrong platform (cross-target bundle), version 0 downgrade
  crypto   payload byte flip, signature byte flip, missing/truncated sig
  structure  truncated main payload, oversized signature section

Usage (artifacts from run_emu_ci.sh build <target>):

  tools/emu/tamper_matrix.py \
      --target s3 \
      --flash  $SCRATCH/emu_s3.bin \
      --bundle $SCRATCH/bundle_s3.bin \
      --repo   $SCRATCH \
      --out    $SCRATCH/tamper

P4 uses the virtual-eFuse rev-1.3 route, so pass --p4-rom (the rev0 ROM ELF)
and a fresh eFuse blob is generated per case:

  tools/emu/tamper_matrix.py --target p4 --p4-rom esp32p4_rev0_rom.elf ...

Exit code 0 only if every case behaves. Requires mkfs.vfat + mcopy (dosfstools,
mtools), python `ecdsa` + `bech32` for cross-signing cases, and esp-emu on PATH.
"""

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

BL_SECT_MAGIC = 0x54434553
BL_SECT_REV = 1
SECTION_SIZE = 256
# magic, struct_rev, name[16], pl_ver, pl_size, pl_crc, attrs[216], struct_crc
SECTION_FMT = "<II16sIII216sI"

PLATFORM_BY_TARGET = {
    "s3": "seedsigner_esp32s3",
    "p4": "seedsigner_esp32p4",
}
OTHER_PLATFORM = {
    "s3": "seedsigner_esp32p4",
    "p4": "seedsigner_esp32s3",
}
CHIP_BY_TARGET = {"s3": "esp32s3", "p4": "esp32p4"}
PSRAM_BY_TARGET = {"s3": "8M", "p4": "32M"}

# Markers that prove the loader got past verification and reached the
# point of no return. Their absence is part of every fail-closed assertion.
FORBIDDEN = ("Ready to boot payload", "MicroPython ", ">>> ")

# Markers that would mean the harness measured the wrong thing: a case is
# supposed to fail *before* the anti-phishing fill / image parse.
PASS_MARKER = "Signature verification PASSED!"


@dataclass
class Case:
    name: str
    marker: str
    description: str
    make: Callable[["Context"], Optional[bytes]]
    expect_success: bool = False


@dataclass
class Context:
    bundle: bytes
    main_hdr: tuple
    payload: bytes
    sig_off: int
    platform: str
    other_platform: str
    repo: Path
    key: Optional[Path]
    workdir: Path
    logdir: Path
    cache: dict = field(default_factory=dict)

    def repack_header(self, index: int, values: dict) -> bytes:
        """Rewrite one section header with a recomputed struct CRC."""
        off = 0 if index == 0 else self.sig_off
        hdr = bytearray(self.bundle[off:off + SECTION_SIZE])
        magic, rev, name, ver, size, crc, attrs, _ = struct.unpack(SECTION_FMT, hdr)
        fields = dict(magic=magic, rev=rev, name=name, ver=ver, size=size,
                      crc=crc, attrs=attrs)
        fields.update(values)
        struct.pack_into(SECTION_FMT, hdr, 0, fields["magic"], fields["rev"],
                         fields["name"], fields["ver"], fields["size"],
                         fields["crc"], fields["attrs"], 0)
        struct.pack_into("<I", hdr, SECTION_SIZE - 4,
                         zlib.crc32(bytes(hdr[:SECTION_SIZE - 4])) & 0xFFFFFFFF)
        return bytes(hdr)

    def replace_main_header(self, values: dict) -> bytes:
        return self.repack_header(0, values) + self.bundle[SECTION_SIZE:]

    def replace_sig_header(self, values: dict) -> bytes:
        hdr = bytearray(self.bundle[self.sig_off:self.sig_off + SECTION_SIZE])
        magic, rev, name, ver, size, crc, attrs, _ = struct.unpack(SECTION_FMT, hdr)
        fields = dict(magic=magic, rev=rev, name=name, ver=ver, size=size,
                      crc=crc, attrs=attrs)
        fields.update(values)
        struct.pack_into(SECTION_FMT, hdr, 0, fields["magic"], fields["rev"],
                         fields["name"], fields["ver"], fields["size"],
                         fields["crc"], fields["attrs"], 0)
        # The loader does not validate the signature header CRC, but write it
        # correctly so a failure is never blamed on a malformed CRC.
        struct.pack_into("<I", hdr, SECTION_SIZE - 4,
                         zlib.crc32(bytes(hdr[:SECTION_SIZE - 4])) & 0xFFFFFFFF)
        return self.bundle[:self.sig_off] + bytes(hdr) + self.bundle[self.sig_off + SECTION_SIZE:]

    def resign(self, payload: bytes, platform: str, version: int) -> bytes:
        """Produce a correctly signed bundle for policy cases."""
        cache_key = (platform, version)
        if cache_key in self.cache:
            return self.cache[cache_key]
        if not self.key or not (self.repo / "tools" / "generate_signed_payload.py").exists():
            raise RuntimeError("need --repo with tools/generate_signed_payload.py and --key")
        raw = self.workdir / f"resign_{platform}_{version}.raw"
        out = self.workdir / f"resign_{platform}_{version}.bin"
        raw.write_bytes(payload)
        cmd = [
            sys.executable, str(self.repo / "tools" / "generate_signed_payload.py"),
            str(raw), str(out), "--platform", platform, "--version", str(version),
            "--key", str(self.key), "--profile", "test",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"re-sign failed: {res.stdout}\n{res.stderr}")
        data = out.read_bytes()
        self.cache[cache_key] = data
        return data


def _flip(data: bytes, off: int) -> bytes:
    buf = bytearray(data)
    buf[off] ^= 0xFF
    return bytes(buf)


def build_cases() -> list:
    def missing(ctx):
        return None

    def empty(ctx):
        return b""

    def oversize(ctx):
        return b"\x00" * (8 * 1024 * 1024 + 1)

    def tiny(ctx):
        return b"\x00" * 16

    def one_byte(ctx):
        return b"\x00"

    def raw_image(ctx):
        return ctx.payload

    def bad_magic(ctx):
        return _flip(ctx.bundle, 0)

    def bad_struct_crc(ctx):
        return _flip(ctx.bundle, SECTION_SIZE - 4)

    def zero_pl_size(ctx):
        return ctx.replace_main_header(dict(size=0))

    def oob_pl_size(ctx):
        return ctx.replace_main_header(dict(size=len(ctx.bundle)))

    def truncated_main(ctx):
        pl_size = ctx.main_hdr[4]
        return ctx.bundle[:SECTION_SIZE + pl_size // 2]

    def platform_mismatch(ctx):
        return ctx.resign(ctx.payload, ctx.other_platform, 1)

    def version_zero(ctx):
        return ctx.resign(ctx.payload, ctx.platform, 0)

    def payload_flip(ctx):
        return _flip(ctx.bundle, SECTION_SIZE + ctx.main_hdr[4] - 1)

    def sig_missing(ctx):
        return ctx.bundle[:ctx.sig_off]

    def sig_magic(ctx):
        return _flip(ctx.bundle, ctx.sig_off)

    def sig_truncated(ctx):
        return ctx.bundle[:ctx.sig_off + SECTION_SIZE // 2]

    def sig_size_oob(ctx):
        return ctx.replace_sig_header(dict(size=len(ctx.bundle) * 2))

    def sig_flip(ctx):
        # First byte of the signature payload (the fingerprint half).
        return _flip(ctx.bundle, ctx.sig_off + SECTION_SIZE)

    return [
        Case("control-valid", PASS_MARKER,
             "baseline bundle must pass Layer 2 (harness positive control)",
             lambda ctx: ctx.bundle, expect_success=True),
        Case("storage-missing", "not found. Halting.",
             "no bundle at /sdcard/<platform>.bin", missing),
        Case("storage-empty", "Invalid firmware size: 0",
             "zero-byte bundle is rejected before allocation", empty),
        Case("storage-oversize", "Invalid firmware size",
             "bundle above MAX_FIRMWARE_SIZE (8 MiB) is rejected", oversize),
        Case("storage-1byte", "Bundle too small",
             "1-byte file cannot hold a 4-byte magic value", one_byte),
        Case("storage-tiny", "Bundle too small",
             "16-byte file is shorter than a section header", tiny),
        Case("storage-raw-image", "raw images are not accepted",
             "raw ESP image instead of a Specter bundle", raw_image),
        Case("hdr-magic", "No Specter section header",
             "corrupted main-section magic", bad_magic),
        Case("hdr-struct-crc", "Invalid Specter section header",
             "struct CRC mismatch in the main header", bad_struct_crc),
        Case("hdr-zero-size", "Invalid Specter section header",
             "main payload size 0 is invalid", zero_pl_size),
        Case("hdr-oob-size", "Payload size out of bounds",
             "declared main payload larger than the loaded file", oob_pl_size),
        Case("hdr-truncated-main", "Payload size out of bounds",
             "file truncated inside the main payload", truncated_main),
        Case("policy-platform", "Invalid platform attribute",
             "validly signed bundle for the other target", platform_mismatch),
        Case("policy-downgrade", "Firmware downgrade detected",
             "validly signed bundle with pl_ver=0", version_zero),
        Case("crypto-payload-flip", "Signature verification failed",
             "one payload byte flipped after signing", payload_flip),
        Case("crypto-sig-flip", "Signature verification failed",
             "one signature byte flipped", sig_flip),
        Case("struct-sig-missing", "Signature section out of bounds",
             "signature section removed entirely", sig_missing),
        Case("struct-sig-magic", "Signature section missing or invalid",
             "signature section magic corrupted", sig_magic),
        Case("struct-sig-truncated", "Signature section out of bounds",
             "signature header truncated mid-structure", sig_truncated),
        Case("struct-sig-size", "Signature section out of bounds",
             "signature payload size extends past the bundle", sig_size_oob),
    ]


def parse_bundle(data: bytes):
    if len(data) < SECTION_SIZE:
        raise SystemExit("baseline bundle is too small to contain a section header")
    fields = struct.unpack_from(SECTION_FMT, data, 0)
    magic, rev, name, ver, pl_size, pl_crc, attrs, struct_crc = fields
    if magic != BL_SECT_MAGIC or rev != BL_SECT_REV:
        raise SystemExit("baseline bundle does not start with a Specter main section")
    if SECTION_SIZE + pl_size > len(data):
        raise SystemExit("baseline bundle declares a main payload past EOF")
    sig_off = SECTION_SIZE + pl_size
    if sig_off + SECTION_SIZE > len(data):
        raise SystemExit("baseline bundle has no complete signature section")
    return fields, data[SECTION_SIZE:sig_off], sig_off


def make_card(mkfs: str, mcopy: str, path: Path, filename: str,
              data: Optional[bytes]) -> None:
    if path.exists():
        path.unlink()
    subprocess.run(["truncate", "-s", "64M", str(path)], check=True)
    subprocess.run([mkfs, "-F", "32", "-n", "TAMPER", str(path)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    if data is None:
        return
    staging = path.with_suffix(".payload")
    staging.write_bytes(data)
    subprocess.run([mcopy, "-o", "-i", str(path), str(staging), f"::{filename}"],
                   check=True)
    staging.unlink()


def tail(text: str, lines: int = 30) -> str:
    return "\n".join(text.splitlines()[-lines:])


def run_case(args, ctx, case, mkfs, mcopy) -> dict:
    card = ctx.workdir / f"card_{case.name}.img"
    log = ctx.logdir / f"{case.name}.log"
    data = case.make(ctx)
    make_card(mkfs, mcopy, card, args.filename, data)

    cmd = [
        args.esp_emu, "--chip", CHIP_BY_TARGET[args.target],
        "--firmware", str(args.flash), "--psram-size", PSRAM_BY_TARGET[args.target],
        "--timeout", args.timeout, "--sd", str(card) + args.sd_extra,
        "--exit-on", case.marker,
    ]
    if args.target == "p4":
        if not args.p4_rom:
            raise SystemExit("--p4-rom is required for --target p4")
        efuse = ctx.workdir / f"efuse_{case.name}.bin"
        subprocess.run([sys.executable, str(Path(__file__).with_name("make-efuse.py")),
                        "--chip", "esp32p4", "--chip-rev", "1.3", "-o", str(efuse)],
                       check=True, capture_output=True)
        cmd += ["--rom", str(args.p4_rom), "--efuse", str(efuse)]

    if args.verbose:
        print("  $ " + " ".join(shlex_quote(c) for c in cmd))
    try:
        res = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=args.hard_timeout)
        out = res.stdout + res.stderr
        rc = res.returncode
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or "") + (exc.stderr or "")
        if isinstance(out, bytes):
            out = out.decode(errors="replace")
        rc = "timeout"
    log.write_text(out)

    found = case.marker in out
    leaked = [m for m in FORBIDDEN if m in out]
    passed = found and not leaked and (case.expect_success or rc == 0)
    if case.expect_success:
        # A positive control exits at PASSED, before the jump, so the
        # forbidden-marker check is vacuous but still harmless.
        passed = found and not leaked
    return {
        "case": case.name,
        "description": case.description,
        "expected": case.marker,
        "found": found,
        "leaked": leaked,
        "exit": rc,
        "pass": passed,
        "log": str(log),
        "tail": tail(out, 12) if not passed else "",
    }


def shlex_quote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'" if not s or any(c in s for c in " \t") else s


def main() -> int:
    repo_default = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--target", choices=sorted(PLATFORM_BY_TARGET), default="s3")
    ap.add_argument("--flash", type=Path,
                    help="merged flash image from run_emu_ci.sh build")
    ap.add_argument("--bundle", type=Path,
                    help="valid signed bundle from run_emu_ci.sh build")
    ap.add_argument("--repo", type=Path, default=repo_default,
                    help="repository/scratch copy with tools + payload signing key")
    ap.add_argument("--key", type=Path,
                    help="payload signing key (default: <repo>/payload_signing_key.pem)")
    ap.add_argument("--out", type=Path, default=Path("/tmp/emu_tamper"))
    ap.add_argument("--esp-emu", default=shutil.which("esp-emu"))
    ap.add_argument("--timeout", default="180s",
                    help="esp-emu --timeout for a single case (default 180s)")
    ap.add_argument("--hard-timeout", type=float, default=600,
                    help="host-side subprocess timeout in seconds (default 600)")
    ap.add_argument("--p4-rom", type=Path,
                    help="esp32p4 rev0 ROM ELF (required for --target p4)")
    ap.add_argument("--sd-mode", choices=["auto", "sdspi", "sdmmc"], default="auto")
    ap.add_argument("--sd-cs", default="12", help="SDSPI chip-select GPIO (default 12)")
    ap.add_argument("--cases", default="",
                    help="comma-separated subset of case names (default: all)")
    ap.add_argument("--list", action="store_true", help="list cases and exit")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    cases = build_cases()
    if args.list:
        for case in cases:
            print(f"{case.name:24s} {case.marker:42s} {case.description}")
        return 0
    if args.cases:
        wanted = {c.strip() for c in args.cases.split(",") if c.strip()}
        unknown = wanted - {c.name for c in cases}
        if unknown:
            raise SystemExit(f"unknown case(s): {', '.join(sorted(unknown))}")
        cases = [c for c in cases if c.name in wanted]

    if not args.esp_emu:
        raise SystemExit("esp-emu not found on PATH (install >= 1.1.0)")
    if not args.flash or not args.bundle:
        raise SystemExit("--flash and --bundle are required (build them with run_emu_ci.sh build)")
    mkfs = shutil.which("mkfs.vfat")
    mcopy = shutil.which("mcopy")
    if not mkfs or not mcopy:
        raise SystemExit("mkfs.vfat/mcopy not found (install dosfstools + mtools)")
    for path in (args.flash, args.bundle):
        if not path.exists():
            raise SystemExit(f"missing {path}")

    bundle = args.bundle.read_bytes()
    fields, payload, sig_off = parse_bundle(bundle)
    key = args.key or (args.repo / "payload_signing_key.pem")
    if not key.exists():
        print(f"[warn] {key} not found; policy cases will be skipped", file=sys.stderr)
        key = None
    args.out.mkdir(parents=True, exist_ok=True)
    args.filename = f"{PLATFORM_BY_TARGET[args.target]}.bin"
    args.sd_extra = f",cs={args.sd_cs}" if (
        args.sd_mode == "sdspi" or
        (args.sd_mode == "auto" and args.target == "s3")) else ""

    with tempfile.TemporaryDirectory(prefix="tamper_", dir=str(args.out)) as tmp:
        ctx = Context(bundle=bundle, main_hdr=fields, payload=payload,
                      sig_off=sig_off, platform=PLATFORM_BY_TARGET[args.target],
                      other_platform=OTHER_PLATFORM[args.target], repo=args.repo,
                      key=key, workdir=Path(tmp), logdir=args.out)
        results = []
        skipped = []
        for case in cases:
            try:
                result = run_case(args, ctx, case, mkfs, mcopy)
            except RuntimeError as exc:
                print(f"[SKIP] {case.name}: {exc}", file=sys.stderr)
                skipped.append({"case": case.name, "reason": str(exc)})
                continue
            results.append(result)
            status = "PASS" if result["pass"] else "FAIL"
            print(f"[{status}] {case.name:24s} {case.description}")
            if not result["pass"]:
                print(f"       expected marker: {result['expected']!r}; "
                      f"found={result['found']} leaked={result['leaked']} "
                      f"exit={result['exit']}")
                if result["tail"]:
                    print("       " + result["tail"].replace("\n", "\n       "))

    report = {
        "target": args.target,
        "flash": str(args.flash),
        "bundle": str(args.bundle),
        "results": results,
        "skipped": skipped,
    }
    (args.out / "report.json").write_text(json.dumps(report, indent=2))
    failed = [r for r in results if not r["pass"]]
    print(f"\n{len(results) - len(failed)}/{len(results)} cases passed"
          + (f", {len(skipped)} skipped" if skipped else "")
          + f" (report: {args.out / 'report.json'})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

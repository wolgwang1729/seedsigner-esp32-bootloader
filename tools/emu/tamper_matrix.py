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

  storage    missing/empty/oversize/tiny, raw image, unformatted card,
             directory at the target path, wrong filename, second file
  header     magic, struct CRC/rev, size bounds, version, section name
  attributes overrun, garbage after terminator, platform missing/NUL/too long
  policy     wrong platform (cross-target bundle), version 0 downgrade,
             v1-after-v2 acceptance (anti-rollback is a Silicon Lockdown item)
  crypto     payload byte flip, signature byte flip, transplant, wrong key
  structure  truncated/empty/mis-named signature section, trailing data
  image      raw ESP image parser: magic, segment count/length/bounds,
             load-address windows and the S3 JMP zone (post-verification)
  anti-phish random_fill/NVS digest mismatch after pre-provisioning
  pins       accepted behaviour worth freezing: trailing bytes/bundles are
             ignored, signature-header struct_rev is not validated, pl_crc is
             not read, and v1 after v2 still boots (anti-rollback is Silicon Lockdown)

Post-verification cases (image-, anti-phish-) would otherwise pay the loader's
multi-megabyte TRNG fill. preprovision_flash() seeds the NVS digest over the
bytes already in the merged flash image, so the fill is skipped while the real
verification path still runs. A Case may also carry a multi-boot `sequence`
(persisted flash via --save-state), a per-target marker, a different card
filename, or a non-file card (directory/unformatted).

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
import hashlib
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

# Raw ESP image layout (see main/esp_image.c): 24-byte image header, then
# 8-byte segment headers (load_addr, data_len) each followed by its data.
IMAGE_HDR_SIZE = 24
# Offset of data_len inside a segment header.
SEG_LEN_OFF = IMAGE_HDR_SIZE + 4

# Anti-phishing state stored at offset 0 of the nvs partition:
#   u32 magic ("APOK") + sha256(random_fill partition)
AP_MAGIC = 0x41504F4B
PARTITION_MAGIC = 0x50AA          # ESP_PARTITION_MAGIC (bytes AA 50 on flash)
# Partition tables live at one of these offsets depending on the target's
# bootloader size (S3 uses 0x10000, P4 uses 0x20000; 0x8000 is the IDF default).
PART_TABLE_OFFSETS = (0x8000, 0x10000, 0x20000)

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
    # Nothing below changes the behaviour of cases that leave it at the default.
    filename: Optional[str] = None       # card filename override (storage-*)
    card_kind: str = "file"              # file | none | unformatted | dir
    extra_files: Optional[list] = None   # additional (name, bytes) on the card
    preprovision: Optional[str] = None   # ok | tamper | wrong-hash
    marker_by_target: Optional[dict] = None
    sequence: Optional[Callable] = None  # ctx -> [(bytes|None, marker), ...]

    def marker_for(self, target: str) -> str:
        if self.marker_by_target:
            return self.marker_by_target.get(target, self.marker)
        return self.marker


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

    def resign(self, payload: bytes, platform: str, version: int,
               key: Optional[Path] = None) -> bytes:
        """Produce a correctly signed bundle for policy/image cases."""
        cache_key = (platform, version, hashlib.sha256(payload).hexdigest()[:16],
                     str(key))
        if cache_key in self.cache:
            return self.cache[cache_key]
        if not (self.repo / "tools" / "generate_signed_payload.py").exists():
            raise RuntimeError("need --repo with tools/generate_signed_payload.py")
        signing_key = key or self.key
        if not signing_key:
            raise RuntimeError("need --key (or a repo keys/local/payload_signing_key.pem)")
        raw = self.workdir / f"resign_{cache_key[2]}_{platform}_{version}.raw"
        out = self.workdir / f"resign_{cache_key[2]}_{platform}_{version}.bin"
        raw.write_bytes(payload)
        cmd = [
            sys.executable, str(self.repo / "tools" / "generate_signed_payload.py"),
            str(raw), str(out), "--platform", platform, "--version", str(version),
            "--key", str(signing_key), "--profile", "test",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"re-sign failed: {res.stdout}\n{res.stderr}")
        data = out.read_bytes()
        self.cache[cache_key] = data
        return data

    # --- helpers for header, signature and raw-image cases -----------------

    def replace_main_attrs(self, attrs: bytes) -> bytes:
        """Rewrite the main header's attribute list (struct CRC recomputed)."""
        if len(attrs) > 216:
            raise RuntimeError("attribute list larger than the 216-byte field")
        return self.replace_main_header(dict(attrs=attrs + b"\x00" * (216 - len(attrs))))

    def split_bundle(self, data: bytes) -> int:
        """Return the signature-section offset of an arbitrary valid bundle."""
        _, _, sig_off = parse_bundle(data)
        return sig_off

    def other_key(self) -> Path:
        """A secp256k1 key that is structurally valid but not in vendor_keys."""
        from ecdsa import SECP256k1, SigningKey

        path = self.workdir / "not_a_vendor_key.pem"
        if not path.exists():
            path.write_bytes(SigningKey.generate(curve=SECP256k1).to_pem())
        return path

    def with_image(self, mutate: Callable[[bytearray], None]) -> bytes:
        """Mutate the raw ESP image, then re-sign it with the test key."""
        buf = bytearray(self.payload)
        mutate(buf)
        return self.resign(bytes(buf), self.platform, 1)

    def image_without_payload(self) -> bytes:
        """Header-only image with one segment: the parser then reads the
        signature section's first bytes as that segment's header."""
        def mutate(b):
            del b[IMAGE_HDR_SIZE:]
            b[1] = 1

        return self.with_image(mutate)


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

    def attr(key, value):
        if isinstance(value, str):
            value = value.encode("ascii")
        return bytes([key, len(value)]) + value

    # --- main-header fields and the attribute sub-parser -----------------
    def struct_rev(ctx):
        return ctx.replace_main_header(dict(rev=BL_SECT_REV + 1))

    def proto_max_size(ctx):
        return ctx.replace_main_header(dict(size=16 * 1024 * 1024 + 1))

    def ver_above_max(ctx):
        return ctx.replace_main_header(dict(ver=0xFFFFFFFF))

    def name_starts_digit(ctx):
        return ctx.replace_main_header(dict(name=b"1ain"))

    def name_embedded_nul(ctx):
        return ctx.replace_main_header(dict(name=b"ma\x00n"))

    def name_not_terminated(ctx):
        return ctx.replace_main_header(dict(name=b"mainmainmainmain"))

    def name_is_sign(ctx):
        return ctx.replace_main_header(dict(name=b"sign"))

    def attr_overrun(ctx):
        return ctx.replace_main_attrs(bytes([4, 0xFF]) + b"\x00" * 214)

    def attr_garbage_after_null(ctx):
        attrs = attr(4, ctx.platform) + b"\x00"
        return ctx.replace_main_attrs(attrs + b"\xAA" * (216 - len(attrs)))

    def attr_platform_missing(ctx):
        return ctx.replace_main_attrs(b"")

    def attr_platform_embedded_nul(ctx):
        return ctx.replace_main_attrs(attr(4, b"seedsigner\x00esp32p4"))

    def attr_platform_too_long(ctx):
        return ctx.replace_main_attrs(attr(4, ctx.platform + "X" * 15))

    # --- signature-section semantics -------------------------------------
    def sig_empty(ctx):
        return ctx.replace_sig_header(dict(size=0))

    def sig_name_boot(ctx):
        return ctx.replace_sig_header(dict(name=b"boot"))

    def sig_len_64(ctx):
        return ctx.replace_sig_header(dict(size=64))

    def sig_transplant(ctx):
        other = ctx.resign(ctx.payload + b"\x00", ctx.platform, 1)
        return ctx.bundle[:ctx.sig_off] + other[ctx.split_bundle(other):]

    def sig_wrong_key(ctx):
        return ctx.resign(ctx.payload, ctx.platform, 1, key=ctx.other_key())

    def sig_rev_ignored(ctx):
        return ctx.replace_sig_header(dict(rev=99))

    # --- storage layer ----------------------------------------------------
    def max_exact(ctx):
        return b"\x00" * (8 * 1024 * 1024)

    # --- ESP image parser (all need preprovision=ok to skip the fill) -----
    def image_bad_magic(ctx):
        return ctx.with_image(lambda b: b.__setitem__(0, 0x00))

    def image_zero_segments(ctx):
        return ctx.with_image(lambda b: b.__setitem__(1, 0))

    def image_many_segments(ctx):
        return ctx.with_image(lambda b: b.__setitem__(1, 17))

    def image_seg_bad_length(ctx):
        return ctx.with_image(
            lambda b: struct.pack_into("<I", b, SEG_LEN_OFF, 9 * 1024 * 1024))

    def image_seg_data_oob(ctx):
        # MAX_FIRMWARE_SIZE - 1 is guaranteed to pass the length guard and to
        # exceed any loadable bundle's remaining bytes.
        return ctx.with_image(
            lambda b: struct.pack_into("<I", b, SEG_LEN_OFF, 8 * 1024 * 1024 - 1))

    def image_seg_bad_window(ctx):
        return ctx.with_image(
            lambda b: struct.pack_into("<I", b, IMAGE_HDR_SIZE, 0x40000000))

    def image_seg_jmp_zone(ctx):
        return ctx.with_image(
            lambda b: struct.pack_into("<I", b, IMAGE_HDR_SIZE, 0x403A0000))

    def image_seg_jmp_collide(ctx):
        def mutate(b):
            # Keep the real data_len so the segment cursor stays aligned and the
            # second (window-checking) pass is actually reached.
            length = struct.unpack_from("<I", b, SEG_LEN_OFF)[0]
            if ctx.platform.endswith("p4"):
                # No P4 window starts near 0x403A0000, so that address is
                # already an out-of-window reject on that target.
                start = 0x403A0000
            else:
                # Start in IRAM below the JMP zone; the segment must still end
                # inside it. Clamp at the window base for large first segments.
                start = max(0x40370000, 0x403A0000 - length // 2)
            struct.pack_into("<I", b, IMAGE_HDR_SIZE, start)

        return ctx.with_image(mutate)

    # --- accepted-behaviour pins -----------------------------------------
    def trailing_garbage(ctx):
        return ctx.bundle + b"\xAA" * 1024

    def trailing_bundle(ctx):
        # Doubling the P4 bundle (~4.5 MiB) would exceed MAX_FIRMWARE_SIZE
        # (8 MiB) and trip the loader's size guard before verification ever
        # runs, so cap the appended second bundle at the limit. The loader
        # never reads past the first bundle's signature section either way;
        # on S3 the doubled bundle fits and is appended complete.
        return (ctx.bundle + ctx.bundle)[:8 * 1024 * 1024]

    def pl_crc_wrong(ctx):
        return ctx.replace_main_header(dict(crc=ctx.main_hdr[5] ^ 0xFFFFFFFF))

    def rollback_sequence(ctx):
        return [(ctx.resign(ctx.payload, ctx.platform, 2), PASS_MARKER),
                (ctx.resign(ctx.payload, ctx.platform, 1), PASS_MARKER)]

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

        # --- main-header fields / attribute parser ------------------------
        Case("hdr-struct-rev", "Invalid Specter section header",
             "main header struct_rev != 1", struct_rev),
        Case("hdr-proto-max-size", "Invalid Specter section header",
             "pl_size above the 16 MiB protocol maximum", proto_max_size),
        Case("hdr-ver-above-max", "Invalid Specter section header",
             "pl_ver above BL_VERSION_MAX", ver_above_max),
        Case("hdr-name-digits", "Invalid Specter section header",
             "section name starts with a digit", name_starts_digit),
        Case("hdr-name-embedded-nul", "Invalid Specter section header",
             "section name has non-zero bytes after a NUL", name_embedded_nul),
        Case("hdr-name-not-terminated", "Invalid Specter section header",
             "section name fills 16 bytes without a NUL", name_not_terminated),
        Case("hdr-name-sign", "Hash calculation failed",
             "main section renamed 'sign' -> not a payload section", name_is_sign),
        Case("attr-overrun", "Invalid Specter section header",
             "attribute size byte overruns the 216-byte list", attr_overrun),
        Case("attr-garbage-after-null", "Invalid Specter section header",
             "non-zero bytes after the attribute-list terminator",
             attr_garbage_after_null),
        Case("attr-platform-missing", "Invalid platform attribute",
             "no platform attribute in the list", attr_platform_missing),
        Case("attr-platform-embedded-nul", "Invalid platform attribute",
             "platform attribute contains an embedded NUL", attr_platform_embedded_nul),
        Case("attr-platform-too-long", "Invalid platform attribute",
             "platform attribute is 33 bytes (> BL_ATTR_STR_MAX-1)",
             attr_platform_too_long),

        # --- signature-section semantics ---------------------------------
        Case("struct-sig-empty", "Signature verification failed",
             "signature section declares a zero-length signature", sig_empty),
        Case("struct-sig-name-boot", "Signature section missing or invalid",
             "valid magic but section name is not 'sign'", sig_name_boot),
        Case("struct-sig-len-64", "Signature verification failed",
             "signature payload truncated to 64 bytes", sig_len_64),
        Case("struct-sig-transplant", "Signature verification failed",
             "signature section taken from a different valid bundle", sig_transplant),
        Case("struct-sig-wrong-key", "valid signature(s), need 1",
             "structurally perfect bundle signed by a non-vendor key", sig_wrong_key),

        # --- storage layer ----------------------------------------------
        Case("storage-unformatted", "Failed to mount SD card",
             "card image without a FAT superblock", missing,
             card_kind="unformatted"),
        Case("storage-dir", "Invalid firmware size: 0",
             "a directory at the target path reports size 0", missing,
             card_kind="dir"),
        Case("storage-wrong-name", "not found. Halting.",
             "bundle stored under a different filename",
             lambda ctx: ctx.bundle,
             filename=lambda ctx: "firmware.bin"),
        Case("storage-max-exact", "Bundle too small",
             "exactly MAX_FIRMWARE_SIZE bytes is accepted by the size guard and "
             "falls through to the next check",
             max_exact,
             marker_by_target={"s3": "PSRAM alloc failed",
                               "p4": "No Specter section header"}),
        Case("storage-second-file", PASS_MARKER,
             "a hostile extra file on the card is never opened",
             lambda ctx: ctx.bundle,
             extra_files=[("evil.bin", b"\xE9" + b"\x00" * 31)],
             expect_success=True),

        # --- ESP image parser (post-verification; fill pre-provisioned) ---
        Case("image-bad-magic", "Bad image magic",
             "signed image whose magic is not 0xE9", image_bad_magic,
             preprovision="ok"),
        Case("image-zero-segments", "Bad segment count",
             "signed image declaring zero segments", image_zero_segments,
             preprovision="ok"),
        Case("image-many-segments", "Bad segment count",
             "signed image declaring 17 segments (> MAX_SEGMENT_COUNT)",
             image_many_segments, preprovision="ok"),
        Case("image-seg-bad-length", "bad length",
             "segment data_len above MAX_FIRMWARE_SIZE", image_seg_bad_length,
             preprovision="ok"),
        Case("image-seg-data-oob", "data out of bounds",
             "segment data_len runs past the loaded bundle", image_seg_data_oob,
             preprovision="ok"),
        Case("image-seg-bad-window", "outside recognized",
             "segment load address outside every allowed window",
             image_seg_bad_window, preprovision="ok",
             marker_by_target={
                 "s3": "outside recognized S3 memory windows",
                 "p4": "outside recognized P4 memory windows"}),
        Case("image-seg-jmp-zone", "loader's JMP zone",
             "segment starts at the S3 JMP-zone base (out-of-window on P4)",
             image_seg_jmp_zone, preprovision="ok",
             marker_by_target={
                 "s3": "starts inside loader's JMP zone",
                 "p4": "outside recognized P4 memory windows"}),
        Case("image-seg-jmp-collide", "loader's JMP zone",
             "segment starts below and ends inside the S3 JMP zone",
             image_seg_jmp_collide, preprovision="ok",
             marker_by_target={
                 "s3": "collides with loader's JMP zone",
                 "p4": "outside recognized P4 memory windows"}),
        Case("image-parse-into-sig", "outside recognized",
             "one-segment header-only image: the parser reads the signature "
             "section's first bytes as the segment header",
             lambda ctx: ctx.image_without_payload(), preprovision="ok",
             marker_by_target={
                 "s3": "outside recognized S3 memory windows",
                 "p4": "outside recognized P4 memory windows"}),

        # --- anti-phishing verification (fill skipped via NVS seeding) ----
        Case("anti-phish-flash-tamper", "FLASH TAMPERED",
             "one random_fill byte changed after the NVS digest was stored",
             lambda ctx: ctx.bundle, preprovision="tamper"),
        Case("anti-phish-wrong-hash", "Anti-phishing verification failed",
             "NVS digest does not match the random_fill partition",
             lambda ctx: ctx.bundle, preprovision="wrong-hash"),

        # --- accepted-behaviour pins -------------------------------------
        Case("struct-trailing-garbage", PASS_MARKER,
             "trailing bytes after the signature section are ignored",
             trailing_garbage, expect_success=True),
        Case("struct-trailing-bundle", PASS_MARKER,
             "a second bundle appended after the first is ignored "
             "(capped at MAX_FIRMWARE_SIZE on P4)",
             trailing_bundle, expect_success=True),
        Case("struct-sig-rev-ignored", PASS_MARKER,
             "signature header struct_rev is not validated", sig_rev_ignored,
             expect_success=True),
        Case("hdr-pl-crc-wrong", "Signature verification failed",
             "pl_crc is not read, but the signature covers the header",
             pl_crc_wrong),
        Case("policy-rollback-accepted", PASS_MARKER,
             "v1 bundle still boots after v2 (anti-rollback lands in Silicon Lockdown)",
             lambda ctx: None, expect_success=True, sequence=rollback_sequence),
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


def make_card(mkfs: str, mcopy: str, mmd: Optional[str], path: Path,
              filename: str, data: Optional[bytes], kind: str = "file",
              extra_files: Optional[list] = None) -> None:
    if path.exists():
        path.unlink()
    subprocess.run(["truncate", "-s", "64M", str(path)], check=True)
    if kind != "unformatted":
        subprocess.run([mkfs, "-F", "32", "-n", "TAMPER", str(path)],
                       check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.STDOUT)
    if kind == "unformatted":
        return
    if kind == "dir":
        if not mmd:
            raise RuntimeError("mmd not found (install mtools)")
        subprocess.run([mmd, "-i", str(path), f"::{filename}"], check=True)
        return
    if data is not None:
        staging = path.with_suffix(".payload")
        staging.write_bytes(data)
        subprocess.run([mcopy, "-o", "-i", str(path), str(staging), f"::{filename}"],
                       check=True)
        staging.unlink()
    for extra_name, extra_data in (extra_files or []):
        staging = path.with_suffix(".extra")
        staging.write_bytes(extra_data)
        subprocess.run([mcopy, "-o", "-i", str(path), str(staging),
                        f"::{extra_name}"], check=True)
        staging.unlink()


def find_partitions(image: bytes) -> dict:
    """Parse the partition table out of a merged flash image."""
    for off in PART_TABLE_OFFSETS:
        if off + 32 > len(image):
            continue
        if struct.unpack_from("<H", image, off)[0] != PARTITION_MAGIC:
            continue
        parts = {}
        pos = off
        while pos + 32 <= len(image):
            magic, ptype, subtype, p_off, p_size = struct.unpack_from(
                "<HBBII", image, pos)
            if magic != PARTITION_MAGIC or ptype == 0xFF:
                break
            label = bytes(image[pos + 12:pos + 28]).split(b"\x00")[0].decode()
            parts[label] = (ptype, subtype, p_off, p_size)
            pos += 32
        if parts:
            return parts
    raise RuntimeError("no Espressif partition table found in the flash image")


def flash_slice(image: bytes, off: int, size: int) -> bytes:
    """Flash content of a region; esp-emu models erased flash as 0xFF."""
    chunk = bytes(image[off:off + size])
    return chunk + b"\xff" * (size - len(chunk))


def preprovision_flash(flash: Path, mode: str, out: Path) -> Path:
    """Seed the anti-phishing NVS state so the TRNG fill is skipped.

    The loader's first boot otherwise fills the whole random_fill partition
    from the TRNG and hashes it, which makes every post-verification case pay
    a multi-megabyte fill. Writing the digest over the bytes already in the
    flash image gives verify_anti_phishing_proof() the same workload it has on
    a provisioned device, without the fill.

    mode: ok -> correct digest, tamper -> correct digest then one byte flipped,
          wrong-hash -> a digest that matches nothing.
    """
    image = bytearray(flash.read_bytes())
    parts = find_partitions(bytes(image))
    if "nvs" not in parts or "random_fill" not in parts:
        raise RuntimeError(f"flash image lacks nvs/random_fill partitions: {sorted(parts)}")
    nvs_off = parts["nvs"][2]
    fill_off, fill_size = parts["random_fill"][2], parts["random_fill"][3]

    digest = hashlib.sha256(flash_slice(bytes(image), fill_off, fill_size)).digest()
    if mode == "wrong-hash":
        digest = hashlib.sha256(b"tamper-matrix").digest()

    need = nvs_off + 4 + 32
    if len(image) < need:
        image.extend(b"\xff" * (need - len(image)))
    struct.pack_into("<I", image, nvs_off, AP_MAGIC)
    image[nvs_off + 4:nvs_off + 36] = digest

    if mode == "tamper":
        pos = fill_off + 0x100
        if len(image) < pos + 1:
            image.extend(b"\xff" * (pos + 1 - len(image)))
        image[pos] ^= 0xFF

    out.write_bytes(image)
    return out


def tail(text: str, lines: int = 30) -> str:
    return "\n".join(text.splitlines()[-lines:])


def boot_emu(args, ctx, card: Path, marker: str, flash: Path,
             efuse: Optional[Path], save_state: bool = False) -> tuple:
    cmd = [
        args.esp_emu, "--chip", CHIP_BY_TARGET[args.target],
        "--firmware", str(flash), "--psram-size", PSRAM_BY_TARGET[args.target],
        "--timeout", args.timeout, "--sd", str(card) + args.sd_extra,
        "--exit-on", marker,
    ]
    if save_state:
        cmd.append("--save-state")
    if args.target == "p4":
        if not args.p4_rom:
            raise SystemExit("--p4-rom is required for --target p4")
        cmd += ["--rom", str(args.p4_rom), "--efuse", str(efuse)]

    if args.verbose:
        print("  $ " + " ".join(shlex_quote(c) for c in cmd))
    try:
        res = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=args.hard_timeout)
        return res.stdout + res.stderr, res.returncode
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or "") + (exc.stderr or "")
        if isinstance(out, bytes):
            out = out.decode(errors="replace")
        return out, "timeout"


def run_case(args, ctx, case, mkfs, mcopy, mmd) -> dict:
    log = ctx.logdir / f"{case.name}.log"
    marker = case.marker_for(args.target)

    flash = Path(args.flash)
    if case.preprovision:
        flash = preprovision_flash(Path(args.flash), case.preprovision,
                                   ctx.workdir / f"flash_{case.name}.bin")

    efuse = None
    if args.target == "p4":
        if not args.p4_rom:
            raise SystemExit("--p4-rom is required for --target p4")
        efuse = ctx.workdir / f"efuse_{case.name}.bin"
        subprocess.run([sys.executable, str(Path(__file__).with_name("make-efuse.py")),
                        "--chip", "esp32p4", "--chip-rev", "1.3", "-o", str(efuse)],
                       check=True, capture_output=True)

    if case.sequence:
        steps = case.sequence(ctx)
        expected = [step_marker for _, step_marker in steps]
        outputs, codes, missing = [], [], []
        # Each sequence owns a flash copy: --save-state writes NVS/flash back
        # to the file, so later boots see the earlier boot's provisioning.
        seq_flash = ctx.workdir / f"flash_seq_{case.name}.bin"
        seq_flash.write_bytes(flash.read_bytes())
        for idx, (data, step_marker) in enumerate(steps):
            card = ctx.workdir / f"card_{case.name}_{idx}.img"
            make_card(mkfs, mcopy, mmd, card, args.filename, data,
                      kind="none" if data is None else "file")
            # The same flash image (and P4 eFuse blob) spans every boot, as on
            # a real device that keeps its state across resets.
            out, rc = boot_emu(args, ctx, card, step_marker, seq_flash, efuse,
                               save_state=True)
            outputs.append(out)
            codes.append(rc)
            if step_marker not in out:
                missing.append({"step": idx, "expected": step_marker})
        out = "\n".join(outputs)
        found = not missing
        leaked = [m for m in FORBIDDEN if m in out]
        passed = found and not leaked and all(c == 0 for c in codes)
        log.write_text(out)
        return {
            "case": case.name,
            "description": case.description,
            "expected": expected,
            "found": found,
            "leaked": leaked,
            "exit": codes,
            "pass": passed,
            "log": str(log),
            "tail": tail(out, 16) if not passed else "",
        }

    card = ctx.workdir / f"card_{case.name}.img"
    filename = case.filename(ctx) if callable(case.filename) else case.filename
    data = case.make(ctx)
    make_card(mkfs, mcopy, mmd, card, filename or args.filename, data,
              kind=case.card_kind, extra_files=case.extra_files)

    out, rc = boot_emu(args, ctx, card, marker, flash, efuse)
    log.write_text(out)

    found = marker in out
    leaked = [m for m in FORBIDDEN if m in out]
    # A positive control exits at PASSED, before the jump, so its
    # forbidden-marker check is vacuous but still harmless.
    passed = found and not leaked and (case.expect_success or rc == 0)
    return {
        "case": case.name,
        "description": case.description,
        "expected": marker,
        "found": found,
        "leaked": leaked,
        "exit": rc,
        "pass": passed,
        "log": str(log),
        "tail": tail(out, 12) if not passed else "",
    }


def shlex_quote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'" if not s or any(c in s for c in " \t") else s


def self_test() -> list:
    """Validate the case table without booting anything.

    Guards the harness itself: duplicate names, empty markers, or a case that
    sets a field to a value the runner does not understand fail before any
    emulator time is spent.
    """
    errors = []
    cases = build_cases()
    names = [c.name for c in cases]
    dupes = {n for n in names if names.count(n) > 1}
    if dupes:
        errors.append(f"duplicate case names: {sorted(dupes)}")
    for case in cases:
        if not case.name or not case.name.replace("-", "").isalnum():
            errors.append(f"{case.name!r}: invalid case name")
        if not case.marker or not isinstance(case.marker, str):
            errors.append(f"{case.name}: empty marker")
        if case.card_kind not in {"file", "none", "dir", "unformatted"}:
            errors.append(f"{case.name}: invalid card_kind {case.card_kind!r}")
        if case.preprovision not in {None, "ok", "tamper", "wrong-hash"}:
            errors.append(f"{case.name}: invalid preprovision {case.preprovision!r}")
        if case.marker_by_target:
            bad = set(case.marker_by_target) - set(PLATFORM_BY_TARGET)
            if bad:
                errors.append(f"{case.name}: unknown target(s) in marker_by_target: {bad}")
            if any(not v for v in case.marker_by_target.values()):
                errors.append(f"{case.name}: empty per-target marker")
        if case.sequence is not None and not callable(case.sequence):
            errors.append(f"{case.name}: sequence must be callable")
        if case.filename is not None and not (
                isinstance(case.filename, str) or callable(case.filename)):
            errors.append(f"{case.name}: filename must be a string or callable")
    return errors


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
                    help="payload signing key (default: <repo>/keys/local/payload_signing_key.pem)")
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
    ap.add_argument("--self-test", action="store_true",
                    help="validate the case table without booting anything and exit")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    cases = build_cases()
    errors = self_test()
    if errors:
        for err in errors:
            print(f"[self-test] {err}", file=sys.stderr)
        return 2
    if args.self_test:
        print(f"self-test OK ({len(cases)} cases)")
        return 0
    if args.list:
        for case in cases:
            print(f"{case.name:26s} {case.marker_for(args.target):44s} "
                  f"{case.description}")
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
    mmd = shutil.which("mmd")
    if not mkfs or not mcopy:
        raise SystemExit("mkfs.vfat/mcopy not found (install dosfstools + mtools)")
    for path in (args.flash, args.bundle):
        if not path.exists():
            raise SystemExit(f"missing {path}")

    bundle = args.bundle.read_bytes()
    fields, payload, sig_off = parse_bundle(bundle)
    key = args.key or (args.repo / "keys" / "local" / "payload_signing_key.pem")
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
                result = run_case(args, ctx, case, mkfs, mcopy, mmd)
            except RuntimeError as exc:
                print(f"[SKIP] {case.name}: {exc}", file=sys.stderr)
                skipped.append({"case": case.name, "reason": str(exc)})
                continue
            results.append(result)
            status = "PASS" if result["pass"] else "FAIL"
            print(f"[{status}] {case.name:24s} {case.description}", flush=True)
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
          + f" (report: {args.out / 'report.json'})", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

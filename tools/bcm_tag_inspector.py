#!/usr/bin/env python3
"""Broadcom BCM63xx v6 256-byte `bcm_tag` inspector & CRC32 validator.

Implements Broadcom's non-inverted `cmsCrc_getCrc32` algorithm verified directly
against `libcms_util.so` on Broadcom SDK 4.12L08 (BCM6318):
  - Initializes CRC32 to 0xFFFFFFFF
  - Does NOT apply the final bitwise NOT (`^ 0xFFFFFFFF`)

Detects common firmware-packing mistakes:
  - Inverted standard `zlib.crc32()` checksums
  - Shifted `-8` byte `bcm_tag` offsets (6-byte `sign_2` instead of 14-byte)
  - Incorrect `0xB8000000` physical base instead of `0xBFC00000` logical base
  - Missing Linux kernel (`kernelLen == 0`)
"""

import argparse
from pathlib import Path
import struct
import sys
import zlib

TAG_LEN = 256
# Exact BCM63xx tag v6 offsets verified in verifyBroadcomFileTag (libcms_util.so)
FIELDS = [
    ('tagVersion',    0x00, 4),
    ('sign_1',        0x04, 20),
    ('sign_2',        0x18, 14),
    ('chipId',        0x26, 6),
    ('boardId',       0x2C, 16),
    ('bigEndian',     0x3C, 2),
    ('totalImageLen', 0x3E, 10),
    ('cfeAddress',    0x48, 12),
    ('cfeLen',        0x54, 10),
    ('rootfsAddress', 0x5E, 12),
    ('rootfsLen',     0x6A, 10),
    ('kernelAddress', 0x74, 12),
    ('kernelLen',     0x80, 10),
    ('imageSequence', 0x8A, 4),
    ('imageInfo',     0x8E, 74),
]

OFF_IMAGE_CRC = 0xD8
OFF_ROOTFS_CRC = 0xDC
OFF_KERNEL_CRC = 0xE0
OFF_TAG_CRC = 0xEC


def bcm_crc32(data):
    """Broadcom cmsCrc_getCrc32: standard CRC32 table without final XOR."""
    return (zlib.crc32(data) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def cstr(raw):
    return raw.split(b'\x00', 1)[0].decode('ascii', errors='replace')


def parse_uint(raw):
    s = cstr(raw).strip()
    return int(s) if s.isdigit() else 0


def parse_tag(tag):
    info = {name: cstr(tag[off:off + sz]) for name, off, sz in FIELDS}
    endian = '<I' if info['bigEndian'] == '0' else '>I'
    info['imageCrc'] = struct.unpack(endian, tag[OFF_IMAGE_CRC:OFF_IMAGE_CRC + 4])[0]
    info['rootfsCrc'] = struct.unpack(endian, tag[OFF_ROOTFS_CRC:OFF_ROOTFS_CRC + 4])[0]
    info['kernelCrc'] = struct.unpack(endian, tag[OFF_KERNEL_CRC:OFF_KERNEL_CRC + 4])[0]
    info['tagCrc'] = struct.unpack(endian, tag[OFF_TAG_CRC:OFF_TAG_CRC + 4])[0]
    info['_raw'] = {name: tag[off:off + sz] for name, off, sz in FIELDS}
    return info


def check_crc(label, stored, payload, errors):
    calc_bcm = bcm_crc32(payload)
    calc_std = zlib.crc32(payload) & 0xFFFFFFFF
    if stored == calc_bcm:
        print(f'  [OK]   {label:10s}: stored=0x{stored:08x} matches Broadcom CRC32')
    elif stored == calc_std:
        msg = f'{label}: stored=0x{stored:08x} uses INVERTED standard zlib.crc32 (expected Broadcom 0x{calc_bcm:08x})'
        print(f'  [FAIL] {msg}')
        errors.append(msg)
    else:
        msg = f'{label}: stored=0x{stored:08x} != Broadcom 0x{calc_bcm:08x} (std zlib=0x{calc_std:08x})'
        print(f'  [FAIL] {msg}')
        errors.append(msg)


def inspect_image(path, raw_tag=False):
    data = Path(path).read_bytes()
    if len(data) < TAG_LEN:
        print(f'[ERROR] File too small ({len(data)} bytes < {TAG_LEN})', file=sys.stderr)
        return 2

    tag = data[:TAG_LEN]
    info = parse_tag(tag)
    errors = []

    print(f'=== Broadcom bcm_tag Inspection: {path} ({len(data):,} bytes) ===')
    for name, off, sz in FIELDS:
        val = info[name]
        if name == 'imageInfo' and not val:
            continue
        print(f'  0x{off:02x} (+{sz:2d}B) {name:14s}: {val!r}')

    print('\n=== Structural & Offset Checks ===')
    # Detect -8 byte shifted sign_2 / chipId layout (e.g., 6-byte sign_2 puts chipId at 0x1E)
    shifted_chip = cstr(tag[0x1E:0x24]).strip()
    chip_hex_ok = bool(info['chipId']) and all(c in '0123456789abcdefABCDEF' for c in info['chipId'])
    if (not info['chipId'].strip() and shifted_chip) or (
        not chip_hex_ok
        and not info['sign_2'].lower().startswith('ver')
        and len(shifted_chip) == 4
        and all(c in '0123456789abcdefABCDEF' for c in shifted_chip)
    ):
        msg = f"Shifted bcm_tag offsets detected: expected 'ver. ...' at 0x18 / chipId at 0x26, found {info['sign_2']!r} at 0x18 and {shifted_chip!r} at 0x1E (-8 bytes)"
        print(f'  [FAIL] {msg}')
        errors.append(msg)
    elif info['chipId'] and not chip_hex_ok:
        msg = f"Invalid hex chipId {info['chipId']!r} at 0x26 (possible shifted struct offsets)"
        print(f'  [FAIL] {msg}')
        errors.append(msg)
    else:
        print(f"  [OK]   chipId at 0x26: {info['chipId']!r}")

    if info['bigEndian'] and info['bigEndian'] not in ('0', '1'):
        msg = f"Invalid bigEndian flag {info['bigEndian']!r} at 0x3C (expected '0' or '1')"
        print(f'  [FAIL] {msg}')
        errors.append(msg)

    total_len = parse_uint(info['_raw']['totalImageLen'])
    cfe_addr = parse_uint(info['_raw']['cfeAddress'])
    cfe_len = parse_uint(info['_raw']['cfeLen'])
    rootfs_addr = parse_uint(info['_raw']['rootfsAddress'])
    rootfs_len = parse_uint(info['_raw']['rootfsLen'])
    kernel_addr = parse_uint(info['_raw']['kernelAddress'])
    kernel_len = parse_uint(info['_raw']['kernelLen'])

    for label, addr in (('cfeAddress', cfe_addr), ('rootfsAddress', rootfs_addr), ('kernelAddress', kernel_addr)):
        if addr and 0xB8000000 <= addr < 0xB9000000:
            msg = f'{label}=0x{addr:08x} uses 0xB8000000 physical base instead of 0xBFC00000 logical base'
            print(f'  [FAIL] {msg}')
            errors.append(msg)
        elif addr:
            print(f'  [OK]   {label}=0x{addr:08x} (mapped=0x{(addr + 0xF8400000) & 0xFFFFFFFF:08x})')

    if rootfs_len > 0 and kernel_len == 0:
        msg = 'kernelLen is 0 while rootfsLen > 0 (missing Linux kernel / vmlinux.lzma partition)'
        print(f'  [FAIL] {msg}')
        errors.append(msg)

    if total_len == 0 and not raw_tag:
        msg = 'totalImageLen at 0x3E parsed as 0 (check struct offset alignment)'
        print(f'  [FAIL] {msg}')
        errors.append(msg)
    elif total_len > 0 and (cfe_len + rootfs_len + kernel_len) != total_len:
        msg = (
            f'Length mismatch: cfeLen({cfe_len:,}) + rootfsLen({rootfs_len:,}) + '
            f'kernelLen({kernel_len:,}) = {cfe_len + rootfs_len + kernel_len:,} != totalImageLen({total_len:,})'
        )
        print(f'  [FAIL] {msg}')
        errors.append(msg)

    print('\n=== CRC32 Verification (Broadcom cmsCrc_getCrc32) ===')
    check_crc('tagCrc', info['tagCrc'], tag[:OFF_TAG_CRC], errors)

    if not raw_tag:
        payload = data[TAG_LEN:]
        if total_len > len(payload):
            msg = f'totalImageLen ({total_len:,}) exceeds available payload ({len(payload):,})'
            print(f'  [FAIL] {msg}')
            errors.append(msg)
        elif total_len > 0:
            check_crc('imageCrc', info['imageCrc'], payload[:total_len], errors)

        r_start = cfe_len
        if rootfs_len > 0 and r_start + rootfs_len <= len(payload):
            check_crc('rootfsCrc', info['rootfsCrc'], payload[r_start:r_start + rootfs_len], errors)
        k_start = r_start + rootfs_len
        if kernel_len > 0 and k_start + kernel_len <= len(payload):
            check_crc('kernelCrc', info['kernelCrc'], payload[k_start:k_start + kernel_len], errors)

    print(f'\nResult: {"VALID" if not errors else f"INVALID ({len(errors)} error(s))"}')
    return 0 if not errors else 1


def main():
    p = argparse.ArgumentParser(description='Inspect and validate Broadcom BCM63xx v6 256-byte bcm_tag firmware headers.')
    p.add_argument('image', help='Path to firmware image or 256-byte raw tag file')
    p.add_argument('--raw-tag', action='store_true', help='Validate only the 256-byte header (skip payload CRCs)')
    args = p.parse_args()
    sys.exit(inspect_image(args.image, raw_tag=args.raw_tag))


if __name__ == '__main__':
    main()

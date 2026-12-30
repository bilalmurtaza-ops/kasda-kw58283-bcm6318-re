#!/usr/bin/env python3
"""Broadcom SquashFS 4.0 + SQLZMA457 (`shsq` / 0x71736873) inspector & unpacker.

Broadcom SDK 4.12L kernels use a proprietary SquashFS 4.0 header variant:
  - s_magic     = 0x71736873 (b'shsq') instead of standard b'hsqs'
  - compression = 1 (SQLZMA457, LZMA1 blocks starting with 0x5d + 8B LE size)

This tool patches the magic in memory only and uses PySquashfsImage + stdlib lzma
to inspect or extract images cleanly on Windows, macOS, and Linux — recording all
symlinks, device nodes (rdev), FIFOs, and Unix permissions in manifest.json.
"""

import argparse
import io
import json
import lzma
from pathlib import Path
import struct
import sys

try:
    from PySquashfsImage import SquashFsImage
except ImportError:
    print('[ERROR] PySquashfsImage is required. Install via: pip install PySquashfsImage', file=sys.stderr)
    sys.exit(2)


class BcmLzmaCompressor:
    name = 'bcm_sqlzma457'

    def uncompress(self, src, size, outsize):
        return lzma.decompress(src)


class BcmSquashFsImage(SquashFsImage):
    def _get_compressor(self, compression_id):
        return BcmLzmaCompressor()


def open_bcm_squashfs(path):
    raw = bytearray(Path(path).read_bytes())
    magic = bytes(raw[:4])
    if magic == b'shsq':
        raw[:4] = b'hsqs'
    elif magic != b'hsqs':
        raise ValueError(f'Unsupported SquashFS magic: {magic!r} (expected b"shsq" or b"hsqs")')
    return magic, raw, BcmSquashFsImage(io.BytesIO(raw))


def cmd_info(image_path):
    orig_magic, raw, img = open_bcm_squashfs(image_path)
    try:
        sb = img.sblk
        print(f'=== Broadcom SquashFS 4.0 Info: {image_path} ({len(raw):,} bytes) ===')
        print(f'  s_magic      : {orig_magic!r} (0x{struct.unpack("<I", orig_magic)[0]:08x})')
        print(f'  version      : {sb.s_major}.{sb.s_minor}')
        print(f'  inodes       : {sb.inodes}')
        print(f'  block_size   : {sb.block_size} (log={sb.block_log})')
        print(f'  compression  : {sb.compression}')
        print(f'  fragments    : {sb.fragments}')
        print(f'  flags        : 0x{sb.flags:x}')
        print(f'  no_ids       : {sb.no_ids}')
        print(f'  bytes_used   : {sb.bytes_used:,} (0x{sb.bytes_used:x})')

        counts = {}
        total_uncomp = 0
        for entry in img:
            cname = type(entry.inode).__name__
            counts[cname] = counts.get(cname, 0) + 1
            if entry.is_file:
                total_uncomp += entry.size

        print('\n=== Inode Breakdown ===')
        for k in sorted(counts):
            print(f'  {k:24s}: {counts[k]}')
        print(f'  {"Total walked":24s}: {sum(counts.values())}')
        print(f'  {"Uncompressed file data":24s}: {total_uncomp:,} bytes')

        # Spot-verify LZMA decompression on first readable regular file
        sample = next((e for e in img if e.is_file and e.size > 0), None)
        if sample is not None:
            blob = sample.read_bytes()
            assert len(blob) == sample.size, f'Size mismatch reading {sample.path}'
            print(f'\n[OK] Spot-check LZMA decompress passed on {sample.path} ({len(blob):,} bytes)')
    finally:
        img.close()


def _safe_target(out_root: Path, rel: str) -> Path:
    candidate = (out_root / rel).resolve()
    try:
        candidate.relative_to(out_root)
    except ValueError as exc:
        raise ValueError(f'Unsafe path traversal entry in SquashFS image: {rel!r}') from exc
    return candidate


def cmd_extract(image_path, out_dir):
    _, _, img = open_bcm_squashfs(image_path)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    out_root = out.resolve()
    manifest = {
        'directories': [],
        'files': [],
        'symlinks': [],
        'devices': [],
        'fifos': [],
    }
    try:
        for entry in img:
            rel = entry.path.lstrip('/')
            mode = oct(entry.inode.mode)
            uid = getattr(entry.inode, 'uid', None)
            gid = getattr(entry.inode, 'gid', None)
            if not rel:
                continue
            target = _safe_target(out_root, rel)
            cname = type(entry.inode).__name__

            if entry.is_dir:
                target.mkdir(parents=True, exist_ok=True)
                manifest['directories'].append({'path': entry.path, 'mode': mode, 'uid': uid, 'gid': gid})
            elif entry.is_symlink:
                manifest['symlinks'].append({'path': entry.path, 'target': entry.readlink(), 'mode': mode, 'uid': uid, 'gid': gid})
            elif cname in ('CharacterDeviceInode', 'BlockDeviceInode'):
                manifest['devices'].append({
                    'path': entry.path,
                    'type': 'char' if cname == 'CharacterDeviceInode' else 'block',
                    'mode': mode,
                    'uid': uid,
                    'gid': gid,
                    'rdev': getattr(entry.inode, 'rdev', None),
                })
            elif cname == 'FIFOInode':
                manifest['fifos'].append({'path': entry.path, 'mode': mode, 'uid': uid, 'gid': gid})
            elif entry.is_file:
                target.parent.mkdir(parents=True, exist_ok=True)
                data = entry.read_bytes()
                target.write_bytes(data)
                manifest['files'].append({'path': entry.path, 'size': len(data), 'mode': mode, 'uid': uid, 'gid': gid})

        manifest_path = out / 'manifest.json'
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding='utf-8')
        print(
            f"[OK] Extracted {len(manifest['files'])} files, {len(manifest['directories'])} dirs -> {out}\n"
            f"     Recorded {len(manifest['symlinks'])} symlinks, {len(manifest['devices'])} devices, "
            f"{len(manifest['fifos'])} FIFOs -> {manifest_path}"
        )
    finally:
        img.close()


def main():
    p = argparse.ArgumentParser(description='Inspect or extract Broadcom SquashFS 4.0 + SQLZMA457 (shsq) images.')
    p.add_argument('--info', metavar='IMAGE', help='Print superblock and inode counts for IMAGE')
    p.add_argument('--extract', nargs=2, metavar=('IMAGE', 'OUTDIR'), help='Extract regular files and write manifest.json')
    args = p.parse_args()

    if args.info:
        cmd_info(args.info)
    elif args.extract:
        cmd_extract(args.extract[0], args.extract[1])
    else:
        p.print_help()
        sys.exit(2)


if __name__ == '__main__':
    main()

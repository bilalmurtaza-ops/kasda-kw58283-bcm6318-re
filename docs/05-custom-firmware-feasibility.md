# 05 — Custom Firmware Flashing Feasibility & The 7 Single-Slot Brick Traps

A natural question after building a runtime `tmpfs` overlay is: *"Why not repack SquashFS, bake the custom UI and boot scripts directly into SPI flash, and flash it permanently?"*

Before attempting any flash write, we performed a full read-only kernel, bootloader, filesystem, and host-toolchain audit. That audit uncovered **seven concrete brick traps** — explaining why keeping flash untouched and using a repeatable RAM overlay is the disciplined engineering decision for this single-slot hardware.

---

## The 7 Concrete Brick Traps

### 1. Single-Slot Flash With Zero Automatic Fallback
The Spansion `S25FL064` holds only **8 MB** (`backup_psi_number_blk = 0`). There is no dual-image A/B slot. A failed boot requires holding the physical Reset button for CFE Web Recovery (or soldering/clipping an external SPI programmer in the worst case).

### 2. SPI Flash Is Not Memory-Mapped (No Built-In Whole-Flash Dump)
Userspace reads of `0x18000000` return `0xFF`; reads of `0x1FC00000` raise `Bus error`. `BOARD_IOCTL_FLASH_READ` (`0xc0184201`) cannot dump CFE or the Linux kernel. Creating a genuine 100% factory backup first requires loading a custom read-only kernel module calling Broadcom's lock-safe `kerSysReadFromFlash` (`0x801d6a48`) to expose `/proc/fullflash` — validated against all 4 live CRCs (`tagCrc`, `rootfsCrc`, `kernelCrc`, `imageCrc`).

### 3. Windows Extraction Destroys Symlinks & Device Nodes
`rootfs_mtdblock0.bin` contains **`821` inodes**: `55` directories, `479` regular files, **`101` symlinks**, **`118` character devices**, **`67` block devices**, and **`1` FIFO**. Repacking from a Windows extracted folder would instantly brick `/bin/*` BusyBox symlinks and `/dev/*` device nodes. Any safe repacker must read directly from the raw SquashFS image (see [`../tools/bcm_squashfs_unpacker.py`](../tools/bcm_squashfs_unpacker.py)).

### 4. Proprietary Broadcom `shsq` Superblock
Broadcom Linux `2.6.30` expects `s_magic = 0x71736873` (`b'shsq'`) and `compression = 1` (`SQLZMA457`), whereas standard modern `mksquashfs` emits `b'hsqs'` and `compression = 2`.

### 5. Python `lzma.FORMAT_ALONE` Writes `0xFFFFFFFFFFFFFFFF` -> `-EINVAL`
Disassembling live `sqlzma_un` (`0x800f7cd8`) proved it checks byte `[0] == 0x5d`, reads the 8-byte LE uncompressed size at `[5..12]`, and rejects streams whose size exceeds the output buffer. Default Python LZMA headers fail immediately unless patched with `struct.pack('<Q', len(uncompressed))` and verified directly inside the live kernel's `sqlzma_un` before flashing.

### 6. No Loop-Mount Dry Run & Read-Only `/webs`
The kernel has **no `/dev/loop*` driver**, so a newly packed SquashFS image cannot be loop-mounted on the router to test it before flashing. Additionally, `/webs/live_state.js` would require a symlink to `/var/tmp/live_state.js` inside the read-only rootfs.

### 7. `bcm_tag` Logical Base Address (`0xBFC00000`, Not `0xB8000000`) & CFE Safety
Putting physical flash address `0xB8010100` into `bcm_tag.rootfsAddress` instead of logical `0xBFC10100` (`3217096960`) breaks boot addressing (`getFileTag` adds `0xF8400000`). Any custom image would also need `cfeAddress = "0"` and `cfeLen = "0"` so `flashImage` skips Sector 0 and preserves CFE Web Recovery.

---

## Bonus Finding: `nf_conntrack.ko` Root Cause

Earlier in testing, reading `/lib/modules/2.6.30/kernel/net/netfilter/nf_conntrack.ko` produced a SquashFS I/O error. Independent CRC32 verification later proved `bcm_crc32(rootfs_mtdblock0.bin)` equals the live factory `rootfsCrc = 0x23d9a23e`, and reading `nf_conntrack.ko` on a fresh boot returned `rc=0`. The transient error occurred under RAM pressure from the `tmpfs` `/webs` overlay causing `sqlzma_un` to return `-ENOMEM`.

## Engineering Decision

Because the persistent flash baseline (AdGuard DNS, Wi-Fi isolation, WPS off, IPv6 RA off, `urlfilter`, and 10 MDM rules) survives reboots automatically — and [`../tools/kasda_deploy.py`](../tools/kasda_deploy.py) restores the full runtime hardening + Web Console cleanly in ~30 seconds — leaving SPI flash unmodified delivers **nearly all practical value with zero brick risk**.

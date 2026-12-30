# 02 — Binary & Live-Kernel Reverse-Engineering Findings

This guide summarizes verified MIPS32 big-endian findings across the router's userspace binaries, shared libraries, and live Linux `2.6.30` kernel. For copyright hygiene and readability, logic is presented as **symbol/address tables and clean pseudocode** rather than raw disassembly dumps.

---

## 1. `libcms_util.so` — Broadcom Image Validation & CRC32

All firmware validation and flashing in Broadcom SDK `4.12L08` routes through `libcms_util.so` (`cmsImg_validateImage` -> `verifyBroadcomFileTag` -> `cmsImg_writeValidatedImage` -> `flashImage`).

| Function | VAddr | Role |
| :--- | :--- | :--- |
| `checkChipId` | `0x0000e8a0` | Parses hex chip ID at `pTag + 0x26`, compares against board chip ID (explicitly allows `0x6318`) |
| `verifyBroadcomFileTag` | `0x0000e9a8` | Checks `tagCrc`, `totalImageLen`, `imageCrc`, `tagVersion` (`"6"`), and `chipId` |
| `flashImage` (internal) | `0x0000ee74` | Dispatches `devCtl_boardIoctl(0xc0184200, ...)` to flash CFE (action `2`), RootFS+Kernel (action `3`), or whole image (action `5`) |
| `cmsImg_getImageFlashSize` | `0x0000f3b4` | Calls `devCtl_boardIoctl(0xc0184201, 7, ...)` |
| `cmsImg_writeValidatedImage` | `0x0000f90c` | Routes validated image format (`2` = whole flash, `3` = XML config, other = `BCM_IMAGE_FS`) |
| `cmsImg_validateImage` | `0x0000fa94` | Detects XML config vs. Broadcom tagged image vs. whole-flash image |
| `cmsCrc_getCrc32` | `0x000160d0` | Standard CRC32 polynomial initialized to `0xFFFFFFFF`, **without final `^ 0xFFFFFFFF`** |

### Pseudocode: `verifyBroadcomFileTag(pTag, imageLen)`

```c
uint32_t stored_tag_crc = *(uint32_t *)(pTag + 0xEC);
uint32_t stored_img_crc = *(uint32_t *)(pTag + 0xD8);

if (cmsCrc_getCrc32(pTag, 0xEC, 0xFFFFFFFF) != stored_tag_crc)
    return ERR_INVALID_IMAGE; // "token crc failed"

int total_len = atoi(pTag + 0x3E);
if (total_len > (int)(imageLen - 0x100))
    return ERR_INVALID_IMAGE; // "invalid size"

if (cmsCrc_getCrc32(pTag + 0x100, total_len, 0xFFFFFFFF) != stored_img_crc)
    return ERR_INVALID_IMAGE; // "image crc failed"

if (atoi(pTag) != atoi("6"))
    return ERR_INVALID_IMAGE; // tag version mismatch

if (!checkChipId(pTag + 0x26, pTag + 0x18))
    return ERR_INVALID_IMAGE; // "chipid check failed"

return 0; // "Good broadcom image"
```

In Python, `cmsCrc_getCrc32(data)` is simply:

```python
(zlib.crc32(data) ^ 0xFFFFFFFF) & 0xFFFFFFFF
```

---

## 2. Live Linux `2.6.30` Kernel Findings

All symbols below were confirmed in `/proc/kallsyms` and inspected read-only via `/dev/brcmboard`.

| Kernel Symbol | Address | Key Observation |
| :--- | :--- | :--- |
| `sqlzma_un` | `0x800f7cd8` | Requires byte `[0] == 0x5d`; copies 8-byte LE uncompressed size from `[5..12]`; rejects `-22` (`-EINVAL`) if size exceeds destination buffer (`65,536` B for data blocks) |
| `bcm63xx_read` | `0x801a888c` | Thin wrapper around `kerSysReadFromFlash(dst, offset, len)` |
| `getTagFromPartition` | `0x801d3494` | Reads active `bcm_tag`, verifies `tagCrc` over `0xEC` bytes with non-inverted CRC32 |
| `kerSysImageTagGet` | `0x801d4050` | Acquires flash mutex and returns active tag |
| `board_ioctl` | `0x801d482c` | Switch jump table at `0x80314350`: `FLASH_WRITE=0x801d5208`, `FLASH_READ=0x801d518c`, `DUMP_ADDR=0x801d5128`, `SET_ADDR=0x801d5098` |
| `kerSysReadFromFlash` | `0x801d6a48` | Lock-safe HSSPI reader supporting arbitrary flash offsets (used internally by MTD and tag readers) |
| `kerSysFlashAddrInfoGet` | `0x801d6b7c` | Copies 60-byte `FLASH_ADDR_INFO` from `0x803f3858` |

### Why Standard LZMA Packers Fail in `sqlzma_un`

Python's `lzma.compress(..., format=lzma.FORMAT_ALONE)` writes `0xFFFFFFFFFFFFFFFF` (unknown stream size) at bytes `[5:13]`. When `sqlzma_un` (`0x800f7cd8`) inspects `[5..8]` as a 32-bit unsigned integer, `0xFFFFFFFF > out_avail` triggers `-EINVAL` (`-22`). Any custom packer targeting this kernel must patch `[5:13]` with `struct.pack('<Q', len(uncompressed))`.

### Kernel Module ABI

Inspecting `xt_SKIPLOG.ko` and `pktflow.ko`:
- `vermagic`: `"2.6.30 mod_unload MIPS32_R1 32BIT "`
- No `CONFIG_MODVERSIONS` symbol CRCs
- `struct module` (`.gnu.linkonce.this_module`) size: `0x11c` bytes

---

## 3. `/bin/httpd` (`micro_httpd`) Quirks & Auth Model

1. **`mime_handlers` Table (`0x4610a0`)**:
   - `**.txt` invokes handler `0x415bb8` (returns HTML `"This page is not supported."` for unregistered filenames).
   - `.json` is unregistered and returns `404`.
   - Only **`**.js`** (`0x461130`, `Content-Type: text/js`) and **`**.css`** (`0x461180`, `Content-Type: text/css`) have `fn = NULL`, invoking raw `do_file()` straight from `/webs/`.
   - **Query-string quirk**: `micro_httpd` returns **`0` bytes** when `?t=...` is appended to static `.js` or `.html` routes (`live_state.js?t=123`, `dhcpinfo.html?t=123`, `dnscfg.html?t=123`), whereas `.cmd` CGI routes strip `?` properly. Because `micro_httpd` already sends `Cache-Control: no-cache`, our UI uses `fetch('live_state.js', { cache: 'no-store' })`.
2. **Authorization Architecture**:
   - `htmlPageAuthTable` uses a hardcoded allow-list / fail-open policy for unlisted filenames (meaning custom overlay pages added under `/webs/` are not automatically gated by the stock auth table unless protected at Layer 2 with `ebtables` on `wl0`).
   - Unauthenticated access to diagnostic `.cmd` handlers (such as `dumpcfgdynamic.cmd`) has been widely observed across Broadcom SDK 4.x reference web servers — blocking management ports on `wl0` via `ebtables` prevents wireless clients from reaching them.

---

## 4. `/bin/dnsproxy` — Built-in Local Sinkhole Engine

- `dns_dyn_hosts_add` (`0x407a14`) parses `/var/hosts` line-by-line into an internal dynamic hash table.
- `dns_handle_new_query` (`0x40264c`) checks `dns_dyn_find` **before** forwarding queries upstream, returning `0.0.0.0` in `<1 ms` for sinkholed ad/tracker domains.
- Because `libcms_core.so` occasionally rewrites `/var/hosts` using `"w+"`, `telemetry_daemon.sh` caches the sinkhole list in `/var/tmp/adblock.hosts` and automatically re-appends and restarts `dnsproxy` whenever `doubleclick.net` disappears from `/var/hosts`.

---

## 5. `/bin/xtmctl` — Hidden `dumpmem` Kernel Read Path

`/bin/dumpmem` is a symlink to `/bin/xtmctl`. Passing the undocumented trailing `b` flag switches from userspace `/dev/mem` reads to kernel-space `ioctl(fd, 0xc0184202, &req)` via `/dev/brcmboard`, writing hex dumps (up to `2048` bytes per call) to the kernel ring buffer (`dmesg`). This provides safe, read-only visibility into live kernel structures without writing to memory or flash.

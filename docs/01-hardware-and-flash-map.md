# 01 — Hardware Architecture & 8 MB SPI NOR Flash Map

All values in this document were captured directly from a live **Kasda KW58283** running Broadcom Linux `2.6.30` (SDK `4.12L08`) via `/proc/*` and read-only kernel memory inspection. Device-specific identifiers (MAC suffix, serials, Wi-Fi PINs) have been anonymized.

---

## 1. Platform Specifications

| Property | Value |
| :--- | :--- |
| System Type / Board ID | `KW58283C27A` |
| SoC / CPU Model | Broadcom BCM6318 (`BCM3302 V3.3`, PRId `0x00029033`, MIPS32 BE) |
| Performance | `331.77` BogoMIPS |
| Physical RAM | 64 MB DDR (`0x00000000–0x03efffff` usable; `59,940 kB` `MemTotal`) |
| SPI Flash Chip | Spansion `S25FL064`, ID `0x0116`, `8,192 KB` (`128 × 64 KB` sectors) |
| Kernel Command Line | `root=31:0 ro noinitrd console=ttyS0,115200` |
| Kernel Build | `Linux version 2.6.30` (gcc `4.4.2`, Buildroot `2010.02-git`) |
| Userspace | BusyBox `v1.17.2` (minimal applets; no `awk`, `sed`, `cut`, `mv`, `head`, `tail`, `wc`, `tr`) |
| Wireless Chip | Broadcom `BCMa8db` 802.11b/g/n (`wl` driver `6.30.102.7.cpe4.12L08.0`) |
| Ethernet Switch | Integrated 4-port 10/100 Fast Ethernet (`eth0`–`eth3` under `bcmsw`) |
| USB Host | EHCI (`usb1`, 1 port) + OHCI (`usb2`, 1 port) |

### `/proc/mtd` & `/proc/iomem`

Linux exposes only **one** MTD partition to userspace:

```text
dev:    size   erasesize  name
mtd0: 005a8000 00000000 "BCM63XX RootFS"
```

```text
00000000-03efffff : System RAM
  00010000-002f6d17 : Kernel code
  002f6d18-003b05ff : Kernel data
10005000-100050ff : ehci_hcd
10005100-100051ff : ohci_hcd
10200000-102fffff : bcm63xx pci memory space
a0000000-bfffffff : bcm63xx pcie memory space
```

Notice that SPI flash is **not** linearly memory-mapped at `0x18000000` (userspace reads return `0xFF`) or at `0x1FC00000` (`Bus error`). All flash access goes through Broadcom's `HSSPI` driver (`kerSysReadFromFlash` at `0x801d6a48`).

---

## 2. Live `FLASH_ADDR_INFO` (`0x803f3858`)

Dumping the 60-byte `FLASH_ADDR_INFO` struct directly from kernel RAM (`kerSysFlashAddrInfoGet` at `0x801d6b7c` copies `0x3c` bytes from `0x803f3858`):

| Field | Value (Dec) | Value (Hex) | Meaning |
| :--- | ---: | :--- | :--- |
| `flash_persistent_start_blk` | `127` | `0x0000007f` | PSI config in Sector 127 (`0x7F0000`) |
| `flash_persistent_number_blk` | `1` | `0x00000001` | Single sector |
| `flash_persistent_length` | `24576` | `0x00006000` | 24 KB PSI XML store |
| `flash_persistent_blk_offset` | `40960` | `0x0000a000` | Offset `0x7FA000` |
| `flash_scratch_pad_start_blk` | `127` | `0x0000007f` | Scratchpad shares Sector 127 |
| `flash_scratch_pad_length` | `8192` | `0x00002000` | 8 KB scratchpad at `0x7F8000` |
| `flash_backup_psi_number_blk` | `0` | `0x00000000` | **No backup PSI / single-slot layout** |

---

## 3. SPI Flash Partition Layout & `bcm_tag` v6 (`0x803f3268`)

| Region | Flash Offset | Size | Logical Tag Addr | Physical Mapped Addr |
| :--- | :--- | ---: | :--- | :--- |
| CFE Bootloader + NVRAM | `0x000000–0x00FFFF` | `64 KB` (`cfeLen=55,392` B) | `0xBFC00000` | `0xB8000000` |
| `bcm_tag` v6 Header | `0x010000–0x0100FF` | `256` B | — | `0xB8010000` |
| SquashFS 4.0 RootFS | `0x010100–0x5B80FF` | `5,931,008` B (`0x5A8000`) | `0xBFC10100` | `0xB8010100` |
| Linux `2.6.30` Kernel | `0x5B8100–0x6FD050` | `1,330,993` B | `0xC01B8100` | `0xB85B8100` |
| Unused Free Headroom | `0x6FD051–0x7EFFFF` | `995,279` B (~972 KB) | — | — |
| Scratchpad + PSI Config | `0x7F0000–0x7FFFFF` | `64 KB` | — | `0xB87F0000` |

### Exact 256-Byte `bcm_tag` v6 Field Map (Verified in `libcms_util.so`)

| Offset | Length | Field | Observed Value (Anonymized) |
| :--- | ---: | :--- | :--- |
| `0x00` | `4` | `tagVersion` | `"6"` |
| `0x04` | `20` | `sign_1` | `"Broadcom Corporatio"` |
| `0x18` | `14` | `sign_2` | `"ver. 2.0"` |
| `0x26` | `6` | `chipId` | `"6318"` |
| `0x2C` | `16` | `boardId` | `"KW58283C27A"` |
| `0x3C` | `2` | `bigEndian` | `"1"` |
| `0x3E` | `10` | `totalImageLen` | `"7317393"` |
| `0x48` | `12` | `cfeAddress` | `"3217031168"` (`0xBFC00000`) |
| `0x54` | `10` | `cfeLen` | `"55392"` |
| `0x5E` | `12` | `rootfsAddress` | `"3217096960"` (`0xBFC10100`) |
| `0x6A` | `10` | `rootfsLen` | `"5931008"` |
| `0x74` | `12` | `kernelAddress` | `"3223027968"` (`0xC01B8100`) |
| `0x80` | `10` | `kernelLen` | `"1330993"` |
| `0x8A` | `4` | `imageSequence` | `""` |
| `0x8E` | `74` | `rootLength` / `imageInfo` | Vendor release tag string |
| `0xD8` | `4` | `imageCrc` | `0xf72b9db3` (BE uint32, Broadcom CRC32) |
| `0xDC` | `4` | `rootfsCrc` | `0x23d9a23e` (verified match vs. dump) |
| `0xE0` | `4` | `kernelCrc` | `0x71bed29d` |
| `0xEC` | `4` | `tagCrc` | `0x70a94568` (over `0x00..0xEB`, verified match) |

### Address Translation (`0xBFC00000` -> `0xB8000000`)

In `getFileTag` (`0x801d3f3c`), the kernel converts logical flash addresses stored in `bcm_tag` using unsigned 32-bit addition of `0xF8400000` (effectively subtracting `0x07C00000`):

```text
0xBFC10100 + 0xF8400000 == 0xB8010100 (mod 2^32)
0xC01B8100 + 0xF8400000 == 0xB85B8100 (mod 2^32)
```

Use [`../tools/bcm_tag_inspector.py`](../tools/bcm_tag_inspector.py) to parse and validate any Broadcom v6 tag offline.

---

## 4. SquashFS 4.0 RootFS Inventory

Inspecting the raw `5,931,008`-byte `/dev/mtdblock0` image with [`../tools/bcm_squashfs_unpacker.py`](../tools/bcm_squashfs_unpacker.py) reveals:

- `s_magic`: `0x71736873` (`b'shsq'`, Broadcom SQLZMA457 variant)
- `block_size`: `65,536` (`block_log = 16`), `compression`: `1`, `fragments`: `76`, `flags`: `0xc0`, `no_ids`: `1`
- `bytes_used`: `5,929,912` (`0x5a7bb8`, followed by `1,096` zero padding bytes)
- **Total inodes: `821`** (`55` directories, `479` regular files totaling `20,742,389` bytes uncompressed, `101` symlinks, `118` character devices, `67` block devices, `1` FIFO)
- Default `bcm_crc32` over the full `5,931,008`-byte image equals **`0x23d9a23e`**, matching the live `bcm_tag.rootfsCrc` byte-for-byte.

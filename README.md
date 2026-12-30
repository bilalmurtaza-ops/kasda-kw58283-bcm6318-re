# Kasda KW58283 / Broadcom BCM6318 — Reverse Engineering, Security Audit & Hardened Firewall Console

![Platform](https://img.shields.io/badge/Platform-Broadcom%20BCM6318%20(MIPS32%20BE)-0f172a?style=flat-square)
![OS](https://img.shields.io/badge/OS-Linux%202.6.30%20%2F%20SDK%204.12L08-1e293b?style=flat-square)
![Storage](https://img.shields.io/badge/Flash-8%20MB%20SPI%20NOR%20(S25FL064)-334155?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-0284c7?style=flat-square)
![Status](https://img.shields.io/badge/Status-Live--Verified%20on%20Hardware-16a34a?style=flat-square)

A deep, evidence-backed reverse-engineering study, security audit, zero-trust firewall & DNS sinkhole deployment suite, bespoke enterprise Web Console, and collection of **reusable Broadcom BCM63xx / SDK 4.12L Python utilities** built around the **Kasda KW58283** ADSL2+ gateway.

> [!IMPORTANT]
> **Legal & Research Scope Notice**
> All analysis and testing documented here were performed strictly on **personally owned, offline lab hardware** for defensive security hardening, interoperability, and educational research. **No proprietary firmware images, kernel modules, configuration backups, or credentials** are redistributed in this repository. Only minimal Broadcom template glue is retained in [`webui/menu.html`](webui/menu.html) (the `<%ejGet(...)%>` `options` array required to invoke the router's onboard `createBcmMenu(options)`). The MIT license covers only the original code and documentation authored here. Only run these tools on equipment you legally own and are authorized to modify.

> [!WARNING]
> **Trusted LAN Only (Plaintext Stock Management Protocols)**
> Stock Broadcom SDK `4.12L08` firmware serves HTTP Basic Auth (`80`), FTP (`21`), and Telnet (`23`) **without TLS/SSH**. Run `kasda_deploy.py` and `verify_router.py` **only over a direct, trusted Ethernet LAN connection** (Ports 1–3). Runtime `ebtables` rules block Wi-Fi clients from accessing those ports afterward.

> [!NOTE]
> **Transparent Human + AI-Assisted Workflow**
> This research was executed through **human-directed, AI-assisted reverse engineering** using local-only analysis tools (`REA`, Capstone, and Python 3). Every claim, memory address, struct offset, and script in this repository is grounded in **empirical verification against the live hardware and extracted MIPS32 binaries**. See [`docs/06-methodology-and-ai-workflow.md`](docs/06-methodology-and-ai-workflow.md) for a candid case study on how direct disassembly caught **three fatal defects** in an earlier AI-generated firmware image before a single byte was flashed.

---

## Hardware & Firmware Snapshot

| Component | Observed Specification |
| :--- | :--- |
| **Device / Board ID** | Kasda KW58283 (`KW58283C27A`) |
| **SoC / CPU Core** | Broadcom BCM6318 (`BCM3302 V3.3`, MIPS32 Big-Endian, `331.77` BogoMIPS) |
| **RAM** | 64 MB DDR (`59,940 kB` Linux usable `MemTotal`) |
| **SPI NOR Flash** | Spansion `S25FL064` — 8 MB (`8,388,608` bytes, `128 × 64 KB` sectors) |
| **Bootloader** | CFE (`cfeLen = 55,392` B, Sector 0) |
| **Kernel / SDK** | Linux `2.6.30` (gcc 4.4.2, Buildroot 2010.02-git) / Broadcom SDK `4.12L08` |
| **RootFS Format** | Broadcom SquashFS 4.0 + `SQLZMA457` (`s_magic = 0x71736873` / `shsq`, `821` inodes) |
| **Userspace** | BusyBox `v1.17.2` (minimal applet set — no `awk`, `sed`, `cut`, `mv`, `wc`), `micro_httpd`, `dnsproxy`, `ebtables`, `iptables` |
| **Ethernet / Wi-Fi** | 4× 10/100 Fast Ethernet (`eth0`–`eth3`), Broadcom 802.11b/g/n (`wl0`, `6.30.102.7.cpe4.12L08.0`), 1× USB 2.0 Host |

---

## 8 MB SPI NOR Flash Map (`S25FL064`)

Measured directly from the router's live cached 256-byte `bcm_tag` (`0x803f3268`) and `FLASH_ADDR_INFO` (`0x803f3858`):

```mermaid
flowchart LR
    S0["Sector 0\n0x000000 - 0x00FFFF\nCFE + NVRAM (64 KB)\nNEVER Overwrite"]
    TAG["0x010000 - 0x0100FF\nbcm_tag v6 (256 B)\ntagCrc: 0x70a94568"]
    RFS["0x010100 - 0x5B80FF\nSquashFS 4.0 RootFS\n5,931,008 B (0x5A8000)"]
    KRN["0x5B8100 - 0x6FD050\nLinux 2.6.30 vmlinux.lzma\n1,330,993 B"]
    FREE["0x6FD051 - 0x7EFFFF\nFree Headroom\n~972 KB"]
    PSI["Sector 127\n0x7F0000 - 0x7FFFFF\nScratchpad (8 KB) + PSI (24 KB)"]

    S0 --> TAG --> RFS --> KRN --> FREE --> PSI
```

See [`docs/01-hardware-and-flash-map.md`](docs/01-hardware-and-flash-map.md) for the complete byte-offset map and `0xBFC00000 -> 0xB8000000` (`+ 0xF8400000`) logical-to-physical translation.

---

## Hardened Network & Extraction Architecture

### 1. Multi-Homed Extraction Lab (No Internet Drop)

```mermaid
flowchart LR
    Cloud["Internet / Analysis Host"] <== "Wi-Fi (Default Gateway)" ==> PC["Workstation\nEthernet: Static IP, NO Gateway"]
    PC <== "LAN Port 1-3 (192.168.10.x)" ==> R["Kasda KW58283\nTelnet -> sh -> /dev/mtdblock0"]
    R -- "nc TCP stream (5.93 MB)" --> PC
```

### 2. Repurposed Zero-Trust Firewall & 2-Layer DNS Anti-Bypass

```mermaid
flowchart TD
    ONT["Main Home ONT\n192.168.1.0/24"] -- "Ethernet WAN\nPort 4 (eth3)" --> FW["Kasda KW58283\nFlowCache Disabled | conntrack + NAT\nIPv6 INPUT/FORWARD: DROP"]
    CLIENTS["Untrusted LAN 1-3 & Wi-Fi\n192.168.10.0/24 (wl0 ap_isolate=1)"] --> FW
    CLIENTS -. "ebtables wl0 DROP\nTCP 21/22/23/80/30005" .-> ADMIN["Router Admin Plane\nEthernet LAN 1-3 Only"]
    FW -. "FORWARD -I 1 DROP" .-> BLOCKED["192.168.1.0/24 & 192.168.0.0/24\nDoT (853) & DoH (443)"]
    FW -- "nat PREROUTING\nTCP/UDP 53 REDIRECT" --> DNS["/bin/dnsproxy\n491-Domain /var/hosts Sinkhole\n(0.0.0.0 in <1 ms)"]
    DNS -- "Allowed Queries" --> ADG["AdGuard DNS\n94.140.14.14 / 94.140.15.15"]
```

---

## Headline Reverse-Engineering Discoveries

| Subsystem | Address / Offset | Finding & Engineering Impact |
| :--- | :--- | :--- |
| **`libcms_util.so`** | `0x000160d0` (`cmsCrc_getCrc32`) | Broadcom omits the final `^ 0xFFFFFFFF` XOR in CRC32. Standard `zlib.crc32()` produces bitwise-inverted checksums that fail `verifyBroadcomFileTag`. |
| **`libcms_util.so`** | `0x0000e9a8` (`verifyBroadcomFileTag`) | `bcm_tag` v6 uses a **14-byte `sign_2`** at `0x18`, placing `chipId` at **`0x26`**, `boardId` at **`0x2C`**, `totalImageLen` at **`0x3E`**, `imageCrc` at `0xD8`, and `tagCrc` at `0xEC`. |
| **Linux 2.6.30 Kernel** | `0x800f7cd8` (`sqlzma_un`) | Broadcom SquashFS uses `s_magic = b'shsq'` (`0x71736873`), `compression = 1`, and reads an explicit 8-byte LE uncompressed size at `[5..12]`. Python's default `0xFFFFFFFFFFFFFFFF` triggers `-EINVAL`. |
| **`/bin/httpd`** | `0x4610a0` (`mime_handlers`) | `.txt` rejects unregistered paths with HTML error text and `.json` returns `404`; only `**.js` and `**.css` use `fn=NULL` raw `do_file()`. Furthermore, appending `?t=` query strings to static `.js`/`.html` routes causes `micro_httpd` to return **0 bytes** — solved via `live_state.js` + `{ cache: 'no-store' }`. |
| **`/bin/dnsproxy`** | `0x407a14` (`dns_dyn_hosts_add`) | Natively loads `/var/hosts` entries and resolves `0.0.0.0` domains locally before forwarding upstream, enabling a zero-package 491-domain Pi-hole-style sinkhole in router RAM. |
| **`/bin/xtmctl`** | `0xc0184202` (`/dev/brcmboard`) | Hidden `dumpmem <addr> <len> b` mode reads kernel virtual memory directly via `board_ioctl`, enabling safe read-only kernel analysis (e.g., dumping live `bcm_tag` and `sqlzma_un`). |

Read the complete write-ups in [`docs/02-binary-re-findings.md`](docs/02-binary-re-findings.md) and [`docs/03-security-audit-and-hardening.md`](docs/03-security-audit-and-hardening.md).

---

## Documentation Index

| Guide | Contents |
| :--- | :--- |
| [`docs/01-hardware-and-flash-map.md`](docs/01-hardware-and-flash-map.md) | BCM6318 specs, `/proc/iomem`, `FLASH_ADDR_INFO`, anonymized `bcm_tag` v6 byte map & address translation |
| [`docs/02-binary-re-findings.md`](docs/02-binary-re-findings.md) | MIPS32 analysis of `libcms_util.so`, live kernel `sqlzma_un`/`board_ioctl`, `httpd`, `dnsproxy`, and `xtmctl` |
| [`docs/03-security-audit-and-hardening.md`](docs/03-security-audit-and-hardening.md) | Full defensive audit, bypass vectors (IPv6, FlowCache, rule precedence, Wi-Fi pivot, DoT/DoH, TR-069), and Flash vs. RAM matrix |
| [`docs/04-repurposing-and-hidden-urls.md`](docs/04-repurposing-and-hidden-urls.md) | Broadcom SDK 4.12L hidden URLs, Ethernet WAN conversion, AP mode, and enterprise Web Console features |
| [`docs/05-custom-firmware-feasibility.md`](docs/05-custom-firmware-feasibility.md) | The 7 concrete single-slot SPI brick traps discovered upfront and why we chose a zero-risk RAM overlay |
| [`docs/06-methodology-and-ai-workflow.md`](docs/06-methodology-and-ai-workflow.md) | Human-guided, AI-assisted RE workflow + the case study of catching 3 fatal defects via MIPS32 disassembly |

---

## Flash-Persistent vs. Runtime-RAM Matrix

Because the router exposes only a single read-only SquashFS rootfs partition and no writable JFFS2 partition, we deliberately avoided risky single-slot SPI flashing (see [`docs/05-custom-firmware-feasibility.md`](docs/05-custom-firmware-feasibility.md)). Here is exactly what persists across reboots:

| Feature / Control | Survives Reboot? | Backing Layer |
| :--- | :---: | :--- |
| AdGuard DNS (`94.140.14.14` / `94.140.15.15`) | **Yes** | MDM Flash (`/var/dnsinfo.conf`) |
| Wi-Fi AP Client Isolation (`ap_isolate = 1`) | **Yes** | MDM + NVRAM Flash |
| WPS Disabled (`wl0_wps_mode = disabled`) | **Yes** | MDM + NVRAM Flash |
| IPv6 `radvd` & `dhcp6s` Disabled | **Yes** | MDM Flash |
| URL Filter (`Exclude` mode) & 10 Outgoing `Block_*` Rules | **Yes** | MDM Flash (`scoutflt.cmd`) |
| Enterprise Web Console + `live_state.js` 10s Telemetry | No (re-apply via script) | `tmpfs` `/webs` overlay |
| 491-Domain `/var/hosts` Local Sinkhole | No (re-apply via script) | RAM (`/var/hosts` + auto-heal) |
| Transparent Port 53 `nat PREROUTING REDIRECT` | No (re-apply via script) | Runtime `iptables` |
| Wi-Fi Admin Block (`ebtables wl0` TCP `21/22/23/80/30005`) | No (re-apply via script) | Runtime `ebtables` |
| Strict `ip6tables` `DROP`, FlowCache Disable & CWMP Port `30005` Drop | No (re-apply via script) | Runtime kernel netfilter |

> [!TIP]
> **Full Reboot Persistence via Custom Firmware**
> Every runtime-only control and UI modification above **can be made permanently persistent across reboots** by embedding the updated `/webs` console, `/var/hosts` sinkhole list, `telemetry_daemon.sh`, and boot-time netfilter/`ebtables`/FlowCache rules directly into a repacked SquashFS 4.0 (`shsq` / `SQLZMA457`) rootfs image with a valid `bcm_tag` v6 header and non-inverted Broadcom CRCs.
>
> This repository intentionally ships the **zero-risk RAM overlay** workflow because the KW58283 has only a **single rootfs flash slot** (no dual-bank fallback) and stock `httpd`/CFE checks leave almost no margin for error. Before attempting a permanent flash, read [`docs/05-custom-firmware-feasibility.md`](docs/05-custom-firmware-feasibility.md) for the 7 concrete brick traps and ensure you have a full SPI backup and hardware recovery path (UART / CH341A clip).

---

## Reusable Broadcom Tools & Quick Start

### General-Purpose Broadcom BCM63xx Utilities (Works Beyond Kasda KW58283)

```bash
# 1. Inspect & validate any 256-byte Broadcom v6 bcm_tag image (non-inverted CRC32, offset checks)
python tools/bcm_tag_inspector.py firmware.bin
python tools/bcm_tag_inspector.py header_256b.bin --raw-tag

# 2. Inspect or unpack Broadcom shsq / SQLZMA457 SquashFS 4.0 images on Windows/macOS/Linux
#    (Install optional dependency via: pip install -r requirements.txt)
python tools/bcm_squashfs_unpacker.py --info rootfs_mtdblock0.bin
python tools/bcm_squashfs_unpacker.py --extract rootfs_mtdblock0.bin ./out_rootfs
```

### Hardening & Web Console Deployment (Kasda KW58283)

1. Copy [`.env.example`](.env.example) to `.env` and fill in your router IP and admin password (`.env` is gitignored):
   ```bash
   cp .env.example .env
   ```
2. Connect via Ethernet to **LAN Port 1, 2, or 3** (LAN Port 4 is WAN) and run the idempotent 5-phase deployer:
   ```bash
   python tools/kasda_deploy.py
   # Optional: save a fresh hardened XML backup or supply a fallback nf_conntrack.ko
   python tools/kasda_deploy.py --backup-out hardened_settings.conf
   python tools/kasda_deploy.py --conntrack-ko /path/to/nf_conntrack.ko
   ```
   *(On Windows, you can also run [`tools/kasda_deploy.bat`](tools/kasda_deploy.bat). The script dynamically patches your router's own `menuBcm.js` in memory — no proprietary Broadcom JavaScript is stored in this repository.)*
3. Run the independent end-to-end verification suite:
   ```bash
   python tools/verify_router.py
   ```
4. Hard-refresh your router Web UI (`Ctrl+F5`, default `http://192.168.10.1`) to open the Light / OLED Dark Mode **Firewall Gateway** console ([`webui/`](webui/)) backed by [`lists/adblock_domains.txt`](lists/adblock_domains.txt) (`491` unique domains — see the file header for strict-profile entries such as Facebook/Tuya/Samsung/Netflix telemetry that you can comment out if needed).

---

## Repository Structure

```text
kasda-kw58283-bcm6318-re/
├── README.md
├── LICENSE                              # MIT License (original code & docs only)
├── requirements.txt                     # Optional dependency (PySquashfsImage for unpacker)
├── .env.example                         # Parameter template (zero secrets)
├── docs/                                # 6 verified technical guides
├── webui/                               # 10 console UI files (menu.html retains stock <%ejGet%> array)
├── tools/
│   ├── kasda_deploy.py                  # 5-phase idempotent hardener + clean-room menu patcher
│   ├── kasda_deploy.bat                 # Windows launcher
│   ├── verify_router.py                 # Live HTTP/DNS/TCP/Telnet verification suite
│   ├── bcm_tag_inspector.py             # Reusable Broadcom v6 bcm_tag & CRC32 validator
│   └── bcm_squashfs_unpacker.py         # Reusable Broadcom shsq SquashFS 4.0 + LZMA unpacker
└── lists/
    └── adblock_domains.txt              # 491 curated ad, analytics & telemetry domains
```

---

## Verification Snapshot (Live Hardware)

Latest verified run of [`tools/verify_router.py`](tools/verify_router.py) against a deployed Kasda KW58283:
- **Telemetry (`live_state.js`)**: HTTP `200`, `738` bytes, `31` valid JSON keys; all `13` security/telemetry assertions passed (`conntrack_loaded: 1`, `nat_loaded: 1`, `wifi_admin_blocked: 1`, `wifi_ap_isolate: 1`, `wps_mode: "disabled"`, `wps_running: 0`, `ipv6_locked: 1`, `radvd_running: 0`, `fcache_disabled: 1`, `tr69c_running: 0`, `port_30005_blocked: 1`, `modem3g_running: 0`, `sinkhole_domains: 491`).
- **HTTP UI Routes**: All `11` console routes + `password.html`, `dnscfg.html`, and `dhcpinfo.html` returned HTTP `200` with zero static `.html?`/`.js?` query-string bugs.
- **Live DNS Sinkhole**: `doubleclick.net -> 0.0.0.0`, `MyRouter.Home -> 192.168.10.1`.
- **Kernel & Process State**: TCP `30005` dropped (`TimeoutError`), `2` `nat PREROUTING REDIRECT` rules, `5` `ebtables wl0 DROP` rules, `ip6tables` `INPUT`/`FORWARD` policy `DROP`, and exactly `1` `telemetry_daemon.sh` process.

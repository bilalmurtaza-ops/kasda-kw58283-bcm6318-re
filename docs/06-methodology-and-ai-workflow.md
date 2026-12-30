# 06 — Methodology & Human-Guided, AI-Assisted Reverse Engineering

This project deliberately embraces transparency: it was built using **human-directed, AI-assisted reverse engineering** backed by local-only tooling (`REA`, Capstone, Python 3) and **strict empirical verification on live hardware**.

---

## 1. Workflow Principles

1. **Local-Only Static & Dynamic Grounding**: Every binary claim is traced to an actual SHA-256 digest, virtual address, or live `/proc` / `ioctl` / network observation — never memory or guesswork.
2. **Summary-First Investigation**: Enumerate symbols, tables, and headers before disassembling targeted procedures.
3. **Independent Verification Over Trust**: Automated checks verify live behavior (HTTP responses including query strings, raw UDP DNS packets, TCP socket drops, kernel table rule counts, and running PIDs).
4. **Risk-Aware Engineering**: Perform read-only feasibility audits *before* risky operations like single-slot SPI flashing.

---

## 2. Case Study: Catching 3 Fatal AI Hallucinations With MIPS32 Disassembly

During an earlier automated session, a previous model (and even its automated sub-agent reviewer) produced a file called `firmware_backup_flashable.bin` and declared it *"100% verified and ready to flash via Web GUI or CFE recovery."*

Before trusting it, we disassembled the router's actual image validator (`verifyBroadcomFileTag` at `0x0000e9a8` and `cmsCrc_getCrc32` at `0x000160d0` inside `libcms_util.so`). That independent check immediately caught **three fatal defects**:

| Defect | What the Real Binary Checks | What the Earlier Model Generated | Result If Flashed |
| :--- | :--- | :--- | :--- |
| **1. Inverted CRC32** | `cmsCrc_getCrc32` skips the final `^ 0xFFFFFFFF` | Standard Python `zlib.crc32()` (bitwise inverted!) | Rejected: `token crc failed` |
| **2. Shifted `bcm_tag` Offsets (-8 B)** | 14-byte `sign_2` at `0x18`; `chipId` at `0x26`; `totalImageLen` at `0x3E` | 6-byte `sign_2`, shifting every field left by 8 bytes | `chipId` & size parsing completely broken |
| **3. Missing Linux Kernel** | Requires both RootFS (`5.93 MB`) + `vmlinux.lzma` (`1.33 MB`) | Wrapped only `/dev/mtdblock0` with `kernelLen = "0"` | Incomplete, unbootable image |

We turned those exact lessons into the reusable validator [`../tools/bcm_tag_inspector.py`](../tools/bcm_tag_inspector.py), which automatically flags all three mistakes on any Broadcom v6 image.

---

## 3. A Second Real Catch: Broadcom `micro_httpd` Query-String Behavior

Initial HTTP smoke testing passed when requesting `GET /live_state.js`, yet a real browser dashboard calling `fetch('live_state.js?t=' + Date.now())` silently broke. Adding an independent verification test that mimicked the browser's exact URL revealed that Broadcom's `micro_httpd` returned **`0` bytes** whenever `?t=...` was appended to static `.js` or `.html` endpoints (`live_state.js`, `dhcpinfo.html`, `dnscfg.html`). Switching to `fetch(..., { cache: 'no-store' })` resolved all three endpoints cleanly and became a permanent regression assertion inside [`../tools/verify_router.py`](../tools/verify_router.py).

---

## 4. Key Takeaway

AI dramatically accelerates MIPS32 disassembly, protocol scripting, and documentation — **but human skepticism and empirical hardware verification are what turn AI output into trustworthy systems engineering.**

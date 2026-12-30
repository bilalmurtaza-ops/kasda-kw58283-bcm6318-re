# 03 — Security Audit, Bypass Vectors & Hardening Architecture

This document catalogs the security findings identified during the audit of the **Kasda KW58283** (Broadcom SDK `4.12L08`) and the defensive controls implemented by [`../tools/kasda_deploy.py`](../tools/kasda_deploy.py).

> All vulnerability descriptions are intentionally **defensive and non-weaponized** — no credential-derivation formulas, factory PINs, live ISP hostnames, or exploit payloads are included.

---

## 1. Findings & Remediation Matrix

| ID | Finding Class | Severity | Root Cause | Mitigation Applied |
| :--- | :--- | :---: | :--- | :--- |
| **F-01** | ISP Remote Management Exposure (TR-069 / CWMP) | High | `tr69c` binds TCP `30005` and periodically phones home to `<ISP_ACS_HOST>` | Loopback-bound ACS config + `killall -9 tr69c` + kernel `INPUT` `DROP` on TCP `30005` (`! -i lo`) |
| **F-02** | Global IPv6 Firewall Bypass | High | ISP delivers global IPv6 while Broadcom's MDM IP filter rules are IPv4-only (`ipver=4`) | Disabled `radvd`/`dhcp6s` in MDM (`ipv6lancfg.cmd`), set `all/forwarding = 0`, set `ip6tables` `INPUT`/`FORWARD` policies to `DROP` |
| **F-03** | Broadcom FlowCache Fastpath Bypass | High | Hardware-offloaded flows (`pktflow.ko`) can bypass Linux netfilter inspection | Disabled and flushed FlowCache (`fc disable` / `fcctl disable` / `fc flush`) |
| **F-04** | Wi-Fi-to-Admin-Plane Pivot & Lateral Attacks | High | Default `INPUT` chain accepts ports `21/22/23/80/30005` from wireless clients; fail-open `htmlPageAuthTable` exposes diagnostic `.cmd` handlers | Enabled persistent `wlAPIsolation=1` (`wlctl ap_isolate 1`) + `5` `ebtables INPUT` `DROP` rules on `wl0` for TCP `21, 22, 23, 80, 30005` |
| **F-05** | Static Factory WPS PIN | High | Stock WPS enabled without AP lockout exposes PIN brute-force / Pixie Dust risk | Disabled WPS in MDM (`wlsecurity.wl`) + NVRAM (`wps_mode=disabled`, `wps_aplockdown=1`) + killed `wps_monitor` |
| **F-06** | Rule Precedence (`-A` vs `-I 1`) | Medium-High | Broadcom appends outgoing IP filters *after* stateful/helper rules | Prepended quarantine & DoT/DoH drops at `FORWARD` index `1` (above `urlfilter`) |
| **F-07** | DNS Bypass & Encrypted DNS Evasion | Medium-High | Clients hardcoding `8.8.8.8` / `1.1.1.1` or using DoT (`853`) / DoH (`443`) evade plain DNS filters | `nat PREROUTING` TCP/UDP `53` `REDIRECT` -> `53`, `DROP` on DoT `853` (TCP/UDP) & DoH `443` to major resolvers, backed by AdGuard DNS + 491-domain `/var/hosts` sinkhole |
| **F-08** | Deterministic MAC-Derived Factory Admin Password | Medium-High | Default password derives from a predictable slice of the device MAC address | Documented & exposed `password.html` inside `Security & Hardening` UI with reminder to rotate immediately |
| **F-09** | Legacy 3G Daemon Syslog Flooding | Low | Unused `3g -m 0` process repeatedly logs errors every few seconds, evicting real security logs | Terminated `3g` daemon at runtime to preserve circular syslog buffer |
| **F-10** | Custom Web UI DOM XSS | Medium | Earlier prototype injected DHCP hostnames & rule names via `innerHTML` | Rewrote all custom UI tables to use `textContent` and safe DOM node creation |

---

## 2. Two-Layer Ad-Blocking & Anti-Bypass Design

1. **Layer 1 — Upstream Filtering (Flash-Persistent)**: Static DNS configured to AdGuard DNS (`94.140.14.14` / `94.140.15.15`) in MDM via `dnscfg.cgi?dnsPrimary=...&dnsSecondary=...&dnsIfcsList=&dnsRefresh=1`.
2. **Layer 2 — Local `/var/hosts` Sinkhole (RAM, Self-Healing)**: `491` curated ad, analytics, mobile SDK, malvertising, and smart-TV/OS telemetry domains from [`../lists/adblock_domains.txt`](../lists/adblock_domains.txt) resolve to `0.0.0.0` locally in `<1 ms`.
3. **Anti-Bypass Enforcement**:
   - Transparent `iptables -t nat -I PREROUTING 1 -i br0 -p {tcp,udp} --dport 53 -j REDIRECT --to-ports 53` ensures IoT devices with hardcoded DNS keep working while still being filtered.
   - `DROP` rules on TCP/UDP `853` (DoT) and TCP/UDP `443` to `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`, and `149.112.112.112` (DoH) block common encrypted-DNS bypasses.
   - Persistent `Block_DNS_UDP/TCP`, `Block_DoT_853`, and `Block_DoH_*` rules remain saved in MDM flash as fallback.

---

## 3. Flash-Persistent vs. Runtime-RAM Behavior

Because the router has a single read-only SquashFS rootfs partition and no writable JFFS2 store, protections split into two tiers:

| Layer | Controls | After Reboot |
| :--- | :--- | :--- |
| **Flash-Persistent (MDM + NVRAM)** | Static AdGuard DNS, `wlAPIsolation=1`, WPS disabled, `radvd`/`dhcp6s` disabled, `urlfilter` Exclude mode, 10 `Block_*` outgoing IP filter rules | **Active automatically** |
| **Runtime RAM Overlay** | `nf_conntrack`/NAT stack (with optional fallback), `ebtables` `wl0` admin blocks, `INPUT` port `30005` drop, `FORWARD -I 1` DoT/DoH & subnet drops, Port `53` `REDIRECT`, `ip6tables` `DROP`, FlowCache disable, 491-domain `/var/hosts` sinkhole, `telemetry_daemon.sh`, `/webs` Enterprise UI | Restored in ~30s via `python tools/kasda_deploy.py` |

*(Note: After deploying runtime hardening, Broadcom's `/bin/lld2d br0` link-layer discovery daemon may respawn on wireless reloads; all critical security controls above remain enforced. Also note that stock SDK `4.12L08` management services — HTTP Basic Auth, FTP, and Telnet — are plaintext; run deployment and verification scripts only over a trusted Ethernet LAN connection on Ports 1–3.)*

---

## 4. Verifying Security Posture

Run [`../tools/verify_router.py`](../tools/verify_router.py) after deployment to verify all 13 `live_state.js` telemetry assertions, zero static query-string bugs, live DNS sinkhole resolution (`doubleclick.net -> 0.0.0.0`), blocked TCP `30005`, exact `nat PREROUTING` (`2`) and `ebtables` (`5`) rule counts, `ip6tables DROP` policies, and a single running `telemetry_daemon.sh` process.

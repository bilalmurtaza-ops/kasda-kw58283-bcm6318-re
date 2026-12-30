# 04 — Repurposing Blueprints & Hidden Broadcom SDK 4.12L URLs

Broadcom SDK `4.12L08` ships a full networking stack whose management pages are often hidden by ISP menu customizations in `menuBcm.js`. Our custom deployer re-exposes the security submenu and adds a dedicated **Firewall Gateway** menu directly in memory — without storing any proprietary Broadcom JavaScript.

---

## 1. Hidden / Unlocked Management Endpoints

| URL Endpoint | Capability | Notes |
| :--- | :--- | :--- |
| `/cfgeth.html` | Ethernet WAN Port Assignment (`eth0`–`eth3`) | Converts physical LAN Port 4 (`eth3`) into a dedicated Ethernet WAN uplink |
| `/wancfg.cmd` | WAN Service Configuration | Create IPoE (DHCP) or PPPoE WAN services over `eth3` |
| `/tr69cfg.html` | TR-069 / CWMP Management Settings | Disable periodic inform and bind to `Loopback` on owned hardware |
| `/urlfilter.cmd?action=view` | Kernel URL & Keyword Blocker (`urlfilterd`) | Persistent Exclude/Include domain & keyword lists |
| `/ratelimit.cmd?action=view` | Per-Port / Rate Limiter | Cap guest/IoT bandwidth (`qosportshaping.html` also available) |
| `/todmngr.tod?action=view` | Time-of-Day Access Schedules | Schedule automatic daily curfews per MAC address |
| `/scoutflt.cmd?action=view` | Outgoing IP Filter Rules | Persistent MDM firewall rules stored in PSI flash |
| `/scinflt.cmd?action=view` | Incoming IP Filter Rules | Restored in sidebar by `kasda_deploy.py` |
| `/dlnacfg.html` | Broadcom Digital Media Server (DLNA) | Built-in USB media streaming server |
| `/ippcfg.html` | IPP USB Print Server | Share a USB printer over HTTP (`:631`) |
| `/3g.html` | USB 3G/4G Cellular Modem Setup | Built-in modem dialer (unused in Ethernet firewall mode) |
| `/password.html` | Change Admin Password | Direct link added under **Security & Hardening** |

*(Also present in firmware binaries: `/bin/vlanctl`, `/bin/ethswctl`, `/bin/racoon` + `/bin/setkey` for IPsec VPN, and USB 2.0 host drivers.)*

---

## 2. Repurposing Modes

### Mode A: Isolated Ethernet Firewall & IoT Sandbox *(Implemented by `tools/kasda_deploy.py`)*
1. Configure `eth3` (LAN Port 4) as Ethernet WAN (`IPoE` / DHCP client) via `/cfgeth.html` + `/wancfg.cmd`.
2. Connect LAN Port 4 to your primary home router/ONT (`192.168.1.x`).
3. Keep untrusted IoT devices, smart TVs, or guest devices on LAN Ports 1–3 (`192.168.10.x`) and Wi-Fi (`ap_isolate=1`).
4. Run `python tools/kasda_deploy.py` from a PC wired to LAN Port 1–3.

### Mode B: Simple Wi-Fi Access Point & 4-Port Switch
1. Open `/lancfg2.html`, disable DHCP server, and assign an unused static IP on your primary LAN subnet.
2. Configure SSID and WPA2-PSK via `/wlcfg.html` and `/wlsecurity.html`.
3. Connect an uplink Ethernet cable from your main router to any LAN port.

---

## 3. Custom Enterprise Web Console (`webui/`)

Our 10 original HTML/CSS files replace the legacy frameset with a clean Light & OLED Dark Mode interface (`84px` telemetry header, monospace policy badges, XSS-safe DOM rendering, zero external CDN dependencies):

1. **Status & Telemetry (`firewall_status.html`)** — Polls `live_state.js` every `10s` (uptime, free RAM, WAN link/bytes, DNS sinkhole count, live `iptables` drop counters, subsystem health).
2. **Firewall & Quarantine (`firewall_rules.html`)** — Async manager for `scoutflt.cmd` outgoing filter rules.
3. **DNS & Ad-Block Shield (`firewall_dns.html`)** — Fixed Broadcom `dnscfg.cgi` form (`dnsIfcsList=&dnsRefresh=1`), preset profiles, live sinkhole stats, and `urlfilter.cmd` integration.
4. **Clients & Bandwidth (`firewall_devices.html`)** — Live DHCP leases (`dhcpinfo.html`) + Wi-Fi station list (`wlstationlist.cmd`) + shortcuts to rate limiting and schedules.
5. **Security & Hardening (`firewall_hardening.html`)** — Live 10-point security verification checklist + direct link to `password.html`.

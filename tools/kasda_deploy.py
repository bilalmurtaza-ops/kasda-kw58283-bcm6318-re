#!/usr/bin/env python3
"""Portable 5-phase idempotent hardening, DNS sinkhole & Web UI deployer for
Kasda KW58283 (Broadcom BCM6318 / SDK 4.12L08).

Credentials and target subnets are loaded from CLI flags, environment variables,
or an optional `.env` file in the repository root. Never hardcode passwords.
"""

import argparse
import base64
import ftplib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import socket
import struct
import sys
import time
import urllib.parse
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
WEBUI_DIR = REPO_ROOT / 'webui'
ADBLOCK_LIST = REPO_ROOT / 'lists' / 'adblock_domains.txt'

UI_FILES = [
    'colors.css',
    'stylemain.css',
    'logo.html',
    'main.html',
    'menu.html',
    'firewall_status.html',
    'firewall_rules.html',
    'firewall_dns.html',
    'firewall_devices.html',
    'firewall_hardening.html',
]

FIREWALL_MENU_JS = """   foldersTree = gFld('', 'firewall_status.html');
   // === Firewall Gateway Menu ===
   var nodeFirewallPro = insFld(foldersTree, gFld('Firewall Gateway', 'firewall_status.html'));
   insDoc(nodeFirewallPro, gLnk('R', 'Status & Telemetry', 'firewall_status.html'));
   insDoc(nodeFirewallPro, gLnk('R', 'Firewall & Quarantine', 'firewall_rules.html'));
   insDoc(nodeFirewallPro, gLnk('R', 'DNS & Ad-Block Shield', 'firewall_dns.html'));
   insDoc(nodeFirewallPro, gLnk('R', 'Clients & Bandwidth', 'firewall_devices.html'));
   insDoc(nodeFirewallPro, gLnk('R', 'Security & Hardening', 'firewall_hardening.html'));
   insDoc(nodeFirewallPro, gLnk('R', 'URL & Keyword Blocker', 'urlfilter.cmd?action=view'));
   insDoc(nodeFirewallPro, gLnk('R', 'Bandwidth Limiter', 'ratelimit.cmd?action=view'));
   insDoc(nodeFirewallPro, gLnk('R', 'Access Schedules', 'todmngr.tod?action=view'));"""

DOH_RESOLVERS = ['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112']

TELEMETRY_DAEMON_TEMPLATE = r"""#!/bin/sh
# Pure BusyBox v1.17.2 ash telemetry & ad-block self-healing daemon.
# Uses ONLY ash built-ins + cat, cp, grep, ps, ifconfig, iptables, ip6tables,
# ebtables, wlctl, and nvram (no awk/sed/cut/mv/wc required).
trap "" 1

ONT_SUBNET="__ONT_SUBNET__"
AP_SUBNET="__AP_SUBNET__"
LAN_DEFAULT="__ROUTER_IP__"
CHECK_DOMAIN="__CHECK_DOMAIN__"

json_escape() {
  # Pure BusyBox v1.17.2 ash JSON string escaper (no sed/tr/printf required).
  _s="$1"
  _j=""
  while [ "x$_s" != "x" ]; do
    _c=${_s%"${_s#?}"}
    _s=${_s#?}
    case "$_c" in
      '\') _j="${_j}\\\\" ;;
      '"') _j="${_j}\\\"" ;;
      '	') _j="${_j} " ;;
      *) _j="${_j}${_c}" ;;
    esac
  done
  JOUT="$_j"
}

collect_once() {
  # 1. Uptime & RAM
  read up_raw _ < /proc/uptime
  uptime_sec=${up_raw%%.*}
  [ -z "$uptime_sec" ] && uptime_sec=0

  mem_total_kb=59940
  mem_free_kb=0
  while read k v _; do
    case "$k" in
      MemTotal:) mem_total_kb=$v ;;
      MemFree:) mem_free_kb=$v; break ;;
    esac
  done < /proc/meminfo

  # 2. WAN interface (eth3.1 / eth3)
  wan_if="eth3.1"
  wan_up=0
  wan_ip="0.0.0.0"
  if_out=$(ifconfig eth3.1 2>/dev/null)
  if [ -z "$if_out" ]; then
    wan_if="eth3"
    if_out=$(ifconfig eth3 2>/dev/null)
  fi
  case "$if_out" in
    *"RUNNING"*) wan_up=1 ;;
  esac
  case "$if_out" in
    *"inet addr:"*)
      tmp=${if_out#*inet addr:}
      wan_ip=${tmp%% *}
      ;;
  esac

  wan_rx_bytes=0
  wan_tx_bytes=0
  while IFS=: read dev stats; do
    case "$dev" in
      *eth3.1) set -- $stats; wan_rx_bytes=${1:-0}; wan_tx_bytes=${9:-0}; break ;;
      *eth3) set -- $stats; wan_rx_bytes=${1:-0}; wan_tx_bytes=${9:-0} ;;
    esac
  done < /proc/net/dev

  # 3. LAN IP
  lan_ip="$LAN_DEFAULT"
  br_out=$(ifconfig br0 2>/dev/null)
  case "$br_out" in
    *"inet addr:"*)
      tmp=${br_out#*inet addr:}
      lan_ip=${tmp%% *}
      ;;
  esac

  # 4. DNS & local ad-block sinkhole self-heal
  dns_primary=""
  dns_secondary=""
  if [ -f /var/dnsinfo.conf ]; then
    while IFS=';' read _ _ c3 _; do
      case "$c3" in
        *,*)
          p=${c3#,}
          dns_primary=${p%%,*}
          p2=${p#*,}
          dns_secondary=${p2%%,*}
          break
          ;;
      esac
    done < /var/dnsinfo.conf
  fi

  if [ -n "$CHECK_DOMAIN" ] && [ -f /var/tmp/adblock.hosts ] && ! grep -qF "0.0.0.0 ${CHECK_DOMAIN}" /var/hosts 2>/dev/null; then
    cat /var/tmp/adblock.hosts >> /var/hosts
    killall dnsproxy 2>/dev/null
    sleep 1
    ps > /var/tmp/.ps_dns
    grep -q 'dnsproxy' /var/tmp/.ps_dns || /bin/dnsproxy >/dev/null 2>&1 &
  fi

  sinkhole_domains=$(grep -c '^0\.0\.0\.0 ' /var/hosts 2>/dev/null)
  [ -z "$sinkhole_domains" ] && sinkhole_domains=0

  # 5. Live netfilter counters
  drop_ont_pkts=0
  drop_ap_pkts=0
  drop_dot_pkts=0
  drop_doh_pkts=0
  iptables -L FORWARD -n -v -x 2>/dev/null > /var/tmp/.ipt_fwd
  while read pkts bytes target prot opt indev outdev src dst rest; do
    case "$pkts" in
      ''|*[!0-9]*) continue ;;
    esac
    [ "$target" = "DROP" ] || continue
    case "$dst" in
      "$ONT_SUBNET") drop_ont_pkts=$((drop_ont_pkts + pkts)) ;;
      "$AP_SUBNET") drop_ap_pkts=$((drop_ap_pkts + pkts)) ;;
      __DOH_CASE__)
        case "$rest" in
          *dpt:443*) drop_doh_pkts=$((drop_doh_pkts + pkts)) ;;
        esac
        ;;
    esac
    case "$rest" in
      *dpt:853*) drop_dot_pkts=$((drop_dot_pkts + pkts)) ;;
    esac
  done < /var/tmp/.ipt_fwd

  dns_redirect_pkts=0
  nat_loaded=0
  if grep -q '^iptable_nat ' /proc/modules 2>/dev/null; then
    nat_loaded=1
    iptables -t nat -L PREROUTING -n -v -x 2>/dev/null > /var/tmp/.ipt_nat
    while read pkts bytes target prot opt indev outdev src dst rest; do
      case "$pkts" in
        ''|*[!0-9]*) continue ;;
      esac
      [ "$target" = "REDIRECT" ] || continue
      case "$rest" in
        *dpt:53*) dns_redirect_pkts=$((dns_redirect_pkts + pkts)) ;;
      esac
    done < /var/tmp/.ipt_nat
  fi

  conntrack_loaded=0
  grep -q '^nf_conntrack ' /proc/modules 2>/dev/null && conntrack_loaded=1

  # 6. Bridge, IPv6, FlowCache, Wireless & Daemons
  eb_cnt=$(ebtables -L INPUT 2>/dev/null | grep -c 'j DROP')
  [ -z "$eb_cnt" ] && eb_cnt=0
  wifi_admin_blocked=0
  [ "$eb_cnt" -ge 5 ] && wifi_admin_blocked=1

  ipv6_locked=0
  read ip6_fwd < /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null
  if [ "$ip6_fwd" = "0" ] && ip6tables -L FORWARD -n 2>/dev/null | grep -q 'Chain FORWARD (policy DROP)'; then
    ipv6_locked=1
  fi

  fcache_disabled=0
  [ -f /var/tmp/fcache_disabled ] && fcache_disabled=1

  wifi_ssid=$(nvram get wl0_ssid 2>/dev/null)
  [ -z "$wifi_ssid" ] && wifi_ssid="Firewall"
  wps_mode=$(nvram get wps_mode 2>/dev/null)
  [ -z "$wps_mode" ] && wps_mode="unknown"
  case "$wps_lockdown" in
    ''|*[!0-9]*) wps_lockdown=0 ;;
  esac
  wifi_ap_isolate=$(wlctl ap_isolate 2>/dev/null)
  wifi_ap_isolate=${wifi_ap_isolate##* }
  [ -z "$wifi_ap_isolate" ] && wifi_ap_isolate=$(nvram get wl0_ap_isolate 2>/dev/null)
  case "$wifi_ap_isolate" in
    1) wifi_ap_isolate=1 ;;
    *) wifi_ap_isolate=0 ;;
  esac

  ps > /var/tmp/.ps_all
  tr69c_running=0; grep -q 'tr69c' /var/tmp/.ps_all && tr69c_running=1
  modem3g_running=0
  if grep -q '[/ ]3g$' /var/tmp/.ps_all || grep -q '[/ ]3g ' /var/tmp/.ps_all; then
    modem3g_running=1
  fi
  radvd_running=0; grep -q 'radvd' /var/tmp/.ps_all && radvd_running=1
  wps_running=0; grep -q 'wps_monitor' /var/tmp/.ps_all && wps_running=1

  port_30005_blocked=0
  iptables -L INPUT -n 2>/dev/null | grep -q 'dpt:30005' && port_30005_blocked=1

  json_escape "$wan_if"; j_wan_if="$JOUT"
  json_escape "$wan_ip"; j_wan_ip="$JOUT"
  json_escape "$lan_ip"; j_lan_ip="$JOUT"
  json_escape "$dns_primary"; j_dns1="$JOUT"
  json_escape "$dns_secondary"; j_dns2="$JOUT"
  json_escape "$wifi_ssid"; j_ssid="$JOUT"
  json_escape "$wps_mode"; j_wps="$JOUT"

  cat <<EOF > /var/tmp/live_state.js
{
  "uptime_sec": ${uptime_sec:-0},
  "mem_total_kb": ${mem_total_kb:-59940},
  "mem_free_kb": ${mem_free_kb:-0},
  "wan_if": "${j_wan_if}",
  "wan_up": ${wan_up},
  "wan_ip": "${j_wan_ip}",
  "wan_rx_bytes": ${wan_rx_bytes:-0},
  "wan_tx_bytes": ${wan_tx_bytes:-0},
  "lan_ip": "${j_lan_ip}",
  "dns_primary": "${j_dns1}",
  "dns_secondary": "${j_dns2}",
  "sinkhole_domains": ${sinkhole_domains:-0},
  "dns_redirect_pkts": ${dns_redirect_pkts:-0},
  "drop_ont_pkts": ${drop_ont_pkts:-0},
  "drop_ap_pkts": ${drop_ap_pkts:-0},
  "drop_dot_pkts": ${drop_dot_pkts:-0},
  "drop_doh_pkts": ${drop_doh_pkts:-0},
  "wifi_ssid": "${j_ssid}",
  "wifi_ap_isolate": ${wifi_ap_isolate},
  "wps_mode": "${j_wps}",
  "wps_lockdown": ${wps_lockdown:-0},
  "wifi_admin_blocked": ${wifi_admin_blocked},
  "ipv6_locked": ${ipv6_locked},
  "fcache_disabled": ${fcache_disabled},
  "tr69c_running": ${tr69c_running},
  "port_30005_blocked": ${port_30005_blocked},
  "modem3g_running": ${modem3g_running},
  "radvd_running": ${radvd_running},
  "wps_running": ${wps_running},
  "conntrack_loaded": ${conntrack_loaded},
  "nat_loaded": ${nat_loaded}
}
EOF
  cp /var/tmp/live_state.js /webs/live_state.js
}

if [ "$1" = "once" ]; then
  collect_once
  exit 0
fi

while true; do
  collect_once
  sleep 10
done
"""


def load_dotenv(path):
    """Minimal zero-dependency .env loader (does not overwrite existing env vars)."""
    if not path.is_file():
        return
    for line in path.read_text(encoding='utf-8').splitlines():
        s = line.strip()
        if not s or s.startswith('#') or '=' not in s:
            continue
        k, v = s.split('=', 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


def load_adblock_domains(path):
    domains = []
    seen = set()
    for line in path.read_text(encoding='utf-8').splitlines():
        s = line.strip().lower()
        if not s or s.startswith('#'):
            continue
        if s not in seen:
            seen.add(s)
            domains.append(s)
    return sorted(domains)


def extract_session_key(html):
    m = re.search(r"sessionKey\s*=\s*['\"]?(\d+)", html)
    return m.group(1) if m else ''


def get_js_var(html, name, default=''):
    m = re.search(rf"var\s+{name}\s*=\s*'([^']*)'", html)
    return m.group(1) if m else default


def patch_menu_bcm_js(stock_js):
    """Clean-room in-memory patch of the router's own menuBcm.js.
    Avoids redistributing any proprietary Broadcom JavaScript in this repository.
    """
    if 'Firewall Gateway' in stock_js:
        return stock_js, False

    patched = stock_js

    # 1. Restore Broadcom Security / IP Filtering submenu if commented out by ISP,
    #    and remove the redundant stock nodeFirewall line to prevent duplicate folders.
    uncomment_sec_re = re.compile(
        r'^[ \t]*//[ \t]*(nodeFirewall\s*=\s*insFld\(nodeAdvancedSetup,\s*gFld\(getMenuTitle\(MENU_SC_SECURITY\).*)$',
        re.M,
    )
    patched, sec_restored = uncomment_sec_re.subn(r'      \1', patched, count=1)
    if sec_restored:
        dup_sec_re = re.compile(
            r"^[ \t]*nodeFirewall\s*=\s*insFld\(nodeAdvancedSetup,\s*gFld\(getMenuTitle\(MENU_SC_SECURITY\),\s*'scmacflt\.cmd\?action=view'\)\);\r?\n",
            re.M,
        )
        patched = dup_sec_re.sub('', patched, count=1)

    for pattern in (
        r'^[ \t]*//[ \t]*(nodeIpFlt\s*=\s*insFld\(nodeFirewall,\s*gFld\(getMenuTitle\(MENU_SC_IP_FILTER\).*)$',
        r'^[ \t]*//[ \t]*(insDoc\(nodeIpFlt,\s*gLnk\(.*MENU_SC_OUTGOING.*\);)$',
        r'^[ \t]*//[ \t]*(insDoc\(nodeIpFlt,\s*gLnk\(.*MENU_SC_INCOMING.*\);)$',
    ):
        patched = re.sub(pattern, r'      \1', patched, flags=re.M)

    # 2. Point root frame to firewall_status.html and prepend Firewall Gateway menu
    anchor_re = re.compile(r"^[ \t]*foldersTree\s*=\s*gFld\('',\s*'info\.html'\);", re.M)
    if anchor_re.search(patched):
        patched = anchor_re.sub(FIREWALL_MENU_JS, patched, count=1)
    else:
        raise RuntimeError("Could not locate foldersTree anchor in router's menuBcm.js")

    return patched, True


class RouterClient:
    def __init__(self, host, user, password):
        self.host = host
        self.user = user
        self.password = password
        self._auth = base64.b64encode(f'{user}:{password}'.encode('ascii')).decode('ascii')

    def http_get_bytes(self, path, timeout=8):
        req = urllib.request.Request(f'http://{self.host}/{path}', headers={'Authorization': 'Basic ' + self._auth})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()

    def http_get(self, path, timeout=8):
        return self.http_get_bytes(path, timeout=timeout).decode('ascii', errors='ignore')

    def ftp_upload_bytes(self, remote_path, raw_bytes):
        ftp = ftplib.FTP(self.host, timeout=10)
        ftp.login(self.user, self.password)
        ftp.storbinary(f'STOR {remote_path}', io.BytesIO(raw_bytes))
        ftp.quit()

    def ftp_upload_file(self, local_path, remote_path):
        ftp = ftplib.FTP(self.host, timeout=10)
        ftp.login(self.user, self.password)
        with open(local_path, 'rb') as fp:
            ftp.storbinary(f'STOR {remote_path}', fp)
        ftp.quit()

    def telnet(self):
        return TelnetClient(self.host, self.user, self.password)


class TelnetClient:
    def __init__(self, host, user, password):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.settimeout(8)
        self.s.connect((host, 23))
        self.read_until('Login: ')
        self.s.sendall(user.encode('ascii') + b'\n')
        self.read_until('Password: ')
        self.s.sendall(password.encode('ascii') + b'\n')
        self.read_until('> ')

    def read_until(self, expected, timeout=6):
        buf = ''
        start = time.time()
        while time.time() - start < timeout:
            try:
                chunk = self.s.recv(4096).decode('ascii', errors='ignore')
                if not chunk:
                    break
                buf += chunk
                if expected in buf:
                    return buf
            except socket.timeout:
                break
        return buf

    def cli(self, cmd, timeout=5):
        self.s.sendall(cmd.encode('ascii') + b'\n')
        return self.read_until('> ', timeout=timeout)

    def enter_sh(self):
        self.s.sendall(b'sh\n')
        return self.read_until('# ', timeout=5)

    def sh(self, cmd, timeout=8):
        self.s.sendall(cmd.encode('ascii') + b'\n')
        return self.read_until('# ', timeout=timeout)

    def close(self):
        self.s.close()


def query_dns_a(domain, server, port=53, timeout=3):
    tx_id = 0x1234
    qname = b''.join(bytes([len(p)]) + p.encode('ascii') for p in domain.split('.')) + b'\x00'
    pkt = struct.pack('!HHHHHH', tx_id, 0x0100, 1, 0, 0, 0) + qname + struct.pack('!HH', 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (server, port))
        resp, _ = s.recvfrom(1024)
        if len(resp) < 12:
            return None
        qdcount, ancount = struct.unpack('!HH', resp[4:8])
        if ancount < 1:
            return None
        pos = 12
        for _ in range(qdcount):
            while pos < len(resp):
                ln = resp[pos]
                if ln == 0:
                    pos += 1
                    break
                if (ln & 0xC0) == 0xC0:
                    pos += 2
                    break
                pos += 1 + ln
            pos += 4
        for _ in range(ancount):
            if pos >= len(resp):
                break
            while pos < len(resp):
                ln = resp[pos]
                if ln == 0:
                    pos += 1
                    break
                if (ln & 0xC0) == 0xC0:
                    pos += 2
                    break
                pos += 1 + ln
            rtype, _, _, rdlen = struct.unpack('!HHIH', resp[pos:pos + 10])
            pos += 10
            if rtype == 1 and rdlen == 4:
                return socket.inet_ntoa(resp[pos:pos + 4])
            pos += rdlen
        return None
    finally:
        s.close()


def phase_a_flash_persistence(client, args):
    print('[Phase A] Configuring persistent MDM rules, URL filter Exclude mode, DNS & NVRAM...')

    # 1. URL Filter mode Exclude
    uf_html = client.http_get('urlfilter.cmd?action=view')
    sk = extract_session_key(uf_html)
    if "if ( 'Exclude' == 'Exclude' )" not in uf_html and sk:
        client.http_get(f'urlfilter.cmd?action=save&listtype=Exclude&sessionKey={sk}')
        print('  -> Enabled persistent URL Filter mode: Exclude')
    else:
        print('  -> URL Filter mode Exclude already set')

    # 2. Persistent Outgoing IP Filters
    sc_html = client.http_get('scoutflt.cmd?action=view')
    sk = extract_session_key(sc_html)
    existing = set(re.findall(r"name=['\"]rml['\"]\s+value=['\"]([^'\"]+)['\"]", sc_html))
    lan_prefix = str(ipaddress.IPv4Network(f'{args.host}/24', strict=False))

    rules = [
        ('Block_ONT', '4', '4', lan_prefix, args.ont_subnet, ''),
        ('Block_AP', '4', '4', lan_prefix, args.ap_subnet, ''),
        ('Block_DNS_UDP', '4', '2', lan_prefix, '', '53'),
        ('Block_DNS_TCP', '4', '1', lan_prefix, '', '53'),
        ('Block_DoT_853', '4', '1', lan_prefix, '', '853'),
        ('Block_DoH_CF1', '4', '1', lan_prefix, '1.1.1.1', '443'),
        ('Block_DoH_CF2', '4', '1', lan_prefix, '1.0.0.1', '443'),
        ('Block_DoH_GG1', '4', '1', lan_prefix, '8.8.8.8', '443'),
        ('Block_DoH_GG2', '4', '1', lan_prefix, '8.8.4.4', '443'),
        ('Block_DoH_Q9', '4', '1', lan_prefix, '9.9.9.9', '443'),
    ]

    added = 0
    for name, ipver, proto, src, dst, dport in rules:
        if name in existing:
            continue
        if not sk:
            sc_html = client.http_get('scoutflt.cmd?action=view')
            sk = extract_session_key(sc_html)
        qs = f'action=add&fltName={urllib.parse.quote(name)}&ipver={ipver}&protocol={proto}'
        if src:
            qs += f'&srcAddr={urllib.parse.quote(src)}'
        if dst:
            qs += f'&dstAddr={urllib.parse.quote(dst)}'
        if dport:
            qs += f'&dstPort={urllib.parse.quote(dport)}'
        qs += f'&sessionKey={sk}'
        sc_html = client.http_get('scoutflt.cmd?' + qs)
        sk = extract_session_key(sc_html)
        added += 1
        print(f'  -> Added persistent MDM rule: {name}')
    print(f'  -> MDM outgoing filter sync complete ({added} newly added, {len(rules)} total expected)')

    # 3. Static AdGuard DNS in MDM
    dns_html = client.http_get('dnscfg.html')
    d1 = get_js_var(dns_html, 'dns1')
    d2 = get_js_var(dns_html, 'dns2')
    if d1 != '94.140.14.14' or d2 != '94.140.15.15':
        sk = extract_session_key(dns_html)
        client.http_get(f'dnscfg.cgi?dnsPrimary=94.140.14.14&dnsSecondary=94.140.15.15&dnsIfcsList=&dnsRefresh=1&sessionKey={sk}')
        print('  -> Configured static AdGuard DNS 94.140.14.14 / 94.140.15.15 in MDM')
    else:
        print('  -> Static AdGuard DNS 94.140.14.14 / 94.140.15.15 already active in MDM')

    # 4. Disable IPv6 radvd & dhcp6s persistently in MDM Flash
    ip6_html = client.http_get('ipv6lancfg.html')
    if get_js_var(ip6_html, 'enblRadvdaemon') == '1' or get_js_var(ip6_html, 'enblDhcps') == '1':
        sk = extract_session_key(ip6_html)
        id_s = get_js_var(ip6_html, 'IntfIDStart', '0:0:0:2')
        id_e = get_js_var(ip6_html, 'IntfIDEnd', '0:0:0:254')
        lease = get_js_var(ip6_html, 'dhcp6Lease', '24')
        a6 = get_js_var(ip6_html, 'intfAddress6', '')
        qs = (
            f'action=savapply&enblRadvd=0&enblDhcp6s=0&enblRadvdUla=0&enblDhcp6sStateful=0'
            f'&ipv6IntfIDStart={urllib.parse.quote(id_s)}&ipv6IntfIDEnd={urllib.parse.quote(id_e)}'
            f'&dhcp6LeasedTime={urllib.parse.quote(lease)}&lanIntfAddr6={urllib.parse.quote(a6)}'
            f'&ipv6UlaRandom=1&ipv6UlaPrefix=&ipv6UlaPlt=-1&ipv6UlaVlt=-1'
            f'&enblMldSnp=0&enblMldMode=0&sessionKey={sk}'
        )
        client.http_get('ipv6lancfg.cmd?' + qs)
        time.sleep(2)
        print('  -> Disabled IPv6 radvd & dhcp6s persistently in MDM')
    else:
        print('  -> IPv6 radvd & dhcp6s already disabled in MDM')

    # 5. Enable Wi-Fi AP Client Isolation persistently via wlcfg.wl
    wl_html = client.http_get('wlcfg.html')
    if get_js_var(wl_html, 'apIsolation', '0') != '1':
        sk = extract_session_key(wl_html)
        ssid = get_js_var(wl_html, 'ssid', 'Firewall')
        country = get_js_var(wl_html, 'country', 'US')
        max_assoc = get_js_var(wl_html, 'maxAssoc', '16')
        hide = get_js_var(wl_html, 'hide', '0')
        dis_wme = get_js_var(wl_html, 'disableWme', '0')
        enb_wmf = get_js_var(wl_html, 'enableWmf', '1')
        qs = (
            f'wlSsidIdx=0&wlEnableHspot=0&wlEnbl=1&wlHide={hide}&wlAPIsolation=1'
            f'&wlSsid={urllib.parse.quote(ssid)}&wlCountry={urllib.parse.quote(country)}'
            f'&wlMaxAssoc={urllib.parse.quote(max_assoc)}&wlDisableWme={dis_wme}&wlEnableWmf={enb_wmf}'
            f'&wlEnableHspot_wl0v0=0&wlSyncNvram=1&sessionKey={sk}'
        )
        client.http_get('wlcfg.wl?' + qs)
        time.sleep(2)
        print('  -> Enabled persistent Wi-Fi AP Client Isolation via wlcfg.wl')
    else:
        print('  -> Wi-Fi AP Client Isolation already enabled in MDM')

    # 6. Disable WPS persistently via wlsecurity.wl (never hardcode a WPA PSK)
    wsec_html = client.http_get('wlsecurity.html')
    if get_js_var(wsec_html, 'WscMode') != 'disabled':
        psk = get_js_var(wsec_html, 'wpaPskKey', '') or os.environ.get('KASDA_WIFI_PSK', '')
        if not psk:
            print('  [WARN] Skipping wlsecurity.wl WPS change (could not read wpaPskKey and KASDA_WIFI_PSK is unset).')
            print('         NVRAM WPS lockdown will still be applied below.')
        else:
            sk = extract_session_key(wsec_html)
            gtkrekey = get_js_var(wsec_html, 'wpaGTKRekey', '0')
            netreauth = get_js_var(wsec_html, 'varNetReauth', '36000')
            qs = (
                f'wl_wsc_mode=disabled&wl_wsc_reg=disabled&wsc_config_state=1'
                f'&wlAuthMode=psk2&wlAuth=0&wlWpaPsk={urllib.parse.quote(psk)}'
                f'&wlWpaGtkRekey={gtkrekey}&wlNetReauth={netreauth}'
                f'&wlWpa=aes&wlWep=disabled&wlPreauth=0&wlSsidIdx=0&wlSyncNvram=1&sessionKey={sk}'
            )
            client.http_get('wlsecurity.wl?' + qs)
            time.sleep(2)
            print('  -> Disabled WPS persistently via wlsecurity.wl')
    else:
        print('  -> WPS already disabled in MDM')

    # 7. Persistent NVRAM WPS disable & AP isolation + CLI save
    tc = client.telnet()
    tc.cli('save')
    tc.enter_sh()
    tc.sh(
        'nvram set wps_mode=disabled; nvram set wl0_wps_mode=disabled; '
        'nvram set wps_aplockdown=1; nvram set lan_wps_reg=disabled; '
        'nvram set wl_wps_reg=disabled; nvram set wl0_ap_isolate=1; '
        'nvram commit; wlctl ap_isolate 1'
    )
    tc.close()
    print('  -> NVRAM WPS disabled, AP Client Isolation committed, MDM saved to flash.')


def phase_b_conntrack_and_modules(client, conntrack_ko=None):
    print('[Phase B] Loading full netfilter stack (with optional nf_conntrack.ko fallback)...')
    tc = client.telnet()
    tc.enter_sh()
    tc.sh('mount -o remount,size=4M /var')
    mods_out = tc.sh('cat /proc/modules')
    need_ct = 'nf_conntrack ' not in mods_out
    if need_ct:
        out = tc.sh('insmod /lib/modules/2.6.30/kernel/net/netfilter/nf_conntrack.ko 2>&1; echo INSMOD_RC=$?')
        if 'INSMOD_RC=0' in out:
            print('  -> Loaded onboard nf_conntrack.ko cleanly')
            need_ct = False

    if need_ct:
        tc.close()
        if not conntrack_ko or not os.path.isfile(conntrack_ko):
            raise RuntimeError(
                'Onboard nf_conntrack.ko failed to load (possible RAM pressure or corrupted SquashFS block). '
                'Re-run with --conntrack-ko <path-to-clean-nf_conntrack.ko>.'
            )
        client.ftp_upload_file(conntrack_ko, '/var/tmp/nf_conntrack.ko')
        tc = client.telnet()
        tc.enter_sh()
        out = tc.sh('insmod /var/tmp/nf_conntrack.ko 2>&1; echo INSMOD_RC=$?; rm -f /var/tmp/nf_conntrack.ko')
        if 'INSMOD_RC=0' not in out:
            tc.close()
            raise RuntimeError(f'Failed to insmod fallback nf_conntrack.ko: {out}')
        print(f'  -> Loaded fallback nf_conntrack.ko from {conntrack_ko}')

    modules = [
        '/lib/modules/2.6.30/kernel/net/ipv4/netfilter/nf_defrag_ipv4.ko',
        '/lib/modules/2.6.30/kernel/net/ipv4/netfilter/nf_conntrack_ipv4.ko',
        '/lib/modules/2.6.30/kernel/net/ipv4/netfilter/nf_nat.ko',
        '/lib/modules/2.6.30/kernel/net/ipv4/netfilter/iptable_nat.ko',
        '/lib/modules/2.6.30/kernel/net/ipv4/netfilter/ipt_REDIRECT.ko',
        '/lib/modules/2.6.30/kernel/net/ipv4/netfilter/ipt_MASQUERADE.ko',
        '/lib/modules/2.6.30/kernel/net/netfilter/xt_state.ko',
        '/lib/modules/2.6.30/kernel/net/netfilter/xt_limit.ko',
        '/lib/modules/2.6.30/kernel/net/ipv4/netfilter/ipt_LOG.ko',
        '/lib/modules/2.6.30/kernel/net/ipv6/netfilter/ip6table_filter.ko',
    ]
    for mod in modules:
        tc.sh(f'insmod {mod} 2>/dev/null')
    loaded = tc.sh('cat /proc/modules')
    tc.close()
    for req_mod in ['nf_conntrack ', 'nf_nat ', 'iptable_nat ', 'ipt_REDIRECT ', 'xt_state ', 'ip6table_filter ']:
        if req_mod not in loaded:
            raise RuntimeError(f'Required kernel module failed to load: {req_mod.strip()}')
    print('  -> Verified NAT, REDIRECT, conntrack, state, and ip6table_filter modules active')


def phase_c_kernel_hardening(client, args):
    print('[Phase C] Applying idempotent kernel, ebtables, FlowCache, IPv6, and daemon hardening...')
    tc = client.telnet()
    tc.enter_sh()

    # 1. Stealth-drop TR-069 port 30005 on all non-loopback interfaces + Wi-Fi Admin Plane Lockdown
    tc.sh(
        'while iptables -D INPUT ! -i lo -p tcp --dport 30005 -j DROP 2>/dev/null; do :; done; '
        'while iptables -D INPUT -i ! lo -p tcp --dport 30005 -j DROP 2>/dev/null; do :; done; '
        '(iptables -I INPUT 1 ! -i lo -p tcp --dport 30005 -j DROP 2>/dev/null || '
        'iptables -I INPUT 1 -i ! lo -p tcp --dport 30005 -j DROP); '
        'ebtables -F INPUT; for p in 21 22 23 80 30005; do ebtables -A INPUT -i wl0 -p IPv4 --ip-proto 6 --ip-dport $p -j DROP; done'
    )

    # 2. Precedence-enforced FORWARD rules (delete prior instance first -> zero duplicates)
    fwd_rules = []
    for ip in DOH_RESOLVERS:
        fwd_rules.append(f'-i br0 -p udp -d {ip} --dport 443 -j DROP')
        fwd_rules.append(f'-i br0 -p tcp -d {ip} --dport 443 -j DROP')
    fwd_rules.extend([
        '-i br0 -p udp --dport 853 -j DROP',
        '-i br0 -p tcp --dport 853 -j DROP',
        f'-i br0 -d {shlex.quote(args.ap_subnet)} -j DROP',
        f'-i br0 -d {shlex.quote(args.ont_subnet)} -j DROP',
    ])
    for r in fwd_rules:
        tc.sh(f'while iptables -D FORWARD {r} 2>/dev/null; do :; done; iptables -I FORWARD 1 {r}')

    # 3. Transparent DNS NAT Redirect
    for p in ('tcp', 'udp'):
        tc.sh(
            f'while iptables -t nat -D PREROUTING -i br0 -p {p} --dport 53 -j REDIRECT --to-ports 53 2>/dev/null; do :; done; '
            f'iptables -t nat -I PREROUTING 1 -i br0 -p {p} --dport 53 -j REDIRECT --to-ports 53'
        )

    # 4. Disable FlowCache hardware fastpath bypass
    tc.sh('fc disable 2>/dev/null; fcctl disable 2>/dev/null; fc flush 2>/dev/null; fcctl flush 2>/dev/null; echo 1 > /var/tmp/fcache_disabled')

    # 5. Complete IPv6 lockdown
    tc.sh('echo 0 > /proc/sys/net/ipv6/conf/all/forwarding; killall radvd 2>/dev/null; ip6tables -F; ip6tables -P FORWARD DROP; ip6tables -P INPUT DROP; ip6tables -A INPUT -i lo -j ACCEPT')

    # 6. Terminate unused / exposed daemons
    tc.sh('killall -9 tr69c 2>/dev/null; killall 3g wps_monitor lld2d radvd 2>/dev/null')
    tc.close()
    print('  -> Runtime hardening applied.')


def phase_d_local_adblock(client, args):
    print('[Phase D] Installing local ad & telemetry sinkhole in /var/hosts...')
    unique_domains = load_adblock_domains(ADBLOCK_LIST)
    adblock_content = ''.join(f'0.0.0.0 {d}\n' for d in unique_domains).encode('ascii')

    tc = client.telnet()
    tc.enter_sh()
    hosts_now = tc.sh('cat /var/hosts 2>/dev/null')
    tc.close()

    base_lines = []
    seen = set()
    for default_line in ['127.0.0.1       localhost', f'{args.host}    MyRouter', f'{args.host}    MyRouter.Home']:
        key = ' '.join(default_line.split())
        if key not in seen:
            base_lines.append(default_line)
            seen.add(key)

    for line in hosts_now.splitlines():
        ls = line.strip()
        if not ls or ls.startswith('cat ') or ls == '#' or ls.startswith('# '):
            continue
        if ls.startswith('0.0.0.0 ') or ls.startswith('0.0.0.0\t'):
            continue
        parts = ls.split()
        if len(parts) >= 2 and re.match(r'^\d+\.\d+\.\d+\.\d+$', parts[0]):
            key = ' '.join(parts)
            if key not in seen:
                base_lines.append(ls)
                seen.add(key)

    full_hosts = ('\n'.join(base_lines) + '\n').encode('ascii') + adblock_content
    client.ftp_upload_bytes('/var/tmp/adblock.hosts', adblock_content)
    client.ftp_upload_bytes('/var/hosts', full_hosts)

    tc = client.telnet()
    tc.enter_sh()
    tc.sh('killall dnsproxy 2>/dev/null; sleep 2')
    ps_out = tc.sh('ps')
    if 'dnsproxy' not in ps_out:
        tc.sh('/bin/dnsproxy >/dev/null 2>&1 &')
        time.sleep(1)
    tc.close()

    if unique_domains:
        canary = 'doubleclick.net' if 'doubleclick.net' in unique_domains else unique_domains[0]
        resolved_ip = query_dns_a(canary, server=args.host)
        if resolved_ip != '0.0.0.0':
            raise RuntimeError(f'Ad-block DNS sinkhole check failed: {canary} -> {resolved_ip} (expected 0.0.0.0)')
        print(f'  -> Loaded {len(unique_domains)} ad/telemetry domains; live query {canary} -> {resolved_ip}')
    else:
        print('  -> [WARN] Ad-block list is empty; skipping live sinkhole query check.')
    return unique_domains


def phase_e_ui_and_telemetry(client, args, check_domain=''):
    print('[Phase E] Deploying dynamic Web UI overlay and telemetry daemon...')
    tc = client.telnet()
    tc.enter_sh()
    mounts = tc.sh('mount')
    if 'tmpfs on /webs' not in mounts:
        print('  -> Mounting 4MB tmpfs overlay onto /webs...')
        tc.sh('mount -t tmpfs -o size=4M tmpfs /mnt; cp -a /webs/* /mnt/; mount -o bind /mnt /webs')
    else:
        print('  -> /webs tmpfs overlay already active')
    tc.close()

    # Upload our 10 original UI files
    for fname in UI_FILES:
        fpath = WEBUI_DIR / fname
        client.ftp_upload_file(str(fpath), f'/webs/{fname}')
        print(f'  -> Uploaded {fname} ({fpath.stat().st_size} bytes)')

    # Clean-room runtime patch of the router's own menuBcm.js
    stock_menu = client.http_get('menuBcm.js')
    patched_menu, changed = patch_menu_bcm_js(stock_menu)
    if changed:
        client.ftp_upload_bytes('/webs/menuBcm.js', patched_menu.encode('utf-8'))
        print(f'  -> Dynamically patched router menuBcm.js in memory ({len(patched_menu)} bytes)')
    else:
        print('  -> Router menuBcm.js already contains Firewall Gateway menu')

    daemon_sh = (
        TELEMETRY_DAEMON_TEMPLATE
        .replace('__ONT_SUBNET__', args.ont_subnet)
        .replace('__AP_SUBNET__', args.ap_subnet)
        .replace('__ROUTER_IP__', args.host)
        .replace('__CHECK_DOMAIN__', check_domain)
        .replace('__DOH_CASE__', '|'.join(DOH_RESOLVERS))
        .replace('\r\n', '\n')
    )
    client.ftp_upload_bytes('/var/tmp/telemetry_daemon.sh', daemon_sh.encode('ascii'))

    tc = client.telnet()
    tc.enter_sh()
    tc.sh(
        'rm -f /webs/live_state.json /var/tmp/live_state.json /webs/live_state.txt /var/tmp/live_state.txt; '
        'chmod +x /var/tmp/telemetry_daemon.sh; '
        'for pid in $(ps | grep -F telemetry_daemon | grep -v grep | while read p _; do echo $p; done); do kill $pid 2>/dev/null; done; '
        'sh /var/tmp/telemetry_daemon.sh once; '
        'ls -la /webs/live_state.js'
    )
    tc.sh('sh /var/tmp/telemetry_daemon.sh </dev/null >/dev/null 2>&1 &')
    time.sleep(1)
    ps_out = tc.sh('ps')
    tc.close()

    if 'telemetry_daemon.sh' not in ps_out:
        raise RuntimeError('telemetry_daemon.sh did not stay running in background')
    print('  -> Live telemetry daemon active (/webs/live_state.js updated every 10s).')


def verify_http_ui(client, include_ui=True):
    paths = (UI_FILES + ['menuBcm.js', 'live_state.js']) if include_ui else []
    if not paths:
        return
    print('[Verify] Checking all UI routes and live_state.js over HTTP...')
    for path in paths:
        body = client.http_get(path)
        if path == 'live_state.js':
            data = json.loads(body)
            print(f'  [HTTP 200] {path:26s} ({len(body)} bytes, valid JSON, keys={len(data)})')
        else:
            print(f'  [HTTP 200] {path:26s} ({len(body)} bytes)')


def parse_args():
    load_dotenv(REPO_ROOT / '.env')
    p = argparse.ArgumentParser(description='Hardening, ad-block sinkhole & dynamic Web UI deployer for Kasda KW58283.')
    p.add_argument('--host', default=os.environ.get('KASDA_HOST', '192.168.10.1'), help='Router LAN IP (default: 192.168.10.1)')
    p.add_argument('--user', default=os.environ.get('KASDA_USER', 'admin'), help='Router admin username (default: admin)')
    p.add_argument('--password', default=os.environ.get('KASDA_PASS', ''), help='Router admin password (or set KASDA_PASS)')
    p.add_argument('--ont-subnet', default=os.environ.get('KASDA_ONT_SUBNET', '192.168.1.0/24'), help='Upstream ONT subnet to isolate')
    p.add_argument('--ap-subnet', default=os.environ.get('KASDA_AP_SUBNET', '192.168.0.0/24'), help='Secondary AP subnet to isolate')
    p.add_argument('--conntrack-ko', default=None, help='Optional fallback path to clean nf_conntrack.ko if onboard insmod fails')
    p.add_argument('--skip-ui', action='store_true', help='Apply firewall/DNS hardening only; skip /webs UI overlay')
    p.add_argument('--backup-out', default=None, help='Optional path to save authenticated backupsettings.conf XML after deploy')
    args = p.parse_args()
    if not args.password:
        p.error('Router password is required via --password or KASDA_PASS environment variable (or .env file).')
    if any(ch in args.user or ch in args.password for ch in ('\r', '\n')):
        p.error('Credentials must not contain newline characters.')
    try:
        args.host = str(ipaddress.IPv4Address(args.host))
    except ipaddress.AddressValueError:
        p.error(f'Invalid --host IPv4 address: {args.host!r}')
    try:
        args.ont_subnet = str(ipaddress.IPv4Network(args.ont_subnet, strict=False))
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
        p.error(f'Invalid --ont-subnet IPv4 CIDR: {args.ont_subnet!r}')
    try:
        args.ap_subnet = str(ipaddress.IPv4Network(args.ap_subnet, strict=False))
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
        p.error(f'Invalid --ap-subnet IPv4 CIDR: {args.ap_subnet!r}')
    return args


def main():
    args = parse_args()
    client = RouterClient(args.host, args.user, args.password)

    phase_a_flash_persistence(client, args)
    phase_b_conntrack_and_modules(client, conntrack_ko=args.conntrack_ko)
    phase_c_kernel_hardening(client, args)
    domains = phase_d_local_adblock(client, args)
    check_domain = ('doubleclick.net' if 'doubleclick.net' in domains else (domains[0] if domains else ''))
    if not args.skip_ui:
        phase_e_ui_and_telemetry(client, args, check_domain=check_domain)
        verify_http_ui(client, include_ui=True)
    else:
        print('[Phase E] Skipped (--skip-ui enabled).')

    if args.backup_out:
        raw_cfg = client.http_get_bytes('backupsettings.conf')
        if b'<DslCpeConfig' not in raw_cfg[:256]:
            raise RuntimeError('Downloaded backupsettings.conf does not appear to be a valid Broadcom XML config.')
        out_path = Path(args.backup_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(raw_cfg)
        print(f'[Backup] Saved {len(raw_cfg)} bytes -> {out_path}')

    print('\n=== ALL PHASES COMPLETE: Kasda KW58283 Hardened & Verified ===')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(f'\n[ERROR] Deployment failed: {exc}', file=sys.stderr)
        sys.exit(1)

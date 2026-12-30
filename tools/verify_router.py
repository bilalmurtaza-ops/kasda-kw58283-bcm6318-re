#!/usr/bin/env python3
"""Independent end-to-end verification suite for a hardened Kasda KW58283 router.

Checks:
  1. live_state.js HTTP 200, valid JSON, and 13 security/telemetry assertions
  2. All custom UI routes + stock helper routes HTTP 200 (zero static query-string bugs)
  3. Live UDP DNS A-record checks (doubleclick.net -> 0.0.0.0, MyRouter.Home -> <host>)
  4. TCP port 30005 (CWMP) blocked / dropped
  5. Telnet audit of iptables, nat PREROUTING, ebtables, ip6tables, /var/hosts, and ps
"""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import time
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent

UI_FILES = [
    'colors.css',
    'stylemain.css',
    'logo.html',
    'main.html',
    'menu.html',
    'menuBcm.js',
    'firewall_status.html',
    'firewall_rules.html',
    'firewall_dns.html',
    'firewall_devices.html',
    'firewall_hardening.html',
]

STATIC_FETCH_FILES = (
    'logo.html',
    'firewall_status.html',
    'firewall_rules.html',
    'firewall_dns.html',
    'firewall_devices.html',
    'firewall_hardening.html',
)


def load_dotenv(path):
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


def http_get(host, user, password, path):
    auth = base64.b64encode(f'{user}:{password}'.encode('ascii')).decode('ascii')
    req = urllib.request.Request(f'http://{host}/{path}', headers={'Authorization': 'Basic ' + auth})
    with urllib.request.urlopen(req, timeout=8) as resp:
        return resp.status, resp.read().decode('ascii', errors='replace')


def skip_dns_name(pkt, offset):
    while offset < len(pkt):
        length = pkt[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            if offset + 2 > len(pkt):
                raise ValueError('Truncated DNS compression pointer')
            return offset + 2
        offset += 1 + length
        if offset > len(pkt):
            raise ValueError('Truncated DNS label')
    raise ValueError('Unterminated DNS name')


def dns_query_a(host, domain, timeout=5):
    txid = 0x4A2B
    qname = b''.join(bytes([len(part)]) + part.encode('ascii') for part in domain.split('.')) + b'\x00'
    pkt = struct.pack('!HHHHHH', txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack('!HH', 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (host, 53))
        resp, _ = sock.recvfrom(1024)
    finally:
        sock.close()

    if len(resp) < 12:
        raise ValueError(f'DNS response too short ({len(resp)} bytes)')
    rx_txid, flags, qdcount, ancount, _, _ = struct.unpack('!HHHHHH', resp[:12])
    if rx_txid != txid:
        raise ValueError(f'DNS transaction ID mismatch: 0x{rx_txid:04x} != 0x{txid:04x}')
    rcode = flags & 0x0F
    if rcode != 0:
        return []
    offset = 12
    for _ in range(qdcount):
        offset = skip_dns_name(resp, offset)
        if offset + 4 > len(resp):
            raise ValueError('Truncated DNS question section')
        offset += 4
    ips = []
    for _ in range(ancount):
        offset = skip_dns_name(resp, offset)
        if offset + 10 > len(resp):
            raise ValueError('Truncated DNS answer header')
        rtype, _, _, rdlength = struct.unpack('!HHIH', resp[offset:offset + 10])
        offset += 10
        if offset + rdlength > len(resp):
            raise ValueError('Truncated DNS answer payload')
        rdata = resp[offset:offset + rdlength]
        offset += rdlength
        if rtype == 1 and rdlength == 4:
            ips.append(socket.inet_ntoa(rdata))
    return ips


class TelnetInspector:
    def __init__(self, host, user, password):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.settimeout(8)
        self.s.connect((host, 23))
        self._read_until('Login: ')
        self.s.sendall(user.encode('ascii') + b'\n')
        self._read_until('Password: ')
        self.s.sendall(password.encode('ascii') + b'\n')
        self._read_until('> ')
        self.s.sendall(b'sh\n')
        self._read_until('# ')

    def _read_until(self, token, timeout=8):
        buf = ''
        start = time.time()
        while time.time() - start < timeout:
            try:
                chunk = self.s.recv(4096).decode('ascii', errors='replace')
                if not chunk:
                    break
                buf += chunk
                if token in buf:
                    return buf
            except socket.timeout:
                break
        return buf

    def run(self, cmd):
        tok = secrets.token_hex(6)
        beg = f'BEG_{tok}'
        end = f'END_{tok}'
        self.s.sendall(f"echo 'BEG_'{tok}; {cmd}; echo 'END_'{tok}\n".encode('ascii'))
        raw = self._read_until(end, timeout=10)
        self._read_until('# ', timeout=2)
        m = re.search(rf'{re.escape(beg)}\r?\n(.*?)\r?\n{re.escape(end)}', raw, re.S)
        return m.group(1) if m else raw

    def close(self):
        self.s.close()


def parse_args():
    load_dotenv(REPO_ROOT / '.env')
    p = argparse.ArgumentParser(description='End-to-end live verification suite for Kasda KW58283.')
    p.add_argument('--host', default=os.environ.get('KASDA_HOST', '192.168.10.1'))
    p.add_argument('--user', default=os.environ.get('KASDA_USER', 'admin'))
    p.add_argument('--password', default=os.environ.get('KASDA_PASS', ''))
    p.add_argument('--min-sinkhole', type=int, default=100, help='Minimum /var/hosts sinkhole entries required (default: 100)')
    args = p.parse_args()
    if not args.password:
        p.error('Router password is required via --password or KASDA_PASS environment variable (or .env file).')
    return args


def main():
    args = parse_args()

    print('=== 1. LIVE TELEMETRY JSON (live_state.js) ===')
    status, body = http_get(args.host, args.user, args.password, 'live_state.js')
    assert status == 200, f'Expected 200, got {status}'
    state = json.loads(body)
    print(f'HTTP {status}, {len(body)} bytes, {len(state)} keys:')
    print(json.dumps(state, indent=2))

    expected = {
        'wifi_admin_blocked': 1,
        'wps_mode': 'disabled',
        'wps_running': 0,
        'wifi_ap_isolate': 1,
        'ipv6_locked': 1,
        'radvd_running': 0,
        'fcache_disabled': 1,
        'conntrack_loaded': 1,
        'nat_loaded': 1,
        'tr69c_running': 0,
        'port_30005_blocked': 1,
        'modem3g_running': 0,
    }
    for k, v in expected.items():
        assert state.get(k) == v, f'Assertion failed: {k}={state.get(k)!r}, expected {v!r}'
    assert state.get('sinkhole_domains', 0) >= args.min_sinkhole, (
        f'sinkhole_domains={state.get("sinkhole_domains")} < {args.min_sinkhole}'
    )
    print('All 13 live_state.js telemetry assertions PASSED.')

    print('\n=== 2. HTTP UI ROUTES ===')
    for fname in UI_FILES + ['password.html', 'dnscfg.html', 'dhcpinfo.html']:
        st, content = http_get(args.host, args.user, args.password, fname)
        assert st == 200 and len(content) > 100, f'Route {fname} failed: st={st}, len={len(content)}'
        if fname in STATIC_FETCH_FILES:
            m_qs = re.search(r'\.(html|js|css)\?', content)
            assert m_qs is None, f'Static query-string bug detected in live {fname}: {m_qs.group(0)}'
        print(f'  [HTTP {st}] {fname:26s} ({len(content)} bytes)')

    print(f'\n=== 3. LIVE DNS QUERIES TO {args.host}:53 ===')
    dc_ips = dns_query_a(args.host, 'doubleclick.net')
    mr_ips = dns_query_a(args.host, 'MyRouter.Home')
    print(f'  doubleclick.net -> {dc_ips}')
    print(f'  MyRouter.Home   -> {mr_ips}')
    assert '0.0.0.0' in dc_ips, f'Expected 0.0.0.0 for doubleclick.net, got {dc_ips}'
    assert args.host in mr_ips, f'Expected {args.host} for MyRouter.Home, got {mr_ips}'

    print('\n=== 4. PORT 30005 CWMP TCP BLOCK CHECK ===')
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3)
    try:
        sock.connect((args.host, 30005))
        sock.close()
        raise AssertionError(f'Unexpectedly connected to {args.host}:30005!')
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        print(f'  {args.host}:30005 connect blocked as expected: {type(exc).__name__}: {exc}')

    print('\n=== 5. KERNEL TABLES & DAEMON AUDIT (TELNET) ===')
    tc = TelnetInspector(args.host, args.user, args.password)
    try:
        inp = tc.run('iptables -L INPUT -n -v')
        nat = tc.run('iptables -t nat -L PREROUTING -n -v')
        eb = tc.run('ebtables -L INPUT')
        ip6 = tc.run('ip6tables -L -n')
        ps_out = tc.run('ps')
        hosts_wc = tc.run('grep -c "^0.0.0.0 " /var/hosts')
    finally:
        tc.close()

    nat_lines = [l for l in nat.splitlines() if 'REDIRECT' in l]
    eb_lines = [l for l in eb.splitlines() if 'wl0' in l]
    td_lines = [l for l in ps_out.splitlines() if 'telemetry_daemon.sh' in l and 'grep' not in l]
    print(f'  /var/hosts 0.0.0.0 count : {hosts_wc.strip()}')
    print(f'  nat REDIRECT rules       : {len(nat_lines)} (expected 2)')
    print(f'  ebtables wl0 DROP rules  : {len(eb_lines)} (expected 5)')
    print(f'  telemetry_daemon.sh PIDs : {len(td_lines)} (expected 1)')
    assert len(nat_lines) == 2, f'Expected 2 nat REDIRECT rules, got {len(nat_lines)}'
    assert len(eb_lines) == 5, f'Expected 5 ebtables wl0 rules, got {len(eb_lines)}'
    assert len(td_lines) == 1, f'Expected 1 telemetry_daemon.sh process, got {len(td_lines)}: {td_lines}'
    assert 'dpt:30005' in inp, 'Expected dpt:30005 DROP in INPUT'
    assert 'Chain INPUT (policy DROP)' in ip6, 'Expected ip6tables INPUT policy DROP'
    assert 'Chain FORWARD (policy DROP)' in ip6, 'Expected ip6tables FORWARD policy DROP'

    print('\n=== ALL INDEPENDENT VERIFICATION CHECKS PASSED ===')


if __name__ == '__main__':
    main()

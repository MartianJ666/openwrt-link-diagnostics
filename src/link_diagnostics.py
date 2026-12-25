#!/usr/bin/python3
"""Read-only snapshots and explicitly requested, interface-bound active tests."""
import argparse
from collections import Counter, deque
import concurrent.futures
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import tempfile
import time
import urllib.parse
import zipfile

VERSION = '0.1.0'
COUNTERS = ('rx_bytes', 'tx_bytes', 'rx_packets', 'tx_packets', 'rx_errors',
            'tx_errors', 'rx_dropped', 'tx_dropped')
EVENTS = {'tx_watchdog': r'NETDEV WATCHDOG|transmit queue.*timed out',
          'firmware_assert': r'firmware.*assert|WCN.*assert|CMD_RSP_TIMEOUT_ERROR',
          'command_timeout': r'command.*timed out|cmd.*timeout',
          'buffer_exhaustion': r'fail to get msg|no.*credit',
          'dns_error': r'dnsmasq.*(?:failed|error|no servers)'}


class Private:
    def __init__(self):
        self.key = secrets.token_bytes(32)

    def token(self, category, value):
        digest = hmac.new(self.key, (category + ':' + str(value)).encode(), hashlib.sha256).hexdigest()[:20]
        return category + '-' + digest


class Runner:
    def run(self, argv, timeout=6):
        # Only internal argv templates call this; stdout is never exported raw.
        try:
            with tempfile.TemporaryFile() as output:
                proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL)
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    return {'ok': False, 'reason': 'timeout'}
                output.seek(0)
                body = output.read(262145)
            if len(body) > 262144:
                return {'ok': False, 'reason': 'output_limit'}
            if proc.returncode:
                return {'ok': False, 'reason': 'command_failed', 'text': body.decode('utf-8', 'replace')}
            return {'ok': True, 'text': body.decode('utf-8', 'replace')}
        except OSError:
            return {'ok': False, 'reason': 'unavailable'}


def interface_name(value):
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', value) or value.startswith('-'):
        raise ValueError('invalid interface')
    return value


def numeric(text, pattern, cast=float):
    match = re.search(pattern, text)
    return cast(match.group(1)) if match else None


def wifi_metrics(text):
    # Explicit allowlist: SSIDs, BSSIDs, peers and arbitrary driver text never leave.
    mode = re.search(r'^\s*type (\S+)', text, re.M)
    return {'mode': mode.group(1) if mode and mode.group(1) in ('AP', 'managed', 'monitor', 'mesh') else 'unknown',
            'frequency_mhz': numeric(text, r'(?:freq:|\()\s*(\d{4})', int),
            'width_mhz': numeric(text, r'width:\s*(\d+)', int),
            'signal_dbm': numeric(text, r'signal:\s*(-?\d+)'),
            'rx_bitrate_mbps': numeric(text, r'rx bitrate:\s*([\d.]+)'),
            'tx_bitrate_mbps': numeric(text, r'tx bitrate:\s*([\d.]+)'),
            'tx_retries': numeric(text, r'tx retries:\s*(\d+)', int),
            'tx_failed': numeric(text, r'tx failed:\s*(\d+)', int)}


def event_counts(text):
    return {name: len(re.findall(pattern, text, re.I)) for name, pattern in EVENTS.items()}


def json_command(runner, argv):
    result = runner.run(argv)
    if not result['ok']:
        return None
    try:
        return json.loads(result['text'])
    except ValueError:
        return None


def snapshot(private, runner, sysnet=Path('/sys/class/net')):
    result = {'observed_at': time.time(), 'interfaces': [], 'routes': [], 'rules': [], 'logs': {}}
    try:
        names = sorted(p.name for p in sysnet.iterdir())[:64]
    except OSError:
        names = []
    for name in names:
        try:
            interface_name(name)
            counters = {key: int((sysnet / name / 'statistics' / key).read_text()) for key in COUNTERS}
        except (OSError, ValueError):
            continue
        entry = {'id': private.token('if', name), 'counters': counters}
        info = runner.run(['iw', 'dev', name, 'info'])
        if info['ok']:
            link = runner.run(['iw', 'dev', name, 'link'])
            entry['wireless'] = wifi_metrics(info['text'] + '\n' + link.get('text', ''))
        result['interfaces'].append(entry)
    routes = json_command(runner, ['ip', '-j', 'route', 'show', 'table', 'all'])
    if isinstance(routes, list):
        for route in routes[:256]:
            if not isinstance(route, dict):
                continue
            result['routes'].append({
                'interface': private.token('if', route.get('dev', 'none')),
                'destination': 'default' if route.get('dst') == 'default' else private.token('net', route.get('dst', 'none')),
                'gateway': private.token('ip', route['gateway']) if 'gateway' in route else None,
                'table': route.get('table') if isinstance(route.get('table'), int) else private.token('table', route.get('table', 'main')),
                'metric': route.get('metric') if type(route.get('metric')) is int else None})
    rules = json_command(runner, ['ip', '-j', 'rule', 'show'])
    if isinstance(rules, list):
        for rule in rules[:256]:
            if isinstance(rule, dict):
                result['rules'].append({'priority': rule.get('priority') if type(rule.get('priority')) is int else None,
                    'source': private.token('net', rule.get('src', 'all')),
                    'table': private.token('table', rule.get('table', 'unknown'))})
    for name, argv in [('kernel', ['dmesg']), ('system', ['logread', '-l', '100'])]:
        logs = runner.run(argv)
        result['logs'][name] = {'available': logs['ok'], 'events': event_counts(logs.get('text', ''))}
    result['routing_available'] = isinstance(routes, list)
    return result


def counter_delta(before, after):
    first = {item['id']: item['counters'] for item in before['interfaces']}
    deltas = []
    for item in after['interfaces']:
        if item['id'] in first:
            values = {key: item['counters'][key] - first[item['id']][key] for key in COUNTERS}
            deltas.append({'id': item['id'], 'reset': any(v < 0 for v in values.values()), 'delta': values})
    return deltas


def source_addresses(runner, interface):
    rows = json_command(runner, ['ip', '-j', 'address', 'show', 'dev', interface])
    if not isinstance(rows, list):
        raise ValueError('cannot inspect source addresses')
    return {a['local'] for row in rows for a in row.get('addr_info', []) if a.get('family') == 'inet'}


def benchmark(private, runner, interface, url, server_ip, byte_limit, parallel):
    interface_name(interface)
    server_ip = str(ipaddress.IPv4Address(server_ip))
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise ValueError('use an HTTPS URL without userinfo or fragments')
    if not 1024 <= byte_limit <= 64 * 1024 * 1024 or not 1 <= parallel <= 4:
        raise ValueError('download limit is 1 KiB..64 MiB; parallel is 1..4')
    version = runner.run(['curl', '--version'])
    match = re.search(r'^curl (\d+)\.(\d+)', version.get('text', ''))
    if not match or tuple(map(int, match.groups())) < (8, 9):
        raise ValueError('curl 8.9 or newer required for forced interface-name binding')
    addresses = source_addresses(runner, interface)
    if not addresses:
        raise ValueError('interface has no IPv4 source address')
    host = parsed.hostname.encode('idna').decode('ascii')
    port = parsed.port or 443
    size = byte_limit // parallel
    def transfer(_):
        raw = runner.run(['curl', '--disable', '--silent', '--noproxy', '*', '--ipv4',
            '--interface', 'if!' + interface, '--proto', '=https', '--connect-timeout', '3',
            '--max-time', '15', '--max-filesize', str(size), '--range', '0-' + str(size - 1),
            '--resolve', host + ':' + str(port) + ':' + server_ip,
            '--output', '/dev/null', '--write-out', '%{json}', '--url', url], timeout=18)
        try:
            data = json.loads(raw.get('text', '{}'))
        except ValueError:
            data = {}
        valid = (raw['ok'] and data.get('http_code') == 206 and data.get('size_download') == size
                 and data.get('local_ip') in addresses and data.get('remote_ip') == server_ip)
        return {'valid': valid, 'bytes': data.get('size_download', 0) if valid else 0,
                'http': data.get('http_code') if type(data.get('http_code')) is int else None,
                'source_verified': data.get('local_ip') in addresses,
                'connect_seconds': data.get('time_connect') if isinstance(data.get('time_connect'), (int, float)) else None}
    started = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:
        transfers = list(pool.map(transfer, range(parallel)))
    elapsed = time.monotonic() - started
    valid = all(t['valid'] for t in transfers)
    return {'interface': private.token('if', interface), 'target': private.token('host', host),
            'server': private.token('ip', server_ip), 'parallel': parallel,
            'payload_limit_bytes': size * parallel, 'valid': valid, 'seconds': elapsed,
            'mbps': sum(t['bytes'] for t in transfers) * 8 / elapsed / 1e6 if valid and elapsed else None,
            'transfers': transfers}


def skip_dns_name(data, offset):
    for _ in range(128):
        if offset >= len(data):
            raise ValueError('truncated DNS name')
        length = data[offset]
        offset += 1
        if length == 0:
            return offset
        if length & 0xc0 == 0xc0:
            if offset >= len(data) or ((length & 0x3f) << 8 | data[offset]) >= len(data):
                raise ValueError('invalid DNS pointer')
            return offset + 1
        if length > 63 or offset + length > len(data):
            raise ValueError('invalid DNS label')
        offset += length
    raise ValueError('DNS label limit')


def dns_probe(private, interface, server, name):
    server = str(ipaddress.IPv4Address(server))
    interface_name(interface)
    labels = name.rstrip('.').encode('idna').split(b'.')
    if any(not label or len(label) > 63 for label in labels) or sum(map(len, labels)) + len(labels) > 254:
        raise ValueError('invalid DNS name')
    ident = secrets.randbelow(65536)
    question = b''.join(bytes([len(label)]) + label for label in labels) + b'\0' + struct.pack('!HH', 1, 1)
    packet = struct.pack('!HHHHHH', ident, 0x0100, 1, 0, 0, 0) + question
    started = time.monotonic()
    # No fallback to an unbound socket if the kernel rejects binding.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b'\0')
        connection.settimeout(3)
        connection.connect((server, 53))
        connection.send(packet)
        data = connection.recv(4096)
    if len(data) < 12:
        raise ValueError('truncated DNS header')
    received, flags, qd, an, _, _ = struct.unpack_from('!HHHHHH', data)
    if received != ident or not flags & 0x8000 or flags & 0x0200 or qd != 1 or an > 128 or data[12:12 + len(question)] != question:
        raise ValueError('unexpected DNS response')
    offset = 12 + len(question)
    addresses = []
    for _ in range(an):
        offset = skip_dns_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError('truncated DNS record')
        kind, cls, _, length = struct.unpack_from('!HHIH', data, offset)
        offset += 10
        if offset + length > len(data):
            raise ValueError('truncated DNS payload')
        if kind == 1 and cls == 1 and length == 4:
            addresses.append(private.token('ip', socket.inet_ntoa(data[offset:offset + 4])))
        offset += length
    return {'rcode': flags & 15, 'answers': addresses, 'seconds': time.monotonic() - started,
            'resolver': private.token('ip', server), 'query': private.token('host', name)}


def probe(private, runner, interface, target=None, server=None, name=None):
    interface_name(interface)
    result = {}
    if target:
        target = str(ipaddress.IPv4Address(target))
        ping = runner.run(['ping', '-I', interface, '-c', '5', '-W', '1', target], timeout=8)
        text = ping.get('text', '')
        result['ping'] = {'available': ping['ok'], 'loss_percent': numeric(text, r'([\d.]+)% packet loss'),
                          'rtt_avg_ms': numeric(text, r'(?:min/avg/max[^=]*=)\s*[\d.]+/([\d.]+)'),
                          'target': private.token('ip', target)}
    if server and name:
        try:
            result['dns'] = dns_probe(private, interface, server, name)
        except (OSError, ValueError):
            result['dns'] = {'available': False}
    return result


def watch(sample, count, interval, window, post, sleep=time.sleep):
    frames = deque(maxlen=window + post + 1)
    triggered_at = None
    baseline = None
    previous = None
    for index in range(count):
        frame = sample()
        frames.append(frame)
        events = Counter({key: sum(log['events'].get(key, 0) for log in frame['logs'].values()) for key in EVENTS})
        drops = counter_delta(previous, frame) if previous is not None else []
        new_errors = any(not row['reset'] and any(row['delta'][key] > 0 for key in ('rx_errors', 'tx_errors')) for row in drops)
        if baseline is not None and triggered_at is None and (new_errors or any(events[key] > baseline[key] for key in EVENTS)):
            triggered_at = index
        baseline = events
        previous = frame
        if triggered_at is not None and index >= triggered_at + post:
            break
        if index + 1 < count:
            sleep(interval)
    return {'frames': list(frames), 'triggered': triggered_at is not None,
            'trigger_sample_index': triggered_at, 'samples_collected': index + 1}


def report(action, payload, mode='baseline'):
    return {'schema': 1, 'version': VERSION, 'action': action, 'mode_label': mode,
            'privacy': 'allowlisted fields; per-report pseudonyms; raw logs omitted', 'data': payload}


def export(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation prevents accidental overwrite or following a symlink.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as output:
        with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('report.json', json.dumps(value, indent=2, allow_nan=False) + '\n')
            summary = '# Link Diagnostics\n\n' + 'Action: ' + value['action'] + '\n\nMode label: ' + value['mode_label']
            summary += '\n\nSee report.json for evidence. Mode labels are operator supplied; inspect wireless modes before comparing.\n'
            summary += '\nThese observations do not establish a driver, firmware or provider root cause. Review before publishing.\n'
            archive.writestr('README.md', summary)


def compare(paths):
    rows = []
    for path in paths:
        with zipfile.ZipFile(path) as archive:
            info = archive.getinfo('report.json')
            if info.file_size > 16 * 1024 * 1024:
                raise ValueError('report too large')
            value = json.loads(archive.read(info))
        if value.get('schema') != 1 or value.get('action') != 'bench':
            raise ValueError('comparison requires schema 1 benchmark reports')
        data = value['data']
        mode = value.get('mode_label')
        if mode not in ('baseline', 'ap-only', 'sta-only', 'ap-sta'):
            raise ValueError('invalid report mode')
        metrics = data['benchmark']
        for key in ('mbps', 'parallel'):
            if metrics.get(key) is not None and (type(metrics[key]) not in (int, float) or not 0 <= metrics[key] < 1e12):
                raise ValueError('invalid comparison metrics')
        wireless = []
        for item in data['before']['interfaces']:
            if 'wireless' in item:
                source = item['wireless']
                clean = {'mode': source.get('mode') if source.get('mode') in ('AP', 'managed', 'monitor', 'mesh') else 'unknown'}
                for key in ('frequency_mhz', 'width_mhz', 'signal_dbm', 'rx_bitrate_mbps', 'tx_bitrate_mbps', 'tx_retries', 'tx_failed'):
                    v = source.get(key)
                    clean[key] = v if type(v) in (int, float) and -1e6 < v < 1e12 else None
                wireless.append(clean)
        rows.append({'mode_label': mode, 'valid': metrics.get('valid') is True,
                     'mbps': metrics.get('mbps') if metrics.get('valid') is True else None,
                     'parallel': metrics.get('parallel'), 'wireless': wireless})
    return {'runs': rows, 'warning': 'Different targets, payload sizes, signal, peers and times can confound mode comparisons.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['collect', 'watch', 'probe', 'bench', 'compare'])
    parser.add_argument('--output', required=True, help='new ZIP file; never overwritten')
    parser.add_argument('--active', action='store_true', help='explicitly permit probe/download traffic')
    parser.add_argument('--interface', type=interface_name)
    parser.add_argument('--mode', choices=['baseline', 'ap-only', 'sta-only', 'ap-sta'], default='baseline')
    parser.add_argument('--url')
    parser.add_argument('--server-ip')
    parser.add_argument('--bytes', type=int, default=8 * 1024 * 1024)
    parser.add_argument('--parallel', type=int, default=1)
    parser.add_argument('--target')
    parser.add_argument('--dns-server')
    parser.add_argument('--name')
    parser.add_argument('--samples', type=int, default=30)
    parser.add_argument('--interval', type=float, default=2)
    parser.add_argument('--window', type=int, default=10)
    parser.add_argument('--post', type=int, default=3)
    parser.add_argument('--reports', nargs='+')
    args = parser.parse_args()
    if Path(args.output).exists():
        parser.error('output already exists')
    if args.action in ('bench', 'probe') and (not args.active or not args.interface):
        parser.error('active tests require --active and --interface')
    if args.action == 'bench' and (not args.url or not args.server_ip):
        parser.error('bench requires --url and --server-ip to avoid implicit DNS traffic')
    if args.action == 'probe' and (bool(args.dns_server) != bool(args.name) or not (args.target or args.name)):
        parser.error('provide --target and/or both --dns-server and --name')
    if not 1 <= args.samples <= 300 or not 0.1 <= args.interval <= 60 or args.samples * args.interval > 3600 or not 1 <= args.window <= 60 or not 0 <= args.post <= 30:
        parser.error('invalid watch limits')
    if args.action == 'compare' and not args.reports:
        parser.error('compare requires --reports')
    private, runner = Private(), Runner()
    try:
        if args.action == 'collect':
            data = snapshot(private, runner)
        elif args.action == 'watch':
            data = watch(lambda: snapshot(private, runner), args.samples, args.interval, args.window, args.post)
        elif args.action == 'probe':
            data = probe(private, runner, args.interface, args.target, args.dns_server, args.name)
        elif args.action == 'bench':
            before = snapshot(private, runner)
            measurement = benchmark(private, runner, args.interface, args.url, args.server_ip, args.bytes, args.parallel)
            after = snapshot(private, runner)
            data = {'before': before, 'after': after, 'benchmark': measurement, 'counter_delta': counter_delta(before, after)}
        else:
            data = compare(args.reports)
        export(args.output, report(args.action, data, args.mode))
    except (OSError, ValueError, KeyError, zipfile.BadZipFile):
        parser.exit(1, 'Diagnostic failed; check arguments, privileges, dependencies and output storage.\n')
    print(json.dumps({'written': True, 'schema': 1, 'action': args.action}))


if __name__ == '__main__':
    main()

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import link_diagnostics as d


class FakeRunner:
    def __init__(self):
        self.calls = []
        self.http = 206
        self.remote = '203.0.113.8'
        self.local = '192.0.2.2'

    def run(self, argv, **kwargs):
        self.calls.append(argv)
        text = ''
        if argv == ['curl', '--version']:
            text = 'curl 8.12.1 OpenSSL'
        elif argv[:3] == ['ip', '-j', 'address']:
            text = json.dumps([{'addr_info': [{'family': 'inet', 'local': '192.0.2.2'}]}])
        elif argv[0] == 'curl':
            text = json.dumps({'http_code': self.http, 'size_download': int(argv[argv.index('--max-filesize') + 1]),
                'local_ip': self.local, 'remote_ip': self.remote, 'time_connect': .01})
        elif argv[:3] == ['ip', '-j', 'route']:
            text = json.dumps([{'dev': 'secret-wifi', 'dst': 'default', 'gateway': '192.0.2.1', 'table': 'private-account'}])
        elif argv[:3] == ['ip', '-j', 'rule']:
            text = json.dumps([{'priority': 100, 'src': '192.0.2.2', 'table': 'private-account'}])
        elif argv[0] == 'iw':
            text = 'type managed\nSSID: Secret-SSID\nConnected to aa:bb:cc:dd:ee:ff\nsignal: -48 dBm\nrx bitrate: 250.0 MBit/s\nchannel 44 (5220 MHz), width: 40 MHz\n'
        elif argv[0] in ('dmesg', 'logread'):
            text = 'private-account password=VeryPrivateToken 192.0.2.2\nNETDEV WATCHDOG interface timed out'
        return {'ok': True, 'text': text}


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.private = d.Private()
        self.runner = FakeRunner()

    def test_snapshot_omits_sensitive_raw_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for key in d.COUNTERS:
                path = root / 'secret-wifi' / 'statistics' / key
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('123')
            result = d.snapshot(self.private, self.runner, root)
        text = json.dumps(result)
        for secret in ['Secret-SSID', 'aa:bb:cc:dd:ee:ff', 'VeryPrivateToken', 'private-account', '192.0.2.1', '192.0.2.2', 'secret-wifi']:
            self.assertNotIn(secret, text)
        self.assertEqual(result['interfaces'][0]['wireless']['rx_bitrate_mbps'], 250)
        self.assertEqual(result['logs']['kernel']['events']['tx_watchdog'], 1)
        self.assertTrue(all(c[0] in ('iw', 'ip', 'dmesg', 'logread') for c in self.runner.calls))

    def test_pseudonyms_link_within_report_not_between_reports(self):
        self.assertEqual(self.private.token('ip', 'a'), self.private.token('ip', 'a'))
        self.assertNotEqual(self.private.token('ip', 'a'), d.Private().token('ip', 'a'))

    def bench(self):
        return d.benchmark(self.private, self.runner, 'wlan0', 'https://example.test/file?secret=hidden', '203.0.113.8', 8192, 2)

    def test_benchmark_binding_tls_no_proxy_limits_and_no_implicit_dns(self):
        value = self.bench()
        self.assertTrue(value['valid'])
        self.assertEqual(value['payload_limit_bytes'], 8192)
        self.assertNotIn('hidden', json.dumps(value))
        calls = [c for c in self.runner.calls if '--url' in c]
        self.assertEqual(len(calls), 2)
        for argv in calls:
            self.assertEqual(argv[argv.index('--interface') + 1], 'if!wlan0')
            self.assertIn('--resolve', argv)
            self.assertNotIn('--insecure', argv)
            self.assertNotIn('--location', argv)
            self.assertIn('--noproxy', argv)

    def test_benchmark_rejects_wrong_remote_source_and_http(self):
        for field, value in [('remote', '203.0.113.9'), ('local', '192.0.2.9'), ('http', 200)]:
            original = getattr(self.runner, field)
            setattr(self.runner, field, value)
            self.assertIsNone(self.bench()['mbps'])
            setattr(self.runner, field, original)

    def test_benchmark_rejects_old_curl(self):
        original = self.runner.run
        self.runner.run = lambda argv, **kw: {'ok': True, 'text': 'curl 8.5.0'} if argv == ['curl', '--version'] else original(argv, **kw)
        with self.assertRaises(ValueError):
            self.bench()

    def test_invalid_interface_and_limits(self):
        for name in ['../etc', '-help', 'a;reboot', 'a' * 16]:
            with self.assertRaises(ValueError):
                d.interface_name(name)
        with self.assertRaises(ValueError):
            d.benchmark(self.private, self.runner, 'wlan0', 'http://example.test', '203.0.113.8', 8192, 1)

    def frame(self, errors=0):
        return {'interfaces': [], 'logs': {'kernel': {'events': {key: errors for key in d.EVENTS}}}}

    def test_watch_retains_pre_and_post_failure_frames(self):
        values = [self.frame()] * 4 + [self.frame(1)] * 10
        result = d.watch(lambda: values.pop(0), 14, 1, 3, 2, sleep=lambda _: None)
        self.assertTrue(result['triggered'])
        self.assertEqual(result['samples_collected'], 7)
        self.assertEqual(len(result['frames']), 6)

    def test_archive_is_private_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.zip'
            d.export(path, d.report('collect', {}))
            with zipfile.ZipFile(path) as z:
                self.assertEqual(set(z.namelist()), {'README.md', 'report.json'})
            with self.assertRaises(FileExistsError):
                d.export(path, {})
            if os.name == 'posix':
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_comparison_reallowlists_untrusted_report_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'bench.zip'
            value = d.report('bench', {'benchmark': {'valid': True, 'mbps': 120, 'parallel': 1},
                'before': {'interfaces': [{'wireless': {'mode': 'managed', 'ssid': 'private-token', 'signal_dbm': -50}}]}})
            d.export(path, value)
            result = d.compare([path])
            self.assertNotIn('private-token', json.dumps(result))
            self.assertEqual(result['runs'][0]['mbps'], 120)

    def test_dns_parser_bounds(self):
        self.assertEqual(d.skip_dns_name(b'\x01a\x00', 0), 3)
        for packet in [b'\xc0', b'\x3fabc', b'\xc0\xff', b'\x80a']:
            with self.assertRaises(ValueError):
                d.skip_dns_name(packet, 0)

    def test_cli_refuses_unapproved_active_traffic(self):
        cli = Path(d.__file__)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.zip'
            result = subprocess.run([sys.executable, str(cli), 'bench', '--output', str(path)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(path.exists())

    @unittest.skipUnless(os.name == 'posix', 'Linux read-only collection')
    def test_real_cli_collection_and_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.zip'
            process = subprocess.run([sys.executable, d.__file__, 'collect', '--output', str(path)], capture_output=True, timeout=60)
            self.assertEqual(process.returncode, 0, process.stderr)
            with zipfile.ZipFile(path) as archive:
                value = json.loads(archive.read('report.json'))
            self.assertEqual(value['action'], 'collect')
            self.assertIn('interfaces', value['data'])


if __name__ == '__main__':
    unittest.main()

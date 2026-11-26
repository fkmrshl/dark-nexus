#!/usr/bin/env python3
"""Real CLI, c-ares and libcurl against loopback fixtures that never forward."""
import csv
import hashlib
import heapq
import io
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import select
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest


BINARY = str(Path(sys.argv.pop(1)).resolve())


def question(packet):
    position = 12
    labels = []
    while True:
        length = packet[position]
        position += 1
        if not length:
            break
        if length > 63:
            raise ValueError('fixture accepts uncompressed DNS questions only')
        labels.append(packet[position:position + length].decode('ascii'))
        position += length
    rtype, rclass = struct.unpack('!HH', packet[position:position + 4])
    if rclass != 1:
        raise ValueError('unexpected DNS class')
    return '.'.join(labels).lower(), rtype, position + 4


class LocalDNS:
    def __init__(self, delay_ms=0, loss_every=0, outage=False, positive_index=None):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self.socket.bind(('127.0.0.1', 0))
        self.socket.settimeout(0.05)
        self.port = self.socket.getsockname()[1]
        self.stop = threading.Event()
        self.held = threading.Event()
        self.requests = []
        self.query_counts = {}
        self.errors = []
        self.wildcard = False
        self.apex_mx = None
        self.extra_records_unavailable = False
        self.delay_ms = delay_ms
        self.loss_every = loss_every
        self.outage = outage
        self.positive_index = positive_index
        self.pending = []
        self.sequence = 0
        self.worker = threading.Thread(target=self.serve, daemon=True)
        self.worker.start()

    def serve(self):
        while not self.stop.is_set():
            now = time.monotonic()
            while self.pending and self.pending[0][0] <= now:
                _, _, response, recipient = heapq.heappop(self.pending)
                self.socket.sendto(response, recipient)
            wait = max(0.0001, min(0.01, self.pending[0][0] - now)) if self.pending else 0.01
            self.socket.settimeout(wait)
            try:
                packet, peer = self.socket.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                name, rtype, end = question(packet)
                self.requests.append((name, rtype))
                key = (name, rtype)
                self.query_counts[key] = self.query_counts.get(key, 0) + 1
                if name == 'hold.example.test':
                    self.held.set()
                    continue
                benchmark_name = name.startswith('bench') and name.endswith('.example.test')
                if benchmark_name:
                    if self.outage:
                        continue
                    # Deterministic first-attempt AAAA losses exercise selective retries.
                    index = int(name.split('.')[0][5:])
                    if self.loss_every and index % self.loss_every == 0 and rtype == 28 and self.query_counts[key] == 1:
                        continue
                rcode, address, record_data = 0, None, None
                if name == 'example.com' and rtype == 1:
                    address = '192.0.2.1'
                elif name.endswith('.invalid'):
                    rcode = 3
                elif name == 'example.test' and rtype in (15, 16, 2, 33):
                    if self.extra_records_unavailable:
                        rcode = 2
                    elif rtype == 15 and self.apex_mx is not None:
                        exchange = b''.join(bytes([len(label)]) + label.encode('ascii')
                                            for label in self.apex_mx.split('.')) + b'\x00'
                        record_data = struct.pack('!H', 10) + exchange
                elif self.wildcard and name.endswith('.example.test'):
                    if rtype == 1:
                        address = f'192.0.2.{40 + len(self.requests) % 6}'
                elif name.startswith('dnxwc-'):
                    rcode = 3
                elif benchmark_name and index == self.positive_index:
                    address = '192.0.2.20' if rtype == 1 else '2001:db8::20' if rtype == 28 else None
                elif name in ('dual.example.test', 'good.example.test') or (
                        name.startswith('dual.') and name.endswith('.example.test')):
                    address = '192.0.2.20' if rtype == 1 else '2001:db8::20' if rtype == 28 else None
                elif name == 'v6.example.test':
                    address = '2001:db8::21' if rtype == 28 else None
                elif name == 'v4only.example.test':
                    address = '192.0.2.23' if rtype == 1 else None
                elif name == 'v4ok-v6fail.example.test':
                    if rtype == 1:
                        address = '192.0.2.25'
                    else:
                        rcode = 2
                elif name == 'v4fail-v6ok.example.test':
                    if rtype == 1:
                        rcode = 2
                    else:
                        address = '2001:db8::24'
                elif name == 'flaky.example.test':
                    if self.query_counts[key] == 1:
                        continue  # First attempt times out; the bounded retry succeeds.
                    address = '192.0.2.22' if rtype == 1 else '2001:db8::22' if rtype == 28 else None
                elif name == 'flaky-negative.example.test':
                    rcode = 2 if self.query_counts[key] == 1 else 3
                elif name == 'fail.example.test':
                    rcode = 2
                else:
                    rcode = 3
                if address is not None:
                    record_data = ipaddress.ip_address(address).packed
                record = (b'\xc0\x0c' + struct.pack('!HHIH', rtype, 1, 60, len(record_data)) + record_data
                          if record_data is not None else b'')
                header = packet[:2] + struct.pack('!HHHHH', 0x8180 | rcode, 1, bool(record), 0, 0)
                response = header + packet[12:end] + record
                if benchmark_name and self.delay_ms:
                    self.sequence += 1
                    heapq.heappush(self.pending, (time.monotonic() + self.delay_ms / 1000,
                                                  self.sequence, response, peer))
                else:
                    self.socket.sendto(response, peer)
            except Exception as error:
                self.errors.append(repr(error))

    def close(self):
        self.stop.set()
        self.worker.join(timeout=2)
        self.socket.close()


class BlockedProxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self):
        self.requests = []
        self.request_received = threading.Event()
        self.allow_response = threading.Event()
        self.allow_response.set()
        super().__init__(('127.0.0.1', 0), RejectRequest)
        self.worker = threading.Thread(target=self.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
        self.worker.start()

    def close(self):
        self.shutdown()
        self.server_close()
        self.worker.join(timeout=2)


class RejectRequest(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        first = self.rfile.readline(8192)
        self.server.requests.append(first.decode('ascii', errors='replace').strip())
        self.server.request_received.set()
        if self.server.allow_response.wait(5):
            try:
                self.wfile.write(b'HTTP/1.1 502 Fixture blocks upstream\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            except (BrokenPipeError, ConnectionResetError):
                pass


class SubdomainCLITests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='dark-nexus-subdomain-cli-')
        self.root = Path(self.temporary.name)
        self.home = self.root / 'home'
        self.home.mkdir()
        if os.geteuid() == 0:
            account = pwd.getpwnam('nobody')
            os.chown(self.root, account.pw_uid, account.pw_gid)
            os.chown(self.home, account.pw_uid, account.pw_gid)
        self.dns = LocalDNS()
        self.proxy = BlockedProxy()
        self.environment = dict(os.environ, HOME=str(self.home), NO_COLOR='1', TERM='dumb')
        if os.geteuid() == 0:
            self.environment.update(SUDO_UID=str(account.pw_uid), SUDO_GID=str(account.pw_gid))
        proxy = f'http://127.0.0.1:{self.proxy.server_address[1]}'
        for name in ('http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY'):
            self.environment[name] = proxy
        for name in ('no_proxy', 'NO_PROXY', 'VT_API_KEY', 'ST_API_KEY', 'SHODAN_API_KEY',
                     'CENSYS_API_ID', 'CENSYS_API_SECRET'):
            self.environment.pop(name, None)
        (self.root / 'resolvers.txt').write_text(f'127.0.0.1:{self.dns.port}\n')

    def tearDown(self):
        self.proxy.close()
        self.dns.close()
        self.temporary.cleanup()

    def command(self, words, fmt='json', output='-'):
        path = self.root / 'wordlist.txt'
        path.write_text('\n'.join(words) + '\n')
        return [BINARY, '--subdomain', 'example.test', '--wordlist', str(path), '--no-enrich',
                '--no-permutations', '--no-deep-passive', '--quiet', '--output', output, '--format', fmt]

    def assert_local_activity(self, start):
        self.assertFalse(self.dns.errors)
        self.assertIn(('example.com', 1), self.dns.requests)
        self.assertTrue(any(name.endswith('.invalid') for name, _ in self.dns.requests))
        requests = self.proxy.requests[start:]
        self.assertTrue(requests, 'crt.sh must reach the blocking loopback proxy')
        self.assertTrue(all(request == 'CONNECT crt.sh:443 HTTP/1.1' for request in requests), requests)
        self.assertTrue(all(name == 'example.com' or name.endswith('.invalid') or name.endswith('.example.test')
                            for name, _ in self.dns.requests), self.dns.requests)

    def run_case(self, words, fmt='json', code=0, output='-'):
        start = len(self.proxy.requests)
        result = subprocess.run(self.command(words, fmt, output), cwd=self.root, env=self.environment,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, code, (words, fmt, result.stdout[-5000:], result.stderr))
        self.assertNotIn('\x1b', result.stdout)
        self.assert_local_activity(start)
        automatic = json.loads((self.root / 'example.test_subdomains.json').read_text())
        if output == '-' and fmt == 'json':
            self.assertEqual(automatic, json.loads(result.stdout))
        if output == '-' and fmt == 'csv':
            self.assertEqual((self.root / 'example.test_subdomains.csv').read_text(), result.stdout)
        return result

    def test_delayed_negative_answers_cover_the_entire_wordlist(self):
        self.dns.delay_ms = 8
        report = json.loads(self.run_case([f'bench{i}' for i in range(1200)]).stdout)
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['subdomain_dns']['candidate_checks'], 1200)
        self.assertEqual(report['subdomain_dns']['unattempted_queries'], 0)
        self.assertFalse(report['subdomain_dns']['stopped_early'])
        self.assertTrue(all(self.dns.query_counts.get((f'bench{i}.example.test', family)) == 1
                            for i in range(1200) for family in (1, 28)))

    def test_dropped_aaaa_retries_do_not_repeat_successful_a(self):
        self.dns.delay_ms = 5
        self.dns.loss_every = 7
        report = json.loads(self.run_case([f'bench{i}' for i in range(100)]).stdout)
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['subdomain_dns']['candidate_checks'], 100)
        self.assertEqual(report['subdomain_dns']['incomplete_checks'], 0)
        for i in range(100):
            self.assertEqual(self.dns.query_counts[(f'bench{i}.example.test', 1)], 1)
            self.assertEqual(self.dns.query_counts[(f'bench{i}.example.test', 28)], 2 if i % 7 == 0 else 1)

    def test_dual_stack_and_ipv6_only_results_in_all_formats(self):
        for fmt in ('json', 'csv', 'txt'):
            with self.subTest(format=fmt):
                result = self.run_case(('dual', 'v6', 'absent'), fmt)
                if fmt == 'json':
                    report = json.loads(result.stdout)
                    self.assertEqual(report['status'], 'complete')
                    self.assertTrue(report['warnings'])
                    entries = {row['sub']: row for row in report['subdomains']}
                    self.assertEqual(set(entries), {'dual.example.test', 'v6.example.test'})
                    self.assertEqual(entries['dual.example.test']['ips'], ['192.0.2.20'])
                    self.assertEqual(entries['dual.example.test']['ipv6'], ['2001:db8::20'])
                    self.assertEqual(entries['v6.example.test']['ips'], [])
                    self.assertEqual(entries['v6.example.test']['ipv6'], ['2001:db8::21'])
                elif fmt == 'csv':
                    rows = list(csv.DictReader(io.StringIO(result.stdout)))
                    self.assertEqual({row['identifier'] for row in rows if row['record_type'] == 'subdomain'},
                                     {'dual.example.test', 'v6.example.test'})
                    v6 = next(row for row in rows if row['identifier'] == 'v6.example.test')
                    self.assertEqual(json.loads(v6['details'])['ipv6'], ['2001:db8::21'])
                else:
                    self.assertIn('Status: complete', result.stdout)
                    self.assertIn('2001:db8::21', result.stdout)
                    self.assertNotIn('absent.example.test', result.stdout)

    def test_nxdomain_is_successful_empty_result_in_all_formats(self):
        for fmt in ('json', 'csv', 'txt'):
            with self.subTest(format=fmt):
                result = self.run_case(('absent',), fmt)
                if fmt == 'json':
                    report = json.loads(result.stdout)
                    self.assertEqual(report['status'], 'complete')
                    self.assertEqual(report['errors'], [])
                    self.assertEqual(report['subdomains'], [])
                elif fmt == 'csv':
                    rows = list(csv.DictReader(io.StringIO(result.stdout)))
                    self.assertFalse(any(row['record_type'] == 'subdomain' for row in rows))
                    self.assertEqual(json.loads(rows[0]['details'])['status'], 'complete')
                else:
                    self.assertIn('Status: complete', result.stdout)

    def test_timed_out_names_recover_through_real_dns_retry(self):
        report = json.loads(self.run_case(('flaky',)).stdout)
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['errors'], [])
        self.assertEqual(report['subdomains'][0]['ips'], ['192.0.2.22'])
        self.assertEqual(report['subdomains'][0]['ipv6'], ['2001:db8::22'])
        for rtype in (1, 28):
            self.assertEqual(self.dns.query_counts[('flaky.example.test', rtype)], 2)

    def test_retry_can_complete_with_valid_negative_answer(self):
        report = json.loads(self.run_case(('flaky-negative',)).stdout)
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['errors'], [])
        self.assertEqual(report['subdomains'], [])

    def test_cli_can_disable_dns_retries(self):
        start = len(self.proxy.requests)
        command = self.command(('flaky',)) + ['--dns-concurrency', '16', '--dns-retries', '0']
        result = subprocess.run(command, cwd=self.root, env=self.environment,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assert_local_activity(start)
        report = json.loads(result.stdout)
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(len(report['errors']), 1)
        for rtype in (1, 28):
            self.assertEqual(self.dns.query_counts[('flaky.example.test', rtype)], 1)

    def test_terminal_accents_respect_color_controls_and_keep_reports_clean(self):
        for color in ('always', 'never', 'auto'):
            with self.subTest(color=color):
                start = len(self.proxy.requests)
                destination = self.root / f'colors-{color}.json'
                command = self.command(('dual', 'v6'), output=str(destination))
                command.remove('--quiet')
                command += ['--color', color]
                result = subprocess.run(command, cwd=self.root, env=self.environment,
                                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
                self.assert_local_activity(start)
                if color == 'always':
                    self.assertIn('\x1b[32m192.0.2.20', result.stdout)
                    self.assertRegex(result.stdout, r'\x1b\[32mIPv6: +2001:db8::20')
                else:
                    self.assertNotIn('\x1b', result.stdout)
                report = json.loads(destination.read_text())
                self.assertEqual({row['sub'] for row in report['subdomains']},
                                 {'dual.example.test', 'v6.example.test'})
                self.assertNotIn('\\u001b', destination.read_text())
        command = self.command(('dual', 'v6')) + ['--color', 'always']
        command.remove('--quiet')
        result = subprocess.run(command, cwd=self.root, env=self.environment,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('\x1b', result.stdout)
        self.assertEqual(len(json.loads(result.stdout)['subdomains']), 2)
        self.assertIn('\x1b[32m', result.stderr)

    def test_deep_mode_does_not_turn_rotating_wildcard_into_wordlist_findings(self):
        self.dns.wildcard = True
        start = len(self.proxy.requests)
        command = self.command(('www', 'mail', 'host123')) + ['--mode', 'deep']
        result = subprocess.run(command, cwd=self.root, env=self.environment,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assert_local_activity(start)
        report = json.loads(result.stdout)
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['subdomains'], [])
        self.assertEqual(report['subdomain_candidates'], [])
        self.assertTrue(any('wildcard' in warning.lower() for warning in report['warnings']))
        candidate_names = {'www.example.test', 'mail.example.test', 'host123.example.test'}
        self.assertFalse(any(name in candidate_names for name, _ in self.dns.requests))
        probes = [(name, rtype) for name, rtype in self.dns.requests if name.startswith('dnxwc-')]
        self.assertGreaterEqual(len({name for name, _ in probes}), 2)
        module = json.loads((self.root / 'example.test_subdomains.json').read_text())
        self.assertEqual(module, report)
        checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
        self.assertEqual(checkpoint['subdomain_counts'], {'resolved': 0, 'candidates': 0, 'total': 0})

    def test_bruteforce_respects_explicit_wordlist_instead_of_discovered_list(self):
        (self.root / 'best-dns-wordlist.txt').write_text('discovered-only\n')
        start = len(self.proxy.requests)
        command = self.command(('dual', 'v6', 'absent')) + ['--bruteforce']
        result = subprocess.run(command, cwd=self.root, env=self.environment,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assert_local_activity(start)
        queried = {name for name, _ in self.dns.requests
                   if name.endswith('.example.test') and not name.startswith('dnxwc-')}
        self.assertEqual(queried, {'dual.example.test', 'v6.example.test', 'absent.example.test'})
        report = json.loads(result.stdout)
        self.assertEqual({row['sub'] for row in report['subdomains']},
                         {'dual.example.test', 'v6.example.test'})

    def test_passive_only_fails_when_its_only_source_is_unavailable(self):
        start = len(self.proxy.requests)
        command = [BINARY, '--subdomain', 'example.test', '--mode', 'deep', '--passive-only',
                   '--no-enrich', '--no-deep-passive', '--output', '-', '--format', 'json']
        result = subprocess.run(command, cwd=self.root, env=self.environment,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
        self.assert_local_activity(start)
        queried = [name for name, _ in self.dns.requests
                   if name.endswith('.example.test') and not name.startswith('dnxwc-')]
        self.assertEqual(queried, [])
        report = json.loads(result.stdout)
        self.assertEqual(report['status'], 'failed')
        self.assertIn('All enabled passive sources failed', result.stderr)
        self.assertIn('reports saved (status: failed', result.stderr)
        self.assertNotIn('[+] crt.sh', result.stderr)
        self.assertEqual(report['subdomain_dns']['candidate_checks'], 0)
        self.assertEqual(report['subdomains'], [])
        self.assertEqual(report['subdomain_candidates'], [])
        self.assertEqual(json.loads((self.root / 'example.test_subdomains.json').read_text()), report)
        checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
        self.assertTrue(checkpoint.pop('checkpoint')['final'])
        self.assertEqual(checkpoint, report)
        with (self.root / 'example.test_subdomains.csv').open(newline='') as stream:
            metadata = next(row for row in csv.DictReader(stream) if row['record_type'] == 'metadata')
        self.assertEqual(json.loads(metadata['details'])['status'], 'failed')

    def test_passive_only_accepts_a_successful_empty_source_among_failures(self):
        tools = self.root / 'tools'
        tools.mkdir()
        dig = tools / 'dig'
        dig.write_text('#!/bin/sh\nexit 1\n')
        dig.chmod(0o755)
        environment = dict(self.environment, PATH=str(tools) + os.pathsep + self.environment.get('PATH', os.defpath))
        command = [BINARY, '--subdomain', 'example.test', '--passive-only', '--deep-passive',
                   '--no-enrich', '--quiet', '--output', '-']
        for status, code in (('failed', 1), ('complete', 0)):
            with self.subTest(status=status):
                if code == 0:
                    dig.write_text("#!/bin/sh\nprintf '%s\\n' "
                                   "';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1' "
                                   "';; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 0'\n")
                result = subprocess.run(command, cwd=self.root, env=environment,
                                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, code, (result.stdout, result.stderr))
                report = json.loads(result.stdout)
                self.assertEqual(report['status'], status)
                self.assertEqual(report['subdomains'], [])
                self.assertTrue(any(w.startswith('crt.sh:') for w in report['warnings']))
                self.assertEqual(report['subdomain_dns']['candidate_checks'], 0)

    def test_passive_only_cancellation_takes_priority_over_source_failure(self):
        self.proxy.allow_response.clear()
        command = [BINARY, '--subdomain', 'example.test', '--passive-only', '--no-deep-passive',
                   '--no-enrich', '--quiet', '--output', '-']
        process = subprocess.Popen(command, cwd=self.root, env=self.environment,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        try:
            self.assertTrue(self.proxy.request_received.wait(5), 'passive request never reached the proxy')
            process.send_signal(signal.SIGINT)
            self.proxy.allow_response.set()
            stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 130, (stdout, stderr))
            report = json.loads(stdout)
            self.assertEqual(report['status'], 'cancelled')
            self.assertEqual(report['errors'], [])
            checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
            self.assertTrue(checkpoint.pop('checkpoint')['final'])
            self.assertEqual(checkpoint, report)
        finally:
            self.proxy.allow_response.set()
            if process.poll() is None:
                process.kill()
            process.communicate()

    def test_additional_dns_uses_the_selected_resolver_and_never_the_system_view(self):
        dig = shutil.which('dig', path=self.environment.get('PATH', os.defpath))
        if dig is None:
            self.skipTest('dig is unavailable')
        alternate = LocalDNS()
        self.addCleanup(alternate.close)
        alternate.apex_mx = 'good.example.test'
        self.dns.apex_mx = 'dual.example.test'
        tools = self.root / 'tools'
        tools.mkdir()
        # Emulate a different system view without touching resolv.conf or leaving loopback.
        wrapper = tools / 'dig'
        wrapper.write_text(f'''#!{sys.executable}
import os
import sys
args = sys.argv[1:]
servers = [arg for arg in args if arg.startswith('@')]
if not servers:
    args.extend(['@127.0.0.1', '-p', '{alternate.port}'])
elif servers != ['@127.0.0.1'] or '-p' not in args or args[args.index('-p') + 1] != '{self.dns.port}':
    sys.exit('unexpected resolver endpoint')
os.execv({dig!r}, [{dig!r}, *args])
''')
        wrapper.chmod(0o755)
        environment = dict(self.environment, PATH=str(tools) + os.pathsep + self.environment.get('PATH', os.defpath))
        command = [BINARY, '--subdomain', 'example.test', '--passive-only', '--deep-passive',
                   '--no-enrich', '--quiet', '--output', '-']
        for unavailable in (False, True):
            with self.subTest(unavailable=unavailable):
                self.dns.extra_records_unavailable = unavailable
                start = len(self.dns.requests)
                result = subprocess.run(command, cwd=self.root, env=environment,
                                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, int(unavailable), (result.stdout, result.stderr))
                report = json.loads(result.stdout)
                names = [row['sub'] for row in report['subdomains']]
                self.assertEqual(names, [] if unavailable else ['dual.example.test'])
                self.assertEqual(report['status'], 'failed' if unavailable else 'complete')
                queries = self.dns.requests[start:]
                for kind in (15, 16, 2, 33):
                    self.assertIn(('example.test', kind), queries)
                if unavailable:
                    self.assertIn('All enabled passive sources failed', report['errors'])
                    for kind in ('MX', 'TXT', 'NS', 'SRV'):
                        self.assertTrue(any(warning.startswith(f'Passive DNS {kind}:')
                                            for warning in report['warnings']))
                else:
                    self.assertIn(('dual.example.test', 1), queries)
                    self.assertIn(('dual.example.test', 28), queries)
                self.assertEqual(alternate.requests, [])

    def test_default_deep_streams_discovered_wordlist(self):
        (self.root / 'best-dns-wordlist.txt').write_text('dual\nv6\nabsent\n')
        start = len(self.proxy.requests)
        report_path = self.root / 'default-deep.json'
        command = [BINARY, '--subdomain', 'example.test', '--mode', 'deep', '--no-enrich',
                   '--no-deep-passive', '--no-permutations', '--no-color', '--output', str(report_path), '--format', 'json']
        result = subprocess.run(command, cwd=self.root, env=self.environment,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, (result.stdout[-5000:], result.stderr))
        self.assert_local_activity(start)
        self.assertIn('streaming:', result.stdout)
        self.assertIn('DNS concurrency: 64', result.stdout)
        self.assertRegex(result.stdout,
                         r'\[wildcard scopes\]\s+scopes=1 clear=1 wildcard=0 uncertain=0 limit=64 reached=no')
        self.assertIn('best-dns-wordlist.txt', result.stdout)
        self.assertNotRegex(result.stdout, r'\bbuiltin \(\d+ words\)')
        queried = [name for name, _ in self.dns.requests
                   if name.endswith('.example.test') and not name.startswith('dnxwc-')]
        self.assertEqual(set(queried), {'dual.example.test', 'v6.example.test', 'absent.example.test'})
        report = json.loads(report_path.read_text())
        self.assertEqual({row['sub'] for row in report['subdomains']},
                         {'dual.example.test', 'v6.example.test'})
        self.assertEqual(report['subdomain_candidates'], [])

    def test_default_fast_keeps_builtin_when_large_wordlist_is_available(self):
        (self.root / 'best-dns-wordlist.txt').write_text('discovered-only\n')
        start = len(self.proxy.requests)
        report_path = self.root / 'default-fast.json'
        command = [BINARY, '--subdomain', 'example.test', '--mode', 'fast', '--no-enrich',
                   '--no-deep-passive', '--no-permutations', '--output', str(report_path), '--format', 'json']
        result = subprocess.run(command, cwd=self.root, env=self.environment,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, (result.stdout[-5000:], result.stderr))
        self.assert_local_activity(start)
        match = re.search(r'\bbuiltin \((\d+) words\)', result.stdout)
        self.assertIsNotNone(match, result.stdout)
        self.assertLessEqual(int(match.group(1)), 512)
        self.assertNotIn('streaming:', result.stdout)
        self.assertNotIn('discovered-only.example.test', {name for name, _ in self.dns.requests})

    def test_bruteforce_fast_uses_discovered_wordlist(self):
        (self.root / 'best-dns-wordlist.txt').write_text('dual\nv6\nabsent\n')
        start = len(self.proxy.requests)
        command = [BINARY, '--subdomain', 'example.test', '--mode', 'fast', '--bruteforce',
                   '--no-enrich', '--no-deep-passive', '--no-permutations', '--quiet',
                   '--output', '-', '--format', 'json']
        result = subprocess.run(command, cwd=self.root, env=self.environment,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assert_local_activity(start)
        queried = {name for name, _ in self.dns.requests
                   if name.endswith('.example.test') and not name.startswith('dnxwc-')}
        self.assertEqual(queried, {'dual.example.test', 'v6.example.test', 'absent.example.test'})

    def test_servfail_is_exported_as_failure_in_all_formats(self):
        for fmt in ('json', 'csv', 'txt'):
            with self.subTest(format=fmt):
                result = self.run_case(('fail',), fmt, code=1)
                self.assertIn('DNS', result.stderr)
                if fmt == 'json':
                    report = json.loads(result.stdout)
                    self.assertEqual(report['status'], 'failed')
                    self.assertEqual(report['subdomains'], [])
                    self.assertTrue(report['errors'])
                elif fmt == 'csv':
                    rows = list(csv.DictReader(io.StringIO(result.stdout)))
                    self.assertTrue(any(row['record_type'] == 'error' for row in rows))
                    self.assertEqual(json.loads(rows[0]['details'])['status'], 'failed')
                else:
                    self.assertIn('Status: failed', result.stdout)
                    self.assertIn('Error:', result.stdout)

    def test_partial_dns_results_survive_real_cli_errors(self):
        report = json.loads(self.run_case(('good', 'fail'), code=1).stdout)
        self.assertEqual(report['status'], 'partial')
        self.assertEqual([row['sub'] for row in report['subdomains']], ['good.example.test'])
        module = json.loads((self.root / 'example.test_subdomains.json').read_text())
        self.assertEqual(module, report)

    def test_report_file_and_module_exports_are_usable(self):
        result = self.run_case(('dual', 'v6'), output=str(self.root / 'report.json'))
        self.assertEqual(result.stdout, '')
        report = json.loads((self.root / 'report.json').read_text())
        self.assertEqual(len(report['subdomains']), 2)
        module = json.loads((self.root / 'example.test_subdomains.json').read_text())
        checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
        self.assertEqual(module, report)
        self.assertEqual(checkpoint['subdomain_counts']['total'], 2)
        self.assertTrue(checkpoint.pop('checkpoint')['final'])
        self.assertEqual(checkpoint, report)
        self.assertTrue(all(row['ipv6'] for row in module['subdomains']))

    def test_requested_export_failure_updates_automatic_reports(self):
        destination = self.root / 'report.json'
        destination.mkdir()
        result = self.run_case(('dual',), code=1, output=str(destination))
        self.assertEqual(result.stdout, '')
        report = json.loads((self.root / 'example.test_subdomains.json').read_text())
        self.assertEqual(report['status'], 'partial')
        self.assertEqual(len(report['subdomains']), 1)
        self.assertTrue(any('failed to write report' in error for error in report['errors']))
        checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
        self.assertEqual(checkpoint['errors'], report['errors'])
        self.assertTrue(destination.is_dir())

    def test_sigint_during_stdout_export_preserves_published_status(self):
        names = [f'dual.team{i}' for i in range(20)]
        with subprocess.Popen(self.command(names), cwd=self.root, env=self.environment,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, pipesize=4096) as proc:
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 15)[0])
                self.assertIsNone(proc.poll())
                proc.send_signal(signal.SIGINT)
                output, errors = proc.communicate(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
        self.assertEqual(proc.returncode, 0, errors)
        self.assertGreater(len(output), 4096)
        published = json.loads(output)
        self.assertEqual(published['status'], 'complete')
        self.assertEqual(json.loads((self.root / 'example.test_subdomains.json').read_text()), published)
        checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
        self.assertTrue(checkpoint.pop('checkpoint')['final'])
        self.assertEqual(checkpoint, published)
        with (self.root / 'example.test_subdomains.csv').open(newline='') as stream:
            meta = next(r for r in csv.DictReader(stream) if r['record_type'] == 'metadata')
        self.assertEqual(json.loads(meta['details'])['status'], published['status'])

    def test_non_quiet_export_failure_and_final_status_semantics(self):
        # Case A: explicit --output points to an existing directory without --quiet.
        bad_dir = self.root / 'bad-export'
        bad_dir.mkdir()
        destination = bad_dir / 'report.json'
        destination.mkdir()
        cmd = [arg for arg in self.command(('dual',), output=str(destination)) if arg != '--quiet']
        fail_res = subprocess.run(cmd, cwd=self.root, env=self.environment,
                                  stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(fail_res.returncode, 1, (fail_res.stdout, fail_res.stderr))
        self.assertNotIn('status: complete', fail_res.stdout)
        self.assertNotIn('status: complete', fail_res.stderr)
        self.assertNotIn('[run status]', fail_res.stdout)
        self.assertNotIn('Report saved:', fail_res.stderr)
        self.assertIn(
            'Subdomain reports saved (status: partial; incomplete scan): '
            'example.test_subdomains.json, example.test_subdomains.csv, '
            'example.test_subdomains_checkpoint.json',
            fail_res.stderr)
        self.assertEqual(fail_res.stderr.count('failed to write report:'), 1, fail_res.stderr)
        report = json.loads((self.root / 'example.test_subdomains.json').read_text())
        self.assertEqual(report['status'], 'partial')
        self.assertEqual([row['sub'] for row in report['subdomains']], ['dual.example.test'])
        self.assertTrue(any('failed to write report' in error for error in report['errors']), report['errors'])
        with (self.root / 'example.test_subdomains.csv').open(newline='') as f:
            csv_rows = list(csv.DictReader(f))
        csv_meta = next(json.loads(r['details']) for r in csv_rows if r['record_type'] == 'metadata')
        self.assertEqual(csv_meta['status'], 'partial')
        self.assertEqual([r['identifier'] for r in csv_rows if r['record_type'] == 'subdomain'],
                         ['dual.example.test'])
        self.assertTrue(any(r['record_type'] == 'error' and
                            'failed to write report' in (r.get('value', '') + r.get('details', ''))
                            for r in csv_rows), csv_rows)
        checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
        self.assertTrue(checkpoint.pop('checkpoint')['final'])
        self.assertEqual(checkpoint, report)
        self.assertTrue(destination.is_dir())

        # Case B: normal non-quiet file export reports complete and exits 0.
        good_out = self.root / 'good_report.json'
        ok_cmd = [arg for arg in self.command(('dual',), output=str(good_out)) if arg != '--quiet']
        ok_res = subprocess.run(ok_cmd, cwd=self.root, env=self.environment,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(ok_res.returncode, 0, (ok_res.stdout, ok_res.stderr))
        self.assertIn('Subdomain reports saved (status: complete):', ok_res.stderr)
        self.assertIn(f'Report saved: {good_out}', ok_res.stderr)
        good_rep = json.loads(good_out.read_text())
        self.assertEqual(good_rep['status'], 'complete')
        self.assertEqual(json.loads((self.root / 'example.test_subdomains.json').read_text()), good_rep)
        good_chk = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
        self.assertTrue(good_chk.pop('checkpoint')['final'])
        self.assertEqual(good_chk, good_rep)

        # Case C: --output - keeps machine-readable JSON on stdout even without --quiet.
        stdout_cmd = [arg for arg in self.command(('dual',), fmt='json', output='-') if arg != '--quiet']
        stdout_res = subprocess.run(stdout_cmd, cwd=self.root, env=self.environment,
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(stdout_res.returncode, 0, (stdout_res.stdout, stdout_res.stderr))
        stdout_rep = json.loads(stdout_res.stdout)
        self.assertEqual(stdout_rep['status'], 'complete')
        self.assertIn('Subdomain reports saved (status: complete):', stdout_res.stderr)

        # Case D: SIGINT without --quiet preserves cancelled status and exit code 130.
        self.dns.held.clear()
        hold_cmd = [arg for arg in self.command(('dual', 'hold'), output=str(self.root / 'cancel.json'))
                    if arg != '--quiet']
        proc = subprocess.Popen(
            hold_cmd, cwd=self.root, env=self.environment,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            self.assertTrue(self.dns.held.wait(5), 'hold query never reached loopback DNS fixture')
            time.sleep(0.05)
            proc.send_signal(signal.SIGINT)
            out, err = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 130, (out, err))
            self.assertNotIn('status: complete', out + err)
            self.assertIn('Subdomain reports saved (status: cancelled; partial scan):', err)
            cancel_rep = json.loads((self.root / 'cancel.json').read_text())
            self.assertEqual(cancel_rep['status'], 'cancelled')
            counts = cancel_rep['subdomain_counts']
            checks = cancel_rep['subdomain_dns']['candidate_checks']
            self.assertEqual(err.splitlines()[-1],
                             'dark-nexus: interrupted. Partial results saved: '
                             f"resolved={counts['resolved']}, candidates={counts['candidates']}, "
                             f'DNS name checks={checks}.')
            self.assertEqual(json.loads((self.root / 'example.test_subdomains.json').read_text()), cancel_rep)
            cancel_chk = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
            self.assertTrue(cancel_chk.pop('checkpoint')['final'])
            self.assertEqual(cancel_chk, cancel_rep)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()

    def test_cancelled_scan_reports_automatic_export_failure(self):
        csv_destination = self.root / 'example.test_subdomains.csv'
        csv_destination.mkdir()
        command = self.command(('dual', 'hold'))
        command.remove('--quiet')
        with subprocess.Popen(command, cwd=self.root, env=self.environment,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as proc:
            try:
                self.assertTrue(self.dns.held.wait(5), 'hold query never reached loopback DNS fixture')
                proc.send_signal(signal.SIGINT)
                output, errors = proc.communicate(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
        self.assertEqual(proc.returncode, 130, (output, errors))
        self.assertIn('Subdomain reports could not all be saved (status: cancelled;', errors)
        self.assertNotIn('Partial results saved:', errors)
        self.assertTrue(csv_destination.is_dir())
        report = json.loads(output)
        self.assertEqual(report['status'], 'cancelled')
        self.assertTrue(any(csv_destination.name in error for error in report['errors']))
        self.assertEqual(json.loads((self.root / 'example.test_subdomains.json').read_text()), report)

    def test_conflicting_automatic_output_formats_are_rejected_before_scanning(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        for filename, fmt in (('example.test_subdomains.json', 'csv'),
                              ('example.test_subdomains.csv', 'json'),
                              ('example.test_subdomains_checkpoint.json', 'csv')):
            with self.subTest(filename=filename):
                destination = self.root / filename
                destination.write_text('previous content')
                command = self.command(('dual',), fmt=fmt, output=str(alias / filename))
                result = subprocess.run(command, cwd=self.root, env=self.environment,
                                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn('conflicts with automatic', result.stderr)
                self.assertEqual(destination.read_text(), 'previous content')
        self.assertEqual(self.dns.requests, [])
        self.assertEqual(self.proxy.requests, [])

    def test_reports_cannot_replace_input_wordlists(self):
        source = self.root / 'best-dns-wordlist.txt'
        original = b'dual\nv6\n'
        source.write_bytes(original)
        alias = self.root / 'alias.txt'
        alias.symlink_to(source)
        cases = [
            (['--wordlist', str(source)], ['--output', str(source)]),
            (['--wordlist', str(alias)], ['--output', str(source)]),
            (['--wordlist', str(source)], ['--log-file', str(alias)]),
            (['--mode', 'deep'], ['--output', str(source)]),
        ]
        for suffix, output in (('json', []), ('csv', ['--output', '-']),
                               ('checkpoint.json', ['--output', 'example.test_subdomains.json'])):
            filename = 'example.test_subdomains_checkpoint.json' if suffix == 'checkpoint.json' else 'example.test_subdomains.' + suffix
            cases.append((['--wordlist', filename], output))
        for selection, output in cases:
            with self.subTest(selection=selection, output=output):
                wordlist = self.root / selection[1] if selection[0] == '--wordlist' else source
                wordlist.write_bytes(original)
                result = subprocess.run([BINARY, '--subdomain', 'example.test', *selection, *output],
                                        cwd=self.root, env=self.environment, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn('conflicts with input wordlist', result.stderr)
                self.assertEqual(wordlist.read_bytes(), original)
        self.assertEqual(self.dns.requests, [])
        self.assertEqual(self.proxy.requests, [])

    def test_reports_cannot_replace_input_resolvers(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        default_resolvers = self.root / 'resolvers.txt'
        original_default = default_resolvers.read_bytes()
        default_resolvers.unlink()
        try:
            for resolver_path in (
                self.root / 'resolvers.txt',
                self.root / 'resolvers_trusted.txt',
                self.home / 'resolvers.txt',
            ):
                for suffix in ('_checkpoint.json', '.json', '.csv'):
                    with self.subTest(resolver=str(resolver_path), suffix=suffix):
                        destination = self.root / f'example.test_subdomains{suffix}'
                        destination.write_bytes(b'127.0.0.1\n')
                        resolver_path.symlink_to(destination)
                        try:
                            res = subprocess.run(
                                [BINARY, '--subdomain', 'example.test', '--passive-only',
                                 '--no-enrich', '--no-deep-passive', '--quiet'],
                                cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=15)
                            self.assertEqual(res.returncode, 2, res.stderr)
                            self.assertIn('conflicts with input DNS resolver file', res.stderr)
                            self.assertEqual(destination.read_bytes(), b'127.0.0.1\n')
                            for other_suffix in ('_checkpoint.json', '.json', '.csv'):
                                if other_suffix != suffix:
                                    self.assertFalse((self.root / f'example.test_subdomains{other_suffix}').exists())
                        finally:
                            resolver_path.unlink(missing_ok=True)
                            destination.unlink(missing_ok=True)

            dangling_dest = self.root / 'example.test_subdomains_checkpoint.json'
            for dangling_resolver in (self.root / 'resolvers.txt', self.home / 'resolvers.txt'):
                with self.subTest(dangling_resolver=str(dangling_resolver)):
                    dangling_resolver.symlink_to(dangling_dest)
                    try:
                        res = subprocess.run(
                            [BINARY, '--subdomain', 'example.test', '--passive-only',
                             '--no-enrich', '--no-deep-passive', '--quiet'],
                            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=15)
                        self.assertEqual(res.returncode, 2, res.stderr)
                        self.assertIn('conflicts with input DNS resolver file', res.stderr)
                        self.assertFalse(dangling_dest.exists())
                    finally:
                        dangling_resolver.unlink(missing_ok=True)
        finally:
            default_resolvers.write_bytes(original_default)

        out_link = self.root / 'out_link.json'
        out_link.symlink_to(default_resolvers)
        try:
            for output_arg in (str(default_resolvers), str(out_link), str(alias / 'resolvers.txt')):
                with self.subTest(output=output_arg):
                    res = subprocess.run(
                        [BINARY, '--subdomain', 'example.test', '--passive-only',
                         '--no-enrich', '--no-deep-passive', '--quiet',
                         '--output', output_arg, '--format', 'json'],
                        cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
                        capture_output=True, text=True, timeout=15)
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertIn('conflicts with input DNS resolver file', res.stderr)
                    self.assertEqual(default_resolvers.read_bytes(), original_default)
        finally:
            out_link.unlink(missing_ok=True)

        self.assertEqual(self.dns.requests, [])
        self.assertEqual(self.proxy.requests, [])

    def test_log_file_rejects_fifo_with_or_without_a_reader(self):
        fifo = self.root / 'scan.fifo'
        os.mkfifo(fifo, 0o666)
        fifo.chmod(0o666)
        command = self.command(('dual',))
        for with_reader in (False, True):
            with self.subTest(with_reader=with_reader):
                reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK) if with_reader else None
                try:
                    result = subprocess.run(command + ['--log-file', str(fifo)], cwd=self.root,
                                            env=self.environment, stdin=subprocess.DEVNULL,
                                            capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
                    self.assertIn('cannot open log file', result.stderr)
                    self.assertIn('writable regular file', result.stderr)
                    self.assertEqual(result.stdout, '')
                    if reader is not None:
                        self.assertEqual(os.read(reader, 1), b'')
                finally:
                    if reader is not None:
                        os.close(reader)
        self.assertEqual(self.dns.requests, [])
        self.assertEqual(self.proxy.requests, [])
        self.assertFalse(list(self.root.glob('example.test_subdomains*')))
        result = self.run_case(('dual',))
        self.assertEqual(json.loads(result.stdout)['status'], 'complete')

    def test_log_file_collisions_are_rejected_before_opening_logger(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        sub = self.root / 'sub'
        sub.mkdir()
        marker = b'MARKER_PRESERVED\n'
        resolvers_file = self.root / 'resolvers.txt'
        original_resolvers = resolvers_file.read_bytes()

        for target_name in (
            'example.test_subdomains_checkpoint.json',
            'example.test_subdomains.json',
            'example.test_subdomains.csv',
            'resolvers.txt',
            'custom.json',
        ):
            target = self.root / target_name
            saved = original_resolvers if target_name == 'resolvers.txt' else marker
            if target_name != 'resolvers.txt':
                target.write_bytes(marker)
            log_link = self.root / 'log_link.log'
            log_link.symlink_to(target)
            try:
                for log_arg in (str(target), str(log_link), str(alias / target_name)):
                    extra_out = ['--output', str(target)] if target_name == 'custom.json' else []
                    with self.subTest(target=target_name, log_arg=log_arg):
                        res = subprocess.run(
                            [BINARY, '--subdomain', 'example.test', '--passive-only',
                             '--no-enrich', '--no-deep-passive', '--quiet',
                             '--log-file', log_arg, *extra_out],
                            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=15)
                        self.assertEqual(res.returncode, 2, res.stderr)
                        self.assertIn('conflicts with', res.stderr)
                        self.assertEqual(target.read_bytes(), saved)
            finally:
                log_link.unlink(missing_ok=True)
                if target_name != 'resolvers.txt':
                    target.unlink(missing_ok=True)
                for auto in ('example.test_subdomains.json', 'example.test_subdomains.csv',
                             'example.test_subdomains_checkpoint.json'):
                    (self.root / auto).unlink(missing_ok=True)

        new_out = self.root / 'new_out.json'
        dangling_log = self.root / 'dangling.log'
        dangling_log.symlink_to(new_out)
        try:
            for log_arg in (
                str(new_out),
                str(alias / 'new_out.json'),
                str(sub / '..' / 'new_out.json'),
                str(dangling_log),
            ):
                with self.subTest(nonexistent_pair=log_arg):
                    res = subprocess.run(
                        [BINARY, '--subdomain', 'example.test', '--passive-only',
                         '--no-enrich', '--no-deep-passive', '--quiet',
                         '--log-file', log_arg, '--output', str(new_out)],
                        cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
                        capture_output=True, text=True, timeout=15)
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertIn('conflicts with', res.stderr)
                    self.assertFalse(new_out.exists())
        finally:
            dangling_log.unlink(missing_ok=True)

        for auto_log in (
            str(self.root / 'example.test_subdomains_checkpoint.json'),
            str(alias / 'example.test_subdomains.json'),
        ):
            with self.subTest(nonexistent_auto=auto_log):
                res = subprocess.run(
                    [BINARY, '--subdomain', 'example.test', '--passive-only',
                     '--no-enrich', '--no-deep-passive', '--quiet',
                     '--log-file', auto_log],
                    cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, timeout=15)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn('conflicts with', res.stderr)
                self.assertFalse((self.root / 'example.test_subdomains_checkpoint.json').exists())
                self.assertFalse((self.root / 'example.test_subdomains.json').exists())

        resolvers_file.unlink()
        try:
            for resolver_log in (
                str(self.root / 'resolvers.txt'),
                str(alias / 'resolvers_trusted.txt'),
                str(self.home / 'resolvers.txt'),
            ):
                with self.subTest(nonexistent_resolver_log=resolver_log):
                    res = subprocess.run(
                        [BINARY, '--subdomain', 'example.test', '--passive-only',
                         '--no-enrich', '--no-deep-passive', '--quiet',
                         '--log-file', resolver_log],
                        cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
                        capture_output=True, text=True, timeout=15)
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertIn('conflicts with', res.stderr)
                    self.assertFalse(Path(resolver_log).exists())
        finally:
            resolvers_file.write_bytes(original_resolvers)

        self.assertEqual(self.dns.requests, [])
        self.assertEqual(self.proxy.requests, [])

        distinct_log = self.root / 'scan.log'
        custom_out = self.root / 'custom_ok.json'
        res_ok = subprocess.run(
            self.command(('dual',), fmt='json', output=str(custom_out)) + ['--log-file', str(distinct_log)],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertTrue(distinct_log.exists())
        for line in distinct_log.read_text().splitlines():
            json.loads(line)
        self.assertEqual(json.loads(custom_out.read_text())['subdomains'][0]['sub'], 'dual.example.test')

        coalesced_log = self.root / 'coalesced.log'
        coalesced_out = self.root / 'example.test_subdomains.json'
        res_coalesced = subprocess.run(
            self.command(('dual',), fmt='json', output=str(coalesced_out)) + ['--log-file', str(coalesced_log)],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(res_coalesced.returncode, 0, res_coalesced.stderr)
        self.assertTrue(coalesced_log.exists())
        for line in coalesced_log.read_text().splitlines():
            json.loads(line)
        self.assertEqual(json.loads(coalesced_out.read_text())['subdomains'][0]['sub'], 'dual.example.test')

    def test_compatible_automatic_output_paths_are_written_once_with_correct_schema(self):
        for filename, fmt in (('example.test_subdomains.json', 'json'),
                              ('example.test_subdomains.csv', 'csv'),
                              ('example.test_subdomains_checkpoint.json', 'json')):
            with self.subTest(filename=filename):
                result = self.run_case(('dual',), fmt=fmt, output=str(self.root / filename))
                self.assertEqual(result.stdout, '')
                canonical = json.loads((self.root / 'example.test_subdomains.json').read_text())
                checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
                self.assertTrue(checkpoint.pop('checkpoint')['final'])
                self.assertEqual(checkpoint, canonical)

    def test_signals_cancel_active_dns_and_preserve_json(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=sig):
                self.dns.held.clear()
                stale_checkpoint = self.root / 'example.test_subdomains_checkpoint.json'
                stale_checkpoint.write_text(json.dumps({
                    'status': 'complete',
                    'checkpoint': {'final': True},
                    'subdomains': [{'sub': 'stale.example.test'}],
                }))
                start = len(self.proxy.requests)
                process = subprocess.Popen(self.command(('good', 'hold')), cwd=self.root,
                                           env=self.environment, stdin=subprocess.DEVNULL,
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    self.assertTrue(self.dns.held.wait(5), 'CLI never reached the local waiting DNS fixture')
                    time.sleep(0.08)
                    started = time.monotonic()
                    process.send_signal(sig)
                    stdout, stderr = process.communicate(timeout=5)
                    self.assertEqual(process.returncode, 130, (stdout, stderr))
                    self.assertLess(time.monotonic() - started, 3)
                    self.assertNotIn('\x1b', stdout)
                    report = json.loads(stdout)
                    self.assertEqual(report['status'], 'cancelled')
                    self.assertTrue(any(row['sub'] == 'good.example.test' for row in report['subdomains']), report)
                    self.assert_local_activity(start)
                    self.assertEqual(json.loads((self.root / 'example.test_subdomains.json').read_text()), report)
                    checkpoint = json.loads(stale_checkpoint.read_text())
                    self.assertTrue(checkpoint.pop('checkpoint')['final'])
                    self.assertEqual(checkpoint, report)
                    self.assertNotIn('stale.example.test', json.dumps(checkpoint))
                    self.assertLessEqual(report['subdomain_dns']['candidate_checks'], 2)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.communicate()

    def test_long_domain_exports_and_atomic_long_output_succeed(self):
        def make_domain(length, suffix='example.test', tag='a'):
            tail = '.' + suffix
            body_len = length - len(tail)
            body = []
            current = 0
            while current < body_len:
                if body:
                    body.append('.')
                    current += 1
                remaining = body_len - current
                chunk = (62 if remaining == 64 else 63) if remaining > 63 else remaining
                body.append('a' * chunk)
                current += chunk
            return ''.join(body)[:-1] + tag + tail

        def expected_short_prefix(domain):
            head = domain[:192].rstrip('.-')
            return f'{head}_{hashlib.sha256(domain.encode("ascii")).hexdigest()[:16]}'

        def read_csv_rows(path):
            with path.open(newline='') as stream:
                return list(csv.DictReader(stream))

        wordlist = self.root / 'wordlist.txt'
        wordlist.write_text('dual\n')

        domain225 = make_domain(225, tag='a')
        self.assertEqual(len(domain225), 225)
        start = len(self.proxy.requests)
        res225 = subprocess.run(
            [BINARY, '--subdomain', domain225, '--wordlist', str(wordlist), '--no-enrich',
             '--no-permutations', '--no-deep-passive', '--quiet', '--output', '-', '--format', 'json'],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(res225.returncode, 0, (res225.stdout[-5000:], res225.stderr))
        self.assert_local_activity(start)
        rep225 = json.loads(res225.stdout)
        self.assertEqual(rep225['status'], 'complete')
        self.assertEqual(rep225['target'], domain225)
        self.assertEqual([row['sub'] for row in rep225['subdomains']], ['dual.' + domain225])
        self.assertEqual(json.loads((self.root / f'{domain225}_subdomains.json').read_text()), rep225)
        chk225 = json.loads((self.root / f'{domain225}_subdomains_checkpoint.json').read_text())
        self.assertTrue(chk225.pop('checkpoint')['final'])
        self.assertEqual(chk225, rep225)
        csv225 = read_csv_rows(self.root / f'{domain225}_subdomains.csv')
        self.assertEqual(next(row['target'] for row in csv225 if row['record_type'] == 'metadata'), domain225)
        self.assertEqual(next(row['identifier'] for row in csv225 if row['record_type'] == 'subdomain'),
                         'dual.' + domain225)
        self.assertFalse(list(self.root.glob('*tmp*')))

        domain232 = make_domain(232, tag='b')
        self.assertEqual(len(domain232), 232)
        prefix232 = expected_short_prefix(domain232)
        start = len(self.proxy.requests)
        res232 = subprocess.run(
            [BINARY, '--subdomain', domain232, '--wordlist', str(wordlist), '--no-enrich',
             '--no-permutations', '--no-deep-passive', '--quiet', '--output', '-', '--format', 'json'],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(res232.returncode, 0, (res232.stdout[-5000:], res232.stderr))
        self.assert_local_activity(start)
        rep232 = json.loads(res232.stdout)
        self.assertEqual(rep232['status'], 'complete')
        self.assertEqual(rep232['target'], domain232)
        self.assertEqual([row['sub'] for row in rep232['subdomains']], ['dual.' + domain232])
        self.assertTrue(any('shortened to fit filesystem limits' in warning for warning in rep232['warnings']))
        self.assertFalse(any('checkpoint failed' in warning for warning in rep232['warnings']))
        short_json = self.root / f'{prefix232}_subdomains.json'
        short_csv = self.root / f'{prefix232}_subdomains.csv'
        short_chk = self.root / f'{prefix232}_subdomains_checkpoint.json'
        self.assertEqual(json.loads(short_json.read_text()), rep232)
        chk232 = json.loads(short_chk.read_text())
        self.assertTrue(chk232.pop('checkpoint')['final'])
        self.assertEqual(chk232, rep232)
        csv232 = read_csv_rows(short_csv)
        self.assertEqual(next(row['target'] for row in csv232 if row['record_type'] == 'metadata'), domain232)
        sub232 = next(row for row in csv232 if row['record_type'] == 'subdomain')
        self.assertEqual(sub232['target'], domain232)
        self.assertEqual(sub232['identifier'], 'dual.' + domain232)
        self.assertFalse(list(self.root.glob('*tmp*')))

        preserved = short_json.read_bytes()
        conflict = subprocess.run(
            [BINARY, '--subdomain', domain232, '--wordlist', str(wordlist), '--no-enrich',
             '--no-permutations', '--no-deep-passive', '--quiet', '--output', str(short_json), '--format', 'csv'],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(conflict.returncode, 2, conflict.stderr)
        self.assertIn('conflicts with automatic', conflict.stderr)
        self.assertEqual(short_json.read_bytes(), preserved)

        wl_conflict = subprocess.run(
            [BINARY, '--subdomain', domain232, '--wordlist', str(short_json), '--no-enrich',
             '--no-permutations', '--no-deep-passive', '--quiet'],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(wl_conflict.returncode, 2, wl_conflict.stderr)
        self.assertIn('conflicts with input wordlist', wl_conflict.stderr)
        self.assertEqual(short_json.read_bytes(), preserved)

        coalesced = subprocess.run(
            [BINARY, '--subdomain', domain232, '--wordlist', str(wordlist), '--no-enrich',
             '--no-permutations', '--no-deep-passive', '--quiet', '--output', str(short_json), '--format', 'json'],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(coalesced.returncode, 0, coalesced.stderr)
        self.assertEqual(coalesced.stdout, '')
        self.assertEqual(json.loads(short_json.read_text())['target'], domain232)
        self.assertFalse(list(self.root.glob('*tmp*')))

        domain253 = make_domain(253, tag='c')
        self.assertEqual(len(domain253), 253)
        prefix253 = expected_short_prefix(domain253)
        start = len(self.proxy.requests)
        res253 = subprocess.run(
            [BINARY, '--subdomain', domain253, '--passive-only', '--no-enrich',
             '--no-deep-passive', '--quiet', '--output', '-', '--format', 'json'],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(res253.returncode, 1, (res253.stdout[-5000:], res253.stderr))
        self.assert_local_activity(start)
        rep253 = json.loads(res253.stdout)
        self.assertEqual(rep253['status'], 'failed')
        self.assertIn('All enabled passive sources failed', res253.stderr)
        self.assertEqual(rep253['target'], domain253)
        self.assertEqual(rep253['subdomain_dns']['wildcard_scopes']['unprobeable'], 1)
        self.assertEqual(json.loads((self.root / f'{prefix253}_subdomains.json').read_text()), rep253)
        chk253 = json.loads((self.root / f'{prefix253}_subdomains_checkpoint.json').read_text())
        self.assertTrue(chk253.pop('checkpoint')['final'])
        self.assertEqual(chk253, rep253)
        csv253 = read_csv_rows(self.root / f'{prefix253}_subdomains.csv')
        self.assertEqual(next(row['target'] for row in csv253 if row['record_type'] == 'metadata'), domain253)
        self.assertFalse(list(self.root.glob('*tmp*')))

        long_out = self.root / ('r' * 250 + '.json')
        self.assertEqual(len(long_out.name), 255)
        self.run_case(('dual',), output=str(long_out))
        self.assertTrue(long_out.exists())
        out_rep = json.loads(long_out.read_text())
        self.assertEqual(out_rep['target'], 'example.test')
        self.assertEqual([row['sub'] for row in out_rep['subdomains']], ['dual.example.test'])
        self.assertFalse(list(self.root.glob('*tmp*')))

    def test_separate_a_and_aaaa_status_across_all_export_formats(self):
        words = ('dual', 'v4only', 'v6', 'v4ok-v6fail', 'v4fail-v6ok')
        json_out = self.run_case(words, fmt='json', code=1).stdout
        report = json.loads(json_out)
        self.assertEqual(report['status'], 'partial')
        stats = report['subdomain_dns']
        self.assertEqual(stats['ipv4_failed_checks'], 1)
        self.assertEqual(stats['ipv6_failed_checks'], 1)
        self.assertEqual(stats['partial_checks'], 2)
        self.assertEqual(stats['incomplete_checks'], 2)

        expected = {
            'dual.example.test': ('resolved', 'resolved', False, False),
            'v4only.example.test': ('resolved', 'no_records', False, False),
            'v6.example.test': ('no_records', 'resolved', False, False),
            'v4ok-v6fail.example.test': ('resolved', 'failed', False, True),
            'v4fail-v6ok.example.test': ('failed', 'resolved', True, False),
        }
        rows = {row['sub']: row for row in report['subdomains']}
        self.assertEqual(set(rows), set(expected))
        for host, (v4_st, v6_st, v4_err, v6_err) in expected.items():
            row = rows[host]
            self.assertEqual(row['ipv4_status'], v4_st, host)
            self.assertEqual(row['ipv6_status'], v6_st, host)
            self.assertEqual(bool(row['ipv4_error']), v4_err, host)
            self.assertEqual(bool(row['ipv6_error']), v6_err, host)

        checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
        self.assertTrue(checkpoint.pop('checkpoint')['final'])
        self.assertEqual(checkpoint, report)

        csv_out = self.run_case(words, fmt='csv', code=1).stdout
        csv_rows = {}
        for row in csv.DictReader(io.StringIO(csv_out)):
            if row['record_type'] == 'subdomain':
                csv_rows[row['identifier']] = json.loads(row['details'])
        self.assertEqual(set(csv_rows), set(expected))
        for host, (v4_st, v6_st, _, _) in expected.items():
            self.assertEqual(csv_rows[host]['ipv4_status'], v4_st)
            self.assertEqual(csv_rows[host]['ipv6_status'], v6_st)

        txt_out = self.run_case(words, fmt='txt', code=1).stdout
        txt_lines = {line.split()[0]: line for line in txt_out.splitlines() if line and not line.startswith(' ')}
        self.assertIn('[IPv6 lookup failed:', txt_lines['v4ok-v6fail.example.test'])
        self.assertIn('[IPv4 lookup failed:', txt_lines['v4fail-v6ok.example.test'])
        for clean in ('dual.example.test', 'v4only.example.test', 'v6.example.test'):
            self.assertNotIn('lookup failed', txt_lines[clean])

    def test_trailing_dot_domain_and_unified_deep_defaults(self):
        wordlist = self.root / 'wordlist.txt'
        wordlist.write_text('dual\nabsent\n')
        start = len(self.proxy.requests)
        result = subprocess.run(
            [BINARY, '--subdomain', 'Example.Test.', '--wordlist', str(wordlist),
             '--no-enrich', '--no-permutations', '--no-deep-passive',
             '--quiet', '--output', '-', '--format', 'json'],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, (result.stdout[-5000:], result.stderr))
        self.assert_local_activity(start)
        report = json.loads(result.stdout)
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['target'], 'example.test')
        self.assertEqual([row['sub'] for row in report['subdomains']], ['dual.example.test'])
        self.assertEqual(json.loads((self.root / 'example.test_subdomains.json').read_text()), report)
        self.assertFalse(list(self.root.glob('*Test*')))
        self.assertFalse(list(self.root.glob('*.test._subdomains*')))

        coalesced = subprocess.run(
            [BINARY, '--subdomain', 'example.test.', '--wordlist', str(wordlist),
             '--no-enrich', '--no-permutations', '--no-deep-passive',
             '--quiet', '--output', 'example.test_subdomains.json', '--format', 'json'],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(coalesced.returncode, 0, coalesced.stderr)
        self.assertEqual(coalesced.stdout, '')

        conflict = subprocess.run(
            [BINARY, '--subdomain', 'example.test.', '--wordlist', str(wordlist),
             '--output', 'example.test_subdomains.json', '--format', 'csv'],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(conflict.returncode, 2)

        long_body = '.'.join(['a' * 60, 'b' * 60, 'c' * 60, 'd' * 57])
        long_domain = f'{long_body}.example.test'
        self.assertEqual(len(long_domain), 253)
        long_res = subprocess.run(
            [BINARY, '--subdomain', long_domain + '.', '--passive-only',
             '--no-enrich', '--no-deep-passive', '--quiet', '--output', '-', '--format', 'json'],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(long_res.returncode, 1, (long_res.stdout[-5000:], long_res.stderr))
        self.assertIn('All enabled passive sources failed', long_res.stderr)
        self.assertEqual(json.loads(long_res.stdout)['target'], long_domain)

        before_invalid = len(self.dns.requests)
        for bad in ('example.test..', '.', '127.0.0.1.', '::1.'):
            bad_res = subprocess.run(
                [BINARY, '--subdomain', bad, '--passive-only'],
                cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=15)
            self.assertEqual(bad_res.returncode, 2, (bad, bad_res.stderr))
        self.assertEqual(len(self.dns.requests), before_invalid)

        (self.root / 'best-dns-wordlist.txt').write_text('dual\nabsent\n')
        deep_out = self.root / 'deep-trailing.json'
        deep_res = subprocess.run(
            [BINARY, '--subdomain', 'example.test.', '--mode', 'deep', '--no-enrich',
             '--no-deep-passive', '--no-permutations', '--output', str(deep_out), '--format', 'json'],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(deep_res.returncode, 0, (deep_res.stdout[-5000:], deep_res.stderr))
        self.assertIn('DNS concurrency: 64', deep_res.stdout)
        self.assertIn('DNS retries: 2', deep_res.stdout)
        self.assertIn('DNS timeout: 1500ms', deep_res.stdout)
        deep_rep = json.loads(deep_out.read_text())
        self.assertEqual(deep_rep['target'], 'example.test')
        self.assertEqual(deep_rep['subdomain_dns']['concurrency_initial'], 64)

    def test_retry_burst_keeps_terminal_bounded_and_preserves_failure_reasons(self):
        self.dns.delay_ms = 5
        self.dns.loss_every = 2
        words = [f'bench{i}' for i in range(200)]
        custom_out = self.root / 'burst.json'
        cmd = self.command(words, fmt='json', output=str(custom_out))
        cmd.remove('--quiet')
        res = subprocess.run(cmd, cwd=self.root, env=self.environment,
                             stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
        self.assertEqual(res.returncode, 0, (res.stdout[-5000:], res.stderr))
        self.assertNotIn('[dns retry ', res.stdout)
        self.assertNotIn('[wildcard retry ', res.stdout)
        self.assertLess(len(res.stdout.splitlines()), 80)
        self.assertIn('[dns coverage]', res.stdout)
        self.assertIn('[dns query ops]', res.stdout)
        self.assertIn('[dns concurrency]', res.stdout)
        self.assertIn('timeouts=', res.stdout)
        report = json.loads(custom_out.read_text())
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['subdomain_dns']['incomplete_checks'], 0)
        self.assertEqual(report['subdomain_dns']['recovered_checks'], 100)
        self.assertEqual(report['subdomain_dns']['transient_failures']['timeout_queries'], 100)
        self.assertTrue(report['subdomain_coverage']['complete'])
        self.assertEqual(report['subdomain_coverage']['status'], 'complete')

        self.dns.query_counts.clear()
        quiet_res = self.run_case(words, fmt='json', output='-')
        self.assertEqual(quiet_res.stderr, '')
        quiet_report = json.loads(quiet_res.stdout)
        self.assertEqual(quiet_report['subdomain_dns']['transient_failures']['timeout_queries'], 100)

    def test_concurrent_processes_never_mix_subdomain_reports_and_lock_releases(self):
        def make_cmd(filename, words):
            wl = self.root / filename
            wl.write_text('\n'.join(words) + '\n')
            return [BINARY, '--subdomain', 'example.test', '--wordlist', str(wl), '--no-enrich',
                    '--no-permutations', '--no-deep-passive', '--quiet', '--output', '-', '--format', 'json']

        self.dns.held.clear()
        p1 = subprocess.Popen(
            make_cmd('wl1.txt', ('good', 'hold')) + ['--dns-timeout', '1500', '--dns-retries', '0'],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            self.assertTrue(self.dns.held.wait(5), 'Process 1 never reached DNS hold fixture')
            time.sleep(0.05)

            p2 = subprocess.run(
                make_cmd('wl2.txt', ('dual', 'v6')),
                cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=15)
            self.assertEqual(p2.returncode, 1, p2.stderr)
            self.assertIn('already active', p2.stderr)
            mid_chk = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
            self.assertEqual(mid_chk['status'], 'running')
            self.assertNotIn('dual.example.test', json.dumps(mid_chk))
            self.assertNotIn('v6.example.test', json.dumps(mid_chk))

            stdout1, stderr1 = p1.communicate(timeout=15)
            self.assertEqual(p1.returncode, 1, (stdout1, stderr1))
            rep1 = json.loads(stdout1)
            self.assertEqual(rep1['status'], 'partial')
            self.assertEqual([row['sub'] for row in rep1['subdomains']], ['good.example.test'])
            self.assertEqual(json.loads((self.root / 'example.test_subdomains.json').read_text()), rep1)
            chk1 = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
            self.assertTrue(chk1.pop('checkpoint')['final'])
            self.assertEqual(chk1, rep1)
            with (self.root / 'example.test_subdomains.csv').open(newline='') as f:
                csv_subs1 = [row['identifier'] for row in csv.DictReader(f) if row['record_type'] == 'subdomain']
            self.assertEqual(csv_subs1, ['good.example.test'])
            self.assertTrue((self.root / '.example.test_subdomains.lock').is_file())
        finally:
            if p1.poll() is None:
                p1.kill()
                p1.communicate()

        p3 = subprocess.run(
            make_cmd('wl3.txt', ('dual', 'v6')),
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(p3.returncode, 0, p3.stderr)
        rep3 = json.loads(p3.stdout)
        self.assertEqual({row['sub'] for row in rep3['subdomains']}, {'dual.example.test', 'v6.example.test'})
        self.assertTrue((self.root / '.example.test_subdomains.lock').is_file())

        self.dns.held.clear()
        p4 = subprocess.Popen(
            make_cmd('wl4.txt', ('hold',)) + ['--dns-timeout', '2000', '--dns-retries', '0'],
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            self.assertTrue(self.dns.held.wait(5))
            time.sleep(0.05)
            p4.kill()
            p4.communicate(timeout=5)
        finally:
            if p4.poll() is None:
                p4.kill()
                p4.communicate()

        p5 = subprocess.run(
            make_cmd('wl5.txt', ('dual',)),
            cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=15)
        self.assertEqual(p5.returncode, 0, p5.stderr)
        rep5 = json.loads(p5.stdout)
        self.assertEqual([row['sub'] for row in rep5['subdomains']], ['dual.example.test'])
        self.assertTrue((self.root / '.example.test_subdomains.lock').is_file())

    def test_running_checkpoint_reports_monotonic_positive_duration(self):
        self.dns.held.clear()
        words = ['dual', 'flaky'] + [f'nx{i}' for i in range(38)] + ['hold']
        cmd = self.command(words, fmt='json', output='-') + [
            '--dns-concurrency', '16', '--dns-timeout', '1000', '--dns-retries', '0'
        ]
        process = subprocess.Popen(cmd, cwd=self.root, env=self.environment,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        running_chk = None
        try:
            self.assertTrue(self.dns.held.wait(6), 'CLI never reached slice 2 hold fixture')
            deadline = time.monotonic() + 2.0
            chk_path = self.root / 'example.test_subdomains_checkpoint.json'
            while time.monotonic() < deadline:
                try:
                    candidate = json.loads(chk_path.read_text())
                    if any(row['sub'] == 'dual.example.test' for row in candidate.get('subdomains', [])):
                        running_chk = candidate
                        break
                except (OSError, json.JSONDecodeError):
                    pass
                time.sleep(0.02)
            self.assertIsNotNone(running_chk, 'running checkpoint after slice 1 was not observed')
            self.assertEqual(running_chk['status'], 'running')
            self.assertFalse(running_chk['checkpoint']['final'])
            self.assertEqual(running_chk['end_time'], '')
            self.assertGreaterEqual(running_chk['duration_ms'], 500)
            stdout, stderr = process.communicate(timeout=15)
            self.assertEqual(process.returncode, 1, (stdout, stderr))
            final_rep = json.loads(stdout)
            self.assertGreaterEqual(final_rep['duration_ms'], running_chk['duration_ms'])
            self.assertEqual(json.loads((self.root / 'example.test_subdomains.json').read_text())['duration_ms'],
                             final_rep['duration_ms'])
            final_chk = json.loads(chk_path.read_text())
            self.assertTrue(final_chk['checkpoint']['final'])
            self.assertEqual(final_chk['duration_ms'], final_rep['duration_ms'])
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()

    def test_unhealthy_custom_resolvers_set_stopped_early_and_respect_cancellation(self):
        wordlist = self.root / 'wl.txt'
        wordlist.write_text('dual\n')
        resolvers_path = self.root / 'resolvers.txt'
        original_resolvers = resolvers_path.read_bytes()

        sock_fail = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock_fail.bind(('127.0.0.1', 0))
        sock_fail.settimeout(0.05)
        fail_stop = threading.Event()
        fail_requests = []

        def serve_servfail():
            while not fail_stop.is_set():
                try:
                    pkt, peer = sock_fail.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    return
                name, rtype, end = question(pkt)
                fail_requests.append((name, rtype))
                hdr = pkt[:2] + struct.pack('!HHHHH', 0x8182, 1, 0, 0, 0)
                sock_fail.sendto(hdr + pkt[12:end], peer)

        t_fail = threading.Thread(target=serve_servfail, daemon=True)
        t_fail.start()
        try:
            resolvers_path.write_text(f'127.0.0.1:{sock_fail.getsockname()[1]}\n')
            res = subprocess.run(
                [BINARY, '--subdomain', 'example.test', '--wordlist', str(wordlist),
                 '--no-enrich', '--no-permutations', '--no-deep-passive',
                 '--quiet', '--output', '-', '--format', 'json'],
                cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 1, (res.stdout, res.stderr))
            self.assertTrue(fail_requests)
            rep = json.loads(res.stdout)
            self.assertEqual(rep['status'], 'failed')
            self.assertTrue(rep['subdomain_dns']['stopped_early'])
            self.assertIn('No healthy DNS resolvers available', rep['subdomain_dns']['stop_reason'])
            self.assertIn('resolvers.txt', rep['subdomain_dns']['stop_reason'])
            self.assertEqual(rep['errors'], [rep['subdomain_dns']['stop_reason']])
            self.assertEqual(rep['subdomain_coverage']['status'], 'stopped_early')
            self.assertFalse(rep['subdomain_coverage']['complete'])
            self.assertTrue(rep['subdomain_coverage']['stopped_early'])
            chk = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
            self.assertTrue(chk.pop('checkpoint')['final'])
            self.assertEqual(chk, rep)
            with (self.root / 'example.test_subdomains.csv').open(newline='') as f:
                meta = next(json.loads(r['details']) for r in csv.DictReader(f) if r['record_type'] == 'metadata')
            self.assertTrue(meta['subdomain_dns']['stopped_early'])
            self.assertEqual(meta['subdomain_coverage']['status'], 'stopped_early')
        finally:
            fail_stop.set()
            t_fail.join(timeout=2)
            sock_fail.close()

        sock_silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock_silent.bind(('127.0.0.1', 0))
        sock_silent.settimeout(0.05)
        silent_stop = threading.Event()
        silent_seen = threading.Event()

        def serve_silent():
            while not silent_stop.is_set():
                try:
                    pkt, _ = sock_silent.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    return
                silent_seen.set()

        t_silent = threading.Thread(target=serve_silent, daemon=True)
        t_silent.start()
        try:
            resolvers_path.write_text(f'127.0.0.1:{sock_silent.getsockname()[1]}\n')
            proc = subprocess.Popen(
                [BINARY, '--subdomain', 'example.test', '--wordlist', str(wordlist),
                 '--no-enrich', '--no-permutations', '--no-deep-passive',
                 '--quiet', '--output', '-', '--format', 'json'],
                cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                self.assertTrue(silent_seen.wait(5), 'resolver health probe never arrived at silent fixture')
                time.sleep(0.05)
                proc.send_signal(signal.SIGINT)
                out, err = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 130, (out, err))
                rep_cancel = json.loads(out)
                self.assertEqual(rep_cancel['status'], 'cancelled')
                self.assertEqual(rep_cancel['errors'], [])
                self.assertFalse(rep_cancel['subdomain_dns']['stopped_early'])
                self.assertEqual(rep_cancel['subdomain_dns']['stop_reason'], '')
                self.assertEqual(rep_cancel['subdomain_coverage']['status'], 'cancelled')
                self.assertFalse(rep_cancel['subdomain_coverage']['complete'])
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate()
        finally:
            silent_stop.set()
            t_silent.join(timeout=2)
            sock_silent.close()
            resolvers_path.write_bytes(original_resolvers)

    def test_failed_resolver_message_and_non_http_warning_flood_suppression(self):
        wordlist = self.root / 'wl-mail.txt'
        wordlist.write_text(''.join(f'mail{i}\n' for i in range(70)))
        resolvers_path = self.root / 'resolvers.txt'
        original_resolvers = resolvers_path.read_bytes()

        sock_fail = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock_fail.bind(('127.0.0.1', 0))
        sock_fail.settimeout(0.05)
        fail_stop = threading.Event()

        def serve_servfail():
            while not fail_stop.is_set():
                try:
                    pkt, peer = sock_fail.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    return
                _, _, end = question(pkt)
                hdr = pkt[:2] + struct.pack('!HHHHH', 0x8182, 1, 0, 0, 0)
                sock_fail.sendto(hdr + pkt[12:end], peer)

        t_fail = threading.Thread(target=serve_servfail, daemon=True)
        t_fail.start()
        try:
            empty_run = self.root / 'empty-failed'
            empty_run.mkdir()
            if os.geteuid() == 0:
                account = pwd.getpwnam('nobody')
                os.chown(empty_run, account.pw_uid, account.pw_gid)
            (empty_run / 'resolvers.txt').write_text(f'127.0.0.1:{sock_fail.getsockname()[1]}\n')
            failed_res = subprocess.run(
                [BINARY, '--subdomain', 'example.test', '--wordlist', str(wordlist),
                 '--no-enrich', '--no-permutations', '--no-deep-passive'],
                cwd=empty_run, env=self.environment, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=15)
            self.assertEqual(failed_res.returncode, 1, (failed_res.stdout, failed_res.stderr))
            self.assertIn('[!] scan stopped before candidate checks:', failed_res.stdout)
            self.assertIn('Subdomain reports saved (status: failed; scan did not complete): '
                          'example.test_subdomains.json, example.test_subdomains.csv, '
                          'example.test_subdomains_checkpoint.json', failed_res.stderr)
            self.assertEqual(json.loads((empty_run / 'example.test_subdomains.json').read_text())['status'], 'failed')
            self.assertEqual(json.loads((empty_run / 'example.test_subdomains_checkpoint.json').read_text())['status'], 'failed')
        finally:
            fail_stop.set()
            t_fail.join(timeout=2)
            sock_fail.close()

        # Verify 70 closed-port mail hosts do not flood stderr or exhaust the 64-warning cap.
        closed_ip = '127.0.0.254'
        closed_ports_free = True
        for port in (80, 443):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.5)
                if probe.connect_ex((closed_ip, port)) == 0:
                    closed_ports_free = False
                    break
        if closed_ports_free:
            sock_mail = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock_mail.bind(('127.0.0.1', 0))
            sock_mail.settimeout(0.05)
            mail_stop = threading.Event()

            def serve_mail():
                while not mail_stop.is_set():
                    try:
                        pkt, peer = sock_mail.recvfrom(4096)
                    except socket.timeout:
                        continue
                    except OSError:
                        return
                    name, rtype, end = question(pkt)
                    rcode, address = 3, None
                    if name == 'example.com' and rtype == 1:
                        rcode, address = 0, '192.0.2.1'
                    elif name.startswith('mail') and name.endswith('.example.test'):
                        rcode = 0
                        if rtype == 1:
                            address = closed_ip
                    rec = b''
                    if address is not None:
                        data = ipaddress.ip_address(address).packed
                        rec = b'\xc0\x0c' + struct.pack('!HHIH', rtype, 1, 60, len(data)) + data
                    hdr = pkt[:2] + struct.pack('!HHHHH', 0x8180 | rcode, 1, bool(rec), 0, 0)
                    sock_mail.sendto(hdr + pkt[12:end] + rec, peer)

            t_mail = threading.Thread(target=serve_mail, daemon=True)
            t_mail.start()
            try:
                resolvers_path.write_text(f'127.0.0.1:{sock_mail.getsockname()[1]}\n')
                mail_res = subprocess.run(
                    [BINARY, '--subdomain', 'example.test', '--wordlist', str(wordlist),
                     '--no-permutations', '--no-deep-passive', '--threads', '32'],
                    cwd=self.root, env=self.environment, stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, timeout=20)
                self.assertEqual(mail_res.returncode, 0, (mail_res.stdout[-3000:], mail_res.stderr))
                self.assertNotIn('HTTP enrichment for', mail_res.stderr)
                self.assertIn('Subdomain reports saved (status: complete):', mail_res.stderr)
                self.assertIn('[http transfers]  complete=0 truncated_headers=0 truncated_body=0 partial_transfer=0 no_response=70', mail_res.stdout)
                self.assertRegex(mail_res.stdout, r'\[web outcomes\][^\n]*No response 70')
                mail_rep = json.loads((self.root / 'example.test_subdomains.json').read_text())
                self.assertEqual(len(mail_rep['subdomains']), 70)
                self.assertFalse(any('HTTP enrichment for' in w for w in mail_rep['warnings']))
                self.assertLess(len(mail_rep['warnings']), 10)
            finally:
                mail_stop.set()
                t_mail.join(timeout=2)
                sock_mail.close()
                resolvers_path.write_bytes(original_resolvers)


if __name__ == '__main__':
    unittest.main()

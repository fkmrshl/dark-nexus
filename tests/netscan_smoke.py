#!/usr/bin/env python3
"""netscan on 127.0.0.0/24 with a fake or missing ping; no external targets.
Run manually: python3 tests/netscan_smoke.py ./build/dark_nexus
"""
import csv
import io
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

binary = str(Path(sys.argv[1]).resolve())
HOST = '127.0.0.77'

PORT = 8080
SKIP = 77  # CTest's SKIP_RETURN_CODE

# netscan asks for the reverse name of every host. Without a local stub resolver
# those queries would leave the machine, so the test runs in a network namespace
# that has nothing but loopback.
if '--inside' not in sys.argv:
    isolate = ['unshare', '-U', f'--map-user={os.getuid()}', f'--map-group={os.getgid()}', '--keep-caps', '-n',
               'sh', '-c', 'ip link set lo up && exec "$@"', 'sh']
    if not all(map(shutil.which, ('unshare', 'ip'))) or subprocess.run([*isolate, 'true'], capture_output=True).returncode:
        print('netscan: skipped, no unprivileged network namespaces here')
        sys.exit(SKIP)
    sys.exit(subprocess.run([*isolate, sys.executable, '-I', str(Path(__file__).resolve()), binary, '--inside']).returncode)

listener = socket.socket()
listener.bind((HOST, PORT))
listener.listen(64)
listener.settimeout(0.2)
stop = threading.Event()


def serve():
    while not stop.is_set():
        try:
            connection, _ = listener.accept()
        except socket.timeout:
            continue
        with connection:
            try:
                connection.sendall(b'fixture-banner\r\n')
            except OSError:
                pass


worker = threading.Thread(target=serve)
worker.start()
try:
    with tempfile.TemporaryDirectory(prefix='dark-nexus-netscan-') as temporary:
        root = Path(temporary)

        def environment(name, ping=None):
            tools = root / name
            tools.mkdir()
            if ping:
                (tools / 'ping').write_text('#!/bin/sh\n' + ping)
                (tools / 'ping').chmod(0o755)
            return {**os.environ, 'PATH': str(tools)}

        def scan(env, form='json'):
            result = subprocess.run([binary, '--netscan', '127.0.0.1', '--quiet', '--format', form, '--output', '-'],
                                    env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=40)
            assert result.returncode == 0, result.stderr
            return result.stdout

        # Without ping every loopback address still refuses connections, so it is alive.
        no_ping = environment('no-ping')
        report = json.loads(scan(no_ping))
        network = report['network_scan']
        hosts = {host['ip']: host for host in network['hosts']}
        assert network['subnet'] == '127.0.0.0/24' and len(hosts) == 254, (network['subnet'], len(hosts))
        assert all(host['found_by'] == 'tcp' and host['ports_checked'] == 10 for host in hosts.values()), hosts
        assert all(host['hostname'] != ip for ip, host in hosts.items()), hosts
        found = {entry['port']: entry for entry in hosts[HOST]['ports']}
        assert found[PORT]['banner'].startswith('fixture-banner'), hosts[HOST]
        assert report['ports'] == [] and report['status'] == 'complete', report
        assert len(report['warnings']) == 1 and '254 of 254' in report['warnings'][0] \
            and 'Cannot execute ping' in report['warnings'][0], report['warnings']
        print('netscan: hosts that refuse connections are found and a missing ping is reported')

        rows = list(csv.DictReader(io.StringIO(scan(no_ping, 'csv'))))
        assert any(row['record_type'] == 'network_port' and row['identifier'] == f'{HOST}:{PORT}'
                   and 'fixture-banner' in row['details'] for row in rows), rows[:5]
        text = scan(no_ping, 'txt')
        assert f'\n{HOST}  ' in text and f'\n  {PORT}/tcp  ' in text and 'fixture-banner' in text, text[:500]
        print('netscan: CSV and TXT name the host and the port')

        broken = json.loads(scan(environment('broken', 'echo "ping: fixture failure" >&2\nexit 2\n')))
        assert 'ping: fixture failure' in broken['warnings'][0], broken['warnings']
        quiet = json.loads(scan(environment('works', 'exit 0\n')))
        assert quiet['warnings'] == [], quiet['warnings']
        assert all(host['found_by'] == 'ping' for host in quiet['network_scan']['hosts'])
        print('netscan: a failing ping is reported, a working one is not')

        # SIGINT during discovery: one host has answered, the other pings still wait.
        # The 100 workers take addresses in order, and only the worker that finished
        # HOST is free for .101: its ping tells that HOST has been recorded.
        marker = root / 'host-recorded'
        slow = environment('slow', f'case "$*" in *{HOST}) exit 0;; *.101) : > "{marker}";; esac\n'
                                   f'exec {shutil.which("sleep")} 5\n')
        output = root / 'cancelled.json'
        process = subprocess.Popen([binary, '--netscan', '127.0.0.1', '--output', str(output)], env=slow,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 20
        while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        process.send_signal(signal.SIGINT)
        out, err = process.communicate(timeout=30)
        assert process.returncode == 130, (process.returncode, err)
        report = json.loads(output.read_text())
        assert report['status'] == 'cancelled', report['status']
        saved = {host['ip']: host for host in report['network_scan']['hosts']}
        assert saved[HOST]['ports_checked'] == 0 and saved[HOST]['ports'] == [], saved
        assert 'checked 0 of 10 ports' in out and 'no open ports' not in out, out
        print('netscan: Ctrl+C keeps the hosts found so far and says that ports were not checked')
finally:
    stop.set()
    worker.join()
    listener.close()

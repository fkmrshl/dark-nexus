#!/usr/bin/env python3
"""CLI process checks with fake dig/whois; no external network access."""
import csv
import errno
import io
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
checks = 0
with tempfile.TemporaryDirectory(prefix='dark-nexus-cli-') as temporary:
    root = Path(temporary)
    tools = root / 'tools'
    tools.mkdir()
    calls = root / 'calls'
    (tools / 'dig').write_text('''#!/usr/bin/env python3
import os, sys
with open(os.environ['DARK_NEXUS_TEST_CALLS'], 'a') as f:
    f.write(' '.join(sys.argv[1:]) + '\\n')
types = ('A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'CAA', 'SRV', 'DS', 'DNSKEY', 'AXFR', 'PTR')
kind = next((arg.upper() for arg in sys.argv[1:] if arg.upper() in types), '')
question = next((arg for arg in sys.argv[1:] if not arg.startswith(('+', '-', '@')) and arg.upper() not in types), 'example.test')
print(';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1234')
print(';; flags: qr rd ra; QUERY: 1, ANSWER: ' + ('1' if kind in ('MX', 'TXT') else '0') + ', AUTHORITY: 0, ADDITIONAL: 0')
print(';; ANSWER SECTION:')
if kind == 'MX': print(question.rstrip('.') + '. 60 IN MX 10 mail.example.test.')
if kind == 'TXT': print(question.rstrip('.') + '. 60 IN TXT "v=spf1 -all"')
''')
    (tools / 'whois').write_text('''#!/usr/bin/env python3
import os, sys
with open(os.environ['DARK_NEXUS_TEST_CALLS'], 'a') as f:
    f.write('whois ' + ' '.join(sys.argv[1:]) + '\\n')
incoming = sys.stdin.read()
if incoming: print('LEAKED_STDIN:' + incoming)
print('Domain Name: example.test')
''')
    for path in tools.iterdir():
        path.chmod(0o755)
    environment = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'],
                       DARK_NEXUS_TEST_CALLS=str(calls), TERM='dumb', NO_COLOR='1')

    def run(*args, code=0):
        global checks
        process = subprocess.run([binary, *args], cwd=root, env=environment,
                                 stdin=subprocess.DEVNULL, capture_output=True,
                                 text=True, timeout=20)
        assert process.returncode == code, (args, process.returncode, process.stderr)
        checks += 1
        return process

    help_result = run()
    assert 'Usage:' in help_result.stdout and '\x1b' not in help_result.stdout
    assert not list(root.glob('*.log'))
    run('--version')
    assert 'osint' not in run('--list-modules').stdout.lower()
    assert 'osint' not in help_result.stdout.lower()
    for module in ['portscan', 'subdomain', 'traceroute', 'dns', 'whois',
                   'netscan', 'site', 'ip-intel', 'os-detect', 'recon']:
        run('--help', module)
        run('--' + module, '--help')
    for arguments in [('--unknown', 'example.test'), ('--dns',),
                      ('--dns', 'example.test', '--ports', '80'),
                      ('--portscan', '127.0.0.1', '-T9'),
                      ('--portscan', '127.0.0.1', '--ports', '90-80'),
                      ('--portscan', '127.0.0.1', '--ipv4', '--ipv6'),
                      ('--portscan', '127.0.0.1', '0U', '--udp'),
                      ('--portscan', '127.0.0.1', '--udp', '--tls'),
                      ('--portscan', '127.0.0.1', '--udp', '--http'),
                      ('--dns', 'example.test', '--format', 'json'),
                      ('--subdomain', 'example.test', '--wordlist', '/no/such/wordlist'),
                      ('--subdomain', 'example.test', '--passive-only', '--wordlist', 'hosts.txt'),
                      ('--subdomain', 'example.test', '--wordlist', 'hosts.txt', '--passive-only'),
                      ('--subdomain', 'example.test', '--passive-only', '--bruteforce'),
                      ('--subdomain', 'example.test', '--bruteforce', '--passive-only'),
                      ('--dns', 'example.test', '--bruteforce'),
                      ('--dns', 'example.test', '--passive-only'),
                      ('--osint', 'username'), ('--help', 'osint'),
                      ('--subdomain', 'example.test', '--js', '--no-http'),
                      ('--subdomain', 'example.test', '--no-enrich', '--tech'),
                      ('--subdomain', 'example.test', '--no-cname', '--service-hints'),
                      ('--subdomain', 'example.test', '--permutations', '--passive-only')]:
        run(*arguments, code=2)
    fifo = root / 'wordlist-fifo'
    os.mkfifo(fifo)
    run('--subdomain', 'example.test', '--wordlist', str(fifo), code=2)
    run('--subdomain', 'example.test', '--wordlist', str(root), code=2)
    incumbent_report = root / 'example.test_subdomains_checkpoint.json'
    incumbent_report.write_bytes(b'first process report')
    report_alias = root / 'report-link.json'
    report_alias.symlink_to(incumbent_report)
    for module in ('--dns', '--subdomain'):
        for flag in ('--output', '--log-file'):
            for path in (incumbent_report, report_alias):
                result = run(module, 'other.test', flag, str(path), code=2)
                assert 'conflicts with' in result.stderr
                assert incumbent_report.read_bytes() == b'first process report'
    hardlink_log = root / 'linked.log'
    hardlink_log.hardlink_to(incumbent_report)
    run('--dns', 'other.test', '--log-file', str(hardlink_log), code=1)
    assert incumbent_report.read_bytes() == b'first process report'
    for site, error in (('::1', 'site intelligence currently requires IPv4'),
                        ('http://[::1]:8080/', 'site intelligence currently requires IPv4'),
                        ('https://', 'invalid site hostname')):
        report = json.loads(run('--site', site, '--quiet', '--output', '-', code=1).stdout)
        assert report['status'] == 'failed' and report['errors'] == [error]
    assert not calls.exists(), 'informational/invalid commands invoked a network helper'
    result = run('--dns', 'example.test', '--output', '-')
    report = json.loads(result.stdout)
    assert report['target'] == 'example.test'
    assert any(' MX ' in record for record in report['dns_records'])
    assert '\x1b' not in result.stdout
    assert all('example.test' in line for line in calls.read_text().splitlines())
    assert 'example.test' in result.stderr
    result = run('--dns', 'example.test', '--quiet', '--output', '-')
    json.loads(result.stdout)
    assert result.stderr == ''
    result = run('--dns', 'example.test', '-q', '-o', '-', '--format', 'csv')
    rows = list(csv.DictReader(io.StringIO(result.stdout)))
    assert rows[0]['record_type'] == 'metadata' and any(r['record_type'] == 'dns' for r in rows)
    result = run('--dns', 'example.test', '-q', '-o', '-', '--format', 'txt')
    assert 'Target: example.test' in result.stdout
    path = root / 'folder with spaces' / 'report.JSON'
    run('--dns', 'example.test', '-q', '-o', str(path))
    json.loads(path.read_text())
    override = root / 'report.txt'
    run('--dns', 'example.test', '-q', '--json', str(override))
    json.loads(override.read_text())
    result = run('--whois', 'example.test')
    assert 'Domain Name' in result.stdout
    assert 'whois example.test' in calls.read_text()
    run('--dns', 'example.test.', '--quiet', '--output', '-')
    calls_before = len(calls.read_text().splitlines())
    run('--whois', 'example.test.')
    whois_calls = calls.read_text().splitlines()[calls_before:]
    assert whois_calls == ['whois example.test'], whois_calls
    for bad_target in (('--dns', '127.0.0.1.'), ('--whois', '127.0.0.1.'),
                       ('--subdomain', 'example.test..'), ('--subdomain', '127.0.0.1.')):
        before_bad = calls.read_text()
        run(*bad_target, code=2)
        assert calls.read_text() == before_bad, bad_target
    fed = subprocess.run([binary, '--whois', 'example.test'], cwd=root, env=environment,
                         input='UPSTREAM_INPUT', capture_output=True, text=True, timeout=20)
    assert fed.returncode == 0 and 'LEAKED_STDIN' not in fed.stdout
    checks += 1
    missing_env = dict(environment, PATH=str(root / 'missing-tools'))
    missing = subprocess.run([binary, '--whois', 'example.test', '--quiet'],
                             cwd=root, env=missing_env, capture_output=True, text=True, timeout=20)
    assert missing.returncode == 1 and missing.stdout == '' and 'required helper' in missing.stderr
    checks += 1
    colored = run('--dns', 'example.test', '-q', '-o', '-', '--color', 'always')
    json.loads(colored.stdout)
    assert '\x1b' not in colored.stdout
    dir_err = run('--dns', 'example.test', '-q', '-o', str(root), code=1)
    assert 'failed to write report:' in dir_err.stderr and (
        'Is a directory' in dir_err.stderr or 'cannot write' in dir_err.stderr
    ), dir_err.stderr
    if Path('/dev/full').exists():
        full_err = run('--dns', 'example.test', '-q', '-o', '/dev/full', '--format', 'json', code=1)
        assert 'failed to write report:' in full_err.stderr and 'cannot ' in full_err.stderr, full_err.stderr
    # Item 22: short -o with '=' inside attached filename writes exact target file.
    eq_path = root / 'out=1.json'
    run('--whois', 'example.test', '-q', f'-o{eq_path}')
    assert eq_path.exists() and json.loads(eq_path.read_text())['target'] == 'example.test'
    # Item 22: IP-literal vs --ipv4/--ipv6 preflight rejects with exit 2 BEFORE opening --log-file.
    for target_ip, family_flag in (('127.0.0.1', '--ipv6'), ('::1', '--ipv4'), ('::ffff:127.0.0.1', '--ipv4')):
        preflight_log = root / f'preflight_{family_flag.lstrip("-")}.log'
        preflight = run('--portscan', target_ip, family_flag, '--log-file', str(preflight_log), code=2)
        assert 'conflicts with' in preflight.stderr, preflight.stderr
        assert not preflight_log.exists(), f'preflight created log file {preflight_log}'
    # C1 / Item 22: real RLIMIT_FSIZE with explicit SIG_DFL for SIGXFSZ (never SIG_IGN in test).
    def limit_fsize(cap_bytes=16):
        def _apply():
            signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            _, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
            limit = cap_bytes if hard == resource.RLIM_INFINITY else min(cap_bytes, hard)
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
        return _apply

    fsize_log = root / 'fsize_limited.log'
    fsize_tools = root / 'fsize_tools'
    fsize_tools.mkdir()
    # Use a POSIX /bin/sh helper (not Python, which ignores SIGXFSZ at interpreter startup)
    # to verify dark_nexus does not leak SIGXFSZ=SIG_IGN into spawned child processes.
    fsize_whois = fsize_tools / 'whois'
    fsize_whois.write_text('''#!/bin/sh
sigign=$(awk '/^SigIgn:/ { print $2 }' /proc/self/status)
printf 'Domain Name: example.test\\n'
printf 'SigIgn: %s\\n' "$sigign"
''')
    fsize_whois.chmod(0o755)
    fsize_env = dict(environment,
                     PATH=str(fsize_tools) + os.pathsep + os.environ['PATH'],
                     DARK_NEXUS_TEST_CALLS=os.devnull,
                     PYTHONDONTWRITEBYTECODE='1')
    fsize_proc = subprocess.run(
        [binary, '--whois', 'example.test', '-q', '--log-file', str(fsize_log), '--output', '-'],
        cwd=root, env=fsize_env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
        timeout=20, preexec_fn=limit_fsize(16))
    assert fsize_proc.returncode == 0, (fsize_proc.returncode, fsize_proc.stderr)
    assert 'log file write failed' in fsize_proc.stderr and f'errno={errno.EFBIG}' in fsize_proc.stderr, fsize_proc.stderr
    fsize_report = json.loads(fsize_proc.stdout)
    assert any('Domain Name: example.test' in rec for rec in fsize_report['whois_records']), fsize_report
    sigign_lines = [rec for rec in fsize_report['whois_records'] if rec.startswith('SigIgn: ')]
    assert sigign_lines, fsize_report['whois_records']
    sigign_mask = int(sigign_lines[0].split(':', 1)[1].strip(), 16)
    assert (sigign_mask & (1 << (signal.SIGXFSZ - 1))) == 0, (hex(sigign_mask), signal.SIGXFSZ)
    assert any('log file write failed' in w and f'errno={errno.EFBIG}' in w for w in fsize_report['warnings']), fsize_report['warnings']
    checks += 1

    # C2: CLI restart with the same partial-tail --log-file fails closed without appending or truncating.
    assert fsize_log.stat().st_size == 16, fsize_log.stat().st_size
    reopen_bad = run('--whois', 'example.test', '-q', '--log-file', str(fsize_log), '--output', '-', code=1)
    assert 'cannot open log file' in reopen_bad.stderr and 'incomplete' in reopen_bad.stderr, reopen_bad.stderr
    assert fsize_log.stat().st_size == 16, fsize_log.stat().st_size

    # C1 negative: --output file hitting RLIMIT_FSIZE preserves existing file, cleans temp file, and exits 1.
    fsize_out_dir = root / 'fsize_out'
    fsize_out_dir.mkdir()
    existing_report = fsize_out_dir / 'report.json'
    existing_report.write_text('{"previous":true}\n')
    fsize_out_proc = subprocess.run(
        [binary, '--whois', 'example.test', '-q', '--output', str(existing_report)],
        cwd=root, env=fsize_env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
        timeout=20, preexec_fn=limit_fsize(16))
    assert fsize_out_proc.returncode == 1, (fsize_out_proc.returncode, fsize_out_proc.stderr)
    assert 'failed to write report:' in fsize_out_proc.stderr and 'File too large' in fsize_out_proc.stderr, fsize_out_proc.stderr
    assert existing_report.read_text() == '{"previous":true}\n'
    assert [p.name for p in fsize_out_dir.iterdir()] == ['report.json'], list(fsize_out_dir.iterdir())
    checks += 1

    # C1 negative: --output - redirected to regular file hitting RLIMIT_FSIZE exits 1 with EFBIG diagnostic.
    fsize_stdout_file = root / 'fsize_stdout.json'
    with open(fsize_stdout_file, 'wb') as out_handle:
        fsize_stdout_proc = subprocess.run(
            [binary, '--whois', 'example.test', '-q', '--output', '-'],
            cwd=root, env=fsize_env, stdin=subprocess.DEVNULL, stdout=out_handle, stderr=subprocess.PIPE,
            text=True, timeout=20, preexec_fn=limit_fsize(16))
    assert fsize_stdout_proc.returncode == 1, (fsize_stdout_proc.returncode, fsize_stdout_proc.stderr)
    assert 'failed to write report to stdout' in fsize_stdout_proc.stderr and 'File too large' in fsize_stdout_proc.stderr, fsize_stdout_proc.stderr
    checks += 1

    # C1 negative: --doctor --output - redirected to regular file hitting RLIMIT_FSIZE exits 1 with EFBIG diagnostic.
    fsize_doctor_file = root / 'fsize_doctor.json'
    with open(fsize_doctor_file, 'wb') as doc_handle:
        fsize_doctor_proc = subprocess.run(
            [binary, '--doctor', '--output', '-'],
            cwd=root, env=fsize_env, stdin=subprocess.DEVNULL, stdout=doc_handle, stderr=subprocess.PIPE,
            text=True, timeout=20, preexec_fn=limit_fsize(16))
    assert fsize_doctor_proc.returncode == 1, (fsize_doctor_proc.returncode, fsize_doctor_proc.stderr)
    assert 'failed to write doctor report to stdout' in fsize_doctor_proc.stderr and 'File too large' in fsize_doctor_proc.stderr, fsize_doctor_proc.stderr
    checks += 1
    log = root / 'scan.log'
    run('--whois', 'example.test', '-q', '--log-file', str(log))
    assert log.exists()
    first_lines = log.read_text().splitlines()
    assert len(first_lines) >= 1
    for line in first_lines:
        json.loads(line)
    # C2: CLI restart on a valid completed JSONL log appends cleanly, and a zero-byte EFBIG leaves it reopenable.
    run('--whois', 'example.test', '-q', '--log-file', str(log))
    second_lines = log.read_text().splitlines()
    assert len(second_lines) > len(first_lines), (len(first_lines), len(second_lines))
    for line in second_lines:
        json.loads(line)
    valid_sz = log.stat().st_size
    zero_fsize_proc = subprocess.run(
        [binary, '--whois', 'example.test', '-q', '--log-file', str(log), '--output', '-'],
        cwd=root, env=fsize_env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
        timeout=20, preexec_fn=limit_fsize(valid_sz))
    assert zero_fsize_proc.returncode == 0, (zero_fsize_proc.returncode, zero_fsize_proc.stderr)
    assert 'log file write failed' in zero_fsize_proc.stderr and f'errno={errno.EFBIG}' in zero_fsize_proc.stderr, zero_fsize_proc.stderr
    assert log.stat().st_size == valid_sz, (log.stat().st_size, valid_sz)
    checks += 1
    run('--whois', 'example.test', '-q', '--log-file', str(log))
    third_lines = log.read_text().splitlines()
    assert len(third_lines) > len(second_lines), (len(second_lines), len(third_lines))
    for line in third_lines:
        json.loads(line)
    alias = root / 'alias'
    alias.symlink_to(root, target_is_directory=True)
    calls_before_collision = calls.read_text()
    new_whois_out = root / 'new_whois.json'
    for log_arg in (str(new_whois_out), str(alias / 'new_whois.json')):
        conflict = run('--whois', 'example.test', '-q', '--log-file', log_arg, '--output', str(new_whois_out), code=2)
        assert 'conflicts with' in conflict.stderr and not new_whois_out.exists()
    marked = root / 'marked_whois.json'
    marked.write_text('KEEP_WHOIS\n')
    marked_conflict = run('--whois', 'example.test', '-q', '--log-file', str(marked), '--output', str(marked), code=2)
    assert 'conflicts with' in marked_conflict.stderr and marked.read_text() == 'KEEP_WHOIS\n'
    assert calls.read_text() == calls_before_collision
print(f'{checks} process checks passed (fake network helpers)')

#!/usr/bin/env python3
"""Optional real-socket smoke test; only 127.0.0.1, no external targets.
Run manually: python3 tests/loopback_smoke.py ./build/dark_nexus
"""
import csv
import errno
import io
import json
import os
from pathlib import Path
import resource
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

binary = str(Path(sys.argv[1]).resolve())
listener = socket.socket()
listener.bind(('127.0.0.1', 0))
listener.listen(16)
listener.settimeout(0.2)
closed = socket.socket()
closed.bind(('127.0.0.1', 0))  # Reserve a TCP port, deliberately without listen().
open_port, closed_port = listener.getsockname()[1], closed.getsockname()[1]
stop = threading.Event()

def serve():
    while not stop.is_set():
        try:
            connection, _ = listener.accept()
            connection.sendall(b'local fixture\r\n')
            connection.close()
        except socket.timeout:
            continue
        except OSError:
            break

worker = threading.Thread(target=serve)
worker.start()
try:
    result = subprocess.run([
        binary, '--portscan', '127.0.0.1', '--ports', f'{open_port},{closed_port}',
        '--connect', '--threads', '1', '--timeout', '200', '--banner-timeout', '100',
        '--retries', '0', '--no-http', '--no-tls', '--quiet', '--output', '-'],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    ports = {record['port'] for record in report['ports']}
    assert open_port in ports and closed_port not in ports, (ports, open_port, closed_port)
    scan = report['port_scan']
    assert (scan['protocol'], scan['scanned_count'], scan['open_count']) == ('tcp', 2, 1), scan
    assert scan['filtered_ports'] == [] and scan['error_ports'] == [], scan
    assert report['target'] == '127.0.0.1' and report['resolved_ip'] == '127.0.0.1'
    assert result.stderr == '' and '\x1b' not in result.stdout
    print('loopback: open/closed TCP ports, worker overrides and clean JSON stdout passed')

    # IPv6 UDP must probe ::1 itself, never an IPv4 socket at 0.0.0.0/127.0.0.1.
    def udp_socket(family, address):
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.bind((address, 0))
        sock.settimeout(0.1)
        return sock, sock.getsockname()[1]

    try:
        v4_only, v4_port = udp_socket(socket.AF_INET, '127.0.0.1')
        v6_open, v6_open_port = udp_socket(socket.AF_INET6, '::1')
        v6_silent, v6_silent_port = udp_socket(socket.AF_INET6, '::1')
    except OSError as error:
        print('loopback: IPv6 UDP checks skipped (' + str(error) + ')')
    else:
        udp_stop = threading.Event()

        def udp_serve():
            while not udp_stop.is_set():
                for sock in (v4_only, v6_open):
                    try:
                        data, peer = sock.recvfrom(1024)
                    except socket.timeout:
                        continue
                    if sock is v6_open:
                        sock.sendto(b'udp fixture', peer)
                    else:
                        received_v4.append(data)

        received_v4 = []
        udp_worker = threading.Thread(target=udp_serve)
        udp_worker.start()
        base = [binary, '--portscan', '::1', '--ipv6', '--udp', '--timeout', '200',
                '--no-http', '--no-tls', '--output', '-']
        try:
            wrong = subprocess.run(base + ['--ports', str(v4_port)], stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=45)
            assert wrong.returncode == 0, wrong.stderr
            assert 'IPv6 target (UDP scan)' in wrong.stderr and 'TCP connect scan' not in wrong.stderr
            assert v4_port not in {r['port'] for r in json.loads(wrong.stdout)['ports']}
            assert not received_v4, 'IPv6 UDP probe reached an IPv4 listener'
            right = subprocess.run(
                [*base[:-2], '--quiet', '--output', '-', '--ports', f'{v6_open_port},{v6_silent_port}'],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
            assert right.returncode == 0, right.stderr
            report = json.loads(right.stdout)
            found = {r['port']: r['protocol'] for r in report['ports']}
            assert found.get(v6_open_port) == 'udp' and v6_silent_port not in found, found
            scan = report['port_scan']
            assert (scan['protocol'], scan['scanned_count'], scan['open_count']) == ('udp', 2, 1), scan
            assert scan['filtered_count'] == 1 and scan['filtered_ports'] == [v6_silent_port], scan
            assert report['resolved_ip'] == '::1'
            for irrelevant_key in ('subdomain_candidates', 'subdomain_dns', 'subdomain_counts', 'subdomain_coverage'):
                assert irrelevant_key not in report, (irrelevant_key, report)
            print('loopback: IPv6 UDP probes ::1 only and reports open/silent ports correctly')
        finally:
            udp_stop.set()
            udp_worker.join()
            for sock in (v4_only, v6_open, v6_silent):
                sock.close()

    # UDP scans must never open TCP Phase 2 connections or attribute TCP banners to UDP ports.
    shared_tcp = None
    shared_udp = None
    shared_port = 0
    for _ in range(16):
        t_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        t_sock.bind(('127.0.0.1', 0))
        candidate = t_sock.getsockname()[1]
        u_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            u_sock.bind(('127.0.0.1', candidate))
        except OSError:
            u_sock.close()
            t_sock.close()
            continue
        t_sock.listen(8)
        t_sock.settimeout(0.1)
        u_sock.settimeout(0.1)
        shared_tcp, shared_udp, shared_port = t_sock, u_sock, candidate
        break
    assert shared_tcp is not None and shared_udp is not None, 'could not bind matching TCP/UDP port'
    bin_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    bin_udp.bind(('127.0.0.1', 0))
    bin_udp.settimeout(0.1)
    bin_port = bin_udp.getsockname()[1]
    iso_stop = threading.Event()
    tcp_hits = [0]

    def serve_shared_tcp():
        while not iso_stop.is_set():
            try:
                conn, _ = shared_tcp.accept()
                tcp_hits[0] += 1
                conn.sendall(b'TCP_ONLY_SECRET_BANNER\r\n')
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    def serve_iso_udp():
        while not iso_stop.is_set():
            for sock, payload in ((shared_udp, b'UDP_ONLY_BANNER_12345\r\n'),
                                  (bin_udp, b'\x01\x02\x80\xff\xfe\xfd\x00\x10')):
                try:
                    _, peer = sock.recvfrom(1024)
                except socket.timeout:
                    continue
                except OSError:
                    return
                sock.sendto(payload, peer)

    t_iso_tcp = threading.Thread(target=serve_shared_tcp)
    t_iso_udp = threading.Thread(target=serve_iso_udp)
    t_iso_tcp.start()
    t_iso_udp.start()
    try:
        iso = subprocess.run([
            binary, '--portscan', '127.0.0.1', '--udp', '--ports', f'{shared_port},{bin_port}',
            '--timeout', '200', '--banner-timeout', '200', '--quiet', '--output', '-'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
        assert iso.returncode == 0, iso.stderr
        assert tcp_hits[0] == 0, f'UDP scan opened {tcp_hits[0]} unexpected TCP connections'
        iso_report = json.loads(iso.stdout)
        by_port = {entry['port']: entry for entry in iso_report['ports']}
        assert shared_port in by_port and bin_port in by_port, by_port
        shared_entry = by_port[shared_port]
        assert shared_entry['protocol'] == 'udp', shared_entry
        assert shared_entry['banner'] == 'UDP_ONLY_BANNER_12345', shared_entry
        assert shared_entry['service'] and shared_entry['risk'] and not shared_entry['tls'], shared_entry
        assert by_port[bin_port]['protocol'] == 'udp' and by_port[bin_port]['banner'] == '', by_port[bin_port]
        assert iso_report['os'] == 'unknown', iso_report['os']
        print('loopback: UDP scan isolates from TCP Phase 2 and keeps printable UDP banners only')
    finally:
        iso_stop.set()
        t_iso_tcp.join()
        t_iso_udp.join()
        shared_tcp.close()
        shared_udp.close()
        bin_udp.close()

    # Real SIGINT during Phase 1 (10s UDP timeout): must exit promptly with RC=130 and preserve open port.
    with tempfile.TemporaryDirectory(prefix='dark-nexus-cancel-') as temp_dir:
        u_socks = []
        for _ in range(5):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(('127.0.0.1', 0))
            u_socks.append(s)
        u_socks.sort(key=lambda s: s.getsockname()[1])
        u_open = u_socks[0]
        u_open.settimeout(0.1)
        u_open_port = u_open.getsockname()[1]
        u_silents = u_socks[1:]
        u_open_hit = threading.Event()
        u_stop = threading.Event()

        def serve_u_open():
            while not u_stop.is_set():
                try:
                    _, peer = u_open.recvfrom(1024)
                except socket.timeout:
                    continue
                except OSError:
                    break
                u_open.sendto(b'UDP_CANCEL_OK', peer)
                u_open_hit.set()

        t_u_open = threading.Thread(target=serve_u_open)
        t_u_open.start()
        p1_out = Path(temp_dir) / 'phase1_cancel.json'
        all_udp_ports = ','.join([str(u_open_port)] + [str(s.getsockname()[1]) for s in u_silents])
        proc1 = subprocess.Popen([
            binary, '--portscan', '127.0.0.1', '--udp', '--ports', all_udp_ports,
            '--threads', '2', '--timeout', '10000', '--quiet', '--output', str(p1_out)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert u_open_hit.wait(timeout=5.0), 'Phase 1 UDP responder was never probed'
            time.sleep(0.05)
            t_sig1 = time.monotonic()
            proc1.send_signal(signal.SIGINT)
            _, err1 = proc1.communicate(timeout=10)
            elapsed1 = time.monotonic() - t_sig1
            assert proc1.returncode == 130, (proc1.returncode, err1)
            assert elapsed1 < 1.0, f'Phase 1 SIGINT stalled for {elapsed1:.2f}s'
            rep1 = json.loads(p1_out.read_text())
            assert rep1['status'] == 'cancelled', rep1['status']
            assert 1 <= rep1['port_scan']['scanned_count'] < 1 + len(u_silents), rep1['port_scan']
            expected_p1_pps = int(rep1['port_scan']['scanned_count'] / max(rep1['port_scan']['total_time_s'], 0.01))
            assert abs(rep1['port_scan']['ports_per_sec'] - expected_p1_pps) <= 1, (
                rep1['port_scan'], expected_p1_pps,
            )
            found1 = {r['port']: r for r in rep1['ports']}
            assert u_open_port in found1, found1
            assert found1[u_open_port]['service'] and found1[u_open_port]['risk'], found1[u_open_port]
            print(f'loopback: Phase 1 SIGINT exited in {elapsed1:.2f}s with partial cancelled report')
        finally:
            if proc1.poll() is None:
                proc1.kill()
                proc1.wait()
            u_stop.set()
            t_u_open.join()
            u_open.close()
            for s in u_silents:
                s.close()

        # Real SIGINT during Phase 2 (10s banner timeout): must exit promptly and keep service/risk on all open ports.
        t_socks = []
        for _ in range(2):
            ts = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ts.bind(('127.0.0.1', 0))
            ts.listen(16)
            ts.settimeout(0.1)
            t_socks.append(ts)
        t_socks.sort(key=lambda s: s.getsockname()[1])
        p_first, p_second = t_socks[0].getsockname()[1], t_socks[1].getsockname()[1]
        p2_phase2_entered = threading.Event()
        p2_stop = threading.Event()
        held_conns = []
        first_accepts = [0]

        def serve_silent_tcp(sock, is_first):
            while not p2_stop.is_set():
                try:
                    conn, _ = sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                held_conns.append(conn)
                if is_first:
                    first_accepts[0] += 1
                    # 1st accept = Phase 0 calibration, 2nd = Phase 1 connect, 3rd = Phase 2 smart_banner.
                    if first_accepts[0] >= 3:
                        p2_phase2_entered.set()

        t_p2_1 = threading.Thread(target=serve_silent_tcp, args=(t_socks[0], True))
        t_p2_2 = threading.Thread(target=serve_silent_tcp, args=(t_socks[1], False))
        t_p2_1.start()
        t_p2_2.start()
        p2_out = Path(temp_dir) / 'phase2_cancel.json'
        proc2 = subprocess.Popen([
            binary, '--portscan', '127.0.0.1', '--ports', f'{p_first},{p_second}',
            '--connect', '--threads', '1', '--timeout', '200', '--banner-timeout', '10000',
            '--retries', '0', '--no-http', '--no-tls', '--quiet', '--output', str(p2_out)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert p2_phase2_entered.wait(timeout=5.0), 'Phase 2 banner probe never started'
            time.sleep(0.05)
            t_sig2 = time.monotonic()
            proc2.send_signal(signal.SIGINT)
            _, err2 = proc2.communicate(timeout=10)
            elapsed2 = time.monotonic() - t_sig2
            assert proc2.returncode == 130, (proc2.returncode, err2)
            assert elapsed2 < 1.0, f'Phase 2 SIGINT stalled for {elapsed2:.2f}s'
            rep2 = json.loads(p2_out.read_text())
            assert rep2['status'] == 'cancelled', rep2['status']
            assert rep2['port_scan']['scanned_count'] == 2, rep2['port_scan']
            found2 = {r['port']: r for r in rep2['ports']}
            assert p_first in found2 and p_second in found2, found2
            for port_num in (p_first, p_second):
                assert found2[port_num]['service'] and found2[port_num]['risk'], found2[port_num]
            print(f'loopback: Phase 2 SIGINT exited in {elapsed2:.2f}s with service/risk preserved')
        finally:
            if proc2.poll() is None:
                proc2.kill()
                proc2.wait()
            p2_stop.set()
            t_p2_1.join()
            t_p2_2.join()
            for c in held_conns:
                c.close()
            for ts in t_socks:
                ts.close()

        # End-to-end CLI check: TLS+HTTP redirect must never touch an --exclude port
        # or overwrite the scanned port's TLS/HTTP report, and http:// downgrade keeps HIGH hint.
        tls_pair = []
        for cand_port in (8443, 4443, 7443, 2053, 2083, 2087, 2096):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(('127.0.0.1', cand_port))
                s.listen(16)
                s.settimeout(0.1)
                tls_pair.append((cand_port, s))
            except OSError:
                s.close()
            if len(tls_pair) == 2:
                break
        assert len(tls_pair) == 2, f'Expected 2 free TLS+HTTP candidate ports, got {len(tls_pair)}'
        (p_main, s_main), (p_excl, s_excl) = tls_pair

        def make_ec_cert(prefix, cn):
            key_p = Path(temp_dir) / f'{prefix}.key'
            cert_p = Path(temp_dir) / f'{prefix}.crt'
            subprocess.run([
                'openssl', 'req', '-x509', '-newkey', 'ec',
                '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                '-keyout', str(key_p), '-out', str(cert_p),
                '-days', '1', '-subj', f'/CN={cn}',
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
            return ctx

        ctx_main = make_ec_cert('main', 'MainPortCert')
        ctx_excl = make_ec_cert('excl', 'ExcludedPortCert')
        tls_stop = threading.Event()
        excl_accepts = [0]
        main_reply = [
            f'HTTP/1.1 302 Found\r\nServer: MainHttps/1.0\r\n'
            f'Location: https://127.0.0.1:{p_excl}/secret\r\nContent-Length: 0\r\n\r\n'.encode()
        ]

        def serve_main_tls():
            while not tls_stop.is_set():
                try:
                    raw_conn, _ = s_main.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    raw_conn.settimeout(1.0)
                    with ctx_main.wrap_socket(raw_conn, server_side=True) as tls_conn:
                        tls_conn.settimeout(1.0)
                        _ = tls_conn.recv(2048)
                        tls_conn.sendall(main_reply[0])
                except (ssl.SSLError, OSError):
                    try:
                        raw_conn.close()
                    except OSError:
                        pass

        def serve_excl_tls():
            while not tls_stop.is_set():
                try:
                    raw_conn, _ = s_excl.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                excl_accepts[0] += 1
                try:
                    raw_conn.settimeout(1.0)
                    with ctx_excl.wrap_socket(raw_conn, server_side=True) as tls_conn:
                        tls_conn.settimeout(1.0)
                        _ = tls_conn.recv(2048)
                        tls_conn.sendall(
                            b'HTTP/1.1 200 OK\r\nServer: ExcludedPortServer/9.9\r\nContent-Length: 0\r\n\r\n'
                        )
                except (ssl.SSLError, OSError):
                    try:
                        raw_conn.close()
                    except OSError:
                        pass

        t_main = threading.Thread(target=serve_main_tls)
        t_excl = threading.Thread(target=serve_excl_tls)
        t_main.start()
        t_excl.start()
        try:
            tls_out1 = Path(temp_dir) / 'tls_redir_excl.json'
            r_tls1 = subprocess.run([
                binary, '--portscan', '127.0.0.1', '--connect',
                '--ports', str(p_main), '--exclude', str(p_excl),
                '--threads', '1', '--timeout', '500', '--banner-timeout', '2000',
                '--retries', '0', '--quiet', '--output', str(tls_out1),
            ], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True)
            assert r_tls1.returncode == 0
            assert excl_accepts[0] == 0, f'Excluded port {p_excl} was contacted {excl_accepts[0]} times!'
            rep_t1 = json.loads(tls_out1.read_text())
            assert len(rep_t1['ports']) == 1, rep_t1['ports']
            e1 = rep_t1['ports'][0]
            assert e1['port'] == p_main, e1
            assert e1['tls'] is True and e1['tls_cn'] == 'MainPortCert', e1
            assert e1['tls_self_signed'] and e1['tls_cipher'] and e1['tls_expiry'], e1
            assert 'MainPortCert' in e1['tls_issuer'], e1
            assert (e1['http_status_code'], e1['http_server']) == (302, 'MainHttps/1.0'), e1
            assert e1['http_redirect_location'] == f'https://127.0.0.1:{p_excl}/secret', e1
            assert e1['version'] == 'MainHttps/1.0', e1
            assert e1['banner'] == 'HTTP/302 MainHttps/1.0', e1

            # Subtest B: http:// downgrade must not contact p_excl and must keep HIGH hint.
            main_reply[0] = (
                f'HTTP/1.1 301 Moved Permanently\r\nServer: MainHttps/1.0\r\n'
                f'Location: http://127.0.0.1:{p_excl}/downgrade\r\nContent-Length: 0\r\n\r\n'.encode()
            )
            tls_out2 = Path(temp_dir) / 'tls_redir_http.json'
            r_tls2 = subprocess.run([
                binary, '--portscan', '127.0.0.1', '--connect',
                '--ports', str(p_main), '--exclude', str(p_excl),
                '--threads', '1', '--timeout', '500', '--banner-timeout', '2000',
                '--retries', '0', '--quiet', '--output', str(tls_out2),
            ], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True)
            assert r_tls2.returncode == 0
            assert excl_accepts[0] == 0, f'Excluded port {p_excl} contacted on http:// redirect!'
            rep_t2 = json.loads(tls_out2.read_text())
            assert len(rep_t2['ports']) == 1, rep_t2['ports']
            e2 = rep_t2['ports'][0]
            assert any('HTTPS redirects to cleartext HTTP' in v for v in e2.get('vulns', [])), e2
            print('loopback: TLS+HTTP redirect blocks --exclude/http:// downgrade and preserves port report')
        finally:
            tls_stop.set()
            t_main.join()
            t_excl.join()
            s_main.close()
            s_excl.close()

        # End-to-end CLI check: giant version numbers (> INT_MAX) in Server/X-Powered-By
        # must NOT crash Phase 2 worker or erase service/risk/version/banner/vulns.
        giant_sock = None
        giant_port = 0
        for cand_http in (8080, 8008, 8888, 3000, 5000, 9000, 9090, 8081, 8181):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(('127.0.0.1', cand_http))
                s.listen(16)
                s.settimeout(0.1)
                giant_sock = s
                giant_port = cand_http
                break
            except OSError:
                s.close()
        assert giant_sock is not None, 'Expected at least one free HTTP candidate port on 127.0.0.1'
        giant_stop = threading.Event()
        giant_srv = 'Apache/2.4.999999999999999 nginx/1.999999999999999.0'

        def serve_giant_http():
            while not giant_stop.is_set():
                try:
                    conn, _ = giant_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(0.5)
                    req = conn.recv(2048)
                    if req.startswith(b'GET / '):
                        body = b'<title>Giant</title>'
                        resp = (
                            f'HTTP/1.1 200 OK\r\n'
                            f'Server: {giant_srv}\r\n'
                            f'X-Powered-By: PHP/999999999999999.999999999999999\r\n'
                            f'Content-Length: {len(body)}\r\n\r\n'
                        ).encode() + body
                    else:
                        resp = b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n'
                    conn.sendall(resp)
                except OSError:
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass

        t_giant = threading.Thread(target=serve_giant_http)
        t_giant.start()
        try:
            giant_out = Path(temp_dir) / 'giant_ver.json'
            r_giant = subprocess.run([
                binary, '--portscan', '127.0.0.1', '--connect',
                '--ports', str(giant_port), '--threads', '1',
                '--timeout', '500', '--banner-timeout', '1500',
                '--retries', '0', '--quiet', '--output', str(giant_out),
            ], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True)
            assert r_giant.returncode == 0
            rep_g = json.loads(giant_out.read_text())
            assert rep_g['status'] == 'complete', rep_g['status']
            assert not rep_g.get('errors') and not rep_g.get('warnings'), rep_g
            assert len(rep_g['ports']) == 1, rep_g['ports']
            eg = rep_g['ports'][0]
            assert eg['port'] == giant_port and eg['service'] and eg['risk'], eg
            assert eg['version'] == giant_srv, eg
            assert eg['banner'].startswith('HTTP/200 Apache/2.4.999999999999999'), eg
            assert any('missing X-Frame-Options' in v for v in eg.get('vulns', [])), eg
            print('loopback: giant >INT_MAX Server/PHP versions survive Phase 2 with full port report')
        finally:
            giant_stop.set()
            t_giant.join()
            giant_sock.close()

        # End-to-end CLI check: operational probe errors must fail with RC=1, status=failed,
        # and aggregated error messages rather than silently looking like a clean scan.
        ll_tcp = subprocess.run([
            binary, '--portscan', 'fe80::1', '--ipv6', '--connect', '--ports', '80,443',
            '--timeout', '200', '--retries', '0', '--quiet', '--output', '-',
        ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
        assert ll_tcp.returncode == 1, (ll_tcp.returncode, ll_tcp.stdout, ll_tcp.stderr)
        ll_tcp_rep = json.loads(ll_tcp.stdout)
        assert ll_tcp_rep['status'] == 'failed', ll_tcp_rep
        assert ll_tcp_rep['ports'] == [], ll_tcp_rep
        scan = ll_tcp_rep['port_scan']
        assert scan['scanned_count'] == scan['error_count'] == 2, scan
        assert scan['error_ports'] == [80, 443] and scan['filtered_ports'] == [], scan
        assert len(ll_tcp_rep['errors']) == 1, ll_tcp_rep['errors']
        assert '2 tcp port probes failed (ports 80, 443)' in ll_tcp_rep['errors'][0], ll_tcp_rep['errors']
        assert f'errno={errno.EINVAL}' in ll_tcp_rep['errors'][0], ll_tcp_rep['errors']

        ll_udp = subprocess.run([
            binary, '--portscan', 'fe80::1', '--ipv6', '--udp', '--ports', '53,161',
            '--timeout', '200', '--quiet', '--output', '-',
        ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
        assert ll_udp.returncode == 1, (ll_udp.returncode, ll_udp.stdout, ll_udp.stderr)
        ll_udp_rep = json.loads(ll_udp.stdout)
        assert ll_udp_rep['status'] == 'failed', ll_udp_rep
        assert ll_udp_rep['ports'] == [], ll_udp_rep
        assert len(ll_udp_rep['errors']) == 1, ll_udp_rep['errors']
        assert '2 udp port probes failed (ports 53, 161)' in ll_udp_rep['errors'][0], ll_udp_rep['errors']
        assert f'errno={errno.EINVAL}' in ll_udp_rep['errors'][0], ll_udp_rep['errors']
        print('loopback: unscoped fe80::1 TCP and UDP operational errors fail with RC=1 and aggregated errno')

        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_sock.setblocking(False)
        try:
            doc_err = probe_sock.connect_ex(('192.0.2.1', 80))
        finally:
            probe_sock.close()
        if doc_err == errno.ENETUNREACH:
            unreach = subprocess.run([
                binary, '--portscan', '192.0.2.1', '--connect', '--ports', '80,443,8080',
                '--timeout', '200', '--retries', '0', '--quiet', '--output', '-',
            ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
            assert unreach.returncode == 1, (unreach.returncode, unreach.stdout, unreach.stderr)
            unreach_rep = json.loads(unreach.stdout)
            assert unreach_rep['status'] == 'failed', unreach_rep
            assert unreach_rep['ports'] == [], unreach_rep
            assert len(unreach_rep['errors']) == 1, unreach_rep['errors']
            assert '3 tcp port probes failed (ports 80, 443, 8080)' in unreach_rep['errors'][0], unreach_rep['errors']
            assert 'Network is unreachable' in unreach_rep['errors'][0], unreach_rep['errors']
            assert f'errno={errno.ENETUNREACH}' in unreach_rep['errors'][0], unreach_rep['errors']
            print('loopback: RFC 5737 192.0.2.1 ENETUNREACH fails with RC=1 and aggregated Network is unreachable')

        # Item 9 end-to-end CLI checks: localhost (--ipv4 / Auto / --ipv6), ::ffff:127.0.0.1 (TCP + UDP + --ipv4 reject),
        # and malformed IPv6 literals (::: / 1::2::3).
        lh_v4 = subprocess.run([
            binary, '--portscan', 'localhost', '--ipv4', '--connect', '--ports', f'{open_port},{closed_port}',
            '--threads', '1', '--timeout', '200', '--banner-timeout', '200', '--retries', '0',
            '--no-http', '--no-tls', '--quiet', '--output', '-',
        ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
        assert lh_v4.returncode == 0, (lh_v4.returncode, lh_v4.stderr)
        lh_v4_rep = json.loads(lh_v4.stdout)
        assert lh_v4_rep['status'] == 'complete' and lh_v4_rep['resolved_ip'] == '127.0.0.1', lh_v4_rep
        assert {r['port'] for r in lh_v4_rep['ports']} == {open_port}, lh_v4_rep['ports']

        lh_auto = subprocess.run([
            binary, '--portscan', 'localhost', '--connect', '--ports', f'{open_port},{closed_port}',
            '--threads', '1', '--timeout', '200', '--banner-timeout', '200', '--retries', '0',
            '--no-http', '--no-tls', '--quiet', '--output', '-',
        ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
        assert lh_auto.returncode == 0, (lh_auto.returncode, lh_auto.stderr)
        lh_auto_rep = json.loads(lh_auto.stdout)
        assert lh_auto_rep['status'] == 'complete' and lh_auto_rep['resolved_ip'] == '127.0.0.1', lh_auto_rep
        assert {r['port'] for r in lh_auto_rep['ports']} == {open_port}, lh_auto_rep['ports']

        v6_tcp_srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        v6_tcp_srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        v6_tcp_srv.bind(('::1', 0))
        v6_tcp_srv.listen(8)
        v6_tcp_srv.settimeout(0.1)
        v6_tcp_port = v6_tcp_srv.getsockname()[1]
        v6_tcp_stop = threading.Event()

        def serve_v6_tcp():
            while not v6_tcp_stop.is_set():
                try:
                    c, _ = v6_tcp_srv.accept()
                    c.sendall(b'ipv6 localhost fixture\r\n')
                    c.close()
                except socket.timeout:
                    continue
                except OSError:
                    break

        t_v6_tcp = threading.Thread(target=serve_v6_tcp)
        t_v6_tcp.start()
        try:
            lh_v6 = subprocess.run([
                binary, '--portscan', 'localhost', '--ipv6', '--connect', '--ports', str(v6_tcp_port),
                '--threads', '1', '--timeout', '200', '--banner-timeout', '200', '--retries', '0',
                '--no-http', '--no-tls', '--quiet', '--output', '-',
            ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
            assert lh_v6.returncode == 0, (lh_v6.returncode, lh_v6.stderr)
            lh_v6_rep = json.loads(lh_v6.stdout)
            assert lh_v6_rep['status'] == 'complete' and lh_v6_rep['resolved_ip'] == '::1', lh_v6_rep
            assert {r['port'] for r in lh_v6_rep['ports']} == {v6_tcp_port}, lh_v6_rep['ports']
            print('loopback: localhost resolves cleanly in Auto (127.0.0.1), --ipv4 (127.0.0.1), and --ipv6 (::1)')
        finally:
            v6_tcp_stop.set()
            t_v6_tcp.join()
            v6_tcp_srv.close()

        for fam_args in ([], ['--ipv6']):
            mapped_tcp = subprocess.run([
                binary, '--portscan', '::ffff:127.0.0.1', *fam_args, '--connect',
                '--ports', f'{open_port},{closed_port}', '--threads', '1', '--timeout', '200',
                '--banner-timeout', '200', '--retries', '0', '--no-http', '--no-tls',
                '--quiet', '--output', '-',
            ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
            assert mapped_tcp.returncode == 0, (fam_args, mapped_tcp.returncode, mapped_tcp.stderr)
            mapped_rep = json.loads(mapped_tcp.stdout)
            assert mapped_rep['status'] == 'complete' and mapped_rep['resolved_ip'] == '::ffff:127.0.0.1', mapped_rep
            by_p = {r['port']: r for r in mapped_rep['ports']}
            assert open_port in by_p and closed_port not in by_p, by_p
            assert by_p[open_port]['banner'] == 'local fixture', by_p[open_port]

        mapped_udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        mapped_udp_sock.bind(('127.0.0.1', 0))
        mapped_udp_sock.settimeout(0.1)
        mapped_udp_port = mapped_udp_sock.getsockname()[1]
        mapped_udp_stop = threading.Event()

        def serve_mapped_udp():
            while not mapped_udp_stop.is_set():
                try:
                    _, peer = mapped_udp_sock.recvfrom(1024)
                except socket.timeout:
                    continue
                except OSError:
                    break
                mapped_udp_sock.sendto(b'V4MAPPED_UDP_OK', peer)

        t_mapped_udp = threading.Thread(target=serve_mapped_udp)
        t_mapped_udp.start()
        try:
            mapped_udp = subprocess.run([
                binary, '--portscan', '::ffff:127.0.0.1', '--ipv6', '--udp',
                '--ports', str(mapped_udp_port), '--timeout', '200', '--quiet', '--output', '-',
            ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
            assert mapped_udp.returncode == 0, (mapped_udp.returncode, mapped_udp.stderr)
            mapped_udp_rep = json.loads(mapped_udp.stdout)
            assert mapped_udp_rep['status'] == 'complete' and mapped_udp_rep['resolved_ip'] == '::ffff:127.0.0.1'
            assert len(mapped_udp_rep['ports']) == 1 and mapped_udp_rep['ports'][0]['port'] == mapped_udp_port
            assert mapped_udp_rep['ports'][0]['banner'] == 'V4MAPPED_UDP_OK', mapped_udp_rep['ports'][0]
        finally:
            mapped_udp_stop.set()
            t_mapped_udp.join()
            mapped_udp_sock.close()

        mapped_v4_log = Path(temp_dir) / 'mapped_v4_should_not_exist.log'
        mapped_v4_reject = subprocess.run([
            binary, '--portscan', '::ffff:127.0.0.1', '--ipv4', '--connect',
            '--ports', str(open_port), '--timeout', '200', '--retries', '0', '--quiet',
            '--log-file', str(mapped_v4_log), '--output', '-',
        ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
        assert mapped_v4_reject.returncode == 2, (mapped_v4_reject.returncode, mapped_v4_reject.stderr)
        assert mapped_v4_reject.stdout == '', mapped_v4_reject.stdout
        assert 'conflicts with --ipv4' in mapped_v4_reject.stderr, mapped_v4_reject.stderr
        assert not mapped_v4_log.exists(), 'Item 22 preflight must reject before creating --log-file'

        for bad_v6 in (':::', '1::2::3'):
            bad_res = subprocess.run([
                binary, '--portscan', bad_v6, '--connect', '--ports', '80',
            ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
            assert bad_res.returncode == 2, (bad_v6, bad_res.returncode, bad_res.stderr)
        print('loopback: ::ffff:127.0.0.1 TCP/UDP/family-check and malformed IPv6 rejection passed')

        # End-to-end HTTP enrichment check (Item 11): spaceless OWS security headers + multi-segment <TITLE>.
        http_sock = None
        http_port = 0
        for cand_http in (8080, 8008, 8888, 3001, 4000, 6001, 7000, 8081, 8181):
            hs = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            hs.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                hs.bind(('127.0.0.1', cand_http))
                hs.listen(8)
                hs.settimeout(0.1)
                http_sock = hs
                http_port = cand_http
                break
            except OSError:
                hs.close()
        assert http_sock is not None, 'Expected a free HTTP candidate port on 127.0.0.1'
        http_stop = threading.Event()

        def serve_chunked_http():
            while not http_stop.is_set():
                try:
                    c, _ = http_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    c.settimeout(1.0)
                    _ = c.recv(2048)
                    c.sendall(
                        b'HTTP/1.1 200 OK\r\n'
                        b'Server:SmokeHttp/1.0\r\n'
                        b'X-Frame-Options:DENY\r\n'
                        b'Content-Security-Policy:default-src \'self\'\r\n'
                        b'Content-Type: text/html\r\n\r\n'
                    )
                    time.sleep(0.015)
                    c.sendall(b'<html><head><TITLE>SmokeMultiChunk</TITLE></head></html>')
                except OSError:
                    pass
                finally:
                    c.close()

        t_http = threading.Thread(target=serve_chunked_http)
        t_http.start()
        try:
            http_out = Path(temp_dir) / 'http_enrich.json'
            r_http = subprocess.run([
                binary, '--portscan', '127.0.0.1', '--connect',
                '--ports', str(http_port), '--threads', '1',
                '--timeout', '300', '--banner-timeout', '2000',
                '--retries', '0', '--no-tls', '--no-color', '--output', str(http_out),
            ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            assert r_http.returncode == 0, (r_http.returncode, r_http.stderr)
            http_rep = json.loads(http_out.read_text())
            assert len(http_rep['ports']) == 1, http_rep
            he = http_rep['ports'][0]
            assert he['version'] == 'SmokeHttp/1.0', he
            assert he['http_title'] == 'SmokeMultiChunk' and he['http_status_code'] == 200, he
            assert he['http_csp'] and he['http_x_frame'] and not he['http_hsts'], he
            for fmt in ('csv', 'txt'):
                exported = subprocess.run(
                    [*r_http.args[:-1], '-', '--format', fmt, '--quiet'],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True, timeout=30)
                if fmt == 'csv':
                    rows = list(csv.DictReader(io.StringIO(exported.stdout)))
                    summary = json.loads(next(r['details'] for r in rows if r['record_type'] == 'metadata'))
                    port = json.loads(next(r['details'] for r in rows if r['record_type'] == 'port'))
                    assert summary['port_scan']['scanned_count'] == 1 and port['port'] == http_port
                    assert port['http_title'] == 'SmokeMultiChunk' and port['http_x_frame']
                else:
                    assert 'Scanned: 1' in exported.stdout and 'HTTP title: SmokeMultiChunk' in exported.stdout
            assert not any('missing X-Frame-Options' in v for v in he.get('vulns', [])), he
            assert 'Title: SmokeMultiChunk' in r_http.stdout, r_http.stdout
            assert 'X-Frame=yes' in r_http.stdout and 'CSP=yes' in r_http.stdout, r_http.stdout
            print('loopback: HTTP spaceless OWS headers and multi-chunk <TITLE> enrichment passed')
        finally:
            http_stop.set()
            t_http.join()
            http_sock.close()

        # End-to-end IPv6 [::1] check (Item 12): bracketed Host: [::1] and no IP-literal TLS SNI.
        v6_tls_sock = None
        v6_tls_port = 0
        for cand_tls in (8443, 4443, 7443, 2053, 2083, 2087, 2096):
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            try:
                s.bind(('::1', cand_tls))
                s.listen(8)
                s.settimeout(0.1)
                v6_tls_sock = s
                v6_tls_port = cand_tls
                break
            except OSError:
                s.close()
        assert v6_tls_sock is not None, 'Expected a free IPv6 TLS+HTTP port on ::1'

        v6_http_sock = None
        v6_http_port = 0
        for cand_http in (8080, 8008, 8888, 3001, 4000, 6001, 7000, 8081, 8181):
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            try:
                s.bind(('::1', cand_http))
                s.listen(8)
                s.settimeout(0.1)
                v6_http_sock = s
                v6_http_port = cand_http
                break
            except OSError:
                s.close()
        assert v6_http_sock is not None, 'Expected a free IPv6 HTTP port on ::1'

        ctx_v6 = make_ec_cert('v6smoke', 'IPv6SmokeCert')
        v6_seen_snis = []
        v6_tls_reqs = []
        v6_http_reqs = []

        def record_sni(_ssl_obj, server_name, _ssl_ctx):
            v6_seen_snis.append(server_name)
            return None

        ctx_v6.sni_callback = record_sni
        v6_item12_stop = threading.Event()

        def serve_v6_tls():
            while not v6_item12_stop.is_set():
                try:
                    raw_conn, _ = v6_tls_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    raw_conn.settimeout(1.0)
                    with ctx_v6.wrap_socket(raw_conn, server_side=True) as tls_conn:
                        tls_conn.settimeout(1.0)
                        data = tls_conn.recv(2048)
                        if data:
                            v6_tls_reqs.append(data.decode('latin-1', errors='replace'))
                        tls_conn.sendall(
                            b'HTTP/1.1 200 OK\r\nServer: V6TlsSmoke/1.0\r\n'
                            b'Content-Type: text/html\r\n\r\n'
                            b'<html><title>V6TlsOK</title></html>'
                        )
                except (ssl.SSLError, OSError):
                    try:
                        raw_conn.close()
                    except OSError:
                        pass

        def serve_v6_http():
            while not v6_item12_stop.is_set():
                try:
                    conn, _ = v6_http_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(1.0)
                    data = conn.recv(2048)
                    if data:
                        v6_http_reqs.append(data.decode('latin-1', errors='replace'))
                    conn.sendall(
                        b'HTTP/1.1 200 OK\r\nServer: V6PlainSmoke/1.0\r\n'
                        b'Content-Type: text/html\r\n\r\n'
                        b'<html><title>V6PlainOK</title></html>'
                    )
                except OSError:
                    pass
                finally:
                    conn.close()

        t_v6_tls = threading.Thread(target=serve_v6_tls)
        t_v6_http = threading.Thread(target=serve_v6_http)
        t_v6_tls.start()
        t_v6_http.start()
        try:
            v6_out = Path(temp_dir) / 'ipv6_host_sni.json'
            r_v6 = subprocess.run([
                binary, '--portscan', '::1', '--connect',
                '--ports', f'{v6_tls_port},{v6_http_port}', '--threads', '1',
                '--timeout', '300', '--banner-timeout', '2000',
                '--retries', '0', '--no-color', '--output', str(v6_out),
            ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            assert r_v6.returncode == 0, (r_v6.returncode, r_v6.stderr)
            v6_rep = json.loads(v6_out.read_text())
            v6_by_port = {e['port']: e for e in v6_rep['ports']}
            assert v6_tls_port in v6_by_port and v6_http_port in v6_by_port, v6_rep
            assert v6_by_port[v6_tls_port]['tls'] is True, v6_by_port[v6_tls_port]
            assert v6_by_port[v6_tls_port]['tls_cn'] == 'IPv6SmokeCert', v6_by_port[v6_tls_port]
            assert v6_by_port[v6_tls_port]['version'] == 'V6TlsSmoke/1.0', v6_by_port[v6_tls_port]
            assert v6_by_port[v6_http_port]['version'] == 'V6PlainSmoke/1.0', v6_by_port[v6_http_port]
            assert v6_seen_snis and all(s is None for s in v6_seen_snis), f'Unexpected IPv6 SNI: {v6_seen_snis}'
            assert v6_tls_reqs and all(f'\r\nHost: [::1]:{v6_tls_port}\r\n' in r for r in v6_tls_reqs), v6_tls_reqs
            assert v6_http_reqs and any(f'\r\nHost: [::1]:{v6_http_port}\r\n' in r for r in v6_http_reqs), v6_http_reqs
            print('loopback: IPv6 [::1] bracketed Host header and RFC 6066 zero-IP-SNI CLI check passed')
        finally:
            v6_item12_stop.set()
            t_v6_tls.join()
            t_v6_http.join()
            v6_tls_sock.close()
            v6_http_sock.close()

        # End-to-end CLI check (Item 14): HTTP 200 without Server header must leave version empty
        # (never "HTTP/200" or "HTTP/1.1"), and PHP/7.4.33 must trigger the End-of-life PHP hint.
        no_srv_sock = None
        no_srv_port = 0
        for cand_http in (8080, 8008, 8888, 3001, 4000, 6001, 7000, 8081, 8181):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(('127.0.0.1', cand_http))
                s.listen(8)
                s.settimeout(0.1)
                no_srv_sock = s
                no_srv_port = cand_http
                break
            except OSError:
                s.close()
        assert no_srv_sock is not None, 'Expected a free HTTP candidate port for Item 14 smoke test'
        no_srv_stop = threading.Event()

        def serve_no_server_http():
            while not no_srv_stop.is_set():
                try:
                    c, _ = no_srv_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    c.settimeout(1.0)
                    _ = c.recv(2048)
                    c.sendall(
                        b'HTTP/1.1 200 OK\r\n'
                        b'X-Powered-By: PHP/7.4.33\r\n'
                        b'Content-Type: text/html\r\n\r\n'
                        b'<html><title>NoServerHeader</title></html>'
                    )
                except OSError:
                    pass
                finally:
                    c.close()

        t_no_srv = threading.Thread(target=serve_no_server_http)
        t_no_srv.start()
        try:
            no_srv_out = Path(temp_dir) / 'item14_no_server_php74.json'
            r_no_srv = subprocess.run([
                binary, '--portscan', '127.0.0.1', '--connect',
                '--ports', str(no_srv_port), '--threads', '1',
                '--timeout', '300', '--banner-timeout', '1500',
                '--retries', '0', '--no-tls', '--no-color', '--output', str(no_srv_out),
            ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            assert r_no_srv.returncode == 0, (r_no_srv.returncode, r_no_srv.stderr)
            ns_rep = json.loads(no_srv_out.read_text())
            assert len(ns_rep['ports']) == 1, ns_rep
            nse = ns_rep['ports'][0]
            assert nse['banner'] == 'HTTP/200', nse
            assert nse['version'] == '', nse
            assert any('End-of-life PHP' in v and 'PHP/7.4.33' in v for v in nse.get('vulns', [])), nse
            print('loopback: Item 14 empty Server leaves version="" (never HTTP/200) and PHP/7.4 triggers EOL')
        finally:
            no_srv_stop.set()
            t_no_srv.join()
            no_srv_sock.close()

        # End-to-end CLI checks (Item 15): --recon report integrity (domain SNI preserved across ip_intel,
        # zero duplicate ports across ip_intel + port_scan, os_detect verdict preserved) and prompt SIGINT
        # cancellation in --recon and --os-detect using local loopback fixtures + bounded PATH helper shims.
        recon_tls_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        recon_tls_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        recon_tls_sock.bind(('127.0.0.1', 8443))
        recon_tls_sock.listen(16)
        recon_tls_sock.settimeout(0.1)

        recon_http_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        recon_http_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        recon_http_sock.bind(('127.0.0.1', 8080))
        recon_http_sock.listen(16)
        recon_http_sock.settimeout(0.1)

        ctx_recon = make_ec_cert('recon', 'ReconSmokeCert')
        recon_seen_snis = []
        recon_tls_reqs = []
        recon_tls_hits = [0]

        def record_recon_sni(_ssl_obj, server_name, _ssl_ctx):
            recon_seen_snis.append(server_name)
            return None

        ctx_recon.sni_callback = record_recon_sni
        recon_stop = threading.Event()

        def serve_recon_tls():
            while not recon_stop.is_set():
                try:
                    raw_conn, _ = recon_tls_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                recon_tls_hits[0] += 1
                try:
                    raw_conn.settimeout(1.0)
                    with ctx_recon.wrap_socket(raw_conn, server_side=True) as tls_conn:
                        tls_conn.settimeout(1.0)
                        data = tls_conn.recv(2048)
                        if data:
                            recon_tls_reqs.append(data.decode('latin-1', errors='replace'))
                        tls_conn.sendall(
                            b'HTTP/1.1 200 OK\r\nServer: ReconHttps/1.0\r\n'
                            b'Content-Type: text/html\r\nContent-Length: 31\r\n\r\n'
                            b'<html><title>Recon</title></html>'
                        )
                except (ssl.SSLError, OSError):
                    try:
                        raw_conn.close()
                    except OSError:
                        pass

        def serve_recon_http():
            while not recon_stop.is_set():
                try:
                    conn, _ = recon_http_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(1.0)
                    _ = conn.recv(2048)
                    conn.sendall(
                        b'HTTP/1.1 200 OK\r\nServer: ReconHttp/1.0\r\n'
                        b'Content-Type: text/html\r\nContent-Length: 31\r\n\r\n'
                        b'<html><title>Plain</title></html>'
                    )
                except OSError:
                    pass
                finally:
                    conn.close()

        recon_tools = Path(temp_dir) / 'recon_tools'
        recon_tools.mkdir()
        shim_body = f'''#!{sys.executable}
import os, sys, time
from pathlib import Path
name = Path(sys.argv[0]).name
calls = os.environ.get('DNX_RECON_CALLS')
if calls:
    with open(calls, 'a') as fh:
        fh.write(name + '\\n')
argv_log = os.environ.get('DNX_RECON_ARGV')
if argv_log:
    with open(argv_log, 'a') as fh:
        fh.write(' '.join([name] + sys.argv[1:]) + '\\n')
mode = os.environ.get('DNX_RECON_MODE', 'normal')
marker = os.environ.get('DNX_RECON_MARKER')
if ((mode == 'hang_whois' and name == 'whois') or (mode == 'hang_host' and name == 'host') or
        (mode == 'hang_ping' and name == 'ping')):
    if marker:
        Path(marker).write_text(name)
    time.sleep(10)
    sys.exit(0)
if name == 'curl':
    if '-o' in sys.argv:
        idx = sys.argv.index('-o')
        if idx + 1 < len(sys.argv):
            Path(sys.argv[idx + 1]).write_text('{{"status":"fail"}}')
    print('__DARK_NEXUS_CURL_META_BEGIN_7f4b2c91__')
    print('200')
    print('http://127.0.0.1/')
    print('__DARK_NEXUS_CURL_META_END_7f4b2c91__')
elif name == 'host':
    print('1.0.0.127.in-addr.arpa domain name pointer localhost.')
elif name == 'whois':
    print('% local recon fixture')
elif name == 'dig':
    print(';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1234')
    print(';; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0')
    print(';; ANSWER SECTION:')
    print('1.0.0.127.in-addr.arpa. 60 IN PTR localhost.')
elif name == 'ping':
    print('64 bytes from 127.0.0.1: icmp_seq=1 ttl=255 time=0.02 ms')
    print('64 bytes from 127.0.0.1: icmp_seq=2 ttl=255 time=0.02 ms')
elif name == 'openssl':
    print('subject=CN = LocalFixture')
'''
        for tool_name in ('curl', 'host', 'whois', 'dig', 'ping', 'openssl'):
            tool_path = recon_tools / tool_name
            tool_path.write_text(shim_body)
            tool_path.chmod(0o755)
        recon_env = dict(
            os.environ,
            PATH=str(recon_tools) + os.pathsep + os.environ['PATH'],
            TERM='dumb',
            NO_COLOR='1',
        )

        t_recon_tls = threading.Thread(target=serve_recon_tls)
        t_recon_http = threading.Thread(target=serve_recon_http)
        t_recon_tls.start()
        t_recon_http.start()
        try:
            # 15A: Baseline --os-detect verdict and full --recon localhost report integrity.
            r_os = subprocess.run(
                [binary, '--os-detect', '127.0.0.1', '--quiet', '--output', '-'],
                env=recon_env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
            )
            assert r_os.returncode == 0, (r_os.returncode, r_os.stderr)
            os_rep = json.loads(r_os.stdout)
            expected_os = os_rep['os']
            assert expected_os and expected_os != 'unknown', os_rep

            recon_seen_snis.clear()
            recon_tls_reqs.clear()
            recon_out = Path(temp_dir) / 'item15_recon.json'
            recon_log = Path(temp_dir) / 'item15_recon.jsonl'
            recon_argv = Path(temp_dir) / 'item15_recon_argv.txt'
            r_recon = subprocess.run(
                [binary, '--recon', 'localhost', '--quiet',
                 '--log-file', str(recon_log), '--output', str(recon_out)],
                env=dict(recon_env, DNX_RECON_ARGV=str(recon_argv)),
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45,
            )
            assert r_recon.returncode == 0, (r_recon.returncode, r_recon.stderr)
            # Loopback targets must never be sent to third-party lookup services.
            recon_argv_lines = recon_argv.read_text().splitlines() if recon_argv.exists() else []
            assert not any(line.split(' ', 1)[0] == 'whois' for line in recon_argv_lines), recon_argv_lines
            assert not any('ip-api.com' in line for line in recon_argv_lines), recon_argv_lines
            assert recon_log.exists(), 'Expected --recon --log-file JSONL log to be created'
            recon_log_records = [json.loads(line) for line in recon_log.read_text().splitlines()]
            assert recon_log_records, 'Expected non-empty --recon JSONL log'
            recon_log_mods = {rec['mod'] for rec in recon_log_records}
            assert {'main', 'ip_intel', 'os_detect', 'port_scan'}.issubset(recon_log_mods), recon_log_mods
            recon_rep = json.loads(recon_out.read_text())
            assert recon_rep['status'] == 'complete', recon_rep
            assert recon_rep['target'] == 'localhost' and recon_rep['resolved_ip'] == '127.0.0.1', recon_rep
            assert recon_rep['os'] == expected_os, (recon_rep['os'], expected_os)
            port_keys = [(e['port'], e['protocol']) for e in recon_rep['ports']]
            assert len(port_keys) == len(set(port_keys)), f'Duplicate ports in --recon report: {port_keys}'
            assert [e['port'] for e in recon_rep['ports']] == sorted(e['port'] for e in recon_rep['ports']), port_keys
            recon_by_port = {e['port']: e for e in recon_rep['ports'] if e['protocol'] == 'tcp'}
            assert 8443 in recon_by_port and 8080 in recon_by_port, recon_by_port
            assert recon_by_port[8443]['tls'] is True, recon_by_port[8443]
            assert recon_by_port[8443]['tls_cn'] == 'ReconSmokeCert', recon_by_port[8443]
            assert recon_by_port[8443]['version'] == 'ReconHttps/1.0', recon_by_port[8443]
            assert recon_by_port[8080]['version'] == 'ReconHttp/1.0', recon_by_port[8080]
            assert 'localhost' in recon_seen_snis, f'Expected localhost SNI in --recon: {recon_seen_snis}'
            assert any('\r\nHost: localhost:8443\r\n' in req for req in recon_tls_reqs), recon_tls_reqs

            # 15B: SIGINT during --recon Stage 1 (ip_intel reverse DNS; loopback skips external
            # WHOIS/geo lookups) stops before dns_lookup/os_detect/port_scan.
            recon_cancel_out = Path(temp_dir) / 'item15_recon_cancel.json'
            recon_calls_path = Path(temp_dir) / 'item15_recon_calls.txt'
            recon_marker = Path(temp_dir) / 'item15_recon_marker.txt'
            hits_before_cancel = recon_tls_hits[0]
            cancel_recon_env = dict(
                recon_env,
                DNX_RECON_MODE='hang_host',
                DNX_RECON_CALLS=str(recon_calls_path),
                DNX_RECON_MARKER=str(recon_marker),
            )
            p_rc = subprocess.Popen(
                [binary, '--recon', 'localhost', '--quiet', '--output', str(recon_cancel_out)],
                env=cancel_recon_env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                deadline = time.monotonic() + 5.0
                while not recon_marker.exists() and p_rc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                assert recon_marker.exists(), ('host helper never started during --recon', p_rc.poll())
                t_sig_rc = time.monotonic()
                p_rc.send_signal(signal.SIGINT)
                _, err_rc = p_rc.communicate(timeout=5)
                el_rc = time.monotonic() - t_sig_rc
                assert p_rc.returncode == 130, (p_rc.returncode, err_rc)
                assert el_rc < 1.0, f'--recon SIGINT stalled for {el_rc:.2f}s'
                rc_rep = json.loads(recon_cancel_out.read_text())
                assert rc_rep['status'] == 'cancelled' and rc_rep['target'] == 'localhost', rc_rep
                invoked_helpers = recon_calls_path.read_text().splitlines()
                assert 'dig' not in invoked_helpers and 'ping' not in invoked_helpers, invoked_helpers
                assert recon_tls_hits[0] == hits_before_cancel, (
                    'Subsequent --recon stages probed port 8443 after SIGINT',
                    recon_tls_hits[0] - hits_before_cancel,
                )
            finally:
                if p_rc.poll() is None:
                    p_rc.kill()
                    p_rc.wait()

            # 15C: SIGINT during --os-detect stops ping promptly without writing bogus report.
            os_cancel_out = Path(temp_dir) / 'item15_os_cancel.json'
            os_marker = Path(temp_dir) / 'item15_os_marker.txt'
            cancel_os_env = dict(
                recon_env,
                DNX_RECON_MODE='hang_ping',
                DNX_RECON_MARKER=str(os_marker),
            )
            p_os = subprocess.Popen(
                [binary, '--os-detect', '127.0.0.1', '--quiet', '--output', str(os_cancel_out)],
                env=cancel_os_env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                deadline = time.monotonic() + 5.0
                while not os_marker.exists() and p_os.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                assert os_marker.exists(), ('ping helper never started during --os-detect', p_os.poll())
                t_sig_os = time.monotonic()
                p_os.send_signal(signal.SIGINT)
                _, err_os = p_os.communicate(timeout=5)
                el_os = time.monotonic() - t_sig_os
                assert p_os.returncode == 130, (p_os.returncode, err_os)
                assert el_os < 1.0, f'--os-detect SIGINT stalled for {el_os:.2f}s'
                osc_rep = json.loads(os_cancel_out.read_text())
                assert osc_rep['status'] == 'cancelled' and osc_rep['os'] == '', osc_rep
            finally:
                if p_os.poll() is None:
                    p_os.kill()
                    p_os.wait()

            print('loopback: Item 15 --recon SNI/port-upsert/os-preservation and --recon/--os-detect SIGINT passed')

            # End-to-end CLI check (Item 21): post-exclude port count, zero-open SCAN STATS,
            # and LOG_INFO completion record in JSONL log.
            item21_out = Path(temp_dir) / 'item21_zero_open.json'
            item21_log = Path(temp_dir) / 'item21_zero_open.jsonl'
            r_item21 = subprocess.run([
                binary, '--portscan', '127.0.0.1', '--connect',
                '--ports', f'{open_port},{closed_port}', '--exclude', str(open_port),
                '--threads', '1', '--timeout', '200', '--retries', '0',
                '--no-http', '--no-tls', '--no-color',
                '--log-file', str(item21_log), '--output', str(item21_out),
            ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            assert r_item21.returncode == 0, (r_item21.returncode, r_item21.stderr)
            assert 'mode: custom list (1 port)' in r_item21.stdout, r_item21.stdout
            assert 'mode: custom list (2 ports)' not in r_item21.stdout, r_item21.stdout
            assert 'sweeping 1 port...' in r_item21.stdout, r_item21.stdout
            assert 'no open ports found' in r_item21.stdout, r_item21.stdout
            assert 'SCAN STATS' in r_item21.stdout, r_item21.stdout
            assert '[open ports]    0' in r_item21.stdout, r_item21.stdout
            assert '[filtered]      0' in r_item21.stdout, r_item21.stdout
            assert '[scan time]' in r_item21.stdout and '[speed]' in r_item21.stdout, r_item21.stdout
            assert 'SECURITY HINTS' not in r_item21.stdout, r_item21.stdout
            item21_rep = json.loads(item21_out.read_text())
            assert item21_rep['ports'] == [], item21_rep
            assert item21_rep['port_scan']['scanned_count'] == 1, item21_rep['port_scan']
            assert item21_rep['port_scan']['open_count'] == 0, item21_rep['port_scan']
            item21_logs = [json.loads(line) for line in item21_log.read_text().splitlines()]
            assert any(
                rec.get('mod') == 'port_scan'
                and rec.get('lv') == 'INF'
                and 'done target=127.0.0.1 open=0 filtered=0 errors=0' in rec.get('msg', '')
                for rec in item21_logs
            ), item21_logs
            print('loopback: Item 21 post-exclude count, zero-open SCAN STATS, and JSONL LOG_INFO passed')

            # --rate paces discovery: 40 loopback probes at 20/s (burst 20) need about one extra
            # second over an unthrottled run. Only a lower bound is asserted to stay robust.
            def timed_rate_scan(rate):
                t0 = time.monotonic()
                r = subprocess.run([
                    binary, '--portscan', '127.0.0.1', '--connect', '--ports', '1-40',
                    '--threads', '8', '--timeout', '200', '--retries', '0',
                    '--no-http', '--no-tls', '--no-color', '-T5', '--rate', str(rate),
                ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
                return r, time.monotonic() - t0
            r_fast, t_fast = timed_rate_scan(100000)
            r_slow, t_slow = timed_rate_scan(20)
            assert r_fast.returncode == 0 and r_slow.returncode == 0, (r_fast.stderr, r_slow.stderr)
            assert 'rate: 20 probes/s  burst: 20  (--rate)' in r_slow.stdout, r_slow.stdout
            assert 'rate: 100000 probes/s' in r_fast.stdout, r_fast.stdout
            assert t_slow - t_fast >= 0.7, f'--rate 20 did not pace probes: {t_slow:.2f}s vs {t_fast:.2f}s'
            print(f'loopback: --rate paces discovery ({t_fast:.2f}s unthrottled, {t_slow:.2f}s at 20/s)')

            # End-to-end CLI checks (Item 22): short -o with '=', explicit --tls/--http flags,
            # and prompt SIGINT cancellation during a rate-limited -T0 scan.
            item22_eq_out = Path(temp_dir) / 'item22_out=1.json'
            r_item22 = subprocess.run([
                binary, '--portscan', '127.0.0.1', '--connect',
                '--ports', str(open_port), '--threads', '1', '--timeout', '200',
                '--banner-timeout', '200', '--retries', '0', '--tls', '--http',
                '--quiet', f'-o{item22_eq_out}',
            ], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            assert r_item22.returncode == 0, (r_item22.returncode, r_item22.stderr)
            item22_rep = json.loads(item22_eq_out.read_text())
            assert item22_rep['status'] == 'complete' and len(item22_rep['ports']) == 1, item22_rep

            item22_t0_out = Path(temp_dir) / 'item22_t0_cancel.json'
            t0_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            t0_sock.bind(('127.0.0.1', 0))
            t0_sock.listen(16)
            t0_sock.settimeout(0.1)
            t0_port = t0_sock.getsockname()[1]
            t0_stop = threading.Event()
            t0_entered = threading.Event()
            t0_accepts = [0]

            def serve_t0_probe():
                while not t0_stop.is_set():
                    try:
                        conn, _ = t0_sock.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    conn.close()
                    t0_accepts[0] += 1
                    # 1st accept = Phase 0 calibration, 2nd = Phase 1 discovery inside -T0 rate limiter.
                    if t0_accepts[0] >= 2:
                        t0_entered.set()

            t_t0 = threading.Thread(target=serve_t0_probe)
            t_t0.start()
            filler_base = 65000 if t0_port < 65000 else max(10000, t0_port - 205)
            t0_ports = ','.join(
                [str(t0_port)] + [str(p) for p in range(filler_base, filler_base + 200) if p != t0_port]
            )
            p_t0 = subprocess.Popen(
                [binary, '--portscan', '127.0.0.1', '--connect', '-T0',
                 '--ports', t0_ports, '--timeout', '100', '--retries', '0',
                 '--no-tls', '--no-http', '--quiet', '--output', str(item22_t0_out)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                assert t0_entered.wait(timeout=5.0), ('-T0 Phase 1 never reached fixture port', p_t0.poll())
                t_sig_t0 = time.monotonic()
                p_t0.send_signal(signal.SIGINT)
                _, err_t0 = p_t0.communicate(timeout=5)
                el_t0 = time.monotonic() - t_sig_t0
                assert p_t0.returncode == 130, (p_t0.returncode, err_t0)
                assert el_t0 < 1.0, f'-T0 rate-limited SIGINT stalled for {el_t0:.2f}s'
                t0_rep = json.loads(item22_t0_out.read_text())
                assert t0_rep['status'] == 'cancelled', t0_rep
                assert 1 <= t0_rep['port_scan']['scanned_count'] < 201, t0_rep['port_scan']
            finally:
                if p_t0.poll() is None:
                    p_t0.kill()
                    p_t0.wait()
                t0_stop.set()
                t_t0.join()
                t0_sock.close()
            print('loopback: Item 22 -oout=1.json, --tls/--http, and -T0 rate-limited SIGINT passed')

            # Item 23: Residual IPv6 support in --ip-intel ::1 + single-line UTF-8/ANSI sanitization.
            v6_intel_sock = None
            v6_intel_port = None
            for cand_port in (8080, 8443, 27017, 6379, 5432, 3306, 5900):
                s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                try:
                    s6.bind(('::1', cand_port))
                    s6.listen(8)
                    s6.settimeout(0.2)
                    v6_intel_sock = s6
                    v6_intel_port = cand_port
                    break
                except OSError:
                    s6.close()
            assert v6_intel_sock is not None and v6_intel_port is not None, 'No free ip-intel port on [::1]'
            v6_intel_stop = threading.Event()

            def serve_v6_intel():
                while not v6_intel_stop.is_set():
                    try:
                        conn, _ = v6_intel_sock.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        conn.settimeout(0.5)
                        try:
                            if v6_intel_port == 8080:
                                conn.recv(512)
                            conn.sendall(b'IPv6Intel/1.0 \x1b[31m\x1b]0;pwn\x07 caf\xc3\xa9 \xd0\x9c\xd0\xbe\xd1\x81\xd0\xba\xd0\xb2\xd0\xb0\r\n')
                        except OSError:
                            pass

            t_v6_intel = threading.Thread(target=serve_v6_intel)
            t_v6_intel.start()
            try:
                v6_tools = Path(temp_dir) / 'item23_v6_tools'
                v6_tools.mkdir()
                v6_shim = '''#!/usr/bin/env python3
import os, sys
from pathlib import Path
name = Path(sys.argv[0]).name
if name == 'curl':
    if '-o' in sys.argv:
        idx = sys.argv.index('-o')
        if idx + 1 < len(sys.argv):
            Path(sys.argv[idx + 1]).write_text('{"status":"fail"}')
    print('__DARK_NEXUS_CURL_META_BEGIN_7f4b2c91__')
    print('200')
    print('http://ip-api.com/json/::1')
    print('__DARK_NEXUS_CURL_META_END_7f4b2c91__')
elif name == 'host':
    print('\\x1b[31m\\x1b]0;pwn\\x07ip6-host café Москва')
elif name == 'whois':
    print('OrgName: \\x1b[31mLocal IPv6 Org café Москва')
'''
                for tool_name in ('curl', 'host', 'whois'):
                    tp = v6_tools / tool_name
                    tp.write_text(v6_shim)
                    tp.chmod(0o755)
                v6_env = dict(
                    os.environ,
                    PATH=str(v6_tools) + os.pathsep + os.environ['PATH'],
                    TERM='dumb',
                    NO_COLOR='1',
                )
                v6_out = Path(temp_dir) / 'item23_ip_intel_v6.json'
                r_v6 = subprocess.run(
                    [binary, '--ip-intel', '::1', '--output', str(v6_out)],
                    env=v6_env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
                )
                assert r_v6.returncode == 0, (r_v6.returncode, r_v6.stderr, r_v6.stdout)
                assert '\x1b' not in r_v6.stdout, repr(r_v6.stdout)
                assert 'café Москва' in r_v6.stdout, r_v6.stdout
                assert 'skipped (reserved/non-public IP)' in r_v6.stdout, r_v6.stdout
                v6_rep = json.loads(v6_out.read_text())
                assert v6_rep['target'] == '::1' and v6_rep['resolved_ip'] == '::1', v6_rep
                assert v6_rep['status'] == 'complete', v6_rep
                v6_ports = {e['port']: e for e in v6_rep['ports'] if e['protocol'] == 'tcp'}
                assert v6_intel_port in v6_ports, v6_rep
                assert '\x1b' not in v6_ports[v6_intel_port]['banner'], v6_ports[v6_intel_port]
                assert 'café Москва' in v6_ports[v6_intel_port]['banner'], v6_ports[v6_intel_port]
                print('loopback: Item 23 --ip-intel ::1 IPv6 and ANSI/UTF-8 sanitization passed')

                # Item 24: UDP console/TXT open|filtered terminology, omitted subdomain_* fields, and PTY --no-color.
                import pty, re, select
                udp_silent_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                udp_silent_sock.bind(('127.0.0.1', 0))
                udp_silent_port = udp_silent_sock.getsockname()[1]
                try:
                    udp_txt_path = Path(temp_dir) / 'item24_udp.txt'
                    udp_json_path = Path(temp_dir) / 'item24_udp.json'
                    r_udp_txt = subprocess.run(
                        [binary, '--portscan', '127.0.0.1', '--udp', '--ports', str(udp_silent_port),
                         '--timeout', '150', '--no-color', '--output', str(udp_txt_path)],
                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
                    )
                    assert r_udp_txt.returncode == 0, (r_udp_txt.returncode, r_udp_txt.stderr, r_udp_txt.stdout)
                    assert 'open|filtered (no UDP response)' in r_udp_txt.stdout, r_udp_txt.stdout
                    assert '[open|filtered] 1' in r_udp_txt.stdout, r_udp_txt.stdout
                    assert '[filtered]' not in r_udp_txt.stdout, r_udp_txt.stdout
                    txt_content = udp_txt_path.read_text()
                    assert f'Open|filtered (1): {udp_silent_port}' in txt_content, txt_content
                    assert '  Filtered (' not in txt_content, txt_content

                    r_udp_json = subprocess.run(
                        [binary, '--portscan', '127.0.0.1', '--udp', '--ports', str(udp_silent_port),
                         '--timeout', '150', '--quiet', '--output', str(udp_json_path)],
                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
                    )
                    assert r_udp_json.returncode == 0, (r_udp_json.returncode, r_udp_json.stderr)
                    udp_rep = json.loads(udp_json_path.read_text())
                    assert udp_rep['port_scan']['filtered_ports'] == [udp_silent_port], udp_rep['port_scan']
                    for key in ('subdomain_candidates', 'subdomain_dns', 'subdomain_counts', 'subdomain_coverage'):
                        assert key not in udp_rep, (key, udp_rep)
                finally:
                    udp_silent_sock.close()

                # Real PTY with --no-color: strips all SGR color escapes while keeping interactive output clean.
                master_fd, slave_fd = pty.openpty()
                pty_out = bytearray()
                try:
                    pty_env = dict(os.environ, TERM='xterm-256color')
                    pty_env.pop('NO_COLOR', None)
                    proc = subprocess.Popen(
                        [binary, '--portscan', '127.0.0.1', '--connect', '--ports', str(open_port),
                         '--retries', '0', '--no-http', '--no-tls', '--no-color'],
                        stdin=subprocess.DEVNULL, stdout=slave_fd, stderr=slave_fd, env=pty_env,
                    )
                    os.close(slave_fd)
                    slave_fd = -1
                    while True:
                        ready, _, _ = select.select([master_fd], [], [], 0.2)
                        if ready:
                            try:
                                chunk = os.read(master_fd, 4096)
                            except OSError:
                                break
                            if not chunk:
                                break
                            pty_out.extend(chunk)
                        elif proc.poll() is not None:
                            break
                    rc = proc.wait(timeout=30)
                    assert rc == 0, (rc, pty_out.decode('utf-8', 'replace'))
                    pty_text = pty_out.decode('utf-8', 'replace')
                    assert not re.search(r'\x1b\[[0-9;]*m', pty_text), repr(pty_text)
                    assert str(open_port) in pty_text, repr(pty_text)
                    print('loopback: Item 24 UDP open|filtered, clean JSON schema, and PTY --no-color passed')
                finally:
                    if slave_fd >= 0:
                        os.close(slave_fd)
                    os.close(master_fd)

                # C1: Real RLIMIT_FSIZE with explicit SIG_DFL for SIGXFSZ on --portscan CLI.
                def limit_fsize(cap_bytes=16):
                    def _apply():
                        signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
                        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                        _, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
                        limit = cap_bytes if hard == resource.RLIM_INFINITY else min(cap_bytes, hard)
                        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
                    return _apply

                c1_dir = Path(temp_dir) / 'c1_fsize'
                c1_dir.mkdir()
                c1_log = c1_dir / 'limited.log'
                c1_pos = subprocess.run(
                    [binary, '--portscan', '127.0.0.1', '--connect', '--ports', str(open_port),
                     '--retries', '0', '--no-http', '--no-tls', '--quiet',
                     '--log-file', str(c1_log), '--output', '-'],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=30, preexec_fn=limit_fsize(16),
                )
                assert c1_pos.returncode == 0, (c1_pos.returncode, c1_pos.stderr)
                assert 'log file write failed' in c1_pos.stderr and f'errno={errno.EFBIG}' in c1_pos.stderr, c1_pos.stderr
                c1_rep = json.loads(c1_pos.stdout)
                assert c1_rep['status'] == 'complete', c1_rep
                assert len(c1_rep['ports']) == 1 and c1_rep['ports'][0]['port'] == open_port, c1_rep
                assert any('log file write failed' in w and f'errno={errno.EFBIG}' in w for w in c1_rep['warnings']), c1_rep['warnings']

                c1_out_dir = c1_dir / 'out'
                c1_out_dir.mkdir()
                c1_existing = c1_out_dir / 'existing.json'
                c1_existing.write_text('{"previous":true}\n')
                c1_neg = subprocess.run(
                    [binary, '--portscan', '127.0.0.1', '--connect', '--ports', str(open_port),
                     '--retries', '0', '--no-http', '--no-tls', '--quiet',
                     '--output', str(c1_existing)],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=30, preexec_fn=limit_fsize(16),
                )
                assert c1_neg.returncode == 1, (c1_neg.returncode, c1_neg.stderr)
                assert 'failed to write report:' in c1_neg.stderr and 'File too large' in c1_neg.stderr, c1_neg.stderr
                assert c1_existing.read_text() == '{"previous":true}\n'
                assert [p.name for p in c1_out_dir.iterdir()] == ['existing.json'], list(c1_out_dir.iterdir())

                # C2: CLI restart on --portscan --log-file with partial tail refuses fail-closed and preserves confirmed JSONL.
                c2_reopen_log = c1_dir / 'reopen_portscan.log'
                c2_seed = subprocess.run(
                    [binary, '--portscan', '127.0.0.1', '--connect', '--ports', str(open_port),
                     '--retries', '0', '--no-http', '--no-tls', '--quiet',
                     '--log-file', str(c2_reopen_log), '--output', '-'],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
                )
                assert c2_seed.returncode == 0, (c2_seed.returncode, c2_seed.stderr)
                seed_lines = c2_reopen_log.read_text().splitlines()
                assert len(seed_lines) >= 2, seed_lines
                for ln in seed_lines:
                    json.loads(ln)
                seed_sz = c2_reopen_log.stat().st_size

                c2_partial = subprocess.run(
                    [binary, '--portscan', '127.0.0.1', '--connect', '--ports', str(open_port),
                     '--retries', '0', '--no-http', '--no-tls', '--quiet',
                     '--log-file', str(c2_reopen_log), '--output', '-'],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=30, preexec_fn=limit_fsize(seed_sz + 16),
                )
                assert c2_partial.returncode == 0, (c2_partial.returncode, c2_partial.stderr)
                assert 'log file write failed' in c2_partial.stderr and f'errno={errno.EFBIG}' in c2_partial.stderr, c2_partial.stderr
                assert c2_reopen_log.stat().st_size == seed_sz + 16, (c2_reopen_log.stat().st_size, seed_sz + 16)

                c2_restart = subprocess.run(
                    [binary, '--portscan', '127.0.0.1', '--connect', '--ports', str(open_port),
                     '--retries', '0', '--no-http', '--no-tls', '--quiet',
                     '--log-file', str(c2_reopen_log), '--output', '-'],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
                )
                assert c2_restart.returncode == 1, (c2_restart.returncode, c2_restart.stderr)
                assert 'cannot open log file' in c2_restart.stderr and 'incomplete' in c2_restart.stderr, c2_restart.stderr
                assert c2_reopen_log.stat().st_size == seed_sz + 16, (c2_reopen_log.stat().st_size, seed_sz + 16)
                preserved_lines = c2_reopen_log.read_text().splitlines()[:-1]
                assert len(preserved_lines) == len(seed_lines), (len(preserved_lines), len(seed_lines))
                for ln in preserved_lines:
                    json.loads(ln)
                print('loopback: C1/C2 RLIMIT_FSIZE/EFBIG and partial-tail restart protection passed')

                # C9: UDP service/risk presentation distinguishes port-assumed '?' / unknown / LOW
                # from protocol-confirmed Memcached / HIGH while preserving schema 3.0 JSON/CSV/TXT compatibility.
                c9_socks = {}
                c9_payloads = {
                    5353: b'NOT_MDNS_REPLY',
                    11211: b'NOT_MEMCACHED_UDP_REPLY',
                    27017: b'NOT_MONGO_UDP_REPLY',
                }
                c9_stop = threading.Event()
                t_c9_udp = None
                try:
                    for c9_port in (5353, 11211, 27017):
                        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        try:
                            s.bind(('127.0.0.1', c9_port))
                        except Exception:
                            s.close()
                            raise
                        s.setblocking(False)
                        c9_socks[c9_port] = s

                    sock_to_port = {sock: p_num for p_num, sock in c9_socks.items()}

                    def serve_c9_udp():
                        all_socks = list(c9_socks.values())
                        while not c9_stop.is_set():
                            try:
                                readable, _, _ = select.select(all_socks, [], [], 0.05)
                            except OSError:
                                return
                            for sock in readable:
                                try:
                                    _, peer = sock.recvfrom(1024)
                                except BlockingIOError:
                                    continue
                                except OSError:
                                    return
                                sock.sendto(c9_payloads[sock_to_port[sock]], peer)

                    t_c9_udp = threading.Thread(target=serve_c9_udp)
                    t_c9_udp.start()

                    c9_json_path = Path(temp_dir) / 'c9_unverified.json'
                    c9_csv_path = Path(temp_dir) / 'c9_unverified.csv'
                    c9_txt_path = Path(temp_dir) / 'c9_unverified.txt'
                    for fmt_path in (c9_json_path, c9_csv_path, c9_txt_path):
                        r_c9 = subprocess.run(
                            [binary, '--portscan', '127.0.0.1', '--udp',
                             '--ports', '5353,11211,27017', '--timeout', '500',
                             '--quiet', '--output', str(fmt_path)],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
                        )
                        assert r_c9.returncode == 0, (fmt_path, r_c9.returncode, r_c9.stderr)

                    c9_rep = json.loads(c9_json_path.read_text())
                    assert c9_rep['schema_version'] == '3.0', c9_rep['schema_version']
                    c9_by_port = {e['port']: e for e in c9_rep['ports']}
                    assert set(c9_by_port.keys()) == {5353, 11211, 27017}, c9_by_port
                    expected_port_keys = {
                        'port', 'protocol', 'service', 'banner', 'version', 'risk', 'latency_ms',
                        'tls', 'tls_version', 'tls_cn', 'tls_expired', 'vulns',
                        'tls_cipher', 'tls_issuer', 'tls_expiry', 'tls_sans', 'tls_self_signed',
                        'http', 'http_status_code', 'http_server', 'http_powered_by', 'http_title',
                        'http_redirect_location', 'http_hsts', 'http_csp', 'http_x_frame',
                        'http_interesting_paths',
                    }
                    for entry in c9_by_port.values():
                        assert set(entry.keys()) == expected_port_keys, set(entry.keys())
                        assert entry['protocol'] == 'udp', entry
                    assert c9_by_port[5353]['service'] == 'mDNS?' and c9_by_port[5353]['risk'] == 'LOW', c9_by_port[5353]
                    assert c9_by_port[5353]['vulns'] == [], c9_by_port[5353]
                    assert c9_by_port[11211]['service'] == 'Memcached?' and c9_by_port[11211]['risk'] == 'LOW', c9_by_port[11211]
                    assert c9_by_port[11211]['vulns'] == [
                        'N/A:MED:Port heuristic: UDP port 11211 responded (default Memcached; verify service)'
                    ], c9_by_port[11211]
                    assert c9_by_port[27017]['service'] == 'unknown' and c9_by_port[27017]['risk'] == 'LOW', c9_by_port[27017]
                    assert c9_by_port[27017]['vulns'] == [], c9_by_port[27017]

                    csv_rows = list(csv.DictReader(io.StringIO(c9_csv_path.read_text())))
                    csv_ports = {int(row['identifier']): row['value'] for row in csv_rows if row['record_type'] == 'port'}
                    assert csv_ports == {5353: 'mDNS?', 11211: 'Memcached?', 27017: 'unknown'}, csv_ports
                    c9_txt = c9_txt_path.read_text()
                    assert '5353/udp  mDNS?' in c9_txt and '11211/udp  Memcached?' in c9_txt and '27017/udp  unknown' in c9_txt, c9_txt

                    r_c9_console = subprocess.run(
                        [binary, '--portscan', '127.0.0.1', '--udp',
                         '--ports', '5353,27017', '--timeout', '500', '--no-color'],
                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
                    )
                    assert r_c9_console.returncode == 0, (r_c9_console.returncode, r_c9_console.stderr)
                    assert 'mDNS?' in r_c9_console.stdout and 'unknown' in r_c9_console.stdout, r_c9_console.stdout
                    assert 'SECURITY HINTS' in r_c9_console.stdout, r_c9_console.stdout
                    assert (
                        'No vulnerability hints matched by bounded probes (not proof of service safety).'
                        in r_c9_console.stdout
                    ), r_c9_console.stdout
                    assert 'No significant information disclosures' not in r_c9_console.stdout, r_c9_console.stdout

                    # Confirmed Memcached UDP protocol frame drops '?' and elevates risk to HIGH.
                    c9_payloads[11211] = b'\x00\x00\x00\x00\x00\x01\x00\x00VERSION 1.6.22\r\n'
                    r_c9_conf = subprocess.run(
                        [binary, '--portscan', '127.0.0.1', '--udp',
                         '--ports', '11211', '--timeout', '500', '--quiet', '--output', '-'],
                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
                    )
                    assert r_c9_conf.returncode == 0, (r_c9_conf.returncode, r_c9_conf.stderr)
                    c9_conf_rep = json.loads(r_c9_conf.stdout)
                    assert len(c9_conf_rep['ports']) == 1, c9_conf_rep['ports']
                    mc_entry = c9_conf_rep['ports'][0]
                    assert mc_entry['port'] == 11211 and mc_entry['protocol'] == 'udp', mc_entry
                    assert mc_entry['service'] == 'Memcached' and mc_entry['risk'] == 'HIGH', mc_entry
                    assert mc_entry['vulns'] == [
                        'N/A:HIGH:Memcached UDP protocol responded without authentication (DDoS amplification vector)'
                    ], mc_entry
                    print('loopback: C9 UDP assumed vs confirmed service/risk and schema 3.0 reports passed')
                finally:
                    c9_stop.set()
                    if t_c9_udp is not None:
                        t_c9_udp.join()
                    for sock in c9_socks.values():
                        sock.close()

                # C5: Real SIGINT mid-Phase 2 preserves confirmed HTTP enrichment (/, /.git/HEAD),
                # discards truncated /admin headers and unprobed paths/ports, and keeps JSON/CSV/TXT consistent.
                c5_http_sock = None
                c5_http_port = 0
                for cand_port in (8000, 8080, 8888, 3000, 9090):
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    try:
                        s.bind(('127.0.0.1', cand_port))
                        s.listen(16)
                        s.settimeout(0.1)
                        c5_http_sock = s
                        c5_http_port = cand_port
                        break
                    except OSError:
                        s.close()
                assert c5_http_sock is not None, 'C5: expected a free HTTP candidate port on 127.0.0.1'
                c5_second_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                c5_second_sock.bind(('127.0.0.1', 0))
                c5_second_sock.listen(16)
                c5_second_sock.settimeout(0.1)
                c5_second_port = c5_second_sock.getsockname()[1]

                c5_stop = threading.Event()
                c5_admin_hit = threading.Event()
                c5_lock = threading.Lock()
                c5_seen_paths = []
                c5_held_conns = []

                def serve_c5_http():
                    while not c5_stop.is_set():
                        try:
                            conn, _ = c5_http_sock.accept()
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        hold_conn = False
                        try:
                            conn.settimeout(0.5)
                            req = conn.recv(2048)
                            if not req:
                                continue
                            req_line = req.split(b'\r\n', 1)[0].decode('latin1', errors='replace')
                            parts = req_line.split(' ')
                            path = parts[1] if len(parts) >= 2 else ''
                            with c5_lock:
                                c5_seen_paths.append(path)
                            if path == '/':
                                body = b'<title>C5PartialTitle</title>'
                                resp = (
                                    b'HTTP/1.1 200 OK\r\n'
                                    b'Server: C5Apache/2.4.58\r\n'
                                    b'Content-Type: text/html\r\n'
                                    + f'Content-Length: {len(body)}\r\n\r\n'.encode()
                                    + body
                                )
                                conn.sendall(resp)
                            elif path == '/.git/HEAD':
                                body = b'ref: refs/heads/main\n'
                                resp = (
                                    b'HTTP/1.1 200 OK\r\n'
                                    b'Content-Type: text/plain\r\n'
                                    + f'Content-Length: {len(body)}\r\n\r\n'.encode()
                                    + body
                                )
                                conn.sendall(resp)
                            elif path == '/admin':
                                conn.sendall(b'HTTP/1.1 200 OK\r\nServer: Truncated/1.')
                                with c5_lock:
                                    c5_held_conns.append(conn)
                                hold_conn = True
                                c5_admin_hit.set()
                            else:
                                conn.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n')
                        except OSError:
                            pass
                        finally:
                            if not hold_conn:
                                try:
                                    conn.close()
                                except OSError:
                                    pass

                def serve_c5_second():
                    while not c5_stop.is_set():
                        try:
                            conn, _ = c5_second_sock.accept()
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        with c5_lock:
                            c5_held_conns.append(conn)

                t_c5_http = threading.Thread(target=serve_c5_http)
                t_c5_second = threading.Thread(target=serve_c5_second)
                t_c5_http.start()
                t_c5_second.start()
                try:
                    c5_json_path = Path(temp_dir) / 'c5_cancel.json'
                    c5_csv_path = Path(temp_dir) / 'c5_cancel.csv'
                    c5_txt_path = Path(temp_dir) / 'c5_cancel.txt'

                    for out_path in (c5_json_path, c5_csv_path, c5_txt_path):
                        c5_admin_hit.clear()
                        with c5_lock:
                            c5_seen_paths.clear()
                        proc_c5 = subprocess.Popen([
                            binary, '--portscan', '127.0.0.1',
                            '--ports', f'{c5_http_port},{c5_second_port}',
                            '--connect', '--threads', '1', '--timeout', '500',
                            '--banner-timeout', '10000', '--retries', '0',
                            '--no-tls', '--quiet', '--output', str(out_path),
                        ], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                        try:
                            assert c5_admin_hit.wait(timeout=5.0), f'C5: /admin was never requested for {out_path.name}'
                            time.sleep(0.03)
                            t_sig_c5 = time.monotonic()
                            proc_c5.send_signal(signal.SIGINT)
                            _, err_c5 = proc_c5.communicate(timeout=10)
                            elapsed_c5 = time.monotonic() - t_sig_c5
                            assert proc_c5.returncode == 130, (out_path.name, proc_c5.returncode, err_c5)
                            assert elapsed_c5 < 1.0, f'C5 SIGINT stalled for {elapsed_c5:.2f}s ({out_path.name})'
                        finally:
                            if proc_c5.poll() is None:
                                proc_c5.kill()
                                proc_c5.wait()
                        with c5_lock:
                            seen_snapshot = list(c5_seen_paths)
                        for forbidden_path in ('/.env', '/api/v1', '/swagger-ui.html'):
                            assert forbidden_path not in seen_snapshot, (out_path.name, seen_snapshot)

                    c5_rep = json.loads(c5_json_path.read_text())
                    assert c5_rep['schema_version'] == '3.0', c5_rep['schema_version']
                    assert c5_rep['status'] == 'cancelled', c5_rep['status']
                    c5_by_port = {e['port']: e for e in c5_rep['ports']}
                    assert set(c5_by_port.keys()) == {c5_http_port, c5_second_port}, c5_by_port
                    for entry in c5_by_port.values():
                        assert set(entry.keys()) == expected_port_keys, set(entry.keys())
                    c5_p1 = c5_by_port[c5_http_port]
                    assert c5_p1['http'] is True and c5_p1['http_status_code'] == 200, c5_p1
                    assert c5_p1['http_server'] == 'C5Apache/2.4.58', c5_p1
                    assert c5_p1['http_title'] == 'C5PartialTitle', c5_p1
                    assert c5_p1['banner'] == 'HTTP/200 C5Apache/2.4.58', c5_p1
                    assert c5_p1['version'] == 'C5Apache/2.4.58', c5_p1
                    assert any(p.startswith('/.git/HEAD') for p in c5_p1['http_interesting_paths']), c5_p1
                    assert not any(p.startswith('/admin') for p in c5_p1['http_interesting_paths']), c5_p1
                    assert 'Truncated/1.' not in json.dumps(c5_rep), c5_rep
                    c5_p2 = c5_by_port[c5_second_port]
                    assert c5_p2['service'] and c5_p2['risk'], c5_p2
                    assert c5_p2['banner'] == '' and c5_p2['http'] is False and c5_p2['http_status_code'] == 0, c5_p2

                    c5_csv_rows = list(csv.DictReader(io.StringIO(c5_csv_path.read_text())))
                    c5_csv_meta = json.loads(next(r['details'] for r in c5_csv_rows if r['record_type'] == 'metadata'))
                    assert c5_csv_meta['status'] == 'cancelled', c5_csv_meta
                    c5_csv_ports = {
                        int(r['identifier']): json.loads(r['details'])
                        for r in c5_csv_rows if r['record_type'] == 'port'
                    }
                    assert set(c5_csv_ports.keys()) == {c5_http_port, c5_second_port}, c5_csv_ports
                    assert c5_csv_ports[c5_http_port]['http'] is True, c5_csv_ports[c5_http_port]
                    assert c5_csv_ports[c5_http_port]['http_server'] == 'C5Apache/2.4.58', c5_csv_ports[c5_http_port]
                    assert c5_csv_ports[c5_http_port]['http_title'] == 'C5PartialTitle', c5_csv_ports[c5_http_port]
                    assert c5_csv_ports[c5_http_port]['banner'] == 'HTTP/200 C5Apache/2.4.58', c5_csv_ports[c5_http_port]
                    assert any(
                        p.startswith('/.git/HEAD') for p in c5_csv_ports[c5_http_port]['http_interesting_paths']
                    ), c5_csv_ports[c5_http_port]
                    assert c5_csv_ports[c5_second_port]['banner'] == '' and c5_csv_ports[c5_second_port]['http'] is False, (
                        c5_csv_ports[c5_second_port]
                    )

                    c5_txt = c5_txt_path.read_text()
                    assert 'Status: cancelled' in c5_txt, c5_txt
                    assert 'HTTP status: 200' in c5_txt and 'HTTP server: C5Apache/2.4.58' in c5_txt, c5_txt
                    assert 'HTTP title: C5PartialTitle' in c5_txt and '/.git/HEAD' in c5_txt, c5_txt
                    assert f'{c5_second_port}/tcp' in c5_txt and 'Truncated/1.' not in c5_txt, c5_txt
                    print('loopback: C5 SIGINT mid-Phase 2 partial HTTP preservation and JSON/CSV/TXT reports passed')
                finally:
                    c5_stop.set()
                    t_c5_http.join()
                    t_c5_second.join()
                    with c5_lock:
                        for conn in c5_held_conns:
                            try:
                                conn.close()
                            except OSError:
                                pass
                        c5_held_conns.clear()
                    c5_http_sock.close()
                    c5_second_sock.close()
            finally:
                v6_intel_stop.set()
                t_v6_intel.join()
                v6_intel_sock.close()
        finally:
            recon_stop.set()
            t_recon_tls.join()
            t_recon_http.join()
            recon_tls_sock.close()
            recon_http_sock.close()
finally:
    stop.set()
    listener.close()
    closed.close()
    worker.join()

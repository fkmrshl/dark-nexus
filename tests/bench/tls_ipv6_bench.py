#!/usr/bin/env python3
"""Isolated TLS / IPv6 vhost bench for the port scanner (DV-07, DV-16).

Runs entirely inside a private user+network+mount namespace (``unshare -rnm``):
no packet leaves the host and no root is required. Everything listens on
loopback or the RFC 3849 documentation address 2001:db8::10.

DV-07  TLS chains, X.509 parsing and latency:
  443   leaf + intermediate (chain A)               SNI-selected cert
  2053  leaf + cross-signed intermediate + extra cross root (unordered)
  2083  self-signed leaf
  2087  expired leaf (2020-2021)
  2096  leaf + 6 RSA-4096 intermediates (large Certificate message)
  4443  Ed25519 leaf, 300 DNS SANs, 253-char name, IP/email/URI SANs
  7443  TCP accept, TLS never answers (hung handshake)
  Each scenario runs with no delay and with netem 150 ms each way (300 ms RTT).

DV-16  IPv6 vhost on non-standard ports (2001:db8::10):
  8080  plain HTTP, answers "VhostOK-*" only for an exact Host authority
  8443  TLS + HTTP, checks SNI and Host authority

Usage: tests/bench/tls_ipv6_bench.py path/to/dark_nexus [--keep DIR]
Exit status 0 means every assertion passed.
"""
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

INNER = "DNX_BENCH_INNER"
V6 = "2001:db8::10"      # has a hosts-file name (forward + PTR): v6only.test
V6_BARE = "2001:db8::11"  # no name at all
FAILURES = []


def check(ok, label, detail=""):
    print(("  ok   " if ok else "  FAIL ") + label + ("" if ok else f"  -> {detail}"))
    if not ok:
        FAILURES.append(label)


def sh(*args, **kw):
    return subprocess.run(list(args), check=True, capture_output=True, text=True, **kw)


# --------------------------------------------------------------------- PKI
def openssl(*args):
    sh("openssl", *args)


def make_ca(d, name, subj, signer=None, key_alg=("ec", "ec_paramgen_curve:P-256"), days=3650):
    key, csr, pem = d / f"{name}.key", d / f"{name}.csr", d / f"{name}.pem"
    ext = d / f"{name}.ext"
    ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
                   "subjectKeyIdentifier=hash\n")
    openssl("genpkey", "-algorithm", key_alg[0], *(["-pkeyopt", key_alg[1]] if key_alg[1] else []),
            "-out", str(key))
    openssl("req", "-new", "-key", str(key), "-subj", subj, "-out", str(csr))
    ca_pem, ca_key = signer if signer else (pem, key)
    if signer is None:
        openssl("x509", "-req", "-in", str(csr), "-key", str(key), "-days", str(days),
                "-extfile", str(ext), "-out", str(pem))
    else:
        openssl("x509", "-req", "-in", str(csr), "-CA", str(ca_pem), "-CAkey", str(ca_key),
                "-CAcreateserial", "-days", str(days), "-extfile", str(ext), "-out", str(pem))
    return pem, key


def cross_sign(d, name, csr_of, signer):
    """Re-issue an existing CA key/subject under another signer."""
    pem = d / f"{name}.pem"
    openssl("x509", "-req", "-in", str(d / f"{csr_of}.csr"), "-CA", str(signer[0]),
            "-CAkey", str(signer[1]), "-CAcreateserial", "-days", "1825",
            "-extfile", str(d / f"{csr_of}.ext"), "-out", str(pem))
    return pem


def make_leaf(d, name, cn, sans, signer=None, key_alg=("ec", "ec_paramgen_curve:P-256"),
              validity=("-days", "825")):
    key, csr, pem, ext = (d / f"{name}.key", d / f"{name}.csr", d / f"{name}.pem",
                          d / f"{name}.ext")
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                   "extendedKeyUsage=serverAuth\nsubjectAltName=" + ",".join(sans) + "\n")
    openssl("genpkey", "-algorithm", key_alg[0], *(["-pkeyopt", key_alg[1]] if key_alg[1] else []),
            "-out", str(key))
    openssl("req", "-new", "-key", str(key), "-subj", f"/CN={cn}", "-out", str(csr))
    if signer is None:
        openssl("x509", "-req", "-in", str(csr), "-key", str(key), *validity,
                "-extfile", str(ext), "-out", str(pem))
    else:
        openssl("x509", "-req", "-in", str(csr), "-CA", str(signer[0]), "-CAkey", str(signer[1]),
                "-CAcreateserial", *validity, "-extfile", str(ext), "-out", str(pem))
    return pem, key


def cat(d, name, *parts):
    out = d / name
    out.write_text("".join(Path(p).read_text() for p in parts))
    return out


def build_pki(d):
    root_a = make_ca(d, "rootA", "/CN=Bench Root A")
    root_b = make_ca(d, "rootB", "/CN=Bench Root B")
    inter_a = make_ca(d, "inter", "/CN=Bench Intermediate", signer=root_a, days=1825)
    inter_b = cross_sign(d, "inter_byB", "inter", root_b)
    root_a_by_b = cross_sign(d, "rootA_byB", "rootA", root_b)

    std_sans = ["DNS:bench.test", "DNS:www.bench.test", "DNS:*.api.bench.test"]
    leaf = make_leaf(d, "leaf", "bench.test", std_sans, signer=inter_a)
    decoy = make_leaf(d, "decoy", "default.invalid", ["DNS:default.invalid"])
    selfs = make_leaf(d, "self", "self.bench.test", ["DNS:self.bench.test"])
    expired = make_leaf(d, "expired", "expired.bench.test", ["DNS:expired.bench.test"],
                        signer=inter_a,
                        validity=("-not_before", "20200101000000Z", "-not_after", "20210101000000Z"))

    # Long chain: six RSA-4096 intermediates.
    signer, chain_parts = root_a, []
    for i in range(6):
        signer = make_ca(d, f"deep{i}", f"/CN=Bench Deep Intermediate {i}", signer=signer,
                         key_alg=("RSA", "rsa_keygen_bits:4096"), days=1825)
        chain_parts.insert(0, signer[0])
    deep_leaf = make_leaf(d, "deepleaf", "deep.bench.test", ["DNS:deep.bench.test"], signer=signer)

    long_label = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 57]) + ".test"  # 253 chars
    many = [f"DNS:host{i:03d}.corp.bench.test" for i in range(300)]
    big_sans = (many + [f"DNS:{long_label}", "DNS:xn--bcher-kva.bench.test",
                        "IP:127.0.0.1", "IP:2001:db8::10", "email:ops@bench.test",
                        "URI:https://bench.test/"])
    big_leaf = make_leaf(d, "bigleaf", "big.bench.test", big_sans, signer=inter_a,
                         key_alg=("ED25519", None))

    v6_leaf = make_leaf(d, "v6leaf", "v6only.test", ["DNS:v6only.test", "IP:2001:db8::10"],
                        signer=inter_a)
    return {
        "leaf": leaf, "decoy": decoy, "self": selfs, "expired": expired,
        "deep_leaf": deep_leaf, "big_leaf": big_leaf, "v6_leaf": v6_leaf,
        "chain_a": cat(d, "chain_a.pem", inter_a[0]),
        "chain_cross": cat(d, "chain_cross.pem", inter_b, root_a_by_b, inter_a[0]),
        "chain_deep": cat(d, "chain_deep.pem", *chain_parts),
        "long_label": long_label,
    }


# ----------------------------------------------------------------- servers
def s_server(port, cert, key, chain=None, sni=None, host="127.0.0.1"):
    """openssl s_server; with sni=(name, cert, key) the SNI match gets cert2."""
    args = ["openssl", "s_server", "-quiet", "-www", "-accept", f"{host}:{port}" if ":" not in host
            else f"[{host}]:{port}", "-cert", str(cert), "-key", str(key)]
    if chain:
        args += ["-cert_chain", str(chain)]
    if sni:
        args += ["-servername", sni[0], "-cert2", str(sni[1]), "-key2", str(sni[2])]
    return subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def hung_listener(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    held = []

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
                held.append(conn)  # never answer
            except OSError:
                return
    threading.Thread(target=loop, daemon=True).start()
    return srv


def vhost_reply(host_header, accepted):
    tag = accepted.get(host_header)
    if tag:
        return (f"HTTP/1.1 200 OK\r\nServer: VhostOK-{tag}\r\nContent-Length: 2\r\n"
                f"Connection: close\r\n\r\nok").encode()
    return (b"HTTP/1.1 421 Misdirected Request\r\nServer: VhostReject\r\n"
            b"Content-Length: 0\r\nConnection: close\r\n\r\n")


def vhost_names(port):
    return {f"v6only.test:{port}": "name", f"[{V6}]:{port}": "literal",
            f"[{V6_BARE}]:{port}": "bare"}


def read_host(conn):
    data = b""
    conn.settimeout(3)
    while b"\r\n\r\n" not in data and len(data) < 16384:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    for line in data.split(b"\r\n")[1:]:
        if line.lower().startswith(b"host:"):
            return line[5:].strip().decode("latin-1")
    return ""


def v6_http_server(port, seen):
    srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("::", port))
    srv.listen(32)
    accepted = vhost_names(port)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                h = read_host(conn)
                seen.append(("http", h))
                conn.sendall(vhost_reply(h, accepted))
            except OSError:
                pass
            finally:
                conn.close()
    threading.Thread(target=loop, daemon=True).start()
    return srv


def v6_tls_server(port, cert, key, chain, seen):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cat(Path(cert).parent, "v6_fullchain.pem", cert, chain)), str(key))
    sni_box = {}

    def on_sni(sslsock, name, _ctx):
        sni_box[id(sslsock)] = name
    ctx.sni_callback = on_sni
    srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("::", port))
    srv.listen(32)
    accepted = vhost_names(port)

    def handle(raw):
        try:
            with ctx.wrap_socket(raw, server_side=True) as conn:
                sni = sni_box.pop(id(conn), None)
                h = read_host(conn)
                seen.append(("tls", sni, h))
                conn.sendall(vhost_reply(h, accepted))
        except (OSError, ssl.SSLError):
            pass

    def loop():
        while True:
            try:
                raw, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(raw,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv


# -------------------------------------------------------------------- scan
def scan(binary, target, ports, timeout=180, extra=()):
    # Run the scanner as the invoking (unprivileged) user, like a normal CLI
    # run: a nested user namespace maps that uid onto our namespace root.
    uid = os.environ.get("DNX_BENCH_UID", "1000")
    gid = os.environ.get("DNX_BENCH_GID", "1000")
    as_user = ["unshare", "-U", f"--map-user={uid}", f"--map-group={gid}", "--"]
    t0 = time.monotonic()
    r = subprocess.run([*as_user, binary, "--portscan", target, "--ports", ports, "--no-color",
                        "--output", "-", "--format", "json", *extra],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    elapsed = time.monotonic() - t0
    try:
        rep = json.loads(r.stdout)
    except json.JSONDecodeError:
        rep = {}
    by_port = {p["port"]: p for p in rep.get("ports", []) if p.get("protocol") == "tcp"}
    return r, rep, by_port, elapsed


def dv07(binary, pki, label):
    print(f"[DV-07] {label}")
    r, rep, ports, elapsed = scan(binary, "bench.test", "443,2053,2083,2087,2096,4443,7443")
    check(r.returncode == 0, f"{label}: scanner exit 0", (r.returncode, r.stderr[-400:]))
    check("Sanitizer" not in r.stderr and "runtime error" not in r.stderr,
          f"{label}: no sanitizer diagnostics", r.stderr[-800:])
    check(rep.get("status") == "complete", f"{label}: report status complete", rep.get("status"))
    check(elapsed < 120, f"{label}: scan finished in bounded time ({elapsed:.1f}s)")

    p = ports.get(443, {})
    check(p.get("tls") is True and p.get("tls_cn") == "bench.test",
          f"{label}: 443 SNI selects bench.test cert (not decoy)", p.get("tls_cn"))
    check(p.get("tls_issuer", "").find("Bench Intermediate") >= 0,
          f"{label}: 443 issuer is the intermediate", p.get("tls_issuer"))
    check(p.get("tls_self_signed") is False and p.get("tls_expired") is False,
          f"{label}: 443 not self-signed, not expired", p)
    check({"bench.test", "www.bench.test", "*.api.bench.test"} <= set(p.get("tls_sans", [])),
          f"{label}: 443 SANs parsed", p.get("tls_sans"))

    p = ports.get(2053, {})
    check(p.get("tls_cn") == "bench.test" and p.get("tls_self_signed") is False,
          f"{label}: 2053 cross-signed unordered chain parsed", p)

    p = ports.get(2083, {})
    check(p.get("tls_cn") == "self.bench.test" and p.get("tls_self_signed") is True,
          f"{label}: 2083 self-signed detected", p)

    p = ports.get(2087, {})
    check(p.get("tls_cn") == "expired.bench.test" and p.get("tls_expired") is True,
          f"{label}: 2087 expired detected", p)

    p = ports.get(2096, {})
    check(p.get("tls_cn") == "deep.bench.test" and
          "Deep Intermediate 5" in p.get("tls_issuer", ""),
          f"{label}: 2096 6-deep RSA-4096 chain handshake", p.get("tls_issuer"))

    p = ports.get(4443, {})
    sans = p.get("tls_sans", [])
    check(p.get("tls_cn") == "big.bench.test", f"{label}: 4443 Ed25519 leaf handshake", p.get("tls_cn"))
    check(len(sans) == 128, f"{label}: 4443 SANs capped at 128", len(sans))
    check(all(s.startswith("host") or s.endswith(".test") for s in sans) and
          not any("@" in s or "://" in s or s == "127.0.0.1" for s in sans),
          f"{label}: 4443 only DNS SANs reported", sans[-3:])

    p = ports.get(7443)
    check(p is not None and not p.get("tls"),
          f"{label}: 7443 hung TLS handshake reported without TLS data", p)
    return elapsed


def set_delay(ms):
    subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)
    if ms:
        sh("tc", "qdisc", "add", "dev", "lo", "root", "netem", "delay", f"{ms}ms")


def inner(binary, keep):
    sh("ip", "link", "set", "lo", "up")
    sh("ip", "-6", "addr", "add", f"{V6}/128", "dev", "lo", "nodad")
    sh("ip", "-6", "addr", "add", f"{V6_BARE}/128", "dev", "lo", "nodad")
    work = Path(keep) if keep else Path(tempfile.mkdtemp(prefix="dnx-bench-"))
    work.mkdir(parents=True, exist_ok=True)
    hosts = work / "hosts"
    hosts.write_text(f"127.0.0.1 localhost bench.test\n::1 localhost\n{V6} v6only.test\n")
    nss = work / "nsswitch.conf"
    nss.write_text("hosts: files\n")
    sh("mount", "--bind", str(hosts), "/etc/hosts")
    sh("mount", "--bind", str(nss), "/etc/nsswitch.conf")

    print("generating PKI ...")
    pki = build_pki(work)
    procs = [
        s_server(443, pki["decoy"][0], pki["decoy"][1], pki["chain_a"],
                 sni=("bench.test", pki["leaf"][0], pki["leaf"][1])),
        s_server(2053, pki["leaf"][0], pki["leaf"][1], pki["chain_cross"]),
        s_server(2083, pki["self"][0], pki["self"][1]),
        s_server(2087, pki["expired"][0], pki["expired"][1], pki["chain_a"]),
        s_server(2096, pki["deep_leaf"][0], pki["deep_leaf"][1], pki["chain_deep"]),
        s_server(4443, pki["big_leaf"][0], pki["big_leaf"][1], pki["chain_a"]),
    ]
    listeners = [hung_listener(7443)]
    seen = []
    listeners.append(v6_http_server(8080, seen))
    listeners.append(v6_tls_server(8443, pki["v6_leaf"][0], pki["v6_leaf"][1], pki["chain_a"], seen))
    time.sleep(1.0)
    try:
        set_delay(0)
        dv07(binary, pki, "no delay")
        set_delay(150)
        dv07(binary, pki, "RTT 300 ms")
        set_delay(0)

        print("[DV-16] IPv6 vhost on non-standard ports")
        # (target, expected resolved IP, expected vhost tag, expected SNI)
        cases = (
            ("v6only.test", V6, "name", "v6only.test"),
            # IP literal with a PTR name: the scanner deliberately prefers the
            # non-generic PTR name for SNI and Host (port_resolve_sni_host).
            (V6, V6, "name", "v6only.test"),
            (V6_BARE, V6_BARE, "bare", None),
        )
        for target, want_ip, tag, want_sni in cases:
            seen.clear()
            r, rep, ports, _ = scan(binary, target, "8080,8443")
            check(r.returncode == 0 and rep.get("status") == "complete",
                  f"{target}: scan complete", (r.returncode, r.stderr[-300:]))
            check(rep.get("resolved_ip") == want_ip, f"{target}: resolved to {want_ip}",
                  rep.get("resolved_ip"))
            check(ports.get(8080, {}).get("version") == f"VhostOK-{tag}",
                  f"{target}: HTTP Host authority accepted by strict vhost ({tag})",
                  (ports.get(8080, {}).get("version"), [x for x in seen if x[0] == "http"]))
            p = ports.get(8443, {})
            check(p.get("tls") is True and p.get("version") == f"VhostOK-{tag}",
                  f"{target}: HTTPS Host authority accepted by strict vhost ({tag})",
                  (p.get("version"), [x for x in seen if x[0] == "tls"]))
            snis = {x[1] for x in seen if x[0] == "tls"}
            check(snis == {want_sni}, f"{target}: SNI is {want_sni!r} (DNS-only)", snis)
            hosts = [x[-1] for x in seen if x[-1]]
            check(hosts and all(h.rsplit(":", 1)[-1] in ("8080", "8443") for h in hosts),
                  f"{target}: every Host header keeps the non-default port (RFC 9110 7.2)", hosts)
    finally:
        set_delay(0)
        for p in procs:
            p.terminate()
        for s in listeners:
            s.close()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        if not keep:
            shutil.rmtree(work, ignore_errors=True)
    print(f"\n{len(FAILURES)} failure(s)")
    return 1 if FAILURES else 0


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    binary = str(Path(sys.argv[1]).resolve())
    keep = sys.argv[3] if len(sys.argv) > 3 and sys.argv[2] == "--keep" else None
    if os.environ.get(INNER) != "1":
        for tool in ("unshare", "ip", "tc", "openssl"):
            if shutil.which(tool) is None:
                print(f"missing tool: {tool}")
                return 2
        env = dict(os.environ, **{INNER: "1", "DNX_BENCH_UID": str(os.getuid()),
                                  "DNX_BENCH_GID": str(os.getgid())})
        return subprocess.run(["unshare", "-rnm", sys.executable, __file__, *sys.argv[1:]],
                              env=env).returncode
    return inner(binary, keep)


if __name__ == "__main__":
    sys.exit(main())

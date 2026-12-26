#!/usr/bin/env python3
"""Traceroute lab: runs dark-nexus against a small routed network built from
network namespaces, without root and without touching the host network.

    h (192.0.2.1) - r1 - r2 - r3 - t (203.0.113.10)        RFC 5737 only
                      \\- r2b -/                            (ECMP scenarios)

The v6-* scenarios add 2001:db8::/32 (RFC 3849) addresses to the same links.

The script re-executes itself inside `unshare -U -n -m -p --keep-caps` (a new
user, network, mount and PID namespace, mapped to the caller's own uid; every
process of a scenario dies with it), so CAP_NET_RAW and
CAP_NET_ADMIN exist only there. Each scenario gets a fresh set of namespaces.
Exit status: 0 all passed, 1 a scenario failed, 77 the lab cannot run here
(no user namespaces, missing ip/tc/nft/unshare), as CTest's SKIP_RETURN_CODE.

Usage: trace_lab.py BINARY [--only NAME[,NAME...]] [--list] [--report-only]
  --report-only  run everything and print results, exit 0 (baseline runs
                 against an older binary)
"""

import json
import os
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import time

SKIP = 77
TARGET = "203.0.113.10"
HOST = "192.0.2.1"
R1, R2, R3 = "192.0.2.2", "192.0.2.6", "192.0.2.10"
TARGET6 = "2001:db8:ffff::10"
V6_R1, V6_R2, V6_R3 = "2001:db8:0:1::2", "2001:db8:0:2::2", "2001:db8:0:3::2"
V6_R2B = "2001:db8:0:5::2"
FAST = ["--no-rdns", "--no-asn", "--timeout", "1000"]


def proto_args(protocol, port="80"):
    if protocol == "icmp":
        return []
    return ["--protocol", protocol, "--destination-port", port]


class LabError(Exception):
    pass


class Failure(Exception):
    pass


class ScenarioSkip(Exception):
    """The kernel lacks a feature one scenario needs; the others still run."""


def sh(*args, check=True, timeout=20, netns=None, **kw):
    cmd = list(args)
    if netns:
        cmd = ["ip", "netns", "exec", netns] + cmd
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
    if check and proc.returncode != 0:
        raise LabError("%s -> %d: %s" % (" ".join(cmd), proc.returncode, proc.stderr.strip()[:300]))
    return proc


# ---------------------------------------------------------------- topology

def allow_ping():
    sh("sysctl", "-qw", "net.ipv4.ping_group_range=%d %d" % (os.getgid(), os.getgid()))


def build_topology(ecmp=False, delay_ms=2):
    """Fresh namespaces r1, r2, r3, t (and r2b) with veth links and routes."""
    names = ["r1", "r2", "r3", "t"] + (["r2b"] if ecmp else [])
    sh("ip", "link", "set", "lo", "up")
    # Ping sockets for the unprivileged mode: our group is the only one mapped here.
    allow_ping()
    for key in ("all", "default"):
        sh("sysctl", "-qw", "net.ipv4.conf.%s.rp_filter=0" % key)
    for n in names:
        sh("ip", "netns", "add", n)
        sh("ip", "-n", n, "link", "set", "lo", "up")
        for key in ("all", "default"):
            sh("sysctl", "-qw", "net.ipv4.conf.%s.rp_filter=0" % key, netns=n)

    def link(a_ns, a_if, a_ip, b_ns, b_if, b_ip):
        a_part = ["netns", a_ns] if a_ns else []
        sh("ip", "link", "add", a_if, *a_part, "type", "veth", "peer", "name", b_if, "netns", b_ns)
        if a_ns:
            sh("ip", "-n", a_ns, "addr", "add", a_ip, "dev", a_if)
            sh("ip", "-n", a_ns, "link", "set", a_if, "up")
        else:
            sh("ip", "addr", "add", a_ip, "dev", a_if)
            sh("ip", "link", "set", a_if, "up")
        sh("ip", "-n", b_ns, "addr", "add", b_ip, "dev", b_if)
        sh("ip", "-n", b_ns, "link", "set", b_if, "up")
        for ns, ifname in ((a_ns, a_if), (b_ns, b_if)):
            if ns:
                sh("sysctl", "-qw", "net.ipv4.conf.%s.rp_filter=0" % ifname, netns=ns)

    link(None, "h0", "192.0.2.1/30", "r1", "a0", "192.0.2.2/30")
    link("r1", "b0", "192.0.2.5/30", "r2", "a0", "192.0.2.6/30")
    link("r2", "b0", "192.0.2.9/30", "r3", "a0", "192.0.2.10/30")
    link("r3", "b0", "192.0.2.13/30", "t", "a0", "192.0.2.14/30")
    sh("ip", "-n", "t", "addr", "add", TARGET + "/32", "dev", "lo")

    sh("ip", "route", "add", "default", "via", "192.0.2.2")
    for args in (("r1", "203.0.113.0/24", "192.0.2.6"), ("r1", "192.0.2.8/29", "192.0.2.6"),
                 ("r2", "203.0.113.0/24", "192.0.2.10"), ("r2", "192.0.2.0/30", "192.0.2.5"),
                 ("r2", "192.0.2.12/30", "192.0.2.10"), ("r3", "203.0.113.0/24", "192.0.2.14"),
                 ("r3", "192.0.2.0/29", "192.0.2.9")):
        sh("ip", "-n", args[0], "route", "add", args[1], "via", args[2])
    sh("ip", "-n", "t", "route", "add", "default", "via", "192.0.2.13")
    for n in ("r1", "r2", "r3") + (("r2b",) if ecmp else ()):
        sh("sysctl", "-qw", "net.ipv4.ip_forward=1", netns=n)
    for n in ("r1", "r2", "r3"):
        sh("tc", "-n", n, "qdisc", "add", "dev", "b0", "root", "netem", "delay", "%dms" % delay_ms)

    if ecmp:
        link("r1", "c0", "192.0.2.17/30", "r2b", "a0", "192.0.2.18/30")
        link("r2b", "b0", "192.0.2.21/30", "r3", "c0", "192.0.2.22/30")
        sh("ip", "-n", "r2b", "route", "add", "203.0.113.0/24", "via", "192.0.2.22")
        sh("ip", "-n", "r2b", "route", "add", "192.0.2.0/30", "via", "192.0.2.17")
        sh("sysctl", "-qw", "net.ipv4.fib_multipath_hash_policy=1", netns="r1")
        # r3 routes its errors back via r2 either way; answer from the inbound
        # interface so the path a probe took is visible at hop 3 as well.
        sh("sysctl", "-qw", "net.ipv4.icmp_errors_use_inbound_ifaddr=1", netns="r3")
        sh("ip", "-n", "r1", "route", "replace", "203.0.113.0/24",
           "nexthop", "via", "192.0.2.6", "nexthop", "via", "192.0.2.18")
        sh("tc", "-n", "r1", "qdisc", "add", "dev", "c0", "root", "netem", "delay", "40ms")


def build_topology6(ecmp=False, delay_ms=2):
    """build_topology() plus IPv6 on every link: 2001:db8:0:N::1 - ::2."""
    build_topology(ecmp=ecmp, delay_ms=delay_ms)
    routers = ("r1", "r2", "r3") + (("r2b",) if ecmp else ())
    for ns in (None, "t") + routers:
        for key in ("all", "default"):
            # The host may disable IPv6 for new namespaces.
            sh("sysctl", "-qw", "net.ipv6.conf.%s.disable_ipv6=0" % key, netns=ns)
        if ns in routers:
            sh("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1", netns=ns)

    def ip6(ns, *args):
        sh("ip", "-6", *(["-n", ns] if ns else []), *args)

    links = [(1, None, "h0", "r1", "a0"), (2, "r1", "b0", "r2", "a0"), (3, "r2", "b0", "r3", "a0"),
             (4, "r3", "b0", "t", "a0")]
    if ecmp:
        links += [(5, "r1", "c0", "r2b", "a0"), (6, "r2b", "b0", "r3", "c0")]
    for net, a_ns, a_if, b_ns, b_if in links:
        ip6(a_ns, "addr", "add", "2001:db8:0:%d::1/64" % net, "dev", a_if, "nodad")
        ip6(b_ns, "addr", "add", "2001:db8:0:%d::2/64" % net, "dev", b_if, "nodad")
    ip6("t", "addr", "add", TARGET6 + "/128", "dev", "lo", "nodad")
    ip6(None, "route", "add", "default", "via", V6_R1)
    ip6("t", "route", "add", "default", "via", "2001:db8:0:4::1")
    ip6("r2", "route", "add", "2001:db8:ffff::/48", "via", V6_R3)
    ip6("r3", "route", "add", "2001:db8:ffff::/48", "via", "2001:db8:0:4::2")
    ip6("r2", "route", "add", "2001:db8:0:1::/64", "via", "2001:db8:0:2::1")
    ip6("r3", "route", "add", "2001:db8:0:1::/64", "via", "2001:db8:0:3::1")
    if ecmp:
        ip6("r2b", "route", "add", "2001:db8:ffff::/48", "via", "2001:db8:0:6::2")
        ip6("r2b", "route", "add", "2001:db8:0:1::/64", "via", "2001:db8:0:5::1")
        ip6("r1", "route", "add", "2001:db8:ffff::/48", "nexthop", "via", V6_R2, "nexthop", "via", V6_R2B)
    else:
        ip6("r1", "route", "add", "2001:db8:ffff::/48", "via", V6_R2)
    # Until duplicate address detection confirms its link-local address, a router
    # sends no neighbor solicitations and holds forwarded packets for seconds.
    deadline = time.monotonic() + 10.0
    while any(sh("ip", "-6", *(["-n", ns] if ns else []), "addr", "show", "tentative").stdout.strip()
              for ns in (None, "t") + routers):
        if time.monotonic() > deadline:
            raise LabError("IPv6 addresses stay tentative")
        time.sleep(0.1)


def install_resolver(text):
    """Points the system resolver at `text`, in this mount namespace only."""
    target = os.path.realpath("/etc/resolv.conf")
    if os.path.islink("/etc/resolv.conf") and target.startswith("/run/"):
        # systemd-resolved, resolvconf, NetworkManager: the link leads into
        # /run, which is our private tmpfs now.
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="ascii") as fh:
            fh.write(text)
        return
    with open("/run/resolv.conf", "w", encoding="ascii") as fh:
        fh.write(text)
    sh("mount", "--bind", "/run/resolv.conf", "/etc/resolv.conf")


def nft(ns, chain_hook, rule):
    sh("nft", "add", "table", "inet", "lab", netns=ns, check=False)
    sh("nft", "add", "chain", "inet", "lab", chain_hook,
       "{ type filter hook %s priority 0; }" % chain_hook, netns=ns, check=False)
    sh("nft", "add", "rule", "inet", "lab", chain_hook, *rule.split(), netns=ns)


# ---------------------------------------------------------------- running

class Run:
    def __init__(self, args, proc, elapsed, report):
        self.args = args
        self.stdout = proc.stdout
        self.returncode = proc.returncode
        self.elapsed = elapsed
        self.report = report
        self.hops = report.get("trace", []) if report else []
        self.info = (report or {}).get("trace_info") or {}

    def describe(self):
        rows = ["%d:%s/%s%s" % (h.get("ttl", 0), h.get("addr") or "*", h.get("loss_pct", 0),
                                (" " + h["annotation"]) if h.get("annotation") else "") for h in self.hops]
        return "stop=%s rows=[%s] %.1fs" % (self.info.get("stop_reason"), ", ".join(rows), self.elapsed)


class Lab:
    def __init__(self, binary, workdir):
        self.binary = binary
        self.workdir = workdir
        self.count = 0

    def trace(self, *args, timeout=60, expect_code=0, target=TARGET, files=None, wrap=()):
        self.count += 1
        out = os.path.join(self.workdir, "run%d.json" % self.count)
        cmd = [self.binary, "--no-color", "--traceroute", target] + list(args) + ["--output", out]
        start = time.monotonic()
        limit = ["prlimit", "--nofile=%d" % files] if files else []
        proc = subprocess.run(list(wrap) + limit + cmd, capture_output=True, text=True, timeout=timeout)
        elapsed = time.monotonic() - start
        report = None
        if os.path.exists(out):
            with open(out, encoding="utf-8") as fh:
                report = json.load(fh)
        run = Run(cmd, proc, elapsed, report)
        if report is None:
            raise Failure("no JSON report (exit %d): %s" % (proc.returncode, proc.stdout[-500:]))
        # A sanitizer report at exit (ASan/LSan builds) changes only the exit code.
        if proc.returncode != expect_code:
            raise Failure("exit %d, expected %d: %s" % (proc.returncode, expect_code,
                                                         (proc.stdout + proc.stderr)[-800:]))
        return run


def expect(cond, run, what):
    if not cond:
        raise Failure("%s; %s" % (what, run.describe() if isinstance(run, Run) else run))


def analysis(run):
    return run.info.get("analysis") or {}


def expect_verdict(run, verdict, summary_part=None):
    a = analysis(run)
    expect(a.get("verdict") == verdict, run, "verdict %r, expected %r (%s)" % (a.get("verdict"), verdict,
                                                                            a.get("summary")))
    if summary_part:
        expect(summary_part in a.get("summary", ""), run, "summary %r lacks %r" % (a.get("summary"), summary_part))
    expect("Analysis: " in run.stdout, run, "no Analysis block on the terminal")


def findings(run, kind):
    return [f for f in analysis(run).get("findings", []) if f.get("kind") == kind]


def path_mtu(run):
    return run.info.get("path_mtu") or {}


def expect_path_mtu(run, status, mtu):
    p = path_mtu(run)
    expect(p.get("status") == status and p.get("mtu") == mtu, run, "path MTU %s, expected %s %d" % (p, status, mtu))


def expect_clean(run, protocol_rows=4, addrs=(R1, R2, R3, TARGET), quotes_intact=True):
    expect(run.info.get("stop_reason") == "destination", run, "expected destination")
    if quotes_intact:
        changed = [(h["ttl"], r.get("quote_changes")) for h in run.hops for r in h.get("responders", [])
                   if r.get("quote_changes") or r.get("quoted_ttl", -1) > 1]
        expect(not changed, run, "quotes changed on a clean path: %s" % changed)
        expect(not findings(run, "middlebox") and not findings(run, "tunnel"), run, "no middlebox findings")
    expect(len(run.hops) == protocol_rows, run, "expected %d rows" % protocol_rows)
    for hop, addr in zip(run.hops, addrs):
        expect(hop.get("addr") == addr, run, "hop %d address" % hop.get("ttl", 0))
        expect(hop.get("loss_pct") == 0, run, "hop %d loss" % hop.get("ttl", 0))
        expect(hop.get("sent") == hop.get("received"), run, "hop %d sent/received" % hop.get("ttl", 0))
    expect(run.hops[-1].get("reached") is True, run, "last row reached")


# ---------------------------------------------------------------- scenarios

def sc_base(lab, protocol):
    build_topology()
    extra = {"icmp": [], "udp": ["--protocol", "udp"], "tcp": ["--protocol", "tcp", "--destination-port", "80"]}
    run = lab.trace(*FAST, "--max-hops", "10", *extra[protocol])
    expect_clean(run)
    kind = {"icmp": "echo-reply", "udp": "port-unreachable", "tcp": "tcp-rst"}[protocol]
    expect(run.hops[-1]["responders"][0].get("reply") == kind, run, "reply kind " + kind)
    expect_verdict(run, "clean", "Destination reached at hop 4")
    expect(not analysis(run).get("findings"), run, "a clean lab path has no findings")
    if protocol == "tcp":
        expect("TCP port 80 is closed" in analysis(run)["summary"], run, "port state in the summary")
    expect(run.elapsed < 4.0, run, "a 3-probe trace takes about 2 s")
    expect_path_mtu(run, "ok", 1500)
    expect(path_mtu(run).get("probes") == 1, run, "one large probe is enough on a clean path")
    expect("Path MTU 1500 (the interface MTU)" in run.stdout, run, "path MTU on the terminal")


def sc_back_to_back(lab, protocol):
    """The old engine showed 60-80% false loss here (Linux ICMP rate limits:
    burst 6, then one error per second per destination host)."""
    build_topology()
    for _ in range(3):
        run = lab.trace(*FAST, "--max-hops", "10", *proto_args(protocol))
        expect_clean(run)


def sc_many_probes(lab):
    build_topology()
    run = lab.trace(*FAST, "--max-hops", "10", "--probes", "10")
    expect_clean(run)


def sc_slow_target(lab):
    """100 ms to the target, three UDP runs back to back (design review C5)."""
    build_topology()
    sh("tc", "-n", "r3", "qdisc", "change", "dev", "b0", "root", "netem", "delay", "100ms")
    for _ in range(3):
        run = lab.trace(*FAST, "--max-hops", "10", "--protocol", "udp")
        expect_clean(run)


def sc_reject(lab, protocol):
    build_topology()
    nft("r2", "forward", "ip daddr %s reject with icmp type admin-prohibited" % TARGET)
    extra = {"icmp": [], "udp": ["--protocol", "udp"], "tcp": ["--protocol", "tcp", "--destination-port", "443"]}
    run = lab.trace(*FAST, "--max-hops", "12", *extra[protocol])
    expect(run.info.get("stop_reason") == "unreachable", run, "expected unreachable")
    expect(len(run.hops) == 3 and run.hops[2].get("annotation") == "!X", run, "!X at hop 3")
    expect(run.hops[2].get("addr") == R2 and run.hops[2].get("reached") is False, run, "reject from r2")
    expect_verdict(run, "filtered", "administratively prohibited (!X)")


def sc_firewall_port_unreachable(lab):
    """nft's default reject is port unreachable: a filter in ICMP/TCP mode,
    the normal end of a UDP trace (design review C6)."""
    build_topology()
    nft("r2", "forward", "ip daddr %s reject" % TARGET)
    for protocol, extra in (("icmp", []), ("tcp", ["--protocol", "tcp", "--destination-port", "443"])):
        run = lab.trace(*FAST, "--max-hops", "12", *extra)
        expect(run.info.get("stop_reason") == "unreachable", run, protocol + ": expected unreachable")
        expect(run.hops[-1].get("annotation") == "!3" and run.hops[-1].get("reached") is False, run,
               protocol + ": !3 at the filter")
        expect_verdict(run, "filtered", "port unreachable (!3)")


def sc_net_unreachable(lab, protocol):
    build_topology()
    sh("ip", "-n", "r3", "route", "del", "203.0.113.0/24")
    extra = {"icmp": [], "udp": ["--protocol", "udp"]}[protocol]
    run = lab.trace(*FAST, "--max-hops", "12", *extra)
    expect(run.info.get("stop_reason") == "unreachable", run, "expected unreachable")
    expect(len(run.hops) == 3 and run.hops[2].get("annotation") == "!N", run, "!N at hop 3")
    expect_verdict(run, "unreachable", "(!N)")


def sc_silent_target(lab):
    build_topology()
    nft("t", "input", "ip protocol udp drop")
    run = lab.trace(*FAST, "--protocol", "udp")
    expect(run.info.get("stop_reason") == "gap_limit", run, "expected gap_limit")
    expect(len(run.hops) == 8, run, "3 routers + 5 silent rows")
    expect(all(h.get("received") == 0 and h.get("sent") == 3 for h in run.hops[3:]), run,
           "silent rows get all probes")
    expect(run.elapsed < 9.0, run, "gap ends the trace in time")
    expect_verdict(run, "filtered", "Probes pass hop 3, then nothing answers for 5 hops")
    expect(not findings(run, "silent_hop"), run, "the silent tail is not a silent router")
    expect_path_mtu(run, "ok", 1500)
    expect(path_mtu(run).get("ttl") == 3 and "Path MTU 1500 up to hop 3" in run.stdout, run, "measured to hop 3")


def link_mtu(mtu, a_ns, a_if, b_ns, b_if):
    for ns, ifname in ((a_ns, a_if), (b_ns, b_if)):
        sh("ip", "-n", ns, "link", "set", ifname, "mtu", str(mtu))


def sc_pmtu(lab, v6):
    """Two smaller links, each reported by the router before it."""
    (build_topology6 if v6 else build_topology)()
    link_mtu(1400, "r2", "b0", "r3", "a0")
    link_mtu(1300, "r3", "b0", "t", "a0")
    target, routers = (TARGET6, (V6_R2, V6_R3)) if v6 else (TARGET, (R2, R3))
    for protocol in ("icmp", "udp", "tcp"):
        run = lab.trace(*FAST, "--max-hops", "10", *proto_args(protocol), target=target)
        expect_clean(run, addrs=(V6_R1, V6_R2, V6_R3, TARGET6) if v6 else (R1, R2, R3, TARGET))
        expect_path_mtu(run, "ok", 1300)
        expect([(x["addr"], x["ttl"], x["mtu"]) for x in path_mtu(run)["limits"]] ==
               [(routers[0], 2, 1400), (routers[1], 3, 1300)], run, protocol + ": both limits")
        expect([h.get("mtu") for h in run.hops] == [0, 1400, 1300, 0], run, protocol + ": MTU per hop")
        expect("Path MTU 1300 (limited after hop 3)" in run.stdout, run, "path MTU on the terminal")
        expect(not findings(run, "mtu_black_hole"), run, "reported limits are no black hole")


def sc_pmtu_black_hole(lab, v6):
    """r2 drops what does not fit the 1400-byte link and its error is filtered."""
    (build_topology6 if v6 else build_topology)()
    link_mtu(1400, "r2", "b0", "r3", "a0")
    nft("r2", "output", "icmpv6 type packet-too-big drop" if v6 else
        "icmp type destination-unreachable icmp code frag-needed drop")
    run = lab.trace(*FAST, "--max-hops", "10", target=TARGET6 if v6 else TARGET)
    expect_path_mtu(run, "black_hole", 1400)
    expect(path_mtu(run).get("failed") == 1412 and not path_mtu(run).get("limits"), run, "between 1400 and 1411")
    expect("Path MTU 1400-1411: larger packets vanish" in run.stdout, run, "black hole on the terminal")
    found = findings(run, "mtu_black_hole")
    expect(len(found) == 1 and found[0].get("severity") == "warning", run, "black hole finding")


def sc_pmtu_off(lab):
    """--no-mtu sends no large probe; without it there is one."""
    build_topology()
    nft("r1", "forward", "meta length > 200 counter")

    def large():
        text = sh("nft", "list", "chain", "inet", "lab", "forward", netns="r1").stdout
        return int(text.split("packets", 1)[1].split()[0])

    run = lab.trace(*FAST, "--max-hops", "10", "--no-mtu")
    expect_clean(run)
    expect(path_mtu(run).get("status") == "skipped" and "Path MTU" not in run.stdout, run, "phase skipped")
    expect(large() == 0, run, "no large probe with --no-mtu")
    lab.trace(*FAST, "--max-hops", "10")
    expect(large() > 0, run, "a large probe without it")


def sc_ecmp(lab):
    build_topology(ecmp=True)
    for protocol in ("udp", "tcp", "icmp", "udp", "tcp"):
        run = lab.trace(*FAST, "--max-hops", "10", *proto_args(protocol))
        expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "reaches the target")
        hop2 = run.hops[1]
        expect(len(hop2.get("responders", [])) == 1, run, "one flow, one path at the balancer")
        expect(hop2.get("addr") in (R2, "192.0.2.18"), run, "hop 2 is r2 or r2b")
        via_b = hop2.get("addr") != R2
        expected3 = "192.0.2.22" if via_b else R3
        expect(run.hops[2].get("addr") == expected3, run, "hop 3 on the same path")
        # The r2b path has 40 ms extra delay: every probe of hops 2..4 shows it or none does.
        for hop in run.hops[1:]:
            slow = [rtt >= 40.0 for r in hop.get("responders", []) for rtt in r.get("rtts_ms", [])]
            expect(slow and all(s == via_b for s in slow), run, "hop %d RTTs match the path" % hop["ttl"])
        expect(all(h.get("loss_pct") == 0 for h in run.hops), run, "no loss")


def paths(run):
    return run.info.get("paths") or {}


def path_nodes(run, ttl):
    hop = next((h for h in paths(run).get("hops", []) if h["ttl"] == ttl), {})
    return {n["addr"]: n for n in hop.get("nodes", [])}


def sc_paths(lab, v6):
    """--paths finds both routers behind the balancer and the links between them."""
    (build_topology6 if v6 else build_topology)(ecmp=True)
    if v6:
        sh("sysctl", "-qw", "net.ipv6.fib_multipath_hash_policy=1", netns="r1")
    target = TARGET6 if v6 else TARGET
    hop2 = {V6_R2, V6_R2B} if v6 else {R2, "192.0.2.18"}
    # r3 sends one ICMP error per second after a burst: probing much faster runs into the limit.
    quick = ["--max-hops", "10", "--probe-interval", "900", "--paths", "--no-mtu"]
    for protocol in ("udp", "tcp"):
        # The stopping rule may miss a router: with two, all 6 flows take the
        # same one in 3% of the searches. Four times in a row is a defect.
        for _ in range(4):
            run = lab.trace(*FAST, *quick, *proto_args(protocol), target=target)
            expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "the trace itself")
            p = paths(run)
            if len(path_nodes(run, 2)) != 1:
                break
            expect(set(path_nodes(run, 2)) < hop2 and p.get("routes") == max(1, len(path_nodes(run, 3))), run, "a missed router is no other error")
        expect(p.get("status") == "complete" and [h["ttl"] for h in p["hops"]] == [1, 2, 3, 4], run, "complete search")
        expect(set(path_nodes(run, 2)) == hop2, run, "%s: hop 2 addresses %s" % (protocol, sorted(path_nodes(run, 2))))
        expect(len(path_nodes(run, 1)) == 1 and set(path_nodes(run, 1).popitem()[1]["next"]) == hop2, run, "links from r1")
        expect(path_nodes(run, 4)[target]["reached"] is True, run, "target at the end")
        # In the IPv4 lab r3 answers from the interface a probe came in by.
        if not v6:
            expect(p.get("routes") == 2 and set(path_nodes(run, 3)) == {R3, "192.0.2.22"}, run, "two routes")
            expect(path_nodes(run, 2)[R2]["next"] == [R3] and path_nodes(run, 2)["192.0.2.18"]["next"] == ["192.0.2.22"],
                   run, "links follow the paths")
        expect("Paths: at least %d routes seen with" % p["routes"] in run.stdout, run, "paths on the terminal")


def sc_paths_single(lab):
    """One path, open UDP port and TCP listener included: no false balancer."""
    build_topology()
    responder = subprocess.Popen(
        ["ip", "netns", "exec", "t", sys.executable, "-I", "-c",
         "import socket\n"
         "l=socket.socket(); l.bind(('203.0.113.10',8080)); l.listen(64)\n"
         "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
         "s.bind(('203.0.113.10',33434))\n"
         "while True:\n"
         "    d,a=s.recvfrom(2048)\n"
         "    s.sendto(b'pong',a)\n"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.3)
        for extra in ([], ["--protocol", "udp"], ["--protocol", "tcp", "--destination-port", "8080"]):
            run = lab.trace(*FAST, "--max-hops", "10", "--probe-interval", "300", "--paths", "--no-mtu", *extra)
            p = paths(run)
            # 6 flows are enough; rate-limited routers may cost a few more.
            expect(p.get("status") == "complete" and p.get("routes") == 1 and 6 <= p.get("flows") <= 18, run, "one route %s" % p)
            expect([list(path_nodes(run, t)) for t in (1, 2, 3, 4)] == [[R1], [R2], [R3], [TARGET]], run, "the same path")
            expect("Paths: one route for all %d flows" % p["flows"] in run.stdout, run, "paths on the terminal")
        run = lab.trace(*FAST, "--max-hops", "10")
        expect(paths(run).get("status") == "skipped" and "Paths:" not in run.stdout, run, "off by default")
    finally:
        responder.kill()
        responder.wait()


def sc_paths_failed(lab):
    """No descriptors for the flows' ports: the trace is kept, the run is not a success."""
    build_topology()
    run = lab.trace(*FAST, "--max-hops", "10", "--protocol", "udp", "--paths", "--no-mtu", files=40, expect_code=1)
    expect([h["addr"] for h in run.hops] == [R1, R2, R3, TARGET] and run.info.get("stop_reason") == "destination", run, "the trace itself")
    expect(paths(run).get("status") == "failed" and paths(run).get("error"), run, "paths %s" % paths(run))
    expect(run.report.get("status") == "partial" and any("path search failed" in e for e in run.report.get("errors", [])), run,
           "status %s, errors %s" % (run.report.get("status"), run.report.get("errors")))


def filter_map(run):
    m = run.report.get("trace_filter") or {}
    return {(r["protocol"], r["port"]): (r["outcome"], r["ttl"], r["addr"]) for r in m.get("runs", [])}


def sc_filter_map(lab):
    """UDP dropped and TCP 443 rejected at r2; ICMP and TCP 80 get through."""
    build_topology()
    nft("r2", "forward", "ip daddr %s udp dport 33434 drop" % TARGET)
    nft("r2", "forward", "ip daddr %s tcp dport 443 reject with icmp type admin-prohibited" % TARGET)
    run = lab.trace(*FAST, "--max-hops", "10", "--gap-limit", "3", "--filtermap", timeout=90)
    got = filter_map(run)
    expect(got == {("icmp", 0): ("reached", 4, TARGET), ("udp", 33434): ("silent", 2, R2),
                   ("tcp", 80): ("reached", 4, TARGET), ("tcp", 443): ("rejected", 2, R2)}, run, "filter map %s" % got)
    summary = run.report["trace_filter"]["summary"]
    expect(summary == "ICMP and TCP 80 reach the target; UDP 33434 and TCP 443 do not.", run, summary)
    expect("Filter map: " + summary in run.stdout and "TCP 443: hop 2 (%s) rejects it (!X)." % R2 in run.stdout, run,
           "filter map on the terminal")
    expect(run.info.get("protocol") == "icmp" and len(run.hops) == 4, run, "hop table of the first run that got through")
    expect("path_mtu" in run.info and path_mtu(run).get("status") == "skipped", run, "no MTU phase in a filter map")


def sc_v6_filter_map(lab):
    build_topology6()
    run = lab.trace(*FAST, "--max-hops", "10", "--filtermap", "--protocol", "tcp", "--destination-port", "8443",
                    target=TARGET6, timeout=90)
    got = filter_map(run)
    expect(sorted(got) == [("icmp", 0), ("tcp", 80), ("tcp", 443), ("tcp", 8443), ("udp", 33434)], run, "runs %s" % got)
    expect(set(got.values()) == {("reached", 4, TARGET6)}, run, "every protocol reaches the target: %s" % got)
    expect("no filter seen" in run.stdout, run, "summary on the terminal")


def monitor(run):
    return run.info.get("monitor") or {}


def sc_continuous(lab, protocol, v6=False):
    (build_topology6 if v6 else build_topology)()
    run = lab.trace(*FAST, "--max-hops", "10", "--continuous", "--cycles", "5", *proto_args(protocol),
                    target=TARGET6 if v6 else TARGET)
    expect_clean(run, addrs=(V6_R1, V6_R2, V6_R3, TARGET6) if v6 else (R1, R2, R3, TARGET))
    expect([h.get("sent") for h in run.hops] == [5] * 4, run, "the table holds the totals: %s" % [h.get("sent") for h in run.hops])
    m = monitor(run)
    expect(m.get("cycles") == 5 and m.get("change_count") == 0 and 4.0 <= m.get("seconds", 0) <= 8.0, run, "monitor %s" % m)
    expect("Monitored 5 cycles in" in run.stdout and "WORST ms" in run.stdout and "\033" not in run.stdout, run, "final table")


def sc_continuous_udp_data(lab):
    """All phases on one open UDP port whose data comes twice, r2 silent: no
    phase takes another's data, and repeats do not move the target."""
    build_topology(delay_ms=30)
    nft("r2", "output", "icmp type time-exceeded drop")
    responder = subprocess.Popen(
        ["ip", "netns", "exec", "t", sys.executable, "-I", "-c",
         "import socket\n"
         "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
         "s.bind(('203.0.113.10',33434))\n"
         "while True:\n"
         "    d,a=s.recvfrom(2048)\n"
         "    s.sendto(b'pong',a); s.sendto(b'pong',a)\n"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.3)
        run = lab.trace(*FAST, "--max-hops", "10", "--protocol", "udp", "--destination-port", "33434", "--paths",
                        "--continuous", "--cycles", "6", timeout=90)
        expect(path_mtu(run).get("status") == "ok" and path_mtu(run).get("mtu") == 1500, run, "path MTU %s" % path_mtu(run))
        found = [list(path_nodes(run, t)) for t in (1, 2, 3, 4)]
        expect(found == [[R1], [], [R3], [TARGET]] and paths(run).get("routes") == 1, run, "paths %s" % found)
        expect([h["addr"] for h in run.hops] == [R1, "", R3, TARGET], run, "hops")
        last = run.hops[3]
        expect(last["sent"] == 6 and last["loss_pct"] == 0 and 25 < last["min_rtt_ms"] and last["max_rtt_ms"] < 200, run,
               "the target's own times: %s" % last)
        expect(monitor(run).get("change_count") == 0, run, "no route change")
    finally:
        responder.kill()
        responder.wait()


def sc_continuous_outage(lab):
    """The host's link goes down for some cycles: loss, and the run goes on."""
    build_topology()
    out = os.path.join(lab.workdir, "outage.json")
    cmd = [lab.binary, "--no-color", "--traceroute", TARGET, *FAST, "--no-mtu", "--continuous", "--cycles", "10", "--output", out]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        time.sleep(6.0)
        sh("ip", "link", "set", "h0", "down")
        time.sleep(3.0)
        sh("ip", "link", "set", "h0", "up")
        sh("ip", "route", "add", "default", "via", "192.0.2.2")
        stdout, _ = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    if proc.returncode != 0:
        raise Failure("exit %d: %s" % (proc.returncode, stdout[-800:]))
    with open(out, encoding="utf-8") as fh:
        report = json.load(fh)
    rows, m = report["trace"], report["trace_info"]["monitor"]
    if m["cycles"] != 10 or m["error"] or m["change_count"] != 0 or len(rows) != 4:
        raise Failure("after the outage: %s" % m)
    lost = [h["sent"] - h["received"] for h in rows]
    if [h["sent"] for h in rows] != [10] * 4 or not all(1 <= n <= 6 for n in lost):
        raise Failure("lost probes: %s" % lost)


def sc_continuous_cancel(lab):
    """Ctrl-C on a terminal: live table, final table, complete report."""
    import pty
    build_topology()
    out = os.path.join(lab.workdir, "live.json")
    cmd = [lab.binary, "--no-color", "--traceroute", TARGET, *FAST, "--no-mtu", "--continuous", "--output", out]
    master, slave = pty.openpty()
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=slave, stderr=slave, env=dict(os.environ, TERM="xterm"))
    os.close(slave)
    text = b""
    try:
        end = time.monotonic() + 7.0
        sent = None
        while True:
            if sent is None and time.monotonic() >= end:
                sent = time.monotonic()
                proc.send_signal(signal.SIGINT)
            ready, _, _ = select.select([master], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                text += chunk
            elif sent is not None and (proc.poll() is not None or time.monotonic() - sent > 10):
                break
        proc.wait(timeout=5)
        waited = time.monotonic() - sent if sent else -1.0
    finally:
        os.close(master)
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    shown = text.decode("utf-8", "replace")
    if not 0 <= waited < 1.5 or proc.returncode != 130:
        raise Failure("exit %s, %.2f s after SIGINT: %s" % (proc.returncode, waited, shown[-600:]))
    if shown.count("\033[5A") < 4 or "Monitored" not in shown:
        raise Failure("no live table: %r" % shown[-800:])
    with open(out, encoding="utf-8") as fh:
        report = json.load(fh)
    info = report["trace_info"]
    if info["stop_reason"] != "destination" or not info["reached"] or not 2 <= info["monitor"]["cycles"] <= 6:
        raise Failure("report after Ctrl-C: %s %s" % (info["stop_reason"], info["monitor"]))
    if [h["addr"] for h in report["trace"]] != [R1, R2, R3, TARGET] or any(h["loss_pct"] for h in report["trace"]):
        raise Failure("rows after Ctrl-C: %s" % report["trace"])


def sc_route_change(lab):
    """The path moves from r2 to r2b: seen live and against the earlier report."""
    build_topology(ecmp=True)
    sh("ip", "-n", "r1", "route", "replace", "203.0.113.0/24", "via", R2)
    before = lab.trace(*FAST, "--no-mtu")
    baseline = before.args[-1]
    same = lab.trace(*FAST, "--no-mtu", "--compare", baseline)
    diff = same.report.get("trace_diff") or {}
    expect(diff.get("summary") == "No differences to the earlier trace." and diff.get("changes") == [], same, "same path: %s" % diff)
    expect(diff.get("baseline") == before.report["start_time"], same, "date of the earlier trace")
    timer = subprocess.Popen([sys.executable, "-I", "-c",
                              "import subprocess, time\ntime.sleep(6)\n"
                              "subprocess.run(['ip','-n','r1','route','replace','203.0.113.0/24','via','192.0.2.18'])\n"])
    try:
        run = lab.trace(*FAST, "--no-mtu", "--continuous", "--cycles", "8")
    finally:
        timer.wait()
    changes = {(c["ttl"], c["before"], c["after"]) for c in monitor(run).get("changes", [])}
    expect(changes == {(2, R2, "192.0.2.18"), (3, R3, "192.0.2.22")}, run, "live changes %s" % monitor(run))
    expect("hop 2 changed from %s to 192.0.2.18" % R2 in run.stdout, run, "changes on the terminal")
    after = lab.trace(*FAST, "--no-mtu", "--compare", baseline)
    kinds = [(c["kind"], c["ttl_after"]) for c in after.report["trace_diff"]["changes"]]
    expect(("hop_changed", 2) in kinds and ("hop_changed", 3) in kinds, after, "differences %s" % kinds)
    expect("hop 2 is 192.0.2.18 now, it was %s." % R2 in after.stdout, after, "differences on the terminal")
    bad = os.path.join(lab.workdir, "bad.json")
    with open(bad, "w", encoding="ascii") as fh:
        fh.write("{\"trace\": 5")
    broken = lab.trace(*FAST, "--compare", bad, expect_code=1)
    expect(not broken.hops and any("not a JSON report" in e for e in broken.report["errors"]), broken, "a bad file stops the run")


def sc_udp_open(lab, reply="b'pong'"):
    """The target answers UDP: data replies name no probe (serial mode).
    An empty reply datagram is a reply too."""
    build_topology(delay_ms=30)
    responder = subprocess.Popen(
        ["ip", "netns", "exec", "t", sys.executable, "-I", "-c",
         "import socket\n"
         "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
         "s.bind(('203.0.113.10',33434))\n"
         "while True:\n"
         "    d,a=s.recvfrom(2048)\n"
         "    s.sendto(%s,a)\n" % reply],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.3)
        run = lab.trace(*FAST, "--max-hops", "10", "--protocol", "udp", "--destination-port", "33434")
        expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "open port reached at 4")
        expect(run.hops[3]["responders"][0].get("reply") == "udp-reply", run, "UDP data reply")
        expect(all(h.get("loss_pct") == 0 and h.get("sent") == 3 for h in run.hops), run, "exact, no loss")
    finally:
        responder.kill()
        responder.wait()


def sc_tcp_open(lab):
    build_topology()
    listener = subprocess.Popen(
        ["ip", "netns", "exec", "t", sys.executable, "-I", "-c",
         "import socket,time\n"
         "s=socket.socket()\n"
         "s.bind(('203.0.113.10',8080))\n"
         "s.listen(64)\n"
         "time.sleep(120)\n"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.3)
        run = lab.trace(*FAST, "--max-hops", "10", "--protocol", "tcp", "--destination-port", "8080")
        expect_clean(run)
        expect(run.hops[3]["responders"][0].get("reply") == "tcp-syn-ack", run, "SYN-ACK from the listener")
    finally:
        listener.kill()
        listener.wait()


def sc_concurrent(lab):
    """Two traces at once share the raw ICMP socket's view of all replies."""
    build_topology()
    procs = []
    outs = []
    try:
        for i, protocol in enumerate(("icmp", "icmp", "udp", "tcp")):
            out = os.path.join(lab.workdir, "conc%d.json" % i)
            outs.append(out)
            cmd = [lab.binary, "--no-color", "--traceroute", TARGET, *FAST, "--max-hops", "10",
                   *proto_args(protocol), "--output", out]
            procs.append(subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True))
        for proc in procs:
            stdout, _ = proc.communicate(timeout=60)
            if proc.returncode != 0:
                raise Failure("concurrent run exit %d: %s" % (proc.returncode, stdout[-800:]))
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    for out in outs:
        with open(out, encoding="utf-8") as fh:
            report = json.load(fh)
        run = Run([], subprocess.CompletedProcess([], 0, "", ""), 0.0, report)
        expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "concurrent run")
        # Linux routers rate-limit per source host: four runs share the
        # buckets, so allow loss but never a wrong address.
        for hop, addr in zip(run.hops, (R1, R2, R3, TARGET)):
            expect(hop.get("addr") in (addr, ""), run, "no foreign replies")


def sc_cancel(lab):
    build_topology()
    nft("t", "input", "ip protocol udp drop")
    out = os.path.join(lab.workdir, "cancel.json")
    cmd = [lab.binary, "--no-color", "--traceroute", TARGET, *FAST, "--protocol", "udp", "--output", out]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        time.sleep(3.0)
        sent = time.monotonic()
        proc.send_signal(signal.SIGINT)
        stdout, _ = proc.communicate(timeout=10)
        waited = time.monotonic() - sent
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    if waited >= 1.0:
        raise Failure("exit %.2f s after SIGINT" % waited)
    if proc.returncode != 130:
        raise Failure("exit %d after SIGINT, expected 130: %s" % (proc.returncode, stdout[-800:]))
    if "interrupted" not in stdout:
        raise Failure("no 'interrupted' summary: " + stdout[-400:])
    with open(out, encoding="utf-8") as fh:
        report = json.load(fh)
    rows = report.get("trace", [])
    if [h.get("ttl") for h in rows] != list(range(1, len(rows) + 1)) or len(rows) < 3:
        raise Failure("rows after cancel: %s" % [h.get("ttl") for h in rows])
    if (report.get("trace_info") or {}).get("stop_reason") != "cancelled":
        raise Failure("stop_reason after cancel: %s" % report.get("trace_info"))
    if ((report.get("trace_info") or {}).get("analysis") or {}).get("verdict") != "incomplete":
        raise Failure("verdict after cancel: %s" % (report.get("trace_info") or {}).get("analysis"))


def sc_hanging_resolver(lab):
    """rDNS/ASN on with a resolver that never answers: rows wait at most the
    lookup deadline, never the probing."""
    build_topology()
    install_resolver("nameserver 198.51.100.53\n")
    # Black hole on r1 (no ICMP back, so the resolver really hangs).
    sh("ip", "-n", "r1", "route", "add", "blackhole", "198.51.100.53/32")
    sh("ip", "route", "add", "198.51.100.53/32", "via", "192.0.2.2")
    run = lab.trace("--timeout", "1000", "--max-hops", "10")
    expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "reaches the target")
    expect(run.elapsed < 6.0, run, "lookups bounded by their deadline")


DNS_SERVER = r"""
import socket, struct, sys, threading, time
if sys.argv[2] == "slow":
    # Answered after 3.5 s: inside a 5 s --dns-timeout, beyond 2 c-ares tries.
    names = {"2.2.0.192.in-addr.arpa": (3.5, b"r1.lab.test")}
elif sys.argv[2] == "v6":
    import ipaddress
    names = {ipaddress.ip_address("2001:db8:0:1::2").reverse_pointer: (0.0, b"r1.six.test")}
else:
    names = {
        "2.2.0.192.in-addr.arpa": (0.0, b"r1.lab.test"),
        "6.2.0.192.in-addr.arpa": (5.0, b"late.lab.test"),  # past the deadline
        "10.113.0.203.in-addr.arpa": (0.0, b"t\x1b[31mevil\x07.lab.test"),
    }
log = open(sys.argv[1], "a")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 53))

def encode(name):
    out = b""
    for label in name.split(b"."):
        out += bytes([len(label)]) + label
    return out + b"\0"

def answer(data, addr, qname, qtype, end):
    delay, rdata = names.get(qname, (0.0, None)) if qtype == 12 else (0.0, None)
    if delay:
        time.sleep(delay)
    header = struct.pack(">HHHHHH", struct.unpack(">H", data[:2])[0],
                         0x8180 if rdata else 0x8183, 1, 1 if rdata else 0, 0, 0)
    body = data[12:end]
    if rdata:
        r = encode(rdata)
        body += b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 60, len(r)) + r
    s.sendto(header + body, addr)

while True:
    data, addr = s.recvfrom(4096)
    i, labels = 12, []
    while i < len(data) and data[i] != 0:
        labels.append(data[i + 1:i + 1 + data[i]].decode("ascii", "replace"))
        i += 1 + data[i]
    qname = ".".join(labels).lower()
    qtype = struct.unpack(">H", data[i + 1:i + 3])[0]
    log.write("%d %s\n" % (qtype, qname))
    log.flush()
    threading.Thread(target=answer, args=(data, addr, qname, qtype, i + 5), daemon=True).start()
"""


def sc_rdns(lab):
    """Reverse DNS through c-ares against a local fake server: names arrive in
    the rows, a slow answer is cut at --dns-timeout, NXDOMAIN gives no name,
    control bytes never reach the terminal, and documentation addresses get no
    ASN (TXT) query at all."""
    build_topology()
    install_resolver("nameserver 127.0.0.1\n")
    log = os.path.join(lab.workdir, "dns.log")
    server = subprocess.Popen([sys.executable, "-I", "-c", DNS_SERVER, log, "basic"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.3)
        run = lab.trace("--timeout", "1000", "--max-hops", "10", "--dns-timeout", "1000")
    finally:
        server.kill()
        server.wait()
    expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "reaches the target")
    names = [h.get("hostname", "") for h in run.hops]
    expect(names[0] == "r1.lab.test", run, "PTR name for hop 1: %r" % names)
    expect(names[1] == "" and names[2] == "", run, "slow and NXDOMAIN lookups give no name: %r" % names)
    expect(names[3] != "" and all(ord(c) >= 0x20 and ord(c) != 0x7F for c in names[3]), run,
           "target name present and without control bytes: %r" % names[3])
    expect("\x1b" not in run.stdout and "\x07" not in run.stdout, run, "no control bytes on the terminal")
    expect(run.elapsed < 6.0, run, "slow lookup bounded by --dns-timeout")
    with open(log, encoding="ascii", errors="replace") as fh:
        queries = fh.read().split("\n")
    expect(not any(q.startswith("16 ") for q in queries), run, "no TXT (ASN) query: %r" % queries)
    expect(any(q == "12 2.2.0.192.in-addr.arpa" for q in queries), run, "PTR queries reached the server")


def sc_rdns_slow(lab):
    """A 3.5 s answer arrives within --dns-timeout 5000: the resolver must keep
    retrying that long (c-ares tries scale with the deadline)."""
    build_topology()
    install_resolver("nameserver 127.0.0.1\n")
    log = os.path.join(lab.workdir, "dns.log")
    server = subprocess.Popen([sys.executable, "-I", "-c", DNS_SERVER, log, "slow"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.3)
        run = lab.trace("--timeout", "1000", "--max-hops", "10", "--no-asn", "--dns-timeout", "5000")
    finally:
        server.kill()
        server.wait()
    expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "reaches the target")
    expect(run.hops[0].get("hostname") == "r1.lab.test", run,
           "slow PTR answer used: %r" % [h.get("hostname", "") for h in run.hops])
    expect(run.elapsed < 9.0, run, "bounded by --dns-timeout")


def sc_rfc5837(lab, protocol):
    """Linux >= 6.18 appends an RFC 5837 incoming-interface object (ifIndex,
    address, name, MTU) to its ICMP errors when icmp_errors_extension_mask
    has bit 0x01. r1 and r2 send it (r2's a0 with MTU 1400), r3 does not."""
    mask = "/proc/sys/net/ipv4/icmp_errors_extension_mask"
    if not os.path.exists(mask):
        raise ScenarioSkip("kernel without %s" % mask)
    build_topology()
    sh("ip", "-n", "r2", "link", "set", "a0", "mtu", "1400")
    for n in ("r1", "r2"):
        sh("sysctl", "-qw", "net.ipv4.icmp_errors_extension_mask=1", netns=n)
    ifindex = {n: json.loads(sh("ip", "-n", n, "-j", "link", "show", "a0").stdout)[0]["ifindex"]
               for n in ("r1", "r2")}
    extra = {"icmp": [], "udp": ["--protocol", "udp"]}[protocol]
    run = lab.trace(*FAST, "--max-hops", "10", *extra)
    expect_clean(run)
    for hop, ns, addr, mtu in ((run.hops[0], "r1", R1, 1500), (run.hops[1], "r2", R2, 1400)):
        got = hop["responders"][0].get("interfaces")
        want = [{"role": "incoming", "ifindex": ifindex[ns], "addr": addr, "name": "a0", "mtu": mtu}]
        expect(got == want, run, "hop %d interfaces %r, expected %r" % (hop["ttl"], got, want))
        line = "if in: a0 #%d %s mtu %d" % (ifindex[ns], addr, mtu)
        expect(line in run.stdout, run, "terminal line %r missing" % line)
    for hop in run.hops[2:]:
        expect(not hop["responders"][0].get("interfaces"), run, "hop %d has no interface object" % hop["ttl"])
    expect(all(not h["responders"][0].get("mpls") for h in run.hops), run, "no MPLS labels in the lab")


def sc_max_hops(lab):
    build_topology()
    run = lab.trace(*FAST, "--max-hops", "2")
    expect(run.info.get("stop_reason") == "max_hops" and len(run.hops) == 2, run, "two rows")
    expect_verdict(run, "not_reached", "--max-hops 2")


def sc_rate_limited_router(lab):
    """r2 sends only every third time-exceeded (control-plane policing): the
    trace must call that rate limiting, not packet loss (the real-network
    case: ICMP probes lost 67% at mid-path routers, UDP/TCP 0%)."""
    build_topology()
    nft("r2", "output", "icmp type time-exceeded numgen inc mod 3 != 0 drop")
    run = lab.trace(*FAST, "--max-hops", "10")
    expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "destination at hop 4")
    expect(run.hops[1].get("received") == 1 and run.hops[1].get("sent") == 3, run, "r2 answers 1 of 3")
    expect_verdict(run, "clean", "rate limiting, not loss")
    rl = findings(run, "rate_limited")
    expect(len(rl) == 1 and rl[0].get("ttl") == 2 and "not packet loss" in rl[0].get("text", ""), run,
           "rate_limited finding at hop 2: %r" % rl)
    expect(not findings(run, "loss"), run, "no loss finding")


def sc_path_loss(lab):
    """r2 drops one of three forwarded probes for hop 3 and for the target
    (one counter per TTL, so the drops do not depend on probe order): loss
    begins at hop 3 and persists to the destination."""
    build_topology()
    # TTL is already decremented in the forward hook: 1 = probes for hop 3, 2 = the target.
    for ttl in (1, 2):
        nft("r2", "forward", "ip daddr %s ip ttl %d numgen inc mod 3 == 0 drop" % (TARGET, ttl))
    run = lab.trace(*FAST, "--max-hops", "10")
    expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "destination at hop 4")
    expect([h.get("received") for h in run.hops] == [3, 3, 2, 2], run, "received per hop")
    expect_verdict(run, "loss", "lost from hop 3 on")
    loss = findings(run, "loss")
    expect(len(loss) == 1 and loss[0].get("ttl") == 3 and loss[0].get("severity") == "warning", run,
           "loss finding at hop 3: %r" % loss)
    expect("Analysis: " in run.stdout and "! hop 3:" in run.stdout, run, "warning line on the terminal")


def sc_loss_burst(lab):
    """r1 drops one whole round of the probes for hops 2..4: every hop loses
    one probe, but at the same time."""
    build_topology()
    nft("r1", "forward", "ip daddr %s numgen inc mod 1000 3-5 drop" % TARGET)
    run = lab.trace(*FAST, "--max-hops", "4", "--probes", "5", "--no-mtu")
    expect([h.get("received") for h in run.hops] == [5, 4, 4, 4], run, "received per hop")
    for h in run.hops:
        log = h["probe_log"]
        expect(len(log) == 5 and [p["at_ms"] for p in log] == sorted(p["at_ms"] for p in log), run, "probe log %s" % log)
        expect([i for i, p in enumerate(log) if p["rtt_ms"] < 0] == ([] if h["ttl"] == 1 else [1]), run, "lost round %s" % log)
    expect_verdict(run, "loss", "most of them in one short interval")
    loss = findings(run, "loss")
    expect(len(loss) == 1 and "3 of the 3 lost probes" in loss[0]["text"] and "not steady packet loss" in loss[0]["text"],
           run, "burst finding %r" % loss)


# ---- IPv6

def trace6(lab, *args):
    run = lab.trace(*FAST, *args, target=TARGET6)
    expect(run.info.get("address") == TARGET6, run, "IPv6 target in the report")
    return run


def expect_clean6(run):
    expect_clean(run, addrs=(V6_R1, V6_R2, V6_R3, TARGET6))


def sc_v6_base(lab, protocol):
    """Three runs back to back: also covers the ICMPv6 rate limits."""
    build_topology6()
    for _ in range(3):
        run = trace6(lab, "--max-hops", "10", *proto_args(protocol))
        expect_clean6(run)
        kind = {"icmp": "echo-reply", "udp": "port-unreachable", "tcp": "tcp-rst"}[protocol]
        expect(run.hops[-1]["responders"][0].get("reply") == kind, run, "reply kind " + kind)
        first = run.hops[0]["responders"][0]
        expect((first.get("icmp_type"), first.get("icmp_code")) == (3, 0), run, "ICMPv6 time exceeded")
        expect_verdict(run, "clean", "Destination reached at hop 4")
        expect_path_mtu(run, "ok", 1500)


def sc_no_route_v6(lab):
    """No IPv6 route (like --ipv6 without an IPv6 uplink): one error, no table."""
    build_topology()
    for extra in ([], ["--filtermap"]):
        cmd = [lab.binary, "--no-color", "--traceroute", TARGET6, *FAST, "--max-hops", "5", *extra]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        what = "%s: exit %d, stdout %r, stderr %r" % (" ".join(extra) or "trace", proc.returncode,
                                                         proc.stdout[-300:], proc.stderr[-300:])
        expect(proc.returncode == 1 and "no route to the traceroute target" in proc.stderr, what, "route error")
        expect("HOP" not in proc.stdout and "Traceroute" not in proc.stdout and "Filter map" not in proc.stdout,
               what, "nothing printed before the error")


# Unprivileged mode: ping / UDP sockets and their error queues.
UNPRIV = ["--unprivileged"]
# As a user without CAP_NET_RAW: root in the lab namespace keeps only what the bounding set allows.
NO_RAW = ("setpriv", "--bounding-set=-net_raw", "--inh-caps=-net_raw", "--ambient-caps=-net_raw", "--")


def expect_unprivileged(run, protocol):
    expect(run.info.get("unprivileged") is True, run, "unprivileged in the report")
    expect("unprivileged mode (no CAP_NET_RAW)" in run.stdout, run, "unprivileged note on the terminal")
    expect(("a source port per probe" in run.stdout) == (protocol == "udp"), run, "UDP flow note")
    expect(all(r.get("quotes") == 0 and r.get("quoted_ttl") == -1 for h in run.hops for r in h.get("responders", [])),
           run, "rebuilt quotes are no evidence")


def sc_unpriv_base(lab, protocol):
    """The same lab path as with raw sockets, both families, back to back."""
    build_topology6()
    for target, addrs in ((TARGET, (R1, R2, R3, TARGET)), (TARGET6, (V6_R1, V6_R2, V6_R3, TARGET6))):
        for _ in range(2):
            run = lab.trace(*FAST, *UNPRIV, "--max-hops", "10", *proto_args(protocol), target=target)
            expect_clean(run, addrs=addrs)
            expect_unprivileged(run, protocol)
            kind = {"icmp": "echo-reply", "udp": "port-unreachable"}[protocol]
            expect(run.hops[-1]["responders"][0].get("reply") == kind, run, "reply kind " + kind)
            expect(all(len(h.get("responders", [])) == 1 for h in run.hops), run, "one router per hop")
            expect(run.info.get("unmatched") == 0, run, "every error found its probe")
            expect_verdict(run, "clean", "Destination reached at hop 4")
            expect_path_mtu(run, "ok", 1500)


def sc_unpriv_auto(lab):
    """No CAP_NET_RAW and no flag: ICMP and UDP switch to the unprivileged
    mode on their own; TCP says what it needs; without ping sockets ICMP says so."""
    build_topology()
    for protocol in ("icmp", "udp"):
        run = lab.trace(*FAST, "--max-hops", "10", *proto_args(protocol), wrap=NO_RAW)
        expect_clean(run)
        expect_unprivileged(run, protocol)
    cmd = [lab.binary, "--no-color", "--traceroute", TARGET, *FAST, "--max-hops", "5"]
    proc = subprocess.run(list(NO_RAW) + cmd + ["--protocol", "tcp"], capture_output=True, text=True, timeout=30)
    expect(proc.returncode == 1 and "TCP traceroute requires raw socket access (CAP_NET_RAW)" in proc.stderr,
           "exit %d: %r" % (proc.returncode, proc.stderr[-300:]), "TCP error")
    # A fresh network namespace keeps the kernel default: no ping sockets.
    fresh = ["unshare", "-n", "sh", "-c", 'ip link set lo up && exec "$@"', "sh", *NO_RAW, lab.binary, "--no-color",
             "--traceroute", "127.0.0.1", *FAST, "--max-hops", "3"]
    proc = subprocess.run(fresh, capture_output=True, text=True, timeout=30)
    expect(proc.returncode == 1 and "needs ping sockets" in proc.stderr and "HOP" not in proc.stdout,
           "exit %d: %r" % (proc.returncode, proc.stderr[-300:]), "ICMP without ping sockets")
    proc = subprocess.run(fresh + ["--protocol", "udp"], capture_output=True, text=True, timeout=30)
    expect(proc.returncode == 0 and "destination reached" in proc.stdout,
           "exit %d: %r" % (proc.returncode, (proc.stdout + proc.stderr)[-300:]), "UDP needs no ping sockets")
    # --paths with UDP has no flows to vary without raw sockets.
    proc = subprocess.run(cmd + ["--unprivileged", "--protocol", "udp", "--paths"], capture_output=True, text=True, timeout=30)
    expect(proc.returncode == 1 and "--paths with UDP needs raw socket access" in proc.stderr,
           "exit %d: %r" % (proc.returncode, proc.stderr[-300:]), "paths error")


def sc_unpriv_reject(lab, protocol):
    """Errors from a router's filter come through the error queue with their code.
    One protocol per topology: r2's per-host ICMP rate limit (burst 6) would
    otherwise drop the second run's errors."""
    build_topology()
    nft("r2", "forward", "ip daddr %s reject with icmp type admin-prohibited" % TARGET)
    run = lab.trace(*FAST, *UNPRIV, "--max-hops", "12", *proto_args(protocol))
    expect(run.info.get("stop_reason") == "unreachable", run, protocol + ": expected unreachable")
    expect(len(run.hops) == 3 and run.hops[2].get("annotation") == "!X" and run.hops[2].get("addr") == R2, run,
           protocol + ": !X from r2 at hop 3")
    expect_verdict(run, "filtered", "administratively prohibited (!X)")


def sc_unpriv_pmtu(lab, v6):
    """Fragmentation needed / Packet Too Big through the error queue."""
    (build_topology6 if v6 else build_topology)()
    link_mtu(1400, "r2", "b0", "r3", "a0")
    link_mtu(1300, "r3", "b0", "t", "a0")
    target, routers = (TARGET6, (V6_R2, V6_R3)) if v6 else (TARGET, (R2, R3))
    for protocol in ("icmp", "udp"):
        run = lab.trace(*FAST, *UNPRIV, "--max-hops", "10", *proto_args(protocol), target=target)
        expect_clean(run, addrs=(V6_R1, V6_R2, V6_R3, TARGET6) if v6 else (R1, R2, R3, TARGET))
        expect_path_mtu(run, "ok", 1300)
        expect([(x["addr"], x["ttl"], x["mtu"]) for x in path_mtu(run)["limits"]] ==
               [(routers[0], 2, 1400), (routers[1], 3, 1300)], run, protocol + ": both limits")


def sc_unpriv_continuous(lab):
    build_topology()
    for protocol in ("icmp", "udp"):
        run = lab.trace(*FAST, *UNPRIV, "--max-hops", "10", "--continuous", "--cycles", "5", *proto_args(protocol))
        expect_clean(run)
        expect([h.get("sent") for h in run.hops] == [5] * 4, run, "totals: %s" % [h.get("sent") for h in run.hops])
        m = monitor(run)
        expect(m.get("cycles") == 5 and m.get("change_count") == 0, run, "monitor %s" % m)


def sc_unpriv_udp_open(lab):
    """An open UDP port answers each probe's own socket."""
    build_topology(delay_ms=30)
    responder = subprocess.Popen(
        ["ip", "netns", "exec", "t", sys.executable, "-I", "-c",
         "import socket\n"
         "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
         "s.bind(('203.0.113.10',33434))\n"
         "while True:\n"
         "    d,a=s.recvfrom(2048)\n"
         "    s.sendto(b'pong',a)\n"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.3)
        run = lab.trace(*FAST, *UNPRIV, "--max-hops", "10", "--protocol", "udp", "--destination-port", "33434")
        expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "open port reached at 4")
        expect(run.hops[3]["responders"][0].get("reply") == "udp-reply", run, "UDP data reply")
        expect(all(h.get("loss_pct") == 0 for h in run.hops), run, "no loss")
    finally:
        responder.kill()
        responder.wait()


def sc_unpriv_filter_map(lab):
    """Without raw sockets the map tests ICMP and UDP and says TCP was left out."""
    build_topology()
    run = lab.trace(*FAST, "--max-hops", "10", "--filtermap", wrap=NO_RAW)
    runs = (run.report.get("trace_filter") or {}).get("runs", [])
    expect([r["protocol"] for r in runs] == ["icmp", "udp"], run, "runs %s" % [r.get("protocol") for r in runs])
    expect(all(r["outcome"] == "reached" for r in runs), run, "both reach the target")
    expect("unprivileged mode (no CAP_NET_RAW): TCP is not tested" in run.stdout, run, "note on the terminal")


# Hop 3 answers TTL-1 probes itself, with an edited quote: a router whose
# quote shows what a device before it changed. The kernel's own answer is
# dropped (payload mangling needs modules a user namespace cannot load).
FAKE_ROUTER = r"""
import socket, struct, sys
src, target, tos, qttl = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
rx = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
rx.bind(("a0", 0))
tx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
tx.bind((src, 0))
def checksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF
while True:
    p = rx.recv(65535)
    if len(p) < 28 or p[0] >> 4 != 4 or p[8] != 1 or socket.inet_ntoa(p[16:20]) != target:
        continue
    q = bytearray(p[:(p[0] & 15) * 4 + 8])
    q[1], q[8] = tos, qttl
    body = bytearray(struct.pack("!BBHI", 11, 0, 0, 0) + bytes(q))
    body[2:4] = struct.pack("!H", checksum(bytes(body)))
    tx.sendto(bytes(body), (socket.inet_ntoa(p[12:16]), 0))
"""


def fake_router(tos, qttl):
    return subprocess.Popen(["ip", "netns", "exec", "r3", sys.executable, "-I", "-c", FAKE_ROUTER, R3, TARGET,
                             str(tos), str(qttl)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def sc_middlebox(lab):
    """A rewritten DSCP byte in hop 3's quotes, and a quoted TTL of 3."""
    build_topology()
    nft("r3", "prerouting", "ip daddr %s ip ttl 1 drop" % TARGET)
    responder = fake_router(0x20, 1)
    try:
        time.sleep(0.3)
        for protocol in ("icmp", "udp", "tcp"):
            run = lab.trace(*FAST, "--max-hops", "10", *proto_args(protocol))
            expect_clean(run, quotes_intact=False)
            changes = [[r.get("quote_changes") for r in h["responders"]] for h in run.hops]
            expect(changes == [[[]], [[]], [["tos"]], [[]]], run, protocol + ": changes %s" % changes)
            m = findings(run, "middlebox")
            # Only UDP's destination quotes the probe too, and intact.
            where = "alters its own quotes" if protocol == "udp" else "between hop 2 and hop 3"
            expect(len(m) == 1 and m[0]["ttl"] == 3 and "DSCP/ECN byte" in m[0]["text"] and where in m[0]["text"],
                   run, protocol + ": one finding at hop 3")
            expect("DSCP/ECN byte changed" in run.stdout, run, "finding on the terminal")
            expect(not findings(run, "tunnel"), run, "no tunnel")
    finally:
        responder.kill()
        responder.wait()
    responder = fake_router(0, 3)
    try:
        time.sleep(0.3)
        run = lab.trace(*FAST, "--max-hops", "10")
        expect_clean(run, quotes_intact=False)
        expect(run.hops[2]["responders"][0].get("quoted_ttl") == 3, run, "quoted TTL 3")
        t = findings(run, "tunnel")
        expect(len(t) == 1 and "Hop 3 quotes the probe with TTL 3 instead of 1" in t[0]["text"], run, "tunnel finding")
        expect(not findings(run, "middlebox"), run, "no middlebox")
    finally:
        responder.kill()
        responder.wait()


def sc_live_keys(lab):
    """The continuous mode on a terminal: p pauses the table, r starts the
    statistics over, q ends it normally; the terminal gets its settings back."""
    build_topology()
    master, slave = os.openpty()
    out = os.path.join(lab.workdir, "keys.json")
    cmd = [lab.binary, "--traceroute", TARGET, *FAST, "--max-hops", "10", "--continuous", "--probe-interval", "100",
           "--output", out]

    def own_terminal():
        os.setsid()
        import fcntl
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    before = termios.tcgetattr(slave)
    proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, preexec_fn=own_terminal,
                            env=dict(os.environ, TERM="xterm"), close_fds=True)
    screen = bytearray()

    def read(seconds, until=None):
        end = time.monotonic() + seconds
        while time.monotonic() < end and proc.poll() is None:
            if until is not None and until in screen:
                return
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                try:
                    screen.extend(os.read(master, 65536))
                except OSError:
                    return

    try:
        read(20, b"keys: q quit")
        text = screen.decode(errors="replace")
        expect("keys: q quit" in text and "q or Ctrl-C ends it" in text, text[-600:], "key help on the terminal")
        during = termios.tcgetattr(slave)
        expect(during[3] & termios.ECHO == 0 and during[3] & termios.ICANON == 0, "lflag %#x" % during[3], "raw input")
        os.write(master, b"\x1bOQ")  # F2: its Q is not the quit key
        read(1.5)
        expect(proc.poll() is None, screen[-400:].decode(errors="replace"), "an escape sequence does not quit")
        os.write(master, b"p")
        read(1.0, b"paused: p resumes")
        expect(b"paused: p resumes" in screen, screen[-600:].decode(errors="replace"), "paused")
        os.write(master, b"pr")
        read(1.5)
        os.write(master, b"q")
        read(10)
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        after = termios.tcgetattr(slave)
        os.close(master)
        os.close(slave)
    expect(proc.returncode == 0, "exit %s: %s" % (proc.returncode, screen[-600:].decode(errors="replace")), "q ends with 0")
    expect(after == before, "%r != %r" % (after, before), "terminal settings restored")
    with open(out, encoding="utf-8") as fh:
        report = json.load(fh)
    m = report["trace_info"]["monitor"]
    sent = [h["sent"] for h in report["trace"]]
    expect(report.get("status") != "cancelled" and m["cycles"] >= 20, "%s %s" % (report.get("status"), m), "normal end")
    expect(len(sent) == 4 and all(0 < x <= m["cycles"] - 10 for x in sent), "sent %s cycles %s" % (sent, m["cycles"]),
           "totals since the reset")


def sc_v6_reject(lab):
    build_topology6()
    nft("r2", "forward", "ip6 daddr %s reject with icmpv6 type admin-prohibited" % TARGET6)
    for protocol in ("icmp", "udp", "tcp"):
        run = trace6(lab, "--max-hops", "12", *proto_args(protocol))
        expect(run.info.get("stop_reason") == "unreachable", run, protocol + ": expected unreachable")
        expect(len(run.hops) == 3 and run.hops[2].get("annotation") == "!X", run, protocol + ": !X at hop 3")
        expect(run.hops[2].get("addr") == V6_R2 and run.hops[2].get("reached") is False, run, "reject from r2")
        expect_verdict(run, "filtered", "administratively prohibited (!X)")


def sc_v6_firewall_port_unreachable(lab):
    """nft's default reject: ICMPv6 code 4, a filter in ICMP and TCP mode."""
    build_topology6()
    nft("r2", "forward", "ip6 daddr %s reject" % TARGET6)
    for protocol in ("icmp", "tcp"):
        run = trace6(lab, "--max-hops", "12", *proto_args(protocol))
        expect(run.info.get("stop_reason") == "unreachable", run, protocol + ": expected unreachable")
        expect(run.hops[-1].get("annotation") == "!4" and run.hops[-1].get("reached") is False, run,
               protocol + ": !4 at the filter")
        expect_verdict(run, "filtered", "port unreachable (!4)")


def sc_v6_no_route(lab):
    build_topology6()
    sh("ip", "-6", "-n", "r3", "route", "del", "2001:db8:ffff::/48")
    for protocol in ("icmp", "udp"):
        run = trace6(lab, "--max-hops", "12", *proto_args(protocol))
        expect(run.info.get("stop_reason") == "unreachable", run, "expected unreachable")
        expect(len(run.hops) == 3 and run.hops[2].get("annotation") == "!N", run, "!N at hop 3")
        expect_verdict(run, "unreachable", "(!N)")
    # An IPv4-mapped target is an error, not a silent IPv4 trace.
    proc = subprocess.run([lab.binary, "--no-color", "--traceroute", "::ffff:" + TARGET, *FAST],
                          capture_output=True, text=True, timeout=30)
    if proc.returncode == 0 or "no route to the traceroute target" not in proc.stdout + proc.stderr:
        raise Failure("IPv4-mapped target: exit %d: %s" % (proc.returncode, (proc.stdout + proc.stderr)[-400:]))


def sc_v6_silent_target(lab):
    build_topology6()
    nft("t", "input", "ip6 daddr %s drop" % TARGET6)
    run = trace6(lab, "--protocol", "udp")
    expect(run.info.get("stop_reason") == "gap_limit" and len(run.hops) == 8, run, "3 routers + 5 silent rows")
    expect(all(h.get("received") == 0 and h.get("sent") == 3 for h in run.hops[3:]), run,
           "silent rows get all probes")
    expect_verdict(run, "filtered", "Probes pass hop 3, then nothing answers for 5 hops")


def sc_v6_ecmp(lab, policy):
    """Policy 0 hashes addresses and the flow label, 1 the 5-tuple."""
    build_topology6(ecmp=True)
    sh("sysctl", "-qw", "net.ipv6.fib_multipath_hash_policy=%d" % policy, netns="r1")
    paths = set()
    for protocol in ("udp", "tcp", "icmp") * 3:
        run = trace6(lab, "--max-hops", "10", "--probe-interval", "200", *proto_args(protocol))
        expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "reaches the target")
        hop2 = run.hops[1]
        expect(len(hop2.get("responders", [])) == 1, run, "one flow, one path at the balancer")
        expect(hop2.get("addr") in (V6_R2, V6_R2B), run, "hop 2 is r2 or r2b")
        via_b = hop2.get("addr") == V6_R2B
        paths.add(via_b)
        for hop in run.hops[1:]:
            slow = [rtt >= 40.0 for r in hop.get("responders", []) for rtt in r.get("rtts_ms", [])]
            expect(slow and all(s == via_b for s in slow), run, "hop %d RTTs match the path" % hop["ttl"])
    # Nine runs with random flows: all on one side has probability 1/256.
    if len(paths) != 2:
        print("note v6-ecmp policy %d: every run took the same path" % policy)


def sc_v6_open_ports(lab):
    """UDP data replies (serial mode) and a SYN-ACK."""
    build_topology6(delay_ms=30)
    server = subprocess.Popen(
        ["ip", "netns", "exec", "t", sys.executable, "-I", "-c",
         "import socket\n"
         "l=socket.socket(socket.AF_INET6)\n"
         "l.bind(('%s',8080))\n"
         "l.listen(64)\n"
         "s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)\n"
         "s.bind(('%s',33434))\n"
         "while True:\n"
         "    d,a=s.recvfrom(2048)\n"
         "    s.sendto(b'pong',a)\n" % (TARGET6, TARGET6)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.3)
        for args, kind in ((("--protocol", "udp"), "udp-reply"),
                           (("--protocol", "tcp", "--destination-port", "8080"), "tcp-syn-ack")):
            run = trace6(lab, "--max-hops", "10", *args)
            expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "reached at 4")
            expect(run.hops[3]["responders"][0].get("reply") == kind, run, kind)
            expect(all(h.get("loss_pct") == 0 and h.get("sent") == 3 for h in run.hops), run, "exact, no loss")
    finally:
        server.kill()
        server.wait()


def sc_v6_rfc5837(lab):
    """The kernel's own extension over ICMPv6: length in 64-bit words."""
    mask = "/proc/sys/net/ipv6/icmp/errors_extension_mask"
    if not os.path.exists(mask):
        raise ScenarioSkip("kernel without %s" % mask)
    build_topology6()
    sh("ip", "-n", "r2", "link", "set", "a0", "mtu", "1400")
    for n in ("r1", "r2"):
        sh("sysctl", "-qw", "net.ipv6.icmp.errors_extension_mask=1", netns=n)
    for protocol in ("icmp", "udp", "tcp"):
        run = trace6(lab, "--max-hops", "10", *proto_args(protocol))
        expect_clean6(run)
        for hop, ns, mtu in ((run.hops[0], "r1", 1500), (run.hops[1], "r2", 1400)):
            link = json.loads(sh("ip", "-n", ns, "-j", "addr", "show", "a0").stdout)[0]
            own = [a["local"] for a in link["addr_info"] if a["family"] == "inet6"]
            got = hop["responders"][0].get("interfaces") or [{}]
            expect(len(got) == 1 and got[0].get("role") == "incoming" and got[0].get("name") == "a0" and
                   got[0].get("ifindex") == link["ifindex"] and got[0].get("mtu") == mtu and
                   got[0].get("addr") in own, run, "hop %d interfaces %r" % (hop["ttl"], got))
        expect(not run.hops[2]["responders"][0].get("interfaces"), run, "r3 sends no interface object")


def sc_v6_both_families(lab):
    """IPv4 and IPv6 traces at once never take each other's replies."""
    build_topology6()
    procs = []
    try:
        for i, (target, protocol) in enumerate(((TARGET6, "icmp"), (TARGET, "icmp"), (TARGET6, "udp"))):
            out = os.path.join(lab.workdir, "both%d.json" % i)
            cmd = [lab.binary, "--no-color", "--traceroute", target, *FAST, "--max-hops", "10",
                   *proto_args(protocol), "--output", out]
            procs.append((target, out, subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                                        text=True)))
        for target, out, proc in procs:
            stdout, _ = proc.communicate(timeout=60)
            if proc.returncode != 0:
                raise Failure("run to %s exit %d: %s" % (target, proc.returncode, stdout[-800:]))
            with open(out, encoding="utf-8") as fh:
                run = Run([], subprocess.CompletedProcess([], 0, "", ""), 0.0, json.load(fh))
            expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "reached " + target)
            own = (V6_R1, V6_R2, V6_R3, TARGET6) if target == TARGET6 else (R1, R2, R3, TARGET)
            for hop, addr in zip(run.hops, own):
                expect(hop.get("addr") in (addr, ""), run, "no foreign replies")
    finally:
        for _, _, proc in procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def sc_v6_rdns(lab):
    """ip6.arpa names through the local fake server; no ASN query for 2001:db8::/32.
    Also the IPv6 table and the family flags."""
    build_topology6()
    install_resolver("nameserver 127.0.0.1\n")
    log = os.path.join(lab.workdir, "dns.log")
    server = subprocess.Popen([sys.executable, "-I", "-c", DNS_SERVER, log, "v6"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.3)
        run = lab.trace("--timeout", "1000", "--max-hops", "10", "--dns-timeout", "1000", "--ipv6", target=TARGET6)
    finally:
        server.kill()
        server.wait()
    expect(run.info.get("stop_reason") == "destination" and len(run.hops) == 4, run, "reaches the target")
    names = [h.get("hostname", "") for h in run.hops]
    expect(names == ["r1.six.test", "", "", ""], run, "PTR names: %r" % names)
    with open(log, encoding="ascii", errors="replace") as fh:
        queries = fh.read().split("\n")
    expect(not any(q.startswith("16 ") for q in queries), run, "no TXT (ASN) query: %r" % queries)
    lines = run.stdout.split("\n")
    header = next((l for l in lines if "ADDRESS" in l and "HOSTNAME" in l), "")
    first = next((l for l in lines if V6_R1 in l and "r1.six.test" in l), "")
    expect(header and header.index("HOSTNAME") == first.find("r1.six.test"), run, "aligned IPv6 table")


SCENARIOS = {
    "base-icmp": lambda lab: sc_base(lab, "icmp"),
    "base-udp": lambda lab: sc_base(lab, "udp"),
    "base-tcp": lambda lab: sc_base(lab, "tcp"),
    "back-to-back-udp": lambda lab: sc_back_to_back(lab, "udp"),
    "back-to-back-icmp": lambda lab: sc_back_to_back(lab, "icmp"),
    "back-to-back-tcp": lambda lab: sc_back_to_back(lab, "tcp"),
    "many-probes": sc_many_probes,
    "slow-target": sc_slow_target,
    "reject-udp": lambda lab: sc_reject(lab, "udp"),
    "reject-icmp": lambda lab: sc_reject(lab, "icmp"),
    "reject-tcp": lambda lab: sc_reject(lab, "tcp"),
    "firewall-port-unreachable": sc_firewall_port_unreachable,
    "net-unreachable-icmp": lambda lab: sc_net_unreachable(lab, "icmp"),
    "net-unreachable-udp": lambda lab: sc_net_unreachable(lab, "udp"),
    "silent-target": sc_silent_target,
    "ecmp": sc_ecmp,
    "udp-open": sc_udp_open,
    "udp-open-empty": lambda lab: sc_udp_open(lab, reply="b''"),
    "udp-open-large": lambda lab: sc_udp_open(lab, reply="b'x'*5000"),
    "tcp-open": sc_tcp_open,
    "concurrent": sc_concurrent,
    "cancel": sc_cancel,
    "hanging-resolver": sc_hanging_resolver,
    "rdns": sc_rdns,
    "rdns-slow": sc_rdns_slow,
    "max-hops": sc_max_hops,
    "no-route-v6": sc_no_route_v6,
    "middlebox": sc_middlebox,
    "live-keys": sc_live_keys,
    "unpriv-icmp": lambda lab: sc_unpriv_base(lab, "icmp"),
    "unpriv-udp": lambda lab: sc_unpriv_base(lab, "udp"),
    "unpriv-auto": sc_unpriv_auto,
    "unpriv-reject-icmp": lambda lab: sc_unpriv_reject(lab, "icmp"),
    "unpriv-reject-udp": lambda lab: sc_unpriv_reject(lab, "udp"),
    "unpriv-pmtu": lambda lab: sc_unpriv_pmtu(lab, False),
    "unpriv-pmtu-v6": lambda lab: sc_unpriv_pmtu(lab, True),
    "unpriv-continuous": sc_unpriv_continuous,
    "unpriv-udp-open": sc_unpriv_udp_open,
    "unpriv-filtermap": sc_unpriv_filter_map,
    "rfc5837-udp": lambda lab: sc_rfc5837(lab, "udp"),
    "rfc5837-icmp": lambda lab: sc_rfc5837(lab, "icmp"),
    "rate-limited-router": sc_rate_limited_router,
    "path-loss": sc_path_loss,
    "loss-burst": sc_loss_burst,
    "pmtu": lambda lab: sc_pmtu(lab, False),
    "pmtu-black-hole": lambda lab: sc_pmtu_black_hole(lab, False),
    "pmtu-off": sc_pmtu_off,
    "v6-pmtu": lambda lab: sc_pmtu(lab, True),
    "v6-pmtu-black-hole": lambda lab: sc_pmtu_black_hole(lab, True),
    "paths": lambda lab: sc_paths(lab, False),
    "paths-single": sc_paths_single,
    "paths-failed": sc_paths_failed,
    "v6-paths": lambda lab: sc_paths(lab, True),
    "filter-map": sc_filter_map,
    "v6-filter-map": sc_v6_filter_map,
    "continuous-icmp": lambda lab: sc_continuous(lab, "icmp"),
    "continuous-udp": lambda lab: sc_continuous(lab, "udp"),
    "continuous-tcp": lambda lab: sc_continuous(lab, "tcp"),
    "v6-continuous": lambda lab: sc_continuous(lab, "udp", True),
    "continuous-udp-data": sc_continuous_udp_data,
    "continuous-outage": sc_continuous_outage,
    "continuous-cancel": sc_continuous_cancel,
    "route-change": sc_route_change,
    "v6-base-icmp": lambda lab: sc_v6_base(lab, "icmp"),
    "v6-base-udp": lambda lab: sc_v6_base(lab, "udp"),
    "v6-base-tcp": lambda lab: sc_v6_base(lab, "tcp"),
    "v6-reject": sc_v6_reject,
    "v6-firewall-port-unreachable": sc_v6_firewall_port_unreachable,
    "v6-no-route": sc_v6_no_route,
    "v6-silent-target": sc_v6_silent_target,
    "v6-ecmp-flow-label": lambda lab: sc_v6_ecmp(lab, 0),
    "v6-ecmp-ports": lambda lab: sc_v6_ecmp(lab, 1),
    "v6-open-ports": sc_v6_open_ports,
    "v6-rfc5837": sc_v6_rfc5837,
    "v6-both-families": sc_v6_both_families,
    "v6-rdns": sc_v6_rdns,
}


# ---------------------------------------------------------------- plumbing

def cap_eff():
    with open("/proc/self/status", encoding="ascii") as fh:
        for line in fh:
            if line.startswith("CapEff:"):
                return int(line.split()[1], 16)
    return 0


def inner(binary, name):
    """Runs one scenario; already inside the namespaces."""
    caps = cap_eff()
    if not (caps >> 13) & 1 or not (caps >> 12) & 1:  # CAP_NET_RAW, CAP_NET_ADMIN
        print("SKIP: no CAP_NET_RAW/CAP_NET_ADMIN in the lab namespace (CapEff=%x)" % caps)
        return SKIP
    # The new PID namespace needs its own /proc: otherwise /proc/<pid> shows
    # host processes, and LeakSanitizer (ASan lab runs) stops the wrong task
    # list or fails with "Can't open /proc/<pid>/task".
    sh("mount", "-t", "proc", "proc", "/proc")
    sh("mount", "-t", "tmpfs", "tmpfs", "/run")
    os.makedirs("/run/netns", exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="dn-lab-", dir="/run")
    # A copy has no file capabilities, which would clear the ambient ones on exec.
    copy = os.path.join(workdir, "dark_nexus")
    shutil.copyfile(binary, copy)
    os.chmod(copy, 0o755)
    lab = Lab(copy, workdir)
    try:
        SCENARIOS[name](lab)
    except ScenarioSkip as err:
        print("skip %s: %s" % (name, err))
        return 0
    except Failure as err:
        print("FAIL %s: %s" % (name, err))
        return 1
    except (LabError, subprocess.TimeoutExpired) as err:
        print("ERROR %s: %s" % (name, err))
        return 2
    print("ok   %s" % name)
    return 0


def outer(binary, names, report_only):
    if not sys.platform.startswith("linux"):
        print("SKIP: Linux only")
        return SKIP
    for tool in ("unshare", "ip", "tc", "nft", "sysctl", "mount"):
        if shutil.which(tool) is None:
            print("SKIP: %s not found" % tool)
            return SKIP
    probe = subprocess.run(["unshare", "-U", "--map-user=%d" % os.getuid(), "--map-group=%d" % os.getgid(),
                            "--keep-caps", "-n", "-m", "-p", "-f", "true"], capture_output=True, text=True)
    if probe.returncode != 0:
        print("SKIP: unprivileged user namespaces unavailable: " + probe.stderr.strip()[:200])
        return SKIP
    failed = []
    for name in names:
        # -p -f --kill-child: every process of a scenario dies with it.
        cmd = ["unshare", "-U", "--map-user=%d" % os.getuid(), "--map-group=%d" % os.getgid(), "--keep-caps",
               "-n", "-m", "--propagation", "private", "-p", "-f", "--kill-child",
               sys.executable, "-I", os.path.abspath(__file__), "--inner", binary, name]
        start = time.monotonic()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
            output = (proc.stdout + proc.stderr).strip()
            code = proc.returncode
        except subprocess.TimeoutExpired:
            output, code = "TIMEOUT %s" % name, 2
        print("%s  (%.1f s)" % (output, time.monotonic() - start), flush=True)
        if code == SKIP:
            return SKIP
        if code != 0:
            failed.append(name)
    print("%d/%d scenarios passed" % (len(names) - len(failed), len(names)))
    if failed and not report_only:
        print("failed: " + ", ".join(failed))
        return 1
    return 0


def main(argv):
    if len(argv) >= 4 and argv[1] == "--inner":
        return inner(argv[2], argv[3])
    if "--list" in argv:
        print("\n".join(SCENARIOS))
        return 0
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__)
        return 2
    binary = os.path.abspath(argv[1])
    names = list(SCENARIOS)
    if "--only" in argv:
        wanted = argv[argv.index("--only") + 1].split(",")
        unknown = [n for n in wanted if n not in SCENARIOS]
        if unknown:
            print("unknown scenario: " + ", ".join(unknown))
            return 2
        names = wanted
    return outer(binary, names, "--report-only" in argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv))

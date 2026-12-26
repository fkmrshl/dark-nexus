// Trace analyzer tests: each verdict and finding kind from hand-built hops,
// plus robustness against unordered, partial or nonsensical (loaded) reports.
#include "../include/trace_analyze.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <string>
#include <vector>

namespace {

#define CHECK(cond)                                                                       \
    do {                                                                                  \
        if (!(cond)) {                                                                    \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            std::abort();                                                                 \
        }                                                                                 \
    } while (0)

TraceHop hop(int ttl, int sent, int received, double rtt, const std::string& reply = "time-exceeded") {
    TraceHop h;
    h.ttl = ttl;
    h.sent = sent;
    h.received = received;
    h.loss_pct = sent > 0 ? 100.0 * (sent - received) / sent : 0.0;
    if (received > 0) {
        h.addr = "192.0.2." + std::to_string(ttl);
        h.min_rtt_ms = rtt;
        h.avg_rtt_ms = rtt + 0.5;
        TraceResponder r;
        r.addr = h.addr;
        r.replies = received;
        r.reply = reply;
        h.responders.push_back(r);
    }
    return h;
}

TraceHop dest(int ttl, int sent, int received, double rtt, const std::string& reply) {
    TraceHop h = hop(ttl, sent, received, rtt, reply);
    h.reached = received > 0;
    return h;
}

TraceReport report(const std::string& protocol, const std::string& stop, int port = 0) {
    TraceReport r;
    r.protocol = protocol;
    r.stop_reason = stop;
    r.port = port;
    r.timeout_ms = 1000;
    r.max_hops = 30;
    return r;
}

bool contains(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

std::vector<const TraceFinding*> of_kind(const TraceAnalysis& a, const std::string& kind) {
    std::vector<const TraceFinding*> out;
    for (const auto& f : a.findings)
        if (f.kind == kind) out.push_back(&f);
    return out;
}

void clean_path() {
    const auto a = analyze_trace(report("icmp", "destination"),
                                 {hop(1, 3, 3, 1), hop(2, 3, 3, 2), hop(3, 3, 3, 3), dest(4, 3, 3, 4, "echo-reply")});
    CHECK(a.verdict == "clean" && a.findings.empty());
    CHECK(contains(a.summary, "Destination reached at hop 4") && contains(a.summary, "no packet loss"));
    CHECK(!contains(a.summary, "rate limiting"));
}

// The real-network case: ICMP probes lose 2 of 3 at mid-path routers while
// the path itself loses nothing. This must not be called packet loss.
void rate_limited_routers() {
    const auto a = analyze_trace(report("icmp", "destination"),
                                 {hop(1, 3, 3, 1), hop(2, 3, 1, 9), hop(3, 3, 1, 10), hop(4, 3, 3, 11),
                                  dest(5, 3, 3, 12, "echo-reply")});
    CHECK(a.verdict == "clean" && of_kind(a, "loss").empty());
    const auto rl = of_kind(a, "rate_limited");
    CHECK(rl.size() == 2U && rl[0]->ttl == 2 && rl[1]->ttl == 3 && rl[0]->severity == "info");
    CHECK(contains(rl[0]->text, "67%") && contains(rl[0]->text, "not packet loss"));
    CHECK(contains(a.summary, "rate limiting, not loss"));
}

void persistent_loss() {
    // Loss starts at hop 3 and carries on; hop 2 answers all.
    auto a = analyze_trace(report("udp", "destination", 33434),
                           {hop(1, 10, 10, 1), hop(2, 10, 10, 2), hop(3, 10, 7, 3), hop(4, 10, 8, 4),
                            dest(5, 10, 7, 5, "port-unreachable")});
    CHECK(a.verdict == "loss");
    auto loss = of_kind(a, "loss");
    CHECK(loss.size() == 1U && loss[0]->ttl == 3 && loss[0]->severity == "warning");
    CHECK(contains(loss[0]->text, "from hop 3 (30%)") && contains(loss[0]->text, "destination (30%)"));
    CHECK(!contains(loss[0]->text, "--probes"));
    CHECK(contains(a.summary, "lost from hop 3 on (destination 30%)"));
    // Hop 3 loses more than hop 4 and the destination, but the loss persists:
    // only the excess over later hops is called rate limiting.
    auto rl = of_kind(a, "rate_limited");
    CHECK(rl.size() == 1U && rl[0]->ttl == 3 && contains(rl[0]->text, "the difference is not packet loss"));

    // A silent router inside the lossy stretch neither starts nor breaks it.
    a = analyze_trace(report("icmp", "destination"),
                      {hop(1, 3, 3, 1), hop(2, 3, 2, 2), hop(3, 3, 0, 0), hop(4, 3, 2, 4), dest(5, 3, 2, 5, "echo-reply")});
    loss = of_kind(a, "loss");
    CHECK(a.verdict == "loss" && loss.size() == 1U && loss[0]->ttl == 2);
    CHECK(contains(loss[0]->text, "--probes 10"));  // 3 probes: weak evidence
    CHECK(of_kind(a, "silent_hop").size() == 1U);
}

// Hops 1..6 with 5 probes each, one probe every 40 ms, a round per second;
// `lost(round, ttl)` picks the lost ones.
template <typename Lost>
std::vector<TraceHop> timed(const Lost& lost, int hops = 6) {
    std::vector<TraceHop> out;
    for (int ttl = 1; ttl <= hops; ++ttl) {
        std::vector<TraceProbe> log;
        int received = 0;
        for (int round = 0; round < 5; ++round) {
            const bool gone = lost(round, ttl);
            if (!gone) ++received;
            log.push_back({1000.0 * round + 40.0 * (ttl - 1), gone ? -1.0 : static_cast<double>(ttl)});
        }
        out.push_back(ttl == hops ? dest(ttl, 5, received, ttl, "echo-reply") : hop(ttl, 5, received, ttl));
        out.back().probe_log = log;
    }
    return out;
}

void loss_bursts() {
    // The real-network case: every hop from 3 on loses exactly one probe, all in the second round.
    const auto round = [](int r, int ttl) { return r == 1 && ttl >= 3; };
    auto hops = timed(round);
    auto a = analyze_trace(report("icmp", "destination"), hops);
    auto loss = of_kind(a, "loss");
    CHECK(a.verdict == "loss" && loss.size() == 1U && loss[0]->ttl == 3);
    CHECK(contains(loss[0]->text, "4 of the 4 lost probes were sent between 1.1 s and 1.2 s of the trace"));
    CHECK(contains(loss[0]->text, "not steady packet loss") && !contains(loss[0]->text, "starts there"));
    CHECK(contains(loss[0]->text, "--protocol udp"));
    CHECK(contains(a.summary, "lost from hop 3 on (destination 20%), most of them in one short interval."));
    a = analyze_trace(report("udp", "destination", 33434), hops);
    CHECK(contains(of_kind(a, "loss")[0]->text, "not steady") && !contains(of_kind(a, "loss")[0]->text, "--protocol udp"));

    // One more loss elsewhere does not hide it.
    a = analyze_trace(report("icmp", "destination"), timed([&](int r, int ttl) { return round(r, ttl) || (r == 3 && ttl == 4); }));
    CHECK(contains(of_kind(a, "loss")[0]->text, "4 of the 5 lost probes"));

    // The same number of losses spread over the rounds is steady loss.
    const auto spread = [](int r, int ttl) { return ttl >= 3 && r == ttl - 2; };
    a = analyze_trace(report("udp", "destination", 33434), timed(spread));
    CHECK(contains(of_kind(a, "loss")[0]->text, "): packet loss on the path starts there."));
    CHECK(contains(a.summary, "(destination 20%)."));
    a = analyze_trace(report("icmp", "destination"), timed(spread));
    CHECK(contains(of_kind(a, "loss")[0]->text, "or a device there limits ICMP probes. Compare with --protocol udp"));

    // Two hops, or most of the trace lost: no claim about an interruption.
    a = analyze_trace(report("udp", "destination", 33434), timed(round, 4));
    CHECK(!contains(of_kind(a, "loss")[0]->text, "not steady"));
    a = analyze_trace(report("udp", "destination", 33434), timed([](int r, int ttl) { return ttl >= 3 && r >= 1 && r <= 3; }));
    CHECK(!contains(of_kind(a, "loss")[0]->text, "not steady"));

    // Dense losses over more than half of the trace are not a short interval.
    a = analyze_trace(report("udp", "destination", 33434),
                      timed([](int r, int ttl) { return ttl >= 3 && r >= 1 && r <= 3 && (r == 1 || ttl != 4); }));
    CHECK(!contains(of_kind(a, "loss")[0]->text, "not steady"));

    // Loaded reports: no log, a log of another length, nonsense times.
    for (int kind = 0; kind < 4; ++kind) {
        auto broken = hops;
        auto& log = broken[3].probe_log;
        if (kind == 0) log.clear();
        else if (kind == 1) log.push_back({1.0, 1.0});
        else log[0].at_ms = kind == 2 ? std::numeric_limits<double>::quiet_NaN() : -1.0;
        a = analyze_trace(report("udp", "destination", 33434), broken);
        CHECK(contains(of_kind(a, "loss")[0]->text, "packet loss on the path starts there"));
    }
}

void loss_only_at_destination() {
    auto a = analyze_trace(report("udp", "destination", 33434),
                           {hop(1, 3, 3, 1), hop(2, 3, 3, 2), dest(3, 3, 2, 3, "port-unreachable")});
    auto loss = of_kind(a, "loss");
    CHECK(a.verdict == "loss" && loss.size() == 1U && loss[0]->ttl == 3);
    CHECK(contains(loss[0]->text, "answered 2 of 3") && contains(loss[0]->text, "hop 2 before it answered all"));
    CHECK(contains(loss[0]->text, "ICMP rate limit"));
    a = analyze_trace(report("tcp", "destination", 443),
                      {hop(1, 3, 3, 1), dest(2, 3, 2, 3, "tcp-syn-ack")});
    loss = of_kind(a, "loss");
    CHECK(loss.size() == 1U && !contains(loss[0]->text, "ICMP rate limit"));
    CHECK(contains(a.summary, "TCP port 443 is open"));
    // The destination as the only responding hop.
    a = analyze_trace(report("icmp", "destination"), {dest(1, 3, 1, 1, "echo-reply")});
    loss = of_kind(a, "loss");
    CHECK(loss.size() == 1U && !contains(loss[0]->text, "before it"));
}

void silent_and_late() {
    auto a = analyze_trace(report("icmp", "destination"),
                           {hop(1, 3, 3, 1), hop(2, 3, 0, 0), hop(3, 3, 0, 0), hop(4, 3, 3, 4), hop(5, 3, 0, 0),
                            dest(6, 3, 3, 6, "echo-reply")});
    const auto silent = of_kind(a, "silent_hop");
    CHECK(a.verdict == "clean" && silent.size() == 2U);
    CHECK(silent[0]->ttl == 2 && contains(silent[0]->text, "Hops 2-3 do not answer"));
    CHECK(silent[1]->ttl == 5 && contains(silent[1]->text, "Hop 5 does not answer"));

    TraceHop slow = hop(2, 3, 2, 2);
    slow.late = 1;
    a = analyze_trace(report("icmp", "destination"), {hop(1, 3, 3, 1), slow, dest(3, 3, 3, 3, "echo-reply")});
    const auto late = of_kind(a, "late");
    CHECK(late.size() == 1U && late[0]->ttl == 2 && contains(late[0]->text, "1 reply from hop 2") &&
          contains(late[0]->text, "1000 ms") && contains(late[0]->text, "--timeout"));
}

void rtt_steps() {
    // A spike at hop 3 that later hops do not carry.
    auto a = analyze_trace(report("icmp", "destination"),
                           {hop(1, 3, 3, 1), hop(2, 3, 3, 2), hop(3, 3, 3, 80), hop(4, 3, 3, 3),
                            dest(5, 3, 3, 4, "echo-reply")});
    CHECK(of_kind(a, "rtt_spike").size() == 1U && of_kind(a, "rtt_spike")[0]->ttl == 3);
    CHECK(of_kind(a, "rtt_jump").empty() && contains(of_kind(a, "rtt_spike")[0]->text, "78.0 ms slower than hop 2"));
    // A lasting jump at hop 3: reported once, not again for later hops.
    a = analyze_trace(report("icmp", "destination"),
                      {hop(1, 3, 3, 1), hop(2, 3, 3, 2), hop(3, 3, 3, 80), hop(4, 3, 3, 81),
                       dest(5, 3, 3, 82, "echo-reply")});
    const auto jump = of_kind(a, "rtt_jump");
    CHECK(jump.size() == 1U && jump[0]->ttl == 3 && of_kind(a, "rtt_spike").empty());
    CHECK(contains(jump[0]->text, "78.0 ms between hop 2 and hop 3 and stays higher"));
    // A jump right at the destination.
    a = analyze_trace(report("icmp", "destination"), {hop(1, 3, 3, 1), dest(2, 3, 3, 60, "echo-reply")});
    CHECK(of_kind(a, "rtt_jump").size() == 1U && contains(of_kind(a, "rtt_jump")[0]->text, "the destination (hop 2)"));
    // Small steps, and steps below half of a large base, are noise.
    a = analyze_trace(report("icmp", "destination"),
                      {hop(1, 3, 3, 1), hop(2, 3, 3, 9), hop(3, 3, 3, 100), hop(4, 3, 3, 140),
                       dest(5, 3, 3, 141, "echo-reply")});
    const auto j2 = of_kind(a, "rtt_jump");
    CHECK(j2.size() == 1U && j2[0]->ttl == 3);  // 9 -> 100 counts, 100 -> 140 (< 50%) does not
    // The step after a spike is measured from the hop before the spike:
    // 10 -> (300) -> 40 is a lasting 30 ms jump between hops 1 and 3.
    a = analyze_trace(report("icmp", "destination"),
                      {hop(1, 3, 3, 10), hop(2, 3, 3, 300), hop(3, 3, 3, 40), dest(4, 3, 3, 41, "echo-reply")});
    CHECK(of_kind(a, "rtt_spike").size() == 1U && of_kind(a, "rtt_spike")[0]->ttl == 2);
    CHECK(of_kind(a, "rtt_jump").size() == 1U &&
          contains(of_kind(a, "rtt_jump")[0]->text, "30.0 ms between hop 1 and hop 3"));
}

void not_reached() {
    // Silent tail after the last router: filtered.
    std::vector<TraceHop> hops = {hop(1, 3, 3, 1), hop(2, 3, 3, 2), hop(3, 3, 3, 3)};
    for (int t = 4; t <= 8; ++t) hops.push_back(hop(t, 3, 0, 0));
    auto a = analyze_trace(report("icmp", "gap_limit"), hops);
    CHECK(a.verdict == "filtered" && contains(a.summary, "Probes pass hop 3, then nothing answers for 5 hops"));
    CHECK(contains(a.summary, "ICMP probes") && contains(a.summary, "--protocol tcp"));
    CHECK(of_kind(a, "silent_hop").empty());  // nothing answers after them
    a = analyze_trace(report("tcp", "gap_limit", 80), hops);
    CHECK(contains(a.summary, "--protocol icmp"));

    // Unreachable codes.
    auto unreach = [](const std::string& code, int mtu = 0) {
        TraceHop h = hop(3, 3, 3, 3, "unreachable");
        h.annotation = code;
        h.mtu = mtu;
        return analyze_trace(report("udp", "unreachable", 33434), {hop(1, 3, 3, 1), hop(2, 3, 3, 2), h});
    };
    a = unreach("!X");
    CHECK(a.verdict == "filtered" && contains(a.summary, "Hop 3 rejects") && contains(a.summary, "(!X)") &&
          contains(a.summary, "UDP probes"));
    CHECK(unreach("!C").verdict == "filtered" && unreach("!3").verdict == "filtered" &&
          unreach("!4").verdict == "filtered" && unreach("!4").summary.find("(!4)") != std::string::npos);
    a = unreach("!N");
    CHECK(a.verdict == "unreachable" && contains(a.summary, "no route to the destination network (!N)"));
    CHECK(contains(unreach("!H").summary, "(!H)"));
    CHECK(contains(unreach("!F", 1400).summary, "next-hop MTU 1400"));
    CHECK(contains(unreach("!14").summary, "unreachable from hop 3 (!14)"));
    a = unreach("!\x1b[2J");  // a loaded report: unknown text is not copied
    CHECK(a.verdict == "unreachable" && !contains(a.summary, "\x1b") && contains(a.summary, "from hop 3."));

    // A router refuses the probes for the hops after it: it is named by its own
    // hop, and what it refused did not pass a silent hop.
    const auto refused = [](std::vector<TraceHop> rows, const std::string& addr) {
        TraceHop h = hop(static_cast<int>(rows.size()) + 1, 3, 3, 3, "unreachable");
        h.annotation = "!X";
        h.addr = h.responders[0].addr = addr;
        rows.push_back(h);
        return analyze_trace(report("tcp", "unreachable", 443), rows);
    };
    CHECK(contains(refused({hop(1, 3, 3, 1), hop(2, 3, 3, 2)}, "192.0.2.2").summary, "Hop 2 rejects"));
    CHECK(contains(refused({hop(1, 3, 3, 1), hop(2, 3, 3, 2)}, "192.0.2.77").summary, "Hop 3 rejects"));
    CHECK(of_kind(refused({hop(1, 3, 3, 1), hop(2, 3, 0, 0)}, "192.0.2.77"), "silent_hop").empty());
    CHECK(of_kind(refused({hop(1, 3, 3, 1), hop(2, 3, 0, 0), hop(3, 3, 0, 0)}, "192.0.2.1"), "silent_hop").empty());
    a = refused({hop(1, 3, 3, 1), hop(2, 3, 0, 0), hop(3, 3, 0, 0)}, "192.0.2.77");
    CHECK(of_kind(a, "silent_hop").size() == 1U && contains(of_kind(a, "silent_hop")[0]->text, "Hop 2 does not answer"));

    // Max hops while routers still answer.
    a = analyze_trace(report("udp", "max_hops"), {hop(1, 3, 3, 1), hop(2, 3, 3, 2)});
    CHECK(a.verdict == "not_reached" && contains(a.summary, "--max-hops 30"));
    // Nothing answered at all.
    a = analyze_trace(report("udp", "gap_limit"), {hop(1, 3, 0, 0), hop(2, 3, 0, 0)});
    CHECK(a.verdict == "no_reply");
    // Interrupted.
    a = analyze_trace(report("udp", "cancelled"), {hop(1, 3, 3, 1)});
    CHECK(a.verdict == "incomplete" && contains(a.summary, "interrupted"));
    CHECK(analyze_trace(report("udp", "error"), {}).verdict == "incomplete");
}

void port_states() {
    CHECK(contains(analyze_trace(report("tcp", "destination", 22), {dest(1, 3, 3, 1, "tcp-rst")}).summary,
                   "TCP port 22 is closed"));
    CHECK(contains(analyze_trace(report("udp", "destination", 53), {dest(1, 3, 3, 1, "udp-reply")}).summary,
                   "UDP port 53 answered"));
    CHECK(!contains(analyze_trace(report("udp", "destination", 53), {dest(1, 3, 3, 1, "port-unreachable")}).summary,
                    "port 53"));
}

// Loaded reports can hold anything: unordered rows, unmeasured rows,
// NaN or negative numbers, more replies than probes, rows after the target.
void robustness() {
    const double nan = std::numeric_limits<double>::quiet_NaN();
    TraceHop odd = hop(2, 3, 5, nan);
    odd.avg_rtt_ms = std::numeric_limits<double>::infinity();
    TraceHop negative = hop(3, 3, -4, 1);
    TraceHop unmeasured = hop(4, 0, 0, 0);
    TraceHop after = hop(9, 3, 1, 1);  // beyond the destination: ignored
    std::vector<TraceHop> hops = {after, dest(5, 3, 3, 5, "echo-reply"), unmeasured, negative, odd, hop(1, 3, 3, 1)};
    auto a = analyze_trace(report("bogus\x1b", "destination"), hops);
    CHECK(a.verdict == "clean" && contains(a.summary, "hop 5"));
    for (const auto& f : a.findings) CHECK(f.ttl <= 5);
    CHECK(analyze_trace(TraceReport{}, {}).verdict == "no_reply");
    TraceHop huge = hop(1, std::numeric_limits<int>::max(), 1, 1e300);
    a = analyze_trace(report("icmp", "destination"), {huge, dest(2, 3, 3, -1, "echo-reply")});
    CHECK(a.verdict == "clean");
}

void path_mtu() {
    const std::vector<TraceHop> hops = {hop(1, 3, 3, 1), dest(2, 3, 3, 2, "echo-reply")};
    TraceReport r = report("icmp", "destination");
    r.path_mtu.mtu = 1400;
    r.path_mtu.failed = 1412;
    for (const char* status : {"", "ok", "unknown", "skipped"}) {
        r.path_mtu.status = status;
        CHECK(analyze_trace(r, hops).findings.empty());
    }
    r.path_mtu.status = "black_hole";
    const auto a = analyze_trace(r, hops);
    CHECK(a.verdict == "clean" && a.findings.size() == 1U && a.findings[0].kind == "mtu_black_hole");
    CHECK(a.findings[0].severity == "warning" && a.findings[0].ttl == 0 && contains(a.findings[0].text, "1412 bytes"));
}

void several_addresses() {
    std::vector<TraceHop> hops = {hop(1, 3, 3, 1), hop(2, 3, 3, 2), dest(3, 3, 3, 3, "echo-reply")};
    hops[1].responders.push_back(hops[1].responders[0]);
    hops[1].responders[1].addr = "192.0.2.77";
    const auto a = analyze_trace(report("icmp", "destination"), hops);
    CHECK(a.verdict == "clean" && a.findings.size() == 1U && a.findings[0].kind == "several_addresses");
    CHECK(a.findings[0].ttl == 2 && a.findings[0].severity == "info" && contains(a.findings[0].text, "hop 2 answered from 2 addresses"));
}

}  // namespace

// Quote evidence: a hop whose responders quoted the probe with these changes.
TraceHop quoting(TraceHop h, std::vector<std::string> changes, int quoted_ttl = 1) {
    for (auto& r : h.responders) {
        r.quotes = r.replies;
        r.quote_changes = changes;
        r.quoted_ttl = r.reply == "time-exceeded" ? quoted_ttl : -1;
    }
    return h;
}

void middleboxes() {
    // Remarking between hop 2 and 3, seen to the destination; old reports without quotes say nothing.
    auto a = analyze_trace(report("udp", "destination", 33434),
                           {quoting(hop(1, 3, 3, 1), {}), quoting(hop(2, 3, 3, 2), {}),
                            quoting(hop(3, 3, 3, 3), {"tos"}), hop(4, 3, 0, 0),
                            quoting(hop(5, 3, 3, 5), {"tos", "ip_id"}),
                            quoting(dest(6, 3, 3, 6, "port-unreachable"), {"tos", "ip_id"})});
    auto m = of_kind(a, "middlebox");
    CHECK(m.size() == 2U && m[0]->ttl == 3 && m[1]->ttl == 5 && m[0]->severity == "info");
    CHECK(contains(m[0]->text, "DSCP/ECN byte changed (3 of 3 quoting hops)") &&
          contains(m[0]->text, "between hop 2 and hop 3"));
    CHECK(contains(m[1]->text, "IP identification") && contains(m[1]->text, "between hop 3 and hop 5"));
    CHECK(a.verdict == "clean" && of_kind(a, "tunnel").empty());
    // From the first hop on: the device is before it.
    a = analyze_trace(report("icmp", "destination"),
                      {quoting(hop(1, 3, 3, 1), {"source"}), quoting(hop(2, 3, 3, 2), {"source"}),
                       dest(3, 3, 3, 3, "echo-reply")});
    m = of_kind(a, "middlebox");
    CHECK(m.size() == 1U && contains(m[0]->text, "between this host and hop 1") && contains(m[0]->text, "a NAT"));
    // One router alone: its own quotes, not the path.
    a = analyze_trace(report("icmp", "destination"),
                      {quoting(hop(1, 3, 3, 1), {}), quoting(hop(2, 3, 3, 2), {"length"}), quoting(hop(3, 3, 3, 3), {}),
                       dest(4, 3, 3, 4, "echo-reply")});
    m = of_kind(a, "middlebox");
    CHECK(m.size() == 1U && m[0]->ttl == 2 && contains(m[0]->text, "alters its own quotes"));
    // A router that alters its own quotes does not hide a device further on.
    a = analyze_trace(report("icmp", "destination"),
                      {quoting(hop(1, 3, 3, 1), {}), quoting(hop(2, 3, 3, 2), {"tos"}), quoting(hop(3, 3, 3, 3), {}),
                       quoting(hop(4, 3, 3, 4), {"tos"}), quoting(hop(5, 3, 3, 5), {"tos"}), dest(6, 3, 3, 6, "echo-reply")});
    m = of_kind(a, "middlebox");
    CHECK(m.size() == 2U && m[0]->ttl == 2 && contains(m[0]->text, "alters its own quotes"));
    CHECK(m[1]->ttl == 4 && contains(m[1]->text, "(2 of 2 quoting hops)") && contains(m[1]->text, "between hop 3 and hop 4"));
    // Echo replies quote nothing; a change named there is ignored.
    TraceHop odd = dest(2, 3, 3, 2, "echo-reply");
    odd.responders[0].quote_changes = {"tos"};
    a = analyze_trace(report("icmp", "destination"), {quoting(hop(1, 3, 3, 1), {}), odd});
    CHECK(of_kind(a, "middlebox").empty());
}

void tunnels() {
    const auto a = analyze_trace(report("icmp", "destination"),
                                 {quoting(hop(1, 3, 3, 1), {}), quoting(hop(2, 3, 3, 2), {}, 0),
                                  quoting(hop(3, 3, 3, 3), {}, 2), quoting(hop(4, 3, 3, 4), {}, 3),
                                  quoting(hop(5, 3, 3, 5), {}), quoting(hop(6, 3, 3, 6), {}, 2),
                                  dest(7, 3, 3, 7, "echo-reply")});
    const auto t = of_kind(a, "tunnel");
    CHECK(t.size() == 2U && t[0]->ttl == 3 && t[1]->ttl == 6);
    CHECK(contains(t[0]->text, "Hops 3-4 quote the probe with TTLs 2-3 instead of 1") && contains(t[0]->text, "MPLS"));
    CHECK(contains(t[1]->text, "Hop 6 quotes the probe with TTL 2 instead of 1"));
    CHECK(of_kind(a, "middlebox").empty());
}

int main() {
    several_addresses();
    middleboxes();
    tunnels();
    clean_path();
    rate_limited_routers();
    persistent_loss();
    loss_bursts();
    loss_only_at_destination();
    silent_and_late();
    rtt_steps();
    not_reached();
    port_states();
    robustness();
    path_mtu();
    std::puts("trace_analyze_tests: ok");
    return 0;
}

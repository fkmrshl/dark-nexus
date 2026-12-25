// Filter map and trace comparison: synthetic runs with known differences.
#include "../include/trace_compare.hpp"

#include <cstdio>
#include <cstdlib>
#include <limits>

namespace {

#define CHECK(cond)                                                                        \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);  \
            std::abort();                                                                  \
        }                                                                                  \
    } while (0)

bool contains(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

TraceHop hop(int ttl, const std::string& addr, double rtt = -1.0) {
    TraceHop h;
    h.ttl = ttl;
    h.sent = 3;
    h.addr = addr;
    h.received = addr.empty() ? 0 : 3;
    h.loss_pct = addr.empty() ? 100.0 : 0.0;
    h.min_rtt_ms = rtt < 0.0 && !addr.empty() ? static_cast<double>(ttl) : rtt;
    if (!addr.empty()) {
        TraceResponder r;
        r.addr = addr;
        h.responders.push_back(r);
    }
    return h;
}

const std::string kTarget = "203.0.113.10";

// A trace over `addrs` ("" = silent); the last one is the target when it is kTarget.
TraceRun run(const std::vector<std::string>& addrs, const std::string& protocol = "icmp", int port = 0) {
    TraceRun r;
    r.info.protocol = protocol;
    r.info.port = port;
    r.info.address = kTarget;
    for (std::size_t i = 0; i < addrs.size(); ++i) {
        r.hops.push_back(hop(static_cast<int>(i) + 1, addrs[i]));
        if (addrs[i] == kTarget) {
            r.hops.back().reached = true;
            r.info.reached = true;
            r.info.destination_ttl = static_cast<int>(i) + 1;
        }
    }
    r.info.stop_reason = r.info.reached ? "destination" : "gap_limit";
    return r;
}

TraceRun rejected(const std::vector<std::string>& addrs, const std::string& code, const std::string& protocol, int port) {
    TraceRun r = run(addrs, protocol, port);
    r.hops.back().annotation = code;
    r.info.stop_reason = "unreachable";
    return r;
}

const std::string A = "192.0.2.2", B = "192.0.2.6", C = "192.0.2.10", D = "192.0.2.18";

void filter_map() {
    auto m = build_filter_map({run({A, B, C, kTarget}), run({A, B, C, kTarget}, "udp", 33434), run({A, B, C, kTarget}, "tcp", 443)});
    CHECK(m.summary == "ICMP, UDP 33434 and TCP 443 reach the target: no filter seen." && m.findings.empty());
    CHECK(m.runs.size() == 3U && m.runs[2].outcome == "reached" && m.runs[2].ttl == 4 && m.runs[2].hops.size() == 4U);

    m = build_filter_map({run({A, B, C, kTarget}), run({A, B, "", "", "", "", ""}, "udp", 33434),
                          rejected({A, B, C}, "!X", "tcp", 443), run({A, B, C, "", "", ""}, "tcp", 80)});
    CHECK(m.summary == "ICMP reaches the target; UDP 33434, TCP 443 and TCP 80 do not.");
    CHECK(m.findings.size() == 3U);
    CHECK(m.runs[1].outcome == "silent" && m.runs[1].ttl == 2 && m.runs[1].addr == B);
    CHECK(contains(m.findings[0], "UDP 33434: nothing answers after hop 2 (192.0.2.6), while others get answers up to hop 4"));
    CHECK(m.runs[2].outcome == "rejected" && m.findings[1] == "TCP 443: hop 3 (192.0.2.10) rejects it (!X).");
    CHECK(contains(m.findings[2], "the target, or a filter right before it"));

    // The router at hop 2 rejects the probe meant for hop 3.
    m = build_filter_map({rejected({A, B, B}, "!X", "tcp", 443)});
    CHECK(m.runs[0].ttl == 2 && m.runs[0].hops.size() == 3U && m.findings[0] == "TCP 443: hop 2 (192.0.2.6) rejects it (!X).");
    // That is no answer from hop 3.
    m = build_filter_map({run({A, B, "", ""}), rejected({A, B, B}, "!X", "tcp", 443)});
    CHECK(m.findings[0] == "ICMP: nothing answers after hop 2 (192.0.2.6).");

    m = build_filter_map({rejected({A, B}, "!N", "icmp", 0), run({"", "", ""}, "udp", 33434), run({A, B}, "tcp", 80)});
    CHECK(m.summary == "None of ICMP, UDP 33434 and TCP 80 reaches the target.");
    CHECK(m.runs[0].outcome == "unreachable" && contains(m.findings[0], "reports the target unreachable (!N)"));
    CHECK(m.runs[1].outcome == "no_reply" && m.runs[1].ttl == 0 && m.runs[2].outcome == "not_reached");

    TraceRun cancelled = run({A});
    cancelled.info.stop_reason = "cancelled";
    m = build_filter_map({cancelled});
    CHECK(m.runs[0].outcome == "incomplete" && m.summary == "No protocol was tested to the end.");
    CHECK(build_filter_map({}).runs.empty());

    // Text from a loaded report never reaches the conclusions.
    TraceRun hostile = rejected({A, "x\x1b[2J"}, "!\x1b[2J", "tcp\x1b", 1);
    m = build_filter_map({hostile});
    for (const auto& f : m.findings) CHECK(!contains(f, "\x1b"));
    CHECK(!contains(m.summary, "\x1b"));
    m = build_filter_map({rejected({A, B}, "!\x1b[", "tcp", 1)});
    CHECK(m.findings.size() == 1U && !contains(m.findings[0], "\x1b"));

    // Hops that were never probed (cancelled early) are not silent ones.
    TraceRun unprobed = run({A, B, ""}, "tcp", 80);
    unprobed.hops[2].sent = 0;
    m = build_filter_map({unprobed});
    CHECK(m.runs[0].outcome == "not_reached" && m.runs[0].hops.size() == 2U);

    // UDP gave up on the silent-hop limit (hops 3-4) before hop 6, which ICMP
    // reached through silent hops 3-5: no proof of a filter (load balancing).
    m = build_filter_map({run({A, B, "", "", "", D, "", ""}), run({A, B, "", ""}, "udp", 33434)});
    CHECK(m.runs[1].outcome == "silent" && m.runs[1].ttl == 2);
    CHECK(m.findings.size() == 2U && !contains(m.findings[1], "a filter there drops it"));
    CHECK(contains(m.findings[1], "UDP 33434: nothing answers after hop 2 (192.0.2.6); it stopped after hop 4 on the silent-hop limit") &&
          contains(m.findings[1], "others get answers up to hop 6") && contains(m.findings[1], "--gap-limit"));
    // Any other stop keeps the plain wording.
    TraceRun capped = run({A, B, "", ""}, "udp", 33434);
    capped.info.stop_reason = "max_hops";
    m = build_filter_map({run({A, B, "", "", "", D, "", ""}), capped});
    CHECK(m.findings.size() == 2U && contains(m.findings[1], "a filter there drops it"));
}

const TraceChange* find(const TraceDiff& d, const std::string& kind) {
    for (const auto& c : d.changes)
        if (c.kind == kind) return &c;
    return nullptr;
}

void unchanged() {
    const auto d = compare_traces(run({A, "", C, kTarget}), run({A, "", C, kTarget}));
    CHECK(d.changes.empty() && d.summary == "No differences to the earlier trace.");
    // Silent rows at the end only show where each trace gave up.
    CHECK(compare_traces(run({A, B, "", ""}), run({A, B, "", "", "", "", ""})).changes.empty());
    CHECK(compare_traces(run({}), run({})).changes.empty());
}

void path_changes() {
    auto d = compare_traces(run({A, B, C, kTarget}), run({A, D, C, kTarget}));
    CHECK(d.changes.size() == 1U && d.changes[0].kind == "hop_changed" && d.changes[0].ttl_after == 2);
    CHECK(d.changes[0].text == "hop 2 is 192.0.2.18 now, it was 192.0.2.6." && d.summary == "1 difference to the earlier trace.");

    // One inserted hop: the later ones are the same routers.
    d = compare_traces(run({A, C, kTarget}), run({A, D, C, kTarget}));
    CHECK(d.changes.size() == 2U && d.changes[0].kind == "length" && d.changes[1].kind == "hop_added");
    CHECK(d.changes[1].text == "hop 2 (192.0.2.18) is new.");
    d = compare_traces(run({A, D, C, kTarget}), run({A, C, kTarget}));
    CHECK(find(d, "hop_removed") != nullptr && find(d, "hop_removed")->text == "hop 2 (192.0.2.18) is gone.");
    d = compare_traces(run({A, B, D, kTarget}), run({A, C, kTarget}));
    CHECK(find(d, "hop_changed")->text == "hop 2 (192.0.2.10) replaced hops 2-3 (192.0.2.6, 192.0.2.18).");

    d = compare_traces(run({A, B, C, kTarget}), run({A, "", C, kTarget}));
    CHECK(d.changes.size() == 1U && d.changes[0].kind == "hop_silent");
    d = compare_traces(run({A, "", C, kTarget}), run({A, B, C, kTarget}));
    CHECK(d.changes.size() == 1U && d.changes[0].kind == "hop_answers");

    d = compare_traces(run({A, B, C, kTarget}), run({A, B, C, ""}));
    CHECK(find(d, "target") != nullptr && contains(find(d, "target")->text, "does not answer any more"));
    CHECK(contains(find(compare_traces(run({A, B}), run({A, B, kTarget})), "target")->text, "answers now"));

    // A router that starts or stops refusing the probes; it is not a hop of its own.
    d = compare_traces(run({A, B, "", ""}), rejected({A, B, B}, "!X", "icmp", 0));
    CHECK(d.changes.size() == 1U && d.changes[0].kind == "filter" && d.changes[0].ttl_after == 2 && d.changes[0].ttl_before == 0);
    CHECK(d.changes[0].text == "hop 2 (192.0.2.6) refuses the probes now (!X).");
    d = compare_traces(rejected({A, B, B}, "!X", "icmp", 0), run({A, B, "", ""}));
    CHECK(d.changes.size() == 1U && d.changes[0].text == "hop 2 (192.0.2.6) no longer refuses the probes (!X).");
    d = compare_traces(rejected({A, B}, "!N", "icmp", 0), rejected({A, B}, "!X", "icmp", 0));
    CHECK(d.changes.size() == 1U && d.changes[0].text == "hop 2 (192.0.2.6) refuses the probes (!X), before it was hop 2 (192.0.2.6) (!N).");
    CHECK(compare_traces(rejected({A, B}, "!X", "icmp", 0), rejected({A, B, B}, "!X", "icmp", 0)).changes.empty());
    CHECK(!contains(compare_traces(run({A, B}), rejected({A, B}, "!\x1b[", "icmp", 0)).changes.at(0).text, "\x1b"));
    TraceRun trailing = rejected({A, B, B}, "!X", "icmp", 0);
    trailing.hops.push_back(hop(4, ""));  // sent before the error came
    CHECK(compare_traces(trailing, rejected({A, B}, "!X", "icmp", 0)).changes.empty());
    // An error from the target itself is its answer.
    TraceRun closed = run({A, kTarget});
    closed.hops[1].annotation = "!P";
    CHECK(compare_traces(run({A, kTarget}), closed).changes.empty());

    // A router that answers from two addresses is still the same one.
    TraceRun two = run({A, B, kTarget});
    TraceResponder other;
    other.addr = D;
    two.hops[1].responders.push_back(other);
    CHECK(compare_traces(two, run({A, D, kTarget})).changes.empty());
}

void measurements() {
    TraceRun before = run({A, B, C, kTarget});
    TraceRun after = before;
    // A step of 40 ms from hop 2 on is one change.
    for (std::size_t i = 1; i < 4U; ++i) after.hops[i].min_rtt_ms += 40.0;
    auto d = compare_traces(before, after);
    CHECK(d.changes.size() == 1U && d.changes[0].kind == "rtt" && d.changes[0].ttl_after == 2);
    CHECK(d.changes[0].text == "hop 2 (192.0.2.6) answers in 42.0 ms, it was 2.0 ms.");
    CHECK(compare_traces(after, before).changes.size() == 1U);
    after = before;
    for (auto& h : after.hops) h.min_rtt_ms += 9.0;  // noise
    CHECK(compare_traces(before, after).changes.empty());
    // One slow router: the hops after it did not change.
    after = before;
    after.hops[1].min_rtt_ms = 50.0;
    d = compare_traces(before, after);
    CHECK(d.changes.size() == 1U && d.changes[0].ttl_after == 2);
    after.hops[3].min_rtt_ms = 60.0;
    CHECK(compare_traces(before, after).changes.size() == 2U);
    after = before;
    // On a slow path 10 ms are noise as well: half the round trip is not.
    for (std::size_t i = 0; i < 4U; ++i) {
        before.hops[i].min_rtt_ms = 200.0;
        after.hops[i].min_rtt_ms = 260.0;
    }
    CHECK(compare_traces(before, after).changes.empty());
    before = run({A, B, C, kTarget});
    after = before;
    after.hops[1].min_rtt_ms = std::numeric_limits<double>::quiet_NaN();
    after.hops[1].avg_rtt_ms = std::numeric_limits<double>::infinity();
    CHECK(compare_traces(before, after).changes.empty());

    after = before;
    after.hops[1].loss_pct = 66.0;  // a router limiting its own replies
    CHECK(compare_traces(before, after).changes.empty());
    after.hops[3].loss_pct = 10.0;
    CHECK(compare_traces(before, after).changes.empty());
    after.hops[3].loss_pct = 33.3;
    d = compare_traces(before, after);
    CHECK(d.changes.size() == 1U && d.changes[0].text == "The target loses 33% of probes, it was 0%.");

    after = before;
    before.info.path_mtu.status = after.info.path_mtu.status = "ok";
    before.info.path_mtu.mtu = 1500;
    after.info.path_mtu.mtu = 1400;
    d = compare_traces(before, after);
    CHECK(d.changes.size() == 1U && d.changes[0].text == "Path MTU is 1400, it was 1500.");
    after.info.path_mtu.status = "black_hole";
    CHECK(compare_traces(before, after).changes.size() == 2U);
    after.info.path_mtu.status = "unknown";
    CHECK(compare_traces(before, after).changes.empty());
}

void settings_and_robustness() {
    TraceRun cut = run({A, B});
    for (const char* reason : {"cancelled", "error"}) {
        cut.info.stop_reason = reason;
        CHECK(compare_traces(run({A, B, C, kTarget}), cut).summary == "Not compared: this trace was cut short.");
        const auto late = compare_traces(cut, run({A, B, C, kTarget}));
        CHECK(late.changes.empty() && late.summary == "Not compared: the earlier trace was cut short.");
    }
    TraceRun other = run({A, B, C, kTarget}, "udp", 33434);
    auto d = compare_traces(run({A, B, C, kTarget}), other);
    CHECK(d.changes.size() == 1U && d.changes[0].kind == "settings" && d.summary == "No differences to the earlier trace.");
    other.info.address = "x\x1b[2J";
    d = compare_traces(run({A, B, C, kTarget}), other);
    CHECK(d.changes.size() == 2U);
    for (const auto& c : d.changes) CHECK(!contains(c.text, "\x1b"));

    // A valid literal, a NUL byte and more behind it.
    other.info.address = std::string("192.0.2.1\0\x1b[2J", 14);
    other.hops[1].addr = other.info.address;
    other.hops[1].responders.clear();
    d = compare_traces(run({A, B, C, kTarget}), other);
    CHECK(d.changes.size() == 3U);
    for (const auto& c : d.changes) CHECK(!contains(c.text, "\x1b") && c.text.find('\0') == std::string::npos);

    // Unordered, repeated and absurdly many rows from a file.
    TraceRun wild;
    for (int i = 0; i < 5000; ++i) wild.hops.push_back(hop(5000 - i, i % 2 == 0 ? "\x1b[2J" : ""));
    d = compare_traces(run({A, B, C, kTarget}), wild);
    CHECK(!d.changes.empty() && d.changes.size() < 600U);
    CHECK(build_filter_map({wild}).runs[0].hops.size() == 255U);
    for (const auto& c : d.changes) CHECK(!contains(c.text, "\x1b"));
}

}  // namespace

int main() {
    filter_map();
    unchanged();
    path_changes();
    measurements();
    settings_and_robustness();
    std::puts("trace_compare_tests: ok");
    return 0;
}

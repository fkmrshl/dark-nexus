#include "../include/trace_compare.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cmath>
#include <cstddef>
#include <iomanip>
#include <sstream>
#include <utility>

namespace {

// RTT differences below both limits are noise.
constexpr double kRttFloorMs = 10.0;
constexpr double kRttRatio = 0.5;
constexpr double kLossStep = 20.0;  // percentage points
constexpr std::size_t kMaxRows = 255;
constexpr std::size_t kMaxResponders = 64;  // looked at per hop; the rows are compared pairwise

std::string ip_text(const std::string& addr) {
    unsigned char bytes[16];
    const bool valid = addr.find('\0') == std::string::npos &&
                       (inet_pton(AF_INET, addr.c_str(), bytes) == 1 || inet_pton(AF_INET6, addr.c_str(), bytes) == 1);
    return valid ? addr : std::string("?");
}

// "!X" and the like; anything else in a loaded file is dropped.
std::string code_text(const std::string& a) {
    if (a.size() < 2U || a.size() > 4U || a[0] != '!') return "";
    const bool plain = std::all_of(a.begin() + 1, a.end(), [](char c) { return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'); });
    return plain ? a : std::string();
}

std::string hop_text(const TraceHop& h) {
    return "hop " + std::to_string(h.ttl) + (h.addr.empty() ? std::string(" (silent)") : " (" + ip_text(h.addr) + ")");
}

std::string number(double value, int digits) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(digits) << value;
    return out.str();
}

std::string join(const std::vector<std::string>& items) {
    std::string out;
    for (std::size_t i = 0; i < items.size(); ++i) out += (i == 0U ? "" : i + 1U == items.size() ? " and " : ", ") + items[i];
    return out;
}

bool answers(const TraceHop& h) { return h.received > 0 && !h.addr.empty(); }

std::vector<TraceHop> sorted_rows(const std::vector<TraceHop>& hops) {
    std::vector<TraceHop> rows;
    for (const TraceHop& h : hops)
        if (h.sent > 0) rows.push_back(h);
    std::stable_sort(rows.begin(), rows.end(), [](const TraceHop& a, const TraceHop& b) { return a.ttl < b.ttl; });
    if (rows.size() > kMaxRows) rows.resize(kMaxRows);
    return rows;
}

}  // namespace

std::string trace_run_label(const std::string& protocol, int port) {
    if (protocol == "icmp") return "ICMP";
    if (protocol == "udp") return "UDP " + std::to_string(port);
    if (protocol == "tcp") return "TCP " + std::to_string(port);
    return "unknown";
}

TraceFilterMap build_filter_map(const std::vector<TraceRun>& runs) {
    TraceFilterMap map;
    int farthest = 0;  // hop that answered any run
    // Last hop each run probed and whether it gave up on silent hops.
    std::vector<std::pair<int, bool>> probed;
    for (const TraceRun& run : runs) {
        TraceFilterRun out;
        out.protocol = run.info.protocol;
        out.port = run.info.port;
        const auto rows = sorted_rows(run.hops);
        const TraceHop* last = nullptr;
        const TraceHop* stop = nullptr;
        for (const TraceHop& h : rows) {
            out.hops.push_back(TraceFilterHop{h.ttl, h.addr, h.annotation, h.reached});
            if (answers(h)) last = &h;
            if (!h.annotation.empty()) stop = &h;
            if (h.reached) break;
        }
        const TraceHop* end = last;
        if (run.info.stop_reason == "cancelled" || run.info.stop_reason == "error") {
            out.outcome = "incomplete";
        } else if (run.info.reached) {
            out.outcome = "reached";
        } else if (run.info.stop_reason == "unreachable" && stop != nullptr) {
            end = stop;
            const std::string code = code_text(stop->annotation);
            out.outcome = code == "!X" || code == "!C" || code == "!3" || code == "!4" ? "rejected" : "unreachable";
        } else if (last == nullptr) {
            out.outcome = "no_reply";
        } else {
            out.outcome = last == &rows.back() ? "not_reached" : "silent";
        }
        if (end != nullptr) {
            out.ttl = end->ttl;
            out.addr = end->addr;
            out.annotation = end->annotation;
            // A router rejects probes meant for the hops after it: name its own hop.
            for (const TraceHop& h : rows)
                if (end == stop && !end->addr.empty() && h.addr == end->addr) out.ttl = std::min(out.ttl, h.ttl);
            farthest = std::max(farthest, out.ttl);
        }
        probed.emplace_back(rows.empty() ? 0 : rows.back().ttl, run.info.stop_reason == "gap_limit");
        map.runs.push_back(std::move(out));
    }

    std::vector<std::string> passing;
    std::vector<std::string> blocked;
    int target_ttl = 0;
    for (const TraceFilterRun& run : map.runs) {
        if (run.outcome == "incomplete") continue;
        const std::string label = trace_run_label(run.protocol, run.port);
        (run.outcome == "reached" ? passing : blocked).push_back(label);
        if (run.outcome == "reached") target_ttl = target_ttl == 0 ? run.ttl : std::min(target_ttl, run.ttl);
    }
    for (std::size_t r = 0; r < map.runs.size(); ++r) {
        const TraceFilterRun& run = map.runs[r];
        const std::string label = trace_run_label(run.protocol, run.port);
        const std::string where = "hop " + std::to_string(run.ttl) + " (" + ip_text(run.addr) + ")";
        if (run.outcome == "rejected") {
            map.findings.push_back(label + ": " + where + " rejects it (" + code_text(run.annotation) + ").");
        } else if (run.outcome == "unreachable") {
            const std::string code = code_text(run.annotation);
            map.findings.push_back(label + ": " + where + " reports the target unreachable" +
                                   (code.empty() ? std::string() : " (" + code + ")") + ".");
        } else if (run.outcome == "silent") {
            std::string text = label + ": nothing answers after " + where;
            if (target_ttl > 0 && run.ttl == target_ttl - 1) text += ": the target, or a filter right before it, drops it.";
            // Gave up on silent hops before the hop others reach: under load
            // balancing that run may simply have taken a quieter path.
            else if (farthest > run.ttl && probed[r].second && probed[r].first < farthest)
                text += "; it stopped after hop " + std::to_string(probed[r].first) + " on the silent-hop limit, while others get answers up to hop " +
                        std::to_string(farthest) + ": a filter, or silent routers on another path. A larger --gap-limit tells them apart.";
            else if (farthest > run.ttl) text += ", while others get answers up to hop " + std::to_string(farthest) + ": a filter there drops it.";
            else text += ".";
            map.findings.push_back(std::move(text));
        } else if (run.outcome == "no_reply") {
            map.findings.push_back(label + ": no hop answered.");
        } else if (run.outcome == "not_reached") {
            map.findings.push_back(label + ": still on the way at " + where + ", the hop limit.");
        } else if (run.outcome == "incomplete") {
            map.findings.push_back(label + ": not finished.");
        }
    }
    if (passing.empty() && blocked.empty()) map.summary = "No protocol was tested to the end.";
    else if (blocked.empty()) map.summary = join(passing) + (passing.size() == 1U ? " reaches" : " reach") + " the target: no filter seen.";
    else if (passing.empty()) map.summary = "None of " + join(blocked) + " reaches the target.";
    else map.summary = join(passing) + (passing.size() == 1U ? " reaches" : " reach") + " the target; " + join(blocked) +
                       (blocked.size() == 1U ? " does not." : " do not.");
    return map;
}

namespace {

void change(TraceDiff& d, const char* kind, int before, int after, std::string text) {
    d.changes.push_back(TraceChange{kind, before, after, std::move(text)});
}

// The same router: the two hops share an answering address.
bool same_hop(const TraceHop& a, const TraceHop& b) {
    if (a.addr.empty() || b.addr.empty()) return false;
    if (a.addr == b.addr) return true;
    const std::size_t count_a = std::min(a.responders.size(), kMaxResponders);
    const std::size_t count_b = std::min(b.responders.size(), kMaxResponders);
    for (std::size_t i = 0; i < count_a; ++i)
        for (std::size_t j = 0; j < count_b; ++j)
            if (a.responders[i].addr == b.responders[j].addr && !a.responders[i].addr.empty()) return true;
    return false;
}

using Rows = std::vector<TraceHop>;

std::string range_text(const Rows& rows, std::size_t from, std::size_t to) {
    std::string text = to - from == 1U ? "hop " : "hops ";
    text += std::to_string(rows[from].ttl);
    if (to - from > 1U) text += "-" + std::to_string(rows[to - 1U].ttl);
    text += " (";
    for (std::size_t i = from; i < to; ++i) text += (i == from ? "" : ", ") + (rows[i].addr.empty() ? std::string("*") : ip_text(rows[i].addr));
    return text + ")";
}

// Rows between two common routers (or the ends).
void compare_gap(TraceDiff& d, const Rows& a, std::size_t a0, std::size_t a1, const Rows& b, std::size_t b0, std::size_t b1) {
    const std::size_t na = a1 - a0;
    const std::size_t nb = b1 - b0;
    if (na == nb) {
        for (std::size_t i = 0; i < na; ++i) {
            const TraceHop& x = a[a0 + i];
            const TraceHop& y = b[b0 + i];
            if (x.addr.empty() && y.addr.empty()) continue;
            if (y.addr.empty()) change(d, "hop_silent", x.ttl, y.ttl, hop_text(x) + " no longer answers.");
            else if (x.addr.empty()) change(d, "hop_answers", x.ttl, y.ttl, hop_text(y) + " answers now, it was silent.");
            else change(d, "hop_changed", x.ttl, y.ttl, "hop " + std::to_string(y.ttl) + " is " + ip_text(y.addr) + " now, it was " + ip_text(x.addr) + ".");
        }
        return;
    }
    if (na == 0U) change(d, "hop_added", 0, b[b0].ttl, range_text(b, b0, b1) + (nb == 1U ? " is new." : " are new."));
    else if (nb == 0U) change(d, "hop_removed", a[a0].ttl, 0, range_text(a, a0, a1) + (na == 1U ? " is gone." : " are gone."));
    else change(d, "hop_changed", a[a0].ttl, b[b0].ttl, range_text(b, b0, b1) + " replaced " + range_text(a, a0, a1) + ".");
}

// An error from a router: it did not pass the probe on.
bool refuses(const TraceHop& h) { return !h.annotation.empty() && !h.reached && !h.addr.empty(); }

// Where the trace ended with such an error, by the router's own hop.
struct Refusal {
    int ttl = 0;  // 0: nowhere
    std::string where;
    std::string code;
};

Refusal refusal_of(const Rows& rows) {
    Refusal out;
    if (rows.empty() || !refuses(rows.back())) return out;
    const auto own = std::find_if(rows.begin(), rows.end(), [&](const TraceHop& h) { return h.addr == rows.back().addr; });
    const std::string code = code_text(rows.back().annotation);
    out.ttl = own->ttl;
    out.where = hop_text(*own);
    out.code = code.empty() ? std::string("?") : code;
    return out;
}

double rtt_of(const TraceHop& h) {
    if (std::isfinite(h.min_rtt_ms) && h.min_rtt_ms >= 0.0) return h.min_rtt_ms;
    return std::isfinite(h.avg_rtt_ms) ? h.avg_rtt_ms : -1.0;
}

}  // namespace

TraceDiff compare_traces(const TraceRun& before, const TraceRun& after) {
    TraceDiff d;
    // What a trace cut short did not get to is not missing on the path.
    const auto unfinished = [](const TraceRun& run) { return run.info.stop_reason == "cancelled" || run.info.stop_reason == "error"; };
    if (unfinished(before) || unfinished(after)) {
        d.summary = unfinished(after) ? "Not compared: this trace was cut short." : "Not compared: the earlier trace was cut short.";
        return d;
    }
    // Silent rows after the last answer only show where the trace gave up.
    const auto trimmed = [](const std::vector<TraceHop>& hops) {
        Rows rows = sorted_rows(hops);
        while (!rows.empty() && rows.back().addr.empty()) rows.pop_back();
        return rows;
    };
    Rows a = trimmed(before.hops);
    Rows b = trimmed(after.hops);
    const Refusal refused_a = refusal_of(a);
    const Refusal refused_b = refusal_of(b);
    // A router's errors for the hops after it are not hops of their own.
    for (Rows* rows : {&a, &b})
        while (!rows->empty() && (rows->back().addr.empty() ||
                                  (refuses(rows->back()) && std::any_of(rows->begin(), rows->end() - 1, [&](const TraceHop& h) { return h.addr == rows->back().addr; }))))
            rows->pop_back();

    if (before.info.address != after.info.address)
        change(d, "settings", 0, 0, "The traces go to different addresses: " + ip_text(before.info.address) + " and " + ip_text(after.info.address) + ".");
    const std::string label_a = trace_run_label(before.info.protocol, before.info.port);
    const std::string label_b = trace_run_label(after.info.protocol, after.info.port);
    if (label_a != label_b)
        change(d, "settings", 0, 0, "The traces use different probes (" + label_a + " and " + label_b + "): differences may come from that.");

    if (before.info.reached != after.info.reached)
        change(d, "target", before.info.destination_ttl, after.info.destination_ttl,
               after.info.reached ? "The target answers now, it did not before." : "The target does not answer any more.");
    else if (after.info.reached && before.info.destination_ttl != after.info.destination_ttl)
        change(d, "length", before.info.destination_ttl, after.info.destination_ttl,
               "The path has " + std::to_string(after.info.destination_ttl) + " hops, it had " + std::to_string(before.info.destination_ttl) + ".");

    if (refused_a.ttl == 0 && refused_b.ttl != 0)
        change(d, "filter", 0, refused_b.ttl, refused_b.where + " refuses the probes now (" + refused_b.code + ").");
    else if (refused_a.ttl != 0 && refused_b.ttl == 0)
        change(d, "filter", refused_a.ttl, 0, refused_a.where + " no longer refuses the probes (" + refused_a.code + ").");
    else if (refused_a.where != refused_b.where || refused_a.code != refused_b.code)
        change(d, "filter", refused_a.ttl, refused_b.ttl, refused_b.where + " refuses the probes (" + refused_b.code + "), before it was " +
               refused_a.where + " (" + refused_a.code + ").");

    // Longest common subsequence of routers: an inserted hop is one change and
    // does not make every later hop look different.
    std::vector<std::vector<int>> best(a.size() + 1U, std::vector<int>(b.size() + 1U, 0));
    for (std::size_t i = a.size(); i-- > 0U;)
        for (std::size_t j = b.size(); j-- > 0U;)
            best[i][j] = same_hop(a[i], b[j]) ? best[i + 1U][j + 1U] + 1 : std::max(best[i + 1U][j], best[i][j + 1U]);
    std::vector<std::pair<std::size_t, std::size_t>> common;
    for (std::size_t i = 0, j = 0; i < a.size() && j < b.size();) {
        if (same_hop(a[i], b[j])) common.emplace_back(i++, j++);
        else if (best[i + 1U][j] >= best[i][j + 1U]) ++i;
        else ++j;
    }
    std::size_t i = 0;
    std::size_t j = 0;
    for (const auto& match : common) {
        compare_gap(d, a, i, match.first, b, j, match.second);
        i = match.first + 1U;
        j = match.second + 1U;
    }
    compare_gap(d, a, i, a.size(), b, j, b.size());

    // A step is reported where it starts, not again at every later hop.
    double explained = 0.0;
    for (const auto& match : common) {
        const double x = rtt_of(a[match.first]);
        const double y = rtt_of(b[match.second]);
        if (x < 0.0 || y < 0.0) continue;
        const double delta = y - x;
        const double noise = std::max(kRttFloorMs, kRttRatio * std::min(x, y));
        if (std::abs(delta) < noise) explained = 0.0;  // the step was that router's own
        if (std::abs(delta - explained) < noise) continue;
        explained = delta;
        change(d, "rtt", a[match.first].ttl, b[match.second].ttl,
               hop_text(b[match.second]) + " answers in " + number(y, 1) + " ms, it was " + number(x, 1) + " ms.");
    }

    const auto target_loss = [](const Rows& rows) {
        for (const TraceHop& h : rows)
            if (h.reached) return std::isfinite(h.loss_pct) ? std::min(100.0, std::max(0.0, h.loss_pct)) : 0.0;
        return -1.0;
    };
    const double loss_a = target_loss(a);
    const double loss_b = target_loss(b);
    if (loss_a >= 0.0 && loss_b >= 0.0 && std::abs(loss_a - loss_b) >= kLossStep)
        change(d, "loss", before.info.destination_ttl, after.info.destination_ttl,
               "The target loses " + number(loss_b, 0) + "% of probes, it was " + number(loss_a, 0) + "%.");

    const TracePathMtu& ma = before.info.path_mtu;
    const TracePathMtu& mb = after.info.path_mtu;
    const auto measured = [](const TracePathMtu& m) { return m.mtu > 0 && (m.status == "ok" || m.status == "black_hole"); };
    if (measured(ma) && measured(mb)) {
        if (ma.mtu != mb.mtu) change(d, "mtu", 0, 0, "Path MTU is " + std::to_string(mb.mtu) + ", it was " + std::to_string(ma.mtu) + ".");
        if (ma.status != mb.status)
            change(d, "mtu", 0, 0, mb.status == "ok" ? "The path MTU black hole is gone." : "Large packets vanish now (path MTU black hole).");
    }

    std::size_t real = 0;
    for (const TraceChange& c : d.changes) real += c.kind == "settings" ? 0U : 1U;
    if (real == 0U) d.summary = "No differences to the earlier trace.";
    else d.summary = std::to_string(real) + (real == 1U ? " difference" : " differences") + " to the earlier trace.";
    return d;
}

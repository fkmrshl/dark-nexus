#include "../include/trace_analyze.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <iomanip>
#include <limits>
#include <sstream>
#include <string>
#include <utility>

namespace {

// An RTT step counts when it is at least this large and this share of the
// previous hop's RTT: small steps are queueing noise.
constexpr double kJumpFloorMs = 10.0;
constexpr double kJumpRatio = 0.5;
// Below this many probes a single lost probe is a large percentage.
constexpr int kFirmProbes = 10;
constexpr std::size_t kNone = std::numeric_limits<std::size_t>::max();

bool responding(const TraceHop& h) { return h.sent > 0 && h.received > 0; }

int lost(const TraceHop& h) { return h.sent > h.received && h.received >= 0 ? h.sent - h.received : 0; }

double loss_of(const TraceHop& h) {
    return h.sent > 0 ? 100.0 * static_cast<double>(lost(h)) / static_cast<double>(h.sent) : 0.0;
}

// Path latency estimate of a hop: the minimum RTT, else the average; < 0 when unknown.
double rtt_of(const TraceHop& h) {
    if (std::isfinite(h.min_rtt_ms) && h.min_rtt_ms >= 0.0) return h.min_rtt_ms;
    if (std::isfinite(h.avg_rtt_ms) && h.avg_rtt_ms >= 0.0) return h.avg_rtt_ms;
    return -1.0;
}

std::string pct(double value) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(0) << value << '%';
    return out.str();
}

std::string ms(double value) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(1) << value;
    return out.str();
}

std::string hop_name(int ttl) { return "hop " + std::to_string(ttl); }

// Protocol and annotation come from the report, which may be a loaded file:
// only known values are copied into the text.
std::string protocol_word(const std::string& protocol) {
    if (protocol == "icmp") return "ICMP";
    if (protocol == "udp") return "UDP";
    if (protocol == "tcp") return "TCP";
    return "the";
}

bool known_annotation(const std::string& a) {
    if (a.size() < 2U || a.size() > 4U || a[0] != '!') return false;
    return std::all_of(a.begin() + 1, a.end(), [](char c) {
        return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    });
}

std::string retry_hint(const std::string& protocol) {
    if (protocol == "tcp") return " Another --destination-port or ICMP probes (--protocol icmp) may get through.";
    return " TCP probes to an open port (--protocol tcp --destination-port 443) often get through.";
}

// Most of the lost probes of rows [first, last] sent in one short stretch of
// time, whatever their TTL: an interruption or a limiter, not steady loss.
struct LossBurst {
    int lost = 0;    // in the burst; 0 = no burst
    int total = 0;   // lost in all of these rows
    double from_ms = 0;
    double to_ms = 0;
};

LossBurst find_burst(const std::vector<const TraceHop*>& rows, std::size_t first, std::size_t last) {
    struct Sample {
        double at;
        int ttl;
        bool lost;
    };
    std::vector<Sample> samples;
    LossBurst out;
    for (std::size_t i = first; i <= last; ++i) {
        const TraceHop& h = *rows[i];
        if (!responding(h)) continue;
        if (h.probe_log.size() != static_cast<std::size_t>(h.sent)) return {};
        for (const TraceProbe& p : h.probe_log) {
            if (!std::isfinite(p.at_ms) || p.at_ms < 0.0) return {};
            const bool gone = !(p.rtt_ms >= 0.0);
            samples.push_back({p.at_ms, h.ttl, gone});
            if (gone) ++out.total;
        }
    }
    std::stable_sort(samples.begin(), samples.end(), [](const Sample& x, const Sample& y) { return x.at < y.at; });
    // The stretch with the largest surplus of lost over answered probes.
    std::size_t begin = 0;
    std::size_t best_begin = 0;
    std::size_t best_end = 0;
    int sum = 0;
    int best = 0;
    for (std::size_t i = 0; i < samples.size(); ++i) {
        if (sum <= 0) {
            sum = 0;
            begin = i;
        }
        sum += samples[i].lost ? 1 : -1;
        if (sum > best) {
            best = sum;
            best_begin = begin;
            best_end = i + 1U;
        }
    }
    std::vector<int> ttls;
    int inside = 0;
    for (std::size_t i = best_begin; i < best_end; ++i) {
        if (!samples[i].lost) continue;
        ++inside;
        ttls.push_back(samples[i].ttl);
    }
    std::sort(ttls.begin(), ttls.end());
    const auto hops = std::unique(ttls.begin(), ttls.end()) - ttls.begin();
    const auto width = static_cast<int>(best_end - best_begin);
    const auto answered = static_cast<int>(samples.size()) - out.total;
    // Probes to three hops are hardly lost together by chance. The rest of the
    // trace has to be mostly answered.
    if (hops < 3 || 4 * inside < 3 * out.total || 4 * inside < 3 * width || answered < out.total) return {};
    out.from_ms = samples[best_begin].at;
    out.to_ms = samples[best_end - 1U].at;
    // "Short" is at most half of the time these hops were probed.
    if (2.0 * (out.to_ms - out.from_ms) > samples.back().at - samples.front().at) return {};
    out.lost = inside;
    return out;
}

std::string seconds(double value_ms) { return ms(value_ms / 1000.0) + " s"; }

void add(TraceAnalysis& a, int ttl, const char* kind, const char* severity, std::string text) {
    a.findings.push_back(TraceFinding{ttl, kind, severity, std::move(text)});
}

}  // namespace

TraceAnalysis analyze_trace(const TraceReport& info, const std::vector<TraceHop>& hops) {
    TraceAnalysis a;

    // Measured rows in TTL order (a loaded report may be unordered).
    std::vector<const TraceHop*> rows;
    for (const TraceHop& h : hops)
        if (h.sent > 0) rows.push_back(&h);
    std::stable_sort(rows.begin(), rows.end(),
                     [](const TraceHop* x, const TraceHop* y) { return x->ttl < y->ttl; });
    const std::size_t n = rows.size();

    std::size_t dest = kNone;
    std::size_t last_reply = kNone;
    for (std::size_t i = 0; i < n; ++i) {
        if (responding(*rows[i])) last_reply = i;
        if (rows[i]->reached && responding(*rows[i])) {
            dest = i;
            break;  // nothing beyond the destination is part of the path
        }
    }
    const std::size_t end = dest != kNone ? dest + 1U : n;

    // Persistent loss: walking back from the destination, every responding
    // hop loses probes. Silent routers in between neither start nor break it.
    std::size_t loss_origin = kNone;
    LossBurst burst;
    if (dest != kNone && lost(*rows[dest]) > 0) {
        loss_origin = dest;
        for (std::size_t j = dest; j-- > 0;) {
            if (!responding(*rows[j])) continue;
            if (lost(*rows[j]) == 0) break;
            loss_origin = j;
        }
        const TraceHop& d = *rows[dest];
        std::string text;
        if (loss_origin == dest) {
            text = "The destination answered " + std::to_string(d.received) + " of " + std::to_string(d.sent) +
                   " probes";
            for (std::size_t j = dest; j-- > 0;)
                if (responding(*rows[j])) {
                    text += ", while " + hop_name(rows[j]->ttl) + " before it answered all";
                    break;
                }
            if (info.protocol != "tcp")
                text += "; the target's own ICMP rate limit can cause this as well (TCP probes are not limited)";
            text += ".";
        } else {
            text = "Probes are lost from " + hop_name(rows[loss_origin]->ttl) + " (" +
                   pct(loss_of(*rows[loss_origin])) + ") on to the destination (" + pct(loss_of(d)) + "): ";
            burst = find_burst(rows, loss_origin, dest);
            if (burst.lost > 0)
                text += std::to_string(burst.lost) + " of the " + std::to_string(burst.total) + " lost probes were sent between " +
                        seconds(burst.from_ms) + " and " + seconds(burst.to_ms) +
                        " of the trace, the others were mostly answered. That is a short interruption or a device that "
                        "limits these probes, not steady packet loss.";
            else if (info.protocol == "icmp")
                text += "packet loss on the path starts there, or a device there limits ICMP probes.";
            else
                text += "packet loss on the path starts there.";
            if (info.protocol == "icmp")
                text += " Compare with --protocol udp or a lower --rate: if those lose nothing, only ICMP is limited.";
        }
        if (d.sent < kFirmProbes)
            text += " Only " + std::to_string(d.sent) + " probes per hop: rerun with --probes " +
                    std::to_string(kFirmProbes) + " or more for a firmer number.";
        add(a, rows[loss_origin]->ttl, "loss", "warning", std::move(text));
    }

    // Loss that later hops do not show is the router limiting its own ICMP.
    bool rate_limited = false;
    for (std::size_t i = 0; i < end; ++i) {
        const TraceHop& h = *rows[i];
        if (!responding(h) || lost(h) == 0 || i == dest) continue;
        double later = -1.0;
        for (std::size_t j = i + 1U; j < end; ++j)
            if (responding(*rows[j])) later = later < 0.0 ? loss_of(*rows[j]) : std::min(later, loss_of(*rows[j]));
        if (later < 0.0 || later >= loss_of(h)) continue;
        rate_limited = true;
        std::string text = hop_name(h.ttl) + " leaves " + pct(loss_of(h)) + " of probes unanswered, later hops " +
                           (later == 0.0 ? std::string("answer all of theirs") : "only " + pct(later)) +
                           ": the router limits or deprioritizes its own ICMP replies";
        text += later == 0.0 ? "; this is not packet loss." : "; the difference is not packet loss.";
        add(a, h.ttl, "rate_limited", "info", std::move(text));
    }

    // Replies after the timeout were counted as lost.
    for (std::size_t i = 0; i < end; ++i) {
        const TraceHop& h = *rows[i];
        if (h.late <= 0 || lost(h) == 0) continue;
        std::string text = std::to_string(h.late) + " repl" + (h.late == 1 ? "y" : "ies") + " from " +
                           hop_name(h.ttl) + " arrived after the timeout";
        if (info.timeout_ms > 0) text += " (" + std::to_string(info.timeout_ms) + " ms)";
        text += " and counted as lost: a larger --timeout shows the real figure.";
        add(a, h.ttl, "late", "info", std::move(text));
    }

    // The hop of the router that answered row k. An error for a probe comes from
    // the router that did not pass it on, often the one of an earlier row.
    const auto own_ttl = [&](std::size_t k) {
        if (rows[k]->annotation.empty() || rows[k]->reached || rows[k]->addr.empty()) return rows[k]->ttl;
        for (std::size_t i = 0; i < k; ++i)
            if (rows[i]->addr == rows[k]->addr) return rows[i]->ttl;
        return rows[k]->ttl;
    };
    // Traffic passes the hops before this one, as an answer to row k shows. A
    // router that refuses probes and is met only there may be the hop before.
    const auto passed_until = [&](std::size_t k) {
        const bool refused = !rows[k]->annotation.empty() && !rows[k]->reached;
        const int own = own_ttl(k);
        return refused && own == rows[k]->ttl ? own - 1 : own;
    };

    // Silent routers that traffic passes through (a later hop answers).
    for (std::size_t i = 0; i < end;) {
        if (responding(*rows[i]) || !rows[i]->annotation.empty()) {
            ++i;
            continue;
        }
        std::size_t j = i;
        while (j < end && !responding(*rows[j]) && rows[j]->annotation.empty()) ++j;
        int until = 0;
        for (std::size_t k = j; k < end; ++k)
            if (responding(*rows[k])) until = std::max(until, passed_until(k));
        std::size_t passed = i;
        while (passed < j && rows[passed]->ttl < until) ++passed;
        if (passed > i) {
            const int first = rows[i]->ttl;
            const int last = rows[passed - 1U]->ttl;
            const std::string which =
                first == last ? "Hop " + std::to_string(first) : "Hops " + std::to_string(first) + "-" + std::to_string(last);
            add(a, first, "silent_hop", "info",
                which + (first == last ? " does" : " do") +
                    " not answer (no ICMP time-exceeded, or it is filtered), but later hops do: traffic passes through.");
        }
        i = j;
    }

    // One flow should meet one router per hop.
    for (std::size_t i = 0; i < end; ++i) {
        const TraceHop& h = *rows[i];
        if (h.responders.size() < 2U) continue;
        add(a, h.ttl, "several_addresses", "info",
            hop_name(h.ttl) + " answered from " + std::to_string(h.responders.size()) +
                " addresses although all probes belong to one flow: per-packet load balancing, or the route changed "
                "meanwhile.");
    }

    // Middleboxes: probe fields that the routers' quotes show rewritten. The
    // change happened after the last hop that quoted the field intact.
    struct Change {
        const char* name;
        const char* field;
        const char* cause;
    };
    static const Change kChanges[] = {
        {"tos", "DSCP/ECN byte", "QoS remarking"},
        {"ip_id", "IP identification", "a NAT or a scrubbing firewall"},
        {"df", "Don't Fragment bit", "large packets are fragmented or dropped differently after it"},
        {"length", "IP length", "the device adds or removes data"},
        {"flow_label", "IPv6 flow label", "load balancers after it may hash the flow differently"},
        {"checksum", "transport checksum", "a NAT, or a device that edits the packet"},
        {"tcp_seq", "TCP sequence number", "a firewall that randomizes sequence numbers"},
        {"source", "source address", "a NAT"},
    };
    const auto quoting = [](const TraceHop& h) {
        return std::any_of(h.responders.begin(), h.responders.end(), [](const TraceResponder& r) { return r.quotes > 0; });
    };
    const auto shows = [](const TraceHop& h, const char* name) {
        return std::any_of(h.responders.begin(), h.responders.end(), [&](const TraceResponder& r) {
            return r.quotes > 0 && std::find(r.quote_changes.begin(), r.quote_changes.end(), name) != r.quote_changes.end();
        });
    };
    for (const Change& change : kChanges) {
        // Quoting rows: whether each shows the change.
        std::vector<std::pair<std::size_t, bool>> quoted;
        for (std::size_t i = 0; i < end; ++i)
            if (quoting(*rows[i])) quoted.emplace_back(i, shows(*rows[i], change.name));
        for (std::size_t q = 0; q < quoted.size(); ++q) {
            if (!quoted[q].second) continue;
            const int ttl = rows[quoted[q].first]->ttl;
            // Alone, with an intact quote after it: the router's own quotes.
            if (q + 1U < quoted.size() && !quoted[q + 1U].second) {
                add(a, ttl, "middlebox", "info",
                    hop_name(ttl) + " quotes the probes with the " + change.field +
                        " changed, the hop after it quotes it intact: that router alters its own quotes.");
                continue;
            }
            int showing = 0;
            for (std::size_t k = q; k < quoted.size(); ++k)
                if (quoted[k].second) ++showing;
            const std::string after = q == 0U ? std::string("this host") : hop_name(rows[quoted[q - 1U].first]->ttl);
            add(a, ttl, "middlebox", "info",
                "Quotes from " + hop_name(ttl) + " on show the probes' " + change.field + " changed (" +
                    std::to_string(showing) + " of " + std::to_string(quoted.size() - q) + " quoting hops): a device between " +
                    after + " and " + hop_name(ttl) + " rewrites it; " + change.cause + ".");
            break;  // one device per field
        }
    }

    // A Time Exceeded quote holds the TTL the probe arrived with: 1 normally,
    // more after routers that did not lower the IP TTL (an MPLS tunnel).
    const auto quoted_ttl = [](const TraceHop& h) {
        int best = -1;
        for (const TraceResponder& r : h.responders)
            if (r.reply == "time-exceeded") best = std::max(best, r.quoted_ttl);
        return best;
    };
    for (std::size_t i = 0; i < end;) {
        if (quoted_ttl(*rows[i]) <= 1) {
            ++i;
            continue;
        }
        std::size_t j = i;
        int low = quoted_ttl(*rows[i]);
        int high = low;
        while (j < end && quoted_ttl(*rows[j]) > 1) {
            low = std::min(low, quoted_ttl(*rows[j]));
            high = std::max(high, quoted_ttl(*rows[j]));
            ++j;
        }
        const int first = rows[i]->ttl;
        const int last = rows[j - 1U]->ttl;
        const std::string hops = first == last ? "Hop " + std::to_string(first) + " quotes"
                                               : "Hops " + std::to_string(first) + "-" + std::to_string(last) + " quote";
        const std::string ttls = low == high ? "TTL " + std::to_string(low)
                                             : "TTLs " + std::to_string(low) + "-" + std::to_string(high);
        add(a, first, "tunnel", "info",
            hops + " the probe with " + ttls + " instead of 1: it crossed routers that did not lower the IP TTL, "
                   "usually an MPLS tunnel (they count down the label TTL instead).");
        i = j;
    }

    // RTT steps between consecutive responding hops.
    std::size_t prev = kNone;
    for (std::size_t i = 0; i < end; ++i) {
        const double rtt = responding(*rows[i]) ? rtt_of(*rows[i]) : -1.0;
        if (rtt < 0.0) continue;
        if (prev == kNone) {
            prev = i;
            continue;
        }
        const double base = rtt_of(*rows[prev]);
        const double step = rtt - base;
        const double threshold = std::max(kJumpFloorMs, kJumpRatio * base);
        if (step < threshold) {
            prev = i;
            continue;
        }
        double later = -1.0;
        for (std::size_t j = i + 1U; j < end; ++j) {
            const double r = responding(*rows[j]) ? rtt_of(*rows[j]) : -1.0;
            if (r >= 0.0) later = later < 0.0 ? r : std::min(later, r);
        }
        const int ttl = rows[i]->ttl;
        if (later >= 0.0 && later < rtt - threshold / 2.0) {
            // A spike: compare the next hops with the hop before it.
            add(a, ttl, "rtt_spike", "info",
                hop_name(ttl) + " answers " + ms(step) + " ms slower than " + hop_name(rows[prev]->ttl) +
                    ", but later hops are faster again: slow ICMP generation on that router or a different "
                    "return path, not delay on the path.");
            continue;
        }
        if (later >= 0.0 || i == dest) {
            add(a, ttl, "rtt_jump", "info",
                "RTT grows by " + ms(step) + " ms between " + hop_name(rows[prev]->ttl) + " and " +
                    (i == dest ? "the destination (" + hop_name(ttl) + ")" : hop_name(ttl)) +
                    (i == dest ? std::string(": a long or busy link before it.")
                               : std::string(" and stays higher: a long or busy link starts there.")));
        }
        prev = i;
    }
    if (info.path_mtu.status == "black_hole")
        add(a, 0, "mtu_black_hole", "warning",
            "Packets of " + std::to_string(info.path_mtu.failed) + " bytes and more get no answer and no ICMP error, "
                "packets of " + std::to_string(info.path_mtu.mtu) + " bytes pass: a link with a smaller MTU drops them "
                "silently (a path MTU black hole, large transfers can hang), or a filter drops large probes.");

    std::stable_sort(a.findings.begin(), a.findings.end(),
                     [](const TraceFinding& x, const TraceFinding& y) { return x.ttl < y.ttl; });

    // Whole-trace verdict.
    const std::string proto = protocol_word(info.protocol);
    if (info.stop_reason == "cancelled" || info.stop_reason == "error") {
        a.verdict = "incomplete";
        a.summary = std::string("The trace ") +
                    (info.stop_reason == "cancelled" ? "was interrupted" : "stopped on an error") +
                    " before it finished; the findings cover the hops measured so far.";
    } else if (dest != kNone) {
        const TraceHop& d = *rows[dest];
        a.summary = "Destination reached at " + hop_name(d.ttl);
        const std::string reply = d.responders.empty() ? std::string() : d.responders.front().reply;
        const std::string port = std::to_string(info.port);
        if (reply == "tcp-syn-ack") a.summary += "; TCP port " + port + " is open";
        else if (reply == "tcp-rst") a.summary += "; TCP port " + port + " is closed";
        else if (reply == "udp-reply") a.summary += "; UDP port " + port + " answered";
        if (loss_origin != kNone) {
            a.verdict = "loss";
            a.summary += "; probes are lost from " + hop_name(rows[loss_origin]->ttl) + " on (destination " +
                         pct(loss_of(d)) + (burst.lost > 0 ? "), most of them in one short interval." : ").");
        } else {
            a.verdict = "clean";
            a.summary += "; no packet loss on the path.";
            if (rate_limited) a.summary += " Unanswered probes at routers are ICMP rate limiting, not loss.";
        }
    } else if (info.stop_reason == "unreachable") {
        const TraceHop* r = nullptr;
        int ttl = 0;
        for (std::size_t i = n; i-- > 0;)
            if (!rows[i]->annotation.empty()) {
                r = rows[i];
                ttl = own_ttl(i);
                break;
            }
        const std::string code = r != nullptr && known_annotation(r->annotation) ? r->annotation : std::string();
        const std::string where = r != nullptr ? hop_name(ttl) : std::string("a router");
        const std::string where_cap = r != nullptr ? "Hop " + std::to_string(ttl) : std::string("A router");
        if (code == "!X" || code == "!C") {
            a.verdict = "filtered";
            a.summary = where_cap + " rejects the probes as administratively prohibited (" + code + "): a firewall filters " +
                        proto + " probes there." + retry_hint(info.protocol);
        } else if (code == "!3" || code == "!4") {  // ICMP code 3, ICMPv6 code 4 (ICMP code 4 is !F)
            a.verdict = "filtered";
            a.summary = where_cap + " answers with port unreachable (" + code + ") instead of the destination: a firewall reject "
                        "rule." + retry_hint(info.protocol);
        } else if (code == "!N") {
            a.verdict = "unreachable";
            a.summary = where_cap + " has no route to the destination network (!N).";
        } else if (code == "!H") {
            a.verdict = "unreachable";
            a.summary = where_cap + " cannot reach the destination host (!H): no route, or the host does not answer "
                        "ARP/neighbor discovery.";
        } else if (code == "!F") {
            a.verdict = "unreachable";
            a.summary = where_cap + " needs to fragment but the probes forbid it (!F)" +
                        (r != nullptr && r->mtu > 0 ? ", next-hop MTU " + std::to_string(r->mtu) : std::string()) + ".";
        } else {
            a.verdict = "unreachable";
            a.summary = "The destination is unreachable from " + where + (code.empty() ? "" : " (" + code + ")") + ".";
        }
    } else if (last_reply == kNone) {
        a.verdict = "no_reply";
        a.summary = "No hop answered any probe: the first router or a local firewall drops the probes or their "
                    "replies.";
    } else if (last_reply + 1U < n) {
        a.verdict = "filtered";
        a.summary = "Probes pass " + hop_name(rows[last_reply]->ttl) + ", then nothing answers for " +
                    std::to_string(n - last_reply - 1U) + " hop" + (n - last_reply - 1U == 1U ? "" : "s") +
                    ": a firewall at or before the destination drops " + proto + " probes or their replies." +
                    retry_hint(info.protocol);
    } else {
        a.verdict = "not_reached";
        a.summary = "The last hop measured still answers as a router: the destination is further away" +
                    (info.max_hops > 0 ? " than --max-hops " + std::to_string(info.max_hops) : std::string()) + ".";
    }
    return a;
}

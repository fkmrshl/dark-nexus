// TraceCore against a simulated network with a virtual clock: Linux-style
// per-peer ICMP rate limits, silent and slow routers, ECMP (per flow and per
// packet), unreachable codes, NAT/scrubber rewrites, open ports, duplicates,
// cancellation and a randomized invariant sweep.
#include "../include/trace_core.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <map>
#include <random>
#include <string>
#include <vector>

namespace {

#define CHECK(cond)                                                                          \
    do {                                                                                     \
        if (!(cond)) {                                                                       \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);   \
            std::abort();                                                                    \
        }                                                                                    \
    } while (0)

using Bytes = std::vector<std::uint8_t>;
using trace::TimePoint;
using Ms = std::chrono::milliseconds;

constexpr std::uint32_t kHost = 0xC0000201U;    // 192.0.2.1
constexpr std::uint32_t kTarget = 0xCB00710AU;  // 203.0.113.10
constexpr std::uint32_t router_addr(int hop) { return 0xC6336400U + static_cast<std::uint32_t>(hop); }  // 198.51.100.x

void put16(Bytes& b, std::uint16_t v) {
    b.push_back(static_cast<std::uint8_t>(v >> 8U));
    b.push_back(static_cast<std::uint8_t>(v & 0xFFU));
}
void put32(Bytes& b, std::uint32_t v) {
    put16(b, static_cast<std::uint16_t>(v >> 16U));
    put16(b, static_cast<std::uint16_t>(v & 0xFFFFU));
}
std::uint16_t get16(const Bytes& b, std::size_t at) {
    return static_cast<std::uint16_t>((static_cast<unsigned>(b[at]) << 8U) | b[at + 1U]);
}
std::uint32_t get32(const Bytes& b, std::size_t at) {
    return (static_cast<std::uint32_t>(get16(b, at)) << 16U) | get16(b, at + 2U);
}
void set16(Bytes& b, std::size_t at, std::uint16_t v) {
    b[at] = static_cast<std::uint8_t>(v >> 8U);
    b[at + 1U] = static_cast<std::uint8_t>(v & 0xFFU);
}

Bytes ip_header(std::uint32_t src, std::uint32_t dst, std::uint8_t protocol, std::size_t payload) {
    Bytes b = {0x45, 0};
    put16(b, static_cast<std::uint16_t>(20U + payload));
    put16(b, 0);
    put16(b, 0);
    b.push_back(64);
    b.push_back(protocol);
    put16(b, 0);
    put32(b, src);
    put32(b, dst);
    return b;
}

// The simulator names nodes by IPv4 numbers; an IPv6 run embeds them in 2001:db8::/96.
trace::Address sim_addr(bool v6, std::uint32_t value) {
    if (!v6) return trace::Address::v4(value);
    trace::Address::Bytes b{{0x20U, 0x01U, 0x0DU, 0xB8U}};
    for (std::size_t i = 0; i < 4U; ++i) b[12U + i] = static_cast<std::uint8_t>((value >> (24U - 8U * i)) & 0xFFU);
    return trace::Address::v6(b);
}

// ICMPv6 as a raw socket delivers it: no IPv6 header.
Bytes icmp6_message(std::uint8_t type, std::uint8_t code, const Bytes& body, std::uint16_t word45 = 0,
                    std::uint16_t word67 = 0) {
    Bytes icmp = {type, code, 0, 0};
    put16(icmp, word45);
    put16(icmp, word67);
    icmp.insert(icmp.end(), body.begin(), body.end());
    return icmp;
}

// ICMPv6 Destination Unreachable code with the meaning of an ICMP one.
std::uint8_t code6(std::uint8_t code4) {
    switch (code4) {
        case 0: return 0;
        case 1: return 3;
        case 3: return 4;
        default: break;
    }
    CHECK(code4 == 13U);  // other codes have no IPv6 counterpart
    return 1;
}

Bytes icmp_message(std::uint32_t from, std::uint8_t type, std::uint8_t code, const Bytes& body,
                   std::uint16_t word45 = 0, std::uint16_t word67 = 0, std::uint8_t length_words = 0) {
    Bytes icmp = {type, code, 0, 0};
    if (length_words != 0U) word45 = length_words;
    put16(icmp, word45);
    put16(icmp, word67);
    icmp.insert(icmp.end(), body.begin(), body.end());
    set16(icmp, 2, trace::internet_checksum(icmp.data(), icmp.size()));
    Bytes packet = ip_header(from, kHost, trace::kProtoIcmp, icmp.size());
    packet.insert(packet.end(), icmp.begin(), icmp.end());
    return packet;
}

// Linux icmp_ratelimit: tokens in ms, burst 6 s worth, one error costs 1 s.
struct Limiter {
    double tokens_ms = 6000;
    double last_ms = -1;
    bool enabled = true;
    double cost_ms = 1000;
    double burst_ms = 6000;
    bool allow(double now_ms) {
        if (!enabled) return true;
        if (last_ms >= 0) tokens_ms = std::min(burst_ms, tokens_ms + (now_ms - last_ms));
        last_ms = now_ms;
        if (tokens_ms < cost_ms) return false;
        tokens_ms -= cost_ms;
        return true;
    }
};

struct Node {
    std::uint32_t addr = 0;
    double rtt_ms = 1.0;      // round trip from the host
    double extra_ms = 0.0;    // ICMP generation delay (slow control plane)
    bool silent = false;
    int unreachable_code = -1;  // >= 0: answers every probe with this DU code
    Limiter limiter;
    double loss = 0.0;        // random drop of its replies
    bool mpls = false;
    bool iface = false;       // adds an RFC 5837 incoming-interface object
    int drop_first = 0;       // its first N replies are lost
    int slow_reply = 0;       // this reply (1-based) gets slow_ms extra delay
    double slow_ms = 0.0;
    int replies = 0;
    std::uint8_t quoted_ttl = 1;  // TTL in its Time Exceeded quotes (more: after an MPLS tunnel)
    bool remark = false;          // its quotes show the DSCP byte rewritten on the way
};

struct Delivery {
    double at_ms;
    int kind;  // 0 ICMP, 1 TCP, 2 UDP
    Bytes bytes;
    trace::Address from;
    std::uint16_t port;
};

struct SimConfig {
    bool v6 = false;
    std::uint8_t protocol = trace::kProtoUdp;
    std::vector<Node> routers;   // hop 1..n
    Node target;
    bool target_silent = false;
    bool target_reachable = true;   // false: probes past the routers vanish
    int target_unreachable_code = -1;
    std::uint32_t target_reply_addr = kTarget;  // multi-homed answer source
    bool udp_open = false;     // target answers UDP with data
    bool tcp_open = false;     // SYN-ACK instead of RST
    int ecmp_hop = 0;          // hop with two parallel routers
    bool ecmp_per_packet = false;
    bool scrub_ip_id = false;  // rewrite the quoted second key (IP ID; payload key in IPv6)
    bool short_quote = false;  // IPv6: quote only 8 transport bytes
    int nat_checksum_shift = 0;   // add to the quoted UDP checksum
    int duplicate_every = 0;   // duplicate every Nth reply
    double reorder_ms = 0;     // random extra delay up to this
    std::uint32_t seed = 1;
    int firewall_hop = 0;      // this router rejects everything beyond itself
    int firewall_code = 13;    // with this Destination Unreachable code
    // Edits every quote (bytes from the IP header on; `at` = transport header).
    std::function<void(Bytes& quote, std::size_t at)> edit_quote;
};

class SimNet {
public:
    explicit SimNet(SimConfig cfg) : cfg_(std::move(cfg)), rng_(cfg_.seed) {
        ecmp_alt_ = cfg_.ecmp_hop > 0 ? cfg_.routers[static_cast<std::size_t>(cfg_.ecmp_hop - 1)] : Node{};
        ecmp_alt_.addr = 0xC633640AU + 100U;
        ecmp_alt_.rtt_ms += 40;
    }

    void send(const trace::OutgoingProbe& probe, double now_ms) {
        ++sent_;
        const Bytes p(probe.packet.bytes.begin(),
                      probe.packet.bytes.begin() + static_cast<std::ptrdiff_t>(probe.packet.length));
        CHECK(p[0] == (cfg_.v6 ? 0x60U | (p[0] & 0x0FU) : 0x45U));
        const std::size_t at = header();  // transport header
        const int ttl = p[cfg_.v6 ? 7 : 8];
        const std::uint8_t protocol = cfg_.v6 ? (p[6] == trace::kProtoIcmp6 ? std::uint8_t{trace::kProtoIcmp} : p[6]) : p[9];
        const int routers = static_cast<int>(cfg_.routers.size());
        if (cfg_.firewall_hop > 0 && ttl > cfg_.firewall_hop) {
            // TE (own TTL) and rejects share the router's ICMP bucket, as on Linux.
            Node& fw = cfg_.routers[static_cast<std::size_t>(cfg_.firewall_hop - 1)];
            if (!fw.limiter.allow(now_ms)) return;
            emit_error(fw, 3, static_cast<std::uint8_t>(cfg_.firewall_code), p, now_ms);
            return;
        }
        if (ttl <= routers) {
            Node* node = &cfg_.routers[static_cast<std::size_t>(ttl - 1)];
            if (ttl == cfg_.ecmp_hop && pick_alt(p)) node = &ecmp_alt_;
            if (node->silent) return;
            if (node->unreachable_code >= 0) {
                if (!node->limiter.allow(now_ms)) return;
                emit_error(*node, 3, static_cast<std::uint8_t>(node->unreachable_code), p, now_ms);
                return;
            }
            if (!node->limiter.allow(now_ms)) return;
            emit_error(*node, 11, 0, p, now_ms);
            return;
        }
        if (!cfg_.target_reachable || cfg_.target_silent) return;
        Node& t = cfg_.target;
        if (cfg_.target_unreachable_code >= 0) {
            if (!t.limiter.allow(now_ms)) return;
            emit_error(t, 3, static_cast<std::uint8_t>(cfg_.target_unreachable_code), p, now_ms, cfg_.target_reply_addr);
            return;
        }
        if (protocol == trace::kProtoIcmp) {
            // Echo Reply mirrors id, seq and payload; not rate limited.
            Bytes body(p.begin() + static_cast<std::ptrdiff_t>(at + 8U), p.end());
            Bytes reply = cfg_.v6 ? icmp6_message(129, 0, body, get16(p, at + 4U), get16(p, at + 6U))
                                  : icmp_message(kTarget, 0, 0, body, get16(p, at + 4U), get16(p, at + 6U));
            push(t, 0, std::move(reply), now_ms);
        } else if (protocol == trace::kProtoUdp) {
            if (cfg_.udp_open) {
                Delivery d{now_ms + t.rtt_ms + jitter(), 2, {}, sim_addr(cfg_.v6, kTarget), get16(p, at + 2U)};
                queue_.push_back(d);
                return;
            }
            if (!t.limiter.allow(now_ms)) return;
            emit_error(t, 3, 3, p, now_ms, cfg_.target_reply_addr);
        } else {
            Bytes tcp;
            put16(tcp, get16(p, at + 2U));
            put16(tcp, get16(p, at));
            put32(tcp, cfg_.tcp_open ? 0x11111111U : 0U);
            put32(tcp, get32(p, at + 4U) + 1U);
            tcp.push_back(0x50);
            tcp.push_back(cfg_.tcp_open ? static_cast<std::uint8_t>(trace::kTcpSyn | trace::kTcpAck)
                                        : static_cast<std::uint8_t>(trace::kTcpRst | trace::kTcpAck));
            put16(tcp, 0);
            put16(tcp, 0);
            put16(tcp, 0);
            Bytes packet = cfg_.v6 ? Bytes{} : ip_header(kTarget, kHost, trace::kProtoTcp, tcp.size());
            packet.insert(packet.end(), tcp.begin(), tcp.end());
            push(t, 1, std::move(packet), now_ms);
        }
    }

    double next_ms() const {
        double best = 1e18;
        for (const auto& d : queue_) best = std::min(best, d.at_ms);
        return best;
    }

    std::vector<Delivery> due(double now_ms) {
        std::vector<Delivery> out;
        for (auto it = queue_.begin(); it != queue_.end();) {
            if (it->at_ms <= now_ms) {
                out.push_back(*it);
                it = queue_.erase(it);
            } else {
                ++it;
            }
        }
        std::stable_sort(out.begin(), out.end(), [](const Delivery& a, const Delivery& b) { return a.at_ms < b.at_ms; });
        return out;
    }

    int sent() const { return sent_; }
    std::vector<double> send_times;
    SimConfig& config() { return cfg_; }

private:
    std::size_t header() const { return cfg_.v6 ? 40U : 20U; }
    bool pick_alt(const Bytes& p) {
        if (cfg_.ecmp_per_packet) return (rng_() & 1U) != 0U;
        // Per-flow hash over the 5-tuple (UDP/TCP) or the first transport
        // word plus checksum (ICMP), like L4-hashing routers.
        if (cfg_.v6) {
            // Flow label and the first transport word (checksum for ICMPv6).
            const std::uint32_t mix = (get32(p, 0) ^ get32(p, 40)) * 2654435761U;
            return ((mix >> 16U) & 1U) != 0U;
        }
        std::uint32_t h = get32(p, 12) ^ get32(p, 16) ^ p[9];
        h ^= get32(p, 20);
        if (p[9] == trace::kProtoIcmp) h ^= get16(p, 22);
        h *= 2654435761U;
        return ((h >> 16U) & 1U) != 0U;
    }
    double jitter() {
        if (cfg_.reorder_ms <= 0) return 0;
        return std::uniform_real_distribution<double>(0, cfg_.reorder_ms)(rng_);
    }
    void push(Node& node, int kind, Bytes bytes, double now_ms, std::uint32_t from = 0) {
        ++node.replies;
        if (node.replies <= node.drop_first) return;
        if (node.loss > 0 && std::uniform_real_distribution<double>(0, 1)(rng_) < node.loss) return;
        const double slow = node.replies == node.slow_reply ? node.slow_ms : 0.0;
        Delivery d{now_ms + node.rtt_ms + node.extra_ms + slow + jitter(), kind, std::move(bytes),
                   sim_addr(cfg_.v6, from != 0U ? from : node.addr), 0};
        ++replies_;
        if (cfg_.duplicate_every > 0 && replies_ % cfg_.duplicate_every == 0) queue_.push_back(d);
        queue_.push_back(std::move(d));
    }
    void emit_error(Node& node, std::uint8_t type, std::uint8_t code, const Bytes& probe, double now_ms,
                    std::uint32_t from = 0) {
        const std::size_t at = header();
        // IPv4: the RFC 792 minimum. IPv6: as much as fits (RFC 4443), or 8 transport bytes.
        Bytes quote(probe.begin(), cfg_.v6 && !cfg_.short_quote ? probe.end()
                                                                : probe.begin() + static_cast<std::ptrdiff_t>(at + 8U));
        quote[cfg_.v6 ? 7 : 8] = type == 11 ? node.quoted_ttl : std::uint8_t{1};  // TTL as seen by the router
        if (node.remark) {
            if (cfg_.v6) quote[0] = static_cast<std::uint8_t>(quote[0] | 0x02U);  // traffic class 0x20
            else quote[1] = 0x20;  // DSCP CS1
        }
        // The second probe key: IP ID, or the payload key of an IPv6 ICMP / UDP probe.
        const std::size_t second = cfg_.v6 ? at + 10U : 4U;
        const bool tcp6 = cfg_.v6 && cfg_.protocol == trace::kProtoTcp;
        if (cfg_.scrub_ip_id) {
            const auto junk = static_cast<std::uint16_t>(rng_());
            if (!tcp6 && second + 2U <= quote.size()) set16(quote, second, junk);
        }
        if (cfg_.nat_checksum_shift != 0 && cfg_.protocol == trace::kProtoUdp)
            set16(quote, at + 6U, static_cast<std::uint16_t>(get16(quote, at + 6U) + cfg_.nat_checksum_shift));
        if (cfg_.edit_quote) cfg_.edit_quote(quote, at);
        std::uint8_t length_words = 0;
        if ((node.mpls || node.iface) && type == 11) {
            quote.resize(128, 0);
            length_words = 32;
            Bytes ext = {0x20, 0, 0, 0};
            if (node.mpls) {
                const Bytes object = {0, 8, 1, 1};
                ext.insert(ext.end(), object.begin(), object.end());
                put32(ext, (24005U << 12U) | 0x100U | 1U);
            }
            if (node.iface) {
                // ifIndex 5, name "ge-0/0/1" (12-byte sub-object), MTU 4470.
                const Bytes object = {0, 24, 2, 0x0B, 0, 0, 0, 5, 12, 'g', 'e', '-', '0', '/', '0', '/', '1', 0, 0, 0};
                ext.insert(ext.end(), object.begin(), object.end());
                put32(ext, 4470U);
            }
            set16(ext, 2, trace::internet_checksum(ext.data(), ext.size()));
            quote.insert(quote.end(), ext.begin(), ext.end());
        }
        if (cfg_.v6) {
            // RFC 4884 length: byte 4, in 64-bit words.
            Bytes msg = icmp6_message(type == 11 ? 3 : 1, type == 11 ? code : code6(code), quote,
                                      static_cast<std::uint16_t>((length_words / 2U) << 8U));
            push(node, 0, std::move(msg), now_ms, from);
            return;
        }
        const std::uint16_t mtu_word = (type == 3 && code == 4) ? 1280 : 0;
        Bytes msg = icmp_message(from != 0U ? from : node.addr, type, code, quote, 0, mtu_word, length_words);
        push(node, 0, std::move(msg), now_ms);
    }

    SimConfig cfg_;
    std::mt19937 rng_;
    Node ecmp_alt_;
    std::vector<Delivery> queue_;
    int sent_ = 0;
    int replies_ = 0;
};

trace::CoreConfig core_config(std::uint8_t protocol, bool v6 = false) {
    trace::CoreConfig c;
    c.protocol = protocol;
    c.source = sim_addr(v6, kHost);
    c.target = sim_addr(v6, kTarget);
    c.flow_label = 0x54321U;
    c.sport = 40000;
    c.dport = protocol == trace::kProtoTcp ? 80 : 33434;
    c.ident = 0x4242;
    c.key_base = 1000;
    c.tcp_base = 0x10000000U;
    c.max_hops = 30;
    c.probes = 3;
    c.window = 16;
    c.probe_interval = Ms(1000);
    c.rate = 25;
    c.timeout = Ms(2000);
    c.gap_limit = 5;
    return c;
}

SimConfig path(std::uint8_t protocol, int routers, double per_hop_ms = 5) {
    SimConfig s;
    s.protocol = protocol;
    for (int i = 1; i <= routers; ++i) {
        Node n;
        n.addr = router_addr(i);
        n.rtt_ms = per_hop_ms * i;
        s.routers.push_back(n);
    }
    s.target.addr = kTarget;
    s.target.rtt_ms = per_hop_ms * (routers + 1);
    return s;
}

struct RunResult {
    std::vector<trace::HopRow> rows;
    std::vector<trace::HopRow> final_rows;
    trace::StopReason reason = trace::StopReason::None;
    double duration_ms = 0;
    int dest_ttl = 0;
    trace::CoreCounters counters;
    std::vector<trace::Address> responders;
    std::vector<double> send_ms;
    std::map<int, std::vector<double>> ttl_send_ms;
    bool serial = false;
};

double ms_since(TimePoint start, TimePoint t) {
    return std::chrono::duration<double, std::milli>(t - start).count();
}

// Runs a full trace against `net`; `start_ms` offsets the virtual clock so
// back-to-back runs share router limiter state. `hook` may inject events.
RunResult run(trace::TraceCore& core, SimNet& net, double start_ms = 0,
              const std::function<bool(trace::TraceCore&, double)>& hook = {}) {
    RunResult result;
    const TimePoint epoch{};  // virtual clock origin
    TimePoint now = epoch + std::chrono::duration_cast<trace::Clock::duration>(
                                std::chrono::duration<double, std::milli>(start_ms));
    const TimePoint start = now;
    int last_ttl = 0;
    for (int guard = 0; guard < 2000000; ++guard) {
        const double now_ms = ms_since(epoch, now);
        for (auto& d : net.due(now_ms)) {
            const TimePoint at = now;
            const bool v6 = net.config().v6;
            if (d.kind == 0 && v6) core.on_icmp6(d.bytes.data(), d.bytes.size(), d.from, at, std::nullopt);
            else if (d.kind == 0) core.on_icmp(d.bytes.data(), d.bytes.size(), at, std::nullopt);
            else if (d.kind == 1 && v6) core.on_tcp6(d.bytes.data(), d.bytes.size(), d.from, at, std::nullopt);
            else if (d.kind == 1) core.on_tcp(d.bytes.data(), d.bytes.size(), at, std::nullopt);
            else core.on_udp_reply(d.from, d.port, at, std::nullopt);
        }
        if (hook && hook(core, now_ms - start_ms)) {
            // hook asked to stop the loop (e.g. after cancel)
            for (auto& row : core.take_remaining_rows()) result.rows.push_back(row);
            break;
        }
        core.on_timer(now);
        while (auto probe = core.next_probe(now)) {
            core.on_sent(probe->index, now, std::nullopt);
            net.send(*probe, now_ms);
            result.send_ms.push_back(now_ms);
            result.ttl_send_ms[probe->ttl].push_back(now_ms);
        }
        for (auto& row : core.take_completed_rows()) {
            CHECK(row.ttl == last_ttl + 1);  // strictly in order, no gaps
            last_ttl = row.ttl;
            result.rows.push_back(row);
        }
        for (auto addr : core.take_new_responders()) result.responders.push_back(addr);
        if (core.finished()) {
            for (auto& row : core.take_completed_rows()) result.rows.push_back(row);
            break;
        }
        TimePoint next = core.next_wakeup(now);
        const double net_next = net.next_ms();
        if (net_next < 1e17) {
            const TimePoint net_tp = epoch + std::chrono::duration_cast<trace::Clock::duration>(
                                                 std::chrono::duration<double, std::milli>(net_next));
            if (net_tp < next) next = net_tp;
        }
        if (next <= now) next = now + std::chrono::microseconds(1);
        CHECK(ms_since(start, next) < 600000.0);  // a trace must always terminate
        now = next;
    }
    CHECK(core.finished());
    result.reason = core.stop_reason();
    result.duration_ms = ms_since(start, now);
    result.dest_ttl = core.dest_ttl();
    result.counters = core.counters();
    result.final_rows = core.final_rows();
    result.serial = core.serial_mode();
    return result;
}

void dump(const RunResult& r) {
    std::fprintf(stderr, "reason=%s dest=%d duration=%.1f serial=%d sent=%llu replies=%llu unmatched=%llu late=%llu udp_unattr=%llu\n",
                 trace::stop_reason_name(r.reason), r.dest_ttl, r.duration_ms, r.serial ? 1 : 0,
                 static_cast<unsigned long long>(r.counters.sent), static_cast<unsigned long long>(r.counters.replies),
                 static_cast<unsigned long long>(r.counters.unmatched), static_cast<unsigned long long>(r.counters.late),
                 static_cast<unsigned long long>(r.counters.udp_unattributed));
    for (const auto& row : r.rows) {
        std::fprintf(stderr, "  ttl %2d sent %d recv %d late %d dup %d reached %d ann '%s' resp", row.ttl, row.sent,
                     row.received, row.late, row.duplicates, row.reached ? 1 : 0, row.annotation.c_str());
        for (const auto& x : row.responders)
            std::fprintf(stderr, " [%u.%u x%d %.1f-%.1f %s]", (x.addr.v4_host() >> 8U) & 0xFFU, x.addr.v4_host() & 0xFFU, x.count, x.min_ms,
                         x.max_ms, trace::reply_kind_name(x.kind));
        std::fputc('\n', stderr);
    }
    for (const auto& [ttl, times] : r.ttl_send_ms) {
        std::fprintf(stderr, "  sends ttl %d:", ttl);
        for (const double t : times) std::fprintf(stderr, " %.0f", t);
        std::fputc('\n', stderr);
    }
}

#define CHECK_RUN(r, cond)  \
    do {                    \
        if (!(cond)) dump(r); \
        CHECK(cond);        \
    } while (0)

RunResult trace_once(std::uint8_t /*protocol*/, SimNet& net, trace::CoreConfig cfg, double start_ms = 0) {
    trace::TraceCore core(cfg);
    RunResult r = run(core, net, start_ms);
    if (std::getenv("TRACE_DUMP") != nullptr) dump(r);
    return r;
}

void expect_clean_path(const RunResult& r, int dest, int probes) {
    CHECK_RUN(r, r.reason == trace::StopReason::Destination);
    CHECK_RUN(r, r.dest_ttl == dest);
    CHECK_RUN(r, static_cast<int>(r.rows.size()) == dest);
    for (const auto& row : r.rows) {
        CHECK_RUN(r, row.sent == probes && row.received == probes && row.loss_pct == 0.0);
        CHECK_RUN(r, row.samples.size() == static_cast<std::size_t>(probes));
        CHECK_RUN(r, row.ttl != 1 || row.samples.front().at_ms == 0.0);
        for (std::size_t i = 0; i < row.samples.size(); ++i)
            CHECK_RUN(r, row.samples[i].rtt_ms >= 0 && (i == 0U || row.samples[i].at_ms > row.samples[i - 1U].at_ms));
        CHECK_RUN(r, row.responders.size() == 1U);
        CHECK_RUN(r, row.responders[0].addr == trace::Address::v4(row.ttl == dest ? kTarget : router_addr(row.ttl)));
        CHECK_RUN(r, row.reached == (row.ttl == dest));
        CHECK_RUN(r, row.annotation.empty());
    }
}

void basic_paths() {
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
        SimNet net(path(protocol, 3));
        const auto r = trace_once(protocol, net, core_config(protocol));
        expect_clean_path(r, 4, 3);
        CHECK(r.duration_ms < 3000.0);  // 2 s of spacing plus RTTs
        CHECK(r.responders.size() == 4U);
        const auto kind = r.rows.back().responders[0].kind;
        CHECK(kind == (protocol == trace::kProtoIcmp  ? trace::ReplyKind::EchoReply
                       : protocol == trace::kProtoUdp ? trace::ReplyKind::PortUnreachable
                                                      : trace::ReplyKind::TcpRst));
    }
    SimConfig open = path(trace::kProtoTcp, 3);
    open.tcp_open = true;
    SimNet net(open);
    const auto r = trace_once(trace::kProtoTcp, net, core_config(trace::kProtoTcp));
    expect_clean_path(r, 4, 3);
    CHECK(r.rows.back().responders[0].kind == trace::ReplyKind::TcpSynAck);
}

// Pacing, per-TTL spacing and the lookahead bound on first probes.
void scheduling_rules() {
    SimNet net(path(trace::kProtoUdp, 12, 20));
    auto cfg = core_config(trace::kProtoUdp);
    const auto r = trace_once(trace::kProtoUdp, net, cfg);
    expect_clean_path(r, 13, 3);
    for (std::size_t i = 1; i < r.send_ms.size(); ++i) CHECK(r.send_ms[i] - r.send_ms[i - 1] >= 40.0 - 1e-6);
    for (const auto& [ttl, times] : r.ttl_send_ms)
        for (std::size_t i = 1; i < times.size(); ++i) CHECK(times[i] - times[i - 1] >= 1000.0 - 1e-6);
    CHECK(r.duration_ms < 4500.0);
}

// The false-loss bug: Linux routers allow one ICMP error per second with a
// burst of six. Repeated runs and many probes must not show loss.
void rate_limited_routers_no_false_loss() {
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
        SimNet net(path(protocol, 3));
        double start = 0;
        for (int run_index = 0; run_index < 3; ++run_index) {
            const auto r = trace_once(protocol, net, core_config(protocol), start);
            expect_clean_path(r, 4, 3);
            start += r.duration_ms + 50.0;  // immediately again
        }
    }
    SimNet net(path(trace::kProtoUdp, 3));
    auto cfg = core_config(trace::kProtoUdp);
    cfg.probes = 10;
    expect_clean_path(trace_once(trace::kProtoUdp, net, cfg), 4, 10);
}

// Overshoot into a short, slow path must not drain the target's
// port-unreachable bucket (design review: dest at hop 2, RTT 250 ms).
void destination_overshoot() {
    SimConfig s = path(trace::kProtoUdp, 1, 125);
    SimNet net(s);
    double start = 0;
    for (int run_index = 0; run_index < 2; ++run_index) {
        const auto r = trace_once(trace::kProtoUdp, net, core_config(trace::kProtoUdp), start);
        expect_clean_path(r, 2, 3);
        start += r.duration_ms + 50.0;
    }
    // Design review C5: 100 ms to the target, three runs back to back.
    for (const int probes : {3, 5}) {
        SimNet slow(path(trace::kProtoUdp, 3, 25));
        auto cfg = core_config(trace::kProtoUdp);
        cfg.probes = probes;
        double at = 0;
        for (int run_index = 0; run_index < 3; ++run_index) {
            const auto r = trace_once(trace::kProtoUdp, slow, cfg, at);
            expect_clean_path(r, 4, probes);
            at += r.duration_ms + 50.0;
        }
    }
}

void unreachable_stops() {
    struct Case { std::uint8_t protocol; int code; const char* annotation; };
    for (const Case c : {Case{trace::kProtoUdp, 13, "!X"}, Case{trace::kProtoIcmp, 13, "!X"},
                         Case{trace::kProtoTcp, 10, "!X"}, Case{trace::kProtoIcmp, 0, "!N"},
                         Case{trace::kProtoUdp, 1, "!H"}, Case{trace::kProtoUdp, 2, "!P"},
                         Case{trace::kProtoUdp, 63, "!63"}}) {
        SimConfig s = path(c.protocol, 3);
        s.routers[1].unreachable_code = c.code;
        SimNet net(s);
        const auto r = trace_once(c.protocol, net, core_config(c.protocol));
        CHECK(r.reason == trace::StopReason::Unreachable);
        CHECK(r.rows.size() == 2U && r.rows[1].annotation == c.annotation && !r.rows[1].reached);
        CHECK(r.rows[1].received == 3 && r.dest_ttl == 0);
        CHECK(r.duration_ms < 3000.0);
    }
    // Fragmentation needed reports the next-hop MTU and stops.
    SimConfig frag = path(trace::kProtoUdp, 3);
    frag.routers[2].unreachable_code = 4;
    SimNet frag_net(frag);
    const auto f = trace_once(trace::kProtoUdp, frag_net, core_config(trace::kProtoUdp));
    CHECK(f.rows.size() == 3U && f.rows[2].annotation == "!F" && f.rows[2].mtu == 1280);
    // The target's own firewall (admin prohibited) counts as reached.
    SimConfig host = path(trace::kProtoTcp, 3);
    host.target_unreachable_code = 10;
    SimNet host_net(host);
    const auto h = trace_once(trace::kProtoTcp, host_net, core_config(trace::kProtoTcp));
    CHECK(h.reason == trace::StopReason::Destination && h.rows.size() == 4U && h.rows[3].reached &&
          h.rows[3].annotation == "!X");
    // Design review C6: a router's port unreachable is a firewall reject in
    // ICMP and TCP mode (!3, not reached) but the normal end in UDP mode.
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoTcp}) {
        SimConfig fw = path(protocol, 3);
        fw.routers[1].unreachable_code = 3;
        SimNet fw_net(fw);
        const auto w = trace_once(protocol, fw_net, core_config(protocol));
        CHECK(w.reason == trace::StopReason::Unreachable && w.rows.size() == 2U);
        CHECK(w.rows[1].annotation == "!3" && !w.rows[1].reached && w.dest_ttl == 0);
        SimConfig own = path(protocol, 3);
        own.target_unreachable_code = 3;
        SimNet own_net(own);
        const auto o = trace_once(protocol, own_net, core_config(protocol));
        CHECK(o.reason == trace::StopReason::Destination && o.dest_ttl == 4 && o.rows[3].reached);
        CHECK(o.rows[3].annotation == "!3");
    }
    SimConfig udp_fw = path(trace::kProtoUdp, 3);
    udp_fw.routers[1].unreachable_code = 3;
    SimNet udp_fw_net(udp_fw);
    const auto u = trace_once(trace::kProtoUdp, udp_fw_net, core_config(trace::kProtoUdp));
    CHECK(u.reason == trace::StopReason::Destination && u.dest_ttl == 2 && u.rows[1].reached);
    CHECK(u.rows[1].annotation.empty());
    // A multi-homed target answering from another address is still reached.
    SimConfig multi = path(trace::kProtoUdp, 3);
    multi.target_reply_addr = 0xCB007163U;
    SimNet multi_net(multi);
    const auto m = trace_once(trace::kProtoUdp, multi_net, core_config(trace::kProtoUdp));
    CHECK(m.reason == trace::StopReason::Destination && m.dest_ttl == 4 &&
          m.rows[3].responders[0].addr == trace::Address::v4(0xCB007163U));
}

void silent_target_gap_limit() {
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
        SimConfig s = path(protocol, 3);
        s.target_silent = true;
        SimNet net(s);
        const auto r = trace_once(protocol, net, core_config(protocol));
        CHECK(r.reason == trace::StopReason::GapLimit);
        CHECK(r.rows.size() == 8U);  // 3 routers + gap of 5
        for (int t = 4; t <= 8; ++t) CHECK(r.rows[static_cast<std::size_t>(t - 1)].received == 0);
        // Rows inside the gap get all their probes.
        for (int t = 4; t <= 8; ++t) CHECK(r.rows[static_cast<std::size_t>(t - 1)].sent == 3);
        CHECK(r.duration_ms < 9000.0);
        CHECK(net.sent() < 40);
    }
    // gap 1 stops after the first silent TTL.
    SimConfig s = path(trace::kProtoUdp, 2);
    s.target_silent = true;
    SimNet net(s);
    auto cfg = core_config(trace::kProtoUdp);
    cfg.gap_limit = 1;
    const auto r = trace_once(trace::kProtoUdp, net, cfg);
    CHECK(r.reason == trace::StopReason::GapLimit && r.rows.size() == 3U);
}

void silent_and_slow_hops() {
    // A silent router does not stop the trace; later hops answer.
    SimConfig s = path(trace::kProtoUdp, 4);
    s.routers[1].silent = true;
    SimNet net(s);
    const auto r = trace_once(trace::kProtoUdp, net, core_config(trace::kProtoUdp));
    CHECK(r.reason == trace::StopReason::Destination && r.dest_ttl == 5 && r.rows.size() == 5U);
    CHECK(r.rows[1].received == 0 && r.rows[1].sent == 3 && r.rows[1].loss_pct == 100.0);
    // A loss is final after the full timeout: the last silent probe (sent
    // at ~2 s) ends the trace at ~4 s, not 3 x 2 s later.
    CHECK(r.duration_ms < 4300.0);
    // Slow control plane at hop 2 (600 ms) with a fast hop 3: no false loss.
    SimConfig slow = path(trace::kProtoUdp, 3, 2);
    slow.routers[1].extra_ms = 600;
    SimNet slow_net(slow);
    const auto q = trace_once(trace::kProtoUdp, slow_net, core_config(trace::kProtoUdp));
    expect_clean_path(q, 4, 3);
    CHECK(q.rows[1].responders[0].min_ms > 590.0);
    // Design review C4: two fast replies, then a slow third one (600 ms)
    // after the adaptive deadline (5 x 4 ms -> 500 ms) but inside the
    // timeout: it still counts, the row shows no loss.
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
        SimConfig third = path(protocol, 3, 2);
        third.routers[1].slow_reply = 3;
        third.routers[1].slow_ms = 600;
        SimNet third_net(third);
        const auto t3 = trace_once(protocol, third_net, core_config(protocol));
        expect_clean_path(t3, 4, 3);
        CHECK(t3.rows[1].responders[0].max_ms > 590.0);
        CHECK(t3.counters.late == 0U);
    }
    // Q = 1: the only probe of hop 2 answers slowly while hop 3 is fast.
    SimConfig single = path(trace::kProtoUdp, 3, 3);
    single.routers[1].slow_reply = 1;
    single.routers[1].slow_ms = 900;
    SimNet single_net(single);
    auto one = core_config(trace::kProtoUdp);
    one.probes = 1;
    expect_clean_path(trace_once(trace::kProtoUdp, single_net, one), 4, 1);
}

// Design review C1/C3: rows inside the gap finish their probes, so a hop whose
// first reply is lost does not end the trace; hops below keep probing while
// the gap holds (--probes 10, --timeout 500).
void gap_rows_finish() {
    // Silent target, so only the gap can end the trace. With a 500 ms timeout
    // the gap (hops 3..7 silent so far) forms before hop 7's second probe.
    for (const int timeout : {2000, 500}) {
        SimConfig s = path(trace::kProtoUdp, 7, 3);
        for (int hop = 3; hop <= 6; ++hop) s.routers[static_cast<std::size_t>(hop - 1)].silent = true;
        s.routers[6].drop_first = 1;  // hop 7 = last_reply + G: first reply lost
        s.target_silent = true;
        SimNet net(s);
        auto cfg = core_config(trace::kProtoUdp);
        cfg.timeout = Ms(timeout);
        const auto r = trace_once(trace::kProtoUdp, net, cfg);
        CHECK(r.reason == trace::StopReason::GapLimit && r.rows.size() == 12U);
        CHECK(r.rows[6].sent == 3 && r.rows[6].received == 2);
        for (int hop = 3; hop <= 6; ++hop) CHECK(r.rows[static_cast<std::size_t>(hop - 1)].received == 0);
        for (int hop = 8; hop <= 12; ++hop) CHECK(r.rows[static_cast<std::size_t>(hop - 1)].sent == 3);
    }
    for (const int timeout : {2000, 500}) {
        SimConfig s = path(trace::kProtoUdp, 2, 3);
        s.target_silent = true;
        SimNet net(s);
        auto cfg = core_config(trace::kProtoUdp);
        cfg.probes = 10;
        cfg.timeout = Ms(timeout);
        const auto r = trace_once(trace::kProtoUdp, net, cfg);
        CHECK(r.reason == trace::StopReason::GapLimit && r.rows.size() == 7U);
        for (int hop = 1; hop <= 2; ++hop) {
            const auto& row = r.rows[static_cast<std::size_t>(hop - 1)];
            CHECK(row.sent == 10 && row.received == 10);
        }
        for (int hop = 3; hop <= 7; ++hop) CHECK(r.rows[static_cast<std::size_t>(hop - 1)].sent == 10);
    }
}

void ecmp_paris() {
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
        SimConfig s = path(protocol, 3);
        s.ecmp_hop = 2;
        SimNet net(s);
        const auto r = trace_once(protocol, net, core_config(protocol));
        CHECK(r.reason == trace::StopReason::Destination && r.rows.size() == 4U);
        CHECK(r.rows[1].responders.size() == 1U);  // one flow, one path
        CHECK(r.rows[1].responders[0].max_ms - r.rows[1].responders[0].min_ms < 1.0);
    }
    // Per-packet balancing: both routers appear with separate statistics.
    SimConfig s = path(trace::kProtoUdp, 3);
    s.ecmp_hop = 2;
    s.ecmp_per_packet = true;
    s.seed = 7;
    SimNet net(s);
    auto cfg = core_config(trace::kProtoUdp);
    cfg.probes = 8;
    const auto r = trace_once(trace::kProtoUdp, net, cfg);
    CHECK(r.rows[1].responders.size() == 2U);
    for (const auto& resp : r.rows[1].responders) CHECK(resp.max_ms - resp.min_ms < 1.0);
    CHECK(r.rows[1].responders[0].count >= r.rows[1].responders[1].count);
}

void matching_robustness() {
    // Scrubber rewrites the quoted IP ID: transport keys still match.
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
        SimConfig s = path(protocol, 3);
        s.scrub_ip_id = true;
        SimNet net(s);
        expect_clean_path(trace_once(protocol, net, core_config(protocol)), 4, 3);
    }
    // NAT shifts the quoted UDP checksum onto other probes' keys: IP ID wins.
    for (const int shift : {1, 2, 5, -3}) {
        SimConfig s = path(trace::kProtoUdp, 3);
        s.nat_checksum_shift = shift;
        SimNet net(s);
        expect_clean_path(trace_once(trace::kProtoUdp, net, core_config(trace::kProtoUdp)), 4, 3);
    }
    // Duplicates are counted once.
    SimConfig dup = path(trace::kProtoIcmp, 3);
    dup.duplicate_every = 2;
    SimNet dup_net(dup);
    const auto d = trace_once(trace::kProtoIcmp, dup_net, core_config(trace::kProtoIcmp));
    expect_clean_path(d, 4, 3);
    CHECK(d.counters.duplicates > 0U);

    // Foreign ICMP traffic never matches.
    trace::TraceCore core(core_config(trace::kProtoUdp));
    TimePoint now{};
    auto probe = core.next_probe(now);
    CHECK(probe && probe->ttl == 1);
    core.on_sent(probe->index, now, std::nullopt);
    Bytes q(probe->packet.bytes.begin(), probe->packet.bytes.begin() + 28);
    auto with = [&](std::size_t at, std::uint16_t v) { Bytes c = q; set16(c, at, v); return c; };
    const std::vector<Bytes> foreign = {
        with(20, 40001),                       // other source port
        with(22, 53),                          // other destination port
        with(16, 0x0A00),                      // other destination address
    };
    for (const auto& f : foreign) {
        Bytes msg = icmp_message(router_addr(1), 11, 0, f);
        core.on_icmp(msg.data(), msg.size(), now + Ms(5), std::nullopt);
    }
    Bytes code1 = icmp_message(router_addr(1), 11, 1, q);  // reassembly timeout
    core.on_icmp(code1.data(), code1.size(), now + Ms(5), std::nullopt);
    Bytes echo = icmp_message(kTarget, 0, 0, Bytes(32, 0), 0x4242, static_cast<std::uint16_t>(probe->index + 1000U));
    core.on_icmp(echo.data(), echo.size(), now + Ms(5), std::nullopt);  // wrong protocol
    core.on_udp_reply(trace::Address::v4(0x0A000001U), 33434, now + Ms(5), std::nullopt);
    CHECK(core.counters().replies == 0U && core.counters().unmatched == 6U);
    Bytes good = icmp_message(router_addr(1), 11, 0, q);
    core.on_icmp(good.data(), good.size(), now + Ms(5), std::nullopt);
    CHECK(core.counters().replies == 1U);
    core.on_icmp(good.data(), good.size(), now + Ms(6), std::nullopt);
    CHECK(core.counters().duplicates == 1U);

    // TCP: SYN+RST is invalid; RST without ACK carries no probe key.
    trace::TraceCore tcp(core_config(trace::kProtoTcp));
    auto tp = tcp.next_probe(now);
    CHECK(tp);
    tcp.on_sent(tp->index, now, std::nullopt);
    const Bytes sent(tp->packet.bytes.begin(), tp->packet.bytes.begin() + static_cast<std::ptrdiff_t>(tp->packet.length));
    auto segment = [&](std::uint8_t flags) {
        Bytes seg;
        put16(seg, get16(sent, 22));
        put16(seg, get16(sent, 20));
        put32(seg, 0);
        put32(seg, get32(sent, 24) + 1U);
        seg.push_back(0x50);
        seg.push_back(flags);
        put16(seg, 0);
        put16(seg, 0);
        put16(seg, 0);
        Bytes packet = ip_header(kTarget, kHost, trace::kProtoTcp, seg.size());
        packet.insert(packet.end(), seg.begin(), seg.end());
        return packet;
    };
    for (const std::uint8_t flags : {static_cast<std::uint8_t>(trace::kTcpSyn | trace::kTcpRst | trace::kTcpAck),
                                     static_cast<std::uint8_t>(trace::kTcpRst)}) {
        const Bytes bad = segment(flags);
        tcp.on_tcp(bad.data(), bad.size(), now + Ms(3), std::nullopt);
    }
    CHECK(tcp.counters().replies == 0U);
    const Bytes rst = segment(static_cast<std::uint8_t>(trace::kTcpRst | trace::kTcpAck));
    tcp.on_tcp(rst.data(), rst.size(), now + Ms(4), std::nullopt);
    CHECK(tcp.counters().replies == 1U && tcp.reached());
}

void late_replies() {
    // A reply after expiry but before release is counted; after release it
    // only shows up as `late` in the final rows.
    trace::CoreConfig cfg = core_config(trace::kProtoUdp);
    cfg.probes = 1;
    cfg.max_hops = 2;
    cfg.timeout = Ms(1000);
    trace::TraceCore core(cfg);
    const TimePoint t{};
    auto p1 = core.next_probe(t);
    CHECK(p1 && p1->ttl == 1);
    core.on_sent(p1->index, t, std::nullopt);
    auto p2 = core.next_probe(t + Ms(40));
    CHECK(p2 && p2->ttl == 2);
    core.on_sent(p2->index, t + Ms(40), std::nullopt);
    core.on_timer(t + Ms(1001));  // TTL 1 lost (final), TTL 2 still pending until 1040
    CHECK(core.take_completed_rows().size() == 1U);
    Bytes q1(p1->packet.bytes.begin(), p1->packet.bytes.begin() + 28);
    Bytes late = icmp_message(router_addr(1), 11, 0, q1);
    core.on_icmp(late.data(), late.size(), t + Ms(1002), std::nullopt);
    CHECK(core.counters().late == 1U);
    // TTL 2: expired, then answered before its row is released.
    core.on_timer(t + Ms(1041));
    Bytes q2(p2->packet.bytes.begin(), p2->packet.bytes.begin() + 28);
    Bytes target = icmp_message(kTarget, 3, 3, q2);
    core.on_icmp(target.data(), target.size(), t + Ms(1042), std::nullopt);
    auto rows = core.take_completed_rows();
    CHECK(rows.size() == 1U && rows[0].ttl == 2 && rows[0].received == 1 && rows[0].reached);
    CHECK(core.finished() && core.stop_reason() == trace::StopReason::Destination);
    const auto finals = core.final_rows();
    CHECK(finals.size() == 2U && finals[0].late == 1 && finals[0].received == 0);

    // A provisionally lost probe (adaptive deadline) keeps its row open until
    // the full timeout and is upgraded by a reply in between.
    cfg = core_config(trace::kProtoIcmp);
    cfg.probes = 2;
    cfg.max_hops = 1;
    cfg.probe_interval = Ms(0);
    trace::TraceCore hold(cfg);
    auto a = hold.next_probe(t);
    CHECK(a);
    hold.on_sent(a->index, t, std::nullopt);
    Bytes qa(a->packet.bytes.begin(), a->packet.bytes.begin() + 28);
    Bytes fast = icmp_message(router_addr(1), 11, 0, qa);
    hold.on_icmp(fast.data(), fast.size(), t + Ms(10), std::nullopt);  // HERE = 50 ms -> 500 ms
    auto b = hold.next_probe(t + Ms(40));
    CHECK(b);
    hold.on_sent(b->index, t + Ms(40), std::nullopt);
    hold.on_timer(t + Ms(600));  // past the adaptive deadline (540)
    CHECK(hold.take_completed_rows().empty());
    CHECK(hold.next_wakeup(t + Ms(600)) <= t + Ms(2040));
    Bytes qb(b->packet.bytes.begin(), b->packet.bytes.begin() + 28);
    Bytes slow = icmp_message(router_addr(1), 11, 0, qb);
    hold.on_icmp(slow.data(), slow.size(), t + Ms(1500), std::nullopt);
    auto held = hold.take_completed_rows();
    CHECK(held.size() == 1U && held[0].received == 2 && held[0].sent == 2 && held[0].loss_pct == 0.0);
    CHECK(hold.finished() && hold.stop_reason() == trace::StopReason::MaxHops);
}

// Net review r2: replies for TTLs above a lowered stop never count, and a
// destination reply above a lower Unreachable is not "reached".
void replies_above_the_stop() {
    trace::CoreConfig cfg = core_config(trace::kProtoIcmp);
    cfg.probes = 1;
    cfg.max_hops = 5;
    cfg.timeout = Ms(1000);
    const TimePoint t{};
    auto echo_for = [](const trace::OutgoingProbe& probe) {
        const Bytes p(probe.packet.bytes.begin(),
                      probe.packet.bytes.begin() + static_cast<std::ptrdiff_t>(probe.packet.length));
        Bytes body(p.begin() + 28, p.end());
        return icmp_message(kTarget, 0, 0, body, get16(p, 24), get16(p, 26));
    };
    auto quote = [](const trace::OutgoingProbe& probe) {
        return Bytes(probe.packet.bytes.begin(), probe.packet.bytes.begin() + 28);
    };
    {
        // TTL 3 expired; TTL 2 then gets !H (bound 2); TTL 3's echo reply comes late.
        trace::TraceCore core(cfg);
        std::vector<trace::OutgoingProbe> sent;
        for (int i = 0; i < 3; ++i) {
            const TimePoint at = t + Ms(40 * i);
            auto probe = core.next_probe(at);
            CHECK(probe && probe->ttl == i + 1);
            if (!probe) return;
            core.on_sent(probe->index, at, std::nullopt);
            sent.push_back(*probe);
        }
        core.on_timer(t + Ms(1081));  // all three expired, no row taken yet
        Bytes host_unreachable = icmp_message(router_addr(2), 3, 1, quote(sent[1]));
        core.on_icmp(host_unreachable.data(), host_unreachable.size(), t + Ms(1082), std::nullopt);
        Bytes echo = echo_for(sent[2]);
        core.on_icmp(echo.data(), echo.size(), t + Ms(1083), std::nullopt);
        CHECK(core.counters().late == 1U && core.counters().replies == 1U);
        CHECK(!core.reached() && core.dest_ttl() == 0);
        const auto responders = core.take_new_responders();
        CHECK(std::find(responders.begin(), responders.end(), trace::Address::v4(kTarget)) == responders.end());
        const auto rows = core.take_completed_rows();
        CHECK(rows.size() == 2U && rows[1].annotation == "!H" && !rows[1].reached);
        CHECK(core.finished() && core.stop_reason() == trace::StopReason::Unreachable);
    }
    {
        // The echo reply for TTL 3 arrives first; TTL 2 then gets !N from a router.
        trace::TraceCore core(cfg);
        std::vector<trace::OutgoingProbe> sent;
        for (int i = 0; i < 3; ++i) {
            const TimePoint at = t + Ms(40 * i);
            auto probe = core.next_probe(at);
            CHECK(probe && probe->ttl == i + 1);
            if (!probe) return;
            core.on_sent(probe->index, at, std::nullopt);
            sent.push_back(*probe);
        }
        Bytes echo = echo_for(sent[2]);
        core.on_icmp(echo.data(), echo.size(), t + Ms(90), std::nullopt);
        CHECK(core.reached() && core.dest_ttl() == 3);
        Bytes net_unreachable = icmp_message(router_addr(2), 3, 0, quote(sent[1]));
        core.on_icmp(net_unreachable.data(), net_unreachable.size(), t + Ms(95), std::nullopt);
        CHECK(!core.reached() && core.dest_ttl() == 0);
        core.on_timer(t + Ms(1001));
        const auto rows = core.take_completed_rows();
        CHECK(rows.size() == 2U && rows[1].annotation == "!N" && !rows[1].reached);
        CHECK(core.finished() && core.stop_reason() == trace::StopReason::Unreachable);
    }
    // A rate below kMinRate would overflow the pacing interval.
    trace::CoreConfig slow = core_config(trace::kProtoIcmp);
    slow.rate = 0.001;
    CHECK(!trace::valid_config(slow));
    slow.rate = trace::kMinRate;
    CHECK(trace::valid_config(slow));
}

// Final review: echo replies only from the target, provisional losses are not
// losses in rows flushed by Ctrl-C, and the key range boundary.
void final_review_rules() {
    const TimePoint t{};
    auto echo_from = [](std::uint32_t from, const trace::OutgoingProbe& probe) {
        const Bytes p(probe.packet.bytes.begin(),
                      probe.packet.bytes.begin() + static_cast<std::ptrdiff_t>(probe.packet.length));
        Bytes body(p.begin() + 28, p.end());
        return icmp_message(from, 0, 0, body, get16(p, 24), get16(p, 26));
    };
    {
        trace::CoreConfig cfg = core_config(trace::kProtoIcmp);
        cfg.probes = 1;
        cfg.max_hops = 3;
        trace::TraceCore core(cfg);
        auto probe = core.next_probe(t);
        CHECK(probe && probe->ttl == 1);
        if (!probe) return;
        core.on_sent(probe->index, t, std::nullopt);
        // Same ident and sequence, but from another host (a colliding ping).
        Bytes foreign = echo_from(router_addr(7), *probe);
        core.on_icmp(foreign.data(), foreign.size(), t + Ms(5), std::nullopt);
        CHECK(core.counters().unmatched == 1U && core.counters().replies == 0U && !core.reached());
        Bytes real = echo_from(kTarget, *probe);
        core.on_icmp(real.data(), real.size(), t + Ms(6), std::nullopt);
        CHECK(core.reached() && core.dest_ttl() == 1);
    }
    {
        // TTL 2 answers in 20 ms, so TTL 1's adaptive wait drops to 500 ms;
        // Ctrl-C at 700 ms must not report TTL 1's probe as lost (T = 5 s).
        trace::CoreConfig cfg = core_config(trace::kProtoIcmp);
        cfg.probes = 1;
        cfg.max_hops = 3;
        cfg.timeout = Ms(5000);
        trace::TraceCore core(cfg);
        auto p1 = core.next_probe(t);
        CHECK(p1 && p1->ttl == 1);
        if (!p1) return;
        core.on_sent(p1->index, t, std::nullopt);
        auto p2 = core.next_probe(t + Ms(40));
        CHECK(p2 && p2->ttl == 2);
        if (!p2) return;
        core.on_sent(p2->index, t + Ms(40), std::nullopt);
        Bytes q2(p2->packet.bytes.begin(), p2->packet.bytes.begin() + 28);
        Bytes te = icmp_message(router_addr(2), 11, 0, q2);
        core.on_icmp(te.data(), te.size(), t + Ms(60), std::nullopt);
        core.on_timer(t + Ms(600));
        CHECK(core.take_completed_rows().empty());
        core.cancel();
        const auto rows = core.take_remaining_rows();
        CHECK(rows.size() == 2U && rows[0].sent == 0 && rows[0].received == 0 && rows[1].received == 1);
    }
    trace::CoreConfig edge = core_config(trace::kProtoUdp);
    edge.key_base = static_cast<std::uint16_t>(0xFFFEU - trace::kRunKeys + 1U);
    CHECK(trace::valid_config(edge));
    edge.key_base = static_cast<std::uint16_t>(edge.key_base + 1U);
    CHECK(!trace::valid_config(edge));
}

// Design review C2: an open UDP port answers with data that names no probe.
// The ambiguous first wave is voided (neither sent nor lost) and the TTLs
// above the last router are probed one at a time.
void open_udp_port_serial_mode() {
    for (const int probes : {3, 1}) {
        for (const double per_hop : {2.0, 30.0, 100.0}) {
            SimConfig s = path(trace::kProtoUdp, 3, per_hop);
            s.udp_open = true;
            SimNet net(s);
            auto cfg = core_config(trace::kProtoUdp);
            cfg.probes = probes;
            const auto r = trace_once(trace::kProtoUdp, net, cfg);
            CHECK(r.reason == trace::StopReason::Destination);
            CHECK(r.dest_ttl == 4 && r.rows.size() == 4U);
            CHECK(r.rows[3].responders[0].kind == trace::ReplyKind::UdpReply);
            for (const auto& row : r.rows) CHECK(row.sent == probes && row.received == probes);
            // RTTs are those of the probes they belong to.
            CHECK(std::fabs(r.rows[3].responders[0].min_ms - 4 * per_hop) < 1.0);
            CHECK(std::fabs(r.rows[3].responders[0].max_ms - 4 * per_hop) < 1.0);
            CHECK(r.duration_ms < 12000.0);
        }
    }
    // A silent router between the last answering router and the open port.
    SimConfig s = path(trace::kProtoUdp, 4, 30);
    s.udp_open = true;
    s.routers[3].silent = true;
    SimNet net(s);
    const auto r = trace_once(trace::kProtoUdp, net, core_config(trace::kProtoUdp));
    CHECK(r.reason == trace::StopReason::Destination && r.dest_ttl == 5 && r.rows.size() == 5U);
    CHECK(r.rows[3].received == 0 && r.rows[3].sent == 3);
    CHECK(r.rows[4].received == 3 && r.rows[4].sent == 3);
}

void cancel_and_errors() {
    SimConfig s = path(trace::kProtoUdp, 6, 20);
    SimNet net(s);
    trace::TraceCore core(core_config(trace::kProtoUdp));
    const auto r = run(core, net, 0, [](trace::TraceCore& c, double elapsed) {
        if (elapsed >= 1500.0) {
            c.cancel();
            return true;
        }
        return false;
    });
    CHECK(r.reason == trace::StopReason::Cancelled);
    CHECK(!r.rows.empty());
    for (std::size_t i = 0; i < r.rows.size(); ++i) {
        CHECK(r.rows[i].ttl == static_cast<int>(i) + 1);
        CHECK(r.rows[i].loss_pct >= 0.0 && r.rows[i].loss_pct <= 100.0);
        CHECK(r.rows[i].received <= r.rows[i].sent);
    }
    // Transient send failures are retried; a permanent one ends the run.
    trace::TraceCore retry(core_config(trace::kProtoUdp));
    TimePoint t{};
    auto p = retry.next_probe(t);
    CHECK(p);
    retry.on_send_failed(p->index, t, true);
    CHECK(!retry.next_probe(t + Ms(5)));
    auto again = retry.next_probe(t + Ms(10));
    CHECK(again && again->ttl == 1 && again->index != p->index);
    retry.on_send_failed(again->index, t + Ms(10), false);
    CHECK(retry.finished() && retry.stop_reason() == trace::StopReason::Error);
    // Invalid configurations are rejected up front.
    auto bad = core_config(trace::kProtoUdp);
    bad.key_base = 0xFF00;
    CHECK(!trace::valid_config(bad));
    bad = core_config(trace::kProtoUdp);
    bad.rate = 0;
    CHECK(!trace::valid_config(bad));
    bad = core_config(trace::kProtoUdp);
    bad.sport = 0;
    CHECK(!trace::valid_config(bad));
}

void mpls_and_max_hops() {
    SimConfig s = path(trace::kProtoUdp, 3);
    s.routers[1].mpls = true;
    s.routers[1].iface = true;
    s.routers[2].iface = true;
    SimNet net(s);
    const auto r = trace_once(trace::kProtoUdp, net, core_config(trace::kProtoUdp));
    CHECK(r.rows[1].responders[0].mpls.size() == 1U && r.rows[1].responders[0].mpls[0].label == 24005U);
    // RFC 5837 objects reach the responder, alone or next to MPLS labels.
    CHECK(r.rows[0].responders[0].mpls.empty() && r.rows[0].responders[0].interfaces.empty());
    for (const std::size_t row : {std::size_t{1}, std::size_t{2}}) {
        const auto& ifs = r.rows[row].responders[0].interfaces;
        CHECK(ifs.size() == 1U && ifs[0].role == trace::InterfaceRole::Incoming && ifs[0].ifindex == 5U &&
              ifs[0].name == "ge-0/0/1" && ifs[0].mtu == 4470U && ifs[0].afi == 0U);
    }
    CHECK(r.rows[2].responders[0].mpls.empty());
    // Longer path than max hops.
    SimNet long_net(path(trace::kProtoIcmp, 12));
    auto cfg = core_config(trace::kProtoIcmp);
    cfg.max_hops = 6;
    const auto m = trace_once(trace::kProtoIcmp, long_net, cfg);
    CHECK(m.reason == trace::StopReason::MaxHops && m.rows.size() == 6U && m.dest_ttl == 0);
    // Window of one TTL still completes.
    SimNet one(path(trace::kProtoTcp, 3));
    cfg = core_config(trace::kProtoTcp);
    cfg.window = 1;
    expect_clean_path(trace_once(trace::kProtoTcp, one, cfg), 4, 3);
    // RTT helper: kernel stamps are used only when consistent.
    const TimePoint tx{};
    const TimePoint rx = tx + Ms(10);
    timespec a{100, 0};
    timespec b{100, 9'000'000};
    CHECK(trace::TraceCore::choose_rtt_ms(tx, a, rx, b) == 9.0);
    timespec stepped_back{99, 0};
    CHECK(trace::TraceCore::choose_rtt_ms(tx, a, rx, stepped_back) == 10.0);
    timespec stepped_fwd{105, 0};
    CHECK(trace::TraceCore::choose_rtt_ms(tx, a, rx, stepped_fwd) == 10.0);
    CHECK(trace::TraceCore::choose_rtt_ms(tx, std::nullopt, rx, b) == 10.0);
    CHECK(trace::TraceCore::choose_rtt_ms(rx, std::nullopt, tx, std::nullopt) == 0.0);
}

// Probe fields a router's quote shows changed, and the TTL it quotes.
void quote_changes() {
    CHECK((trace::quote_change_names(trace::kChangedTos | trace::kChangedSource) ==
           std::vector<std::string>{"tos", "source"}));
    CHECK(trace::quote_change_names(0).empty());
    // A clean path: every quote matches the probe, in every mode.
    for (const bool v6 : {false, true}) {
        for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
            SimConfig s = path(protocol, 3);
            s.v6 = v6;
            SimNet net(s);
            const auto r = trace_once(protocol, net, core_config(protocol, v6));
            CHECK(r.rows.size() == 4U);
            for (std::size_t i = 0; i < r.rows.size(); ++i) {
                const auto& x = r.rows[i].responders.at(0);
                CHECK(x.quote_changes == 0U);
                CHECK(x.quoted_ttl == (i < 3U ? 1 : -1));
                // Errors quote the probe; echo replies and TCP answers do not.
                const bool quoting = i < 3U || protocol == trace::kProtoUdp;
                CHECK(x.quotes == (quoting ? 3 : 0));
            }
        }
    }
    // DSCP remarking after hop 2, a tunnel before hops 3 and 4.
    for (const bool v6 : {false, true}) {
        SimConfig s = path(trace::kProtoUdp, 5);
        s.v6 = v6;
        for (std::size_t i = 2; i < 5; ++i) s.routers[i].remark = true;
        s.target.remark = true;
        s.routers[2].quoted_ttl = 2;
        s.routers[3].quoted_ttl = 3;
        SimNet net(s);
        const auto r = trace_once(trace::kProtoUdp, net, core_config(trace::kProtoUdp, v6));
        CHECK(r.rows.size() == 6U);
        for (std::size_t i = 0; i < r.rows.size(); ++i) {
            const auto& x = r.rows[i].responders.at(0);
            CHECK(x.quote_changes == (i < 2U ? 0U : trace::kChangedTos));
            CHECK(x.quoted_ttl == (i == 2U ? 2 : i == 3U ? 3 : i == 5U ? -1 : 1));
        }
    }
    // A scrubbed IP ID and a NAT's checksum change are named, and still matched.
    {
        SimConfig s = path(trace::kProtoUdp, 3);
        s.scrub_ip_id = true;
        SimNet net(s);
        const auto r = trace_once(trace::kProtoUdp, net, core_config(trace::kProtoUdp));
        expect_clean_path(r, 4, 3);
        for (const auto& row : r.rows) CHECK((row.responders.at(0).quote_changes & trace::kChangedIpId) != 0U);
    }
    {
        SimConfig s = path(trace::kProtoUdp, 3);
        s.nat_checksum_shift = 4;
        SimNet net(s);
        const auto r = trace_once(trace::kProtoUdp, net, core_config(trace::kProtoUdp));
        expect_clean_path(r, 4, 3);
        for (const auto& row : r.rows) CHECK(row.responders.at(0).quote_changes == trace::kChangedChecksum);
    }
    // Every other field, alone; the probe is still found by its keys.
    struct Edit {
        std::uint8_t protocol;
        bool v6;
        std::uint16_t bit;
        std::function<void(Bytes&, std::size_t)> edit;
    };
    const Edit edits[] = {
        {trace::kProtoIcmp, false, trace::kChangedDf, [](Bytes& q, std::size_t) { q[6] = static_cast<std::uint8_t>(q[6] & 0xBFU); }},
        {trace::kProtoIcmp, false, trace::kChangedLength, [](Bytes& q, std::size_t) { set16(q, 2, static_cast<std::uint16_t>(get16(q, 2) + 4U)); }},
        {trace::kProtoIcmp, false, trace::kChangedSource, [](Bytes& q, std::size_t) { q[15] = static_cast<std::uint8_t>(q[15] ^ 1U); }},
        {trace::kProtoIcmp, false, trace::kChangedChecksum, [](Bytes& q, std::size_t at) { set16(q, at + 2U, 0x1234); }},
        {trace::kProtoTcp, false, trace::kChangedTcpSeq, [](Bytes& q, std::size_t at) { set16(q, at + 4U, static_cast<std::uint16_t>(get16(q, at + 4U) ^ 0x8000U)); }},
        {trace::kProtoUdp, true, trace::kChangedFlowLabel, [](Bytes& q, std::size_t) { q[3] = static_cast<std::uint8_t>(q[3] ^ 1U); }},
        {trace::kProtoUdp, true, trace::kChangedLength, [](Bytes& q, std::size_t) { set16(q, 4, static_cast<std::uint16_t>(get16(q, 4) + 8U)); }},
        {trace::kProtoUdp, true, trace::kChangedSource, [](Bytes& q, std::size_t) { q[23] = static_cast<std::uint8_t>(q[23] ^ 1U); }},
    };
    for (const Edit& e : edits) {
        SimConfig s = path(e.protocol, 3);
        s.v6 = e.v6;
        s.edit_quote = e.edit;
        SimNet net(s);
        const auto r = trace_once(e.protocol, net, core_config(e.protocol, e.v6));
        CHECK(r.rows.size() == 4U);
        for (std::size_t i = 0; i < 3U; ++i) CHECK(r.rows[i].responders.at(0).quote_changes == e.bit);
    }
    // Rebuilt quotes (the unprivileged mode) are no evidence.
    {
        SimConfig s = path(trace::kProtoUdp, 3);
        s.routers[1].remark = true;
        SimNet net(s);
        auto cfg = core_config(trace::kProtoUdp);
        cfg.real_quotes = false;
        const auto r = trace_once(trace::kProtoUdp, net, cfg);
        expect_clean_path(r, 4, 3);
        for (const auto& row : r.rows) {
            const auto& x = row.responders.at(0);
            CHECK(x.quotes == 0 && x.quote_changes == 0U && x.quoted_ttl == -1);
        }
    }
}

// Random paths, losses, rate limits, delays and reordering: the trace always
// terminates, rows are ordered and consistent, and a clean reachable path is
// always reported exactly.
void randomized_invariants() {
    std::mt19937 rng(0x5EEDU);
    for (int iteration = 0; iteration < 400; ++iteration) {
        const std::uint8_t protocols[] = {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp};
        const std::uint8_t protocol = protocols[rng() % 3U];
        const int routers = static_cast<int>(rng() % 20U);
        SimConfig s = path(protocol, routers, 1.0 + static_cast<double>(rng() % 60U));
        s.seed = static_cast<std::uint32_t>(rng());
        bool clean = true;
        for (auto& n : s.routers) {
            if (rng() % 8U == 0U) { n.silent = true; clean = false; }
            if (rng() % 10U == 0U) { n.loss = 0.3; clean = false; }
            if (rng() % 10U == 0U) n.extra_ms = static_cast<double>(rng() % 900U);
            if (rng() % 15U == 0U) { n.unreachable_code = static_cast<int>(rng() % 16U); clean = false; }
        }
        if (rng() % 8U == 0U) { s.target_silent = true; clean = false; }
        if (rng() % 10U == 0U) { s.reorder_ms = 30; }
        if (rng() % 10U == 0U) s.duplicate_every = 3;
        if (protocol == trace::kProtoUdp && rng() % 10U == 0U) { s.udp_open = true; clean = false; }
        if (rng() % 10U == 0U) s.scrub_ip_id = true;
        for (const auto& n : s.routers) if (n.extra_ms > 0) clean = clean && n.extra_ms < 1500;
        auto cfg = core_config(protocol);
        cfg.probes = 1 + static_cast<int>(rng() % 5U);
        cfg.window = 1 + static_cast<int>(rng() % 20U);
        cfg.gap_limit = 1 + static_cast<int>(rng() % 6U);
        cfg.max_hops = 1 + static_cast<int>(rng() % 30U);
        cfg.probe_interval = Ms(static_cast<int>(rng() % 1500U));
        cfg.rate = 5.0 + static_cast<double>(rng() % 200U);
        if (cfg.max_hops <= routers) clean = false;
        SimNet net(s);
        trace::TraceCore core(cfg);
        const auto r = run(core, net);
        CHECK(r.reason != trace::StopReason::None && r.reason != trace::StopReason::Error);
        CHECK(static_cast<int>(r.rows.size()) <= cfg.max_hops);
        for (std::size_t i = 0; i < r.rows.size(); ++i) {
            const auto& row = r.rows[i];
            CHECK(row.ttl == static_cast<int>(i) + 1);
            CHECK(row.sent <= cfg.probes && row.received <= row.sent && row.sent >= 0);
            CHECK(row.loss_pct >= 0.0 && row.loss_pct <= 100.0);
            int counted = 0;
            for (const auto& resp : row.responders) counted += resp.count;
            CHECK(counted == row.received);
        }
        if (r.reason == trace::StopReason::Destination) {
            CHECK(r.dest_ttl >= 1 && static_cast<int>(r.rows.size()) == r.dest_ttl);
        }
        if (clean && s.duplicate_every == 0 && s.reorder_ms == 0) {
            // Every router answers (limiter permitting) and the target is reachable.
            CHECK(r.reason == trace::StopReason::Destination || r.reason == trace::StopReason::Unreachable);
            if (r.reason == trace::StopReason::Destination) CHECK(r.dest_ttl == routers + 1);
        }
    }
}

// The state machine must not depend on the family: the same network, timing and
// random choices give the same rows, apart from addresses and ICMP numbers.
void expect_same_trace(const RunResult& a, const RunResult& b) {
    CHECK_RUN(b, a.reason == b.reason && a.dest_ttl == b.dest_ttl && a.duration_ms == b.duration_ms &&
                     a.serial == b.serial && a.rows.size() == b.rows.size() && a.send_ms == b.send_ms);
    CHECK_RUN(b, a.counters.replies == b.counters.replies && a.counters.unmatched == b.counters.unmatched &&
                     a.counters.duplicates == b.counters.duplicates && a.counters.late == b.counters.late &&
                     a.counters.udp_unattributed == b.counters.udp_unattributed);
    for (std::size_t i = 0; i < a.rows.size(); ++i) {
        const auto& x = a.rows[i];
        const auto& y = b.rows[i];
        CHECK_RUN(b, x.sent == y.sent && x.received == y.received && x.reached == y.reached &&
                         x.annotation == (y.annotation == "!4" ? "!3" : y.annotation) &&
                         x.responders.size() == y.responders.size());
        for (std::size_t j = 0; j < x.responders.size(); ++j) {
            const auto& p = x.responders[j];
            const auto& q = y.responders[j];
            CHECK_RUN(b, sim_addr(true, p.addr.v4_host()) == q.addr && p.kind == q.kind && p.rtts == q.rtts &&
                             p.mpls.size() == q.mpls.size() && p.interfaces.size() == q.interfaces.size());
        }
    }
}

void ipv6_matches_ipv4() {
    std::mt19937 rng(0x60606060U);
    int reached = 0;
    int unreachable = 0;
    for (int iteration = 0; iteration < 600; ++iteration) {
        const std::uint8_t protocols[] = {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp};
        const std::uint8_t protocol = protocols[rng() % 3U];
        const int routers = static_cast<int>(rng() % 12U);
        const int codes[] = {0, 1, 3, 13};
        SimConfig s = path(protocol, routers, 1.0 + static_cast<double>(rng() % 60U));
        s.seed = static_cast<std::uint32_t>(rng());
        for (auto& n : s.routers) {
            if (rng() % 8U == 0U) n.silent = true;
            if (rng() % 8U == 0U) n.loss = 0.3;
            if (rng() % 10U == 0U) n.extra_ms = static_cast<double>(rng() % 2500U);
            if (rng() % 20U == 0U) n.unreachable_code = codes[rng() % 4U];
            if (rng() % 4U == 0U) n.mpls = true;
            if (rng() % 4U == 0U) n.iface = true;
        }
        if (rng() % 8U == 0U) s.target_silent = true;
        if (rng() % 8U == 0U) s.target_unreachable_code = codes[rng() % 4U];
        if (rng() % 8U == 0U) s.reorder_ms = 30;
        if (rng() % 8U == 0U) s.duplicate_every = 3;
        if (rng() % 6U == 0U) s.udp_open = s.tcp_open = true;
        if (rng() % 8U == 0U) s.target_reply_addr = 0xCB007163U;
        // One damaged key at a time; the shift needs the second key to be intact.
        if (rng() % 4U == 0U) s.scrub_ip_id = true;
        else if (rng() % 4U == 0U) s.nat_checksum_shift = 1 + static_cast<int>(rng() % 5U);
        auto cfg = core_config(protocol);
        cfg.probes = 1 + static_cast<int>(rng() % 5U);
        cfg.window = 1 + static_cast<int>(rng() % 20U);
        cfg.max_hops = 1 + static_cast<int>(rng() % 20U);
        cfg.probe_interval = Ms(static_cast<int>(rng() % 1500U));
        cfg.seed = rng();
        SimNet net4(s);
        trace::TraceCore core4(cfg);
        const auto four = run(core4, net4);
        s.v6 = true;
        // A TCP scrub has nothing to rewrite in IPv6: the sequence decides in both.
        cfg.source = sim_addr(true, kHost);
        cfg.target = sim_addr(true, kTarget);
        SimNet net6(s);
        trace::TraceCore core6(cfg);
        const auto six = run(core6, net6);
        expect_same_trace(four, six);
        if (six.reason == trace::StopReason::Destination) ++reached;
        if (six.reason == trace::StopReason::Unreachable) ++unreachable;
    }
    CHECK(reached > 100 && unreachable > 50);
}

void ipv6_specifics() {
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
        // Fixed flow label and ports: one path through a balancer.
        SimConfig s = path(protocol, 3);
        s.v6 = true;
        s.ecmp_hop = 2;
        SimNet net(s);
        const auto r = trace_once(protocol, net, core_config(protocol, true));
        CHECK(r.reason == trace::StopReason::Destination && r.rows.size() == 4U);
        CHECK(r.rows[1].responders.size() == 1U);
        CHECK(r.rows[0].responders[0].icmp_type == 3 && r.rows[0].responders[0].icmp_code == 0);
        // Eight quoted transport bytes: no payload key, the transport key is enough.
        s.ecmp_hop = 0;
        s.short_quote = true;
        SimNet short_net(s);
        const auto q = trace_once(protocol, short_net, core_config(protocol, true));
        CHECK(q.reason == trace::StopReason::Destination && q.rows.size() == 4U && q.counters.unmatched == 0U);
        for (const auto& row : q.rows) CHECK(row.received == 3);
    }
    SimConfig s = path(trace::kProtoIcmp, 3);
    s.v6 = true;
    s.routers[1].unreachable_code = 3;
    SimNet net(s);
    const auto r = trace_once(trace::kProtoIcmp, net, core_config(trace::kProtoIcmp, true));
    CHECK(r.reason == trace::StopReason::Unreachable && r.rows.back().annotation == "!4" && r.rows.back().ttl == 2);

    // Datagrams of the other family never match, and mixed configs are rejected.
    trace::TraceCore core(core_config(trace::kProtoUdp, true));
    const TimePoint now{};
    const auto probe = core.next_probe(now);
    CHECK(probe && probe->packet.length == 80U);
    if (!probe) return;
    core.on_sent(probe->index, now, std::nullopt);
    const Bytes sent(probe->packet.bytes.begin(), probe->packet.bytes.end());
    const Bytes in_v4 = icmp_message(router_addr(1), 11, 0, sent);
    core.on_icmp(in_v4.data(), in_v4.size(), now + Ms(5), std::nullopt);
    const Bytes good = icmp6_message(3, 0, sent);
    core.on_icmp6(good.data(), good.size(), trace::Address::v4(router_addr(1)), now + Ms(5), std::nullopt);
    Bytes other = sent;
    other[39] ^= 1U;  // another destination
    other = icmp6_message(3, 0, other);
    core.on_icmp6(other.data(), other.size(), sim_addr(true, router_addr(1)), now + Ms(5), std::nullopt);
    CHECK(core.counters().replies == 0U && core.counters().unmatched == 3U);
    core.on_icmp6(good.data(), good.size(), sim_addr(true, router_addr(1)), now + Ms(5), std::nullopt);
    CHECK(core.counters().replies == 1U);
    CHECK(sent[1] == 0x05U && get16(sent, 2) == 0x4321U);  // the configured flow label

    // A TCP answer counts only from the target.
    trace::TraceCore tcp(core_config(trace::kProtoTcp, true));
    const auto syn = tcp.next_probe(now);
    CHECK(syn && syn->packet.length == 72U);
    if (!syn) return;
    tcp.on_sent(syn->index, now, std::nullopt);
    const Bytes p(syn->packet.bytes.begin(), syn->packet.bytes.end());
    Bytes rst;
    put16(rst, get16(p, 42));
    put16(rst, get16(p, 40));
    put32(rst, 0);
    put32(rst, get32(p, 44) + 1U);
    rst.push_back(0x50);
    rst.push_back(static_cast<std::uint8_t>(trace::kTcpRst | trace::kTcpAck));
    rst.resize(20U, 0);
    tcp.on_tcp6(rst.data(), rst.size(), sim_addr(true, router_addr(1)), now + Ms(4), std::nullopt);
    CHECK(tcp.counters().replies == 0U && !tcp.reached());
    tcp.on_tcp6(rst.data(), rst.size(), sim_addr(true, kTarget), now + Ms(4), std::nullopt);
    CHECK(tcp.counters().replies == 1U && tcp.reached());

    std::string why;
    auto cfg = core_config(trace::kProtoUdp, true);
    CHECK(trace::valid_config(cfg));
    cfg.source = sim_addr(false, kHost);
    CHECK(!trace::valid_config(cfg, &why) && why == "source and target families differ");
    for (const auto& unset : {trace::Address(), trace::Address::v4(0U), trace::Address::v6({})}) {
        cfg = core_config(trace::kProtoUdp, true);
        cfg.target = unset;
        CHECK(!trace::valid_config(cfg, &why) && why == "addresses required");
        cfg = core_config(trace::kProtoUdp, true);
        cfg.source = unset;
        CHECK(!trace::valid_config(cfg, &why) && why == "addresses required");
    }
    cfg = core_config(trace::kProtoUdp, true);
    cfg.flow_label = 0x100000U;
    CHECK(!trace::valid_config(cfg));
}

}  // namespace

// Phase locking (lab finding): a firewall router's drained ICMP bucket refills
// once per second; without interval jitter the same overshoot TTL wins every
// token and the reject shows up hops too far.
void drained_firewall_attribution() {
    for (const std::uint8_t protocol : {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp}) {
        SimConfig s = path(protocol, 4, 2);
        s.firewall_hop = 2;
        SimNet net(s);
        auto cfg = core_config(protocol);
        cfg.probes = 5;
        cfg.timeout = Ms(1000);
        double at = 0;
        std::map<int, int> stops;
        for (int run_index = 0; run_index < 12; ++run_index) {
            cfg.seed = 0x1234U + static_cast<std::uint64_t>(run_index);
            const auto r = trace_once(protocol, net, cfg, at);
            CHECK_RUN(r, r.reason == trace::StopReason::Unreachable || r.reason == trace::StopReason::GapLimit);
            const int stop = r.reason == trace::StopReason::Unreachable ? static_cast<int>(r.rows.size()) : 0;
            if (run_index == 0) CHECK_RUN(r, stop == 3 && r.rows[2].annotation == "!X" && r.rows[1].received == 5);
            ++stops[stop];
            at += r.duration_ms + 50.0;
        }
        if (std::getenv("TRACE_DUMP") != nullptr) {
            std::fprintf(stderr, "protocol %u stops:", static_cast<unsigned>(protocol));
            for (const auto& [ttl, count] : stops) std::fprintf(stderr, " ttl%d=%d", ttl, count);
            std::fputc('\n', stderr);
        }
        // Measured with fixed seeds: 6..8 of 12 (2..3 without jitter, the
        // rest is the router's one token a second shared by four TTLs).
        CHECK(stops[3] >= 5);
    }
}

int main() {
    basic_paths();
    scheduling_rules();
    rate_limited_routers_no_false_loss();
    destination_overshoot();
    unreachable_stops();
    silent_target_gap_limit();
    silent_and_slow_hops();
    gap_rows_finish();
    drained_firewall_attribution();
    ecmp_paris();
    matching_robustness();
    late_replies();
    replies_above_the_stop();
    final_review_rules();
    open_udp_port_serial_mode();
    cancel_and_errors();
    mpls_and_max_hops();
    quote_changes();
    randomized_invariants();
    ipv6_matches_ipv4();
    ipv6_specifics();
    std::puts("trace_core_tests: ok");
    return 0;
}

// Unprivileged mode, wire side: finding probes again from error-queue quotes
// and rebuilding the ICMP errors a raw socket would have read, checked against
// the parsers and end to end through TraceCore.
#include "../include/trace_core.hpp"
#include "../include/trace_unpriv.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <deque>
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
using trace::Address;
using Ms = std::chrono::milliseconds;

const Address kHost4 = Address::parse("192.0.2.1");
const Address kTarget4 = Address::parse("203.0.113.10");
const Address kHost6 = Address::parse("2001:db8::1");
const Address kTarget6 = Address::parse("2001:db8:ffff::10");

Address router(bool v6, int hop) {
    return Address::parse(v6 ? "2001:db8:1::" + std::to_string(hop) : "198.51.100." + std::to_string(hop));
}

Bytes probe(std::uint8_t protocol, bool v6, std::uint16_t key, std::uint8_t ttl = 3) {
    trace::ProbeSpec spec;
    spec.protocol = protocol;
    spec.src = v6 ? kHost6 : kHost4;
    spec.dst = v6 ? kTarget6 : kTarget4;
    spec.ttl = ttl;
    spec.ip_id = key;
    spec.payload_key = key;
    spec.flow_label = 0x12345;
    spec.sport = 40000;
    spec.dport = protocol == trace::kProtoTcp ? 80 : 33434;
    spec.echo_id = 0x4242;
    spec.echo_seq = key;
    spec.icmp_checksum = 0x5A5A;
    spec.udp_checksum = key;
    spec.tcp_seq = 1000U + key;
    trace::ProbePacket packet;
    CHECK(trace::build_probe(spec, packet));
    return Bytes(packet.bytes.begin(), packet.bytes.begin() + static_cast<std::ptrdiff_t>(packet.length));
}

// What the error queue returns of a probe: ICMP from the echo header, UDP
// after the UDP header, `quoted` bytes of it.
Bytes queue_data(const Bytes& sent, std::size_t quoted) {
    trace::ProbeView v;
    CHECK(trace::view_probe(sent.data(), sent.size(), v));
    const std::size_t from = v.payload;
    const std::size_t to = std::min(sent.size(), from + quoted);
    return Bytes(sent.begin() + static_cast<std::ptrdiff_t>(from), sent.begin() + static_cast<std::ptrdiff_t>(to));
}

void views() {
    for (const bool v6 : {false, true}) {
        trace::ProbeView v;
        const Bytes icmp = probe(trace::kProtoIcmp, v6, 77, 5);
        CHECK(trace::view_probe(icmp.data(), icmp.size(), v));
        CHECK(v.protocol == trace::kProtoIcmp && v.ttl == 5 && v.echo_seq == 77 && v.payload == v.transport);
        CHECK(v.family == (v6 ? trace::Family::V6 : trace::Family::V4) && v.src == (v6 ? kHost6 : kHost4) &&
              v.dst == (v6 ? kTarget6 : kTarget4));
        const Bytes udp = probe(trace::kProtoUdp, v6, 78);
        CHECK(trace::view_probe(udp.data(), udp.size(), v));
        CHECK(v.protocol == trace::kProtoUdp && v.sport == 40000 && v.dport == 33434 && v.payload == v.transport + 8U);
        const Bytes tcp = probe(trace::kProtoTcp, v6, 79);
        CHECK(trace::view_probe(tcp.data(), tcp.size(), v) && v.protocol == trace::kProtoTcp && v.dport == 80);

        // Truncated, longer than the header says, or not version 4 / 6.
        CHECK(!trace::view_probe(udp.data(), udp.size() - 1U, v));
        Bytes longer = udp;
        longer.push_back(0);
        CHECK(!trace::view_probe(longer.data(), longer.size(), v));
        Bytes bad = udp;
        bad[0] = 0x55U;
        CHECK(!trace::view_probe(bad.data(), bad.size(), v));
        CHECK(!trace::view_probe(nullptr, 0, v));
    }
    trace::ProbeView v;
    Bytes options = probe(trace::kProtoUdp, false, 5);
    options[0] = 0x46U;  // IHL 6
    CHECK(!trace::view_probe(options.data(), options.size(), v));
    Bytes fragment = probe(trace::kProtoUdp, false, 5);
    fragment[6] |= 0x20U;  // MF
    CHECK(!trace::view_probe(fragment.data(), fragment.size(), v));
    Bytes reply = probe(trace::kProtoIcmp, false, 5);
    reply[20] = trace::kIcmpEchoReply;  // not a probe of ours
    CHECK(!trace::view_probe(reply.data(), reply.size(), v));
    Bytes udp_length = probe(trace::kProtoUdp, false, 5);
    udp_length[25] = static_cast<std::uint8_t>(udp_length[25] + 1U);  // UDP length off by one
    CHECK(!trace::view_probe(udp_length.data(), udp_length.size(), v));
}

void sent_table() {
    for (const bool v6 : {false, true}) {
        const trace::Family family = v6 ? trace::Family::V6 : trace::Family::V4;
        trace::SentProbes sent;
        const Bytes a = probe(trace::kProtoUdp, v6, 100);
        const Bytes b = probe(trace::kProtoUdp, v6, 101);
        const Bytes e = probe(trace::kProtoIcmp, v6, 100);
        CHECK(sent.record(a.data(), a.size()) && sent.record(b.data(), b.size()) && sent.record(e.data(), e.size()));
        CHECK(!sent.record(probe(trace::kProtoTcp, v6, 9).data(), probe(trace::kProtoTcp, v6, 9).size()));
        CHECK(sent.size() == 3U);

        // UDP: two payload bytes are enough; one is not.
        const Bytes qa = queue_data(a, 2);
        const auto* found = sent.find(family, trace::kProtoUdp, 40000, qa.data(), qa.size());
        CHECK(found != nullptr && *found == a);
        const Bytes qb = queue_data(b, 32);
        CHECK(sent.find(family, trace::kProtoUdp, 40000, qb.data(), qb.size()) != nullptr &&
              *sent.find(family, trace::kProtoUdp, 40000, qb.data(), qb.size()) == b);
        CHECK(sent.find(family, trace::kProtoUdp, 40000, qa.data(), 1) == nullptr);
        CHECK(sent.find(family, trace::kProtoUdp, 40001, qa.data(), qa.size()) == nullptr);  // another port
        const trace::Family other = v6 ? trace::Family::V4 : trace::Family::V6;
        CHECK(sent.find(other, trace::kProtoUdp, 40000, qa.data(), qa.size()) == nullptr);
        // The bytes after the word must agree too (the IPv6 payload key).
        Bytes wrong = queue_data(a, 4);
        wrong[3] = static_cast<std::uint8_t>(wrong[3] ^ 0xFFU);
        CHECK(sent.find(family, trace::kProtoUdp, 40000, wrong.data(), wrong.size()) == nullptr);

        // ICMP: the echo header is needed, the sequence names the probe.
        const Bytes qe = queue_data(e, 8);
        CHECK(sent.find(family, trace::kProtoIcmp, 0, qe.data(), qe.size()) != nullptr &&
              *sent.find(family, trace::kProtoIcmp, 0, qe.data(), qe.size()) == e);
        CHECK(sent.find(family, trace::kProtoIcmp, 0, qe.data(), 7) == nullptr);
        Bytes not_echo = qe;
        not_echo[0] = 0;
        CHECK(sent.find(family, trace::kProtoIcmp, 0, not_echo.data(), not_echo.size()) == nullptr);
        CHECK(sent.find(family, trace::kProtoTcp, 40000, qa.data(), qa.size()) == nullptr);
        CHECK(sent.find(family, trace::kProtoUdp, 40000, nullptr, 4) == nullptr);
    }

    // Capacity: the oldest record goes; one recorded again stays.
    trace::SentProbes small(3);
    std::vector<Bytes> p;
    for (std::uint16_t k = 1; k <= 4; ++k) p.push_back(probe(trace::kProtoIcmp, false, k));
    for (int i = 0; i < 3; ++i) CHECK(small.record(p[static_cast<std::size_t>(i)].data(), p[static_cast<std::size_t>(i)].size()));
    CHECK(small.record(p[0].data(), p[0].size()));  // 1 again: 2 is now the oldest
    CHECK(small.record(p[3].data(), p[3].size()));
    auto has = [&](const Bytes& b) {
        const Bytes q = queue_data(b, 8);
        return small.find(trace::Family::V4, trace::kProtoIcmp, 0, q.data(), q.size()) != nullptr;
    };
    CHECK(small.size() == 3U && has(p[0]) && !has(p[1]) && has(p[2]) && has(p[3]));
    // A long run of the same few identities never grows the table.
    for (int i = 0; i < 10000; ++i) CHECK(small.record(p[static_cast<std::size_t>(i % 2)].data(), p[0].size()));
    CHECK(small.size() <= 3U && has(p[0]) && has(p[1]));
}

void rebuilt_errors() {
    // IPv4 Time Exceeded around a UDP probe: parses as a raw socket's, quote TTL 1.
    const Bytes udp = probe(trace::kProtoUdp, false, 300, 7);
    Bytes d;
    CHECK(trace::rebuild_icmp_error(router(false, 2), kHost4, trace::kIcmpTimeExceeded, 0, 0, udp, d));
    CHECK(trace::internet_checksum(d.data(), 20) == 0U && trace::internet_checksum(d.data() + 20, d.size() - 20U) == 0U);
    trace::IcmpMessage m;
    CHECK(trace::parse_icmp_datagram(d.data(), d.size(), m));
    CHECK(m.from == router(false, 2) && m.meaning == trace::IcmpClass::TimeExceeded && m.has_quote);
    CHECK(m.quote.protocol == trace::kProtoUdp && m.quote.udp_checksum == 300 && m.quote.sport == 40000 &&
          m.quote.dport == 33434 && m.quote.dst == kTarget4 && m.quote.ip.ttl == 1 && m.quote.ip.id == 300);
    CHECK(trace::internet_checksum(d.data() + 28, 20) == 0U);  // quoted header checksum fixed after the TTL
    CHECK(!m.extensions.present);

    // Fragmentation needed carries the next-hop MTU; the quote keeps its TTL.
    CHECK(trace::rebuild_icmp_error(router(false, 3), kHost4, trace::kIcmpDestUnreachable, 4, 1400, udp, d));
    CHECK(trace::parse_icmp_datagram(d.data(), d.size(), m));
    CHECK(m.too_big && m.next_hop_mtu == 1400 && m.quote.ip.ttl == 7);
    CHECK(trace::rebuild_icmp_error(router(false, 3), kHost4, trace::kIcmpDestUnreachable, 4, 0x12345, udp, d));
    CHECK(trace::parse_icmp_datagram(d.data(), d.size(), m) && m.next_hop_mtu == 0xFFFFU);
    // Port unreachable from the target.
    CHECK(trace::rebuild_icmp_error(kTarget4, kHost4, trace::kIcmpDestUnreachable, 3, 0, udp, d));
    CHECK(trace::parse_icmp_datagram(d.data(), d.size(), m) && m.port_unreachable && m.from == kTarget4);

    // A long probe (path MTU) is quoted up to kRebuiltQuote bytes only.
    trace::ProbeSpec spec;
    spec.protocol = trace::kProtoUdp;
    spec.src = kHost4;
    spec.dst = kTarget4;
    spec.ttl = 9;
    spec.sport = 40000;
    spec.dport = 33434;
    spec.udp_checksum = 0x1234;
    Bytes sized;
    CHECK(trace::build_sized_probe(spec, 1500, sized));
    CHECK(trace::rebuild_icmp_error(router(false, 3), kHost4, trace::kIcmpDestUnreachable, 4, 1400, sized, d));
    CHECK(d.size() == 28U + trace::kRebuiltQuote);
    CHECK(trace::parse_icmp_datagram(d.data(), d.size(), m) && m.has_quote && m.quote.udp_checksum == 0x1234 &&
          m.quote.ip.total_length == 1500 && !m.extensions.present);

    // ICMPv6 around a v6 ICMP probe: hop limit 1, payload key in reach.
    const Bytes echo6 = probe(trace::kProtoIcmp, true, 400, 4);
    CHECK(trace::rebuild_icmp6_error(trace::kIcmp6TimeExceeded, 0, 0, echo6, d));
    CHECK(trace::parse_icmp6_message(d.data(), d.size(), router(true, 1), m));
    CHECK(m.meaning == trace::IcmpClass::TimeExceeded && m.has_quote && m.quote.echo_seq == 400 &&
          m.quote.ip6.hop_limit == 1 && m.quote.second_key && *m.quote.second_key == 400 && m.from == router(true, 1));
    CHECK(trace::rebuild_icmp6_error(trace::kIcmp6PacketTooBig, 0, 1280, echo6, d));
    CHECK(trace::parse_icmp6_message(d.data(), d.size(), router(true, 1), m) && m.too_big && m.next_hop_mtu == 1280);

    // Wrong family or no probe at all.
    CHECK(!trace::rebuild_icmp_error(router(true, 1), kHost4, 11, 0, 0, udp, d));
    CHECK(!trace::rebuild_icmp_error(router(false, 1), kHost4, 11, 0, 0, echo6, d));
    CHECK(!trace::rebuild_icmp6_error(3, 0, 0, udp, d));
    CHECK(!trace::rebuild_icmp_error(router(false, 1), kHost4, 11, 0, 0, Bytes{0x45, 0, 0}, d));

    // Echo Reply from a ping socket (no IP header) gets one.
    const Bytes echo = probe(trace::kProtoIcmp, false, 500);
    Bytes body(echo.begin() + 20, echo.end());
    body[0] = trace::kIcmpEchoReply;
    CHECK(trace::rebuild_echo_reply(kTarget4, kHost4, body.data(), body.size(), d));
    CHECK(trace::parse_icmp_datagram(d.data(), d.size(), m));
    CHECK(m.meaning == trace::IcmpClass::EchoReply && m.echo_seq == 500 && m.echo_id == 0x4242 && m.from == kTarget4);
    CHECK(!trace::rebuild_echo_reply(kTarget4, kHost4, body.data(), 7, d));
    CHECK(!trace::rebuild_echo_reply(kTarget6, kHost4, body.data(), body.size(), d));
}

// A whole trace where every router error goes through the error-queue path:
// the core must see the same hops as from a raw socket. `quoted`: payload
// bytes the routers quote (2 is the least that works for UDP).
void end_to_end(std::uint8_t protocol, bool v6, std::size_t quoted) {
    trace::CoreConfig cfg;
    cfg.protocol = protocol;
    cfg.source = v6 ? kHost6 : kHost4;
    cfg.target = v6 ? kTarget6 : kTarget4;
    cfg.sport = protocol == trace::kProtoUdp ? std::uint16_t{40000} : std::uint16_t{0};
    cfg.dport = 33434;
    cfg.ident = 0x4242;
    cfg.max_hops = 10;
    cfg.probes = 2;
    cfg.probe_interval = Ms(0);
    cfg.rate = 1000;
    cfg.timeout = Ms(500);
    CHECK(trace::valid_config(cfg));
    trace::TraceCore core(cfg);
    trace::SentProbes sent;
    constexpr int kTargetTtl = 4;
    const trace::Family family = v6 ? trace::Family::V6 : trace::Family::V4;

    trace::TimePoint now{};
    std::deque<std::pair<Bytes, trace::TimePoint>> in_flight;
    for (int step = 0; step < 2000 && !core.finished(); ++step) {
        core.on_timer(now);
        while (auto p = core.next_probe(now)) {
            core.on_sent(p->index, now, std::nullopt);
            CHECK(sent.record(p->packet.bytes.data(), p->packet.length));
            in_flight.emplace_back(Bytes(p->packet.bytes.begin(), p->packet.bytes.begin() + static_cast<std::ptrdiff_t>(p->packet.length)),
                                   now + Ms(5));
        }
        while (!in_flight.empty() && in_flight.front().second <= now) {
            const Bytes wire = in_flight.front().first;
            in_flight.pop_front();
            trace::ProbeView v;
            CHECK(trace::view_probe(wire.data(), wire.size(), v));
            // The kernel hands over the quote; the probe is found from it.
            const Bytes q = queue_data(wire, protocol == trace::kProtoIcmp ? 8U : quoted);
            const auto* original = sent.find(family, protocol, v.sport, q.data(), q.size());
            CHECK(original != nullptr && *original == wire);
            Bytes d;
            if (v.ttl >= kTargetTtl) {
                if (protocol == trace::kProtoIcmp) {
                    Bytes body(wire.begin() + static_cast<std::ptrdiff_t>(v.transport), wire.end());
                    body[0] = v6 ? std::uint8_t{trace::kIcmp6EchoReply} : std::uint8_t{trace::kIcmpEchoReply};
                    if (v6) {
                        core.on_icmp6(body.data(), body.size(), cfg.target, now, std::nullopt);
                    } else {
                        CHECK(trace::rebuild_echo_reply(cfg.target, cfg.source, body.data(), body.size(), d));
                        core.on_icmp(d.data(), d.size(), now, std::nullopt);
                    }
                } else if (v6) {
                    CHECK(trace::rebuild_icmp6_error(trace::kIcmp6DestUnreachable, 4, 0, *original, d));
                    core.on_icmp6(d.data(), d.size(), cfg.target, now, std::nullopt);
                } else {
                    CHECK(trace::rebuild_icmp_error(cfg.target, cfg.source, trace::kIcmpDestUnreachable, 3, 0, *original, d));
                    core.on_icmp(d.data(), d.size(), now, std::nullopt);
                }
            } else if (v6) {
                CHECK(trace::rebuild_icmp6_error(trace::kIcmp6TimeExceeded, 0, 0, *original, d));
                core.on_icmp6(d.data(), d.size(), router(true, v.ttl), now, std::nullopt);
            } else {
                CHECK(trace::rebuild_icmp_error(router(false, v.ttl), cfg.source, trace::kIcmpTimeExceeded, 0, 0, *original, d));
                core.on_icmp(d.data(), d.size(), now, std::nullopt);
            }
        }
        (void)core.take_completed_rows();
        now += Ms(1);
    }
    CHECK(core.finished() && core.reached() && core.dest_ttl() == kTargetTtl);
    CHECK(core.counters().unmatched == 0U);
    const auto rows = core.final_rows();
    CHECK(rows.size() == static_cast<std::size_t>(kTargetTtl));
    for (const auto& row : rows) {
        CHECK(row.sent == 2 && row.received == 2 && row.responders.size() == 1U);
        CHECK(row.responders[0].addr == (row.ttl == kTargetTtl ? cfg.target : router(v6, row.ttl)));
    }
}

}  // namespace

int main() {
    views();
    sent_table();
    rebuilt_errors();
    for (const bool v6 : {false, true}) {
        end_to_end(trace::kProtoIcmp, v6, 8);
        end_to_end(trace::kProtoUdp, v6, 2);
        end_to_end(trace::kProtoUdp, v6, 64);
    }
    std::puts("trace unprivileged tests passed");
    return 0;
}

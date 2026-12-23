// Path MTU discovery against a simulated path with a virtual clock: link MTUs,
// routers that report them, report nothing useful or drop silently, lost and
// late replies, forged messages; both families and all protocols.
#include "../include/trace_pmtu.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <random>
#include <string>
#include <vector>

namespace {

#define CHECK(cond)                                                                        \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);  \
            std::abort();                                                                  \
        }                                                                                  \
    } while (0)

using Bytes = std::vector<std::uint8_t>;
using trace::Address;
using trace::PathMtuStatus;
using trace::TimePoint;
using Ms = std::chrono::milliseconds;

const Address kHost4 = Address::v4(0xC0000201U);
const Address kTarget4 = Address::v4(0xCB00710AU);
const Address kHost6 = Address::parse("2001:db8::1");
const Address kTarget6 = Address::parse("2001:db8:ffff::a");
constexpr std::uint8_t kProtocols[] = {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp};

Address router(bool v6, int hop) {
    return v6 ? Address::parse("2001:db8:0:" + std::to_string(hop) + "::1")
              : Address::v4(0xC6336400U + static_cast<std::uint32_t>(hop));
}

std::uint16_t get16(const Bytes& b, std::size_t at) {
    return static_cast<std::uint16_t>((static_cast<unsigned>(b[at]) << 8U) | b[at + 1U]);
}
std::uint32_t get32(const Bytes& b, std::size_t at) {
    return (static_cast<std::uint32_t>(get16(b, at)) << 16U) | get16(b, at + 2U);
}
void put16(Bytes& b, std::uint32_t v) {
    b.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
    b.push_back(static_cast<std::uint8_t>(v & 0xFFU));
}
void put32(Bytes& b, std::uint32_t v) {
    put16(b, v >> 16U);
    put16(b, v & 0xFFFFU);
}

struct Link {
    std::uint32_t mtu = 1500;
    enum class Mode { Reports, NoValue, Silent } mode = Mode::Reports;  // of the router before it
};

struct Net {
    bool v6 = false;
    std::vector<Link> links;       // links[i] follows router i + 1; the first hop is the interface
    int hops = 4;                  // the target answers at this TTL
    bool target_silent = false;
    bool open = false;             // UDP data / SYN-ACK
    bool repeats = false;          // every answer comes twice
    int drop_first = 0;            // the first N replies are lost
    std::uint32_t device_mtu = 0;  // sends above it are refused locally (0: no limit)
    std::uint32_t forged_mtu = 0;  // the reporting routers lie with this value
};

trace::PathMtuConfig config(const Net& net, std::uint8_t protocol, std::uint32_t first = 1500) {
    trace::PathMtuConfig c;
    c.flow.protocol = protocol;
    c.flow.source = net.v6 ? kHost6 : kHost4;
    c.flow.target = net.v6 ? kTarget6 : kTarget4;
    c.flow.sport = 40000;
    c.flow.dport = protocol == trace::kProtoTcp ? 80 : 33434;
    c.flow.ident = 0x4242;
    c.flow.key_base = 1000;
    c.flow.tcp_base = 0xFFFFF000U;  // the sequence numbers wrap
    c.ttl = net.hops;
    c.responders = {c.flow.target};
    c.first_size = first;
    c.wait = Ms(1000);
    return c;
}

struct Outcome {
    trace::PathMtuResult result;
    std::vector<std::uint32_t> sizes;
    double ms = 0;
};

trace::IcmpMessage icmp_error(bool v6, std::uint8_t type, std::uint8_t code, std::uint32_t word, const Bytes& quote,
                              const Address& from) {
    Bytes icmp = {type, code, 0, 0};
    put32(icmp, word);
    icmp.insert(icmp.end(), quote.begin(), quote.end());
    trace::IcmpMessage m;
    if (v6) {
        CHECK(trace::parse_icmp6_message(icmp.data(), icmp.size(), from, m));
        return m;
    }
    Bytes packet = {0x45, 0};
    put16(packet, static_cast<std::uint32_t>(20U + icmp.size()));
    put32(packet, 0);
    packet.push_back(64);
    packet.push_back(trace::kProtoIcmp);
    put16(packet, 0);
    put32(packet, from.v4_host());
    put32(packet, kHost4.v4_host());
    packet.insert(packet.end(), icmp.begin(), icmp.end());
    CHECK(trace::parse_icmp_datagram(packet.data(), packet.size(), m));
    return m;
}

using Reply = std::function<bool(trace::PathMtu&, TimePoint)>;

// What the path answers to `p`; empty when nothing comes back.
Reply answer(const Net& net, std::uint8_t protocol, const Bytes& p) {
    const std::size_t at = net.v6 ? 40U : 20U;
    CHECK(net.v6 ? get16(p, 4) + 40U == p.size() : get16(p, 2) == p.size() && get16(p, 6) == 0x4000U);
    const int ttl = p[net.v6 ? 7 : 8];
    // IPv4 routers quote the header and 8 bytes; IPv6 errors fit 1280 bytes.
    const std::size_t quoted = net.v6 ? std::min(p.size(), std::size_t{1232}) : 28U;
    const Bytes quote(p.begin(), p.begin() + static_cast<std::ptrdiff_t>(quoted));
    for (std::size_t i = 0; i < net.links.size() && static_cast<int>(i) + 1 < ttl; ++i) {
        const Link& link = net.links[i];
        if (p.size() <= link.mtu) continue;
        if (link.mode == Link::Mode::Silent) return {};
        const std::uint32_t mtu = link.mode == Link::Mode::NoValue ? 0U : net.forged_mtu != 0U ? net.forged_mtu : link.mtu;
        const auto m = net.v6 ? icmp_error(true, 2, 0, mtu, quote, router(true, static_cast<int>(i) + 1))
                              : icmp_error(false, 3, 4, mtu, quote, router(false, static_cast<int>(i) + 1));
        CHECK(m.too_big && m.next_hop_mtu == mtu);
        return [m](trace::PathMtu& d, TimePoint now) { return d.on_icmp(m, now); };
    }
    if (net.target_silent) return {};
    const Address target = net.v6 ? kTarget6 : kTarget4;
    if (protocol == trace::kProtoIcmp) {
        trace::IcmpMessage m;
        m.from = target;
        m.meaning = trace::IcmpClass::EchoReply;
        m.echo_id = get16(p, at + 4U);
        m.echo_seq = get16(p, at + 6U);
        return [m](trace::PathMtu& d, TimePoint now) { return d.on_icmp(m, now); };
    }
    if (protocol == trace::kProtoUdp) {
        CHECK(get16(p, at + 4U) == p.size() - at);
        const std::uint16_t port = get16(p, at + 2U);
        if (net.open) return [target, port](trace::PathMtu& d, TimePoint now) { return d.on_udp_reply(target, port, now); };
        const auto m = icmp_error(net.v6, net.v6 ? 1 : 3, net.v6 ? 4 : 3, 0, quote, target);
        return [m](trace::PathMtu& d, TimePoint now) { return d.on_icmp(m, now); };
    }
    trace::TcpSegment s;
    s.from = target;
    s.sport = get16(p, at + 2U);
    s.dport = get16(p, at);
    s.flags = net.open ? 0x12U : 0x14U;
    s.ack = get32(p, at + 4U) + 1U + (net.open ? 0U : static_cast<std::uint32_t>(p.size() - at - 32U));
    return [s](trace::PathMtu& d, TimePoint now) { return d.on_tcp(s, now); };
}

Outcome run(const Net& net, std::uint8_t protocol, trace::PathMtuConfig cfg, double rtt_ms = 20) {
    trace::PathMtu pmtu(cfg);
    Outcome out;
    TimePoint now{};
    std::vector<std::pair<TimePoint, Reply>> queue;
    int replies = 0;
    for (int guard = 0; guard < 10000 && !pmtu.finished(); ++guard) {
        for (auto it = queue.begin(); it != queue.end();) {
            if (it->first > now) {
                ++it;
                continue;
            }
            const Reply reply = it->second;
            it = queue.erase(it);
            CHECK(reply(pmtu, now));
        }
        pmtu.on_timer(now);
        if (auto probe = pmtu.next_probe(now)) {
            CHECK(!pmtu.next_probe(now));  // one at a time
            const auto size = static_cast<std::uint32_t>(probe->packet.size());
            if (net.device_mtu != 0U && size > net.device_mtu) {
                pmtu.on_send_too_big(probe->index, now);
                continue;
            }
            out.sizes.push_back(size);
            pmtu.on_sent(probe->index, now);
            Reply reply = answer(net, protocol, probe->packet);
            if (reply && net.repeats) queue.emplace_back(now + Ms(static_cast<int>(rtt_ms) + 12), reply);
            if (reply && ++replies > net.drop_first)
                queue.emplace_back(now + std::chrono::duration_cast<trace::Clock::duration>(
                                             std::chrono::duration<double, std::milli>(rtt_ms)), std::move(reply));
        }
        if (pmtu.finished()) break;
        TimePoint next = pmtu.next_wakeup(now);
        for (const auto& item : queue) next = std::min(next, item.first);
        now = std::max(next, now + std::chrono::microseconds(1));
    }
    CHECK(pmtu.finished() && !pmtu.next_probe(now));
    out.result = pmtu.result();
    out.ms = std::chrono::duration<double, std::milli>(now - TimePoint{}).count();
    CHECK(out.result.probes == static_cast<int>(out.sizes.size()) && out.result.probes <= trace::PathMtu::kMaxProbes);
    return out;
}

Net net_of(bool v6, std::vector<Link> links = {}) {
    Net net;
    net.v6 = v6;
    net.links = std::move(links);
    return net;
}

void sized_probes() {
    for (const bool v6 : {false, true}) {
        for (const std::uint8_t protocol : kProtocols) {
            trace::ProbeSpec spec;
            spec.protocol = protocol;
            spec.src = v6 ? kHost6 : kHost4;
            spec.dst = v6 ? kTarget6 : kTarget4;
            spec.ttl = 4;
            spec.ip_id = spec.payload_key = spec.echo_seq = spec.udp_checksum = 0x0BAD;
            spec.icmp_checksum = 0xBEEF;
            const std::size_t smallest = trace::probe_length(spec.src.family(), protocol);
            Bytes out;
            trace::ProbePacket small;
            CHECK(trace::build_probe(spec, small) && small.length == smallest);
            CHECK(trace::build_sized_probe(spec, smallest, out) && out.size() == smallest);
            CHECK(std::equal(out.begin(), out.end(), small.bytes.begin()));
            for (const std::size_t length : {smallest + 1U, std::size_t{1279}, std::size_t{1500}, std::size_t{65535}}) {
                CHECK(trace::build_sized_probe(spec, length, out) && out.size() == length);
                const std::size_t at = v6 ? 40U : 20U;
                std::uint32_t seed = 0;
                if (v6 || protocol != trace::kProtoIcmp) {
                    const std::size_t n = spec.src.size();
                    seed = trace::ones_sum(spec.src.bytes().data(), n);
                    seed = trace::ones_sum(spec.dst.bytes().data(), n, seed);
                    seed += (v6 && protocol == trace::kProtoIcmp ? 58U : protocol) + static_cast<std::uint32_t>(length - at);
                }
                CHECK(trace::internet_checksum(&out[at], length - at, seed) == 0U);
            }
            CHECK(!trace::build_sized_probe(spec, smallest - 1U, out) && !trace::build_sized_probe(spec, 65536, out));
        }
    }
    CHECK(trace::probe_length(trace::Family::None, trace::kProtoUdp) == 0U);
    CHECK(trace::probe_length(trace::Family::V4, 47) == 0U);
}

void clean_and_reported() {
    for (const bool v6 : {false, true}) {
        for (const std::uint8_t protocol : kProtocols) {
            for (const bool open : {false, true}) {
                Net net = net_of(v6);
                net.open = open;
                auto r = run(net, protocol, config(net, protocol));
                CHECK(r.result.status == PathMtuStatus::Ok && r.result.mtu == 1500U && r.result.failed == 0U);
                CHECK(r.sizes == std::vector<std::uint32_t>{1500U} && r.result.limits.empty() && r.ms < 100);

                // Two smaller links, each reported by the router before it.
                net.links = {{1500}, {1400}, {1300}};
                r = run(net, protocol, config(net, protocol));
                CHECK(r.result.status == PathMtuStatus::Ok && r.result.mtu == 1300U && r.result.failed == 1400U);
                CHECK((r.sizes == std::vector<std::uint32_t>{1500U, 1400U, 1300U}));
                CHECK(r.result.limits.size() == 2U && r.result.limits[0].from == router(v6, 2) &&
                      r.result.limits[0].mtu == 1400U && r.result.limits[1].from == router(v6, 3) &&
                      r.result.limits[1].mtu == 1300U);

                // One lost reply costs one timeout, not the result.
                net.drop_first = 2;
                r = run(net, protocol, config(net, protocol));
                CHECK(r.result.status == PathMtuStatus::Ok && r.result.mtu == 1300U && r.sizes.size() == 5U);
            }
        }
    }
}

void routers_without_a_value() {
    for (const std::uint32_t mtu : {1492U, 1400U, 1006U, 1390U}) {
        Net net = net_of(false, {{1500}, {mtu, Link::Mode::NoValue}});
        const auto r = run(net, trace::kProtoUdp, config(net, trace::kProtoUdp));
        // The largest common size that fits, found quickly: every step is answered.
        CHECK(r.result.status == PathMtuStatus::Ok && r.result.mtu <= mtu && r.result.failed > mtu);
        CHECK(r.result.mtu == (mtu == 1390U ? 1380U : mtu) && r.ms < 1000);
        CHECK(r.result.limits.size() == 1U && r.result.limits[0].mtu == 0U);
    }
}

void black_holes() {
    for (const bool v6 : {false, true}) {
        for (const std::uint8_t protocol : kProtocols) {
            Net net = net_of(v6, {{1500}, {1400, Link::Mode::Silent}});
            auto r = run(net, protocol, config(net, protocol));
            CHECK(r.result.status == PathMtuStatus::BlackHole && r.result.mtu == 1400U && r.result.failed == 1412U);
            CHECK(r.result.limits.empty());
            // A reported link in front of a silent one.
            net.links = {{1480}, {1360, Link::Mode::Silent}};
            r = run(net, protocol, config(net, protocol));
            CHECK(r.result.status == PathMtuStatus::BlackHole && r.result.mtu == 1360U && r.result.failed == 1372U);
            CHECK(r.result.limits.size() == 1U && r.result.limits[0].mtu == 1480U);
            // A silent link in front of a reported one.
            net.links = {{1400, Link::Mode::Silent}, {1300}};
            r = run(net, protocol, config(net, protocol));
            CHECK(r.result.mtu == 1300U && r.result.limits.size() == 1U && r.result.limits[0].from == router(v6, 2));
            CHECK(r.result.status == PathMtuStatus::Ok);  // 1300 is reported; more was refused with an error
            // Nothing answers this phase: no guess.
            net.target_silent = true;
            net.links.clear();
            r = run(net, protocol, config(net, protocol));
            CHECK(r.result.status == PathMtuStatus::Unknown && r.result.mtu == 0U && r.result.probes == 6);
        }
    }
}

void local_limits() {
    for (const bool v6 : {false, true}) {
        // The device refuses what the interface MTU promised.
        Net net = net_of(v6);
        net.device_mtu = 1450;
        auto r = run(net, trace::kProtoUdp, config(net, trace::kProtoUdp));
        CHECK(r.result.status == PathMtuStatus::Ok && r.result.mtu == 1450U);
        // Loopback: more than one datagram can hold.
        net.device_mtu = 0;
        r = run(net, trace::kProtoIcmp, config(net, trace::kProtoIcmp, 65536));
        CHECK(r.result.status == PathMtuStatus::Ok && r.result.mtu == 65535U && r.result.interface_mtu == 65535U);
        // Unusable interface MTU: nothing is sent.
        r = run(net, trace::kProtoIcmp, config(net, trace::kProtoIcmp, v6 ? 1279 : 67));
        CHECK(r.result.status == PathMtuStatus::Unknown && r.result.probes == 0);
    }
}

void forged_and_foreign() {
    // Values that cannot be true are ignored; the link then looks silent.
    for (const bool v6 : {false, true}) {
        Net net = net_of(v6, {{1500}, {1400}});
        net.forged_mtu = v6 ? 1279 : 67;
        const auto r = run(net, trace::kProtoUdp, config(net, trace::kProtoUdp));
        CHECK(r.result.status == PathMtuStatus::BlackHole && r.result.mtu == 1400U && r.result.limits.empty());
        // Not smaller than the datagram: as if no value was given.
        net.forged_mtu = 9000;
        const auto big = run(net, trace::kProtoUdp, config(net, trace::kProtoUdp));
        CHECK(big.result.status == PathMtuStatus::Ok && big.result.mtu == 1400U && big.result.limits.size() == 1U &&
              big.result.limits[0].mtu == 0U);
    }
    // Only this phase's probes match: other keys, ports, identifiers do not.
    for (const bool v6 : {false, true}) {
        for (const std::uint8_t protocol : kProtocols) {
            Net net = net_of(v6, {{1400}});
            const auto cfg = config(net, protocol);
            trace::PathMtu pmtu(cfg);
            const TimePoint now{};
            auto probe = pmtu.next_probe(now);
            CHECK(probe);
            if (!probe) return;
            pmtu.on_sent(probe->index, now);
            const std::size_t at = v6 ? 40U : 20U;
            const Bytes full(probe->packet.begin(), probe->packet.begin() + static_cast<std::ptrdiff_t>(at + 12U));
            const auto error = [&](const Bytes& quote) {
                return v6 ? icmp_error(true, 2, 0, 1300, quote, router(true, 1))
                          : icmp_error(false, 3, 4, 1300, quote, router(false, 1));
            };
            const std::size_t flow_byte = protocol == trace::kProtoIcmp ? at + 5U : at + 1U;
            for (const std::size_t byte : {flow_byte, at - 1U}) {  // identifier / source port, destination
                Bytes other = full;
                other[byte] ^= 1U;
                CHECK(!pmtu.on_icmp(error(other), now));
            }
            // A probe of the trace itself (its keys lie below this phase's).
            Bytes trace_probe = full;
            const auto set = [&](std::size_t offset, std::uint16_t v) {
                trace_probe[offset] = static_cast<std::uint8_t>(v >> 8U);
                trace_probe[offset + 1U] = static_cast<std::uint8_t>(v & 0xFFU);
            };
            if (protocol == trace::kProtoTcp) {
                const std::uint32_t seq = cfg.flow.tcp_base + 1005U;
                set(at + 4U, static_cast<std::uint16_t>(seq >> 16U));
                set(at + 6U, static_cast<std::uint16_t>(seq & 0xFFFFU));
            } else {
                set(at + 6U, 1005);
                if (v6) set(at + 10U, 1005);
            }
            if (!v6) set(4, 1005);
            CHECK(!pmtu.on_icmp(error(trace_probe), now));
            CHECK(pmtu.result().limits.empty());
            CHECK(pmtu.on_icmp(error(full), now) && pmtu.result().limits.size() == 1U);
        }
    }
    trace::TcpSegment s;
    Net net = net_of(false);
    trace::PathMtu tcp(config(net, trace::kProtoTcp));
    auto syn = tcp.next_probe(TimePoint{});
    CHECK(syn);
    if (!syn) return;
    tcp.on_sent(syn->index, TimePoint{});
    s.from = kTarget4;
    s.sport = 80;
    s.dport = 40000;
    s.flags = 0x14U;
    const std::uint32_t seq = get32(syn->packet, 24);
    for (const std::uint32_t ack : {seq, seq + 2U, seq + 1448U, seq + 1450U}) {
        s.ack = ack;
        CHECK(!tcp.on_tcp(s, TimePoint{}));
    }
    s.ack = seq + 1449U;  // 1500 - 20 - 32 bytes of payload, and the SYN
    s.from = router(false, 1);
    CHECK(!tcp.on_tcp(s, TimePoint{}));
    s.from = kTarget4;
    s.flags = 0x04U;  // RST without ACK
    CHECK(!tcp.on_tcp(s, TimePoint{}));
    s.flags = 0x14U;
    CHECK(tcp.on_tcp(s, TimePoint{}) && tcp.finished() && tcp.result().mtu == 1500U);
}

// Sends the next probe at `now` and returns its bytes.
Bytes send_next(trace::PathMtu& pmtu, TimePoint now) {
    auto probe = pmtu.next_probe(now);
    CHECK(probe);
    if (!probe) return {};
    pmtu.on_sent(probe->index, now);
    return probe->packet;
}

void stale_and_late() {
    const Net net = net_of(false);
    const auto head = [](const Bytes& p) { return Bytes(p.begin(), p.begin() + 28); };
    TimePoint now{};
    const auto expire = [&now](trace::PathMtu& pmtu) {  // the size in flight stays unanswered
        for (int i = 0; i < trace::PathMtu::kTries; ++i) {
            if (i > 0) (void)send_next(pmtu, now);
            now += Ms(1000);
            pmtu.on_timer(now);
        }
    };

    // 1500 silent, the trace's size answered, 1392 answered, the next silent;
    // then the error for 1500 arrives after all and names 1400.
    trace::PathMtu late(config(net, trace::kProtoUdp));
    const Bytes first = send_next(late, now);
    expire(late);
    CHECK(answer(net, trace::kProtoUdp, send_next(late, now))(late, now));
    const Bytes middle = send_next(late, now);
    CHECK(middle.size() < 1400U && answer(net, trace::kProtoUdp, middle)(late, now));
    const Bytes next = send_next(late, now);
    CHECK(next.size() > 1400U);
    expire(late);
    CHECK(late.on_icmp(icmp_error(false, 3, 4, 1400, head(first), router(false, 2)), now));
    // An error for a size that got through says nothing new.
    CHECK(late.on_icmp(icmp_error(false, 3, 4, 900, head(middle), router(false, 3)), now));
    CHECK(late.on_icmp(icmp_error(false, 3, 4, 0, head(middle), router(false, 3)), now));
    CHECK(late.result().limits.size() == 1U);
    const Bytes told = send_next(late, now);
    CHECK(told.size() == 1400U && answer(net, trace::kProtoUdp, told)(late, now));
    CHECK(late.finished() && late.result().status == PathMtuStatus::Ok && late.result().mtu == 1400U);

    // Another host's echo reply, even with our identifier and key.
    trace::PathMtu echo(config(net, trace::kProtoIcmp));
    const Bytes request = send_next(echo, now);
    trace::IcmpMessage m;
    m.meaning = trace::IcmpClass::EchoReply;
    m.from = router(false, 1);
    m.echo_id = get16(request, 24);
    m.echo_seq = get16(request, 26);
    CHECK(!echo.on_icmp(m, now) && !echo.finished());
    m.from = kTarget4;
    CHECK(echo.on_icmp(m, now) && echo.finished());

    // A quoted TCP sequence number inside a probe's payload is not a probe.
    trace::PathMtu tcp(config(net, trace::kProtoTcp));
    Bytes quote = head(send_next(tcp, now));
    quote[27] ^= 1U;
    CHECK(!tcp.on_icmp(icmp_error(false, 3, 4, 1400, quote, router(false, 1)), now));

    // UDP data after the last probe is still an answer to this phase, not to the trace.
    trace::PathMtu udp(config(net, trace::kProtoUdp));
    CHECK(answer(net, trace::kProtoUdp, send_next(udp, now))(udp, now) && udp.finished());
    CHECK(udp.on_udp_reply(kTarget4, 33434, now) && !udp.on_udp_reply(kTarget4, 33435, now));

    // No IPv6 size below the minimum link MTU is tried.
    Net small = net_of(true, {{100, Link::Mode::Silent}});
    const auto r = run(small, trace::kProtoUdp, config(small, trace::kProtoUdp));
    CHECK(r.result.status == PathMtuStatus::Unknown && r.result.failed == 1280U);
}

void timing_and_stops() {
    Net net = net_of(false);
    auto cfg = config(net, trace::kProtoUdp);
    cfg.start = TimePoint{} + Ms(700);
    trace::PathMtu settle(cfg);
    CHECK(!settle.next_probe(TimePoint{}) && settle.next_wakeup(TimePoint{}) == cfg.start);
    CHECK(!settle.on_udp_reply(kTarget4, 33434, TimePoint{}));  // an answer to the trace
    CHECK(settle.next_probe(cfg.start));

    // A reply after the timeout still counts, also for a size given up on.
    Net slow = net_of(false, {{1500}, {1400}});
    const auto r = run(slow, trace::kProtoUdp, config(slow, trace::kProtoUdp), 2200);
    CHECK(r.result.status == PathMtuStatus::Ok && r.result.mtu == 1400U);

    trace::PathMtu cancelled(config(net, trace::kProtoUdp));
    auto probe = cancelled.next_probe(TimePoint{});
    CHECK(probe);
    if (!probe) return;
    cancelled.on_sent(probe->index, TimePoint{});
    cancelled.stop();
    CHECK(cancelled.finished() && cancelled.result().status == PathMtuStatus::Incomplete);

    // Lost answers are not a black hole: the silent size gets a second round.
    for (const std::uint8_t protocol : kProtocols) {
        int number = 0;
        trace::PathMtu lossy(config(net, protocol));
        TimePoint t{};
        while (!lossy.finished() && number < 60) {
            lossy.on_timer(t);
            if (auto p = lossy.next_probe(t)) {
                lossy.on_sent(p->index, t);
                const Reply reply = answer(net, protocol, p->packet);
                if (++number > trace::PathMtu::kTries) CHECK(reply && reply(lossy, t));
            }
            t = std::max(lossy.next_wakeup(t), t + std::chrono::microseconds(1));
        }
        CHECK(lossy.result().status == PathMtuStatus::Ok && lossy.result().mtu == 1500U);
    }

    // Only the trace's own size passes: large probes are filtered, no MTU is claimed.
    Net filter = net_of(false, {{100, Link::Mode::Silent}});
    const auto none = run(filter, trace::kProtoTcp, config(filter, trace::kProtoTcp));
    CHECK(none.result.status == PathMtuStatus::Unknown && none.result.mtu == 0U && none.result.failed == 576U);

    // Probes keep the configured distance.
    cfg = config(net, trace::kProtoUdp);
    cfg.spacing = Ms(40);
    trace::PathMtu paced(cfg);
    probe = paced.next_probe(TimePoint{});
    CHECK(probe);
    if (!probe) return;
    paced.on_sent(probe->index, TimePoint{});
    CHECK(paced.on_icmp(icmp_error(false, 3, 4, 1400, Bytes(probe->packet.begin(), probe->packet.begin() + 28),
                                   router(false, 1)), TimePoint{} + Ms(1)));
    CHECK(!paced.next_probe(TimePoint{} + Ms(39)) && paced.next_probe(TimePoint{} + Ms(40)));

    // Transient send errors back off without using up probes; others end it.
    trace::PathMtu busy(config(net, trace::kProtoUdp));
    TimePoint now{};
    for (int i = 0; i < 50; ++i) {
        probe = busy.next_probe(now);
        CHECK(probe && probe->index == 0U);
        busy.on_send_failed(0, now, true);
        CHECK(!busy.next_probe(now));
        now = busy.next_wakeup(now);
    }
    probe = busy.next_probe(now);
    CHECK(probe);
    busy.on_send_failed(0, now, false);
    CHECK(busy.finished() && busy.result().probes == 0 && busy.result().status == PathMtuStatus::Incomplete);
}

// Drives the search on a path that drops every probe above `fits` bytes
// silently, until `until` says so; returns what was sent.
std::vector<Bytes> drive(trace::PathMtu& pmtu, const Net& net, std::uint8_t protocol, std::uint32_t fits, TimePoint& now,
                         const std::function<bool(const std::vector<Bytes>&)>& until) {
    std::vector<Bytes> sent;
    for (int guard = 0; guard < 1000 && !pmtu.finished() && !until(sent); ++guard) {
        pmtu.on_timer(now);
        if (auto probe = pmtu.next_probe(now)) {
            pmtu.on_sent(probe->index, now);
            sent.push_back(probe->packet);
            if (probe->packet.size() <= fits) CHECK(answer(net, protocol, probe->packet)(pmtu, now));
            continue;
        }
        now = std::max(pmtu.next_wakeup(now), now + std::chrono::microseconds(1));
    }
    return sent;
}

// Data from an open UDP port that comes twice, or after the next try was sent,
// must not count for the larger size sent next.
void ambiguous_data() {
    for (const bool v6 : {false, true}) {
        for (const double rtt_ms : {20.0, 300.0, 1050.0, 1500.0}) {
            Net net = net_of(v6, {{1400, Link::Mode::Silent}});
            net.open = true;
            net.repeats = true;
            const auto r = run(net, trace::kProtoUdp, config(net, trace::kProtoUdp), rtt_ms);
            CHECK(r.result.status == PathMtuStatus::BlackHole && r.result.mtu <= 1400U && r.result.mtu >= 1280U);
        }
    }
}

void repeated_answers() {
    // The confirmation round needs its own silence: a second copy of an older
    // answer (UDP duplicate, SYN-ACK retransmission) must neither end it nor
    // answer for it, and the best size so far stays.
    for (int variant = 0; variant < 12; ++variant) {
        const std::uint8_t protocol = kProtocols[variant % 3];
        const bool hole = variant >= 6;
        Net net = net_of(false);
        net.open = variant % 6 >= 3;
        auto cfg = config(net, protocol);
        cfg.spacing = Ms(50);
        trace::PathMtu pmtu(cfg);
        TimePoint now{};
        const auto confirming = [](const std::vector<Bytes>& sent) { return sent.size() > 4U && sent.back().size() == 1492U; };
        const auto sent = drive(pmtu, net, protocol, 1492, now, confirming);
        CHECK(confirming(sent) && !pmtu.finished());
        for (int i = 0; i < trace::PathMtu::kTries; ++i) {
            CHECK(answer(net, protocol, sent.back())(pmtu, now));
            CHECK(answer(net, protocol, sent[3])(pmtu, now));  // the trace's own size, long answered
            CHECK(!pmtu.finished());
            now = pmtu.next_wakeup(now + Ms(50));  // after data it waits for repeats
            const Bytes again = send_next(pmtu, now);
            CHECK(again.size() == 1500U);
            if (hole || i + 1 < trace::PathMtu::kTries) {
                now += Ms(1000);
                pmtu.on_timer(now);  // lost: no probe is in flight now
            } else {
                CHECK(answer(net, protocol, again)(pmtu, now));
            }
        }
        CHECK(pmtu.finished() && pmtu.result().status == (hole ? PathMtuStatus::BlackHole : PathMtuStatus::Ok));
        CHECK(pmtu.result().mtu == (hole ? 1492U : 1500U));
    }
}

void contradicted_limits() {
    const Net net = net_of(false);
    const auto head = [](const Bytes& p) { return Bytes(p.begin(), p.begin() + 28); };
    TimePoint now{};
    // 1500 is silent, 1392 passes; then "too big, 1280" for 1500 cannot be this path.
    trace::PathMtu pmtu(config(net, trace::kProtoUdp));
    const auto sent = drive(pmtu, net, trace::kProtoUdp, 1400, now, [](const auto& s) { return s.size() > 5U; });
    const Bytes in_flight = sent.back();
    CHECK(in_flight.size() > 1400U && !pmtu.finished());
    CHECK(pmtu.on_icmp(icmp_error(false, 3, 4, 1280, head(sent.front()), router(false, 1)), now));
    CHECK(pmtu.result().limits.empty());
    CHECK(pmtu.on_icmp(icmp_error(false, 3, 4, 1400, head(in_flight), router(false, 2)), now));
    CHECK(send_next(pmtu, now).size() == 1400U);
    // A limit is withdrawn when a larger datagram passes after all.
    trace::PathMtu stale(config(net, trace::kProtoUdp));
    const Bytes first = send_next(stale, now);
    CHECK(stale.on_icmp(icmp_error(false, 3, 4, 1280, head(first), router(false, 1)), now) && stale.result().limits.size() == 1U);
    CHECK(answer(net, trace::kProtoUdp, first)(stale, now) && stale.finished());
    CHECK(stale.result().status == PathMtuStatus::Ok && stale.result().mtu == 1500U && stale.result().limits.empty());
    // The same for a router that named no value.
    trace::PathMtu vague(config(net, trace::kProtoUdp));
    const Bytes large = send_next(vague, now);
    CHECK(vague.on_icmp(icmp_error(false, 3, 4, 0, head(large), router(false, 1)), now) && vague.result().limits.size() == 1U);
    CHECK(answer(net, trace::kProtoUdp, large)(vague, now) && vague.finished() && vague.result().limits.empty());

    // A forged 1600 is disproved by a late answer to 4352; the real 5000 counts.
    trace::PathMtu jumbo(config(net, trace::kProtoUdp, 9000));
    const auto big = drive(jumbo, net, trace::kProtoUdp, 1500, now, [](const auto& s) { return !s.empty() && s.back().size() == 2002U; });
    CHECK(jumbo.on_icmp(icmp_error(false, 3, 4, 1600, head(big.front()), router(false, 1)), now));
    CHECK(send_next(jumbo, now).size() == 1600U);
    const auto late = std::find_if(big.begin(), big.end(), [](const Bytes& p) { return p.size() == 4352U; });
    CHECK(late != big.end() && answer(net, trace::kProtoUdp, *late)(jumbo, now));
    const Bytes next = send_next(jumbo, now);
    CHECK(next.size() == 8166U);
    CHECK(jumbo.on_icmp(icmp_error(false, 3, 4, 5000, head(next), router(false, 2)), now));
    const Bytes last = send_next(jumbo, now);
    CHECK(last.size() == 5000U && answer(net, trace::kProtoUdp, last)(jumbo, now) && jumbo.finished());
    CHECK(jumbo.result().status == PathMtuStatus::Ok && jumbo.result().mtu == 5000U);
    CHECK(jumbo.result().limits.size() == 1U && jumbo.result().limits[0].from == router(false, 2));
}

void repeated_errors() {
    // A second copy of an error starts no new round for the size it named.
    const Net net = net_of(false);
    trace::PathMtu pmtu(config(net, trace::kProtoUdp));
    TimePoint now{};
    const Bytes first = send_next(pmtu, now);
    const auto error = icmp_error(false, 3, 4, 1400, Bytes(first.begin(), first.begin() + 28), router(false, 1));
    CHECK(pmtu.on_icmp(error, now));
    for (int i = 0; i < trace::PathMtu::kTries; ++i) {
        CHECK(send_next(pmtu, now).size() == 1400U);
        now += Ms(1000);
        pmtu.on_timer(now);
        CHECK(pmtu.on_icmp(error, now));
    }
    CHECK(send_next(pmtu, now).size() < 1400U && pmtu.result().limits.size() == 1U);
}

void cut_short() {
    // Ctrl-C in the middle of the search claims nothing.
    for (const std::size_t probes : {std::size_t{1}, std::size_t{4}, std::size_t{5}, std::size_t{6}, std::size_t{9}}) {
        const Net net = net_of(false);
        trace::PathMtu pmtu(config(net, trace::kProtoUdp));
        TimePoint now{};
        (void)drive(pmtu, net, trace::kProtoUdp, 1400, now, [&](const auto& s) { return s.size() >= probes; });
        CHECK(!pmtu.finished());
        pmtu.stop();
        CHECK(pmtu.result().status == PathMtuStatus::Incomplete && pmtu.result().mtu == 0U);
    }
    const Net net = net_of(false);
    trace::PathMtu told(config(net, trace::kProtoUdp));
    const Bytes first = send_next(told, TimePoint{});
    CHECK(told.on_icmp(icmp_error(false, 3, 4, 1400, Bytes(first.begin(), first.begin() + 28), router(false, 1)), TimePoint{}));
    told.stop();
    CHECK(told.result().status == PathMtuStatus::Incomplete && told.result().mtu == 0U);
}

void foreign_rejections() {
    // A firewall on the way that rejects large probes does not prove that they
    // cross the links after it; the hop measured here does.
    const auto head = [](const Bytes& p) { return Bytes(p.begin(), p.begin() + 28); };
    for (const std::uint8_t protocol : kProtocols) {
        const Net net = net_of(false);
        for (const std::uint8_t code : {std::uint8_t{13}, std::uint8_t{3}}) {
            trace::PathMtu pmtu(config(net, protocol));
            const Bytes first = send_next(pmtu, TimePoint{});
            CHECK(pmtu.on_icmp(icmp_error(false, 3, code, 0, head(first), router(false, 1)), TimePoint{}) && !pmtu.finished());
            CHECK(pmtu.on_icmp(icmp_error(false, 3, code, 0, head(first), kTarget4), TimePoint{}) && pmtu.finished());
        }
        // The trace ended at a rejecting router: its rejection is the answer.
        auto cfg = config(net, protocol);
        cfg.responders = {router(false, 2)};
        trace::PathMtu partial(cfg);
        const Bytes first = send_next(partial, TimePoint{});
        if (protocol == trace::kProtoUdp) CHECK(!partial.on_udp_reply(kTarget4, 33434, TimePoint{}) && !partial.finished());
        CHECK(partial.on_icmp(icmp_error(false, 3, 13, 0, head(first), router(false, 2)), TimePoint{}) && partial.finished());
    }
}

void shifted_checksums() {
    // A NAT shifts UDP checksums by a constant, so a late error for a probe of
    // the trace can carry a checksum of this phase. The IP ID tells them apart.
    const Net net = net_of(false);
    trace::PathMtu pmtu(config(net, trace::kProtoUdp));
    Bytes quote = send_next(pmtu, TimePoint{});
    quote.resize(28);
    quote[4] = 1005U >> 8U;
    quote[5] = 1005U & 0xFFU;
    CHECK(!pmtu.on_icmp(icmp_error(false, 3, 3, 0, quote, kTarget4), TimePoint{}) && !pmtu.finished());
    // An ID that belongs to no probe of this run was rewritten: the checksum decides.
    quote[4] = quote[5] = 0;
    CHECK(pmtu.on_icmp(icmp_error(false, 3, 3, 0, quote, kTarget4), TimePoint{}) && pmtu.finished());
}

void refused_locally() {
    // Datagrams the kernel refused were never sent: they use up no probes.
    Net net = net_of(false, {{1300, Link::Mode::Silent}});
    net.device_mtu = 1500;
    const auto r = run(net, trace::kProtoUdp, config(net, trace::kProtoUdp, 65535));
    CHECK(r.result.status == PathMtuStatus::BlackHole && r.result.mtu == 1300U && r.result.failed == 1320U);
    trace::PathMtu pmtu(config(net, trace::kProtoIcmp, 9000));
    const auto probe = pmtu.next_probe(TimePoint{});
    CHECK(probe);
    if (!probe) return;
    pmtu.on_send_too_big(probe->index, TimePoint{});
    trace::IcmpMessage m;
    m.from = kTarget4;
    m.meaning = trace::IcmpClass::EchoReply;
    m.echo_id = 0x4242;
    m.echo_seq = get16(probe->packet, 26);
    CHECK(!pmtu.on_icmp(m, TimePoint{}));
}

// Random paths: always ends within the probe budget, and the reported value is
// a size that really fits while `failed` really does not.
void randomized() {
    std::mt19937 rng(0x504D5455U);
    int ok = 0;
    int holes = 0;
    for (int i = 0; i < 4000; ++i) {
        const bool v6 = rng() % 2U == 0U;
        const std::uint8_t protocol = kProtocols[rng() % 3U];
        Net net = net_of(v6);
        std::uint32_t real = 1500;
        const std::size_t count = rng() % 4U;
        net.hops = 4;
        for (std::size_t n = 0; n < count && n < 3U; ++n) {
            Link link;
            link.mtu = (v6 ? 1280U : 576U) + static_cast<std::uint32_t>(rng() % (v6 ? 221U : 925U));
            const Link::Mode modes[] = {Link::Mode::Reports, Link::Mode::Reports, Link::Mode::NoValue, Link::Mode::Silent};
            link.mode = modes[rng() % 4U];
            real = std::min(real, link.mtu);
            net.links.push_back(link);
        }
        net.open = rng() % 3U == 0U;
        net.drop_first = static_cast<int>(rng() % 3U);
        const auto r = run(net, protocol, config(net, protocol));
        CHECK(r.result.status != PathMtuStatus::Skipped && r.result.status != PathMtuStatus::Unknown);
        CHECK(r.result.mtu <= real && r.result.mtu > 0U);
        CHECK(r.result.failed == 0U ? real == 1500U && r.result.mtu == 1500U : r.result.failed > real);
        const bool all_report = std::all_of(net.links.begin(), net.links.end(), [](const Link& l) { return l.mode == Link::Mode::Reports; });
        if (all_report) CHECK(r.result.status == PathMtuStatus::Ok && r.result.mtu == real);
        const bool any_silent = std::any_of(net.links.begin(), net.links.end(), [](const Link& l) { return l.mode == Link::Mode::Silent; });
        if (!any_silent) CHECK(r.result.status == PathMtuStatus::Ok);
        if (r.result.status == PathMtuStatus::Ok) ++ok;
        else ++holes;
    }
    CHECK(ok > 1000 && holes > 300);
}

}  // namespace

int main() {
    sized_probes();
    clean_and_reported();
    routers_without_a_value();
    black_holes();
    local_limits();
    forged_and_foreign();
    stale_and_late();
    timing_and_stops();
    repeated_answers();
    ambiguous_data();
    contradicted_limits();
    repeated_errors();
    cut_short();
    foreign_rejections();
    shifted_checksums();
    refused_locally();
    randomized();
    std::puts("trace_pmtu_tests: ok");
    return 0;
}

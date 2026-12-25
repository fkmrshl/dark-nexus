// Continuous mode against a simulated path with a virtual clock: statistics
// equal a direct calculation, the path may change under way, memory and keys
// are reused, foreign and late replies do not count.
#include "../include/trace_monitor.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <map>
#include <random>
#include <stdexcept>

namespace {

#define CHECK(cond)                                                                        \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);  \
            std::abort();                                                                  \
        }                                                                                  \
    } while (0)

using trace::Address;
using trace::TimePoint;
using trace::TraceMonitor;
using Ms = std::chrono::milliseconds;

const Address kHost4 = Address::v4(0xC0000201U);
const Address kTarget4 = Address::v4(0xCB00710AU);
const Address kHost6 = Address::parse("2001:db8::1");
const Address kTarget6 = Address::parse("2001:db8:ffff::a");
constexpr std::uint8_t kProtocols[] = {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp};

Address router(bool v6, int id) {
    return v6 ? Address::parse("2001:db8:1::" + std::to_string(id)) : Address::v4(0xC6336400U + static_cast<std::uint32_t>(id));
}

struct Net {
    bool v6 = false;
    bool open = false;
    bool repeats = false;  // the target answers every probe twice
    int silent = 0;        // this router never answers
    // Per cycle: the router ids on the path; the target follows them.
    std::function<std::vector<int>(std::uint64_t)> path = [](std::uint64_t) { return std::vector<int>{1, 2, 3}; };
    std::function<double(int ttl, std::uint64_t cycle)> rtt = [](int ttl, std::uint64_t) { return 2.0 * ttl; };
    std::function<bool(int ttl, std::uint64_t cycle)> lost = [](int, std::uint64_t) { return false; };
};

trace::MonitorConfig config(const Net& net, std::uint8_t protocol, std::uint64_t cycles) {
    trace::MonitorConfig c;
    c.flow.protocol = protocol;
    c.flow.source = net.v6 ? kHost6 : kHost4;
    c.flow.target = net.v6 ? kTarget6 : kTarget4;
    c.flow.sport = 40000;
    c.flow.dport = protocol == trace::kProtoTcp ? 80 : 33434;
    c.flow.ident = 0x4242;
    // The highest base: all keys of a run end at 0xFFFE.
    c.flow.key_base = static_cast<std::uint16_t>(0xFFFFU - trace::kRunKeys);
    c.flow.tcp_base = 0x7FFFFFF0U;      // the sequence numbers wrap
    c.flow.max_hops = 12;
    c.flow.timeout = Ms(1000);
    c.flow.probe_interval = Ms(500);
    c.flow.rate = 200;
    c.last_ttl = 4;
    c.reached = true;
    c.cycles = cycles;
    return c;
}

std::uint16_t get16(const std::uint8_t* b) { return static_cast<std::uint16_t>((static_cast<unsigned>(b[0]) << 8U) | b[1]); }
std::uint32_t get32(const std::uint8_t* b) { return (static_cast<std::uint32_t>(get16(b)) << 16U) | get16(b + 2); }

using Reply = std::function<bool(TraceMonitor&, TimePoint)>;

Reply answer(const Net& net, std::uint8_t protocol, const trace::ProbePacket& p, int id) {
    const std::size_t at = net.v6 ? 40U : 20U;
    const std::uint8_t* l4 = p.bytes.data() + at;
    trace::IcmpMessage m;
    m.has_quote = true;
    trace::ByteReader reader(p.bytes.data(), p.length);
    const Address target = net.v6 ? kTarget6 : kTarget4;
    // The quote as the parser gives it.
    std::vector<std::uint8_t> icmp = {static_cast<std::uint8_t>(net.v6 ? 3 : 11), 0, 0, 0, 0, 0, 0, 0};
    const bool target_reply = id == 0;
    if (target_reply) {
        icmp[0] = net.v6 ? 1 : 3;
        icmp[1] = net.v6 ? 4 : 3;
    }
    icmp.insert(icmp.end(), p.bytes.begin(), p.bytes.begin() + static_cast<std::ptrdiff_t>(p.length));
    const Address from = target_reply ? target : router(net.v6, id);
    if (net.v6) {
        CHECK(trace::parse_icmp6_message(icmp.data(), icmp.size(), from, m));
    } else {
        const std::size_t total = 20U + icmp.size();
        const std::uint32_t s = from.v4_host();
        std::vector<std::uint8_t> d = {0x45, 0, 0, static_cast<std::uint8_t>(total), 0, 0, 0, 0, 64, 1, 0, 0,
                                       static_cast<std::uint8_t>(s >> 24U), static_cast<std::uint8_t>((s >> 16U) & 0xFFU),
                                       static_cast<std::uint8_t>((s >> 8U) & 0xFFU), static_cast<std::uint8_t>(s & 0xFFU), 192, 0, 2, 1};
        d.insert(d.end(), icmp.begin(), icmp.end());
        CHECK(trace::parse_icmp_datagram(d.data(), d.size(), m));
    }
    if (target_reply && protocol == trace::kProtoIcmp) {
        m = trace::IcmpMessage{};
        m.from = target;
        m.meaning = trace::IcmpClass::EchoReply;
        m.echo_id = get16(l4 + 4);
        m.echo_seq = get16(l4 + 6);
    } else if (target_reply && protocol == trace::kProtoTcp) {
        trace::TcpSegment s;
        s.from = target;
        s.sport = get16(l4 + 2);
        s.dport = get16(l4);
        s.flags = net.open ? 0x12U : 0x14U;
        s.ack = get32(l4 + 4) + 1U;
        return [s](TraceMonitor& t, TimePoint now) { return t.on_tcp(s, now); };
    } else if (target_reply && net.open) {
        const std::uint16_t port = get16(l4 + 2);
        return [target, port](TraceMonitor& t, TimePoint now) { return t.on_udp_reply(target, port, now); };
    }
    return [m](TraceMonitor& t, TimePoint now) { return t.on_icmp(m, now); };
}

struct Expected {
    std::uint64_t sent = 0;
    std::vector<double> rtts;
};

struct Outcome {
    std::map<int, Expected> hops;
    double seconds = 0;
};

Outcome drive(TraceMonitor& monitor, const Net& net, const trace::MonitorConfig& cfg) {
    Outcome out;
    TimePoint now{};
    std::multimap<TimePoint, Reply> queue;
    std::uint64_t guard = 0;
    while (!monitor.finished()) {
        CHECK(++guard < 5000000U);
        while (!queue.empty() && queue.begin()->first <= now) {
            const Reply reply = std::move(queue.begin()->second);
            queue.erase(queue.begin());
            CHECK(reply(monitor, now) || net.open);
        }
        monitor.on_timer(now);
        while (auto probe = monitor.next_probe(now)) {
            CHECK(!monitor.next_probe(now));
            const int ttl = probe->ttl;
            const std::uint64_t cycle = monitor.cycle();
            CHECK(probe->packet.bytes[net.v6 ? 7 : 8] == ttl);
            monitor.on_sent(probe->index, now);
            Expected& e = out.hops[ttl];
            ++e.sent;
            if (net.lost(ttl, cycle)) continue;
            const auto path = net.path(cycle);
            const int id = static_cast<std::size_t>(ttl) <= path.size() ? path[static_cast<std::size_t>(ttl) - 1U] : 0;
            if (id != 0 && id == net.silent) continue;
            const auto delay = std::chrono::duration_cast<trace::Clock::duration>(std::chrono::duration<double, std::milli>(net.rtt(ttl, cycle)));
            if (delay < cfg.flow.timeout) e.rtts.push_back(std::chrono::duration<double, std::milli>(delay).count());
            const Reply reply = answer(net, cfg.flow.protocol, probe->packet, id);
            queue.emplace(now + delay, reply);
            if (net.repeats && id == 0) queue.emplace(now + delay + Ms(12), reply);
        }
        if (monitor.finished()) break;
        TimePoint next = monitor.next_wakeup(now);
        if (!queue.empty()) next = std::min(next, queue.begin()->first);
        now = std::max(next, now + std::chrono::nanoseconds(next <= now ? 1000 : 0));
    }
    out.seconds = std::chrono::duration<double>(now - TimePoint{}).count();
    return out;
}

bool near(double a, double b) { return std::abs(a - b) < 1e-3; }

void verify(const TraceMonitor& monitor, const Outcome& expected) {
    const auto hops = monitor.hops();
    CHECK(hops.size() == expected.hops.size());
    for (const auto& h : hops) {
        const Expected& e = expected.hops.at(h.ttl);
        CHECK(h.sent == e.sent && h.received == e.rtts.size());
        CHECK(near(h.loss_pct(), 100.0 * static_cast<double>(e.sent - e.rtts.size()) / static_cast<double>(e.sent)));
        if (e.rtts.empty()) continue;
        double sum = 0;
        double jitter = 0;
        for (std::size_t i = 0; i < e.rtts.size(); ++i) {
            sum += e.rtts[i];
            if (i > 0U) jitter += std::abs(e.rtts[i] - e.rtts[i - 1U]);
        }
        const double n = static_cast<double>(e.rtts.size());
        double var = 0;
        for (const double r : e.rtts) var += (r - sum / n) * (r - sum / n);
        CHECK(near(h.rtt.mean_ms(), sum / n) && near(h.rtt.stddev_ms(), std::sqrt(var / n)));
        CHECK(near(h.rtt.min_ms(), *std::min_element(e.rtts.begin(), e.rtts.end())));
        CHECK(near(h.rtt.max_ms(), *std::max_element(e.rtts.begin(), e.rtts.end())));
        CHECK(near(h.rtt.last_ms(), e.rtts.back()));
        CHECK(e.rtts.size() < 2U || near(h.rtt.jitter_ms(), jitter / (n - 1.0)));
    }
}

void steady() {
    for (const bool v6 : {false, true}) {
        for (const std::uint8_t protocol : kProtocols) {
            for (const bool open : {false, true}) {
                Net net;
                net.v6 = v6;
                net.open = open;
                std::mt19937 rng(protocol);
                // RTTs vary but never overtake the next cycle's.
                net.rtt = [&rng](int ttl, std::uint64_t) { return 2.0 * ttl + static_cast<double>(rng() % 100U) / 10.0; };
                net.lost = [](int ttl, std::uint64_t cycle) { return cycle % 7U == 3U && ttl >= 3; };
                const auto cfg = config(net, protocol, 50);
                TraceMonitor monitor(cfg);
                const auto e = drive(monitor, net, cfg);
                verify(monitor, e);
                CHECK(monitor.cycle() == 50U && monitor.change_count() == 0U && monitor.last_ttl() == 4 && !monitor.failed());
                CHECK(e.seconds > 24.4 && e.seconds < 26.5);  // one cycle per 500 ms
                const auto hops = monitor.hops();
                CHECK(hops.size() == 4U && hops[3].reached && !hops[2].reached && hops[3].sent == 50U && hops[3].received == 43U);
                CHECK(hops[0].addresses.size() == 1U && hops[0].addresses[0].replies == 50U && hops[0].active);
                CHECK(monitor.take_new_addresses().size() == 4U && monitor.take_new_addresses().empty());
            }
        }
    }
}

void path_changes() {
    for (const std::uint8_t protocol : kProtocols) {
        Net net;
        const auto cfg = config(net, protocol, 40);
        // Another router at hop 2 from cycle 11 on.
        net.path = [](std::uint64_t c) { return c <= 10U ? std::vector<int>{1, 2, 3} : std::vector<int>{1, 9, 3}; };
        TraceMonitor other(cfg);
        verify(other, drive(other, net, cfg));
        CHECK(other.change_count() == 1U && other.changes().size() == 1U && other.changes()[0].ttl == 2 && other.changes()[0].cycle == 11U);
        CHECK(other.changes()[0].before == router(false, 2) && other.changes()[0].after == router(false, 9));
        CHECK(other.hops()[1].addresses.size() == 2U && other.hops()[1].addresses[0].addr == router(false, 9));

        // Two hops longer, then shorter than at the start.
        net.path = [](std::uint64_t c) {
            return c <= 10U ? std::vector<int>{1, 2, 3} : c <= 20U ? std::vector<int>{1, 2, 3, 4, 5} : std::vector<int>{1, 2};
        };
        TraceMonitor lengths(cfg);
        (void)drive(lengths, net, cfg);
        CHECK(lengths.last_ttl() == 3 && lengths.reached());
        const auto hops = lengths.hops();
        CHECK(hops.size() == 6U && hops[2].reached && hops[2].active && !hops[3].active && !hops[5].active);
        CHECK(hops[5].sent >= 9U && hops[5].sent <= 11U && hops[0].sent == 40U);
        CHECK(lengths.change_count() >= 3U);
    }
    // A flapping route: the list of changes stays bounded, the count does not.
    Net net;
    net.path = [](std::uint64_t c) { return std::vector<int>{1, c % 2U == 0U ? 2 : 9, 3}; };
    const auto cfg = config(net, trace::kProtoUdp, 500);
    TraceMonitor flap(cfg);
    (void)drive(flap, net, cfg);
    CHECK(flap.change_count() == 499U && flap.changes().size() == TraceMonitor::kMaxChanges);
}

// Data from an open UDP port names no probe. Repeated data, a silent router
// and lost probes must not move the target, nor spoil its times.
void udp_data() {
    Net net;
    net.open = true;
    net.repeats = true;
    net.silent = 2;
    net.lost = [](int ttl, std::uint64_t cycle) { return ttl == 4 && cycle % 5U == 2U; };
    std::mt19937 rng(5);
    for (const double base : {3.0, 80.0, 700.0}) {  // the last one: slower than a cycle
        net.rtt = [&](int ttl, std::uint64_t) { return ttl < 4 ? 1.0 * ttl : base + static_cast<double>(rng() % 100U) / 20.0; };
        auto cfg = config(net, trace::kProtoUdp, 60);
        cfg.target_rtt_ms = base;
        TraceMonitor monitor(cfg);
        // Before the first probe data belongs to the phase before.
        CHECK(!monitor.on_udp_reply(kTarget4, cfg.flow.dport, TimePoint{}));
        const auto e = drive(monitor, net, cfg);
        const auto hops = monitor.hops();
        CHECK(monitor.last_ttl() == 4 && hops.size() == 4U && monitor.change_count() == 0U);
        CHECK(!hops[1].reached && hops[1].received == 0U && hops[1].sent == 60U);
        CHECK(hops[3].reached && hops[3].sent == 60U);
        if (base < 500.0) verify(monitor, e);
        CHECK(hops[3].rtt.min_ms() > base - 1.0 && hops[3].rtt.max_ms() < base + 20.0 && hops[3].received >= 45U && hops[3].received <= 48U);
        CHECK(monitor.on_udp_reply(kTarget4, cfg.flow.dport, TimePoint{}));  // late, but of this phase
    }
    // A longer path is still followed.
    net.path = [](std::uint64_t c) { return c <= 10U ? std::vector<int>{1, 2, 3} : std::vector<int>{1, 2, 3, 4}; };
    net.lost = [](int, std::uint64_t) { return false; };
    net.rtt = [](int ttl, std::uint64_t) { return 2.0 * ttl; };
    const auto cfg = config(net, trace::kProtoUdp, 30);
    TraceMonitor monitor(cfg);
    (void)drive(monitor, net, cfg);
    CHECK(monitor.last_ttl() == 5 && monitor.hops()[4].reached && !monitor.hops()[3].reached);
}

void many_probes() {
    // Keys and slots are reused many times; nothing is lost or mixed up.
    for (const std::uint8_t protocol : kProtocols) {
        Net net;
        const auto cfg = config(net, protocol, 6000);
        TraceMonitor monitor(cfg);
        verify(monitor, drive(monitor, net, cfg));
        CHECK(monitor.hops()[3].received == 6000U);
    }
    // No key is used again while its probe is in flight, whoever asks.
    {
        Net quiet;
        auto fast = config(quiet, trace::kProtoIcmp, 0);
        fast.flow.rate = 1000;
        fast.flow.probe_interval = Ms(0);
        fast.flow.timeout = Ms(20000);
        TraceMonitor full(fast);
        TimePoint now{};
        for (std::size_t i = 0; i < TraceMonitor::kSlots; ++i, now += Ms(1)) {
            const auto probe = full.next_probe(now);
            CHECK(probe);
            if (!probe) return;
            full.on_sent(probe->index, now);
        }
        CHECK(!full.next_probe(now) && full.next_wakeup(now) == TimePoint{} + Ms(20000));
        now = full.next_wakeup(now);
        full.on_timer(now);
        CHECK(full.next_probe(now));
    }
    // Faster than the timeout frees the keys: it waits instead of reusing one.
    Net net;
    net.lost = [](int, std::uint64_t) { return true; };
    auto cfg = config(net, trace::kProtoIcmp, 1500);
    cfg.flow.rate = 1000;
    cfg.flow.probe_interval = Ms(0);
    cfg.flow.timeout = Ms(20000);
    TraceMonitor monitor(cfg);
    const auto e = drive(monitor, net, cfg);
    verify(monitor, e);
    CHECK(e.seconds > 39.0 && monitor.hops()[0].sent == 1500U && monitor.hops()[0].received == 0U);
}

void late_foreign_duplicate() {
    for (const bool v6 : {false, true}) {
        for (const std::uint8_t protocol : kProtocols) {
            Net net;
            net.v6 = v6;
            const auto cfg = config(net, protocol, 2);
            TraceMonitor monitor(cfg);
            TimePoint now{};
            auto probe = monitor.next_probe(now);
            CHECK(probe && probe->ttl == 1);
            if (!probe) return;
            const auto good = answer(net, protocol, probe->packet, 1);
            CHECK(!good(monitor, now));  // not sent yet
            monitor.on_sent(probe->index, now);
            const std::size_t at = v6 ? 40U : 20U;
            for (const std::size_t byte : {protocol == trace::kProtoIcmp ? at + 5U : at + 1U, at - 1U}) {
                auto other = probe->packet;
                other.bytes[byte] ^= 1U;
                CHECK(!answer(net, protocol, other, 1)(monitor, now));
            }
            CHECK(monitor.hops().empty());
            CHECK(good(monitor, now + Ms(5)) && good(monitor, now + Ms(6)));
            CHECK(monitor.hops().size() == 1U && monitor.hops()[0].received == 1U && monitor.hops()[0].sent == 1U);
            // The second hop's answer comes after the timeout: lost, once.
            now += Ms(10);
            probe = monitor.next_probe(now);
            CHECK(probe && probe->ttl == 2);
            if (!probe) return;
            monitor.on_sent(probe->index, now);
            now += Ms(1000);
            monitor.on_timer(now);
            CHECK(answer(net, protocol, probe->packet, 2)(monitor, now));
            CHECK(monitor.hops()[1].sent == 1U && monitor.hops()[1].received == 0U && near(monitor.hops()[1].loss_pct(), 100.0));
            CHECK(monitor.hops()[1].rtt.last_ms() < 0.0);
            monitor.stop();
            CHECK(monitor.finished() && !monitor.next_probe(now) && !monitor.failed());
        }
    }
}

// Answers that name something else than a probe of this phase.
void strangers() {
    for (const std::uint8_t protocol : kProtocols) {
        Net net;
        net.open = protocol == trace::kProtoUdp;
        auto cfg = config(net, protocol, 0);
        cfg.last_ttl = 1;
        TraceMonitor monitor(cfg);
        TimePoint now{};
        const auto probe = monitor.next_probe(now);
        CHECK(probe);
        if (!probe) return;
        // The key follows the ones a trace can use.
        const std::uint16_t first = static_cast<std::uint16_t>(cfg.flow.key_base + trace::kMaxProbeRecords - TraceMonitor::kSlots);
        CHECK(get16(probe->packet.bytes.data() + 4) == first);
        if (protocol == trace::kProtoTcp) CHECK(get32(probe->packet.bytes.data() + 24) - cfg.flow.tcp_base == 0x80000000U);
        monitor.on_sent(probe->index, now);
        if (protocol == trace::kProtoIcmp) {
            trace::IcmpMessage echo;
            echo.meaning = trace::IcmpClass::EchoReply;
            echo.from = kTarget4;
            echo.echo_id = static_cast<std::uint16_t>(cfg.flow.ident + 1U);
            echo.echo_seq = first;
            CHECK(!monitor.on_icmp(echo, now));
            echo.echo_id = cfg.flow.ident;
            echo.from = router(false, 1);
            CHECK(!monitor.on_icmp(echo, now));
            echo.from = kTarget4;
            CHECK(monitor.on_icmp(echo, now));
        } else if (protocol == trace::kProtoTcp) {
            trace::TcpSegment s;
            s.from = router(false, 1);
            s.sport = cfg.flow.dport;
            s.dport = cfg.flow.sport;
            s.flags = 0x14U;
            s.ack = get32(probe->packet.bytes.data() + 24) + 1U;
            CHECK(!monitor.on_tcp(s, now));
            s.from = kTarget4;
            s.ack += static_cast<std::uint32_t>(TraceMonitor::kSlots);  // the same slot, another probe
            CHECK(!monitor.on_tcp(s, now));
            s.ack -= static_cast<std::uint32_t>(TraceMonitor::kSlots);
            CHECK(monitor.on_tcp(s, now));
        } else {
            CHECK(!monitor.on_udp_reply(router(false, 1), cfg.flow.dport, now));
            CHECK(!monitor.on_udp_reply(kTarget4, static_cast<std::uint16_t>(cfg.flow.dport + 1U), now));
            CHECK(monitor.on_udp_reply(kTarget4, cfg.flow.dport, now));
        }
        CHECK(monitor.hops().size() == 1U && monitor.hops()[0].received == 1U);
    }
}

// Data answers probes in order: a lost one is not answered by the data for a
// later one, however close the times are.
void data_in_order() {
    Net net;
    auto cfg = config(net, trace::kProtoUdp, 0);
    cfg.last_ttl = 1;
    cfg.target_rtt_ms = 600;
    TraceMonitor monitor(cfg);
    for (int i = 0; i < 2; ++i) {
        const TimePoint at = TimePoint{} + Ms(500 * i);
        const auto probe = monitor.next_probe(at);
        CHECK(probe);
        if (!probe) return;
        monitor.on_sent(probe->index, at);
    }
    CHECK(monitor.on_udp_reply(kTarget4, cfg.flow.dport, TimePoint{} + Ms(810)));  // 810 or 310 ms: the first
    CHECK(near(monitor.hops()[0].rtt.last_ms(), 810.0));
    CHECK(monitor.on_udp_reply(kTarget4, cfg.flow.dport, TimePoint{} + Ms(990)));
    CHECK(monitor.hops()[0].received == 2U && near(monitor.hops()[0].rtt.last_ms(), 490.0));

    // The other way round: the later probe is answered, the first one is lost.
    TraceMonitor second(cfg);
    for (int i = 0; i < 2; ++i) {
        const TimePoint at = TimePoint{} + Ms(500 * i);
        const auto probe = second.next_probe(at);
        CHECK(probe);
        if (!probe) return;
        second.on_sent(probe->index, at);
    }
    CHECK(second.on_udp_reply(kTarget4, cfg.flow.dport, TimePoint{} + Ms(950)));  // 950 or 450 ms: the second
    CHECK(second.on_udp_reply(kTarget4, cfg.flow.dport, TimePoint{} + Ms(1090)));
    CHECK(second.hops()[0].received == 1U && near(second.hops()[0].rtt.last_ms(), 450.0));
}

// A slow answer does not hide the one to the next probe, sent after it came.
void delayed_data() {
    Net net;
    net.open = true;
    net.rtt = [](int ttl, std::uint64_t c) { return ttl < 4 ? 2.0 : c % 5U == 1U ? 425.0 : 20.0; };
    const auto cfg = config(net, trace::kProtoUdp, 20);
    TraceMonitor monitor(cfg);
    const auto e = drive(monitor, net, cfg);
    verify(monitor, e);
    CHECK(monitor.hops()[3].received == 20U);
}

// After a suspend the rhythm starts anew; the missed cycles are not made up for.
void stall_and_pace() {
    Net net;
    const auto cfg = config(net, trace::kProtoIcmp, 0);
    TraceMonitor monitor(cfg);
    TimePoint now{};
    const auto cycle = [&] {
        for (int ttl = 1; ttl <= 4; ++ttl) {
            const auto probe = monitor.next_probe(now);
            CHECK(probe && probe->ttl == ttl);
            if (!probe) return;
            monitor.on_sent(probe->index, now);
            CHECK(!monitor.next_probe(now + Ms(4)));  // 200 per second
            now += Ms(5);
        }
    };
    cycle();
    now += std::chrono::hours(1);
    monitor.on_timer(now);
    const TimePoint resumed = now;
    cycle();
    CHECK(monitor.cycle() == 2U && !monitor.next_probe(resumed + Ms(499)) && monitor.next_probe(resumed + Ms(500)));
}

// "Measured" needs a result from every hop of the path, whatever its length.
void all_measured() {
    Net net;
    net.silent = 2;
    auto cfg = config(net, trace::kProtoIcmp, 1);
    TraceMonitor monitor(cfg);
    TimePoint now{};
    for (int ttl = 1; ttl <= 4; ++ttl, now += Ms(5)) {
        const auto probe = monitor.next_probe(now);
        CHECK(probe);
        if (!probe) return;
        monitor.on_sent(probe->index, now);
        if (ttl != 2) CHECK(answer(net, trace::kProtoIcmp, probe->packet, ttl == 4 ? 0 : ttl)(monitor, now));
        monitor.on_timer(now);
        CHECK(!monitor.measured());
    }
    monitor.on_timer(TimePoint{} + Ms(1005));
    CHECK(monitor.measured() && monitor.finished());

    // The path is shorter than the trace found it, from the first round on.
    net.silent = 0;
    net.path = [](std::uint64_t) { return std::vector<int>{1, 2}; };
    for (const std::uint64_t cycles : {1U, 3U}) {
        cfg.cycles = cycles;
        cfg.flow.rate = 2;  // the target answers hop 3 before hop 4 is sent
        TraceMonitor shorter(cfg);
        (void)drive(shorter, net, cfg);
        CHECK(shorter.measured() && shorter.last_ttl() == 3 && shorter.hops().size() == 3U);
    }
}

// "Reached" is what the last hop of the path says now.
void target_lost() {
    for (const std::uint8_t protocol : kProtocols) {
        Net net;
        const auto cfg = config(net, protocol, 6);
        TraceMonitor fresh(cfg);
        CHECK(fresh.reached() && !fresh.measured());  // as the trace found it
        net.lost = [](int ttl, std::uint64_t) { return ttl == 4; };
        TraceMonitor gone(cfg);
        (void)drive(gone, net, cfg);
        CHECK(!gone.reached() && gone.measured() && gone.last_ttl() == 4);
        // The path gets longer and nobody answers at its new end.
        net.lost = [](int ttl, std::uint64_t) { return ttl == 5; };
        net.path = [](std::uint64_t) { return std::vector<int>{1, 2, 3, 4}; };
        TraceMonitor longer(cfg);
        (void)drive(longer, net, cfg);
        CHECK(!longer.reached() && longer.last_ttl() == 5 && !longer.hops()[3].reached);
        // Shorter, then long again with a silent end: the old answer is void.
        net.path = [](std::uint64_t c) { return c == 2U || c == 3U ? std::vector<int>{1, 2} : std::vector<int>{1, 2, 3}; };
        net.lost = [](int ttl, std::uint64_t c) { return ttl == 4 && c > 1U; };
        TraceMonitor back(cfg);
        (void)drive(back, net, cfg);
        CHECK(!back.reached() && back.last_ttl() == 4);
    }
}

// Answers are taken without a timer call in between: the send order survives
// the reuse of a slot.
void reused_slot() {
    Net net;
    auto cfg = config(net, trace::kProtoIcmp, 0);
    cfg.flow.rate = 1000;
    cfg.flow.timeout = Ms(10000);
    cfg.flow.probe_interval = Ms(0);
    TraceMonitor monitor(cfg);
    TimePoint now{};
    for (std::size_t i = 0; i <= TraceMonitor::kSlots; ++i, now += Ms(1)) {
        const auto probe = monitor.next_probe(now);
        CHECK(probe);
        if (!probe) return;
        monitor.on_sent(probe->index, now);
        if (i == 0U) CHECK(answer(net, trace::kProtoIcmp, probe->packet, 1)(monitor, now));
    }
    CHECK(monitor.next_wakeup(now) == TimePoint{} + Ms(10001));  // the second probe is the oldest now
    monitor.on_timer(TimePoint{} + Ms(10001));
    CHECK(monitor.hops()[1].sent == 1U);
    // Nothing is counted for a cycle that cannot start.
    const std::uint64_t cycles = monitor.cycle();
    TraceMonitor full(cfg);
    now = TimePoint{};
    while (const auto probe = full.next_probe(now)) {
        full.on_sent(probe->index, now);
        now += Ms(1);
    }
    CHECK(full.cycle() == TraceMonitor::kSlots / 4U && cycles == full.cycle() + 1U);
}

void many_addresses() {
    Net net;
    net.path = [](std::uint64_t c) { return std::vector<int>{static_cast<int>(c % 40U) + 1, 200, 201}; };
    const auto cfg = config(net, trace::kProtoIcmp, 80);
    TraceMonitor monitor(cfg);
    (void)drive(monitor, net, cfg);
    CHECK(monitor.hops()[0].addresses.size() == TraceMonitor::kMaxAddresses && monitor.hops()[0].received == 80U);
}

void shifted_checksums() {
    // Behind a NAT the UDP checksum in a late error for a probe of the trace can
    // equal a key of this phase: the IP ID, when it is ours, decides alone.
    Net net;
    const auto cfg = config(net, trace::kProtoUdp, 1);
    TraceMonitor monitor(cfg);
    auto probe = monitor.next_probe(TimePoint{});
    CHECK(probe);
    if (!probe) return;
    monitor.on_sent(probe->index, TimePoint{});
    const auto with_id = [&](std::uint16_t id) {
        auto packet = probe->packet;
        packet.bytes[4] = static_cast<std::uint8_t>(id >> 8U);
        packet.bytes[5] = static_cast<std::uint8_t>(id & 0xFFU);
        return answer(net, trace::kProtoUdp, packet, 1);
    };
    CHECK(!with_id(static_cast<std::uint16_t>(cfg.flow.key_base + 5U))(monitor, TimePoint{}));
    CHECK(with_id(0)(monitor, TimePoint{}));  // rewritten: the checksum decides
}

void send_errors_and_config() {
    Net net;
    auto cfg = config(net, trace::kProtoUdp, 0);
    TraceMonitor busy(cfg);
    TimePoint now{};
    for (int i = 0; i < 30; ++i) {
        auto probe = busy.next_probe(now);
        CHECK(probe && probe->ttl == 1 && busy.cycle() == 1U);
        busy.on_send_failed(probe->index, now, true);
        CHECK(!busy.next_probe(now));
        now = busy.next_wakeup(now);
    }
    auto probe = busy.next_probe(now);
    CHECK(probe);
    if (!probe) return;
    busy.on_send_failed(probe->index, now, false);
    CHECK(busy.finished() && busy.failed() && busy.hops().empty());
    // A send buffer that never drains ends it too.
    TraceMonitor stuck(cfg);
    int tries = 0;
    while (!stuck.finished()) {
        CHECK(++tries < 1000);
        now = std::max(now, stuck.next_wakeup(now));
        const auto again = stuck.next_probe(now);
        CHECK(again);
        if (!again) return;
        stuck.on_send_failed(again->index, now, true);
    }
    CHECK(stuck.failed() && tries == TraceMonitor::kMaxSendRetries + 1);
    for (const int ttl : {0, 13}) {
        cfg.last_ttl = ttl;
        bool thrown = false;
        try {
            TraceMonitor bad(cfg);
        } catch (const std::invalid_argument&) {
            thrown = true;
        }
        CHECK(thrown);
    }
}

}  // namespace

// The reset key: statistics start over, the path and its rows stay listed.
void reset() {
    Net net;
    const auto cfg = config(net, trace::kProtoUdp, 10);
    TraceMonitor monitor(cfg);
    verify(monitor, drive(monitor, net, cfg));
    monitor.reset_stats();
    const auto hops = monitor.hops();
    CHECK(hops.size() == 4U && monitor.last_ttl() == 4 && monitor.reached() && monitor.cycle() == 10U);
    for (const auto& h : hops) {
        CHECK(h.sent == 0U && h.received == 0U && h.rtt.count() == 0U && h.loss_pct() == 0.0 && h.active);
        CHECK(h.addresses.size() == 1U && h.addresses[0].replies == 0U && h.addresses[0].rtt.count() == 0U);
    }
    CHECK(hops[3].reached && hops[3].current == kTarget4);
}

int main() {
    steady();
    path_changes();
    udp_data();
    many_probes();
    late_foreign_duplicate();
    strangers();
    data_in_order();
    delayed_data();
    all_measured();
    stall_and_pace();
    many_addresses();
    target_lost();
    reused_slot();
    shifted_checksums();
    send_errors_and_config();
    reset();
    std::puts("trace_monitor_tests: ok");
    return 0;
}

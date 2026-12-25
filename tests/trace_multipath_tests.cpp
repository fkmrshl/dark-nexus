// Path discovery against simulated networks with per-flow load balancers and a
// virtual clock: both families, all protocols, unequal path lengths, silent and
// rate-limited routers, loss. What is reported must exist, and must be complete.
#include "../include/trace_multipath.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <map>
#include <random>
#include <set>
#include <string>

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
using trace::PathFinder;
using trace::TimePoint;
using Ms = std::chrono::milliseconds;

const Address kHost4 = Address::v4(0xC0000201U);
const Address kTarget4 = Address::v4(0xCB00710AU);
const Address kHost6 = Address::parse("2001:db8::1");
const Address kTarget6 = Address::parse("2001:db8:ffff::a");
constexpr std::uint8_t kProtocols[] = {trace::kProtoIcmp, trace::kProtoUdp, trace::kProtoTcp};
constexpr int kTargetNode = -1;

Address node_address(bool v6, int id) {
    return v6 ? Address::parse("2001:db8:1::" + std::to_string(id + 1))
              : Address::v4(0xC6336400U + static_cast<std::uint32_t>(id) + 1U);
}

struct Router {
    std::vector<int> next;   // equal-cost next hops: node ids or kTargetNode
    bool silent = false;
    bool per_packet = false;
};

struct Net {
    bool v6 = false;
    std::vector<Router> routers;  // [0] is hop 1
    double loss = 0;
    bool repeats = false;         // every answer comes twice
    bool open = false;            // UDP data / SYN-ACK
    bool target_silent = false;
    int target_mute_at = 0;       // the target does not answer probes with this TTL ...
    int mute_except = 0;          // ... but every so many
    mutable int muted = 0;
};

std::uint16_t get16(const std::uint8_t* b) { return static_cast<std::uint16_t>((static_cast<unsigned>(b[0]) << 8U) | b[1]); }
std::uint32_t get32(const std::uint8_t* b) { return (static_cast<std::uint32_t>(get16(b)) << 16U) | get16(b + 2); }

std::uint64_t mix(std::uint64_t x) {
    x ^= x >> 30U;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27U;
    x *= 0x94D049BB133111EBULL;
    return x ^ (x >> 31U);
}

// What a router hashes: addresses are constant, so ports, or type, code and
// checksum for ICMP, and the IPv6 flow label.
std::uint64_t flow_hash(const trace::ProbePacket& p, bool v6) {
    const std::uint8_t* b = p.bytes.data();
    const std::uint32_t label = v6 ? get32(b) & 0xFFFFFU : 0U;
    return mix((static_cast<std::uint64_t>(label) << 32U) | get32(b + (v6 ? 40 : 20)));
}

// The node a probe with this flow meets at `ttl`.
int walk(const Net& net, std::uint64_t flow, int ttl, std::uint64_t packet) {
    int at = 0;
    for (int hop = 1; hop < ttl; ++hop) {
        const Router& r = net.routers[static_cast<std::size_t>(at)];
        const std::uint64_t h = mix(flow ^ mix(static_cast<std::uint64_t>(at) + 77U) ^ (r.per_packet ? mix(packet) : 0U));
        at = r.next[h % r.next.size()];
        if (at == kTargetNode) return at;
    }
    return at;
}

struct Truth {
    std::vector<std::set<int>> at;                   // node ids per TTL
    std::vector<std::set<std::pair<int, int>>> links;
};

Truth truth(const Net& net) {
    Truth t;
    t.at.resize(2);
    t.links.resize(2);
    t.at[1] = {0};
    for (std::size_t ttl = 1; ttl < t.at.size() && ttl < 40U; ++ttl) {
        std::set<int> following;
        for (const int id : t.at[ttl]) {
            if (id == kTargetNode) continue;
            for (const int n : net.routers[static_cast<std::size_t>(id)].next) {
                following.insert(n);
                t.links[ttl].insert({id, n});
            }
        }
        if (following.empty()) break;
        t.at.push_back(following);
        t.links.emplace_back();
    }
    return t;
}

trace::PathFinderConfig config(const Net& net, std::uint8_t protocol, int last_ttl, bool reached = true) {
    trace::PathFinderConfig c;
    c.flow.protocol = protocol;
    c.flow.source = net.v6 ? kHost6 : kHost4;
    c.flow.target = net.v6 ? kTarget6 : kTarget4;
    c.flow.sport = 40000;
    c.flow.dport = protocol == trace::kProtoTcp ? 80 : 33434;
    c.flow.ident = 0x4242;
    c.flow.key_base = 1000;
    c.flow.tcp_base = 0xBFFFFFF0U;  // the sequence numbers wrap
    c.flow.flow_label = 0xFFFFEU;
    c.flow.max_hops = 30;
    c.flow.probe_interval = Ms(200);
    c.flow.rate = 200;
    c.wait = Ms(1000);
    c.last_ttl = last_ttl;
    c.reached = reached;
    if (protocol != trace::kProtoIcmp)
        for (std::uint16_t i = 0; i < 95U; ++i) c.sports.push_back(static_cast<std::uint16_t>(50000U + i * 3U));
    return c;
}

trace::IcmpMessage icmp_error(const Net& net, trace::IcmpClass meaning, bool port, const trace::ProbePacket& p, const Address& from) {
    const bool v6 = net.v6;
    const bool exceeded = meaning == trace::IcmpClass::TimeExceeded;
    const std::uint8_t type = v6 ? (exceeded ? 3 : 1) : (exceeded ? 11 : 3);
    const std::uint8_t code = exceeded ? 0 : port ? (v6 ? 4 : 3) : (v6 ? 1 : 13);
    Bytes icmp = {type, code, 0, 0, 0, 0, 0, 0};
    icmp.insert(icmp.end(), p.bytes.begin(), p.bytes.begin() + static_cast<std::ptrdiff_t>(v6 ? p.length : 28U));
    trace::IcmpMessage m;
    if (v6) {
        CHECK(trace::parse_icmp6_message(icmp.data(), icmp.size(), from, m));
    } else {
        const std::uint32_t src = from.v4_host();
        const std::size_t total = 20U + icmp.size();
        Bytes d = {0x45, 0, static_cast<std::uint8_t>(total >> 8U), static_cast<std::uint8_t>(total & 0xFFU), 0, 0, 0, 0, 64, 1, 0, 0,
                   static_cast<std::uint8_t>(src >> 24U), static_cast<std::uint8_t>((src >> 16U) & 0xFFU),
                   static_cast<std::uint8_t>((src >> 8U) & 0xFFU), static_cast<std::uint8_t>(src & 0xFFU), 192, 0, 2, 1};
        d.insert(d.end(), icmp.begin(), icmp.end());
        CHECK(trace::parse_icmp_datagram(d.data(), d.size(), m));
    }
    CHECK(m.has_quote && m.meaning == meaning);
    return m;
}

using Reply = std::function<bool(PathFinder&, TimePoint)>;

Reply answer(const Net& net, std::uint8_t protocol, const trace::PathProbe& probe, int node) {
    const trace::ProbePacket& p = probe.packet;
    const std::uint8_t* l4 = p.bytes.data() + (net.v6 ? 40 : 20);
    if (node != kTargetNode) {
        if (net.routers[static_cast<std::size_t>(node)].silent) return {};
        const auto m = icmp_error(net, trace::IcmpClass::TimeExceeded, false, p, node_address(net.v6, node));
        return [m](PathFinder& f, TimePoint now) { return f.on_icmp(m, now); };
    }
    if (net.target_silent) return {};
    if (p.bytes[net.v6 ? 7 : 8] == net.target_mute_at && (net.mute_except == 0 || ++net.muted % net.mute_except != 0)) return {};
    const Address target = net.v6 ? kTarget6 : kTarget4;
    if (protocol == trace::kProtoIcmp) {
        trace::IcmpMessage m;
        m.from = target;
        m.meaning = trace::IcmpClass::EchoReply;
        m.echo_id = get16(l4 + 4);
        m.echo_seq = get16(l4 + 6);
        return [m](PathFinder& f, TimePoint now) { return f.on_icmp(m, now); };
    }
    if (protocol == trace::kProtoUdp) {
        const std::uint16_t sport = get16(l4);
        const std::uint16_t dport = get16(l4 + 2);
        if (net.open) return [=](PathFinder& f, TimePoint now) { return f.on_udp_reply(target, dport, sport, now); };
        const auto m = icmp_error(net, trace::IcmpClass::Unreachable, true, p, target);
        return [m](PathFinder& f, TimePoint now) { return f.on_icmp(m, now); };
    }
    trace::TcpSegment s;
    s.from = target;
    s.sport = get16(l4 + 2);
    s.dport = get16(l4);
    s.flags = net.open ? 0x12U : 0x14U;
    s.ack = get32(l4 + 4) + 1U;
    return [s](PathFinder& f, TimePoint now) { return f.on_tcp(s, now); };
}

struct Outcome {
    trace::PathsResult result;
    double seconds = 0;
    int max_burst = 0;
};

Outcome run(const Net& net, std::uint8_t protocol, const trace::PathFinderConfig& cfg, std::uint32_t seed) {
    PathFinder finder(cfg);
    std::mt19937 rng(seed);
    TimePoint now{};
    std::vector<std::pair<TimePoint, Reply>> queue;
    std::map<int, TimePoint> last_at_hop;
    TimePoint last_sent{};
    std::map<std::size_t, int> ended;                       // flow -> hop where the target answered it
    std::set<std::pair<std::size_t, int>> went_on;          // flow, hop where a router answered it
    std::map<std::uint32_t, std::size_t> labels;
    std::uint64_t packet = 0;
    int guard = 0;
    for (; guard < 200000 && !finder.finished(); ++guard) {
        for (std::size_t i = 0; i < queue.size();) {
            if (queue[i].first > now) {
                ++i;
                continue;
            }
            const Reply reply = std::move(queue[i].second);
            queue.erase(queue.begin() + static_cast<std::ptrdiff_t>(i));
            CHECK(reply(finder, now) || net.open);
        }
        finder.on_timer(now);
        while (auto probe = finder.next_probe(now)) {
            const auto last = last_at_hop.find(probe->ttl);
            CHECK(last == last_at_hop.end() || now - last->second >= cfg.flow.probe_interval);
            last_at_hop[probe->ttl] = now;
            CHECK(packet == 0U || now - last_sent >= Ms(5));  // 200 per second overall
            last_sent = now;
            // No probe beyond a known end, nor past the traced target on a guess.
            CHECK(ended.count(probe->flow) == 0U || probe->ttl <= ended[probe->flow]);
            CHECK(probe->ttl <= cfg.last_ttl || went_on.count({probe->flow, probe->ttl - 1}) == 1U);
            if (net.v6) CHECK(labels.emplace(get32(probe->packet.bytes.data()) & 0xFFFFFU, probe->flow).first->second == probe->flow);
            finder.on_sent(probe->index, now);
            const int node = walk(net, flow_hash(probe->packet, net.v6), probe->ttl, ++packet);
            Reply reply = answer(net, protocol, *probe, node);
            const bool lost = std::uniform_real_distribution<double>(0, 1)(rng) < net.loss;
            if (reply && !lost) {
                const std::size_t flow = probe->flow;
                const int ttl = probe->ttl;
                if (net.repeats) queue.emplace_back(now + Ms(5 * ttl + 12), reply);
                queue.emplace_back(now + Ms(5 * ttl), [&, reply, flow, ttl, node](PathFinder& f, TimePoint t) {
                    if (node == kTargetNode) ended[flow] = ended.count(flow) == 1U ? std::min(ended[flow], ttl) : ttl;
                    else went_on.insert({flow, ttl});
                    return reply(f, t);
                });
            }
        }
        if (finder.finished()) break;
        TimePoint next = finder.next_wakeup(now);
        CHECK(next > now);  // nothing is left to do at this time
        for (const auto& item : queue) next = std::min(next, item.first);
        now = std::max(next, now + std::chrono::microseconds(1));
    }
    CHECK(finder.finished() && !finder.next_probe(now));
    Outcome out;
    out.result = finder.result();
    out.seconds = std::chrono::duration<double>(now - TimePoint{}).count();
    return out;
}

int node_id(bool v6, const Address& a) {
    if (a == (v6 ? kTarget6 : kTarget4)) return kTargetNode;
    for (int id = 0; id < 100; ++id)
        if (a == node_address(v6, id)) return id;
    CHECK(false && "unknown address");
    return -2;
}

// Everything reported exists. Returns whether everything that exists is reported.
bool verify(const Net& net, const trace::PathsResult& r) {
    const Truth t = truth(net);
    bool all = r.hops.size() + 1U == t.at.size();
    std::function<int(int)> count_routes = [&](int id) {
        if (id == kTargetNode) return 1;
        int sum = 0;
        for (const int n : net.routers[static_cast<std::size_t>(id)].next) sum += count_routes(n);
        return sum;
    };
    CHECK(r.routes <= count_routes(0));
    // One flow meets one address per hop.
    for (const auto& hop : r.hops) CHECK(r.routes >= static_cast<int>(hop.nodes.size()));
    for (const auto& hop : r.hops) {
        const auto ttl = static_cast<std::size_t>(hop.ttl);
        CHECK(ttl < t.at.size());
        std::set<int> nodes;
        std::set<std::pair<int, int>> links;
        int flows = 0;
        for (const auto& node : hop.nodes) {
            const int id = node_id(net.v6, node.addr);
            CHECK(t.at[ttl].count(id) == 1U && nodes.insert(id).second);
            CHECK(node.reached == (id == kTargetNode) && node.end == node.reached && node.flows > 0);
            CHECK(!node.end || node.next.empty());
            flows += node.flows;
            for (const Address& next : node.next) {
                const std::pair<int, int> link{id, node_id(net.v6, next)};
                CHECK(t.links[ttl].count(link) == 1U && links.insert(link).second);
            }
        }
        CHECK(flows == hop.flows && hop.flows <= hop.probes);
        // "Complete" is a claim about the answers that are shown.
        if (hop.complete || (r.complete && !hop.nodes.empty())) CHECK(hop.flows >= PathFinder::flows_needed(hop.nodes.size()));
        const auto seen = [&net](int id) {
            return id == kTargetNode ? !net.target_silent : !net.routers[static_cast<std::size_t>(id)].silent;
        };
        std::set<int> visible;
        for (const int id : t.at[ttl])
            if (seen(id)) visible.insert(id);
        all = all && nodes == visible;
        std::set<std::pair<int, int>> between;
        for (const auto& link : t.links[ttl])
            if (seen(link.first) && seen(link.second)) between.insert(link);
        if (ttl + 1U < t.at.size()) all = all && links == between;
    }
    return all;
}

Router to(std::vector<int> next) {
    Router r;
    r.next = std::move(next);
    return r;
}

void rule() {
    CHECK(PathFinder::flows_needed(0) == 6 && PathFinder::flows_needed(1) == 6 && PathFinder::flows_needed(2) == 11);
    CHECK(PathFinder::flows_needed(16) == 96 && PathFinder::flows_needed(1000) == 96);
    for (std::size_t k = 1; k < 16U; ++k) CHECK(PathFinder::flows_needed(k) < PathFinder::flows_needed(k + 1U));
}

void single_path() {
    for (const bool v6 : {false, true}) {
        for (const std::uint8_t protocol : kProtocols) {
            for (const bool open : {false, true}) {
                Net net;
                net.v6 = v6;
                net.open = open;
                net.routers = {to({1}), to({2}), to({kTargetNode})};
                const auto r = run(net, protocol, config(net, protocol, 4), 1);
                CHECK(verify(net, r.result) && r.result.complete && r.result.routes == 1);
                CHECK(r.result.hops.size() == 4U && r.result.probes == 24 && r.result.flows == 6);
                CHECK(r.seconds < 1.5);  // hops in parallel, 200 ms apart
                CHECK(r.result.hops[3].nodes[0].reached && r.result.hops[0].nodes[0].next.size() == 1U);
            }
        }
    }
}

// Diamonds of width 2..4 over 1 or 2 hops: the rule promises 95% per hop.
void completeness() {
    int complete = 0;
    int runs = 0;
    std::mt19937 rng(7);
    for (int i = 0; i < 600; ++i) {
        Net net;
        net.v6 = i % 2 == 0;
        const std::uint8_t protocol = kProtocols[i % 3];
        const int width = 2 + i % 3;
        const bool deep = i % 4 == 0;
        std::vector<int> first;
        for (int w = 0; w < width; ++w) first.push_back(1 + w);
        net.routers.push_back(to(first));
        const int merge = 1 + width * (deep ? 2 : 1);
        for (int w = 0; w < width; ++w) net.routers.push_back(to({deep ? 1 + width + w : merge}));
        if (deep)
            for (int w = 0; w < width; ++w) net.routers.push_back(to({merge}));
        net.routers.push_back(to({kTargetNode}));
        auto cfg = config(net, protocol, deep ? 5 : 4);
        cfg.flow.sport = static_cast<std::uint16_t>(30000U + rng() % 20000U);
        cfg.flow.icmp_checksum = static_cast<std::uint16_t>(1U + rng() % 0xFFFEU);
        cfg.flow.flow_label = static_cast<std::uint32_t>(rng()) & trace::kMaxFlowLabel;
        const auto r = run(net, protocol, cfg, static_cast<std::uint32_t>(rng()));
        CHECK(r.result.complete);
        if (verify(net, r.result)) {
            ++complete;
            CHECK(r.result.routes == width);
        }
        ++runs;
    }
    CHECK(complete * 100 >= runs * 95);
    std::printf("complete: %d of %d\n", complete, runs);
}

// Full meshes between hops of different width: the links need as many flows
// at both hops as the wider one.
void meshes() {
    int found = 0;
    for (std::uint32_t seed = 0; seed < 200; ++seed) {
        Net net;
        net.routers = {to({1, 2}), to({3, 4, 5, 6}), to({3, 4, 5, 6}), to({7}), to({7}), to({7}), to({7}), to({kTargetNode})};
        auto cfg = config(net, trace::kProtoUdp, 5);
        for (std::uint16_t& port : cfg.sports) port = static_cast<std::uint16_t>(port + seed * 7U);
        cfg.flow.sport = static_cast<std::uint16_t>(30000U + seed);
        if (verify(net, run(net, trace::kProtoUdp, cfg, seed).result)) ++found;
    }
    std::printf("meshes: %d of 200\n", found);
    CHECK(found >= 100);
}

void unequal_lengths() {
    int found = 0;
    for (std::uint32_t seed = 0; seed < 60; ++seed) {
        for (const bool traced_short : {false, true}) {
            Net net;
            net.v6 = seed % 2U == 0U;
            const std::uint8_t protocol = kProtocols[seed % 3U];
            // 0 -> 1 -> target, 0 -> 2 -> 3 -> target: the target is at hop 3 or 4.
            net.routers = {to({1, 2}), to({kTargetNode}), to({3}), to({kTargetNode})};
            auto cfg = config(net, protocol, traced_short ? 3 : 4);
            cfg.flow.sport = static_cast<std::uint16_t>(30000U + seed * 11U);
            cfg.flow.flow_label = 1000U + seed;
            cfg.flow.icmp_checksum = static_cast<std::uint16_t>(500U + seed * 7U);
            const auto r = run(net, protocol, cfg, seed);
            if (verify(net, r.result)) {
                ++found;
                CHECK(r.result.hops.size() == 4U && r.result.routes == 2 && r.result.complete);
            }
        }
    }
    CHECK(found >= 108);  // of 120
}

void silent_and_unreached() {
    // A silent router in the middle: no nodes, no links, few probes.
    Net net;
    net.routers = {to({1}), to({2}), to({kTargetNode})};
    net.routers[1].silent = true;
    auto r = run(net, trace::kProtoUdp, config(net, trace::kProtoUdp, 4), 3);
    CHECK(verify(net, r.result) && r.result.complete && r.result.routes == 1);
    CHECK(r.result.hops[1].nodes.empty() && r.result.hops[1].probes == PathFinder::kSilentFlows);
    CHECK(r.result.hops[0].nodes[0].next.empty() && r.result.hops[2].nodes[0].next.size() == 1U);

    // One of two parallel routers is silent: its flows stay unanswered.
    net.routers = {to({1, 2}), to({3}), to({3}), to({kTargetNode})};
    net.routers[2].silent = true;
    r = run(net, trace::kProtoUdp, config(net, trace::kProtoUdp, 4), 3);
    (void)verify(net, r.result);
    CHECK(r.result.hops[1].nodes.size() == 1U && r.result.hops[1].probes <= 18);

    CHECK(r.result.routes <= 2);

    // The same with different routers behind them: the flows through the silent
    // one are not taken for flows of the other, and the addresses behind it
    // still show that there is a second route.
    net.routers = {to({1, 2}), to({3}), to({4}), to({kTargetNode}), to({kTargetNode})};
    net.routers[2].silent = true;
    r = run(net, trace::kProtoUdp, config(net, trace::kProtoUdp, 4), 3);
    CHECK(r.result.hops[1].nodes.size() == 1U && r.result.hops[2].nodes.size() == 2U && r.result.routes == 2);
    net.routers = {to({1, 2}), to({3}), to({3}), to({kTargetNode})};
    net.routers[2].silent = false;

    // A silent router right before the target: every flow is still counted.
    Net last;
    last.routers = {to({1}), to({kTargetNode})};
    last.routers[1].silent = true;
    r = run(last, trace::kProtoUdp, config(last, trace::kProtoUdp, 3), 3);
    CHECK(r.result.hops[2].nodes.size() == 1U && r.result.hops[2].flows == 6 && r.result.hops[2].nodes[0].reached);

    // The target is at hop 2 for some flows and answers only a few probes there,
    // but all at hop 3: that a path ends at hop 3 is not claimed.
    Net mute;
    mute.routers = {to({1, kTargetNode}), to({2}), to({kTargetNode})};
    mute.target_mute_at = 2;
    for (std::uint32_t seed = 0; seed < 300; ++seed) {
        mute.mute_except = 4 + static_cast<int>(seed % 3U);
        mute.muted = 0;
        auto cfg = config(mute, trace::kProtoUdp, 4);
        cfg.flow.sport = static_cast<std::uint16_t>(30000U + seed * 11U);
        r = run(mute, trace::kProtoUdp, cfg, seed);
        const auto& nodes = r.result.hops[2].nodes;
        CHECK(std::none_of(nodes.begin(), nodes.end(), [](const trace::PathNode& n) { return n.reached; }));
        CHECK(r.result.hops[3].nodes[0].reached);
    }
    // Nor by two flows alone, when it never answers there.
    mute.mute_except = 0;
    for (std::uint32_t seed = 0; seed < 100; ++seed) {
        auto cfg = config(mute, trace::kProtoUdp, 4);
        cfg.sports.resize(2);
        cfg.flow.sport = static_cast<std::uint16_t>(30000U + seed * 11U);
        r = run(mute, trace::kProtoUdp, cfg, seed);
        const auto& nodes = r.result.hops[2].nodes;
        CHECK(r.result.hops[1].nodes.empty() ||
              std::none_of(nodes.begin(), nodes.end(), [](const trace::PathNode& n) { return n.reached; }));
    }

    // Too few flows for the rule: what was found is shown as incomplete.
    Net wide;
    wide.routers = {to({1, 2}), to({3}), to({3}), to({kTargetNode})};
    auto few = config(wide, trace::kProtoUdp, 4);
    few.sports.resize(7);
    r = run(wide, trace::kProtoUdp, few, 3);
    CHECK(r.result.hops[1].nodes.size() == 2U && !r.result.hops[1].complete && !r.result.complete);

    // The target never answered: the last router bounds the search.
    net.routers = {to({1, 2}), to({3}), to({3}), to({kTargetNode})};
    net.target_silent = true;
    r = run(net, trace::kProtoTcp, config(net, trace::kProtoTcp, 3, false), 4);
    CHECK(r.result.hops.size() == 3U && r.result.complete && r.result.hops[2].nodes.size() == 1U);
    CHECK(!r.result.hops[2].nodes[0].reached);

    // Heavy loss does not raise the cost without limit.
    Net lossy;
    lossy.routers = {to({1}), to({kTargetNode})};
    lossy.loss = 0.9;
    for (std::uint32_t seed = 0; seed < 30; ++seed) {
        r = run(lossy, trace::kProtoUdp, config(lossy, trace::kProtoUdp, 3), seed);
        for (const auto& hop : r.result.hops) CHECK(hop.probes <= 18);
    }

    // The target drops some probes: more flows are sent there, and they are
    // probed at the hop before as well, or they would prove nothing.
    Net drops;
    drops.routers = {to({1}), to({kTargetNode})};
    drops.loss = 0.2;
    for (std::uint32_t seed = 0; seed < 60; ++seed) {
        const std::uint8_t protocol = kProtocols[seed % 3U];
        r = run(drops, protocol, config(drops, protocol, 3), seed);
        CHECK(verify(drops, r.result) && r.result.complete && r.result.routes == 1);
    }
    // With a silent router before it nothing can confirm them, and need not.
    drops.routers[1].silent = true;
    for (std::uint32_t seed = 0; seed < 60; ++seed) {
        r = run(drops, trace::kProtoTcp, config(drops, trace::kProtoTcp, 3), seed);
        CHECK(verify(drops, r.result) && r.result.complete && r.result.hops[2].flows >= 6);
    }

    // Nothing at all.
    for (auto& router : net.routers) router.silent = true;
    r = run(net, trace::kProtoIcmp, config(net, trace::kProtoIcmp, 3, false), 5);
    CHECK(r.result.routes == 0 && !r.result.complete && r.result.probes == 3 * PathFinder::kSilentFlows);
}

// Every second flow goes through a silent router, and the target right behind it
// is met on no other path: two unanswered probes per flow stand for that router.
void silent_branch() {
    int found = 0;
    for (std::uint32_t seed = 0; seed < 300; ++seed) {
        Net net;
        net.v6 = seed % 2U == 0U;
        net.loss = seed % 4U < 2U ? 0.0 : 0.15;
        net.routers = {to({1, 2}), to({kTargetNode}), to({3}), to({kTargetNode})};
        net.routers[1].silent = true;
        const std::uint8_t protocol = kProtocols[seed % 3U];
        auto cfg = config(net, protocol, 4);
        cfg.flow.sport = static_cast<std::uint16_t>(30000U + seed * 11U);
        cfg.flow.flow_label = 1000U + seed;
        cfg.flow.icmp_checksum = static_cast<std::uint16_t>(500U + seed * 7U);
        if (verify(net, run(net, protocol, cfg, seed).result)) ++found;
    }
    std::printf("silent branch: %d of 300\n", found);
    CHECK(found >= 284);
}

// A long path only a part of the flows takes, with a wide hop at its end: the
// hops before must let enough flows through for it.
void wide_far_hop() {
    int complete = 0;
    for (std::uint32_t seed = 0; seed < 40; ++seed) {
        Net net;
        net.routers = {to({1, kTargetNode}), to({2}), to({3, 4, 5, 6}), to({kTargetNode}), to({kTargetNode}), to({kTargetNode}), to({kTargetNode})};
        auto cfg = config(net, trace::kProtoTcp, 2);
        for (std::uint16_t& port : cfg.sports) port = static_cast<std::uint16_t>(port + seed * 7U);
        cfg.flow.sport = static_cast<std::uint16_t>(30000U + seed);
        const auto r = run(net, trace::kProtoTcp, cfg, seed);
        if (verify(net, r.result) && r.result.complete) ++complete;
    }
    std::printf("wide far hop: %d of 40\n", complete);
    CHECK(complete >= 36);
}

// One flow in three takes a path that is three hops longer and splits on
// the way: the hops before must keep sending new flows for the ones after them.
void rare_long_path() {
    int found = 0;
    int complete = 0;
    for (std::uint32_t seed = 0; seed < 100; ++seed) {
        Net net;
        net.loss = seed % 2U == 0U ? 0.0 : 0.1;
        net.routers = {to({1, 1, 2}), to({kTargetNode}), to({3}), to({4}), to({5, 6}), to({kTargetNode}), to({kTargetNode})};
        auto cfg = config(net, trace::kProtoTcp, 3);
        for (std::uint16_t& port : cfg.sports) port = static_cast<std::uint16_t>(port + seed * 7U);
        cfg.flow.sport = static_cast<std::uint16_t>(30000U + seed);
        const auto r = run(net, trace::kProtoTcp, cfg, seed);
        const bool all = verify(net, r.result);
        if (all) ++found;
        if (all && r.result.complete) ++complete;
        // Once a longer path is seen it is followed to its end. (The probe
        // limit of hop 3 may leave too few flows to call that complete.)
        if (r.result.hops.size() > 3U && net.loss == 0.0) CHECK(r.result.hops.size() == 6U);
    }
    std::printf("rare long path: %d of 100, enough flows: %d\n", found, complete);
    CHECK(found >= 75 && complete >= 15);
}

// One router before sixteen: a link to each of them, not only to the first few.
void wide_balancer() {
    int complete = 0;
    for (std::uint32_t seed = 0; seed < 20; ++seed) {
        Net net;
        net.loss = seed % 2U == 0U ? 0.0 : 0.4;
        std::vector<int> wide;
        for (int i = 1; i <= 16; ++i) wide.push_back(i);
        net.routers.push_back(to(wide));
        for (int i = 1; i <= 16; ++i) net.routers.push_back(to({17}));
        net.routers.push_back(to({kTargetNode}));
        auto cfg = config(net, trace::kProtoTcp, 4);
        for (std::uint16_t& port : cfg.sports) port = static_cast<std::uint16_t>(port + seed * 7U);
        const auto r = run(net, trace::kProtoTcp, cfg, seed);
        if (verify(net, r.result) && net.loss == 0.0) ++complete;
        CHECK(!r.result.complete || r.result.hops[0].nodes[0].next.size() == r.result.hops[1].nodes.size());
        CHECK(net.loss > 0.0 || r.result.complete);
    }
    std::printf("wide balancer: %d of 10\n", complete);
    CHECK(complete >= 7);
}

void randomized() {
    std::mt19937 rng(0x4D4441U);
    int complete = 0;
    constexpr int kRuns = 1200;
    for (int i = 0; i < kRuns; ++i) {
        Net net;
        net.v6 = rng() % 2U == 0U;
        net.open = rng() % 4U == 0U;
        net.loss = rng() % 3U == 0U ? 0.15 : 0.0;
        net.repeats = rng() % 3U == 0U;
        const std::uint8_t protocol = kProtocols[rng() % 3U];
        // Layers of 1..4 routers; each has 1..3 next hops, some skip to the target.
        std::vector<std::vector<int>> layers = {{0}};
        int id = 1;
        const std::size_t depth = 2U + rng() % 5U;
        while (layers.size() < depth) {
            std::vector<int> layer;
            const std::size_t width = rng() % 2U == 0U ? 1U : 1U + rng() % 4U;
            for (std::size_t w = 0; w < width; ++w) layer.push_back(id++);
            layers.push_back(layer);
        }
        net.routers.resize(static_cast<std::size_t>(id));
        for (std::size_t l = 0; l < layers.size(); ++l) {
            for (const int n : layers[l]) {
                Router& r = net.routers[static_cast<std::size_t>(n)];
                if (l + 1U == layers.size()) {
                    r.next = {kTargetNode};
                    continue;
                }
                for (std::size_t c = 0, want = 1U + rng() % 3U; c < want; ++c) {
                    const int pick = layers[l + 1U][rng() % layers[l + 1U].size()];
                    if (std::find(r.next.begin(), r.next.end(), pick) == r.next.end()) r.next.push_back(pick);
                }
                if (l > 0U && rng() % 12U == 0U) r.next.push_back(kTargetNode);
            }
        }
        if (rng() % 4U == 0U) net.routers[rng() % net.routers.size()].silent = true;
        // The trace's own flow decides how far the search goes.
        auto cfg = config(net, protocol, 1);
        PathFinder probe(cfg);
        const auto first = probe.next_probe(TimePoint{});
        CHECK(first && first->flow == 0U && first->ttl == 1);
        int length = 1;
        while (first && walk(net, flow_hash(first->packet, net.v6), length, 0) != kTargetNode) ++length;
        cfg.last_ttl = length;
        const auto r = run(net, protocol, cfg, static_cast<std::uint32_t>(rng()));
        CHECK(r.result.probes <= static_cast<int>(trace::kMaxPathProbes));
        if (verify(net, r.result)) ++complete;
    }
    std::printf("random networks complete: %d of %d\n", complete, kRuns);
    CHECK(complete * 100 >= kRuns * 92);  // uneven balancers and narrow links hide some
}

void shifted_checksums() {
    // Behind a NAT the UDP checksum in a late error for a probe of the trace can
    // equal a key of this phase: the IP ID, when it is ours, decides alone.
    Net net;
    net.routers = {to({1}), to({kTargetNode})};
    const auto cfg = config(net, trace::kProtoUdp, 3);
    PathFinder finder(cfg);
    auto probe = finder.next_probe(TimePoint{});
    CHECK(probe);
    if (!probe) return;
    finder.on_sent(probe->index, TimePoint{});
    const auto with_id = [&](std::uint16_t id) {
        auto packet = probe->packet;
        packet.bytes[4] = static_cast<std::uint8_t>(id >> 8U);
        packet.bytes[5] = static_cast<std::uint8_t>(id & 0xFFU);
        return icmp_error(net, trace::IcmpClass::TimeExceeded, false, packet, node_address(false, 0));
    };
    CHECK(!finder.on_icmp(with_id(static_cast<std::uint16_t>(cfg.flow.key_base + 5U)), TimePoint{}));
    CHECK(!finder.on_icmp(with_id(static_cast<std::uint16_t>(cfg.flow.key_base + trace::kMaxProbeRecords)), TimePoint{}));
    CHECK(finder.on_icmp(with_id(0), TimePoint{}));  // rewritten: the checksum decides

    // ICMP: the sequence number names a probe of the trace, whatever the IP ID.
    const auto echo = config(net, trace::kProtoIcmp, 3);
    PathFinder other(echo);
    probe = other.next_probe(TimePoint{});
    CHECK(probe);
    if (!probe) return;
    other.on_sent(probe->index, TimePoint{});
    auto packet = probe->packet;
    packet.bytes[26] = static_cast<std::uint8_t>(echo.flow.key_base >> 8U);
    packet.bytes[27] = static_cast<std::uint8_t>(echo.flow.key_base & 0xFFU);
    CHECK(!other.on_icmp(icmp_error(net, trace::IcmpClass::TimeExceeded, false, packet, node_address(false, 0)), TimePoint{}));
}

void foreign_and_late() {
    Net net;
    net.routers = {to({1}), to({kTargetNode})};
    for (const bool v6 : {false, true}) {
        net.v6 = v6;
        for (const std::uint8_t protocol : kProtocols) {
            const auto cfg = config(net, protocol, 3);
            PathFinder finder(cfg);
            TimePoint now{};
            auto probe = finder.next_probe(now);
            CHECK(probe);
            if (!probe) return;
            const Address from = node_address(v6, 0);
            const auto good = icmp_error(net, trace::IcmpClass::TimeExceeded, false, probe->packet, from);
            CHECK(!finder.on_icmp(good, now));  // not sent yet
            finder.on_sent(probe->index, now);
            const std::size_t at = v6 ? 40U : 20U;
            // Identifier or source port, destination address, probe key.
            for (const std::size_t byte : {protocol == trace::kProtoIcmp ? at + 5U : at + 1U, at - 1U}) {
                auto other = probe->packet;
                other.bytes[byte] ^= 1U;
                CHECK(!finder.on_icmp(icmp_error(net, trace::IcmpClass::TimeExceeded, false, other, from), now));
            }
            // The target's direct answers: another identifier, another flow's port.
            if (protocol == trace::kProtoIcmp) {
                trace::IcmpMessage echo;
                echo.meaning = trace::IcmpClass::EchoReply;
                echo.from = v6 ? kTarget6 : kTarget4;
                echo.echo_id = static_cast<std::uint16_t>(cfg.flow.ident + 1U);
                echo.echo_seq = get16(probe->packet.bytes.data() + at + 6U);
                CHECK(!finder.on_icmp(echo, now));
            } else if (protocol == trace::kProtoTcp) {
                trace::TcpSegment s;
                s.from = v6 ? kTarget6 : kTarget4;
                s.sport = cfg.flow.dport;
                s.dport = cfg.sports[3];
                s.flags = 0x14U;
                s.ack = get32(probe->packet.bytes.data() + at + 4U) + 1U;
                CHECK(!finder.on_tcp(s, now));
            }
            // Late answers still count, and count once.
            now += Ms(1500);
            finder.on_timer(now);
            CHECK(finder.result().hops[0].nodes.empty());
            CHECK(finder.on_icmp(good, now) && finder.on_icmp(good, now));
            CHECK(finder.on_icmp(icmp_error(net, trace::IcmpClass::TimeExceeded, false, probe->packet, node_address(v6, 9)), now));
            const auto r = finder.result();
            CHECK(r.hops[0].nodes.size() == 1U && r.hops[0].flows == 1 && !r.complete);
            // Nothing in a repeated answer is news, whatever it carries.
            auto repeated = good;
            trace::InterfaceInfo info;
            info.has_ifindex = true;
            repeated.extensions.interfaces = {info};
            CHECK(finder.on_icmp(repeated, now) && finder.result().hops[0].nodes[0].interfaces.empty());
            CHECK(finder.take_new_addresses() == std::vector<Address>{from} && finder.take_new_addresses().empty());
            finder.stop();
            CHECK(finder.finished() && !finder.next_probe(now) && !finder.result().complete);
        }
    }
    // Labels and interfaces of one router reached through two paths: both stay.
    net.v6 = false;
    PathFinder finder(config(net, trace::kProtoUdp, 1, false));
    TimePoint now{};
    for (std::uint32_t i = 0; i < 4U; ++i) {
        auto probe = finder.next_probe(now);
        CHECK(probe);
        if (!probe) return;
        finder.on_sent(probe->index, now);
        auto m = icmp_error(net, trace::IcmpClass::TimeExceeded, false, probe->packet, node_address(false, 0));
        trace::MplsEntry label;
        label.label = 100U + i % 2U;
        label.ttl = static_cast<std::uint8_t>(i);  // differs, but is the same path
        m.extensions.mpls = {label};
        trace::InterfaceInfo info;
        info.has_ifindex = true;
        info.ifindex = 7U + i % 2U;
        m.extensions.interfaces = {info};
        CHECK(finder.on_icmp(m, now));
        now += Ms(200);
    }
    const auto r = finder.result();
    CHECK(r.hops[0].nodes.size() == 1U && r.hops[0].nodes[0].mpls.size() == 2U && r.hops[0].nodes[0].interfaces.size() == 2U);
    CHECK(r.hops[0].nodes[0].flows == 4);
}

// More hops and addresses than the probe budget covers: the search ends by itself.
void budget() {
    Net net;
    net.v6 = true;
    net.routers.push_back(Router{});
    constexpr int kWide = 16;
    constexpr int kLayers = 28;
    for (int layer = 0; layer < kLayers; ++layer) {
        std::vector<int> next;
        for (int i = 0; i < kWide; ++i) next.push_back(1 + layer * kWide + i);
        const std::size_t before = layer == 0 ? 1U : static_cast<std::size_t>(kWide);
        for (std::size_t i = net.routers.size() - before; i < net.routers.size(); ++i) net.routers[i].next = next;
        for (int i = 0; i < kWide; ++i) net.routers.push_back(to({kTargetNode}));
    }
    const auto r = run(net, trace::kProtoIcmp, config(net, trace::kProtoIcmp, kLayers + 2), 1);
    CHECK(r.result.probes == static_cast<int>(trace::kMaxPathProbes) && !r.result.complete);
}

// With a target that answers with data a flow also rests after a timeout: late
// data would be taken for the answer to its next probe.
void late_data() {
    Net net;
    net.routers = {to({1}), to({kTargetNode})};
    for (const bool known : {true, false}) {
        auto cfg = config(net, trace::kProtoUdp, 3);
        cfg.udp_data = known;
        PathFinder finder(cfg);
        TimePoint now{};
        std::map<std::size_t, TimePoint> timed_out;
        bool again = false;
        if (!known) {  // the first data shows it
            const auto probe = finder.next_probe(now);
            CHECK(probe && probe->flow == 0U);
            finder.on_sent(0, now);
            CHECK(finder.on_udp_reply(kTarget4, cfg.flow.dport, cfg.flow.sport, now));
        }
        for (int step = 0; step < 400 && !finder.finished(); ++step) {
            while (auto probe = finder.next_probe(now)) {
                const auto last = timed_out.find(probe->flow);
                if (last != timed_out.end()) {
                    CHECK(now >= last->second + cfg.wait);
                    again = true;
                }
                finder.on_sent(probe->index, now);
                timed_out[probe->flow] = now + cfg.wait;
            }
            now = finder.next_wakeup(now);
            finder.on_timer(now);
        }
        CHECK(finder.finished() && again);
    }
}

// Data from an open UDP port names the flow, not the probe.
void udp_data() {
    Net net;
    net.routers = {to({1}), to({kTargetNode})};
    net.routers[0].silent = true;
    const auto cfg = config(net, trace::kProtoUdp, 3);
    PathFinder finder(cfg);
    TimePoint now{};
    // Late data of the trace itself, before this phase used its port.
    CHECK(!finder.on_udp_reply(kTarget4, cfg.flow.dport, cfg.flow.sport, now));
    std::map<std::size_t, int> in_flight;
    bool answered = false;
    for (int step = 0; step < 400 && !finder.finished(); ++step) {
        while (auto probe = finder.next_probe(now)) {
            CHECK(in_flight.emplace(probe->flow, probe->ttl).second);  // one at a time per flow
            finder.on_sent(probe->index, now);
            const std::uint16_t port = probe->flow == 0U ? cfg.flow.sport : cfg.sports[probe->flow - 1U];
            if (probe->ttl == 3) {
                CHECK(finder.on_udp_reply(kTarget4, cfg.flow.dport, port, now + Ms(1)));
                CHECK(finder.on_udp_reply(kTarget4, cfg.flow.dport, port, now + Ms(2)));  // twice
                in_flight.erase(probe->flow);
                answered = true;
            } else if (probe->ttl == 2) {
                CHECK(finder.on_icmp(icmp_error(net, trace::IcmpClass::TimeExceeded, false, probe->packet, node_address(false, 1)), now));
                in_flight.erase(probe->flow);
            }
        }
        const TimePoint next = finder.next_wakeup(now);
        CHECK(next > now || finder.finished());
        now = next;
        finder.on_timer(now);
        for (auto it = in_flight.begin(); it != in_flight.end();) it = it->second == 1 ? in_flight.erase(it) : std::next(it);
    }
    CHECK(finder.finished() && answered);
    // Late data of this phase is not the trace's.
    CHECK(finder.on_udp_reply(kTarget4, cfg.flow.dport, cfg.flow.sport, now));
    CHECK(!finder.on_udp_reply(kTarget4, cfg.flow.dport, 1, now));
    const auto r = finder.result();
    CHECK(r.complete && r.hops[0].nodes.empty() && r.hops[1].nodes.size() == 1U && r.hops[2].nodes.size() == 1U);
    CHECK(!r.hops[1].nodes[0].reached && r.hops[2].nodes[0].reached);
}

void send_errors() {
    Net net;
    net.routers = {to({kTargetNode})};
    PathFinder finder(config(net, trace::kProtoUdp, 2));
    TimePoint now{};
    for (int i = 0; i < 20; ++i) {
        auto probe = finder.next_probe(now);
        CHECK(probe && probe->index == 0U && !finder.next_probe(now));
        finder.on_send_failed(0, now, true);
        CHECK(!finder.next_probe(now));
        now = finder.next_wakeup(now);
    }
    CHECK(finder.next_probe(now));
    // A late answer makes the probe that cannot be sent needless: over, not waiting.
    {
        PathFinder last(config(net, trace::kProtoIcmp, 1, false));
        TimePoint at{};
        const auto reply = [&](const trace::PathProbe& probe) {
            return last.on_icmp(icmp_error(net, trace::IcmpClass::TimeExceeded, false, probe.packet, node_address(false, 0)), at);
        };
        std::optional<trace::PathProbe> late;
        for (int i = 0; i < 6; ++i, at += Ms(200)) {
            late = last.next_probe(at);
            CHECK(late);
            if (!late) return;
            last.on_sent(late->index, at);
            if (i < 5) CHECK(reply(*late));
        }
        at += Ms(1000);
        last.on_timer(at);
        const auto extra = last.next_probe(at);
        CHECK(extra && extra->flow == 6U && reply(*late) && !last.finished());
        last.on_send_failed(6, at, true);
        CHECK(last.finished() && last.result().complete);
    }
    finder.on_send_failed(0, now, false);
    CHECK(finder.finished() && finder.result().probes == 0 && !finder.result().complete);
}

}  // namespace

int main() {
    rule();
    single_path();
    completeness();
    meshes();
    unequal_lengths();
    silent_and_unreached();
    silent_branch();
    wide_far_hop();
    rare_long_path();
    wide_balancer();
    randomized();
    budget();
    udp_data();
    late_data();
    foreign_and_late();
    shifted_checksums();
    send_errors();
    std::puts("trace_multipath_tests: ok");
    return 0;
}

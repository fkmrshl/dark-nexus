#include "../include/trace_multipath.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>

namespace trace {
namespace {

constexpr int kNoEnd = std::numeric_limits<int>::max();
// Sequence numbers far from the trace's and the path MTU phase's.
constexpr std::uint32_t kPathSeqOffset = 0x40000000U;
constexpr std::size_t kFirstKey = kMaxProbeRecords + kMaxSizedProbes;

bool same_labels(const std::vector<MplsEntry>& a, const std::vector<MplsEntry>& b) {
    return a.size() == b.size() &&
           std::equal(a.begin(), a.end(), b.begin(), [](const MplsEntry& x, const MplsEntry& y) { return x.label == y.label; });
}

bool same_interface(const InterfaceInfo& a, const InterfaceInfo& b) {
    return a.role == b.role && a.has_ifindex == b.has_ifindex && a.ifindex == b.ifindex && a.afi == b.afi &&
           a.addr == b.addr && a.has_name == b.has_name && a.name == b.name;
}

}  // namespace

int PathFinder::flows_needed(std::size_t addresses) {
    // n_k for a failure probability of 5% per hop (Veitch, Augustin, Teixeira,
    // Friedman, "Failure Control in Multipath Route Tracing", INFOCOM 2009).
    constexpr std::array<int, 16> kNeeded{{6, 11, 16, 21, 27, 33, 38, 44, 51, 57, 63, 70, 76, 83, 90, 96}};
    if (addresses == 0U) return kNeeded.front();
    return kNeeded[std::min(addresses, kNeeded.size()) - 1U];
}

PathFinder::PathFinder(const PathFinderConfig& config) : cfg_(config), last_ttl_(config.last_ttl), next_send_(config.start) {
    std::string why;
    if (!valid_config(cfg_.flow, &why)) throw std::invalid_argument("invalid path finder config: " + why);
    if (cfg_.last_ttl < 1 || cfg_.last_ttl > cfg_.flow.max_hops || cfg_.wait.count() < 1)
        throw std::invalid_argument("invalid path finder config");
    flow_count_ = cfg_.flow.protocol == kProtoIcmp ? kMaxFlows : std::min(kMaxFlows, cfg_.sports.size() + 1U);
    pacing_ = std::chrono::nanoseconds(std::max<std::int64_t>(1, static_cast<std::int64_t>(1e9 / cfg_.flow.rate)));
    hops_.resize(static_cast<std::size_t>(cfg_.flow.max_hops) + 1U);
    for (Hop& hop : hops_) hop.flows.resize(flow_count_);
    wanted_.resize(hops_.size());
    flow_end_.assign(flow_count_, kNoEnd);
    flow_probe_.resize(flow_count_);
    flow_due_.assign(flow_count_, cfg_.start);
    flow_used_.assign(flow_count_, false);
    refresh();
}

std::uint16_t PathFinder::sport(std::size_t flow) const {
    if (cfg_.flow.protocol == kProtoIcmp || flow == 0U) return cfg_.flow.sport;
    return cfg_.sports[flow - 1U];
}

std::uint32_t PathFinder::tcp_seq(std::size_t index) const {
    return cfg_.flow.tcp_base + kPathSeqOffset + static_cast<std::uint32_t>(index);  // wraps by design
}

bool PathFinder::valid(int ttl, std::size_t flow) const { return flow_end_[flow] >= ttl; }

// May this flow be sent here? Beyond the traced destination only when it is
// known to go on: another one would meet the target there and look longer.
bool PathFinder::eligible(int ttl, std::size_t flow) const {
    if (!valid(ttl, flow)) return false;
    if (ttl <= cfg_.last_ttl) return true;
    const Seen& before = hops_[static_cast<std::size_t>(ttl) - 1U].flows[flow];
    return before.state == State::Answered && !before.end;
}

bool PathFinder::lacking(int ttl) const {
    const Tally t = tally(ttl);
    if (t.nodes.empty() && t.silent + t.pending >= kSilentFlows) return false;
    return t.answered + t.pending < needed(ttl);
}

// Does this hop beyond the traced destination, or one after it, need more flows
// than are known to get there?
bool PathFinder::hungry(int ttl) const {
    if (ttl <= cfg_.last_ttl || ttl > last_ttl_ || pick_flow(ttl)) return false;
    return lacking(ttl) || hungry(ttl + 1);
}

PathFinder::Tally PathFinder::tally(int ttl) const {
    Tally t;
    const Hop& hop = hops_[static_cast<std::size_t>(ttl)];
    for (std::size_t f = 0; f < flow_count_; ++f) {
        const Seen& seen = hop.flows[f];
        if (seen.state == State::None || !valid(ttl, f)) continue;
        if (seen.state == State::Pending) ++t.pending;
        if (seen.state == State::Silent) ++t.silent;
        if (seen.state != State::Answered) continue;
        const bool sure = confirmed(ttl, f);
        if (!sure) {
            const Seen& before = hops_[static_cast<std::size_t>(ttl) - 1U].flows[f];
            if (before.state != State::Silent || before.probes < kSilentTries || ended(ttl - 1, seen.addr)) continue;
        } else {
            ++t.answered;
        }
        auto& list = sure ? t.nodes : t.doubtful;
        if (std::find(list.begin(), list.end(), seen.addr) == list.end()) list.push_back(seen.addr);
    }
    const auto known = [&t](const Address& addr) { return std::find(t.nodes.begin(), t.nodes.end(), addr) != t.nodes.end(); };
    t.doubtful.erase(std::remove_if(t.doubtful.begin(), t.doubtful.end(), known), t.doubtful.end());
    return t;
}

// Neighbour hops that both have several addresses are probed with the same
// flows, or the links between them would stay unknown.
int PathFinder::needed(int ttl) const {
    const Tally t = tally(ttl);
    const std::size_t own = t.width();
    int need = flows_needed(own);
    if (own < 2U) return need;
    for (const int other : {ttl - 1, ttl + 1}) {
        if (other < 1 || other > last_ttl_) continue;
        const std::size_t count = tally(other).width();
        if (count >= 2U) need = std::max(need, flows_needed(count));
    }
    return need;
}

// The first flow that has not been sent here yet.
std::optional<std::size_t> PathFinder::pick_flow(int ttl) const {
    const Hop& hop = hops_[static_cast<std::size_t>(ttl)];
    for (std::size_t f = 0; f < flow_count_; ++f)
        if (hop.flows[f].state == State::None && eligible(ttl, f)) return f;
    return std::nullopt;
}

bool PathFinder::heard(int ttl) const {
    const Hop& hop = hops_[static_cast<std::size_t>(ttl)];
    for (std::size_t f = 0; f < flow_count_; ++f)
        if (hop.flows[f].state == State::Answered && valid(ttl, f)) return true;
    return false;
}

bool PathFinder::ended(int ttl, const Address& addr) const {
    const Hop& hop = hops_[static_cast<std::size_t>(ttl)];
    for (std::size_t f = 0; f < flow_count_; ++f)
        if (hop.flows[f].state == State::Answered && hop.flows[f].end && hop.flows[f].addr == addr) return true;
    return false;
}

// The target answers every probe that goes far enough. That a flow's path ends
// at this very hop is known only from the hop before it: a router answered
// there, or several flows meet a silent one. Silence proves nothing when the
// same address ended a path there: it may just have left a probe unanswered.
bool PathFinder::confirmed(int ttl, std::size_t flow) const {
    if (!hops_[static_cast<std::size_t>(ttl)].flows[flow].end || ttl == 1) return true;
    if (flow == 0U && cfg_.reached && ttl == cfg_.last_ttl) return true;  // the trace itself found it
    const Seen& before = hops_[static_cast<std::size_t>(ttl) - 1U].flows[flow];
    if (before.state == State::Answered) return !before.end;
    const auto& flows = hops_[static_cast<std::size_t>(ttl) - 1U].flows;
    if (heard(ttl - 1)) {
        const auto silent = [](const Seen& s) { return s.state == State::Silent && s.probes >= kSilentTries; };
        return silent(before) && std::count_if(flows.begin(), flows.end(), silent) >= kSilentProof &&
               !ended(ttl - 1, hops_[static_cast<std::size_t>(ttl)].flows[flow].addr);
    }
    return before.state == State::Silent ||
           std::count_if(flows.begin(), flows.end(), [](const Seen& s) { return s.state == State::Silent; }) >= kSilentFlows;
}

// A flow whose end at the next hop only this hop can confirm.
std::optional<std::size_t> PathFinder::unconfirmed(int ttl) const {
    if (ttl >= last_ttl_) return std::nullopt;
    const Tally next = tally(ttl + 1);
    const bool enough = next.answered >= needed(ttl + 1);
    const Hop& hop = hops_[static_cast<std::size_t>(ttl)];
    const Hop& after = hops_[static_cast<std::size_t>(ttl) + 1U];
    for (std::size_t f = 0; f < flow_count_; ++f) {
        const Seen& here = hop.flows[f];
        // With enough flows, only an address that is not shown yet matters.
        if (enough && std::find(next.nodes.begin(), next.nodes.end(), after.flows[f].addr) != next.nodes.end()) continue;
        const bool again = here.state == State::Silent && here.probes < kSilentTries && !ended(ttl, after.flows[f].addr);
        if ((here.state == State::None || again) && after.flows[f].state == State::Answered && valid(ttl + 1, f) &&
            !confirmed(ttl + 1, f) && eligible(ttl, f))
            return f;
    }
    return std::nullopt;
}

// A flow that shows how an address of a neighbour hop is linked to this hop,
// when no flow has shown it yet. Also finds addresses the rule missed here.
std::optional<std::size_t> PathFinder::unlinked(int ttl) const {
    const Hop& hop = hops_[static_cast<std::size_t>(ttl)];
    for (const int other : {ttl + 1, ttl - 1}) {
        if (other < 1 || other > last_ttl_) continue;
        const Hop& beside = hops_[static_cast<std::size_t>(other)];
        for (const Address& node : tally(other).nodes) {
            std::optional<std::size_t> pick;
            bool known = false;
            for (std::size_t f = 0; f < flow_count_ && !known; ++f) {
                const Seen& there = beside.flows[f];
                if (there.state != State::Answered || there.addr != node || !valid(std::max(other, ttl), f)) continue;
                const Seen& here = hop.flows[f];
                known = here.state == State::Answered || here.state == State::Pending;
                if (!pick && here.state == State::None && eligible(ttl, f)) pick = f;
            }
            if (!known && pick) return pick;
        }
    }
    return std::nullopt;
}

std::optional<std::size_t> PathFinder::want(int ttl) const {
    const Tally t = tally(ttl);
    int most = needed(ttl);  // a single router needs a flow for each neighbour
    for (const int other : {ttl - 1, ttl + 1})
        if (other >= 1 && other <= last_ttl_) most = std::max(most, flows_needed(tally(other).width()));
    // Only flows that pass here get to the hops beyond the traced destination.
    for (int other = std::max(ttl, cfg_.last_ttl) + 1; other <= last_ttl_; ++other)
        most = std::max(most, flows_needed(tally(other).width()));
    if (hops_[static_cast<std::size_t>(ttl)].probes >= most * kProbesPerFlow) return std::nullopt;
    if (!t.nodes.empty()) {
        if (const auto flow = unlinked(ttl)) return flow;
        if (const auto flow = unconfirmed(ttl)) return flow;
    }
    if (lacking(ttl) || (t.pending == 0 && hungry(ttl + 1))) return pick_flow(ttl);
    return std::nullopt;
}

bool PathFinder::idle() const {
    return !sending_ && std::none_of(probes_.begin(), probes_.end(), [](const Probe& p) { return p.pending; });
}

// Recomputes what each hop needs after any change.
void PathFinder::refresh() {
    if (finished_) return;
    // Some path is longer than the traced one: its flows met a router where
    // the others met the target.
    while (cfg_.reached && last_ttl_ < cfg_.flow.max_hops) {
        const Hop& hop = hops_[static_cast<std::size_t>(last_ttl_)];
        bool longer = false;
        for (std::size_t f = 0; f < flow_count_; ++f)
            longer = longer || (hop.flows[f].state == State::Answered && valid(last_ttl_, f) && !hop.flows[f].end);
        if (!longer) break;
        ++last_ttl_;
    }
    bool satisfied = true;
    for (int ttl = 1; ttl <= last_ttl_; ++ttl) {
        auto& wanted = wanted_[static_cast<std::size_t>(ttl)];
        wanted = want(ttl);
        if (wanted) satisfied = false;
    }
    if (!idle()) return;
    if (satisfied) finished_ = true;
    else if (probes_.size() >= kMaxPathProbes) stop();  // the probe budget is used up
}

// When the wanted probe of this hop may go.
TimePoint PathFinder::sendable(int ttl) const {
    const auto at = static_cast<std::size_t>(ttl);
    const std::size_t flow = *wanted_[at];
    if (flow_probe_[flow]) return TimePoint::max();  // after its answer or timeout
    return std::max(hops_[at].next_due, flow_due_[flow]);
}

void PathFinder::release(std::size_t index, TimePoint at) {
    const std::size_t flow = probes_[index].flow;
    if (flow_probe_[flow] != index) return;
    flow_probe_[flow].reset();
    flow_due_[flow] = at;
}

std::optional<PathProbe> PathFinder::next_probe(TimePoint now) {
    if (finished_ || sending_ || now < next_send_) return std::nullopt;
    if (probes_.size() >= kMaxPathProbes) return std::nullopt;
    int best = 0;
    for (int ttl = 1; ttl <= last_ttl_; ++ttl) {
        const auto at = static_cast<std::size_t>(ttl);
        if (!wanted_[at] || sendable(ttl) > now) continue;
        if (best == 0 || hops_[at].next_due < hops_[static_cast<std::size_t>(best)].next_due) best = ttl;
    }
    if (best == 0) return std::nullopt;

    const std::size_t flow = *wanted_[static_cast<std::size_t>(best)];
    const std::size_t index = probes_.size();
    const auto key = static_cast<std::uint16_t>(cfg_.flow.key_base + kFirstKey + index);
    ProbeSpec spec;
    spec.protocol = cfg_.flow.protocol;
    spec.src = cfg_.flow.source;
    spec.dst = cfg_.flow.target;
    spec.ttl = static_cast<std::uint8_t>(best);
    spec.ip_id = key;
    spec.payload_key = key;
    // Flow 0 is the trace's own. The steps keep up to kMaxFlows values distinct.
    spec.flow_label = (cfg_.flow.flow_label + static_cast<std::uint32_t>(flow) * 0x1357U) & kMaxFlowLabel;
    spec.dont_fragment = cfg_.flow.dont_fragment;
    spec.sport = sport(flow);
    spec.dport = cfg_.flow.dport;
    spec.echo_id = cfg_.flow.ident;
    spec.echo_seq = key;
    spec.icmp_checksum = static_cast<std::uint16_t>(1U + (cfg_.flow.icmp_checksum - 1U + flow * 0x101U) % 0xFFFEU);
    spec.udp_checksum = key;
    spec.tcp_seq = tcp_seq(index);
    PathProbe out;
    out.index = index;
    out.flow = flow;
    out.ttl = best;
    if (!build_probe(spec, out.packet)) {
        stop();
        return std::nullopt;
    }
    Probe probe;
    probe.ttl = best;
    probe.flow = flow;
    probes_.push_back(probe);
    sending_ = true;
    return out;
}

void PathFinder::on_sent(std::size_t index, TimePoint now) {
    if (!sending_ || index + 1U != probes_.size()) return;
    sending_ = false;
    send_retries_ = 0;
    Probe& probe = probes_.back();
    probe.sent = true;
    probe.pending = true;
    probe.tx = now;
    Hop& hop = hops_[static_cast<std::size_t>(probe.ttl)];
    hop.next_due = now + cfg_.flow.probe_interval;
    ++hop.probes;
    Seen& seen = hop.flows[probe.flow];
    seen.state = State::Pending;
    ++seen.probes;
    next_send_ = now + pacing_;
    if (cfg_.flow.protocol == kProtoUdp) flow_probe_[probe.flow] = index;
    flow_used_[probe.flow] = true;
    refresh();
}

void PathFinder::on_send_failed(std::size_t index, TimePoint now, bool transient) {
    if (!sending_ || index + 1U != probes_.size()) return;
    sending_ = false;
    probes_.pop_back();  // never left the host: the key is free again
    if (!transient || ++send_retries_ > kMaxSendRetries) {
        stop();
        return;
    }
    next_send_ = now + kBackoff;
    refresh();  // an answer may have come since next_probe()
}

std::optional<std::size_t> PathFinder::match_key(std::uint16_t key) const {
    const std::size_t index = static_cast<std::uint16_t>(key - static_cast<std::uint16_t>(cfg_.flow.key_base + kFirstKey));
    if (index >= probes_.size() || !probes_[index].sent) return std::nullopt;
    return index;
}

std::optional<std::size_t> PathFinder::match_tcp(std::uint32_t seq) const {
    const std::size_t index = static_cast<std::uint32_t>(seq - tcp_seq(0));
    if (index >= probes_.size() || !probes_[index].sent) return std::nullopt;
    return index;
}

std::optional<std::size_t> PathFinder::match_quote(const QuotedProbe& q) const {
    const auto by_second = q.second_key ? match_key(*q.second_key) : std::nullopt;
    std::optional<std::size_t> index;
    if (cfg_.flow.protocol == kProtoTcp) {
        index = match_tcp(q.tcp_seq);
    } else {
        const auto by_transport = match_key(cfg_.flow.protocol == kProtoIcmp ? q.echo_seq : q.udp_checksum);
        // A NAT rewrites UDP checksums: the second key decides, as in the trace.
        // The ICMP sequence number stays as it is.
        const bool named = cfg_.flow.protocol == kProtoUdp && q.second_key && key_of_run(cfg_.flow, *q.second_key);
        const bool exact = cfg_.flow.protocol == kProtoIcmp && key_of_run(cfg_.flow, q.echo_seq);
        index = !exact && (named || !by_transport) ? by_second : by_transport;
    }
    if (!index) return std::nullopt;
    CoreConfig flow = cfg_.flow;
    flow.sport = sport(probes_[*index].flow);
    return quote_of_flow(flow, q) ? index : std::nullopt;
}

bool PathFinder::on_icmp(const IcmpMessage& m, TimePoint now) {
    if (m.meaning == IcmpClass::EchoReply) {
        if (cfg_.flow.protocol != kProtoIcmp || m.echo_id != cfg_.flow.ident || m.from != cfg_.flow.target) return false;
        const auto index = match_key(m.echo_seq);
        if (!index) return false;
        answer(*index, m.from, true, true, nullptr, nullptr, now);
        return true;
    }
    if ((m.meaning != IcmpClass::TimeExceeded && m.meaning != IcmpClass::Unreachable) || !m.has_quote) return false;
    const auto index = match_quote(m.quote);
    if (!index) return false;
    const bool end = m.meaning == IcmpClass::Unreachable;
    const bool reached = end && m.port_unreachable && cfg_.flow.protocol == kProtoUdp;
    answer(*index, m.from, end, reached, &m.extensions.mpls, &m.extensions.interfaces, now);
    return true;
}

bool PathFinder::on_tcp(const TcpSegment& s, TimePoint now) {
    if (cfg_.flow.protocol != kProtoTcp || s.from != cfg_.flow.target || s.sport != cfg_.flow.dport ||
        (s.flags & kTcpAck) == 0U || ((s.flags & kTcpSyn) != 0U) == ((s.flags & kTcpRst) != 0U))
        return false;
    const auto index = match_tcp(s.ack - 1U);
    if (!index || s.dport != sport(probes_[*index].flow)) return false;
    answer(*index, s.from, true, true, nullptr, nullptr, now);
    return true;
}

bool PathFinder::on_udp_reply(const Address& from, std::uint16_t from_port, std::uint16_t local_port, TimePoint now) {
    if (cfg_.flow.protocol != kProtoUdp || from != cfg_.flow.target || from_port != cfg_.flow.dport) return false;
    // The port names the flow but not the probe, so a UDP flow has one probe in
    // flight at most, and none for a while after data: it may come twice.
    std::size_t flow = 0;
    while (flow < flow_count_ && sport(flow) != local_port) ++flow;
    if (flow == flow_count_ || !flow_used_[flow]) return false;
    cfg_.udp_data = true;
    if (const auto index = flow_probe_[flow]) {
        answer(*index, from, true, true, nullptr, nullptr, now);
        flow_due_[flow] = now + cfg_.wait;
    }
    return true;
}

void PathFinder::answer(std::size_t index, const Address& from, bool end, bool reached, const std::vector<MplsEntry>* mpls,
                        const std::vector<InterfaceInfo>* interfaces, TimePoint now) {
    Probe& probe = probes_[index];
    probe.pending = false;
    release(index, now);
    if (finished_) return;
    Hop& hop = hops_[static_cast<std::size_t>(probe.ttl)];
    Seen& seen = hop.flows[probe.flow];
    if (seen.state == State::Answered) return;  // the first answer counts; a late one still does
    seen.state = State::Answered;
    seen.addr = from;
    seen.end = end;
    seen.reached = reached;
    seen.rtt_ms = std::chrono::duration<double, std::milli>(now - probe.tx).count();
    if (end) flow_end_[probe.flow] = std::min(flow_end_[probe.flow], probe.ttl);
    if (std::find(seen_.begin(), seen_.end(), from) == seen_.end()) {
        seen_.push_back(from);
        fresh_.push_back(from);
    }
    if (mpls != nullptr && !mpls->empty()) {
        auto& known = hop.extras[from.bytes()].mpls;
        if (std::none_of(known.begin(), known.end(), [&](const auto& stack) { return same_labels(stack, *mpls); }))
            known.push_back(*mpls);
    }
    if (interfaces != nullptr) {
        for (const InterfaceInfo& info : *interfaces) {
            auto& known = hop.extras[from.bytes()].interfaces;
            if (std::none_of(known.begin(), known.end(), [&](const auto& other) { return same_interface(other, info); }))
                known.push_back(info);
        }
    }
    refresh();
}

void PathFinder::on_timer(TimePoint now) {
    if (finished_) return;
    bool changed = false;
    for (std::size_t i = 0; i < probes_.size(); ++i) {
        Probe& probe = probes_[i];
        if (!probe.pending || now < probe.tx + cfg_.wait) continue;
        probe.pending = false;
        // Late data would be taken for the answer to the flow's next probe.
        release(i, cfg_.udp_data ? now + cfg_.wait : now);
        Seen& seen = hops_[static_cast<std::size_t>(probe.ttl)].flows[probe.flow];
        if (seen.state == State::Pending) seen.state = State::Silent;
        changed = true;
    }
    if (changed) refresh();
}

void PathFinder::stop() {
    if (finished_) return;
    finished_ = true;
    cut_short_ = true;
}

TimePoint PathFinder::next_wakeup(TimePoint now) const {
    if (finished_) return now;
    TimePoint wake = TimePoint::max();
    for (const Probe& probe : probes_)
        if (probe.pending) wake = std::min(wake, probe.tx + cfg_.wait);
    if (!sending_ && probes_.size() < kMaxPathProbes) {
        for (int ttl = 1; ttl <= last_ttl_; ++ttl) {
            const auto at = static_cast<std::size_t>(ttl);
            if (wanted_[at]) wake = std::min(wake, std::max(sendable(ttl), next_send_));
        }
    }
    return wake == TimePoint::max() ? now : std::max(wake, now);
}

std::vector<Address> PathFinder::take_new_addresses() { return std::exchange(fresh_, std::vector<Address>{}); }

PathsResult PathFinder::result() const {
    PathsResult out;
    out.measured = true;
    out.complete = finished_ && !cut_short_;
    std::set<std::size_t> used;
    for (const Probe& probe : probes_) {
        if (!probe.sent) continue;
        ++out.probes;
        used.insert(probe.flow);
    }
    out.flows = static_cast<int>(used.size());

    for (int ttl = 1; ttl <= last_ttl_; ++ttl) {
        const Hop& hop = hops_[static_cast<std::size_t>(ttl)];
        PathHop row;
        row.ttl = ttl;
        row.probes = hop.probes;
        row.complete = tally(ttl).answered >= needed(ttl);
        for (std::size_t f = 0; f < flow_count_; ++f) {
            const Seen& seen = hop.flows[f];
            if (seen.state != State::Answered || !valid(ttl, f) || !confirmed(ttl, f)) continue;
            ++row.flows;
            auto node = std::find_if(row.nodes.begin(), row.nodes.end(), [&](const PathNode& n) { return n.addr == seen.addr; });
            if (node == row.nodes.end()) {
                PathNode fresh;
                fresh.addr = seen.addr;
                fresh.min_ms = seen.rtt_ms;
                const auto extras = hop.extras.find(seen.addr.bytes());
                if (extras != hop.extras.end()) {
                    fresh.mpls = extras->second.mpls;
                    fresh.interfaces = extras->second.interfaces;
                }
                node = row.nodes.insert(row.nodes.end(), std::move(fresh));
            }
            ++node->flows;
            node->end = node->end || seen.end;
            node->reached = node->reached || seen.reached;
            node->min_ms = std::min(node->min_ms, seen.rtt_ms);
            if (seen.end || ttl == last_ttl_) continue;
            const Seen& after = hops_[static_cast<std::size_t>(ttl) + 1U].flows[f];
            if (after.state == State::Answered && valid(ttl + 1, f) &&
                std::find(node->next.begin(), node->next.end(), after.addr) == node->next.end())
                node->next.push_back(after.addr);
        }
        std::stable_sort(row.nodes.begin(), row.nodes.end(), [](const PathNode& a, const PathNode& b) { return a.flows > b.flows; });
        if (!row.nodes.empty() && !row.complete) out.complete = false;
        out.hops.push_back(std::move(row));
    }
    if (std::all_of(out.hops.begin(), out.hops.end(), [](const PathHop& h) { return h.nodes.empty(); })) out.complete = false;
    // A longer path was expected but nobody was met there.
    while (!out.hops.empty() && out.hops.back().ttl > cfg_.last_ttl && out.hops.back().nodes.empty()) out.hops.pop_back();

    // A hop with a single address that every flow got an answer from lies on
    // the route of the flows not sent there as well.
    const auto on_every_path = [&](const PathHop& hop) {
        if (hop.nodes.size() != 1U || !hop.complete) return false;
        for (std::size_t f = 0; f < flow_count_; ++f)
            if (valid(hop.ttl, f) && hops_[static_cast<std::size_t>(hop.ttl)].flows[f].state == State::Silent) return false;
        return true;
    };
    std::set<std::vector<Address::Bytes>> routes;
    for (const std::size_t f : used) {
        std::vector<Address::Bytes> route;
        bool known = true;
        bool met = false;
        for (const PathHop& row : out.hops) {
            if (!valid(row.ttl, f)) break;
            const Seen& seen = hops_[static_cast<std::size_t>(row.ttl)].flows[f];
            if (seen.state == State::Answered && !confirmed(row.ttl, f)) known = false;
            else if (seen.state == State::Answered) {
                route.push_back(seen.addr.bytes());
                met = true;
            }
            else if (on_every_path(row)) route.push_back(row.nodes.front().addr.bytes());
            else if (row.nodes.empty()) route.push_back(Address::Bytes{});
            else known = false;
        }
        if (known && met) routes.insert(std::move(route));
    }
    // Flows that miss an answer at some hop are not counted above, but one flow
    // meets one address per hop: there are at least as many routes as addresses.
    std::size_t least = routes.size();
    for (const PathHop& row : out.hops) least = std::max(least, row.nodes.size());
    out.routes = static_cast<int>(least);
    return out;
}

}  // namespace trace

#include "../include/trace_monitor.hpp"

#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <string>
#include <utility>

namespace trace {
namespace {

// Upper half of the trace's own key range: a trace never gets that far, and
// its late replies cannot hit a probe of this phase.
constexpr std::size_t kFirstKey = kMaxProbeRecords - TraceMonitor::kSlots;
constexpr std::uint32_t kMonitorSeqOffset = 0x80000000U;

}  // namespace

void RttStats::add(double rtt_ms) {
    ++count_;
    if (count_ == 1U) {
        min_ = max_ = rtt_ms;
    } else {
        min_ = std::min(min_, rtt_ms);
        max_ = std::max(max_, rtt_ms);
        jitter_sum_ += std::abs(rtt_ms - last_);
    }
    const double delta = rtt_ms - mean_;
    mean_ += delta / static_cast<double>(count_);
    m2_ += delta * (rtt_ms - mean_);
    last_ = rtt_ms;
}

double RttStats::stddev_ms() const { return count_ > 1U ? std::sqrt(m2_ / static_cast<double>(count_)) : 0.0; }

double RttStats::jitter_ms() const { return count_ > 1U ? jitter_sum_ / static_cast<double>(count_ - 1U) : 0.0; }

TraceMonitor::TraceMonitor(const MonitorConfig& config)
    : cfg_(config), last_ttl_(config.last_ttl), follow_(config.reached), next_cycle_(config.start), next_send_(config.start) {
    std::string why;
    if (!valid_config(cfg_.flow, &why)) throw std::invalid_argument("invalid monitor config: " + why);
    if (cfg_.last_ttl < 1 || cfg_.last_ttl > cfg_.flow.max_hops) throw std::invalid_argument("invalid monitor config");
    slots_.resize(kSlots);
    hops_.resize(static_cast<std::size_t>(cfg_.flow.max_hops) + 1U);
    for (std::size_t ttl = 0; ttl < hops_.size(); ++ttl) hops_[ttl].ttl = static_cast<int>(ttl);
    next_ttl_ = last_ttl_ + 1;  // no cycle is running
    data_rtt_ms_ = cfg_.target_rtt_ms;
    pacing_ = std::chrono::nanoseconds(std::max<std::int64_t>(1, static_cast<std::int64_t>(1e9 / cfg_.flow.rate)));
}

std::uint16_t TraceMonitor::key(std::size_t slot) const {
    return static_cast<std::uint16_t>(cfg_.flow.key_base + kFirstKey + slot);
}

std::uint32_t TraceMonitor::tcp_seq(std::uint64_t serial) const {
    return cfg_.flow.tcp_base + kMonitorSeqOffset + static_cast<std::uint32_t>(serial & 0xFFFFFFFFU);  // wraps by design
}

std::optional<OutgoingProbe> TraceMonitor::next_probe(TimePoint now) {
    if (finished_ || sending_ || now < next_send_) return std::nullopt;
    const std::size_t slot = static_cast<std::size_t>(serial_ % kSlots);
    if (slots_[slot].pending) return std::nullopt;  // more in flight than there are keys
    if (next_ttl_ > last_ttl_) {
        if ((cfg_.cycles != 0U && cycle_ >= cfg_.cycles) || now < next_cycle_) return std::nullopt;
        ++cycle_;
        next_ttl_ = 1;
        // Keeps the rhythm; after a stall (suspend) starts over instead of catching up.
        next_cycle_ += cfg_.flow.probe_interval;
        if (next_cycle_ < now) next_cycle_ = now + cfg_.flow.probe_interval;
    }

    ProbeSpec spec;
    spec.protocol = cfg_.flow.protocol;
    spec.src = cfg_.flow.source;
    spec.dst = cfg_.flow.target;
    spec.ttl = static_cast<std::uint8_t>(next_ttl_);
    spec.ip_id = key(slot);
    spec.payload_key = key(slot);
    spec.flow_label = cfg_.flow.flow_label;
    spec.dont_fragment = cfg_.flow.dont_fragment;
    spec.sport = cfg_.flow.sport;
    spec.dport = cfg_.flow.dport;
    spec.echo_id = cfg_.flow.ident;
    spec.echo_seq = key(slot);
    spec.icmp_checksum = cfg_.flow.icmp_checksum;
    spec.udp_checksum = key(slot);
    spec.tcp_seq = tcp_seq(serial_);
    OutgoingProbe out;
    out.index = slot;
    out.ttl = next_ttl_;
    if (!build_probe(spec, out.packet)) {
        finished_ = failed_ = true;
        return std::nullopt;
    }
    slots_[slot].serial = serial_;
    slots_[slot].ttl = next_ttl_;
    sending_ = true;
    return out;
}

void TraceMonitor::on_sent(std::size_t index, TimePoint now) {
    if (!sending_ || index != static_cast<std::size_t>(serial_ % kSlots)) return;
    sending_ = false;
    send_retries_ = 0;
    drop_settled();
    slots_[index].pending = true;
    slots_[index].tx = now;
    order_.push_back(index);
    ++serial_;
    ++next_ttl_;
    next_send_ = now + pacing_;
}

void TraceMonitor::on_send_failed(std::size_t index, TimePoint now, bool transient) {
    if (!sending_ || index != static_cast<std::size_t>(serial_ % kSlots)) return;
    sending_ = false;
    if (!transient || ++send_retries_ > kMaxSendRetries) {
        finished_ = failed_ = true;
        return;
    }
    next_send_ = now + kBackoff;
}

std::optional<std::size_t> TraceMonitor::match_key(std::uint16_t value) const {
    const std::size_t slot = static_cast<std::uint16_t>(value - key(0));
    if (slot >= kSlots || slot >= serial_) return std::nullopt;  // never used
    return slot;
}

std::optional<std::size_t> TraceMonitor::match_tcp(std::uint32_t seq) const {
    const std::size_t slot = static_cast<std::uint32_t>(seq - tcp_seq(0)) % kSlots;
    if (slot >= serial_ || tcp_seq(slots_[slot].serial) != seq) return std::nullopt;
    if (sending_ && slots_[slot].serial == serial_) return std::nullopt;
    return slot;
}

std::optional<std::size_t> TraceMonitor::match_quote(const QuotedProbe& q) const {
    if (!quote_of_flow(cfg_.flow, q)) return std::nullopt;
    if (cfg_.flow.protocol == kProtoTcp) return match_tcp(q.tcp_seq);
    const auto by_second = q.second_key ? match_key(*q.second_key) : std::nullopt;
    const auto by_transport = match_key(cfg_.flow.protocol == kProtoIcmp ? q.echo_seq : q.udp_checksum);
    // A NAT rewrites UDP checksums: the second key decides, as in the trace.
    if (cfg_.flow.protocol == kProtoUdp && q.second_key && key_of_run(cfg_.flow, *q.second_key)) return by_second;
    return by_transport ? by_transport : by_second;
}

bool TraceMonitor::on_icmp(const IcmpMessage& m, TimePoint now) {
    if (m.meaning == IcmpClass::EchoReply) {
        if (cfg_.flow.protocol != kProtoIcmp || m.echo_id != cfg_.flow.ident || m.from != cfg_.flow.target) return false;
        const auto slot = match_key(m.echo_seq);
        if (!slot) return false;
        answer(*slot, m.from, ReplyKind::EchoReply, m.type, m.code, now);
        return true;
    }
    if ((m.meaning != IcmpClass::TimeExceeded && m.meaning != IcmpClass::Unreachable) || !m.has_quote) return false;
    const auto slot = match_quote(m.quote);
    if (!slot) return false;
    ReplyKind kind = ReplyKind::TimeExceeded;
    if (m.meaning == IcmpClass::Unreachable)
        kind = m.port_unreachable && cfg_.flow.protocol == kProtoUdp ? ReplyKind::PortUnreachable : ReplyKind::Unreachable;
    answer(*slot, m.from, kind, m.type, m.code, now);
    return true;
}

bool TraceMonitor::on_tcp(const TcpSegment& s, TimePoint now) {
    if (cfg_.flow.protocol != kProtoTcp || s.from != cfg_.flow.target || s.sport != cfg_.flow.dport ||
        s.dport != cfg_.flow.sport || (s.flags & kTcpAck) == 0U)
        return false;
    const bool syn = (s.flags & kTcpSyn) != 0U;
    if (syn == ((s.flags & kTcpRst) != 0U)) return false;
    const auto slot = match_tcp(s.ack - 1U);
    if (!slot) return false;
    answer(*slot, s.from, syn ? ReplyKind::TcpSynAck : ReplyKind::TcpRst, -1, -1, now);
    return true;
}

bool TraceMonitor::on_udp_reply(const Address& from, std::uint16_t from_port, TimePoint now) {
    if (cfg_.flow.protocol != kProtoUdp || from != cfg_.flow.target || from_port != cfg_.flow.dport) return false;
    if (serial_ == 0U) return false;  // for the phase before
    // Data names no probe, so it counts for the target's known hop only: taken
    // for a silent router's probe it would cut the path short. It may come
    // twice, but answers to different probes are about a cycle apart. It comes
    // in order: only probes after the last answered one, and of those the one
    // that fits the usual round trip.
    std::optional<std::size_t> best;
    double best_off = 0;
    for (const std::size_t index : order_) {
        const Slot& slot = slots_[index];
        if (!slot.pending || slot.ttl != last_ttl_ || slot.serial < data_from_) continue;
        if (now < data_due_ && slot.tx < data_at_) continue;  // more likely the latest data again
        const double off = std::abs(std::chrono::duration<double, std::milli>(now - slot.tx).count() - data_rtt_ms_);
        if (best && off >= best_off) continue;
        best = index;
        best_off = off;
    }
    if (best) {
        data_from_ = slots_[*best].serial + 1U;
        data_at_ = now;
        data_due_ = now + cfg_.flow.probe_interval / 4;
        data_rtt_ms_ = std::chrono::duration<double, std::milli>(now - slots_[*best].tx).count();
        answer(*best, from, ReplyKind::UdpReply, -1, -1, now);
    }
    return true;
}

void TraceMonitor::answer(std::size_t index, const Address& from, ReplyKind kind, int type, int code, TimePoint now) {
    Slot& slot = slots_[index];
    if (finished_ || !slot.pending) return;  // a duplicate, or later than the timeout: already counted as lost
    slot.pending = false;
    MonitorHop& s = hops_[static_cast<std::size_t>(slot.ttl)];
    const double rtt = std::max(0.0, std::chrono::duration<double, std::milli>(now - slot.tx).count());
    ++s.sent;
    ++s.received;
    s.rtt.add(rtt);
    s.kind = kind;
    s.icmp_type = type;
    s.icmp_code = code;

    if (!s.current.empty() && s.current != from) {
        ++change_count_;
        if (changes_.size() < kMaxChanges) changes_.push_back(MonitorChange{cycle_, slot.ttl, s.current, from});
    }
    s.current = from;
    auto known = std::find_if(s.addresses.begin(), s.addresses.end(), [&](const MonitorAddress& a) { return a.addr == from; });
    if (known == s.addresses.end() && s.addresses.size() < kMaxAddresses) {
        MonitorAddress added;
        added.addr = from;
        known = s.addresses.insert(s.addresses.end(), added);
        if (std::find(seen_.begin(), seen_.end(), from) == seen_.end()) {
            seen_.push_back(from);
            fresh_.push_back(from);
        }
    }
    if (known != s.addresses.end()) {
        ++known->replies;
        known->rtt.add(rtt);
        known->kind = kind;
        known->icmp_type = type;
        known->icmp_code = code;
    }
    const bool target = kind != ReplyKind::TimeExceeded && kind != ReplyKind::Unreachable;
    s.reached = target;
    follow_path(slot.ttl, target);
}

// Latched: a path that gets longer later does not make the results void.
void TraceMonitor::check_measured() {
    if (measured_) return;
    measured_ = std::all_of(hops_.begin() + 1, hops_.begin() + 1 + last_ttl_, [](const MonitorHop& hop) { return hop.sent > 0U; });
}

bool TraceMonitor::reached() const {
    const MonitorHop& last = hops_[static_cast<std::size_t>(last_ttl_)];
    return last.sent == 0U ? follow_ : last.reached;
}

// Drops the oldest probes that are answered, before a slot is used again.
void TraceMonitor::drop_settled() {
    while (!order_.empty() && !slots_[order_.front()].pending) order_.pop_front();
}

void TraceMonitor::follow_path(int ttl, bool target) {
    if (target) {
        if (ttl > last_ttl_) return;  // sent before the path became shorter
        last_ttl_ = ttl;
        follow_ = true;
    } else if (follow_ && ttl == last_ttl_ && hops_[static_cast<std::size_t>(ttl)].kind == ReplyKind::TimeExceeded &&
               last_ttl_ < cfg_.flow.max_hops) {
        ++last_ttl_;  // a router where the target used to be
        hops_[static_cast<std::size_t>(last_ttl_)].reached = false;  // from an earlier time
    }
}

void TraceMonitor::on_timer(TimePoint now) {
    if (finished_) return;
    while (!order_.empty()) {
        Slot& slot = slots_[order_.front()];
        if (slot.pending) {
            if (now < slot.tx + cfg_.flow.timeout) break;
            slot.pending = false;
            ++hops_[static_cast<std::size_t>(slot.ttl)].sent;
        }
        order_.pop_front();
    }
    check_measured();
    if (order_.empty() && !sending_ && cfg_.cycles != 0U && cycle_ >= cfg_.cycles && next_ttl_ > last_ttl_) finished_ = true;
}

TimePoint TraceMonitor::next_wakeup(TimePoint now) const {
    if (finished_) return now;
    TimePoint wake = TimePoint::max();
    if (!order_.empty()) {
        const Slot& oldest = slots_[order_.front()];
        wake = oldest.pending ? oldest.tx + cfg_.flow.timeout : now;
    }
    const bool blocked = slots_[static_cast<std::size_t>(serial_ % kSlots)].pending;
    if (!sending_ && !blocked) {
        if (next_ttl_ <= last_ttl_) wake = std::min(wake, next_send_);
        else if (cfg_.cycles == 0U || cycle_ < cfg_.cycles) wake = std::min(wake, std::max(next_cycle_, next_send_));
    }
    return wake == TimePoint::max() ? now : std::max(now, wake);
}

void TraceMonitor::reset_stats() {
    for (MonitorHop& hop : hops_) {
        if (hop.sent > 0U) reset_ttl_ = std::max(reset_ttl_, hop.ttl);
        hop.sent = 0;
        hop.received = 0;
        hop.rtt = RttStats{};
        for (MonitorAddress& address : hop.addresses) {
            address.replies = 0;
            address.rtt = RttStats{};
        }
    }
}

std::vector<MonitorHop> TraceMonitor::hops() const {
    std::vector<MonitorHop> out;
    for (const MonitorHop& hop : hops_) {
        if (hop.ttl == 0 || (hop.sent == 0U && hop.ttl > reset_ttl_)) continue;
        MonitorHop s = hop;
        s.active = s.ttl <= last_ttl_;
        std::stable_sort(s.addresses.begin(), s.addresses.end(),
                         [](const MonitorAddress& a, const MonitorAddress& b) { return a.replies > b.replies; });
        out.push_back(std::move(s));
    }
    return out;
}

std::vector<Address> TraceMonitor::take_new_addresses() { return std::exchange(fresh_, std::vector<Address>{}); }

}  // namespace trace

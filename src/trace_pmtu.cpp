#include "../include/trace_pmtu.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>
#include <string>
#include <utility>

namespace trace {
namespace {

// Sizes worth testing when routers do not tell the MTU: link and tunnel MTUs
// seen in practice (RFC 1191 plateaus, PPPoE, GRE, IPsec, WireGuard, 6in4).
constexpr std::array<std::uint32_t, 30> kCommonMtus{
    {65535, 32000, 17914, 9216, 9000, 8166, 4352, 2002, 1500, 1492, 1480, 1476, 1472, 1460, 1450,
     1440,  1420,  1412,  1400, 1392, 1380, 1372, 1360, 1340, 1320, 1300, 1280, 1200, 1006, 576}};

constexpr std::uint32_t kTcpKeyStep = 0x10000U;  // above any payload length

}  // namespace

const char* path_mtu_status_name(PathMtuStatus status) {
    switch (status) {
        case PathMtuStatus::Skipped: return "skipped";
        case PathMtuStatus::Ok: return "ok";
        case PathMtuStatus::BlackHole: return "black_hole";
        case PathMtuStatus::Unknown: return "unknown";
        case PathMtuStatus::Incomplete: return "incomplete";
    }
    return "unknown";
}

PathMtu::PathMtu(const PathMtuConfig& config) : cfg_(config), not_before_(config.start) {
    std::string why;
    if (!valid_config(cfg_.flow, &why)) throw std::invalid_argument("invalid path MTU config: " + why);
    if (cfg_.ttl < 1 || cfg_.ttl > 255 || cfg_.wait.count() < 1 || cfg_.spacing.count() < 0)
        throw std::invalid_argument("invalid path MTU config");
    const bool v6 = cfg_.flow.target.is_v6();
    base_size_ = static_cast<std::uint32_t>(probe_length(cfg_.flow.target.family(), cfg_.flow.protocol));
    floor_ = v6 ? 1280U : 68U;
    cfg_.first_size = std::min(cfg_.first_size, std::uint32_t{65535});
    result_.interface_mtu = cfg_.first_size;
    result_.ttl = cfg_.ttl;
    result_.status = PathMtuStatus::Unknown;
    size_ = cfg_.first_size;
    if (size_ < floor_) finished_ = true;  // no usable interface MTU
}

std::optional<SizedProbe> PathMtu::next_probe(TimePoint now) {
    if (finished_ || sending_ || outstanding_ || now < not_before_) return std::nullopt;
    if (static_cast<int>(probes_.size()) >= kMaxProbes) {
        finish(false);
        return std::nullopt;
    }
    const std::size_t index = probes_.size();
    Probe probe;
    probe.size = size_;
    probe.key = static_cast<std::uint16_t>(cfg_.flow.key_base + kMaxProbeRecords + index);
    probe.tcp_seq = cfg_.flow.tcp_base + static_cast<std::uint32_t>(index + 1U) * kTcpKeyStep;
    probe.tcp_payload = size_ - base_size_;

    ProbeSpec spec;
    spec.protocol = cfg_.flow.protocol;
    spec.src = cfg_.flow.source;
    spec.dst = cfg_.flow.target;
    spec.ttl = static_cast<std::uint8_t>(cfg_.ttl);
    spec.ip_id = probe.key;
    spec.payload_key = probe.key;
    spec.flow_label = cfg_.flow.flow_label;
    spec.dont_fragment = true;
    spec.sport = cfg_.flow.sport;
    spec.dport = cfg_.flow.dport;
    spec.echo_id = cfg_.flow.ident;
    spec.echo_seq = probe.key;
    spec.icmp_checksum = cfg_.flow.icmp_checksum;
    spec.udp_checksum = probe.key;
    spec.tcp_seq = probe.tcp_seq;
    SizedProbe out;
    out.index = index;
    if (!build_sized_probe(spec, size_, out.packet)) {
        finish(false);
        return std::nullopt;
    }
    probes_.push_back(probe);
    sending_ = true;
    return out;
}

void PathMtu::on_sent(std::size_t index, TimePoint now) {
    if (!sending_ || index + 1U != probes_.size()) return;
    sending_ = false;
    outstanding_ = true;
    send_retries_ = 0;
    ++tries_;
    ++result_.probes;
    deadline_ = now + cfg_.wait;
    not_before_ = now + cfg_.spacing;
}

void PathMtu::on_send_too_big(std::size_t index, TimePoint now) {
    if (!sending_ || index + 1U != probes_.size()) return;
    sending_ = false;
    const std::uint32_t size = probes_.back().size;
    probes_.pop_back();  // never left the host: the key is free again
    if (too_big_size_ == 0U || size < too_big_size_) too_big_size_ = size;
    choose(now);
}

void PathMtu::on_send_failed(std::size_t index, TimePoint now, bool transient) {
    if (!sending_ || index + 1U != probes_.size()) return;
    sending_ = false;
    probes_.pop_back();  // never left the host: the key is free again
    if (!transient || ++send_retries_ > kMaxSendRetries) {
        finish(false);
        return;
    }
    not_before_ = now + kBackoff;
}

std::optional<std::size_t> PathMtu::match_key(std::uint16_t key) const {
    const auto first = static_cast<std::uint16_t>(cfg_.flow.key_base + kMaxProbeRecords);
    const std::size_t index = static_cast<std::uint16_t>(key - first);
    if (index >= probes_.size() || (sending_ && index + 1U == probes_.size())) return std::nullopt;
    return index;
}

std::optional<std::size_t> PathMtu::match_quote(const QuotedProbe& q) const {
    if (!quote_of_flow(cfg_.flow, q)) return std::nullopt;
    const auto by_second = q.second_key ? match_key(*q.second_key) : std::nullopt;
    if (cfg_.flow.protocol == kProtoTcp) {
        const std::uint32_t offset = q.tcp_seq - cfg_.flow.tcp_base;  // wraps by design
        if (offset < kTcpKeyStep || offset % kTcpKeyStep != 0U) return std::nullopt;
        const std::size_t index = offset / kTcpKeyStep - 1U;
        if (index >= probes_.size() || (sending_ && index + 1U == probes_.size())) return std::nullopt;
        return index;
    }
    const auto by_transport = match_key(cfg_.flow.protocol == kProtoIcmp ? q.echo_seq : q.udp_checksum);
    // A NAT rewrites UDP checksums: the second key decides, as in the trace.
    if (cfg_.flow.protocol == kProtoUdp && q.second_key && key_of_run(cfg_.flow, *q.second_key)) return by_second;
    return by_transport ? by_transport : by_second;
}

bool PathMtu::from_measured_hop(const Address& from) const {
    return std::find(cfg_.responders.begin(), cfg_.responders.end(), from) != cfg_.responders.end();
}

bool PathMtu::on_icmp(const IcmpMessage& m, TimePoint now) {
    std::optional<std::size_t> index;
    if (m.meaning == IcmpClass::EchoReply) {
        if (cfg_.flow.protocol != kProtoIcmp || m.echo_id != cfg_.flow.ident || m.from != cfg_.flow.target)
            return false;
        index = match_key(m.echo_seq);
        if (!index) return false;
        answered(probes_[*index].size, now);
        return true;
    }
    if (m.meaning == IcmpClass::Other || !m.has_quote) return false;
    index = match_quote(m.quote);
    if (!index) return false;
    const std::uint32_t size = probes_[*index].size;
    if (m.too_big) {
        too_big(size, m.next_hop_mtu, m.from, now);
    } else if (m.meaning == IcmpClass::TimeExceeded || from_measured_hop(m.from)) {
        answered(size, now);
    }
    // Otherwise a router or firewall before that hop rejected this probe: it did
    // not cross the links after it.
    return true;
}

bool PathMtu::on_tcp(const TcpSegment& s, TimePoint now) {
    if (cfg_.flow.protocol != kProtoTcp || s.from != cfg_.flow.target || s.sport != cfg_.flow.dport ||
        s.dport != cfg_.flow.sport || (s.flags & kTcpAck) == 0U)
        return false;
    const bool syn = (s.flags & kTcpSyn) != 0U;
    const bool rst = (s.flags & kTcpRst) != 0U;
    if (syn == rst) return false;
    for (std::size_t i = 0; i < probes_.size(); ++i) {
        if (sending_ && i + 1U == probes_.size()) break;
        // A closed port acknowledges the SYN's payload, a listener usually does not.
        const std::uint32_t acknowledged = s.ack - 1U - probes_[i].tcp_seq;  // wraps by design
        if (acknowledged != 0U && acknowledged != probes_[i].tcp_payload) continue;
        answered(probes_[i].size, now);
        return true;
    }
    return false;
}

bool PathMtu::on_udp_reply(const Address& from, std::uint16_t from_port, TimePoint now) {
    // The answer names no probe. The caller starts this phase only after the
    // trace's own answers are in, so it belongs to the one in flight, if any.
    // Without the target at the measured hop it is a late answer to the trace.
    if (cfg_.flow.protocol != kProtoUdp || from != cfg_.flow.target || from_port != cfg_.flow.dport) return false;
    if (probes_.empty() || !from_measured_hop(from)) return false;
    if (!outstanding_) return true;
    // It may come twice, and the earlier tries may be answered yet: none of that
    // may count for the next, larger size.
    const TimePoint quiet = now + cfg_.wait * std::max(1, tries_);
    answered(probes_.back().size, now);
    not_before_ = std::max(not_before_, quiet);
    return true;
}

void PathMtu::answered(std::uint32_t size, TimePoint now) {
    if (finished_ || size <= lowest_ok_) return;  // a repeated answer is no news
    lowest_ok_ = size;
    if (told_mtu_ < lowest_ok_) told_mtu_ = 0;  // disproved
    if (size_ > lowest_ok_) return;  // a late answer: keep testing the current size
    choose(now);
}

void PathMtu::too_big(std::uint32_t size, std::uint32_t mtu, const Address& from, TimePoint now) {
    if (finished_) return;
    // A value below the protocol's minimum, or not smaller than the datagram it
    // refuses, cannot be true; 0 is an RFC 792 router that does not know RFC 1191.
    if (mtu != 0U && mtu < floor_) return;
    const std::uint32_t told = mtu < size ? mtu : 0U;
    // That size, or one above the named MTU, got through: the message is stale,
    // forged or about another path.
    if (size <= lowest_ok_ || (told != 0U && told < lowest_ok_)) return;
    const bool known = std::any_of(result_.limits.begin(), result_.limits.end(), [&](const MtuLimit& limit) {
        return limit.from == from && limit.mtu == told;
    });
    if (!known) result_.limits.push_back(MtuLimit{from, told});
    if (too_big_size_ == 0U || size < too_big_size_) too_big_size_ = size;
    if (told != 0U && (told_mtu_ == 0U || told < told_mtu_)) told_mtu_ = told;
    if (size_ < size && (told == 0U || size_ <= told)) return;  // already testing a smaller size
    choose(now);
}

void PathMtu::silent(std::uint32_t size, TimePoint now) {
    silent_sizes_.push_back(size);
    choose(now);
}

std::uint32_t PathMtu::upper() const {
    std::uint32_t value = too_big_size_ > lowest_ok_ ? too_big_size_ : 0U;
    for (const std::uint32_t size : silent_sizes_)
        if (size > lowest_ok_ && (value == 0U || size < value)) value = size;
    return value;
}

bool PathMtu::upper_is_silent() const {
    const std::uint32_t value = upper();
    return value != 0U && value != too_big_size_;
}

// Picks the next size, or ends the phase.
void PathMtu::choose(TimePoint now) {
    outstanding_ = false;
    tries_ = 0;
    not_before_ = std::max(not_before_, now);
    const std::uint32_t high = upper();
    if (high == 0U || high == base_size_) return finish(true);  // everything passed, or nothing does
    if (told_mtu_ == lowest_ok_ && lowest_ok_ != 0U) return finish(true);
    if (told_mtu_ > lowest_ok_ && told_mtu_ < high) {
        size_ = told_mtu_;
        return;
    }
    if (lowest_ok_ == 0U && upper_is_silent()) {
        size_ = base_size_;  // does this hop answer at all?
        return;
    }
    // Common sizes strictly between the bounds, largest first.
    std::vector<std::uint32_t> candidates;
    for (const std::uint32_t mtu : kCommonMtus)
        if (mtu > std::max(lowest_ok_, base_size_) && mtu < high && mtu >= floor_) candidates.push_back(mtu);
    if (candidates.empty()) {
        if (lowest_ok_ != 0U) return conclude();
        size_ = base_size_;
        return;
    }
    // Refused with an error but without a value: walk down the plateaus as RFC
    // 1191 does, every step is answered quickly. After silence every failure
    // costs full timeouts: halve the list.
    size_ = upper_is_silent() ? candidates[candidates.size() / 2U] : candidates.front();
}

// Lost answers look like a black hole: before saying so, give the smallest
// silent size a second round, now that others are known to be answered.
void PathMtu::conclude() {
    const std::uint32_t high = upper();
    if (!upper_is_silent() || lowest_ok_ == base_size_ || confirmed_ == high) return finish(true);
    confirmed_ = high;
    size_ = high;
}

void PathMtu::on_timer(TimePoint now) {
    if (finished_ || !outstanding_ || now < deadline_) return;
    outstanding_ = false;
    if (tries_ < kTries) return;  // the same size again
    silent(size_, now);
}

void PathMtu::finish(bool completed) {
    if (finished_) return;
    finished_ = true;
    outstanding_ = false;
    sending_ = false;
    result_.failed = upper();
    if (lowest_ok_ == cfg_.first_size) result_.status = PathMtuStatus::Ok;
    else if (!completed) result_.status = PathMtuStatus::Incomplete;
    // Only the trace's own probe size got through: no real link is that small,
    // so something drops large probes as such (a SYN with data, a big ping).
    else if (lowest_ok_ == 0U || lowest_ok_ == base_size_) result_.status = PathMtuStatus::Unknown;
    else if (upper_is_silent() && told_mtu_ != lowest_ok_) result_.status = PathMtuStatus::BlackHole;
    else result_.status = PathMtuStatus::Ok;
    const bool known = result_.status == PathMtuStatus::Ok || result_.status == PathMtuStatus::BlackHole;
    result_.mtu = known ? lowest_ok_ : 0U;
    // A larger datagram got through after all: that router was wrong or left the path.
    auto& limits = result_.limits;
    limits.erase(std::remove_if(limits.begin(), limits.end(),
                                [this](const MtuLimit& l) { return l.mtu != 0U && l.mtu < lowest_ok_; }),
                 limits.end());
    if (lowest_ok_ == cfg_.first_size) limits.clear();
}

void PathMtu::stop() { finish(false); }

TimePoint PathMtu::next_wakeup(TimePoint now) const {
    if (finished_) return now;
    if (outstanding_) return deadline_;
    return std::max(now, not_before_);
}

}  // namespace trace

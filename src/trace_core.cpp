#include "../include/trace_core.hpp"

#include <algorithm>
#include <cmath>
#include <stdexcept>

namespace trace {

const char* stop_reason_name(StopReason reason) {
    switch (reason) {
        case StopReason::None: return "none";
        case StopReason::Destination: return "destination";
        case StopReason::Unreachable: return "unreachable";
        case StopReason::GapLimit: return "gap_limit";
        case StopReason::MaxHops: return "max_hops";
        case StopReason::Cancelled: return "cancelled";
        case StopReason::Error: return "error";
    }
    return "none";
}

const char* reply_kind_name(ReplyKind kind) {
    switch (kind) {
        case ReplyKind::None: return "none";
        case ReplyKind::TimeExceeded: return "time-exceeded";
        case ReplyKind::EchoReply: return "echo-reply";
        case ReplyKind::PortUnreachable: return "port-unreachable";
        case ReplyKind::Unreachable: return "unreachable";
        case ReplyKind::TcpSynAck: return "tcp-syn-ack";
        case ReplyKind::TcpRst: return "tcp-rst";
        case ReplyKind::UdpReply: return "udp-reply";
    }
    return "none";
}

std::string unreachable_annotation(Family family, std::uint8_t code) {
    if (family == Family::V6) {
        switch (code) {  // RFC 4443 section 3.1; 5 and 6 are subsets of 1
            case 0: return "!N";
            case 1: case 5: case 6: return "!X";
            case 2: return "!S";
            case 3: return "!H";
            default: return "!" + std::to_string(static_cast<unsigned>(code));
        }
    }
    switch (code) {
        case 0: case 6: case 8: case 11: return "!N";
        case 1: case 7: case 12: return "!H";
        case 9: case 10: case 13: return "!X";
        case 2: return "!P";
        case 4: return "!F";
        case 5: return "!S";
        case 14: return "!V";
        case 15: return "!C";
        default: return "!" + std::to_string(static_cast<unsigned>(code));
    }
}

std::string loss_label(double pct) {
    // Clamp before rounding: lround is unspecified for NaN and out-of-range values.
    if (!(pct > 0.0)) return "0%";
    if (pct >= 100.0) return "100%";
    return std::to_string(std::lround(pct)) + "%";
}

bool valid_config(const CoreConfig& c, std::string* why) {
    auto bad = [why](const char* text) {
        if (why) *why = text;
        return false;
    };
    if (c.protocol != kProtoIcmp && c.protocol != kProtoUdp && c.protocol != kProtoTcp)
        return bad("unknown protocol");
    if (c.max_hops < 1 || c.max_hops > 255) return bad("max_hops must be 1..255");
    if (c.probes < 1 || c.probes > 10) return bad("probes must be 1..10");
    if (c.window < 1 || c.window > 32) return bad("window must be 1..32");
    if (c.probe_interval.count() < 0 || c.probe_interval.count() > 60000)
        return bad("probe interval must be 0..60000 ms");
    if (!(c.rate >= kMinRate) || !std::isfinite(c.rate) || c.rate > kMaxRate)
        return bad("rate must be 0.01 <= rate <= 1000");
    if (c.timeout.count() < 1 || c.timeout.count() > 600000) return bad("timeout must be 1..600000 ms");
    if (c.gap_limit < 1 || c.gap_limit > 255) return bad("gap limit must be 1..255");
    if (c.here_factor < 1 || c.near_factor < 1 || c.min_wait.count() < 1) return bad("bad adaptive wait");
    if (c.key_base < 1U || static_cast<std::size_t>(c.key_base) + (kRunKeys - 1U) > 0xFFFEU)
        return bad("key base out of range");
    if (c.icmp_checksum == 0U || c.icmp_checksum == 0xFFFFU) return bad("bad ICMP checksum");
    if (c.protocol != kProtoIcmp && (c.sport == 0U || c.dport == 0U)) return bad("ports required");
    const auto unset = [](const Address& a) { return a.bytes() == Address::Bytes{}; };  // also no address
    if (unset(c.target) || unset(c.source)) return bad("addresses required");
    if (c.target.family() != c.source.family()) return bad("source and target families differ");
    if (c.flow_label > kMaxFlowLabel) return bad("flow label must fit 20 bits");
    return true;
}

bool key_of_run(const CoreConfig& c, std::uint16_t key) {
    return static_cast<std::uint16_t>(key - c.key_base) < kRunKeys;
}

std::vector<std::string> quote_change_names(std::uint16_t changes) {
    static const char* const names[kQuoteChangeBits] = {"tos",      "ip_id",   "df",      "length",
                                                        "flow_label", "checksum", "tcp_seq", "source"};
    std::vector<std::string> out;
    for (std::uint16_t bit = 0; bit < kQuoteChangeBits; ++bit)
        if ((changes & (1U << bit)) != 0U) out.emplace_back(names[bit]);
    return out;
}

namespace {

// What a router's quote shows changed against the probe this run sent with
// `key`: every field the probe builder sets that the quote holds.
std::uint16_t changes_in_quote(const CoreConfig& c, const QuotedProbe& q, std::uint16_t key) {
    std::uint16_t changes = 0;
    const std::size_t length = probe_length(c.target.family(), c.protocol);
    if (c.target.is_v6()) {
        if (q.ip6.traffic_class != 0U) changes |= kChangedTos;
        if (q.ip6.flow_label != c.flow_label) changes |= kChangedFlowLabel;
        if (length < kIpv6HeaderLength || std::size_t{q.ip6.payload_length} != length - kIpv6HeaderLength)
            changes |= kChangedLength;
        if (q.ip6.src != c.source) changes |= kChangedSource;
    } else {
        if (q.ip.tos != 0U) changes |= kChangedTos;
        if (q.ip.id != key) changes |= kChangedIpId;
        if (((q.ip.flags_fragment & 0x4000U) != 0U) != c.dont_fragment) changes |= kChangedDf;
        if (std::size_t{q.ip.total_length} != length) changes |= kChangedLength;
        if (Address::v4(q.ip.src) != c.source) changes |= kChangedSource;
    }
    switch (c.protocol) {
        case kProtoIcmp:
            if (q.icmp_checksum != c.icmp_checksum) changes |= kChangedChecksum;
            break;
        case kProtoUdp:
            if (q.udp_checksum != key) changes |= kChangedChecksum;
            break;
        default:  // TCP
            if (q.tcp_seq != c.tcp_base + key) changes |= kChangedTcpSeq;
            break;
    }
    return changes;
}

}  // namespace

bool quote_of_flow(const CoreConfig& c, const QuotedProbe& q) {
    if (q.protocol != c.protocol || q.dst != c.target) return false;
    if (c.protocol != kProtoIcmp) return q.sport == c.sport && q.dport == c.dport;
    const std::uint8_t echo_request =
        c.target.is_v6() ? std::uint8_t{kIcmp6EchoRequest} : std::uint8_t{kIcmpEchoRequest};
    return q.icmp_type == echo_request && q.icmp_code == 0U && q.echo_id == c.ident;
}

TraceCore::TraceCore(const CoreConfig& config) : cfg_(config), rng_state_(config.seed) {
    std::string why;
    if (!valid_config(cfg_, &why)) throw std::invalid_argument("invalid trace config: " + why);
    hops_.resize(static_cast<std::size_t>(cfg_.max_hops) + 1U);
    released_.resize(static_cast<std::size_t>(cfg_.max_hops) + 1U);
    const double ns = 1e9 / cfg_.rate;
    pacing_ = std::chrono::nanoseconds(std::max<std::int64_t>(1, static_cast<std::int64_t>(ns)));
    probes_.reserve(static_cast<std::size_t>(cfg_.max_hops) * static_cast<std::size_t>(cfg_.probes));
}

// ---- state queries -------------------------------------------------------

int TraceCore::bound() const {
    return std::min({cfg_.max_hops, dest_ttl_, unreach_ttl_});
}

bool TraceCore::complete(int ttl) const {
    const Hop& h = hops_[static_cast<std::size_t>(ttl)];
    if (!h.started) return false;
    if (h.sent > h.resolved) return false;              // a probe is still pending
    if (h.provisional > 0) return false;                // a loss is not final yet
    if (sending_ && probes_[*sending_].ttl == ttl) return false;
    if (h.sent >= cfg_.probes) return true;
    return ttl > bound();                               // cut off by a stop: no more probes
}

int TraceCore::base_ttl() const {
    int base = 0;
    for (int t = 1; t <= highest_started_; ++t) {
        const Hop& h = hops_[static_cast<std::size_t>(t)];
        if (h.first_resolved || h.answered > 0) base = t;
    }
    return base;
}

int TraceCore::unresolved_above(int base) const {
    int count = 0;
    for (int t = base + 1; t <= highest_started_; ++t) {
        const Hop& h = hops_[static_cast<std::size_t>(t)];
        if (h.started && !h.first_resolved && h.answered == 0 && t <= bound()) ++count;
    }
    return count;
}

int TraceCore::unfinal_above(int ttl) const {
    int count = 0;
    for (const std::size_t index : pending_)
        if (probes_[index].ttl > ttl) ++count;
    for (const std::size_t index : provisional_)
        if (probes_[index].ttl > ttl) ++count;
    if (sending_ && probes_[*sending_].ttl > ttl) ++count;
    return count;
}

int TraceCore::lowest_open_above(int ttl) const {
    const int limit = bound();
    for (int t = ttl + 1; t <= limit; ++t)
        if (!complete(t)) return t;
    return kNoTtl;
}

// Serial mode (open UDP port): above the last router hop exactly one probe may
// be outstanding, always for the lowest TTL there that is not complete, so
// every UDP answer belongs to a known probe.
bool TraceCore::serial_blocked(int ttl) const {
    if (!serial_ || ttl <= highest_te_ttl_) return false;
    if (unfinal_above(highest_te_ttl_) > 0) return true;
    return ttl != lowest_open_above(highest_te_ttl_);
}

int TraceCore::active_count() const {
    int count = 0;
    const int limit = std::min(highest_started_, bound());
    for (int t = 1; t <= limit; ++t)
        if (hops_[static_cast<std::size_t>(t)].started && !complete(t)) ++count;
    return count;
}

// A started TTL may get another probe (time permitting).
bool TraceCore::eligible(int ttl) const {
    return eligible_base(ttl) && !stop_deferred(ttl);
}

// Still has probes to send and is not held by the gap or serial rules.
bool TraceCore::eligible_base(int ttl) const {
    const Hop& h = hops_[static_cast<std::size_t>(ttl)];
    if (!h.started || h.sent >= cfg_.probes || ttl > bound()) return false;
    // While the gap limit holds, TTLs inside the gap still get all their
    // probes: a single dropped reply there must not end the trace.
    if (gap_blocked_ && ttl > gap_end_) return false;
    if (serial_blocked(ttl)) return false;
    return true;
}

// A stop (destination or unreachable) seen at TTL s while TTLs between the
// last router hop and s still have probes to send: s's remaining probes wait
// for those. A router or target whose ICMP bucket is empty answers about once
// a second, and those answers must go to the lower TTLs, which may move the
// stop down.
bool TraceCore::stop_deferred(int ttl) const {
    if (dest_ttl_ == kNoTtl && unreach_ttl_ == kNoTtl) return false;
    if (ttl != bound()) return false;
    for (int t = highest_te_ttl_ + 1; t < ttl; ++t)
        if (eligible_base(t)) return true;
    return false;
}

bool TraceCore::can_start(int ttl) const {
    if (ttl < 1 || ttl > bound() || hops_[static_cast<std::size_t>(ttl)].started) return false;
    if (gap_blocked_) return false;
    if (active_count() >= cfg_.window) return false;
    const int lookahead = std::min(cfg_.protocol == kProtoUdp ? kLookaheadUdp : kLookahead, cfg_.window);
    if (unresolved_above(base_ttl()) >= lookahead) return false;
    if (serial_blocked(ttl)) return false;
    return true;
}

// Chooses the TTL for the next probe: the fewest probes sent first, then the
// lowest TTL. Returns it when due at `now`; otherwise reports the earliest time
// one becomes due through `earliest` (pacing not included).
std::optional<int> TraceCore::pick_ttl(TimePoint now, TimePoint* earliest) const {
    std::optional<int> best;
    int best_sent = 0;
    auto consider = [&](int ttl, int sent, TimePoint due) {
        if (due > now) {
            if (earliest && due < *earliest) *earliest = due;
            return;
        }
        if (!best || sent < best_sent || (sent == best_sent && ttl < *best)) {
            best = ttl;
            best_sent = sent;
        }
    };
    for (int t = 1; t <= highest_started_; ++t) {
        if (!eligible(t)) continue;
        const Hop& h = hops_[static_cast<std::size_t>(t)];
        const TimePoint due = h.sent == 0 ? now : h.next_due;
        consider(t, h.sent, due);
    }
    const int next_new = highest_started_ + 1;
    if (next_new <= cfg_.max_hops && can_start(next_new)) consider(next_new, 0, now);
    return best;
}

// ---- sending ---------------------------------------------------------------

std::optional<OutgoingProbe> TraceCore::next_probe(TimePoint now) {
    if (stopped_ || sending_ || finished()) return std::nullopt;
    if (now < next_send_) return std::nullopt;
    const auto ttl = pick_ttl(now, nullptr);
    if (!ttl) return std::nullopt;
    if (probes_.size() >= kMaxProbeRecords) {
        fail("probe record limit reached");
        return std::nullopt;
    }
    const std::size_t index = probes_.size();
    const auto key = static_cast<std::uint16_t>(cfg_.key_base + index);

    ProbeSpec spec;
    spec.protocol = cfg_.protocol;
    spec.src = cfg_.source;
    spec.dst = cfg_.target;
    spec.ttl = static_cast<std::uint8_t>(*ttl);
    spec.ip_id = key;
    spec.payload_key = key;
    spec.flow_label = cfg_.flow_label;
    spec.dont_fragment = cfg_.dont_fragment;
    spec.sport = cfg_.sport;
    spec.dport = cfg_.dport;
    spec.echo_id = cfg_.ident;
    spec.echo_seq = key;
    spec.icmp_checksum = cfg_.icmp_checksum;
    spec.udp_checksum = key;
    spec.tcp_seq = cfg_.tcp_base + key;
    OutgoingProbe out;
    if (!build_probe(spec, out.packet)) {
        fail("internal error: probe construction failed");
        return std::nullopt;
    }
    Probe probe;
    probe.ttl = *ttl;
    probe.key = key;
    probes_.push_back(std::move(probe));
    Hop& h = hops_[static_cast<std::size_t>(*ttl)];
    h.started = true;
    highest_started_ = std::max(highest_started_, *ttl);
    sending_ = index;
    out.index = index;
    out.ttl = *ttl;
    return out;
}

void TraceCore::on_sent(std::size_t index, TimePoint tx, std::optional<timespec> tx_real) {
    if (!sending_ || *sending_ != index) return;
    sending_.reset();
    Probe& p = probes_[index];
    p.state = ProbeState::Pending;
    p.tx = tx;
    p.tx_real = tx_real;
    Hop& h = hops_[static_cast<std::size_t>(p.ttl)];
    ++h.sent;
    h.last_tx = tx;
    const auto interval = std::chrono::duration_cast<std::chrono::nanoseconds>(cfg_.probe_interval);
    const auto span = static_cast<std::uint64_t>(interval.count() / 8);
    const auto jitter = span > 0U ? next_random() % (span + 1U) : 0U;
    h.next_due = tx + std::chrono::duration_cast<Clock::duration>(
                          interval + std::chrono::nanoseconds(static_cast<std::int64_t>(jitter)));
    h.probes.push_back(index);
    pending_.push_back(index);
    next_send_ = tx + pacing_;
    consecutive_failures_ = 0;
    if (counters_.sent == 0U) first_tx_ = tx;
    ++counters_.sent;
}

void TraceCore::on_send_failed(std::size_t index, TimePoint now, bool transient) {
    if (!sending_ || *sending_ != index) return;
    sending_.reset();
    probes_[index].state = ProbeState::Failed;
    if (!transient) {
        fail("probe could not be sent");
        return;
    }
    ++counters_.send_retries;
    next_send_ = now + kSendBackoff;
    if (++consecutive_failures_ >= kMaxConsecutiveSendFailures) fail("probes keep failing to send");
}

// ---- receiving -------------------------------------------------------------

std::optional<std::size_t> TraceCore::find_probe(std::uint16_t key) const {
    const auto offset = static_cast<std::uint16_t>(key - cfg_.key_base);
    const std::size_t index = offset;
    if (index >= probes_.size() || probes_[index].key != key) return std::nullopt;
    const ProbeState state = probes_[index].state;
    if (state == ProbeState::Sending || state == ProbeState::Failed) return std::nullopt;
    return index;
}

void TraceCore::on_icmp(const std::uint8_t* data, std::size_t size, TimePoint rx,
                        std::optional<timespec> rx_real) {
    if (stopped_) return;
    IcmpMessage m;
    if (!parse_icmp_datagram(data, size, m)) {
        ++counters_.unmatched;
        return;
    }
    handle_icmp(m, rx, rx_real);
}

void TraceCore::on_icmp6(const std::uint8_t* data, std::size_t size, const Address& from, TimePoint rx,
                         std::optional<timespec> rx_real) {
    if (stopped_) return;
    IcmpMessage m;
    if (!parse_icmp6_message(data, size, from, m)) {
        ++counters_.unmatched;
        return;
    }
    handle_icmp(m, rx, rx_real);
}

void TraceCore::handle_icmp(const IcmpMessage& m, TimePoint rx, std::optional<timespec> rx_real) {
    Reply reply;
    reply.from = m.from;
    reply.icmp_type = m.type;
    reply.icmp_code = m.code;
    std::optional<std::size_t> index;

    if (m.meaning == IcmpClass::EchoReply) {
        // Only the target answers our echo requests; a raw ICMP socket also sees
        // every other host's echo replies (other pings, other traces).
        if (cfg_.protocol != kProtoIcmp || m.echo_id != cfg_.ident || m.from != cfg_.target) {
            ++counters_.unmatched;
            return;
        }
        reply.kind = ReplyKind::EchoReply;
        index = find_probe(m.echo_seq);
    } else if (m.meaning == IcmpClass::TimeExceeded || m.meaning == IcmpClass::Unreachable) {
        const QuotedProbe& q = m.quote;
        if (!m.has_quote || !quote_of_flow(cfg_, q)) {
            ++counters_.unmatched;
            return;
        }
        std::optional<std::size_t> by_transport;
        switch (cfg_.protocol) {
            case kProtoIcmp: by_transport = find_probe(q.echo_seq); break;
            case kProtoUdp: by_transport = find_probe(q.udp_checksum); break;
            default: {  // TCP
                const std::uint32_t offset = q.tcp_seq - cfg_.tcp_base;  // wraps by design
                if (offset <= 0xFFFFU) by_transport = find_probe(static_cast<std::uint16_t>(offset));
                break;
            }
        }
        // The IP ID, or the key in the payload of an IPv6 probe.
        const auto by_second = q.second_key ? find_probe(*q.second_key) : std::nullopt;
        if (by_transport && by_second && *by_transport != *by_second) {
            // NATs rewrite UDP checksums; ICMP sequence and TCP sequence survive.
            index = cfg_.protocol == kProtoUdp ? by_second : by_transport;
        } else {
            index = by_transport ? by_transport : by_second;
        }
        if (m.meaning == IcmpClass::TimeExceeded) {
            reply.kind = ReplyKind::TimeExceeded;
        } else if (m.port_unreachable && cfg_.protocol == kProtoUdp) {
            // The normal end of a UDP trace, also when a NAT or a multi-homed
            // target answers from another address.
            reply.kind = ReplyKind::PortUnreachable;
        } else {
            // In ICMP and TCP mode a port unreachable is a filter's reject
            // (iptables/nft default); it is "reached" only from the target.
            reply.kind = ReplyKind::Unreachable;
            reply.mtu = static_cast<std::uint16_t>(std::min(m.next_hop_mtu, std::uint32_t{0xFFFF}));
        }
        reply.mpls = m.extensions.mpls;
        reply.interfaces = m.extensions.interfaces;
        if (index && cfg_.real_quotes) {
            reply.quoted = true;
            reply.quote_changes = changes_in_quote(cfg_, q, probes_[*index].key);
            if (m.meaning == IcmpClass::TimeExceeded) reply.quoted_ttl = cfg_.target.is_v6() ? q.ip6.hop_limit : q.ip.ttl;
        }
    } else {
        ++counters_.unmatched;
        return;
    }
    if (!index) {
        ++counters_.unmatched;
        return;
    }
    resolve(*index, std::move(reply), rx, rx_real);
}

void TraceCore::on_tcp(const std::uint8_t* data, std::size_t size, TimePoint rx,
                       std::optional<timespec> rx_real) {
    if (stopped_ || cfg_.protocol != kProtoTcp) return;
    TcpSegment s;
    if (!parse_tcp_datagram(data, size, s)) return;
    handle_tcp(s, rx, rx_real);
}

void TraceCore::on_tcp6(const std::uint8_t* data, std::size_t size, const Address& from, TimePoint rx,
                        std::optional<timespec> rx_real) {
    if (stopped_ || cfg_.protocol != kProtoTcp) return;
    TcpSegment s;
    if (!parse_tcp6_segment(data, size, from, s)) return;
    handle_tcp(s, rx, rx_real);
}

void TraceCore::handle_tcp(const TcpSegment& s, TimePoint rx, std::optional<timespec> rx_real) {
    // The raw TCP socket sees all inbound TCP: only our flow is relevant.
    if (s.from != cfg_.target || s.sport != cfg_.dport || s.dport != cfg_.sport) return;
    if ((s.flags & kTcpAck) == 0U) return;
    if ((s.flags & kTcpSyn) != 0U && (s.flags & kTcpRst) != 0U) return;  // invalid
    Reply reply;
    reply.from = s.from;
    if ((s.flags & (kTcpSyn | kTcpAck)) == (kTcpSyn | kTcpAck)) {
        reply.kind = ReplyKind::TcpSynAck;
    } else if ((s.flags & kTcpRst) != 0U) {
        reply.kind = ReplyKind::TcpRst;
    } else {
        return;
    }
    const std::uint32_t offset = s.ack - 1U - cfg_.tcp_base;  // wraps by design
    if (offset > 0xFFFFU) {
        ++counters_.unmatched;
        return;
    }
    const auto index = find_probe(static_cast<std::uint16_t>(offset));
    if (!index) {
        ++counters_.unmatched;
        return;
    }
    resolve(*index, std::move(reply), rx, rx_real);
}

void TraceCore::on_udp_reply(const Address& from, std::uint16_t from_port, TimePoint rx,
                             std::optional<timespec> rx_real) {
    if (stopped_) return;
    if (cfg_.protocol != kProtoUdp || from != cfg_.target || from_port != cfg_.dport) {
        ++counters_.unmatched;
        return;
    }
    // A UDP answer carries nothing that names the probe. Attribute it only
    // when a single probe above the last router hop is outstanding (pending or
    // provisionally expired). Otherwise every such probe is ambiguous: pending
    // ones wait out the full timeout (their answers may still arrive) and are
    // then voided, expired ones are voided now, and serial probing takes over
    // above that hop so later answers are exact.
    std::vector<std::size_t> candidates;
    bool wave_pending = false;
    for (const std::size_t index : pending_) {
        if (probes_[index].ttl <= highest_te_ttl_) continue;
        candidates.push_back(index);
        if (probes_[index].ambiguous) wave_pending = true;
    }
    for (const std::size_t index : provisional_)
        if (probes_[index].ttl > highest_te_ttl_) candidates.push_back(index);
    if (!wave_pending && candidates.size() == 1U) {
        Reply reply;
        reply.from = from;
        reply.kind = ReplyKind::UdpReply;
        resolve(candidates.front(), std::move(reply), rx, rx_real);
        return;
    }
    ++counters_.udp_unattributed;
    serial_ = true;
    for (const std::size_t index : candidates) {
        if (probes_[index].state == ProbeState::Pending) {
            probes_[index].ambiguous = true;
        } else {
            void_probe(index);
        }
    }
}

void TraceCore::erase_provisional(std::size_t index) {
    const auto it = std::find(provisional_.begin(), provisional_.end(), index);
    if (it != provisional_.end()) provisional_.erase(it);
}

// Takes a pending or provisionally expired probe back: its TTL counts one
// probe less and gets another one.
void TraceCore::void_probe(std::size_t index) {
    Probe& p = probes_[index];
    Hop& h = hops_[static_cast<std::size_t>(p.ttl)];
    if (p.state == ProbeState::Pending) {
        erase_pending(index);
    } else if (p.state == ProbeState::Expired && p.provisional) {
        erase_provisional(index);
        p.provisional = false;
        --h.provisional;
        --h.expired;
        --h.resolved;
    } else {
        return;
    }
    p.state = ProbeState::Voided;
    --h.sent;
}

void TraceCore::erase_pending(std::size_t index) {
    const auto it = std::find(pending_.begin(), pending_.end(), index);
    if (it != pending_.end()) pending_.erase(it);
}

double TraceCore::choose_rtt_ms(TimePoint tx, std::optional<timespec> tx_real, TimePoint rx,
                                std::optional<timespec> rx_real) {
    double steady = std::chrono::duration<double, std::milli>(rx - tx).count();
    if (!(steady >= 0.0)) steady = 0.0;
    if (tx_real && rx_real) {
        const double kernel =
            static_cast<double>(rx_real->tv_sec - tx_real->tv_sec) * 1e3 +
            static_cast<double>(rx_real->tv_nsec - tx_real->tv_nsec) / 1e6;
        // The kernel stamp precedes our wake-up, so it can only be smaller; a
        // larger or far smaller value means the realtime clock was stepped.
        if (kernel >= 0.0 && kernel <= steady + 1.0 && steady - kernel <= 100.0) return kernel;
    }
    return steady;
}

void TraceCore::resolve(std::size_t index, Reply reply, TimePoint rx,
                        std::optional<timespec> rx_real) {
    Probe& p = probes_[index];
    Hop& h = hops_[static_cast<std::size_t>(p.ttl)];
    switch (p.state) {
        case ProbeState::Sending:
        case ProbeState::Failed:
            ++counters_.unmatched;
            return;
        case ProbeState::Cancelled:
        case ProbeState::Voided:
            return;
        case ProbeState::Answered:
            ++h.duplicates;
            ++counters_.duplicates;
            if (h.emitted && released_[static_cast<std::size_t>(p.ttl)])
                ++released_[static_cast<std::size_t>(p.ttl)]->duplicates;
            return;
        case ProbeState::Expired:
            // Too late for a released row, or for a row above the stop that is
            // never shown: visible in the report counters only.
            if (h.emitted || p.ttl > bound()) {
                ++h.late;
                ++counters_.late;
                if (released_[static_cast<std::size_t>(p.ttl)]) ++released_[static_cast<std::size_t>(p.ttl)]->late;
                return;
            }
            if (p.provisional) {
                p.provisional = false;
                --h.provisional;
                erase_provisional(index);
            }
            --h.expired;  // upgraded below; stays resolved
            break;
        case ProbeState::Pending:
            erase_pending(index);
            ++h.resolved;
            break;
    }
    p.state = ProbeState::Answered;
    reply.rtt_ms = choose_rtt_ms(p.tx, p.tx_real, rx, rx_real);
    p.reply = std::move(reply);
    ++h.answered;
    h.first_resolved = true;
    h.max_rtt_ms = std::max(h.max_rtt_ms, p.reply.rtt_ms);
    ++counters_.replies;
    note_responder(p.reply.from);
    if (p.reply.kind == ReplyKind::TimeExceeded) highest_te_ttl_ = std::max(highest_te_ttl_, p.ttl);
    last_reply_ttl_ = std::max(last_reply_ttl_, p.ttl);
    apply_stop_evidence(p.ttl, p.reply);
    evaluate_gap();
}

void TraceCore::apply_stop_evidence(int ttl, const Reply& reply) {
    bool reached = false;
    switch (reply.kind) {
        case ReplyKind::EchoReply:
        case ReplyKind::PortUnreachable:
        case ReplyKind::TcpSynAck:
        case ReplyKind::TcpRst:
        case ReplyKind::UdpReply:
            reached = true;
            break;
        case ReplyKind::Unreachable:
            reached = reply.from == cfg_.target;
            unreach_ttl_ = std::min(unreach_ttl_, ttl);
            break;
        default:
            break;
    }
    if (reached) dest_ttl_ = std::min(dest_ttl_, ttl);
    if (reached || reply.kind == ReplyKind::Unreachable) lower_bound_to(bound());
}

// Cancels everything above the (possibly lowered) bound.
void TraceCore::lower_bound_to(int limit) {
    for (auto it = pending_.begin(); it != pending_.end();) {
        Probe& p = probes_[*it];
        if (p.ttl > limit) {
            p.state = ProbeState::Cancelled;
            ++hops_[static_cast<std::size_t>(p.ttl)].resolved;
            it = pending_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = provisional_.begin(); it != provisional_.end();) {
        Probe& p = probes_[*it];
        if (p.ttl > limit) {
            p.provisional = false;
            --hops_[static_cast<std::size_t>(p.ttl)].provisional;
            it = provisional_.erase(it);
        } else {
            ++it;
        }
    }
}

void TraceCore::note_responder(const Address& addr) {
    if (std::find(seen_responders_.begin(), seen_responders_.end(), addr) != seen_responders_.end()) return;
    seen_responders_.push_back(addr);
    new_responders_.push_back(addr);
}

// ---- timers and stop rules -------------------------------------------------

std::vector<double> TraceCore::higher_rtt_max() const {
    // higher[t] = max RTT of any reply at a TTL above t (negative: none).
    std::vector<double> higher(hops_.size() + 1U, -1.0);
    for (int t = highest_started_; t >= 1; --t) {
        const Hop& above = hops_[static_cast<std::size_t>(t)];
        double value = higher[static_cast<std::size_t>(t) + 1U];
        if (above.answered > 0) value = std::max(value, above.max_rtt_ms);
        higher[static_cast<std::size_t>(t)] = value;
    }
    return higher;
}

TimePoint TraceCore::deadline(const Probe& probe, const std::vector<double>& higher) const {
    if (probe.ambiguous) return probe.tx + cfg_.timeout;
    const Hop& h = hops_[static_cast<std::size_t>(probe.ttl)];
    const double limit = static_cast<double>(cfg_.timeout.count());
    double wait = limit;
    if (h.answered > 0) {
        wait = static_cast<double>(cfg_.here_factor) * h.max_rtt_ms;
    } else {
        const std::size_t next = static_cast<std::size_t>(probe.ttl) + 1U;
        const double near = next < higher.size() ? higher[next] : -1.0;
        if (near >= 0.0) wait = static_cast<double>(cfg_.near_factor) * near;
    }
    const double floor = std::min(limit, static_cast<double>(cfg_.min_wait.count()));
    wait = std::clamp(wait, floor, limit);
    return probe.tx + std::chrono::duration_cast<Clock::duration>(
                          std::chrono::duration<double, std::milli>(wait));
}

void TraceCore::on_timer(TimePoint now) {
    if (stopped_) return;
    const auto higher = higher_rtt_max();
    for (auto it = pending_.begin(); it != pending_.end();) {
        const std::size_t index = *it;
        Probe& p = probes_[index];
        if (now < deadline(p, higher)) {
            ++it;
            continue;
        }
        it = pending_.erase(it);
        Hop& h = hops_[static_cast<std::size_t>(p.ttl)];
        if (p.ambiguous) {
            p.state = ProbeState::Voided;
            --h.sent;
            continue;
        }
        p.state = ProbeState::Expired;
        p.provisional = true;
        ++h.resolved;
        ++h.expired;
        ++h.provisional;
        h.first_resolved = true;
        provisional_.push_back(index);
    }
    for (auto it = provisional_.begin(); it != provisional_.end();) {
        Probe& p = probes_[*it];
        if (now >= p.tx + cfg_.timeout) {
            p.provisional = false;
            --hops_[static_cast<std::size_t>(p.ttl)].provisional;
            it = provisional_.erase(it);
        } else {
            ++it;
        }
    }
    evaluate_gap();
}

void TraceCore::evaluate_gap() {
    gap_blocked_ = false;
    if (dest_ttl_ != kNoTtl || unreach_ttl_ != kNoTtl) return;
    int silent = 0;
    for (int t = last_reply_ttl_ + 1; t <= highest_started_ && silent < cfg_.gap_limit; ++t) {
        const Hop& h = hops_[static_cast<std::size_t>(t)];
        if (!h.started || h.answered > 0 || h.expired == 0) break;
        ++silent;
    }
    if (silent >= cfg_.gap_limit) {
        gap_blocked_ = true;
        gap_end_ = last_reply_ttl_ + cfg_.gap_limit;
    }
}

// The gap ends the trace once every row up to its end is complete and nothing
// above the last answering TTL can still answer (which would lift the gap).
bool TraceCore::gap_finished() const {
    if (!gap_blocked_ || unfinal_above(last_reply_ttl_) > 0) return false;
    const int limit = std::min(gap_end_, cfg_.max_hops);
    for (int t = 1; t <= limit; ++t)
        if (!complete(t)) return false;
    return true;
}

bool TraceCore::finished() const {
    if (stopped_) return true;
    if (dest_ttl_ != kNoTtl || unreach_ttl_ != kNoTtl) {
        const int b = bound();
        for (int t = 1; t <= b; ++t)
            if (!complete(t)) return false;
        return true;
    }
    if (gap_finished()) return true;
    if (highest_started_ < cfg_.max_hops) return false;
    for (int t = 1; t <= cfg_.max_hops; ++t)
        if (!complete(t)) return false;
    return true;
}

StopReason TraceCore::stop_reason() const {
    if (forced_reason_ != StopReason::None) return forced_reason_;
    if (!finished()) return StopReason::None;
    if (dest_ttl_ != kNoTtl && dest_ttl_ <= unreach_ttl_) return StopReason::Destination;
    if (unreach_ttl_ != kNoTtl) return StopReason::Unreachable;
    if (gap_blocked_) return StopReason::GapLimit;
    return StopReason::MaxHops;
}

void TraceCore::cancel() {
    if (stopped_) return;
    stopped_ = true;
    forced_reason_ = StopReason::Cancelled;
}

void TraceCore::fail(const std::string& error) {
    if (stopped_) return;
    stopped_ = true;
    forced_reason_ = StopReason::Error;
    error_ = error;
}

TimePoint TraceCore::next_wakeup(TimePoint now) const {
    TimePoint wake = now + std::chrono::seconds(1);
    if (stopped_) return now;
    if (!sending_) {
        TimePoint earliest = TimePoint::max();
        if (pick_ttl(now, &earliest)) earliest = now;
        if (earliest != TimePoint::max()) wake = std::min(wake, std::max(earliest, next_send_));
    }
    const auto higher = higher_rtt_max();
    for (const std::size_t index : pending_) wake = std::min(wake, deadline(probes_[index], higher));
    for (const std::size_t index : provisional_) wake = std::min(wake, probes_[index].tx + cfg_.timeout);
    return std::max(wake, now);
}

// ---- rows ------------------------------------------------------------------

HopRow TraceCore::build_row(int ttl) const {
    HopRow row;
    row.ttl = ttl;
    const Hop& h = hops_[static_cast<std::size_t>(ttl)];
    row.late = h.late;
    row.duplicates = h.duplicates;
    for (const std::size_t index : h.probes) {
        const Probe& p = probes_[index];
        if (p.state != ProbeState::Answered && p.state != ProbeState::Expired) continue;
        // A provisional loss has not waited the full timeout; only rows flushed
        // by Ctrl-C or an error contain one, and there it is not a loss yet.
        if (p.state == ProbeState::Expired && p.provisional) continue;
        ++row.sent;
        ProbeSample sample;
        // Probe 0 may have failed to send; its successor starts the clock then.
        sample.at_ms = std::chrono::duration<double, std::milli>(p.tx - first_tx_).count();
        if (p.state == ProbeState::Answered) sample.rtt_ms = p.reply.rtt_ms;
        row.samples.push_back(sample);
        if (p.state != ProbeState::Answered) continue;
        ++row.received;
        const Reply& r = p.reply;
        switch (r.kind) {
            case ReplyKind::EchoReply:
            case ReplyKind::PortUnreachable:
            case ReplyKind::TcpSynAck:
            case ReplyKind::TcpRst:
            case ReplyKind::UdpReply:
                row.reached = true;
                break;
            case ReplyKind::Unreachable:
                if (row.annotation.empty()) row.annotation = unreachable_annotation(r.from.family(), static_cast<std::uint8_t>(r.icmp_code));
                if (r.from == cfg_.target) row.reached = true;
                break;
            default:
                break;
        }
        if (row.mtu == 0 && r.mtu != 0U) row.mtu = r.mtu;
        auto it = std::find_if(row.responders.begin(), row.responders.end(),
                               [&](const Responder& x) { return x.addr == r.from; });
        if (it == row.responders.end()) {
            row.responders.emplace_back();
            it = std::prev(row.responders.end());
            it->addr = r.from;
        }
        ++it->count;
        it->rtts.push_back(r.rtt_ms);
        it->kind = r.kind;
        it->icmp_type = r.icmp_type;
        it->icmp_code = r.icmp_code;
        if (!r.mpls.empty()) it->mpls = r.mpls;
        if (!r.interfaces.empty()) it->interfaces = r.interfaces;
        if (r.quoted) {
            ++it->quotes;
            it->quote_changes = static_cast<std::uint16_t>(it->quote_changes | r.quote_changes);
        }
        if (r.quoted_ttl >= 0) it->quoted_ttl = r.quoted_ttl;
    }
    for (auto& responder : row.responders) {
        const auto& v = responder.rtts;
        const auto mm = std::minmax_element(v.begin(), v.end());
        responder.min_ms = *mm.first;
        responder.max_ms = *mm.second;
        double sum = 0;
        for (const double x : v) sum += x;
        responder.avg_ms = sum / static_cast<double>(v.size());
        double var = 0;
        for (const double x : v) var += (x - responder.avg_ms) * (x - responder.avg_ms);
        responder.stddev_ms = std::sqrt(var / static_cast<double>(v.size()));
        if (v.size() > 1U) {
            double j = 0;
            for (std::size_t i = 1; i < v.size(); ++i) j += std::fabs(v[i] - v[i - 1U]);
            responder.jitter_ms = j / static_cast<double>(v.size() - 1U);
        }
    }
    std::stable_sort(row.responders.begin(), row.responders.end(),
                     [](const Responder& a, const Responder& b) { return a.count > b.count; });
    row.loss_pct = row.sent > 0 ? 100.0 * static_cast<double>(row.sent - row.received) /
                                      static_cast<double>(row.sent)
                                : 0.0;
    return row;
}

void TraceCore::release(int ttl, std::vector<HopRow>& out) {
    HopRow row = build_row(ttl);
    released_[static_cast<std::size_t>(ttl)] = row;
    hops_[static_cast<std::size_t>(ttl)].emitted = true;
    out.push_back(std::move(row));
    next_emit_ = ttl + 1;
}

std::vector<HopRow> TraceCore::take_completed_rows() {
    std::vector<HopRow> rows;
    if (stopped_) return rows;
    evaluate_gap();
    while (next_emit_ <= cfg_.max_hops) {
        const int t = next_emit_;
        if (t > bound()) break;
        if (gap_blocked_ && t > gap_end_) break;
        if (!complete(t)) break;
        release(t, rows);
    }
    return rows;
}

std::vector<HopRow> TraceCore::take_remaining_rows() {
    std::vector<HopRow> rows;
    if (!stopped_) return rows;
    int limit = std::min(highest_started_, bound());
    if (gap_blocked_) limit = std::min(limit, gap_end_);
    while (next_emit_ <= limit) {
        const int t = next_emit_;
        if (!hops_[static_cast<std::size_t>(t)].started) break;
        release(t, rows);
    }
    return rows;
}

std::vector<HopRow> TraceCore::final_rows() const {
    std::vector<HopRow> rows;
    for (const auto& row : released_)
        if (row) rows.push_back(*row);
    return rows;
}

// splitmix64: small, deterministic for a given seed.
std::uint64_t TraceCore::next_random() {
    std::uint64_t z = (rng_state_ += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31U);
}

std::vector<Address> TraceCore::take_new_responders() {
    std::vector<Address> out;
    out.swap(new_responders_);
    return out;
}

}  // namespace trace

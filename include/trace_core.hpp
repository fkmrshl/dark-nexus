#pragma once

// Traceroute engine core: a single-threaded state machine that decides which
// probe to send next, matches replies to probes, expires probes, decides when
// and why the trace stops and releases hop rows strictly in TTL order. It never
// performs I/O and never reads a clock: the caller passes time in. This keeps
// it deterministic and testable against a simulated network.

#include "trace_packet.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <limits>
#include <optional>
#include <string>
#include <vector>

namespace trace {

using Clock = std::chrono::steady_clock;
using TimePoint = Clock::time_point;
using Millis = std::chrono::milliseconds;

enum class StopReason { None, Destination, Unreachable, GapLimit, MaxHops, Cancelled, Error };
const char* stop_reason_name(StopReason reason);

enum class ReplyKind : std::uint8_t {
    None,
    TimeExceeded,
    EchoReply,
    PortUnreachable,  // from the target: destination reached
    Unreachable,      // any other Destination Unreachable (or code 3 from elsewhere)
    TcpSynAck,
    TcpRst,
    UdpReply,
};
const char* reply_kind_name(ReplyKind kind);

// Fields of a probe that a router's quote shows changed: a device between this
// host and the router rewrote them (a middlebox). Bits of Responder::quote_changes.
constexpr std::uint16_t kChangedTos = 1U << 0U;        // DSCP / ECN byte (probes send 0)
constexpr std::uint16_t kChangedIpId = 1U << 1U;       // IPv4 identification
constexpr std::uint16_t kChangedDf = 1U << 2U;         // IPv4 Don't Fragment bit
constexpr std::uint16_t kChangedLength = 1U << 3U;     // IPv4 total / IPv6 payload length
constexpr std::uint16_t kChangedFlowLabel = 1U << 4U;  // IPv6 flow label
constexpr std::uint16_t kChangedChecksum = 1U << 5U;   // ICMP or UDP checksum
constexpr std::uint16_t kChangedTcpSeq = 1U << 6U;     // TCP sequence number
constexpr std::uint16_t kChangedSource = 1U << 7U;     // source address
constexpr std::uint16_t kQuoteChangeBits = 8U;
// "tos", "ip_id", "df", "length", "flow_label", "checksum", "tcp_seq",
// "source" for each bit set, in bit order.
std::vector<std::string> quote_change_names(std::uint16_t changes);
// Linux traceroute style annotation for a Destination Unreachable code of the
// given family: "!N", "!H", "!X", "!P", "!F", "!S", "!V", "!C" or "!<code>".
// Port unreachable is "!3" in IPv4 and "!4" in IPv6.
std::string unreachable_annotation(Family family, std::uint8_t code);
// Loss percentage for display, rounded to a whole number and clamped to
// 0..100 ("0%" for NaN).
std::string loss_label(double pct);

struct CoreConfig {
    std::uint8_t protocol = kProtoIcmp;
    Address source;            // required: not empty, not 0.0.0.0 or ::
    Address target;            // required, as above, same family as source
    std::uint16_t sport = 0;   // UDP/TCP, reserved by the caller
    std::uint16_t dport = 33434;
    std::uint16_t ident = 1;           // ICMP Echo identifier
    std::uint16_t key_base = 1;        // first probe key, see kMaxProbeRecords
    std::uint32_t tcp_base = 0;        // TCP sequence = tcp_base + key
    std::uint32_t flow_label = 0;      // IPv6: constant for the run, 20 bits
    std::uint16_t icmp_checksum = 0x5A5A;  // constant ICMP checksum (Paris); not 0/0xFFFF
    int max_hops = 40;                 // 1..255
    int probes = 3;                    // per TTL, 1..10
    int window = 16;                   // TTLs in flight, 1..32
    Millis probe_interval{1000};       // between probes of one TTL, 0..60000, plus 0..1/8 jitter
    double rate = 25.0;                // probes per second overall, [kMinRate, kMaxRate]
    Millis timeout{2000};              // wait before a probe counts as lost, > 0
    int gap_limit = 5;                 // consecutive silent TTLs, >= 1
    bool dont_fragment = true;
    // The ICMP errors carry the routers' own quotes. Not in the unprivileged
    // mode, which rebuilds them from the probe: no quote evidence then.
    bool real_quotes = true;
    // Seeds the interval jitter. Without it, a router whose ICMP bucket is
    // empty refills exactly once per interval and always hands its one token
    // to the same TTL, starving the hops below (phase locking).
    std::uint64_t seed = 1;
    // Adaptive wait (see design): factors applied to observed RTTs and the
    // lower bound of the shortened wait. A probe that passes its adaptive
    // deadline is only provisionally lost: it stops holding up scheduling, but
    // its row stays open until the full timeout, so a slow reply still counts.
    int here_factor = 5;
    int near_factor = 10;
    Millis min_wait{500};
};

// True when `quote` is a datagram of this run's flow: protocol, destination,
// ports or echo identifier. The probe keys are not looked at.
bool quote_of_flow(const CoreConfig& config, const QuotedProbe& quote);

// Probe records are limited so keys never wrap: key_base + index stays within
// [1, 0xFFFE]. Validate configs with valid_config().
constexpr std::size_t kMaxProbeRecords = 8192;
// Keys right after them, for path MTU discovery (trace_pmtu.hpp).
constexpr std::size_t kMaxSizedProbes = 64;
// And after those, for path discovery (trace_multipath.hpp).
constexpr std::size_t kMaxPathProbes = 2048;
constexpr std::size_t kRunKeys = kMaxProbeRecords + kMaxSizedProbes + kMaxPathProbes;
// Is this the key of a probe of this run, of whichever phase? A UDP checksum
// behind a NAT is shifted by a constant and may look like another probe's key,
// so a quote whose second key is ours is matched by that key only.
bool key_of_run(const CoreConfig& config, std::uint16_t key);
constexpr double kMaxRate = 1000.0;
constexpr double kMinRate = 0.01;  // keeps 1e9 / rate nanoseconds far inside int64
bool valid_config(const CoreConfig& config, std::string* why = nullptr);

struct Responder {
    Address addr;
    int count = 0;
    std::vector<double> rtts;  // in probe send order
    double min_ms = 0;
    double avg_ms = 0;
    double max_ms = 0;
    double stddev_ms = 0;
    double jitter_ms = 0;      // mean |difference| of consecutive RTTs
    ReplyKind kind = ReplyKind::None;  // of the most recent reply
    int icmp_type = -1;
    int icmp_code = -1;
    std::vector<MplsEntry> mpls;  // from the most recent reply carrying labels
    std::vector<InterfaceInfo> interfaces;  // RFC 5837, from the most recent reply carrying them
    int quotes = 0;                // replies that quoted the probe (ICMP errors)
    std::uint16_t quote_changes = 0;  // kChanged* bits, any of its quotes
    int quoted_ttl = -1;           // TTL in the most recent Time Exceeded quote
};

// One probe of a row, in send order.
struct ProbeSample {
    double at_ms = 0;     // sent this long after the first probe of the trace
    double rtt_ms = -1;   // < 0: lost
};

struct HopRow {
    int ttl = 0;
    int sent = 0;
    int received = 0;
    int late = 0;        // replies that arrived after the row was released
    int duplicates = 0;
    double loss_pct = 0;
    bool reached = false;
    std::string annotation;
    int mtu = 0;
    std::vector<Responder> responders;  // primary (most replies) first
    std::vector<ProbeSample> samples;   // the `sent` probes
};

struct OutgoingProbe {
    std::size_t index = 0;
    int ttl = 0;
    ProbePacket packet;
};

struct CoreCounters {
    std::uint64_t sent = 0;
    std::uint64_t send_retries = 0;
    std::uint64_t replies = 0;
    std::uint64_t unmatched = 0;
    std::uint64_t duplicates = 0;
    std::uint64_t late = 0;
    std::uint64_t udp_unattributed = 0;
};

class TraceCore {
public:
    explicit TraceCore(const CoreConfig& config);

    // Next probe to send now, if any is due under the pacing, interval and
    // window rules. At most one probe is outstanding between this call and
    // on_sent / on_send_failed for it.
    std::optional<OutgoingProbe> next_probe(TimePoint now);
    void on_sent(std::size_t index, TimePoint tx, std::optional<timespec> tx_real);
    // `transient` (EAGAIN, ENOBUFS, EINTR): the same TTL is retried after a
    // short back-off. Any other error should end the run through fail().
    void on_send_failed(std::size_t index, TimePoint now, bool transient);

    // Whole IPv4 datagrams from the raw ICMP / TCP sockets.
    void on_icmp(const std::uint8_t* data, std::size_t size, TimePoint rx,
                 std::optional<timespec> rx_real);
    void on_tcp(const std::uint8_t* data, std::size_t size, TimePoint rx,
                std::optional<timespec> rx_real);
    // The same from raw IPv6 sockets, which deliver no IPv6 header: `from` is
    // the sender reported by recvmsg.
    void on_icmp6(const std::uint8_t* data, std::size_t size, const Address& from, TimePoint rx,
                  std::optional<timespec> rx_real);
    void on_tcp6(const std::uint8_t* data, std::size_t size, const Address& from, TimePoint rx,
                 std::optional<timespec> rx_real);
    // A UDP datagram received on the reserved source port.
    void on_udp_reply(const Address& from, std::uint16_t from_port, TimePoint rx,
                      std::optional<timespec> rx_real);

    // Expires probes and re-evaluates the stop rules.
    void on_timer(TimePoint now);
    void cancel();
    void fail(const std::string& error);

    // Earliest time something can change without input (a send becoming due
    // or a probe expiring); `now + 1 s` when nothing is scheduled.
    TimePoint next_wakeup(TimePoint now) const;
    bool finished() const;
    StopReason stop_reason() const;
    const std::string& error() const { return error_; }
    // The destination answered at or below every Unreachable: the same rule as
    // stop_reason(), so a target reply above a lower !N/!X/... is not "reached".
    bool reached() const { return dest_ttl_ != kNoTtl && dest_ttl_ <= unreach_ttl_; }
    int dest_ttl() const { return reached() ? dest_ttl_ : 0; }
    const CoreCounters& counters() const { return counters_; }

    // Rows that are final, strictly in TTL order without gaps.
    std::vector<HopRow> take_completed_rows();
    // After cancel()/fail(): every started row not yet released, in order, with
    // what it has (pending probes count neither as sent nor as lost).
    std::vector<HopRow> take_remaining_rows();
    // Responder addresses in order of first sighting, each reported once.
    std::vector<Address> take_new_responders();

    // Every row released so far, in TTL order; `late` keeps counting after
    // release, so build exported reports from this at the end.
    std::vector<HopRow> final_rows() const;
    int highest_started() const { return highest_started_; }
    bool serial_mode() const { return serial_; }

    // Exposed for tests.
    static double choose_rtt_ms(TimePoint tx, std::optional<timespec> tx_real, TimePoint rx,
                                std::optional<timespec> rx_real);
    // Lookahead: started TTLs whose first probe is unresolved, above the
    // highest TTL known to be resolved, are limited to this many. UDP uses
    // less: every overshoot probe that reaches the target costs one of its
    // rate-limited port-unreachable tokens (Linux: burst 6, 1/s), which back-to-back
    // runs need for the destination row itself.
    static constexpr int kLookahead = 3;
    static constexpr int kLookaheadUdp = 2;
    static constexpr int kMaxConsecutiveSendFailures = 500;
    static constexpr Millis kSendBackoff{10};

private:
    static constexpr int kNoTtl = std::numeric_limits<int>::max();

    // Voided: part of an ambiguous wave of UDP probes (open target port); it
    // counts neither as sent nor as lost and its TTL is probed again.
    enum class ProbeState : std::uint8_t { Sending, Pending, Answered, Expired, Cancelled, Failed, Voided };

    struct Reply {
        Address from;
        ReplyKind kind = ReplyKind::None;
        int icmp_type = -1;
        int icmp_code = -1;
        std::uint16_t mtu = 0;
        std::vector<MplsEntry> mpls;
        std::vector<InterfaceInfo> interfaces;
        double rtt_ms = 0;
        bool quoted = false;
        std::uint16_t quote_changes = 0;
        int quoted_ttl = -1;  // Time Exceeded only
    };

    struct Probe {
        int ttl = 0;
        std::uint16_t key = 0;
        ProbeState state = ProbeState::Sending;
        TimePoint tx{};
        std::optional<timespec> tx_real;
        bool ambiguous = false;    // pending when an unattributable UDP reply came
        bool provisional = false;  // expired before the full timeout
        Reply reply;
    };

    struct Hop {
        bool started = false;
        bool first_resolved = false;  // some probe answered or expired
        bool emitted = false;
        int sent = 0;
        int resolved = 0;             // answered + expired + cancelled, of sent probes
        int answered = 0;
        int expired = 0;
        int provisional = 0;          // expired probes still inside the full timeout
        int duplicates = 0;
        int late = 0;
        TimePoint last_tx{};
        TimePoint next_due{};         // earliest time for this TTL's next probe
        double max_rtt_ms = 0;
        std::vector<std::size_t> probes;  // indices in send order
    };

    void handle_icmp(const IcmpMessage& message, TimePoint rx, std::optional<timespec> rx_real);
    void handle_tcp(const TcpSegment& segment, TimePoint rx, std::optional<timespec> rx_real);
    int bound() const;
    bool complete(int ttl) const;
    bool eligible(int ttl) const;          // may receive another probe now (ignoring time)
    bool eligible_base(int ttl) const;
    bool can_start(int ttl) const;         // may start as a new TTL
    int base_ttl() const;
    int unresolved_above(int base) const;
    int unfinal_above(int ttl) const;      // sending, pending or provisional
    int lowest_open_above(int ttl) const;
    bool serial_blocked(int ttl) const;
    bool stop_deferred(int ttl) const;
    int active_count() const;
    void evaluate_gap();
    bool gap_finished() const;
    std::optional<int> pick_ttl(TimePoint now, TimePoint* earliest) const;
    void resolve(std::size_t index, Reply reply, TimePoint rx, std::optional<timespec> rx_real);
    void apply_stop_evidence(int ttl, const Reply& reply);
    void lower_bound_to(int ttl);
    void erase_pending(std::size_t index);
    void erase_provisional(std::size_t index);
    void void_probe(std::size_t index);
    std::optional<std::size_t> find_probe(std::uint16_t key) const;
    std::vector<double> higher_rtt_max() const;
    TimePoint deadline(const Probe& probe, const std::vector<double>& higher) const;
    HopRow build_row(int ttl) const;
    void release(int ttl, std::vector<HopRow>& out);
    void note_responder(const Address& addr);
    std::uint64_t next_random();

    CoreConfig cfg_;
    std::uint64_t rng_state_ = 0;
    std::vector<Probe> probes_;
    std::vector<Hop> hops_;             // index = TTL, [0] unused
    std::vector<std::size_t> pending_;  // probe indices in Pending state
    std::vector<std::size_t> provisional_;  // Expired probes inside the full timeout
    std::vector<std::optional<HopRow>> released_;  // index = TTL
    int highest_started_ = 0;
    int next_emit_ = 1;
    int dest_ttl_ = kNoTtl;
    int unreach_ttl_ = kNoTtl;
    int highest_te_ttl_ = 0;
    int last_reply_ttl_ = 0;
    bool gap_blocked_ = false;
    int gap_end_ = 0;
    bool serial_ = false;
    std::optional<std::size_t> sending_;
    TimePoint next_send_ = TimePoint::min();
    TimePoint first_tx_{};
    std::chrono::nanoseconds pacing_{};
    int consecutive_failures_ = 0;
    bool stopped_ = false;              // cancel() or fail()
    StopReason forced_reason_ = StopReason::None;
    std::string error_;
    CoreCounters counters_;
    std::vector<Address> seen_responders_;
    std::vector<Address> new_responders_;
};

}  // namespace trace

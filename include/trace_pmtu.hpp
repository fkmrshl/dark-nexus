#pragma once

// Path MTU discovery along a finished trace: a second, short phase that sends
// full-size datagrams of the same flow one at a time and learns from "too big"
// errors (RFC 1191 / RFC 8201) or, when routers drop large packets silently,
// from which sizes still get an answer (RFC 4821 idea). Like TraceCore it is a
// pure state machine: no sockets, the caller passes time in.

#include "trace_core.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace trace {

enum class PathMtuStatus : std::uint8_t {
    Skipped,    // not run
    Ok,         // `mtu` passed and nothing larger can (or it is the interface MTU)
    BlackHole,  // packets of `failed` bytes vanish without a "too big" error
    Unknown,    // no answer to this phase, or to any larger probe (a filter rather than a link MTU)
    Incomplete, // ended before the search was over
};
const char* path_mtu_status_name(PathMtuStatus status);

// One router that reported "too big": the link after it carries `mtu` bytes.
struct MtuLimit {
    Address from;
    std::uint32_t mtu = 0;  // 0: the router did not say (RFC 792)
};

struct PathMtuResult {
    PathMtuStatus status = PathMtuStatus::Skipped;
    std::uint32_t mtu = 0;            // largest datagram that got through; 0 when Unknown or Incomplete
    std::uint32_t failed = 0;         // smallest size that did not; 0 none
    std::uint32_t interface_mtu = 0;  // size the search started from
    int ttl = 0;                      // measured up to this hop
    int probes = 0;
    std::vector<MtuLimit> limits;     // in order of discovery
};

struct PathMtuConfig {
    CoreConfig flow;               // the finished trace's flow: addresses, ports, identifiers
    int ttl = 0;                   // hop that answers: the destination or the last router
    std::vector<Address> responders;  // who answered there; a rejection by anyone else proves nothing
    std::uint32_t first_size = 0;  // MTU of the outgoing interface
    Millis wait{1000};             // per probe
    Millis spacing{0};             // least time between two probes
    TimePoint start{};             // no probe before this time
};

struct SizedProbe {
    std::size_t index = 0;
    std::vector<std::uint8_t> packet;
};

class PathMtu {
public:
    explicit PathMtu(const PathMtuConfig& config);

    std::optional<SizedProbe> next_probe(TimePoint now);
    void on_sent(std::size_t index, TimePoint now);
    // The kernel refused the datagram as larger than the interface MTU.
    void on_send_too_big(std::size_t index, TimePoint now);
    // Any other send error. `transient`: the same probe is tried again later.
    void on_send_failed(std::size_t index, TimePoint now, bool transient);

    // Each returns true when the reply belongs to this phase.
    bool on_icmp(const IcmpMessage& message, TimePoint now);
    bool on_tcp(const TcpSegment& segment, TimePoint now);
    bool on_udp_reply(const Address& from, std::uint16_t from_port, TimePoint now);

    void on_timer(TimePoint now);
    // Ends the phase now with what is known.
    void stop();
    bool finished() const { return finished_; }
    TimePoint next_wakeup(TimePoint now) const;
    const PathMtuResult& result() const { return result_; }

    // Keys used by this phase follow the trace's own (see kMaxProbeRecords).
    static constexpr int kMaxProbes = 48;
    static constexpr int kTries = 3;
    static constexpr Millis kBackoff{10};
    static constexpr int kMaxSendRetries = 100;

private:
    static_assert(static_cast<std::size_t>(kMaxProbes) <= kMaxSizedProbes);
    struct Probe {
        std::uint32_t size = 0;
        std::uint16_t key = 0;
        std::uint32_t tcp_seq = 0;
        std::uint32_t tcp_payload = 0;
    };

    std::optional<std::size_t> match_quote(const QuotedProbe& quote) const;
    std::optional<std::size_t> match_key(std::uint16_t key) const;
    bool from_measured_hop(const Address& from) const;
    void answered(std::uint32_t size, TimePoint now);
    void too_big(std::uint32_t size, std::uint32_t mtu, const Address& from, TimePoint now);
    void silent(std::uint32_t size, TimePoint now);
    std::uint32_t upper() const;           // smallest size known to fail (above lowest_ok_)
    bool upper_is_silent() const;
    void choose(TimePoint now);
    void conclude();
    void finish(bool completed);

    PathMtuConfig cfg_;
    PathMtuResult result_;
    std::uint32_t base_size_ = 0;     // the trace's own probe size: must be answered
    std::uint32_t floor_ = 0;         // smaller MTUs in a message are not credible
    std::uint32_t lowest_ok_ = 0;     // largest size answered (0: none yet)
    std::uint32_t too_big_size_ = 0;  // smallest size refused with an error (0: none)
    std::uint32_t told_mtu_ = 0;      // last credible MTU from a router
    std::vector<std::uint32_t> silent_sizes_;
    std::uint32_t confirmed_ = 0;     // silent size tested a second time
    std::vector<Probe> probes_;
    std::uint32_t size_ = 0;          // size being tested
    int tries_ = 0;                   // probes of that size sent
    int send_retries_ = 0;
    bool sending_ = false;
    bool outstanding_ = false;
    TimePoint deadline_{};
    TimePoint not_before_{};
    bool finished_ = false;
};

}  // namespace trace

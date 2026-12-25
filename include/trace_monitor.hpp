#pragma once

// Continuous mode: after a trace has found the path, every hop is probed once
// per cycle with the trace's own flow, and running statistics are kept (as mtr
// does). Follows the path when it gets longer or shorter and records when a
// hop answers from another address. Memory is bounded for any run time. Like
// TraceCore a pure state machine: no sockets, the caller passes time in.

#include "trace_core.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <vector>

namespace trace {

struct MonitorConfig {
    CoreConfig flow;        // the finished trace's flow; probe_interval is the cycle length
    int last_ttl = 0;       // the destination's hop, or the last one that answered
    bool reached = false;   // last_ttl is the destination
    double target_rtt_ms = 0;  // of the trace; tells which probe UDP data answers
    std::uint64_t cycles = 0;  // 0: until stop()
    TimePoint start{};
};

// Running RTT statistics in constant memory (Welford).
class RttStats {
public:
    void add(double rtt_ms);
    std::uint64_t count() const { return count_; }
    double last_ms() const { return last_; }  // -1 without samples
    double min_ms() const { return min_; }
    double max_ms() const { return max_; }
    double mean_ms() const { return mean_; }
    double stddev_ms() const;
    double jitter_ms() const;  // mean |difference| of consecutive RTTs

private:
    std::uint64_t count_ = 0;
    double last_ = -1.0;
    double min_ = 0;
    double max_ = 0;
    double mean_ = 0;
    double m2_ = 0;  // sum of squared deviations
    double jitter_sum_ = 0;
};

struct MonitorAddress {
    Address addr;
    std::uint64_t replies = 0;
    RttStats rtt;
    ReplyKind kind = ReplyKind::None;  // of its latest reply
    int icmp_type = -1;
    int icmp_code = -1;
};

struct MonitorHop {
    int ttl = 0;
    bool active = false;         // still part of the path
    bool reached = false;        // the target answered here (latest reply)
    std::uint64_t sent = 0;      // answered or timed out
    std::uint64_t received = 0;
    RttStats rtt;                // of all replies
    Address current;             // of the latest reply
    ReplyKind kind = ReplyKind::None;
    int icmp_type = -1;
    int icmp_code = -1;
    std::vector<MonitorAddress> addresses;  // most replies first, at most kMaxAddresses
    double loss_pct() const {
        return sent == 0U ? 0.0 : 100.0 * static_cast<double>(sent - received) / static_cast<double>(sent);
    }
};

// A hop started to answer from another address.
struct MonitorChange {
    std::uint64_t cycle = 0;  // 1 = first
    int ttl = 0;
    Address before;
    Address after;
};

class TraceMonitor {
public:
    explicit TraceMonitor(const MonitorConfig& config);

    std::optional<OutgoingProbe> next_probe(TimePoint now);
    void on_sent(std::size_t index, TimePoint now);
    void on_send_failed(std::size_t index, TimePoint now, bool transient);

    // Each returns true when the reply belongs to this phase, also when it
    // came too late to count.
    bool on_icmp(const IcmpMessage& message, TimePoint now);
    bool on_tcp(const TcpSegment& segment, TimePoint now);
    bool on_udp_reply(const Address& from, std::uint16_t from_port, TimePoint now);

    void on_timer(TimePoint now);
    void stop() { finished_ = true; }
    // Starts the statistics over (the live table's reset key); the path and
    // its recorded changes stay. Probes still out count after the reset.
    void reset_stats();
    bool finished() const { return finished_; }
    bool failed() const { return failed_; }
    TimePoint next_wakeup(TimePoint now) const;

    std::uint64_t cycle() const { return cycle_; }  // cycles started
    std::vector<MonitorHop> hops() const;           // probed at least once, by TTL
    const std::vector<MonitorChange>& changes() const { return changes_; }
    std::uint64_t change_count() const { return change_count_; }
    // Is the target at the end of the path? By the last hop's latest reply, or
    // as the trace found it while there is no result yet.
    bool reached() const;
    bool measured() const { return measured_; }  // every hop of the path has had a result
    int last_ttl() const { return last_ttl_; }
    std::vector<Address> take_new_addresses();

    static constexpr std::size_t kSlots = 4096;  // probes in flight; also the keys in use
    static constexpr std::size_t kMaxAddresses = 16;
    static constexpr std::size_t kMaxChanges = 100;
    static constexpr Millis kBackoff{10};
    static constexpr int kMaxSendRetries = 500;

private:
    struct Slot {
        std::uint64_t serial = 0;  // number of the probe that used it last
        int ttl = 0;
        bool pending = false;
        TimePoint tx{};
    };
    std::uint16_t key(std::size_t slot) const;
    std::uint32_t tcp_seq(std::uint64_t serial) const;
    std::optional<std::size_t> match_key(std::uint16_t key) const;
    std::optional<std::size_t> match_tcp(std::uint32_t seq) const;
    std::optional<std::size_t> match_quote(const QuotedProbe& quote) const;
    void answer(std::size_t slot, const Address& from, ReplyKind kind, int type, int code, TimePoint now);
    void follow_path(int ttl, bool target);
    void drop_settled();
    void check_measured();

    MonitorConfig cfg_;
    std::vector<Slot> slots_;
    std::deque<std::size_t> order_;  // slots in send order; answered ones leave lazily
    std::vector<MonitorHop> hops_;  // index = TTL, [0] unused
    std::uint64_t serial_ = 0;    // probes sent
    std::uint64_t data_from_ = 0;  // UDP data answers this probe or a later one
    double data_rtt_ms_ = 0;      // of the latest data
    TimePoint data_at_{};         // when the latest data came
    TimePoint data_due_{};        // data before this repeats it, unless a later probe is out
    std::uint64_t cycle_ = 0;
    int next_ttl_ = 1;            // next hop of this cycle; past last_ttl_: the cycle is sent
    int last_ttl_ = 0;
    bool follow_ = false;         // the target was seen: a router at the last hop means a longer path
    TimePoint next_cycle_{};      // when the next cycle may start
    TimePoint next_send_{};
    std::chrono::nanoseconds pacing_{};
    std::vector<MonitorChange> changes_;
    std::uint64_t change_count_ = 0;
    std::vector<Address> seen_;
    std::vector<Address> fresh_;
    bool sending_ = false;
    int send_retries_ = 0;
    bool measured_ = false;
    int reset_ttl_ = 0;           // hops up to here stay listed after a reset
    bool finished_ = false;
    bool failed_ = false;
};

}  // namespace trace

#pragma once

// Parallel paths behind per-flow load balancers: after a trace, every hop is
// probed with more flows until its set of addresses is complete with 95%
// confidence (the stopping rule of the Multipath Detection Algorithm, applied
// per hop as in MDA-Lite). A flow is a source port (UDP, TCP) or an ICMP
// checksum, plus the IPv6 flow label; the destination port never changes.
// Consecutive hops use the same flows, which gives the links between them; a
// link no flow has shown yet is measured with one more probe.
// Like TraceCore a pure state machine: no sockets, the caller passes time in.

#include "trace_core.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

namespace trace {

struct PathNode {
    Address addr;
    int flows = 0;             // answered flows that passed it
    bool end = false;          // flows end here: the target, or a Destination Unreachable
    bool reached = false;      // the target answered
    double min_ms = 0;
    std::vector<Address> next;  // addresses the same flows meet one hop further
    // Everything distinct this address sent, not only the latest reply: a
    // router can be entered through several interfaces or label-switched paths.
    std::vector<std::vector<MplsEntry>> mpls;
    std::vector<InterfaceInfo> interfaces;
};

struct PathHop {
    int ttl = 0;
    int probes = 0;
    int flows = 0;          // answered flows
    bool complete = false;  // the stopping rule was met
    std::vector<PathNode> nodes;  // most flows first; empty for a silent hop
};

struct PathsResult {
    bool measured = false;
    bool complete = false;  // every hop complete or silent; not cut short
    int flows = 0;          // different flows used
    int probes = 0;
    int routes = 0;         // different routes seen, a lower bound
    std::vector<PathHop> hops;
};

struct PathFinderConfig {
    CoreConfig flow;                   // the finished trace's flow (flow 0 here)
    std::vector<std::uint16_t> sports;  // UDP, TCP: reserved source ports of flows 1, 2, ...
    int last_ttl = 0;                  // the destination's hop, or the last one that answered
    bool reached = false;              // last_ttl is the destination: longer paths are followed further
    bool udp_data = false;             // the target answers with data, see on_udp_reply()
    Millis wait{1000};                 // per probe
    TimePoint start{};
};

struct PathProbe {
    std::size_t index = 0;
    std::size_t flow = 0;
    int ttl = 0;
    ProbePacket packet;
};

class PathFinder {
public:
    explicit PathFinder(const PathFinderConfig& config);

    std::optional<PathProbe> next_probe(TimePoint now);
    void on_sent(std::size_t index, TimePoint now);
    void on_send_failed(std::size_t index, TimePoint now, bool transient);

    // Each returns true when the reply belongs to this phase.
    bool on_icmp(const IcmpMessage& message, TimePoint now);
    bool on_tcp(const TcpSegment& segment, TimePoint now);
    // `local_port`: the source port of the flow that got the datagram.
    bool on_udp_reply(const Address& from, std::uint16_t from_port, std::uint16_t local_port, TimePoint now);

    void on_timer(TimePoint now);
    // Ends the phase now with what is known.
    void stop();
    bool finished() const { return finished_; }
    TimePoint next_wakeup(TimePoint now) const;
    PathsResult result() const;
    // Router and target addresses in order of first sighting, each once.
    std::vector<Address> take_new_addresses();

    // Answered flows needed before `addresses` addresses count as all (95%).
    static int flows_needed(std::size_t addresses);

    static constexpr std::size_t kMaxFlows = 96;  // enough for 16 addresses
    static constexpr int kProbesPerFlow = 3;      // at most, per answered flow a hop or its neighbours need
    static constexpr int kSilentFlows = 6;        // unanswered flows that make a hop silent
    // Unanswered probes of one flow, and flows with that many, that stand for a
    // silent router beside others that answer.
    static constexpr int kSilentTries = 2;
    static constexpr int kSilentProof = 3;
    static constexpr Millis kBackoff{10};
    static constexpr int kMaxSendRetries = 100;

private:
    enum class State : std::uint8_t { None, Pending, Answered, Silent };
    struct Seen {  // one flow at one hop
        State state = State::None;
        bool end = false;
        bool reached = false;
        int probes = 0;
        double rtt_ms = 0;
        Address addr;
    };
    struct Extras {
        std::vector<std::vector<MplsEntry>> mpls;
        std::vector<InterfaceInfo> interfaces;
    };
    struct Hop {
        std::vector<Seen> flows;
        int probes = 0;
        TimePoint next_due{};
        std::map<Address::Bytes, Extras> extras;
    };
    struct Probe {
        int ttl = 0;
        std::size_t flow = 0;
        bool sent = false;
        bool pending = false;
        TimePoint tx{};
    };
    struct Tally {
        std::vector<Address> nodes;
        std::vector<Address> doubtful;  // ended paths behind silence, but too few to be confirmed()
        int answered = 0;               // confirmed() only
        int pending = 0;
        int silent = 0;
        std::size_t width() const { return nodes.size() + doubtful.size(); }
    };

    std::uint16_t sport(std::size_t flow) const;
    std::uint32_t tcp_seq(std::size_t index) const;
    bool valid(int ttl, std::size_t flow) const;  // the flow does not end before this hop
    bool eligible(int ttl, std::size_t flow) const;
    bool hungry(int ttl) const;
    bool lacking(int ttl) const;
    Tally tally(int ttl) const;
    int needed(int ttl) const;
    std::optional<std::size_t> pick_flow(int ttl) const;
    // The flow to send at this hop next, ignoring time; none: nothing (more) to send now.
    std::optional<std::size_t> want(int ttl) const;
    std::optional<std::size_t> unlinked(int ttl) const;
    std::optional<std::size_t> unconfirmed(int ttl) const;
    bool confirmed(int ttl, std::size_t flow) const;
    bool heard(int ttl) const;  // some flow got an answer here
    bool ended(int ttl, const Address& addr) const;  // for some flow, with this answer
    bool idle() const;                               // nothing is being sent or in flight
    TimePoint sendable(int ttl) const;
    void release(std::size_t index, TimePoint at);
    void answer(std::size_t index, const Address& from, bool end, bool reached, const std::vector<MplsEntry>* mpls,
                const std::vector<InterfaceInfo>* interfaces, TimePoint now);
    std::optional<std::size_t> match_key(std::uint16_t key) const;
    std::optional<std::size_t> match_quote(const QuotedProbe& quote) const;
    std::optional<std::size_t> match_tcp(std::uint32_t seq) const;
    void refresh();

    PathFinderConfig cfg_;
    std::size_t flow_count_ = 0;
    int last_ttl_ = 0;
    std::vector<Hop> hops_;       // index = TTL, [0] unused
    std::vector<int> flow_end_;   // TTL where the flow ends
    // UDP only, see on_udp_reply(): the flow's probe in flight, and when the
    // next one may go.
    std::vector<std::optional<std::size_t>> flow_probe_;
    std::vector<TimePoint> flow_due_;
    std::vector<bool> flow_used_;
    std::vector<Probe> probes_;
    std::vector<std::optional<std::size_t>> wanted_;  // per TTL, see want()
    std::vector<Address> seen_;
    std::vector<Address> fresh_;
    bool sending_ = false;
    int send_retries_ = 0;
    std::chrono::nanoseconds pacing_{};
    TimePoint next_send_{};
    bool finished_ = false;
    bool cut_short_ = false;
};

}  // namespace trace

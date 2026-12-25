#pragma once

// Runs one traceroute: opens the sockets (one IP_HDRINCL send socket, one raw
// ICMP receive socket, a raw TCP receive socket in TCP mode and a bound socket
// that reserves the UDP/TCP source port), drives TraceCore, then PathMtu and
// PathFinder, then TraceMonitor, and the c-ares Enricher from a single poll
// loop and reports rows as they become final.

#include "trace_core.hpp"
#include "trace_enrich.hpp"
#include "trace_monitor.hpp"
#include "trace_multipath.hpp"
#include "trace_pmtu.hpp"

#include <atomic>
#include <functional>
#include <string>
#include <vector>

namespace trace {

struct TraceRequest {
    std::uint8_t protocol = kProtoIcmp;
    Address target;  // IPv4 or IPv6, without a zone
    std::uint16_t dport = 33434;
    int max_hops = 40;
    int probes = 3;
    int window = 16;
    Millis probe_interval{1000};
    double rate = 25.0;
    Millis timeout{2000};
    int gap_limit = 5;
    bool dont_fragment = true;
    bool path_mtu = true;     // measure the path MTU after the trace
    bool find_paths = false;  // then look for parallel paths with more flows
    bool continuous = false;  // then keep probing every hop once per probe_interval
    std::uint64_t cycles = 0;  // of the continuous mode; 0: until cancelled
    EnrichOptions enrich;
};

// Enrichment for each responder of a row, in the row's responder order.
struct ResponderInfo {
    std::string hostname;
    std::string asn;
};

struct RowReport {
    HopRow row;
    std::vector<ResponderInfo> info;
};

// State of the continuous mode.
struct MonitorReport {
    std::uint64_t cycles = 0;
    double seconds = 0;
    int last_ttl = 0;
    bool reached = false;
    bool measured = false;                              // every hop of the traced path at least once
    std::vector<MonitorHop> hops;                       // the current path
    std::vector<std::vector<ResponderInfo>> info;       // per hop and address
    std::vector<MonitorChange> changes;                 // the first ones
    std::uint64_t change_count = 0;                     // all of them
    std::string error;                                  // why it ended early
};

struct TraceOutcome {
    StopReason reason = StopReason::None;
    std::string error;
    bool reached = false;
    int dest_ttl = 0;
    CoreCounters counters;
    bool serial_mode = false;
    std::vector<RowReport> rows;  // final rows, with enrichment known at the end
    double duration_ms = 0;
    std::string enrich_error;
    PathMtuResult path_mtu;  // its limits are also in the rows of their routers
    PathsResult paths;
    std::string paths_error;  // why the search could not start
    std::vector<std::vector<ResponderInfo>> path_info;  // per hop and node of `paths`
    std::optional<MonitorReport> monitor;  // continuous mode, when any hop answered the trace
};

using RowSink = std::function<void(const RowReport&)>;
using MonitorSink = std::function<void(const MonitorReport&)>;

// Throws std::runtime_error when the kernel has no route to the target (no
// packet is sent), so callers can fail before printing anything.
void check_route(const Address& target, std::uint16_t port);

// Throws std::runtime_error when the sockets cannot be set up (no raw socket
// permission, no route) or without a target. Errors during the run end it with StopReason::Error.
// The monitor sink gets the state of the continuous mode about twice a second.
// Cancelling during that mode ends it normally: the stop reason stays the trace's.
TraceOutcome run_trace(const TraceRequest& request, const RowSink& sink, const std::atomic<bool>& cancelled,
                       const MonitorSink& monitor_sink = {});

}  // namespace trace

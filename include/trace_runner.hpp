#pragma once

// Runs one traceroute: opens the sockets (one IP_HDRINCL send socket, one raw
// ICMP receive socket, a raw TCP receive socket in TCP mode and a bound socket
// that reserves the UDP/TCP source port), drives TraceCore, then PathMtu and
// PathFinder, and the c-ares Enricher from a single poll loop and reports rows as they become
// final.

#include "trace_core.hpp"
#include "trace_enrich.hpp"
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
};

using RowSink = std::function<void(const RowReport&)>;

// Throws std::runtime_error when the sockets cannot be set up (no raw socket
// permission, no route) or without a target. Errors during the run end it with StopReason::Error.
TraceOutcome run_trace(const TraceRequest& request, const RowSink& sink, const std::atomic<bool>& cancelled);

}  // namespace trace

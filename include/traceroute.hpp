#pragma once

#include <cstdint>
#include <string>

// Traceroute options. The engine (trace_runner) sends every probe from one
// raw socket with a fixed flow per run (Paris traceroute), paces probes
// globally and per TTL, and streams each hop as soon as it is final.
struct TraceConfig {
    std::string target;
    int max_hops          = 40;    // 1..255
    int queries_per_hop   = 3;     // probes per hop, 1..10
    int timeout_ms        = 2000;  // a probe without reply counts as lost after this
    int parallel_hops     = 16;    // TTLs in flight, 1..32
    int probe_interval_ms = 1000;  // between probes of one hop, 0..60000
    int rate              = 25;    // probes per second overall, 1..1000
    int gap_limit         = 5;     // stop after this many silent hops in a row, 1..255
    int dst_port          = 33434; // UDP/TCP destination port (the CLI uses 80 for TCP)
    int dns_timeout_ms    = 2000;  // per reverse-DNS / ASN lookup
    bool resolve_dns      = true;
    bool detect_mtu       = true;
    bool find_paths       = false; // look for parallel paths (ECMP) with more flows
    bool filter_map       = false; // trace with ICMP, UDP and TCP and compare where each ends
    bool continuous       = false; // after the trace probe every hop once per interval
    std::uint64_t cycles  = 0;     // of the continuous mode; 0: until Ctrl-C
    std::string compare_with;      // JSON report of an earlier trace
    bool show_jitter      = true;
    bool show_loss        = true;
    bool as_lookup        = true;
    // Ping / UDP sockets and their error queues instead of raw sockets: set
    // by --unprivileged, or by traceroute() itself without CAP_NET_RAW.
    bool unprivileged     = false;
    enum Protocol { ICMP, UDP, TCP_SYN } protocol = ICMP;
};

void traceroute(const std::string& target);
void traceroute(const std::string& target, const TraceConfig& config);

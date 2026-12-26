#pragma once

#include <iostream>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <memory>
#include <set>
#include <atomic>
#include <future>
#include <queue>
#include <condition_variable>
#include <functional>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <map>
#include <algorithm>
#include <numeric>
#include <cstring>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <cmath>
#include <regex>
#include <chrono>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#include <ares.h>
#include <sys/select.h>
#include <random>
#include <unordered_set>
#include <unordered_map>
#include <optional>

#include "version.hpp"
#include "colors.hpp"
#include "logger.hpp"
#include "subdomain_profile.hpp"
#include "traceroute.hpp"
#include "thread_pool.hpp"

struct FdGuard {
    int fd;
    explicit FdGuard(int f) : fd(f) {}
    ~FdGuard() { if (fd >= 0) close(fd); }
    FdGuard(const FdGuard&) = delete;
    FdGuard& operator=(const FdGuard&) = delete;
    FdGuard(FdGuard&& o) noexcept : fd(o.fd) { o.fd = -1; }
    FdGuard& operator=(FdGuard&& o) noexcept {
        if (this != &o) {
            if (fd >= 0) close(fd);
            fd = o.fd;
            o.fd = -1;
        }
        return *this;
    }
    int release() { int f = fd; fd = -1; return f; }
    int get() const { return fd; }
};

struct PortEntry {
    int port = 0;
    std::string protocol;
    std::string service;
    std::string banner;
    std::string version;
    std::string risk;
    int latency_ms = 0;
    bool tls = false;
    std::string tls_version;
    std::string tls_cn;
    bool tls_expired = false;
    std::vector<std::string> vulns;
    std::string tls_cipher;
    std::string tls_issuer;
    std::string tls_expiry;
    std::vector<std::string> tls_sans;
    bool tls_self_signed = false;
    bool http = false;
    int http_status_code = 0;
    std::string http_server;
    std::string http_powered_by;
    std::string http_title;
    std::string http_redirect_location;
    bool http_hsts = false;
    bool http_csp = false;
    bool http_x_frame = false;
    std::vector<std::string> http_interesting_paths;
    // In-memory merge metadata for a fresh assessment with no significant hints.
    bool vulns_checked = false;
};

struct PortScanReport {
    std::string protocol;
    std::size_t open_count = 0;
    std::size_t scanned_count = 0;
    std::vector<int> filtered_ports;
    std::vector<int> error_ports;
    double total_time_s = 0.0;
    int ports_per_sec = 0;
};

struct SubdomainHttpObservation {
    std::string requested_url, effective_url, method, error, primary_ip;
    bool dns_pinned = false;
    long http_code = 0;
    int transport_code = -1;
    bool success = false, cancelled = false, timed_out = false, truncated = false;
    bool callback_failed = false, headers_complete = false, body_complete = false;
};

struct SubEntry {
    std::string sub;
    std::vector<std::string> ips;
    std::vector<std::string> ipv6;
    std::string cname;
    std::string http_code;
    std::string server;
    std::string waf, waf_confidence;
    std::string cname_service, cname_service_status;
    std::string language;
    std::string cms;
    std::string source;
    std::vector<std::string> stack, discovery_sources;
    std::string doh_fallback;
    std::string title;
    bool takeover_possible = false;
    bool wildcard_match = false;
    std::string dns_status = "resolved";
    std::string ipv4_status;
    std::string ipv6_status;
    std::string ipv4_error;
    std::string ipv6_error;
    std::vector<SubdomainHttpObservation> http_observations;
};

// One MPLS label stack entry quoted in an ICMP extension (RFC 4950).
struct TraceMplsLabel {
    uint32_t label = 0;
    int tc = 0;
    bool bottom = false;
    int ttl = 0;
};

// One RFC 5837 interface information object (the router's interface for a role).
struct TraceInterfaceInfo {
    std::string role;        // "incoming", "sub-ip", "outgoing", "next-hop"
    int64_t ifindex = -1;    // -1 when not sent
    std::string addr;        // "" when not sent; IPv4 dotted or IPv6 text
    std::string name;        // raw, as received ("" when not sent); sanitize before display
    int64_t mtu = -1;        // -1 when not sent
};

// One address that answered probes of a hop. Several appear when a router
// balances per packet or answers from different interfaces.
struct TraceResponder {
    std::string addr;
    std::string hostname;
    std::string asn;
    int replies = 0;
    std::vector<double> rtts_ms;  // in probe send order
    double min_rtt_ms = 0.0;
    double avg_rtt_ms = 0.0;
    double max_rtt_ms = 0.0;
    double stddev_ms = 0.0;
    double jitter_ms = 0.0;
    std::string reply;            // time-exceeded, echo-reply, port-unreachable, ...
    int icmp_type = -1;
    int icmp_code = -1;
    std::vector<TraceMplsLabel> mpls;
    std::vector<TraceInterfaceInfo> interfaces;
    int quotes = 0;                          // replies that quoted the probe (ICMP errors)
    std::vector<std::string> quote_changes;  // probe fields a quote showed rewritten: tos, ip_id, df, length,
                                             // flow_label, checksum, tcp_seq, source
    int quoted_ttl = -1;                     // TTL in the latest Time Exceeded quote; -1 without one
};

// One probe of a hop, in send order.
struct TraceProbe {
    double at_ms = 0.0;           // sent this long after the first probe of the trace
    double rtt_ms = -1.0;         // -1: no answer
};

struct TraceHop {
    int ttl = 0;
    std::string addr;             // primary responder (most replies); "" without replies
    std::string hostname;
    double avg_rtt_ms = -1.0;     // of the primary responder; -1 without replies
    double loss_pct = 0.0;
    std::string asn;
    int sent = 0;                 // probes that were answered or timed out
    int received = 0;
    int late = 0;                 // replies after the hop was reported
    int duplicates = 0;
    double min_rtt_ms = -1.0;     // primary responder; -1 without replies
    double max_rtt_ms = -1.0;
    double jitter_ms = -1.0;
    bool reached = false;         // the destination answered at this hop
    std::string annotation;       // "!H", "!N", "!X", ... (Destination Unreachable)
    int mtu = 0;                  // of the link after this router, when it limits the path; 0 otherwise
    std::vector<TraceResponder> responders;
    std::vector<TraceProbe> probe_log;  // the `sent` probes; empty in the continuous mode and older reports
};

// How a traceroute ran and why it stopped.
// One conclusion of the trace analyzer (src/trace_analyze.cpp).
struct TraceFinding {
    int ttl = 0;                  // first hop it is about; 0 = the whole trace
    std::string kind;             // loss, rate_limited, late, silent_hop, rtt_spike, rtt_jump, several_addresses, mtu_black_hole, middlebox, tunnel
    std::string severity;         // info, warning
    std::string text;             // one sentence
};

struct TraceAnalysis {
    // clean, loss, filtered, unreachable, not_reached, no_reply, incomplete; "" = not analyzed
    std::string verdict;
    std::string summary;
    std::vector<TraceFinding> findings;
};

// A router that reported "packet too big".
struct TraceMtuLimit {
    std::string addr;
    int ttl = 0;                  // its hop; 0 when it is not in the hop table
    int mtu = 0;                  // of the link after it; 0 when it did not say
};

// Path MTU, measured with full-size datagrams after the hops.
struct TracePathMtu {
    std::string status;           // ok, black_hole, unknown, incomplete, skipped; "" in older reports
    int mtu = 0;                  // largest datagram that got through; 0 when unknown
    int failed = 0;               // smallest one that did not; 0 when none failed
    int interface_mtu = 0;
    int ttl = 0;                  // measured up to this hop
    int probes = 0;
    std::vector<TraceMtuLimit> limits;
};

// One address of a hop found by the path search (--paths).
struct TracePathNode {
    std::string addr;
    std::string hostname;
    std::string asn;
    int flows = 0;                // flows that passed it
    bool reached = false;         // it is the target
    double min_rtt_ms = 0.0;
    std::vector<std::string> next;                   // addresses the flows met one hop further
    std::vector<std::vector<TraceMplsLabel>> mpls;   // every distinct label stack
    std::vector<TraceInterfaceInfo> interfaces;      // every distinct RFC 5837 interface
};

struct TracePathHop {
    int ttl = 0;
    int probes = 0;
    int flows = 0;                // flows that got an answer
    bool complete = false;        // all addresses found, with 95% confidence
    std::vector<TracePathNode> nodes;  // empty: silent hop
};

// Parallel paths behind load balancers, found by probing with more flows.
struct TracePaths {
    std::string status;           // complete, partial, failed, skipped; "" in older reports
    std::string error;
    int flows = 0;
    int probes = 0;
    int routes = 0;               // different routes seen, a lower bound
    std::vector<TracePathHop> hops;
};

// Continuous mode (--continuous): the hop table then holds its totals.
struct TraceMonitorChange {
    uint64_t cycle = 0;
    int ttl = 0;                  // this hop answered from another address
    std::string before;
    std::string after;
};

struct TraceMonitorReport {
    uint64_t cycles = 0;          // 0: the mode was not used
    double seconds = 0.0;
    uint64_t change_count = 0;    // `changes` holds the first ones
    std::vector<TraceMonitorChange> changes;
    std::string error;            // why it ended early
};

struct TraceReport {
    std::string address;          // resolved target
    std::string protocol;         // icmp, udp, tcp
    int port = 0;                 // destination port (UDP/TCP)
    int max_hops = 0, probes = 0, parallel_hops = 0, probe_interval_ms = 0, timeout_ms = 0, gap_limit = 0;
    int rate = 0;
    std::string stop_reason;      // destination, unreachable, gap_limit, max_hops, target_lost (--continuous), cancelled, error
    std::string error;
    bool reached = false;
    int destination_ttl = 0;      // 0 when not reached
    double duration_ms = 0.0;
    uint64_t probes_sent = 0, send_retries = 0, replies = 0, unmatched = 0, duplicates = 0, late = 0,
             udp_unattributed = 0;
    bool serial_mode = false;     // open UDP port: probes above the last router sent one at a time
    bool unprivileged = false;    // no raw sockets: no MPLS / RFC 5837 data, router quotes not seen
    std::string enrichment_error;
    TracePathMtu path_mtu;
    TracePaths paths;
    TraceMonitorReport monitor;
    TraceAnalysis analysis;
};

// Which protocols get through to a target (--filtermap).
struct TraceFilterHop {
    int ttl = 0;
    std::string addr;             // "" when silent
    std::string annotation;
    bool reached = false;
};

struct TraceFilterRun {
    std::string protocol;         // icmp, udp, tcp
    int port = 0;
    // reached, rejected, unreachable, silent (nothing after hop `ttl`), not_reached (hop limit), no_reply, incomplete
    std::string outcome;
    int ttl = 0;                  // where it ends: the target, the rejecting router or the last one that answered
    std::string addr;
    std::string annotation;
    std::vector<TraceFilterHop> hops;
};

struct TraceFilterMap {
    std::string summary;
    std::vector<std::string> findings;
    std::vector<TraceFilterRun> runs;
};

// What changed since an earlier trace (--compare).
struct TraceChange {
    std::string kind;             // settings, target, length, filter, hop_*, rtt, loss, mtu
    int ttl_before = 0;           // 0: not about one hop
    int ttl_after = 0;
    std::string text;
};

struct TraceDiff {
    std::string summary;
    std::string baseline;         // start time of the earlier trace
    std::vector<TraceChange> changes;
};

// Generated candidates skipped before any candidate DNS query, by reason.
struct SubdomainSkipStats {
    uint64_t wildcard = 0;       // confirmed wildcard scope
    uint64_t probe_failure = 0;  // wildcard probes failed or returned no result after retries
    uint64_t inconclusive = 0;   // probes completed but evidence was inconsistent
    uint64_t unprobeable = 0;    // probe names would exceed DNS name limits
    uint64_t scope_limit = 0;    // scope beyond the wildcard scope budget
};
struct SubdomainWildcardScopeStats {
    uint64_t total = 0, clear = 0, wildcard = 0, probe_failure = 0, inconclusive = 0,
             unprobeable = 0, cancelled = 0, limit = 0;
    bool limit_reached = false;
};

struct SubdomainTransientFailureStats {
    uint64_t timeout_queries = 0;
    uint64_t servfail_queries = 0;
    uint64_t refused_queries = 0;
    uint64_t other_queries = 0;
    uint64_t deadline_queries = 0;
};

struct SubdomainWildcardRetryStats {
    uint64_t retry_batches = 0;
    uint64_t retry_probes = 0;
    uint64_t recovered_probes = 0;
    uint64_t timeout_queries = 0;
    uint64_t resolver_error_queries = 0;
    uint64_t deadline_queries = 0;
};

struct SubdomainWordlistStats {
    std::string source;
    std::string path;
    std::optional<uint64_t> size_bytes;
    uint64_t lines_read = 0;
};

struct SubdomainDnsStats {
    uint64_t candidate_checks = 0, incomplete_checks = 0, partial_checks = 0;
    uint64_t ipv4_failed_checks = 0, ipv6_failed_checks = 0;
    uint64_t dropped_observations = 0, dropped_addresses = 0;
    uint64_t retry_checks = 0, recovered_checks = 0;
    uint64_t submitted_queries = 0, unattempted_queries = 0, deadline_queries = 0;
    uint64_t temporary_failures = 0, batches = 0, retry_batches = 0, elapsed_ms = 0;
    int concurrency_initial = 0, concurrency_min = 0, concurrency_final = 0;
    bool stopped_early = false;
    std::string stop_reason;
    SubdomainSkipStats skipped_candidates;
    SubdomainWildcardScopeStats wildcard_scopes;
    SubdomainTransientFailureStats transient_failures;
    SubdomainWildcardRetryStats wildcard_retries;
    SubdomainWordlistStats wordlist;
};

struct NetworkPort {
    int port = 0;
    std::string service;
    std::string banner;
};

struct NetworkHost {
    std::string ip;
    std::string hostname;
    std::string os_guess;
    std::string found_by;         // ping, tcp
    int ports_checked = 0;        // below probed_ports.size(): the scan stopped early
    std::vector<NetworkPort> ports;
};

struct NetworkScanReport {
    std::string subnet;
    std::vector<int> probed_ports;
    std::vector<NetworkHost> hosts;
};

struct ProtectedInputPath {
    std::string path;
    std::string description;
};

class SubdomainReportLock;

struct ScanResult {
    std::string schema_version = "3.0";
    std::string tool_version = "dark-nexus/" DARK_NEXUS_VERSION;
    std::string scan_type;
    std::string target;
    std::string resolved_ip;
    std::string start_time;
    std::string end_time;
    int duration_ms = 0;
    std::string status = "complete";
    std::vector<std::string> errors, warnings;

    std::string geo_country;
    std::string geo_city;
    std::string geo_isp;
    std::string geo_as;
    bool proxy = false;
    bool hosting = false;

    std::string os_guess;
    std::vector<PortEntry> ports;
    std::optional<PortScanReport> port_scan;
    std::optional<NetworkScanReport> network_scan;
    std::vector<SubEntry> subdomains;
    std::vector<SubEntry> subdomain_candidates;
    SubdomainDnsStats subdomain_dns;
    std::vector<TraceHop> trace;
    std::optional<TraceReport> trace_info;
    std::optional<TraceFilterMap> trace_filter;
    std::optional<TraceDiff> trace_diff;
    std::vector<std::string> dns_records;
    std::vector<std::string> whois_records;

    std::vector<std::pair<int,std::string>> open_ports;
    std::vector<ProtectedInputPath> protected_inputs;
    std::optional<std::chrono::steady_clock::time_point> monotonic_start;
    // Process-local state shared by copies of this run's report.
    // Direct callers keep this result alive through their last export. Destroy or
    // reset the result and its copies before starting an independent run.
    std::shared_ptr<const SubdomainReportLock> subdomain_report_lock;
    bool subdomain_report_lock_failed = false;
};

struct CancellationToken {
    std::atomic<bool> cancelled{false};
};

extern ScanResult   g_result;
extern std::mutex   g_print_mtx;
extern std::mutex g_result_mtx;
extern CancellationToken g_cancel_token;

struct HttpFetchResult {
    std::string body;
    std::string final_url;
    int http_status = 0;
    int curl_exit_code = -1;
    bool timed_out = false;
    bool fetched = false;
    bool success = false;
    bool blocked_or_error = false;
};

std::string safe_exec(const std::vector<std::string>& args, int t = 8);
std::string safe_curl(const std::string& url, int t = 8);
HttpFetchResult safe_curl_detailed(const std::string& url, int t = 8);

bool        valid_target(const std::string& s);
bool        valid_port(int p);
std::string sanitize(const std::string& s);
std::string resolve(const std::string& host);

enum class ScanAddrFamily { Auto, IPv4, IPv6 };
std::string resolve_for_scan(const std::string& host, ScanAddrFamily family = ScanAddrFamily::Auto);
bool        tcp_probe(const std::string& ip, int port, int ms = 500);
// True when the host answers on this port: it accepts or refuses the connection.
bool        tcp_host_answers(const std::string& ip, int port, int ms = 500);
bool        udp_probe(const std::string& ip, int port, int ms = 500);
std::string smb_os_probe(const std::string& ip, int ms);
std::string analyze_http_headers(const std::string& ip, int port, int ms);
std::string tcp_syn_fingerprint(const std::string& ip, int port, int ms);
std::pair<bool,int> tcp_probe_ms(const std::string& ip, int port, int ms = 1000);
std::string ptr_lookup(const std::string& ip);
std::string svc(int port);
std::string risk_label(int port);
std::string banner(const std::string& ip, int port, int ms = 1500);
std::string smart_banner(const std::string& ip, int port, int ms = 2000, bool skip_http_on_tls = false);

std::string now_str();
std::string json_val(const std::string& json, const std::string& key);
int         term_width();
void        draw_progress(int done, int total, const std::string& label = "");
void        clear_progress();
void        print_sep();
void        print_header(const std::string& title);
void        print_section(const std::string& title);
void        print_row(const std::string& label, const std::string& val);
std::vector<std::string> split_lines(const std::string& s);
std::string dig_short(const std::string& domain, const std::string& type, int t = 6);
std::string dig_full(const std::string& domain, const std::string& type, int t = 6);

struct PortScanOverrides {
    int threads = 0;
    int timeout_ms = 0;
    int banner_timeout_ms = 0;
    int retries = -1;
    bool connect = false;
    bool tls = true;
    bool http = true;
    double rate_limit_rps = 0.0;
    double rate_limit_burst = 0.0;
};
void        port_scan(const std::string& ip, int start, int end_port, bool scan_udp = false, int timing_profile = 3, const std::set<int>& exclude_ports = {}, ScanAddrFamily addr_family = ScanAddrFamily::Auto, const std::vector<int>& selected_ports = {}, const PortScanOverrides& overrides = {});
void        net_scan(const std::string& subnet);
std::string guess_os_from_ports(const std::vector<int>& open);

void os_detect(const std::string& ip);

void ip_intel(const std::string& ip);

void dns_lookup(const std::string& domain, int timeout_ms = 6000);
void whois_lookup(const std::string& target, int timeout_ms = 10000);
void site_lookup(const std::string& raw);

void full_recon(const std::string& ip);

struct SubdomainFeatures {
    bool http = true;
    bool cname = true;
    bool tech = true;
    bool js = true;
    bool service_hints = true;
    bool full_addresses = false;
};

void subdomain_scan(const std::string& domain,
                    const std::string& wordlist_path = "",
                    int max_threads = 200,
                    bool run_permutations = true,
                    bool deep_passive = true,
                    bool do_enrich = true,
                    bool use_deep_passive_sources = true,
                    bool passive_only = false,
                    std::optional<SubdomainFeatures> requested_features = std::nullopt,
                    int dns_concurrency = 0,
                    int dns_retries = -1,
                    int dns_timeout_ms = 0,
                    int js_workers = 4,
                    int js_budget_seconds = 30);
std::string auto_find_wordlist();
std::string auto_find_resolvers();

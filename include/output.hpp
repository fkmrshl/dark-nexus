#pragma once
#include "dark_nexus.hpp"
#include <nlohmann/json.hpp>
#include <cmath>
#include <fstream>
#include <limits>

using json = nlohmann::json;

// Display lines for the ICMP extensions of one responder (MPLS labels, RFC 5837
// interfaces): 0..5 lines, no indentation, no newline, safe for a terminal.
std::vector<std::string> trace_extension_lines(const TraceResponder& r);

// One line about the measured path MTU, "" when it was not measured.
std::string trace_path_mtu_text(const TraceReport& info);

// The result of the path search: a summary line and one line per address of
// every hop with several; empty when it did not run. Safe for a terminal.
std::vector<std::string> trace_paths_lines(const TracePaths& paths);

// Filter map: a table (one row per hop, one column per protocol), the summary
// and the findings. Safe for a terminal.
std::vector<std::string> trace_filter_lines(const TraceFilterMap& map);
// Findings as shown to people: two or more rate-limited hops become one
// whole-trace line (the report keeps one finding per hop).
std::vector<TraceFinding> trace_display_findings(const std::vector<TraceFinding>& findings);

// Continuous mode: how long it ran and which hops changed; empty without it.
std::vector<std::string> trace_monitor_lines(const TraceMonitorReport& monitor);

// Differences to an earlier trace, one line each.
std::vector<std::string> trace_diff_lines(const TraceDiff& diff);

// Loads a JSON report with a trace in it. Throws std::runtime_error when the
// file is missing, too large, not a report or has no trace.
ScanResult load_trace_report(const std::string& path);

struct SubdomainReportPaths {
    std::string prefix;
    std::string json_path;
    std::string csv_path;
    std::string checkpoint_path;
    bool shortened = false;
};

struct SubdomainHttpSummary {
    std::string status_token;
    std::string note;
    bool has_status = false;
};

class SubdomainReportLock {
public:
    SubdomainReportLock() = default;
    ~SubdomainReportLock();
    SubdomainReportLock(const SubdomainReportLock&) = delete;
    SubdomainReportLock& operator=(const SubdomainReportLock&) = delete;
    SubdomainReportLock(SubdomainReportLock&& other) noexcept;
    SubdomainReportLock& operator=(SubdomainReportLock&& other) noexcept;

    static SubdomainReportLock acquire(const std::string& raw_domain);
    void release() noexcept;
    bool matches(const std::string& domain) const;

private:
    int fd_ = -1;
    std::string lock_path_;
    pid_t owner_pid_ = -1;
};

class OutputWriter {
public:
    static bool write(const ScanResult& r, const std::string& path,
                      const std::string& format = "", std::string* error_out = nullptr);
    static std::string format_for(const std::string& path, const std::string& requested = "");
    static bool write_stream(const ScanResult& r, std::ostream& stream, const std::string& format);
    static bool write_json(const ScanResult& r, const std::string& path, std::string* error_out = nullptr);
    static bool write_csv(const ScanResult& r, const std::string& path, std::string* error_out = nullptr);
    static std::string to_json_str(const ScanResult& r);
    static std::string completion_status(const ScanResult& r, bool cancelled);
    static json subdomain_checkpoint(const ScanResult& r, bool final);
    static bool has_subdomain_report_data(const ScanResult& r);
    static json subdomain_coverage(const ScanResult& r);
    static json subdomain_coverage(const SubdomainDnsStats& dns, const std::string& run_status);
    static SubdomainHttpSummary summarize_subdomain_http(
        const std::vector<SubdomainHttpObservation>& observations,
        const std::string& fallback_code = "");
    static SubdomainReportPaths subdomain_report_paths(const std::string& domain);
    static std::string subdomain_lock_path(const std::string& domain);
    static bool is_subdomain_lock_path(const std::string& path);
    static bool is_subdomain_auto_report_path(const std::string& path);
    static bool is_own_subdomain_auto_report_path(const std::string& path, const std::string& domain);
    static void hold_subdomain_report_lock(ScanResult& r, const std::string& domain);
    static std::vector<std::string> resolver_search_paths();
    static std::string normalize_destination_path(const std::string& path);
    static bool paths_conflict(const std::string& first, const std::string& second);
    static void validate_wordlist_destination(const std::string& wordlist, const std::string& output);
    static void validate_resolver_destination(const std::string& resolvers, const std::string& output);
    static void register_protected_input(ScanResult& r, const std::string& path, const std::string& description);
    static bool write_subdomain_reports(ScanResult& r);
};

namespace port_report_json {
// nlohmann permits narrowing numeric conversions, including floats to integers.
inline void require_integer(const json& value, uint64_t min, uint64_t max) {
    if (!value.is_number_integer() ||
        (!value.is_number_unsigned() && value.get<int64_t>() < 0) ||
        value.get<uint64_t>() < min || value.get<uint64_t>() > max) {
        throw json::type_error::create(302, "invalid integer in port scan report", &value);
    }
}

NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(PortEntry,
    port, protocol, service, banner, version, risk, latency_ms, tls, tls_version, tls_cn, tls_expired, vulns,
    tls_cipher, tls_issuer, tls_expiry, tls_sans, tls_self_signed,
    http, http_status_code, http_server, http_powered_by, http_title, http_redirect_location,
    http_hsts, http_csp, http_x_frame, http_interesting_paths)
} // namespace port_report_json

using port_report_json::to_json;

inline void from_json(const json& j, PortEntry& port) {
    const auto status = j.find("http_status_code");
    if (status != j.end()) port_report_json::require_integer(*status, 0, 999);
    port_report_json::from_json(j, port);
}
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(SubdomainHttpObservation, requested_url, effective_url, method, error, http_code, transport_code, success, cancelled, timed_out, truncated, callback_failed, headers_complete, body_complete, primary_ip, dns_pinned)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(SubEntry, sub, ips, ipv6, cname, http_code, server, waf, waf_confidence, cname_service, cname_service_status, language, cms, source, stack, discovery_sources, doh_fallback, title, takeover_possible, wildcard_match, dns_status, ipv4_status, ipv6_status, ipv4_error, ipv6_error, http_observations)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(SubdomainSkipStats, wildcard, probe_failure, inconclusive, unprobeable, scope_limit)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(SubdomainWildcardScopeStats, total, clear, wildcard, probe_failure, inconclusive, unprobeable, cancelled, limit, limit_reached)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(SubdomainTransientFailureStats, timeout_queries, servfail_queries, refused_queries, other_queries, deadline_queries)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(SubdomainWildcardRetryStats, retry_batches, retry_probes, recovered_probes, timeout_queries, resolver_error_queries, deadline_queries)

inline void to_json(json& j, const SubdomainWordlistStats& stats) {
    j = json{{"source", stats.source}, {"path", stats.path}, {"lines_read", stats.lines_read}};
    j["size_bytes"] = stats.size_bytes ? json(*stats.size_bytes) : json(nullptr);
}

inline void from_json(const json& j, SubdomainWordlistStats& stats) {
    stats.source = j.value("source", std::string{});
    stats.path = j.value("path", std::string{});
    stats.lines_read = j.value("lines_read", uint64_t{0});
    stats.size_bytes.reset();
    const auto size = j.find("size_bytes");
    if (size != j.end() && !size->is_null()) stats.size_bytes = size->get<uint64_t>();
}

NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(SubdomainDnsStats, candidate_checks, incomplete_checks, partial_checks, ipv4_failed_checks, ipv6_failed_checks, dropped_observations, dropped_addresses, retry_checks, recovered_checks, submitted_queries, unattempted_queries, deadline_queries, temporary_failures, batches, retry_batches, elapsed_ms, concurrency_initial, concurrency_min, concurrency_final, stopped_early, stop_reason, skipped_candidates, wildcard_scopes, transient_failures, wildcard_retries, wordlist)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceMplsLabel, label, tc, bottom, ttl)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceInterfaceInfo, role, ifindex, addr, name, mtu)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceResponder, addr, hostname, asn, replies, rtts_ms, min_rtt_ms, avg_rtt_ms, max_rtt_ms, stddev_ms, jitter_ms, reply, icmp_type, icmp_code, mpls, interfaces, quotes, quote_changes, quoted_ttl)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceProbe, at_ms, rtt_ms)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceHop, ttl, addr, hostname, avg_rtt_ms, loss_pct, asn, sent, received, late, duplicates, min_rtt_ms, max_rtt_ms, jitter_ms, reached, annotation, mtu, responders, probe_log)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceFinding, ttl, kind, severity, text)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceAnalysis, verdict, summary, findings)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceMtuLimit, addr, ttl, mtu)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TracePathMtu, status, mtu, failed, interface_mtu, ttl, probes, limits)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TracePathNode, addr, hostname, asn, flows, reached, min_rtt_ms, next, mpls, interfaces)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TracePathHop, ttl, probes, flows, complete, nodes)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TracePaths, status, error, flows, probes, routes, hops)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceMonitorChange, cycle, ttl, before, after)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceMonitorReport, cycles, seconds, change_count, changes, error)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceReport, address, protocol, port, max_hops, probes, parallel_hops, probe_interval_ms, timeout_ms, gap_limit, rate, stop_reason, error, reached, destination_ttl, duration_ms, probes_sent, send_retries, replies, unmatched, duplicates, late, udp_unattributed, serial_mode, unprivileged, enrichment_error, path_mtu, paths, monitor, analysis)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceFilterHop, ttl, addr, annotation, reached)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceFilterRun, protocol, port, outcome, ttl, addr, annotation, hops)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceFilterMap, summary, findings, runs)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceChange, kind, ttl_before, ttl_after, text)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(TraceDiff, summary, baseline, changes)

NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(NetworkPort, port, service, banner)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(NetworkHost, ip, hostname, os_guess, found_by, ports_checked, ports)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(NetworkScanReport, subnet, probed_ports, hosts)

inline void to_json(json& j, const PortScanReport& scan) {
    j = json{{"protocol", scan.protocol}, {"open_count", scan.open_count}, {"scanned_count", scan.scanned_count},
             {"filtered_ports", scan.filtered_ports}, {"filtered_count", scan.filtered_ports.size()},
             {"error_ports", scan.error_ports}, {"error_count", scan.error_ports.size()},
             {"total_time_s", scan.total_time_s}, {"ports_per_sec", scan.ports_per_sec}};
}

inline void from_json(const json& j, PortScanReport& scan) {
    for (const char* key : {"scanned_count", "open_count"}) {
        port_report_json::require_integer(j.at(key), 0, std::numeric_limits<std::size_t>::max());
    }
    port_report_json::require_integer(j.at("ports_per_sec"), 0, std::numeric_limits<int>::max());
    for (const char* key : {"filtered_ports", "error_ports"}) {
        const auto& ports = j.at(key).get_ref<const json::array_t&>();
        for (const auto& port : ports) port_report_json::require_integer(port, 1, 65535);
    }
    const auto& duration = j.at("total_time_s");
    if (!duration.is_number() || !std::isfinite(duration.get<double>()) || duration.get<double>() < 0) {
        throw json::type_error::create(302, "invalid port scan duration", &duration);
    }
    j.at("protocol").get_to(scan.protocol);
    j.at("open_count").get_to(scan.open_count);
    j.at("scanned_count").get_to(scan.scanned_count);
    j.at("filtered_ports").get_to(scan.filtered_ports);
    j.at("error_ports").get_to(scan.error_ports);
    j.at("total_time_s").get_to(scan.total_time_s);
    j.at("ports_per_sec").get_to(scan.ports_per_sec);
}

namespace nlohmann {
    template <>
    struct adl_serializer<ScanResult> {
        static void to_json(json& j, const ScanResult& r) {
            j = json{
                {"schema_version", r.schema_version},
                {"tool_version", r.tool_version},
                {"scan_type", r.scan_type},
                {"target", r.target},
                {"resolved_ip", r.resolved_ip},
                {"start_time", r.start_time},
                {"end_time", r.end_time},
                {"duration_ms", r.duration_ms},
                {"status", r.status},
                {"errors", r.errors},
                {"warnings", r.warnings},
                {"geo", {
                    {"country", r.geo_country},
                    {"city", r.geo_city},
                    {"isp", r.geo_isp},
                    {"as", r.geo_as},
                    {"proxy", r.proxy},
                    {"hosting", r.hosting}
                }},
                {"os", r.os_guess},
                {"ports", r.ports},
                {"subdomains", r.subdomains},
                {"trace", r.trace},
                {"dns_records", r.dns_records},
                {"whois_records", r.whois_records}
            };
            if (OutputWriter::has_subdomain_report_data(r)) {
                j["subdomain_candidates"] = r.subdomain_candidates;
                j["subdomain_dns"] = r.subdomain_dns;
                j["subdomain_counts"] = {
                    {"resolved", r.subdomains.size()},
                    {"candidates", r.subdomain_candidates.size()},
                    {"total", r.subdomains.size() + r.subdomain_candidates.size()}
                };
                j["subdomain_coverage"] = OutputWriter::subdomain_coverage(r);
            }
            if (r.port_scan) j["port_scan"] = *r.port_scan;
            if (r.network_scan) j["network_scan"] = *r.network_scan;
            if (r.trace_info) j["trace_info"] = *r.trace_info;
            if (r.trace_filter) j["trace_filter"] = *r.trace_filter;
            if (r.trace_diff) j["trace_diff"] = *r.trace_diff;
        }
        static void from_json(const json& j, ScanResult& r) {
            j.at("schema_version").get_to(r.schema_version);
            if (r.schema_version == "2.0") r.schema_version = "3.0";
            j.at("tool_version").get_to(r.tool_version);
            j.at("scan_type").get_to(r.scan_type);
            j.at("target").get_to(r.target);
            j.at("resolved_ip").get_to(r.resolved_ip);
            j.at("start_time").get_to(r.start_time);
            j.at("end_time").get_to(r.end_time);
            j.at("duration_ms").get_to(r.duration_ms);
            r.status = j.value("status", std::string("complete"));
            r.errors = j.value("errors", std::vector<std::string>{});
            r.warnings = j.value("warnings", std::vector<std::string>{});
            r.whois_records = j.value("whois_records", std::vector<std::string>{});
            auto geo = j.at("geo");
            geo.at("country").get_to(r.geo_country);
            geo.at("city").get_to(r.geo_city);
            geo.at("isp").get_to(r.geo_isp);
            geo.at("as").get_to(r.geo_as);
            geo.at("proxy").get_to(r.proxy);
            geo.at("hosting").get_to(r.hosting);
            j.at("os").get_to(r.os_guess);
            j.at("ports").get_to(r.ports);
            const auto port_scan = j.find("port_scan");
            if (port_scan != j.end() && !port_scan->is_null()) {
                r.port_scan = port_scan->get<PortScanReport>();
            } else {
                r.port_scan.reset();
            }
            const auto network_scan = j.find("network_scan");
            if (network_scan != j.end() && !network_scan->is_null()) {
                r.network_scan = network_scan->get<NetworkScanReport>();
            } else {
                r.network_scan.reset();
            }
            j.at("subdomains").get_to(r.subdomains);
            r.subdomain_candidates = j.value("subdomain_candidates", std::vector<SubEntry>{});
            r.subdomain_dns = j.value("subdomain_dns", SubdomainDnsStats{});
            j.at("trace").get_to(r.trace);
            const auto trace_info = j.find("trace_info");
            if (trace_info != j.end() && !trace_info->is_null()) {
                r.trace_info = trace_info->get<TraceReport>();
            } else {
                r.trace_info.reset();
            }
            const auto trace_filter = j.find("trace_filter");
            if (trace_filter != j.end() && !trace_filter->is_null()) {
                r.trace_filter = trace_filter->get<TraceFilterMap>();
            } else {
                r.trace_filter.reset();
            }
            const auto trace_diff = j.find("trace_diff");
            if (trace_diff != j.end() && !trace_diff->is_null()) {
                r.trace_diff = trace_diff->get<TraceDiff>();
            } else {
                r.trace_diff.reset();
            }
            j.at("dns_records").get_to(r.dns_records);
        }
    };
}

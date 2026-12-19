#pragma once

#include <string>
#include <vector>
#include <set>
#include "dark_nexus.hpp"
#include "port_probe.hpp"

struct PortScanConfig {
    std::string ip;
    std::string sni_host;
    std::vector<int> ports;
    int connect_ms;
    int banner_ms;
    int retry_count;
    int pool_size;
    int median_rtt;
    bool syn_scan;
    bool udp_scan;
    bool tls_inspect;
    bool http_probe;
    bool aggressive;
    bool skip_rate_limiting = false;
    enum class TimingProfile { T0=0, T1=1, T2=2, T3=3, T4=4, T5=5 };
    TimingProfile timing = TimingProfile::T3;
    std::set<int> exclude_ports;
    double rate_limit_rps = 0.0;
    double rate_limit_burst = 0.0;
};

struct VulnHint {
    std::string cve;
    std::string desc;
    std::string severity;
};

struct TLSInfo {
    std::string cn;
    std::vector<std::string> sans;
    std::string issuer;
    std::string expiry;
    std::string cipher;
    bool self_signed = false;
    bool expired = false;
    std::string tls_version;
};

struct HttpInfo {
    int status_code = 0;
    std::string server;
    std::string powered_by;
    std::string title;
    std::string redirect_location;
    bool hsts = false;
    bool csp = false;
    bool x_frame = false;
    std::vector<std::string> interesting_paths;
};

struct TlsHttpResult {
    TLSInfo tls;
    HttpInfo http;
    bool tls_ok = false;
    bool http_ok = false;
};

struct PortResult {
    int port = 0;
    int latency_ms = 0;
    std::string service;
    std::string banner_raw;
    std::string version;
    std::string risk;
    std::vector<VulnHint> vulns;
    TLSInfo tls;
    HttpInfo http;
    bool tls_port = false;
    bool http_port = false;
    bool vulns_checked = false;
};

struct ScanResults {
    std::vector<PortResult> open_ports;
    std::vector<int> filtered_ports;
    std::vector<int> error_ports;
    std::vector<std::string> errors;
    std::vector<std::string> warnings;
    std::string os_hint;
    double total_time_s = 0.0;
    int ports_per_sec = 0;
    std::size_t scanned_count = 0;
};

class PortScanEngine {
public:
    explicit PortScanEngine(PortScanConfig cfg, CancellationToken& token);
    ScanResults run();
    std::string publish_results(const ScanResults& r) const;
    void print_results(const ScanResults& r, const std::string& effective_os) const;
private:
    PortScanConfig cfg_;
    CancellationToken& token_;
    PortProbeOutcome   probe_connect(int port);
    PortProbeOutcome   probe_syn(int port);
    TLSInfo            inspect_tls(int port);
    TlsHttpResult      probe_tls_http(int port);
    HttpInfo           probe_http(int port);
    std::string        smart_banner(int port);
};

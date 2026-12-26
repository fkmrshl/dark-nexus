#include "port_scan_engine.hpp"
#include "port_probe.hpp"
#include "port_enrich.hpp"
#include "port_presets.hpp"
#include "port_vuln.hpp"
#include "os_fingerprint.hpp"
#include "security.hpp"
#include "shared_edge.hpp"
#include <cstdio>
#include <fstream>
#include <map>
#include <sys/resource.h>
#include <system_error>
#include <unistd.h>

// Exercise the real scanner and worker pools with deterministic network stubs.
// No DNS lookups, sockets or external services are used by this executable.
ScanResult g_result;
std::mutex g_print_mtx, g_result_mtx;
CancellationToken g_cancel_token;
static std::atomic<int> calibrations{0}, syns{0}, connects{0}, banners{0}, http{0}, tls{0}, combined{0};
static std::atomic<int> proto_banners{0}, tcp_vulns{0}, udp_vulns{0}, os_signals{0}, ptr_calls{0};
static std::atomic<int> syn_session_acquires{0}, syn_session_opens{0}, syn_session_releases{0};
static PortSynSessionOpenResult syn_session_open_result;
static std::atomic<int> timeout_seen{0}, retries_seen{0}, banner_timeout_seen{0}, active{0}, peak{0};
static int calibration_timeout_seen = 0;
static std::vector<int> calibration_ports_seen;
static bool delay_connect = false;
static bool cancel_in_calibration = false;
static bool cancel_at_discovery_start = false;
static bool slow_connect_cancel = false;
static int cancel_on_port = 0;
static int slow_cancel_on_port = 0;
static int throw_connect_port = 0;
static int throw_vuln_port = 0;
static int load_open_mod = 0;
static int cancel_after_connects = 0;
static std::vector<VulnHint> custom_tcp_vulns;
static std::vector<VulnHint> custom_udp_vulns;
static std::map<int, PortProbeOutcome> custom_outcomes;
struct ProgressEvent {
    int done = 0;
    int total = 0;
    std::string label;
};
static std::vector<ProgressEvent> progress_events;
static std::vector<std::string> sections_seen;
static std::string fake_udp_payload;
static std::string last_udp_vuln_payload;
static std::mutex udp_vuln_mtx;
static void work() {
    const int count = ++active;
    int previous = peak.load();
    while (previous < count && !peak.compare_exchange_weak(previous, count)) {}
    std::this_thread::sleep_for(std::chrono::milliseconds(3));
    --active;
}
static std::string resolved_override;
static bool fail_resolve = false;
// C8-2 B6: cancellation that arrives while resolve_for_scan (e.g. the bounded system
// NSS fallback) or the pre-Phase-1 PTR lookup is still waiting.
static bool cancel_in_resolve = false;
static CancellationToken* cancel_token_in_resolve = nullptr;
static std::string resolve_reply_on_cancel;
static bool cancel_in_ptr_lookup = false;
static std::string sni_resolve_arg;
static std::string ptr_arg_seen;
static std::string fake_ptr_reply;
static std::string http_sni_seen;
static std::string tls_sni_seen;
static std::string fake_os_verdict;
std::string resolve_for_scan(const std::string& target, ScanAddrFamily) {
    if (cancel_token_in_resolve) {
        cancel_token_in_resolve->cancelled.store(true, std::memory_order_relaxed);
        return resolve_reply_on_cancel;
    }
    if (cancel_in_resolve) {
        g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
        return resolve_reply_on_cancel;
    }
    if (fail_resolve) return {};
    return resolved_override.empty() ? target : resolved_override;
}
static bool fake_ipv6 = false;
bool port_scan_is_v6(const std::string&) { return fake_ipv6; }
AdaptiveConfig calibrate_port_target(const std::string&, const std::vector<int>& ports, int timeout) {
    ++calibrations;
    calibration_ports_seen = ports;
    calibration_timeout_seen = timeout;
    if (cancel_in_calibration) {
        g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
    }
    return {1000, 2000, 2, 100, 10};
}
std::string port_errno_message(int err_code) {
    if (err_code <= 0) return "unknown error";
    return std::generic_category().message(err_code);
}
PortProbeOutcome port_probe_connect_ex(const std::string&, int port, int timeout, int retries) {
    const int n_conn = ++connects;
    timeout_seen = timeout; retries_seen = retries;
    if (throw_connect_port != 0 && port == throw_connect_port) {
        throw std::runtime_error("synthetic connect failure");
    }
    const auto it = custom_outcomes.find(port);
    if (it != custom_outcomes.end()) return it->second;
    if (cancel_after_connects > 0 && n_conn >= cancel_after_connects) {
        g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
        return {PortProbeState::Cancelled, -1, 0};
    }
    if (load_open_mod > 0) {
        const int count = ++active;
        int previous = peak.load();
        while (previous < count && !peak.compare_exchange_weak(previous, count)) {}
        const PortProbeState st = (port % load_open_mod == 0) ? PortProbeState::Open : PortProbeState::Closed;
        --active;
        return {st, st == PortProbeState::Open ? 1 : -1, 0};
    }
    if (slow_connect_cancel) {
        if (!port_sleep_for_ms(10000)) return {PortProbeState::Cancelled, -1, 0};
        return {PortProbeState::Filtered, -1, ETIMEDOUT};
    }
    if (slow_cancel_on_port != 0 && port == slow_cancel_on_port) {
        std::this_thread::sleep_for(std::chrono::milliseconds(55));
        g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
        return {PortProbeState::Cancelled, -1, 0};
    }
    if (cancel_on_port != 0 && port == cancel_on_port) {
        g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
        return {PortProbeState::Filtered, -1, ETIMEDOUT};
    }
    if (delay_connect) work();
    return {PortProbeState::Open, 1, 0};
}
PortProbeOutcome port_probe_syn_ex(const std::string&, int port, int timeout, int retries) {
    ++syns; timeout_seen = timeout; retries_seen = retries;
    const auto it = custom_outcomes.find(port);
    if (it != custom_outcomes.end()) return it->second;
    if (slow_cancel_on_port != 0 && port == slow_cancel_on_port) {
        std::this_thread::sleep_for(std::chrono::milliseconds(55));
        g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
        return {PortProbeState::Cancelled, -1, 0};
    }
    if (cancel_on_port != 0 && port == cancel_on_port) {
        g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
        return {PortProbeState::Cancelled, -1, 0};
    }
    return {PortProbeState::Open, 1, 0};
}
void port_syn_session_acquire() { ++syn_session_acquires; }
void port_syn_session_release() { ++syn_session_releases; }
PortSynSessionOpenResult PortSynSessionGuard::open_socket() const {
    ++syn_session_opens;
    return syn_session_open_result;
}
PortProbeOutcome port_probe_udp_smart_ex(const std::string&, int port, int, std::string* response) {
    const auto it = custom_outcomes.find(port);
    if (it != custom_outcomes.end()) {
        if (response && it->second.state == PortProbeState::Open) *response = fake_udp_payload;
        return it->second;
    }
    if (response) *response = fake_udp_payload;
    return {PortProbeState::Open, 1, 0};
}
std::pair<int,bool> port_probe_connect(const std::string& ip, int port, int timeout, int retries) {
    return port_probe_to_legacy_pair(port_probe_connect_ex(ip, port, timeout, retries));
}
std::pair<int,bool> port_probe_syn(const std::string& ip, int port, int timeout, int retries) {
    return port_probe_to_legacy_pair(port_probe_syn_ex(ip, port, timeout, retries));
}
std::pair<int,bool> port_probe_udp_smart(const std::string& ip, int port, int timeout, std::string* response) {
    return port_probe_to_legacy_pair(port_probe_udp_smart_ex(ip, port, timeout, response));
}
static bool empty_smart_banner = false;
static bool return_http_smart_banner = false;
static bool fake_tls_compiled = true;
static int cancel_in_smart_banner_port = 0;
static int cancel_in_probe_http_port = 0;
static int cancel_in_probe_tls_http_port = 0;
static std::map<int, std::string> custom_smart_banners;
static std::map<int, HttpInfo> custom_http_infos;
static std::map<int, TlsHttpResult> custom_tls_http_results;
static std::map<int, std::string> custom_extracted_versions;
static std::map<int, int> proto_timeouts_seen;
static std::map<int, int> proto_calls_by_port;
static std::map<int, int> smart_banner_calls_by_port;
static std::map<int, int> tls_timeouts_by_port;
static std::mutex probe_record_mtx;
static void record_proto_call(int port, int timeout) {
    ++proto_banners;
    std::lock_guard<std::mutex> lk(probe_record_mtx);
    proto_timeouts_seen[port] = timeout;
    ++proto_calls_by_port[port];
}
std::string smart_banner(const std::string&, int port, int timeout, bool) {
    ++banners; banner_timeout_seen = timeout;
    {
        std::lock_guard<std::mutex> lk(probe_record_mtx);
        ++smart_banner_calls_by_port[port];
    }
    work();
    if (cancel_in_smart_banner_port != 0 && port == cancel_in_smart_banner_port) {
        g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
    }
    const auto it = custom_smart_banners.find(port);
    if (it != custom_smart_banners.end()) return it->second;
    if (return_http_smart_banner) return "HTTP/1.1 200 OK";
    return empty_smart_banner ? std::string{} : std::string("service banner");
}
bool port_is_tls_http_port(int p) { return port_presets::is_tls_http_port(p); }
bool port_is_http_candidate(int p) { return port_presets::is_http_port(p); }
bool port_is_tls_candidate(int p) { return port_presets::is_tls_port(p); }
int port_service_priority(int p) { return p == 22 ? 100 : (p == 80 ? 50 : 10); }
std::string port_extract_version(const std::string&, int port) {
    const auto it = custom_extracted_versions.find(port);
    return it != custom_extracted_versions.end() ? it->second : std::string{};
}
bool port_banner_usable(const std::string& s) {
    if (s.size() < 5) return false;
    size_t non_ws = 0, printable = 0;
    for (char ch : s) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (!std::isspace(c)) {
            ++non_ws;
            if (c >= 32 && c < 127) ++printable;
        }
    }
    return non_ws > 0 && printable * 2 >= non_ws;
}
std::string port_format_http_host(const std::string& host) {
    return InputGuard::format_http_host(host);
}
std::string port_normalize_sni_host(const std::string& candidate) {
    if (candidate.empty() || candidate.find('\0') != std::string::npos) return {};
    if (candidate.find('[') != std::string::npos || candidate.find(']') != std::string::npos ||
        candidate.find(':') != std::string::npos || candidate.find('%') != std::string::npos) {
        return {};
    }
    if (InputGuard::is_valid_ipv4(candidate) || InputGuard::is_valid_ipv6(candidate)) return {};
    std::string stripped = candidate;
    if (stripped.size() > 1U && stripped.back() == '.') stripped.pop_back();
    if (!InputGuard::is_valid_dns_hostname(stripped, false)) return {};
    std::transform(stripped.begin(), stripped.end(), stripped.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return stripped;
}
std::string port_resolve_sni_host(const std::string& ip) { sni_resolve_arg = ip; return {}; }
std::string port_resolve_sni_host(const std::string& ip,
                                  const std::string& target_hint,
                                  const std::string& ptr_hostname) {
    sni_resolve_arg = ip;
    std::string raw_target;
    {
        std::lock_guard<std::mutex> lk(g_result_mtx);
        raw_target = g_result.target;
    }
    std::string sni = port_normalize_sni_host(raw_target);
    if (!sni.empty()) return sni;
    sni = port_normalize_sni_host(target_hint);
    if (!sni.empty()) return sni;
    sni = port_normalize_sni_host(ptr_hostname);
    if (!sni.empty() && sni != "localhost" && sni != "localhost.localdomain" &&
        sni != "ip6-localhost" && sni != "ip6-loopback") {
        return sni;
    }
    return {};
}
std::string ptr_lookup(const std::string& ip) {
    ++ptr_calls; ptr_arg_seen = ip;
    if (cancel_in_ptr_lookup) g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
    return fake_ptr_reply;
}
std::string svc(int) { return "test"; }
std::string risk_label(int) { return "LOW"; }
void print_section(const std::string& title) {
    {
        std::lock_guard<std::mutex> lk(probe_record_mtx);
        sections_seen.push_back(title);
    }
    if (cancel_at_discovery_start && title == "PHASE 1 // DISCOVERY") {
        g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
    }
}
void print_header(const std::string&) {}
void draw_progress(int done, int total, const std::string& label) {
    std::lock_guard<std::mutex> lk(probe_record_mtx);
    progress_events.push_back({done, total, label});
}
void clear_progress() {}
bool port_tls_support_compiled() { return fake_tls_compiled; }
TLSInfo port_inspect_tls(const std::string&,int port,int timeout,const std::string& sni) {
    ++tls; banner_timeout_seen = timeout;
    {
        std::lock_guard<std::mutex> lk(probe_record_mtx);
        tls_timeouts_by_port[port] = timeout;
        tls_sni_seen = sni;
    }
    TLSInfo info{};
    info.tls_version = "TLSv1.3";
    return info;
}
TlsHttpResult port_probe_tls_http(const std::string&,int port,int timeout,const std::string& sni,int) {
    ++combined; banner_timeout_seen = timeout;
    {
        std::lock_guard<std::mutex> lk(probe_record_mtx);
        tls_sni_seen = sni;
    }
    if (cancel_in_probe_tls_http_port != 0 && port == cancel_in_probe_tls_http_port) {
        g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
    }
    const auto it = custom_tls_http_results.find(port);
    if (it != custom_tls_http_results.end()) return it->second;
    TlsHttpResult res{};
    res.tls_ok = true;
    res.tls.tls_version = "TLSv1.3";
    return res;
}
HttpInfo port_probe_http(const std::string&,int port,int timeout,bool,const std::string& sni) {
    ++http; banner_timeout_seen = timeout; http_sni_seen = sni;
    if (cancel_in_probe_http_port != 0 && port == cancel_in_probe_http_port) {
        g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
    }
    const auto it = custom_http_infos.find(port);
    if (it != custom_http_infos.end()) return it->second;
    if (throw_vuln_port != 0 && port == throw_vuln_port) {
        HttpInfo info{};
        info.status_code = 200;
        info.server = "SurvivingHTTP/1.2";
        return info;
    }
    if (port == 80 && return_http_smart_banner) {
        HttpInfo info{};
        info.status_code = 200;
        info.server.clear();
        return info;
    }
    return {};
}
std::string port_probe_redis_ping(const std::string&,int port,int timeout) { record_proto_call(port, timeout); return {}; }
std::string port_probe_mongo_ping(const std::string&,int port,int timeout) { record_proto_call(port, timeout); return {}; }
std::string port_probe_ssh_banner(const std::string&,int port,int timeout) { record_proto_call(port, timeout); return {}; }
std::string port_probe_ftp_banner(const std::string&,int port,int timeout) { record_proto_call(port, timeout); return {}; }
std::string port_probe_smtp_banner(const std::string&,int port,int timeout) { record_proto_call(port, timeout); return {}; }
std::string port_probe_mysql_banner(const std::string&,int port,int timeout) { record_proto_call(port, timeout); return {}; }
std::string port_probe_postgres_banner(const std::string&,int port,int timeout) { record_proto_call(port, timeout); return {}; }
void print_port_http_enrichment(const HttpInfo&) {}
void print_port_powered_by_line(const HttpInfo&) {}
void print_port_stack_disclosures(const ScanResults&) {}
void print_port_tls_enrichment(const TLSInfo&) {}
bool port_vuln_is_significant(const std::string& severity) {
    return severity == "CRIT" || severity == "HIGH" || severity == "MED";
}
std::vector<VulnHint> check_port_vulns(int port,const std::string&,const std::string&,const TLSInfo*,const HttpInfo*) {
    ++tcp_vulns;
    if (throw_vuln_port != 0 && port == throw_vuln_port) {
        throw std::runtime_error("synthetic vuln failure");
    }
    return custom_tcp_vulns;
}
std::vector<VulnHint> check_udp_port_vulns(int, const std::string& raw) {
    ++udp_vulns;
    std::lock_guard<std::mutex> lk(udp_vuln_mtx);
    last_udp_vuln_payload = raw;
    return custom_udp_vulns;
}
std::vector<VulnHint> dedupe_port_vulns(std::vector<VulnHint> values) { return values; }
OsPortSignal make_os_port_signal(int,const std::string&,const std::string&,bool) {
    ++os_signals; return {};
}
OsFingerprintResult fingerprint_os(const OsFingerprintInput&) {
    OsFingerprintResult res{};
    if (!fake_os_verdict.empty()) res.verdict = fake_os_verdict;
    return res;
}
static void reset() {
    syns=0; connects=0; banners=0; http=0; tls=0; combined=0; timeout_seen=0;
    proto_banners=0; tcp_vulns=0; udp_vulns=0; os_signals=0; ptr_calls=0;
    syn_session_acquires=0; syn_session_opens=0; syn_session_releases=0;
    syn_session_open_result = {};
    retries_seen=0; banner_timeout_seen=0; active=0; peak=0;
    calibration_timeout_seen=0; calibration_ports_seen.clear();
    cancel_in_calibration=false; cancel_at_discovery_start=false;
    slow_connect_cancel=false; cancel_on_port=0; slow_cancel_on_port=0;
    throw_connect_port=0; throw_vuln_port=0;
    load_open_mod=0; cancel_after_connects=0; custom_tcp_vulns.clear();
    custom_udp_vulns.clear();
    custom_outcomes.clear();
    resolved_override.clear(); fail_resolve=false;
    cancel_in_resolve=false; cancel_token_in_resolve=nullptr; resolve_reply_on_cancel.clear();
    cancel_in_ptr_lookup=false;
    sni_resolve_arg.clear(); ptr_arg_seen.clear(); fake_ptr_reply.clear(); http_sni_seen.clear();
    tls_sni_seen.clear(); fake_os_verdict.clear();
    fake_udp_payload.clear(); last_udp_vuln_payload.clear();
    empty_smart_banner = false;
    return_http_smart_banner = false;
    fake_tls_compiled = true;
    cancel_in_smart_banner_port = 0;
    cancel_in_probe_http_port = 0;
    cancel_in_probe_tls_http_port = 0;
    custom_smart_banners.clear();
    custom_http_infos.clear();
    custom_tls_http_results.clear();
    custom_extracted_versions.clear();
    {
        std::lock_guard<std::mutex> lk(probe_record_mtx);
        proto_timeouts_seen.clear();
        proto_calls_by_port.clear();
        smart_banner_calls_by_port.clear();
        tls_timeouts_by_port.clear();
        progress_events.clear();
        sections_seen.clear();
    }
    g_cancel_token.cancelled.store(false, std::memory_order_relaxed);
    g_result=ScanResult{};
}
int main() {
    int checks=0, failures=0;
    auto check = [&](bool condition,const char* name) {
        ++checks; if (!condition) { ++failures; std::cerr << "FAIL: " << name << '\n'; }
    };
    terminal::configure(terminal::ColorMode::Never);
    std::ostringstream output;
    auto* previous = std::cout.rdbuf(output.rdbuf());
    PortScanOverrides overrides;
    overrides.threads=1; overrides.timeout_ms=77; overrides.banner_timeout_ms=88;
    overrides.retries=0; overrides.connect=true; overrides.tls=false; overrides.http=false;
    port_scan("127.0.0.1",0,0,false,5,{},ScanAddrFamily::Auto,{22,23,80,443,8000},overrides);
    check(connects==5 && syns==0,"connect override selects connect probes");
    check(syn_session_acquires==0 && syn_session_opens==0 && syn_session_releases==0 &&
          g_result.warnings.empty(),
          "connect override does not acquire a raw SYN session");
    check(timeout_seen==77 && retries_seen==0,"explicit timeout/retries override T5 calibration");
    check(banner_timeout_seen==88,"explicit banner timeout overrides T5 calibration");
    check(http==0 && banners==2,"no-http suppresses HTTP and HTTP smart-banner path");
    check(tls==0 && combined==0,"no-tls suppresses standalone and combined TLS");
    check(peak==1,"one worker also limits deep analysis");
    check(calibration_ports_seen==std::vector<int>({22,80,23,443,8000}),
          "calibration orders selected ports by service priority, then by port number");
    check(calibration_timeout_seen==77,"explicit timeout also applies to calibration");
    reset();
    overrides=PortScanOverrides{};
    port_scan("127.0.0.1",0,0,false,3,{},ScanAddrFamily::Auto,{80,443},overrides);
    check(syns==2 && connects==0,"default keeps SYN discovery");
    check(syn_session_acquires==1 && syn_session_opens==1 && syn_session_releases==1,
          "default SYN discovery opens one shared SYN session before probing");
    check(http==1 && banners==1 && combined==1,"default preserves HTTP and TLS enrichment");
    check(calibration_timeout_seen==800,"default calibration timeout is 800 ms");
    reset();
    {
        CancellationToken token;
        PortScanConfig cfg{};
        cfg.ip = "127.0.0.1";
        cfg.ports = {22, 80, 443};
        cfg.exclude_ports = {22};
        cfg.pool_size = 2;
        cfg.syn_scan = true;
        cfg.skip_rate_limiting = true;
        PortScanEngine engine(cfg, token);

        syn_session_open_result = {EPERM, true};
        const auto fallback = engine.run();
        const std::string warning_prefix = "TCP SYN discovery unavailable; using TCP connect";
        check(connects == 2 && syns == 0 && syn_session_opens == 1 &&
              syn_session_acquires == 1 && syn_session_releases == 1 &&
              fallback.open_ports.size() == 2 && fallback.errors.empty(),
              "raw permission failure selects connect once for eligible ports");
        check(fallback.warnings.size() == 1 && fallback.warnings == g_result.warnings &&
              fallback.warnings[0].find(warning_prefix) != std::string::npos &&
              fallback.warnings[0].find("errno=" + std::to_string(EPERM)) != std::string::npos,
              "fallback warning with errno appears once in scan reports");

        reset();
        syn_session_open_result = {EMFILE, false};
        const auto failure = engine.run();
        check(connects == 0 && syns == 0 && syn_session_opens == 1 &&
              failure.error_ports == std::vector<int>({80, 443}) &&
              failure.errors.size() == 1 && failure.errors == g_result.errors &&
              failure.errors[0].find("errno=" + std::to_string(EMFILE)) != std::string::npos &&
              failure.warnings.empty() && g_result.warnings.empty(),
              "repeated engine run records raw resource failure without connect fallback");

        reset();
        token.cancelled.store(true, std::memory_order_relaxed);
        const auto cancelled = engine.run();
        check(syn_session_acquires == 0 && syn_session_opens == 0 &&
              cancelled.scanned_count == 0 && cancelled.warnings.empty(),
              "already cancelled SYN discovery does not open a raw socket");

        reset();
        token.cancelled.store(false, std::memory_order_relaxed);
        cfg.exclude_ports = {22, 80, 443};
        const auto excluded = PortScanEngine(cfg, token).run();
        check(syn_session_acquires == 0 && syn_session_opens == 0 &&
              excluded.scanned_count == 0 && excluded.warnings.empty(),
              "fully excluded SYN discovery does not open a raw socket");
    }
    reset();
    overrides.threads=16; overrides.http=false;
    port_scan("127.0.0.1",0,0,false,4,{},ScanAddrFamily::Auto,{443},overrides);
    check(tls==1 && combined==0 && http==0,"no-http preserves independent TLS inspection");
    const int calibration_count = calibrations;
    std::set<int> exclude;
    for(int port=1;port<=65535;++port) exclude.insert(port);
    try {
        port_scan("127.0.0.1",0,0,false,3,exclude,ScanAddrFamily::Auto,{},{});
        check(false,"empty preset selection rejected");
    } catch(const std::invalid_argument&) {
        check(calibrations==calibration_count,"empty preset selection rejects before calibration");
    }
    reset();
    overrides=PortScanOverrides{}; overrides.http=false; overrides.tls=false;
    port_scan("127.0.0.1",0,0,false,3,{23,80},ScanAddrFamily::Auto,{22,23,80,443,8000},overrides);
    check(calibration_ports_seen==std::vector<int>({22,443,8000}),
          "excluded ports are removed before calibration");
    check(g_result.port_scan && g_result.port_scan->open_count == 3 &&
              g_result.port_scan->scanned_count == 3,
          "excluded ports are omitted from the report counts");
    reset();
    const int before_udp = calibrations;
    overrides = PortScanOverrides{};
    fake_udp_payload = "UDP_BANNER_OK\r\nsecond line\r\n";
    port_scan("127.0.0.1",0,0,true,3,{},ScanAddrFamily::Auto,
              {21,22,25,53,80,161,443,3306,5432,6379,8000,27017},overrides);
    check(calibrations==before_udp && syns==0 && connects==0 &&
          syn_session_acquires==0 && syn_session_opens==0 && syn_session_releases==0 &&
          g_result.warnings.empty(),
          "UDP scanning never performs TCP calibration, TCP discovery, or SYN sessions");
    check(banners==0 && proto_banners==0 && http==0 && tls==0 && combined==0 &&
          tcp_vulns==0 && os_signals==0 && udp_vulns==12,
          "UDP scanning never runs TCP Phase 2 probes, TCP vulns, or TCP OS signals");
    bool udp_entries_ok = g_result.ports.size() == 12;
    for (const auto& entry : g_result.ports) {
        const std::string expected_service =
            entry.port == 53 ? "DNS?" : (entry.port == 161 ? "SNMP?" : "unknown");
        if (entry.protocol != "udp" || entry.service != expected_service || entry.risk != "LOW" ||
            entry.banner != "UDP_BANNER_OK" || entry.tls) {
            udp_entries_ok = false;
        }
    }
    check(udp_entries_ok,
          "C9: UDP entries mark assumed UDP services with '?', keep TCP-only ports unknown/LOW, and keep single-line UDP banner");
    reset();
    fake_udp_payload = std::string("\x01\x02\x80\xff\xfe\xfd\x00\x10", 8);
    port_scan("127.0.0.1",0,0,true,3,{},ScanAddrFamily::Auto,{161},overrides);
    check(g_result.ports.size() == 1 && g_result.ports[0].banner.empty() &&
          last_udp_vuln_payload.size() == 8 && banners==0 && proto_banners==0,
          "binary UDP reply is passed to UDP vuln checks without leaking binary banner");
    reset();
    {
        // The stack label must describe the transport that is actually used.
        fake_ipv6 = true;
        output.str("");
        port_scan("::1",0,0,true,3,{},ScanAddrFamily::Auto,{53},overrides);
        const std::string udp_text = output.str();
        check(udp_text.find("IPv6 target (UDP scan)") != std::string::npos &&
              udp_text.find("TCP connect scan") == std::string::npos,
              "IPv6 UDP scan is not labelled as a TCP connect scan");
        reset();
        output.str("");
        port_scan("::1",0,0,false,3,{},ScanAddrFamily::Auto,{80},overrides);
        const std::string tcp_text = output.str();
        check(tcp_text.find("IPv6 target (TCP connect scan)") != std::string::npos &&
              tcp_text.find("UDP scan)") == std::string::npos,
              "IPv6 TCP scan keeps the connect-scan label");
        check(connects==1 && syns==0 && syn_session_acquires==0 && syn_session_opens==0 &&
              syn_session_releases==0 && g_result.warnings.empty(),
              "IPv6 TCP scan never uses SYN probes or SYN sessions");
        fake_ipv6 = false;
        reset();
    }
    {
        // 1. Injected CancellationToken isolates PortScanEngine from g_cancel_token.
        CancellationToken local_token;
        PortScanConfig cfg{};
        cfg.ip = "127.0.0.1";
        cfg.ports = {22, 80, 443};
        cfg.connect_ms = 10000;
        cfg.banner_ms = 1000;
        cfg.retry_count = 0;
        cfg.pool_size = 2;
        cfg.syn_scan = false;
        cfg.udp_scan = false;
        cfg.skip_rate_limiting = true;
        slow_connect_cancel = true;
        std::thread trigger([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            local_token.cancelled.store(true, std::memory_order_relaxed);
        });
        const auto t0 = std::chrono::steady_clock::now();
        PortScanEngine engine(cfg, local_token);
        const ScanResults res = engine.run();
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        trigger.join();
        check(ms < 500 && !g_cancel_token.cancelled.load() && res.filtered_ports.empty(),
              "PortScanEngine honors its injected CancellationToken and omits cancelled probes from filtered");
    }
    reset();
    {
        // 2. Phase 1 cancellation skips Phase 2 and keeps service/risk for open ports.
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        cancel_on_port = 80;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {22, 80, 443}, overrides);
        check(banners == 0 && proto_banners == 0 && http == 0 && tls == 0 && combined == 0,
              "Phase 1 cancellation skips Phase 2 deep analysis");
        check(g_result.ports.size() == 1 && g_result.ports[0].port == 22 &&
              g_result.ports[0].service == "test" && g_result.ports[0].risk == "LOW",
              "Phase 1 cancellation preserves discovered open ports with non-empty service/risk");
        check(g_result.port_scan && g_result.port_scan->scanned_count == 1 &&
              g_result.port_scan->filtered_ports.empty() && g_result.port_scan->error_ports.empty(),
              "cancelled and unstarted probes do not count as scanned");
    }
    reset();
    {
        // 3. Phase 0 calibration cancellation exits before PTR lookup and Phase 1.
        overrides = PortScanOverrides{};
        overrides.connect = true;
        cancel_in_calibration = true;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {22, 80}, overrides);
        check(ptr_calls == 0 && connects == 0 && syns == 0,
              "Phase 0 calibration cancellation skips PTR lookup and Phase 1");
    }
    reset();
    {
        // 4. Phase 1 SYN cancellation still releases its shared SYN session cleanly.
        overrides = PortScanOverrides{};
        overrides.connect = false;
        overrides.threads = 1;
        cancel_on_port = 80;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {22, 80, 443}, overrides);
        check(syn_session_acquires == 1 && syn_session_releases == 1 &&
              banners == 0 && http == 0 && tls == 0,
              "Phase 1 SYN cancellation releases shared SYN session and skips Phase 2");
    }
    reset();
    {
        // 5. Phase 2 enrichment exception preserves open port, partial HTTP metadata, and logs warning.
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 2;
        throw_vuln_port = 80;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {22, 80}, overrides);
        bool port80_ok = false;
        for (const auto& entry : g_result.ports) {
            if (entry.port == 80 && entry.service == "test" && entry.risk == "LOW" &&
                entry.version == "SurvivingHTTP/1.2" && entry.banner == "HTTP/200 SurvivingHTTP/1.2") {
                port80_ok = true;
            }
        }
        check(g_result.ports.size() == 2 && port80_ok,
              "Phase 2 exception preserves confirmed open port and pre-failure HTTP/service/risk fields");
        check(g_result.errors.empty() && g_result.warnings.size() == 1 &&
              g_result.warnings[0].find("port 80 enrichment failed") != std::string::npos &&
              g_result.warnings[0].find("synthetic vuln failure") != std::string::npos,
              "Phase 2 exception is harvested via future.get() into g_result.warnings");
    }
    reset();
    {
        // 6. Phase 1 discovery exception is harvested into g_result.errors while preserving other ports.
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 2;
        throw_connect_port = 80;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {22, 80}, overrides);
        check(g_result.ports.size() == 1 && g_result.ports[0].port == 22,
              "Phase 1 exception on one port preserves other discovered ports");
        check(g_result.errors.size() == 1 &&
              g_result.errors[0].find("port 80 discovery failed") != std::string::npos &&
              g_result.errors[0].find("synthetic connect failure") != std::string::npos,
              "Phase 1 exception is harvested via future.get() into g_result.errors");
        check(g_result.port_scan && g_result.port_scan->scanned_count == 2 &&
              g_result.port_scan->error_ports == std::vector<int>{80},
              "throwing discovery probe is counted once and its port reaches the report");
    }
    reset();
    {
        // 7. All-error scan aggregates repeated errnos deterministically with 5-port sample cap.
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 2;
        for (int p : {21, 22, 23, 25, 53, 80}) {
            custom_outcomes[p] = {PortProbeState::Error, -1, ENETUNREACH};
        }
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80, 53, 25, 23, 22, 21}, overrides);
        check(g_result.ports.empty() && g_result.errors.size() == 1 &&
              g_result.errors[0].find("6 tcp port probes failed (ports 21, 22, 23, 25, 53, ...)") != std::string::npos &&
              g_result.errors[0].find("errno=" + std::to_string(ENETUNREACH)) != std::string::npos,
              "all-error probe scan produces one deterministic aggregated error with 5-port cap");
        check(g_result.port_scan && g_result.port_scan->open_count == 0 &&
              g_result.port_scan->scanned_count == 6 && g_result.os_guess.empty() &&
              g_result.port_scan->error_ports == std::vector<int>({21, 22, 23, 25, 53, 80}),
              "zero-open report retains all errored ports without publishing an OS verdict");
    }
    reset();
    {
        // 8. Mixed partial scan preserves open/filtered ports and keeps errored ports separate.
        PortScanConfig cfg{};
        cfg.ip = "127.0.0.1";
        cfg.ports = {8443, 8080, 443, 80, 22};
        cfg.connect_ms = 200;
        cfg.banner_ms = 200;
        cfg.retry_count = 0;
        cfg.pool_size = 2;
        cfg.syn_scan = false;
        cfg.udp_scan = false;
        cfg.tls_inspect = false;
        cfg.http_probe = false;
        cfg.skip_rate_limiting = true;
        custom_outcomes[22] = {PortProbeState::Open, 5, 0};
        custom_outcomes[80] = {PortProbeState::Error, -1, EMFILE};
        custom_outcomes[443] = {PortProbeState::Error, -1, EMFILE};
        custom_outcomes[8080] = {PortProbeState::Filtered, -1, ETIMEDOUT};
        custom_outcomes[8443] = {PortProbeState::Closed, -1, ECONNREFUSED};

        CancellationToken local_token;
        PortScanEngine engine(cfg, local_token);
        const ScanResults sr = engine.run();
        engine.print_results(sr, sr.os_hint);
        check(!g_result.port_scan && g_result.ports.empty() && g_result.open_ports.empty(),
              "console rendering does not publish the report");
        const auto output_size = output.tellp();
        engine.publish_results(sr);
        check(output.tellp() == output_size, "structured report publication requires no console output");
        check(sr.open_ports.size() == 1 && sr.open_ports[0].port == 22 &&
              g_result.ports.size() == 1 && g_result.ports[0].port == 22,
              "mixed partial scan preserves confirmed open port 22");
        check(sr.filtered_ports == std::vector<int>({8080}) &&
              sr.error_ports == std::vector<int>({80, 443}),
              "mixed partial scan separates filtered ports from errored ports");
        check(g_result.port_scan && g_result.port_scan->scanned_count == 5 &&
              g_result.port_scan->open_count == 1 && g_result.port_scan->protocol == "tcp" &&
              g_result.port_scan->filtered_ports == sr.filtered_ports &&
              g_result.port_scan->error_ports == sr.error_ports &&
              g_result.port_scan->total_time_s == sr.total_time_s &&
              g_result.port_scan->ports_per_sec == sr.ports_per_sec,
              "ports, elapsed time and speed reach the structured report, including closed probes in the count");
        check(g_result.errors.size() == 1 &&
              g_result.errors[0].find("2 tcp port probes failed (ports 80, 443)") != std::string::npos &&
              g_result.errors[0].find("errno=" + std::to_string(EMFILE)) != std::string::npos,
              "mixed partial scan records aggregated EMFILE probe error into g_result.errors");
    }
    reset();
    {
        // 9. Direct port_scan() throws when resolve_for_scan returns empty instead of scanning raw hostname.
        const int before_cal = calibrations.load();
        fail_resolve = true;
        overrides = PortScanOverrides{};
        overrides.connect = true;
        bool threw = false;
        try {
            port_scan("unresolvable.invalid", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80}, overrides);
        } catch (const std::runtime_error& ex) {
            threw = std::string(ex.what()).find("cannot resolve target") != std::string::npos;
        }
        check(threw && calibrations.load() == before_cal && connects.load() == 0 && syns.load() == 0,
              "direct port_scan rejects empty resolution before calibration or probing");
    }
    reset();
    {
        // C8-2 B6: cancellation while resolve_for_scan waits (e.g. on the bounded system NSS
        // fallback) ends a direct port_scan() cleanly before Phase 0 / Phase 1, without the
        // "cannot resolve target" exception; cancellation during the pre-Phase-1 PTR lookup
        // stops before PHASE 1 // DISCOVERY. Without cancellation test 9 above still throws.
        struct CancelOutcome {
            bool threw = false;
            bool interrupted = false;
            bool phase0 = false;
            bool phase1 = false;
            int calibrations = 0;
        };
        auto section_seen = [](const char* title) {
            std::lock_guard<std::mutex> lk(probe_record_mtx);
            return std::find(sections_seen.begin(), sections_seen.end(), title) != sections_seen.end();
        };
        auto run_cancelled_scan = [&](const std::string& target, const PortScanOverrides& scan_overrides) {
            CancelOutcome outcome;
            const auto output_mark = output.str().size();
            const int calibrations_before = calibrations.load();
            try {
                port_scan(target, 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80, 443}, scan_overrides);
            } catch (const std::exception&) {
                outcome.threw = true;
            }
            outcome.interrupted = output.str().find("scan interrupted", output_mark) != std::string::npos;
            outcome.phase0 = section_seen("PHASE 0 // CALIBRATION");
            outcome.phase1 = section_seen("PHASE 1 // DISCOVERY");
            outcome.calibrations = calibrations.load() - calibrations_before;
            return outcome;
        };
        PortScanOverrides scan_overrides;
        scan_overrides.connect = true;
        scan_overrides.threads = 1;
        scan_overrides.http = false;
        scan_overrides.tls = false;

        cancel_in_resolve = true;
        const auto global = run_cancelled_scan("slow-nss.local", scan_overrides);
        check(!global.threw && global.interrupted && !global.phase0 && !global.phase1 &&
                  global.calibrations == 0 && ptr_calls.load() == 0 && connects.load() == 0 &&
                  syns.load() == 0 && g_result.errors.empty(),
              "C8-2 B6: g_cancel_token raised during resolve_for_scan ends port_scan before Phase 0 without 'cannot resolve target'");
        reset();

        CancellationToken scoped_token;
        cancel_token_in_resolve = &scoped_token;
        CancelOutcome scoped;
        {
            ScopedCancelToken scope(scoped_token);
            scoped = run_cancelled_scan("slow-nss.local", scan_overrides);
        }
        check(!scoped.threw && scoped.interrupted && !scoped.phase0 && !scoped.phase1 &&
                  scoped.calibrations == 0 && connects.load() == 0 && syns.load() == 0 &&
                  !g_cancel_token.cancelled.load(),
              "C8-2 B6: a ScopedCancelToken cancelled during resolve_for_scan also ends port_scan before Phase 0");
        reset();

        cancel_in_resolve = true;
        resolve_reply_on_cancel = "127.0.0.1";
        const auto late_reply = run_cancelled_scan("slow-nss.local", scan_overrides);
        check(!late_reply.threw && late_reply.interrupted && !late_reply.phase0 && !late_reply.phase1 &&
                  late_reply.calibrations == 0 && connects.load() == 0 && syns.load() == 0,
              "C8-2 B6: an address returned after cancellation still stops port_scan before Phase 0");
        reset();

        PortScanOverrides ptr_overrides = scan_overrides;
        ptr_overrides.http = true;
        cancel_in_ptr_lookup = true;
        const auto ptr_cancel = run_cancelled_scan("127.0.0.1", ptr_overrides);
        check(!ptr_cancel.threw && ptr_cancel.interrupted && ptr_cancel.phase0 && !ptr_cancel.phase1 &&
                  ptr_cancel.calibrations == 1 && ptr_calls.load() == 1 && connects.load() == 0 &&
                  syns.load() == 0,
              "C8-2 B6: cancellation during the pre-Phase-1 PTR lookup stops before PHASE 1 // DISCOVERY");
    }
    reset();
    {
        // 10. Direct port_scan() with hostname passes resolved scan_ip to SNI/PTR and keeps hostname for SNI.
        resolved_override = "127.0.0.1";
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.http = true;
        overrides.tls = false;
        port_scan("localhost", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80}, overrides);
        check(sni_resolve_arg == "127.0.0.1" && ptr_arg_seen == "127.0.0.1" &&
              g_result.resolved_ip == "127.0.0.1" && http_sni_seen == "localhost",
              "direct port_scan passes scan_ip to SNI/PTR helpers, records resolved_ip, and keeps hostname SNI");
    }
    reset();
    {
        // 11. Protocol probes receive cfg_.banner_ms (not connect_ms), port 465 skips plaintext SMTP/smart_banner,
        // and MySQL/Postgres skip redundant smart_banner before dedicated protocol probes.
        empty_smart_banner = true;
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 2;
        overrides.timeout_ms = 77;
        overrides.banner_timeout_ms = 321;
        overrides.retries = 0;
        overrides.tls = true;
        overrides.http = false;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto,
                  {21, 22, 25, 465, 587, 3306, 5432, 6379, 27017}, overrides);
        bool all_proto_banner_ms = true;
        for (int p : {21, 22, 25, 587, 3306, 5432, 6379, 27017}) {
            if (proto_calls_by_port[p] != 1 || proto_timeouts_seen[p] != 321) {
                all_proto_banner_ms = false;
            }
        }
        check(all_proto_banner_ms,
              "all 7 protocol probes (21/22/25/587/3306/5432/6379/27017) use cfg_.banner_ms instead of connect_ms");
        check(proto_calls_by_port.count(465) == 0 && smart_banner_calls_by_port.count(465) == 0 &&
              tls == 1 && tls_timeouts_by_port[465] == 321,
              "implicit-TLS port 465 skips plaintext SMTP/smart_banner and uses TLS inspection with banner_ms");
        check(smart_banner_calls_by_port.count(3306) == 0 && smart_banner_calls_by_port.count(5432) == 0,
              "ports 3306 and 5432 invoke MySQL/Postgres protocol probes directly without redundant smart_banner");
        bool port465_tls_banner = false;
        for (const auto& entry : g_result.ports) {
            if (entry.port == 465 && entry.tls && entry.tls_version == "TLSv1.3" &&
                entry.banner == "TLSv1.3") {
                port465_tls_banner = true;
            }
        }
        check(port465_tls_banner,
              "implicit-TLS port 465 records TLS version in report banner when no plaintext banner exists");
    }
    reset();
    {
        // 12. Item 12: ptr_lookup runs at most once on enrichment scans, normalizes trailing-dot PTR,
        // and is completely skipped for --udp and --no-tls --no-http scans.
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.retries = 0;
        overrides.tls = true;
        overrides.http = true;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80}, overrides);
        check(ptr_calls.load() == 1 && ptr_arg_seen == "127.0.0.1" && http_sni_seen == "127.0.0.1",
              "enrichment scan on IP with empty PTR invokes ptr_lookup once (no duplicate lookup)");

        reset();
        fake_ptr_reply = "Web.Example.Test.";
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.retries = 0;
        overrides.tls = false;
        overrides.http = true;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80}, overrides);
        check(ptr_calls.load() == 1 && http_sni_seen == "web.example.test",
              "enrichment scan normalizes trailing-dot PTR hostname once for SNI/Host");

        reset();
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.retries = 0;
        overrides.tls = true;
        overrides.http = true;
        port_scan("127.0.0.1", 0, 0, true, 3, {}, ScanAddrFamily::Auto, {53}, overrides);
        check(ptr_calls.load() == 0,
              "UDP scan skips reverse DNS ptr_lookup completely");

        reset();
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.retries = 0;
        overrides.tls = false;
        overrides.http = false;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80}, overrides);
        check(ptr_calls.load() == 0,
              "--no-tls --no-http scan skips reverse DNS ptr_lookup completely");
    }
    reset();
    {
        // 13. Item 13: Build without HAVE_OPENSSL emits explicit console + report warning and skips TLS probes,
        // without warning when --no-tls or --udp is used.
        output.str("");
        output.clear();
        fake_tls_compiled = false;
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.retries = 0;
        overrides.tls = true;
        overrides.http = true;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80, 443, 465}, overrides);
        check(tls.load() == 0 && combined.load() == 0 && http.load() == 1,
              "build without OpenSSL skips TLS/TLS+HTTP probes while keeping plaintext HTTP");
        check(g_result.warnings.size() == 1 &&
                  g_result.warnings[0].find("built without OpenSSL") != std::string::npos &&
                  output.str().find("TLS inspection unavailable") != std::string::npos,
              "build without OpenSSL records explicit warning in console and g_result.warnings");

        reset();
        output.str("");
        output.clear();
        fake_tls_compiled = false;
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.retries = 0;
        overrides.tls = true;
        overrides.http = false;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {443}, overrides);
        check(ptr_calls.load() == 0 && g_result.warnings.size() == 1,
              "build without OpenSSL with --no-http skips ptr_lookup and still warns once about missing TLS");

        reset();
        fake_tls_compiled = false;
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.retries = 0;
        overrides.tls = false;
        overrides.http = false;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {443}, overrides);
        check(g_result.warnings.empty() && ptr_calls.load() == 0,
              "--no-tls suppresses missing-OpenSSL warning when TLS was not requested");

        reset();
        fake_tls_compiled = false;
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.retries = 0;
        overrides.tls = true;
        overrides.http = true;
        port_scan("127.0.0.1", 0, 0, true, 3, {}, ScanAddrFamily::Auto, {53}, overrides);
        check(g_result.warnings.empty(),
              "--udp suppresses missing-OpenSSL warning when TLS is inapplicable");
    }
    reset();
    {
        // 14. Item 14: HTTP 200 without Server header must leave entry.version empty (never "HTTP/200").
        return_http_smart_banner = true;
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.retries = 0;
        overrides.tls = false;
        overrides.http = true;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80}, overrides);
        check(g_result.ports.size() == 1U && g_result.ports[0].port == 80 &&
                  g_result.ports[0].banner == "HTTP/200" && g_result.ports[0].version.empty(),
              "HTTP 200 without Server header keeps banner=HTTP/200 and empty version");
    }
    reset();
    {
        // 15. Item 15: --recon report integrity (port upsert without duplicates, os_guess preservation,
        // protocol separation, and domain SNI preservation when port_scan receives resolved IP).
        g_result.target = "app.example.test";
        g_result.os_guess = "Windows (Confirmed via TCP SYN)";
        PortEntry shallow80{};
        shallow80.port = 80; shallow80.protocol = "tcp"; shallow80.service = "HTTP";
        shallow80.banner = "HEAD-banner"; shallow80.risk = "LOW"; shallow80.latency_ms = 0;
        PortEntry shallow443{};
        shallow443.port = 443; shallow443.protocol = "tcp"; shallow443.service = "HTTPS";
        shallow443.risk = "LOW"; shallow443.latency_ms = 0; shallow443.tls = false;
        PortEntry shallow3306{};
        shallow3306.port = 3306; shallow3306.protocol = "tcp"; shallow3306.service = "MySQL";
        shallow3306.banner = "MySQL-quick"; shallow3306.risk = "MED";
        g_result.ports = {shallow80, shallow443, shallow3306};
        g_result.open_ports = {{80, "HTTP"}, {443, "HTTPS"}, {3306, "MySQL"}};

        empty_smart_banner = true;
        fake_os_verdict = "Linux/Unix";
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.retries = 0;
        overrides.tls = true;
        overrides.http = true;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {22, 80, 443, 8443}, overrides);

        std::vector<int> got_ports;
        for (const auto& e : g_result.ports) got_ports.push_back(e.port);
        std::vector<int> got_open;
        for (const auto& p : g_result.open_ports) got_open.push_back(p.first);
        const std::vector<int> expected_ports = {22, 80, 443, 3306, 8443};
        check(got_ports == expected_ports && got_open == expected_ports,
              "Item 15: print_results upserts pre-existing ip_intel ports without duplicates in sorted order");
        check(g_result.ports[1].port == 80 && g_result.ports[1].banner == "HEAD-banner" &&
                  g_result.ports[1].latency_ms == 1,
              "Item 15: upsert replaces latency and preserves prior banner when new banner is empty");
        check(g_result.ports[2].port == 443 && g_result.ports[2].tls &&
                  g_result.ports[2].tls_version == "TLSv1.3" && g_result.ports[2].latency_ms == 1,
              "Item 15: shallow ip_intel 443 entry is upgraded in-place with TLS enrichment");
        check(g_result.ports[3].port == 3306 && g_result.ports[3].banner == "MySQL-quick",
              "Item 15: unscanned pre-existing ip_intel port is retained in report");
        check(g_result.os_guess == "Windows (Confirmed via TCP SYN)",
              "Item 15: port_scan preserves non-unknown os_detect verdict even when port weights guess Linux/Unix");
        check(http_sni_seen == "app.example.test" && tls_sni_seen == "app.example.test",
              "Item 15: preserved g_result.target domain is passed as SNI/Host even when port_scan gets IP");

        // Verify TCP/UDP protocol separation on the same port number.
        reset();
        PortEntry tcp53{};
        tcp53.port = 53; tcp53.protocol = "tcp"; tcp53.service = "DNS";
        g_result.ports = {tcp53};
        g_result.open_ports = {{53, "DNS"}};
        overrides = PortScanOverrides{};
        overrides.connect = true; overrides.threads = 1; overrides.retries = 0;
        overrides.tls = false; overrides.http = false;
        port_scan("127.0.0.1", 0, 0, true, 3, {}, ScanAddrFamily::Auto, {53}, overrides);
        check(g_result.ports.size() == 2U &&
                  g_result.ports[0].port == 53 && g_result.ports[0].protocol == "tcp" &&
                  g_result.ports[1].port == 53 && g_result.ports[1].protocol == "udp" &&
                  g_result.open_ports.size() == 1U,
              "Item 15: TCP and UDP entries for the same port coexist without colliding");
        check(g_result.os_guess == "unknown",
              "Item 15: standalone scan with empty prior os_guess still records unknown");

        // Verify unknown os_detect verdict can be upgraded by a concrete port_scan verdict.
        reset();
        g_result.os_guess = "unknown";
        fake_os_verdict = "BSD/macOS";
        overrides = PortScanOverrides{};
        overrides.connect = true; overrides.threads = 1; overrides.retries = 0;
        overrides.tls = false; overrides.http = false;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {548}, overrides);
        check(g_result.os_guess == "BSD/macOS",
              "Item 15: unknown os_detect verdict upgrades when port_scan produces concrete OS hint");

        // Verify non-unknown os_detect verdict is not clobbered by unknown port_scan verdict.
        reset();
        g_result.os_guess = "Network Device";
        overrides = PortScanOverrides{};
        overrides.connect = true; overrides.threads = 1; overrides.retries = 0;
        overrides.tls = false; overrides.http = false;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {8443}, overrides);
        check(g_result.os_guess == "Network Device",
              "Item 15: concrete os_detect verdict is never overwritten by unknown port_scan hint");
    }
    for (const bool udp : {false, true}) {
        reset();
        const int port = udp ? 53 : 22;
        empty_smart_banner = true;
        PortEntry prior;
        prior.port = port;
        prior.protocol = udp ? "udp" : "tcp";
        prior.banner = "prior banner";
        prior.version = "old/1.0";
        prior.vulns = {"FIXTURE:HIGH:previous finding"};
        g_result.ports = {prior};
        PortScanOverrides scan_overrides;
        scan_overrides.connect = true;
        scan_overrides.threads = 1;
        scan_overrides.tls = false;
        scan_overrides.http = false;
        port_scan("127.0.0.1", 0, 0, udp, 3, {}, ScanAddrFamily::Auto, {port}, scan_overrides);
        check(g_result.ports.size() == 1 && g_result.ports[0].banner == prior.banner &&
                  g_result.ports[0].version == prior.version && g_result.ports[0].vulns == prior.vulns,
              "open port without fresh service evidence retains prior enrichment and findings");
    }
    reset();
    {
        CancellationToken token;
        PortScanEngine engine(PortScanConfig{}, token);
        g_result.target = "example.test";
        g_result.os_guess = "Network Device";

        PortEntry prior_tls;
        prior_tls.port = 443;
        prior_tls.protocol = "tcp";
        prior_tls.service = "HTTPS";
        prior_tls.banner = "Prior banner";
        prior_tls.tls = true;
        prior_tls.tls_cn = "old.example.test";
        prior_tls.tls_issuer = "Test CA";
        prior_tls.tls_expiry = "2030-01-01";
        prior_tls.tls_sans = {"old.example.test", "alt.example.test"};
        prior_tls.tls_expired = true;
        prior_tls.tls_self_signed = true;
        prior_tls.http = true;
        prior_tls.http_status_code = 302;
        prior_tls.http_redirect_location = "/old";
        prior_tls.http_hsts = true;
        prior_tls.http_interesting_paths = {"/old/admin"};
        prior_tls.vulns_checked = true;
        prior_tls.vulns = {"CVE-TEST:HIGH:previous finding"};

        PortEntry prior_ssh;
        prior_ssh.port = 22;
        prior_ssh.protocol = "tcp";
        prior_ssh.banner = "SSH-2.0";
        PortEntry duplicate_ssh = prior_ssh;
        duplicate_ssh.banner = "later duplicate";
        duplicate_ssh.version = "OpenSSH";
        g_result.ports = {prior_tls, prior_ssh, duplicate_ssh};
        g_result.open_ports = {{443, "HTTPS"}, {22, "SSH"}, {22, "duplicate"}};

        ScanResults partial;
        partial.open_ports.resize(2);
        partial.open_ports[0].port = 443;
        partial.open_ports[0].service = "HTTPS";
        partial.open_ports[0].latency_ms = 6;
        partial.open_ports[1].port = 443;
        partial.open_ports[1].latency_ms = 8;
        partial.open_ports[1].vulns_checked = true;
        partial.scanned_count = 1;
        partial.os_hint = "other";
        const auto effective_os = engine.publish_results(partial);
        check(g_result.ports.size() == 2 && g_result.ports[0].port == 22 &&
                  g_result.ports[0].banner == "SSH-2.0" && g_result.ports[0].version == "OpenSSH" &&
                  g_result.open_ports == std::vector<std::pair<int, std::string>>({{22, "SSH"}, {443, "HTTPS"}}) &&
                  g_result.port_scan && g_result.port_scan->open_count == 1 &&
                  g_result.port_scan->scanned_count == 1,
              "unsorted Recon input and repeated scan rows are normalized in both port lists");
        check(g_result.ports.size() == 2 && g_result.ports[1].port == 443 &&
                  g_result.ports[1].latency_ms == 8 && g_result.ports[1].banner == prior_tls.banner &&
                  g_result.ports[1].tls_sans == prior_tls.tls_sans && g_result.ports[1].tls_self_signed &&
                  g_result.ports[1].http_redirect_location == prior_tls.http_redirect_location &&
                  g_result.ports[1].http_interesting_paths == prior_tls.http_interesting_paths &&
                  g_result.ports[1].vulns == prior_tls.vulns && g_result.ports[1].vulns_checked &&
                  effective_os == "Network Device" && g_result.target == "example.test",
              "partial enrichment keeps earlier Recon observations while updating measured latency");

        ScanResults http_only;
        http_only.scanned_count = 1;
        PortResult update;
        update.port = 443;
        update.http_port = true;
        update.http.status_code = 302;
        update.vulns_checked = true;
        update.vulns = {{"HTTP-TEST", "new observation", "HIGH"}};
        http_only.open_ports.push_back(update);
        engine.publish_results(http_only);
        engine.publish_results(http_only);
        check(g_result.ports[1].tls_cn == prior_tls.tls_cn &&
                  g_result.ports[1].vulns == std::vector<std::string>{
                      "HTTP-TEST:HIGH:new observation", "CVE-TEST:HIGH:previous finding"},
              "partial refresh preserves earlier hints once alongside new hints");

        ScanResults fresh;
        PortResult observed;
        observed.port = 443;
        observed.version = "example/2.0";
        observed.tls_port = true;
        observed.tls.cn = "new.example.test";
        observed.tls.issuer = "New Test CA";
        observed.tls.expiry = "2031-01-01";
        observed.tls.tls_version = "TLSv1.3";
        observed.tls.cipher = "TLS_AES_128_GCM_SHA256";
        observed.http_port = true;
        observed.http.status_code = 200;
        observed.http.server = "example/2.0";
        observed.http.powered_by = "example";
        observed.http.title = "Fixture";
        observed.http.csp = true;
        observed.http.x_frame = true;
        observed.vulns_checked = true;
        fresh.open_ports.push_back(observed);
        fresh.scanned_count = 1;
        engine.publish_results(fresh);
        check(g_result.ports.size() == 2 && g_result.ports[1].tls &&
                  g_result.ports[1].tls_version == observed.tls.tls_version &&
                  g_result.ports[1].tls_cipher == observed.tls.cipher &&
                  g_result.ports[1].tls_cn == observed.tls.cn &&
                  g_result.ports[1].tls_issuer == observed.tls.issuer &&
                  g_result.ports[1].tls_expiry == observed.tls.expiry &&
                  g_result.ports[1].tls_sans.empty() && !g_result.ports[1].tls_expired &&
                  !g_result.ports[1].tls_self_signed,
              "fresh certificate keeps its own SAN and trust indicators");
        check(g_result.ports.size() == 2 && g_result.ports[1].http &&
                  g_result.ports[1].http_status_code == 200 &&
                  g_result.ports[1].http_server == observed.http.server &&
                  g_result.ports[1].http_powered_by == observed.http.powered_by &&
                  g_result.ports[1].http_title == observed.http.title &&
                  g_result.ports[1].http_csp && g_result.ports[1].http_x_frame &&
                  !g_result.ports[1].http_hsts && g_result.ports[1].http_redirect_location.empty() &&
                  g_result.ports[1].http_interesting_paths.empty() &&
                  g_result.ports[1].version == observed.version &&
                  g_result.ports[1].vulns_checked && g_result.ports[1].vulns.empty(),
              "fresh HTTP and hint results replace the previous response and hints as a unit");
    }
    reset();
    {
        CancellationToken token;
        PortScanEngine tcp_engine(PortScanConfig{}, token);
        PortScanConfig udp_config{};
        udp_config.udp_scan = true;
        PortScanEngine udp_engine(udp_config, token);
        ScanResults tcp;
        constexpr int max_port = 65535;
        tcp.open_ports.reserve(max_port);
        for (int port = 1; port <= max_port; ++port) {
            PortResult row;
            row.port = port;
            tcp.open_ports.push_back(row);
            if (port % 2 == 0) {
                PortEntry prior;
                prior.port = port;
                prior.protocol = "tcp";
                prior.banner = "retained";
                g_result.ports.push_back(std::move(prior));
                g_result.open_ports.emplace_back(port, "previous");
            }
        }
        tcp.scanned_count = tcp.open_ports.size();
        ScanResults udp;
        PortResult udp_row;
        udp_row.port = 53;
        udp_row.service = "DNS";
        udp.open_ports.push_back(udp_row);
        udp.scanned_count = 1;
        std::thread tcp_thread([&] { tcp_engine.publish_results(tcp); });
        std::thread udp_thread([&] { udp_engine.publish_results(udp); });
        tcp_thread.join();
        udp_thread.join();

        bool ordered = g_result.ports.size() == max_port + 1U && g_result.open_ports.size() == max_port;
        for (int port = 1; ordered && port <= max_port; ++port) {
            const auto index = static_cast<std::size_t>(port - 1);
            const auto& tcp_entry = g_result.ports[index + (port > 53 ? 1U : 0U)];
            ordered = tcp_entry.port == port && tcp_entry.protocol == "tcp" &&
                      tcp_entry.banner == (port % 2 == 0 ? "retained" : "") &&
                      g_result.open_ports[index].first == port;
        }
        check(ordered && g_result.ports[53].port == 53 && g_result.ports[53].protocol == "udp" &&
                  g_result.open_ports[52].second == "DNS",
              "concurrent TCP and UDP publication preserves sorted unique keys and earlier banners at full port scale");
        check(g_result.port_scan &&
                  ((g_result.port_scan->protocol == "tcp" && g_result.port_scan->open_count == max_port &&
                    g_result.port_scan->scanned_count == max_port) ||
                   (g_result.port_scan->protocol == "udp" && g_result.port_scan->open_count == 1 &&
                    g_result.port_scan->scanned_count == 1)),
              "last scan summary is consistent after concurrent publication");
    }
    reset();
    // Stop before the first probe so range tests exercise configuration without
    // waiting for thousands of simulated TCP or UDP responses.
    struct TimingCase {
        bool udp;
        int profile;
        int last_port;
        int timeout;
        int retries;
        int workers;
        bool bypass_limiter;
        const char* label;
        int excluded_port = 0;
    };
    const TimingCase timing_cases[] = {
        {false, 0, 101, 5000, 3, 5, false, "TCP T0 retains five workers above 100 ports"},
        {false, 0, 5001, 5000, 3, 5, false, "TCP T0 retains quiet settings above 5000 ports"},
        {false, 1, 5001, 2000, 2, 10, false, "TCP T1 retains quiet settings above 5000 ports"},
        {false, 3, 5001, 800, 1, 150, true, "TCP T3 keeps automatic large-range settings"},
        {true, 0, 1000, 5000, 0, 5, false, "UDP T0 forces zero retries on small scans"},
        {true, 1, 1000, 2000, 0, 10, false, "UDP T1 forces zero retries on small scans"},
        {true, 2, 1000, 1500, 0, 30, false, "UDP T2 forces zero retries on small scans"},
        {true, 3, 1000, 1500, 0, 50, false, "UDP T3 retains small-scan defaults"},
        {true, 4, 1000, 1200, 0, 100, false, "UDP T4 respects timeout floor and zero retries"},
        {true, 5, 1000, 1200, 0, 100, false, "UDP T5 respects small-scan timeout and workers"},
        {true, 5, 1001, 1000, 0, 100, false, "UDP T5 respects bounds at 1001 ports"},
        {true, 5, 5000, 1000, 0, 100, false, "UDP T5 respects bounds at 5000 ports"},
        {true, 5, 5001, 600, 0, 75, true, "UDP T5 respects bounds at 5001 ports"},
        {true, 5, 5001, 1000, 0, 100, false, "UDP T5 applies range bounds after exclusions", 5001},
        {true, 5, 10000, 600, 0, 75, true, "UDP T5 respects bounds at 10000 ports"},
        {true, 5, 10001, 400, 0, 50, true, "UDP T5 respects bounds above 10000 ports"},
        {true, 1, 10001, 400, 0, 10, false, "large UDP T1 retains quiet worker and rate policy"},
    };
    struct rlimit inherited{};
    const bool has_descriptor_limit = getrlimit(RLIMIT_NOFILE, &inherited) == 0 &&
                                      inherited.rlim_cur != RLIM_INFINITY;
    const rlim_t available = inherited.rlim_cur > 50 ? inherited.rlim_cur - 50 : 0;
    const auto effective_workers = [&](int workers) {
        const rlim_t safe = std::max<rlim_t>(1, available / 3);
        return has_descriptor_limit
            ? static_cast<int>(std::min<rlim_t>(static_cast<rlim_t>(workers), safe))
            : workers;
    };
    for (const auto& test : timing_cases) {
        reset();
        output.str("");
        cancel_at_discovery_start = true;
        overrides = PortScanOverrides{};
        overrides.connect = !test.udp;
        overrides.http = false;
        overrides.tls = false;
        const int before_calibration = calibrations;
        std::set<int> excluded;
        if (test.excluded_port != 0) excluded.insert(test.excluded_port);
        port_scan("127.0.0.1", 1, test.last_port, test.udp, test.profile, excluded,
                  ScanAddrFamily::Auto, {}, overrides);
        const auto expected = "timeout: " + std::to_string(test.timeout) +
                              "ms  retries: " + std::to_string(test.retries) +
                              "  threads: " + std::to_string(effective_workers(test.workers)) + "\n";
        const auto trace = output.str();
        const bool bypass = trace.find("rate limiter disabled") != std::string::npos;
        check(trace.find(expected) != std::string::npos && bypass == test.bypass_limiter &&
              calibrations == before_calibration + (test.udp ? 0 : 1), test.label);
    }
    reset();
    output.str("");
    cancel_at_discovery_start = true;
    overrides = PortScanOverrides{};
    overrides.threads = 55;
    overrides.timeout_ms = 55;
    overrides.retries = 7;
    port_scan("127.0.0.1", 1, 10001, true, 5, {}, ScanAddrFamily::Auto, {}, overrides);
    const auto udp_override = "timeout: 55ms  retries: 0  threads: " +
                              std::to_string(effective_workers(55)) + "\n";
    check(output.str().find(udp_override) != std::string::npos,
          "explicit UDP timeout and workers supersede defaults while retries stay zero");
    reset();
    {
        // --rate: an explicit probe rate re-enables the limiter that -T5 drops above 5,000 ports.
        output.str("");
        cancel_at_discovery_start = true;
        overrides = PortScanOverrides{};
        overrides.connect = true; overrides.tls = false; overrides.http = false;
        port_scan("127.0.0.1", 1, 10001, false, 5, {}, ScanAddrFamily::Auto, {}, overrides);
        const auto profile_trace = output.str();
        check(profile_trace.find("rate limiter disabled") != std::string::npos &&
                  profile_trace.find("  rate: ") == std::string::npos,
              "-T5 above 5,000 ports disables the limiter without --rate");
        reset();
        output.str("");
        cancel_at_discovery_start = true;
        overrides = PortScanOverrides{};
        overrides.connect = true; overrides.tls = false; overrides.http = false;
        overrides.rate_limit_rps = 50.0;
        port_scan("127.0.0.1", 1, 10001, false, 5, {}, ScanAddrFamily::Auto, {}, overrides);
        const auto rate_trace = output.str();
        check(rate_trace.find("rate limiter disabled") == std::string::npos &&
                  rate_trace.find("  rate: 50 probes/s  burst: 50  (--rate)\n") != std::string::npos,
              "explicit --rate keeps the limiter on and reports rate and burst");
        reset();
        output.str("");
        cancel_at_discovery_start = true;
        overrides = PortScanOverrides{};
        overrides.connect = true; overrides.tls = false; overrides.http = false;
        port_scan("127.0.0.1", 0, 0, false, 0, {}, ScanAddrFamily::Auto, {22, 80}, overrides);
        check(output.str().find("  rate: 10 probes/s  burst: 5\n") != std::string::npos,
              "default profile rate is reported (-T0: 10/s, burst 5)");
        reset();
    }
    {
        // Item 21.1: open_c / filt_c / err_c must update before draw_progress is invoked.
        auto phase1_progress = [&]() {
            std::vector<ProgressEvent> out;
            for (const auto& ev : progress_events) {
                if (ev.label != "banners...") out.push_back(ev);
            }
            return out;
        };
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.http = false;
        overrides.tls = false;

        output.str("");
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {22}, overrides);
        {
            const auto p1 = phase1_progress();
            check(p1.size() == 1U && p1[0].done == 1 && p1[0].total == 1 &&
                      p1[0].label == "1 open, 0 filtered",
                  "Item 21: single open port updates open_c before draw_progress");
        }

        reset();
        custom_outcomes[80] = {PortProbeState::Filtered, -1, ETIMEDOUT};
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80}, overrides);
        {
            const auto p1 = phase1_progress();
            check(p1.size() == 1U && p1[0].done == 1 && p1[0].total == 1 &&
                      p1[0].label == "0 open, 1 filtered",
                  "Item 21: single filtered port updates filt_c before draw_progress");
        }

        reset();
        custom_outcomes[443] = {PortProbeState::Error, -1, EMFILE};
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {443}, overrides);
        {
            const auto p1 = phase1_progress();
            check(p1.size() == 1U && p1[0].done == 1 && p1[0].total == 1 &&
                      p1[0].label == "0 open, 0 filtered, 1 errors",
                  "Item 21: single error port updates err_c before draw_progress");
        }

        reset();
        custom_outcomes[22] = {PortProbeState::Open, 3, 0};
        custom_outcomes[80] = {PortProbeState::Closed, -1, ECONNREFUSED};
        custom_outcomes[443] = {PortProbeState::Filtered, -1, ETIMEDOUT};
        custom_outcomes[8080] = {PortProbeState::Error, -1, ENETUNREACH};
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {22, 80, 443, 8080}, overrides);
        {
            const auto p1 = phase1_progress();
            check(p1.size() == 1U && p1[0].done == 4 && p1[0].total == 4 &&
                      p1[0].label == "1 open, 1 filtered, 1 errors",
                  "Item 21: mixed outcomes all update counters before final draw_progress");
        }

        reset();
        std::vector<int> ports_205;
        ports_205.reserve(205U);
        for (int p = 1; p <= 205; ++p) {
            ports_205.push_back(p);
            custom_outcomes[p] = {PortProbeState::Closed, -1, ECONNREFUSED};
        }
        // In priority order: 22 (#1), 80 (#2), ..., 200 (#200), ..., 205 (#205).
        custom_outcomes[22] = {PortProbeState::Open, 2, 0};
        custom_outcomes[80] = {PortProbeState::Filtered, -1, ETIMEDOUT};
        custom_outcomes[200] = {PortProbeState::Error, -1, ENETUNREACH};
        custom_outcomes[205] = {PortProbeState::Open, 4, 0};
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, ports_205, overrides);
        {
            const auto p1 = phase1_progress();
            check(p1.size() == 2U &&
                      p1[0].done == 200 && p1[0].total == 205 &&
                      p1[0].label == "1 open, 1 filtered, 1 errors" &&
                      p1[1].done == 205 && p1[1].total == 205 &&
                      p1[1].label == "2 open, 1 filtered, 1 errors",
                  "Item 21: 200th and final draw_progress milestones include the current port's outcome");
        }

        reset();
        {
            // Multithreaded progress bar: strictly monotonic done and exact final counts under 8 workers.
            std::vector<int> ports_405;
            ports_405.reserve(405U);
            for (int p = 1; p <= 405; ++p) {
                ports_405.push_back(p);
                if (p <= 10) custom_outcomes[p] = {PortProbeState::Open, 2, 0};
                else if (p <= 30) custom_outcomes[p] = {PortProbeState::Filtered, -1, ETIMEDOUT};
                else if (p <= 45) custom_outcomes[p] = {PortProbeState::Error, -1, ENETUNREACH};
                else custom_outcomes[p] = {PortProbeState::Closed, -1, ECONNREFUSED};
            }
            PortScanOverrides mt_overrides = overrides;
            mt_overrides.threads = 8;
            port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, ports_405, mt_overrides);
            const auto p1 = phase1_progress();
            bool monotonic = !p1.empty();
            int prev_done = 0;
            for (const auto& ev : p1) {
                if (ev.total != 405 || ev.done <= prev_done) monotonic = false;
                prev_done = ev.done;
            }
            check(monotonic && p1.back().done == 405 &&
                      p1.back().label == "10 open, 20 filtered, 15 errors",
                  "Item 21: multithreaded progress stays monotonic and ends with exact final counts");
        }

        reset();
        output.str("");
        CancellationToken local_token;
        PortScanConfig cfg{};
        cfg.ip = "127.0.0.1";
        cfg.ports = {22, 80, 443};
        cfg.exclude_ports = {22};
        cfg.pool_size = 1;
        cfg.syn_scan = false;
        cfg.skip_rate_limiting = true;
        PortScanEngine engine(cfg, local_token);
        const ScanResults excluded_direct = engine.run();
        {
            const auto p1 = phase1_progress();
            check(output.str().find("sweeping 2 ports...") != std::string::npos &&
                      excluded_direct.open_ports.size() == 2U &&
                      p1.size() == 1U &&
                      p1[0].done == 2 && p1[0].total == 2 &&
                      p1[0].label == "2 open, 0 filtered",
                  "Item 21: direct PortScanEngine filters exclude_ports before sweeping and progress total");
        }
    }
    reset();
    {
        // Item 21.2: ports_per_sec uses phase1_done rather than total requested ports.
        cancel_at_discovery_start = true;
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.http = false;
        overrides.tls = false;
        port_scan("127.0.0.1", 1, 500, false, 3, {}, ScanAddrFamily::Auto, {}, overrides);
        check(g_result.port_scan && g_result.port_scan->scanned_count == 0U &&
                  g_result.port_scan->ports_per_sec == 0,
              "Item 21: cancelled scan with zero completed probes reports 0 ports/sec");

        reset();
        CancellationToken local_token;
        PortScanConfig cfg{};
        cfg.ip = "127.0.0.1";
        cfg.ports = {22, 80, 443};
        cfg.exclude_ports = {22, 80, 443};
        cfg.pool_size = 1;
        cfg.syn_scan = false;
        cfg.skip_rate_limiting = true;
        const ScanResults all_excluded = PortScanEngine(cfg, local_token).run();
        check(all_excluded.scanned_count == 0U && all_excluded.ports_per_sec == 0,
              "Item 21: fully excluded direct PortScanEngine reports 0 ports/sec");

        reset();
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.http = false;
        overrides.tls = false;
        // Port 22 is swept first (Open), port 80 second (sleeps 55ms then cancels).
        slow_cancel_on_port = 80;
        port_scan("127.0.0.1", 1, 500, false, 3, {}, ScanAddrFamily::Auto, {}, overrides);
        const int expected_partial_pps = g_result.port_scan
            ? static_cast<int>(1.0 / std::max(g_result.port_scan->total_time_s, 0.01))
            : -1;
        check(g_result.port_scan && g_result.port_scan->scanned_count == 1U &&
                  g_result.port_scan->total_time_s >= 0.04 &&
                  g_result.port_scan->ports_per_sec == expected_partial_pps &&
                  g_result.port_scan->ports_per_sec < 100,
              "Item 21: interrupted scan computes ports_per_sec from phase1_done, not total");
    }
    reset();
    {
        // Item 21.3: 0 open ports still prints SCAN STATS and emits LOG_INFO("port_scan", ...).
        char log_tmpl[] = "/tmp/dn_port_flags_item21_XXXXXX";
        const int tmp_fd = ::mkstemp(log_tmpl);
        check(tmp_fd >= 0, "Item 21: create temporary JSONL log file");
        if (tmp_fd >= 0) {
            ::close(tmp_fd);
            struct TempLogGuard {
                std::string path;
                ~TempLogGuard() {
                    Logger::get().close();
                    if (!path.empty()) ::unlink(path.c_str());
                }
            } log_guard{log_tmpl};

            const bool logger_ready = Logger::get().init(log_guard.path, LogLevel::INFO);
            output.str("");
            custom_outcomes[22] = {PortProbeState::Closed, -1, ECONNREFUSED};
            custom_outcomes[80] = {PortProbeState::Filtered, -1, ETIMEDOUT};
            custom_outcomes[443] = {PortProbeState::Error, -1, ENETUNREACH};
            overrides = PortScanOverrides{};
            overrides.connect = true;
            overrides.threads = 1;
            overrides.http = false;
            overrides.tls = false;
            port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {22, 80, 443}, overrides);
            Logger::get().close();

            const std::string out_zero = output.str();
            const bool has_scan_stats =
                std::find(sections_seen.begin(), sections_seen.end(), "SCAN STATS") != sections_seen.end();
            const bool has_phase3 =
                std::find(sections_seen.begin(), sections_seen.end(), "PHASE 3 // RESULTS") != sections_seen.end();
            const bool has_hints =
                std::find(sections_seen.begin(), sections_seen.end(), "SECURITY HINTS") != sections_seen.end();
            check(has_scan_stats && !has_phase3 && !has_hints,
                  "Item 21: zero-open scan prints SCAN STATS without PHASE 3 or SECURITY HINTS");
            check(out_zero.find("no open ports found") != std::string::npos &&
                      out_zero.find("[os guess]      unknown\n") != std::string::npos &&
                      out_zero.find("[open ports]    0\n") != std::string::npos &&
                      out_zero.find("[filtered]      1\n") != std::string::npos &&
                      out_zero.find("[probe errors]  1\n") != std::string::npos &&
                      out_zero.find("[scan time]") != std::string::npos &&
                      out_zero.find("[speed]") != std::string::npos &&
                      g_result.os_guess.empty(),
                  "Item 21: zero-open scan renders full SCAN STATS while keeping g_result.os_guess empty");

            std::ifstream log_in(log_guard.path);
            const std::string log_text((std::istreambuf_iterator<char>(log_in)),
                                       std::istreambuf_iterator<char>());
            check(logger_ready &&
                      log_text.find("\"lv\":\"INF\"") != std::string::npos &&
                      log_text.find("\"mod\":\"port_scan\"") != std::string::npos &&
                      log_text.find("done target=127.0.0.1 open=0 filtered=1 errors=1") != std::string::npos,
                  "Item 21: zero-open scan emits LOG_INFO done summary");
        }

        reset();
        g_result.os_guess = "Linux/Unix";
        custom_outcomes[80] = {PortProbeState::Closed, -1, ECONNREFUSED};
        output.str("");
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.http = false;
        overrides.tls = false;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80}, overrides);
        check(output.str().find("[os guess]      Linux/Unix\n") != std::string::npos &&
                  g_result.os_guess == "Linux/Unix",
              "Item 21: zero-open Recon scan displays and preserves prior os_detect verdict");
    }
    reset();
    {
        // Item 21.4: port_scan prints port list counts AFTER applying --exclude across all modes.
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.http = false;
        overrides.tls = false;

        output.str("");
        port_scan("127.0.0.1", 0, 0, false, 3, {80}, ScanAddrFamily::Auto, {22, 80, 443}, overrides);
        check(output.str().find("mode: custom list (2 ports)\n") != std::string::npos &&
                  output.str().find("sweeping 2 ports...\n") != std::string::npos,
              "Item 21: custom list prints post-exclude port count");

        reset();
        output.str("");
        cancel_at_discovery_start = true;
        port_scan("127.0.0.1", 1, 10, false, 3, {2, 5}, ScanAddrFamily::Auto, {}, overrides);
        check(output.str().find("range: 1-10 (8 ports)\n") != std::string::npos &&
                  output.str().find("sweeping 8 ports...\n") != std::string::npos,
              "Item 21: port range prints post-exclude port count");

        reset();
        output.str("");
        cancel_at_discovery_start = true;
        const size_t expected_top100 = port_presets::TOP100.size() - 2U;
        port_scan("127.0.0.1", 0, 1, false, 3, {80, 443}, ScanAddrFamily::Auto, {}, overrides);
        check(output.str().find("mode: legacy preset 100 (" + std::to_string(expected_top100) + " ports)\n") != std::string::npos &&
                  output.str().find("sweeping " + std::to_string(expected_top100) + " ports...\n") != std::string::npos,
              "Item 21: legacy preset 100 prints post-exclude port count");

        reset();
        output.str("");
        cancel_at_discovery_start = true;
        const size_t expected_top1000 = port_presets::TOP1000.size() - 3U;
        port_scan("127.0.0.1", 0, 0, false, 3, {22, 80, 443}, ScanAddrFamily::Auto, {}, overrides);
        check(output.str().find("mode: legacy preset 1000 (" + std::to_string(expected_top1000) + " ports)\n") != std::string::npos &&
                  output.str().find("sweeping " + std::to_string(expected_top1000) + " ports...\n") != std::string::npos,
              "Item 21: legacy preset 1000 prints post-exclude port count");

        reset();
        output.str("");
        bool single_excluded_threw = false;
        try {
            port_scan("127.0.0.1", 80, 0, false, 3, {80}, ScanAddrFamily::Auto, {}, overrides);
        } catch (const std::invalid_argument&) {
            single_excluded_threw = true;
        }
        check(single_excluded_threw && output.str().find("single port") == std::string::npos,
              "Item 21: excluded single port throws before printing single-port mode");
    }
    reset();
    {
        // Item 22: RateLimiter validation, cancellation, configurability, and local PortScanEngine pacing.
        {
            RateLimiter zero_rl(0.0);
            RateLimiter neg_rl(-5.0);
            RateLimiter nan_rl(std::numeric_limits<double>::quiet_NaN());
            RateLimiter inf_rl(std::numeric_limits<double>::infinity());
            check(!zero_rl.enabled() && !neg_rl.enabled() && !nan_rl.enabled() && !inf_rl.enabled(),
                  "Item 22: RateLimiter treats <= 0, NaN, and Inf RPS as disabled without UB");
            check(zero_rl.try_acquire() && neg_rl.try_acquire() && nan_rl.try_acquire() && inf_rl.try_acquire(),
                  "Item 22: disabled RateLimiter permits try_acquire immediately");
            std::atomic<bool> already_cancelled{true};
            check(!zero_rl.acquire(already_cancelled),
                  "Item 22: disabled RateLimiter still honors pre-cancelled token");
        }

        {
            // rps * burst_factor < 1.0 must clamp max_tokens >= 1.0 instead of looping forever.
            RateLimiter slow_sub_unit(0.2, 2.0);
            check(slow_sub_unit.enabled() && slow_sub_unit.max_tokens() >= 1.0 &&
                      slow_sub_unit.try_acquire(),
                  "Item 22: RateLimiter clamps max_tokens >= 1.0 when rps * burst_factor < 1.0");
            check(!slow_sub_unit.try_acquire(),
                  "Item 22: slow RateLimiter exhausts its 1-token burst on first acquisition");

            // Cancellable acquire via predicate wakes promptly (<< 5s refill time).
            std::atomic<bool> stop_flag{false};
            std::thread canceller([&]() {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                stop_flag.store(true, std::memory_order_relaxed);
            });
            const auto t0 = std::chrono::steady_clock::now();
            const bool acquired = slow_sub_unit.acquire(stop_flag);
            const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - t0)
                                        .count();
            canceller.join();
            check(!acquired && elapsed_ms < 200,
                  "Item 22: RateLimiter::acquire(atomic) aborts promptly on cancellation");

            // Explicit cancel() wakes multiple sleeping threads immediately.
            RateLimiter shared_rl = RateLimiter::with_burst(0.2, 1.0);
            check(shared_rl.try_acquire(), "Item 22: with_burst(0.2, 1.0) starts with 1 token");
            std::atomic<int> cancelled_waiters{0};
            const auto t_cancel = std::chrono::steady_clock::now();
            std::vector<std::thread> waiters;
            for (int w = 0; w < 4; ++w) {
                waiters.emplace_back([&]() {
                    if (!shared_rl.acquire([]() { return false; })) {
                        cancelled_waiters.fetch_add(1, std::memory_order_relaxed);
                    }
                });
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            shared_rl.cancel();
            for (auto& th : waiters) th.join();
            const auto cancel_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::steady_clock::now() - t_cancel)
                                       .count();
            check(shared_rl.is_cancelled() && cancelled_waiters.load() == 4 && cancel_ms < 200,
                  "Item 22: RateLimiter::cancel() wakes all waiting threads promptly");
        }

        {
            // Dynamic configure / configure_burst updates rate and burst cleanly.
            RateLimiter dyn_rl(1.0, 1.0);
            check(dyn_rl.rate() == 1.0 && dyn_rl.max_tokens() == 1.0,
                  "Item 22: RateLimiter exposes configured rate and burst");
            dyn_rl.configure_burst(50.0, 3.0);
            check(dyn_rl.rate() == 50.0 && dyn_rl.max_tokens() == 3.0 &&
                      dyn_rl.try_acquire() && dyn_rl.try_acquire() && dyn_rl.try_acquire() &&
                      !dyn_rl.try_acquire(),
                  "Item 22: RateLimiter::configure_burst updates rate and exact burst capacity");
            dyn_rl.configure(20.0, 2.0);
            check(dyn_rl.rate() == 20.0 && dyn_rl.max_tokens() == 40.0,
                  "Item 22: RateLimiter::configure updates rate and burst_factor");
        }

        {
            // Local PortScanEngine rate limiter: custom pacing works and does not leak state across runs.
            reset();
            CancellationToken tok_a;
            PortScanConfig paced_cfg{};
            paced_cfg.ip = "127.0.0.1";
            paced_cfg.ports = {101, 102, 103, 104};
            paced_cfg.pool_size = 4;
            paced_cfg.syn_scan = false;
            paced_cfg.http_probe = false;
            paced_cfg.tls_inspect = false;
            paced_cfg.skip_rate_limiting = false;
            paced_cfg.rate_limit_rps = 40.0;   // 25 ms per token after 1 initial burst token
            paced_cfg.rate_limit_burst = 1.0;  // 3 waits * 25 ms = ~75 ms
            const auto t_pace = std::chrono::steady_clock::now();
            const ScanResults paced_res = PortScanEngine(paced_cfg, tok_a).run();
            const auto pace_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - t_pace)
                                     .count();
            check(paced_res.open_ports.size() == 4U && pace_ms >= 50,
                  "Item 22: PortScanEngine enforces local configurable rate_limit_rps and burst");

            // Slow rate-limited scan cancelled via local CancellationToken exits promptly without probing all ports.
            reset();
            CancellationToken tok_b;
            PortScanConfig slow_cfg = paced_cfg;
            slow_cfg.ports = {201, 202, 203, 204, 205, 206};
            slow_cfg.pool_size = 2;
            slow_cfg.rate_limit_rps = 0.2;    // 5 seconds per token after 1-token burst
            slow_cfg.rate_limit_burst = 1.0;
            std::thread cancel_scan([&]() {
                std::this_thread::sleep_for(std::chrono::milliseconds(30));
                tok_b.cancelled.store(true, std::memory_order_relaxed);
            });
            const auto t_slow = std::chrono::steady_clock::now();
            const ScanResults cancelled_res = PortScanEngine(slow_cfg, tok_b).run();
            const auto slow_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - t_slow)
                                     .count();
            cancel_scan.join();
            check(slow_ms < 300 && cancelled_res.scanned_count <= 2U,
                  "Item 22: PortScanEngine local RateLimiter cancels promptly without waiting for refill");

            // An immediately following independent engine is unaffected by the previous exhausted limiter.
            reset();
            CancellationToken tok_c;
            PortScanConfig fresh_cfg = paced_cfg;
            fresh_cfg.ports = {301};
            fresh_cfg.pool_size = 1;
            fresh_cfg.rate_limit_rps = 0.2;
            fresh_cfg.rate_limit_burst = 1.0;
            const auto t_fresh = std::chrono::steady_clock::now();
            const ScanResults fresh_res = PortScanEngine(fresh_cfg, tok_c).run();
            const auto fresh_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      std::chrono::steady_clock::now() - t_fresh)
                                      .count();
            check(fresh_res.open_ports.size() == 1U && fresh_ms < 200,
                  "Item 22: independent PortScanEngine gets a fresh local RateLimiter (no global state leak)");

            // Explicit overrides.rate_limit_rps supersedes large-range auto-bypass (> 5000 ports).
            reset();
            output.str("");
            cancel_at_discovery_start = true;
            PortScanOverrides rate_overrides{};
            rate_overrides.connect = true;
            rate_overrides.http = false;
            rate_overrides.tls = false;
            rate_overrides.rate_limit_rps = 100.0;
            port_scan("127.0.0.1", 1, 5001, false, 3, {}, ScanAddrFamily::Auto, {}, rate_overrides);
            check(output.str().find("rate limiter disabled") == std::string::npos,
                  "Item 22: explicit overrides.rate_limit_rps supersedes large-range rate-limiter bypass");
        }
    }
    reset();
    {
        // Item 23: Worker-bounded 65,535-port load test, cancellation, single-worker exception continuity,
        // port range validation, and single-line UTF-8-safe sanitization.
        auto probe_lowest_fd = []() {
            const int fd = ::dup(0);
            if (fd >= 0) ::close(fd);
            return fd;
        };
#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || \
    __has_feature(memory_sanitizer) || __has_feature(hwaddress_sanitizer)
#define PORT_FLAGS_HAS_MEMORY_RUNTIME
#endif
#endif
#if defined(DARK_NEXUS_TEST_HAS_MEMORY_RUNTIME) || defined(__SANITIZE_ADDRESS__) || \
    defined(__SANITIZE_THREAD__) || defined(__SANITIZE_HWADDRESS__) || defined(PORT_FLAGS_HAS_MEMORY_RUNTIME)
        constexpr bool check_rss = false;
#else
        constexpr bool check_rss = true;
#endif
        auto read_rss_bytes = []() -> size_t {
            std::ifstream statm("/proc/self/statm");
            size_t size_pages = 0U, rss_pages = 0U;
            if (!(statm >> size_pages >> rss_pages)) return 0U;
            const long page_sz = ::sysconf(_SC_PAGESIZE);
            return page_sz > 0 ? rss_pages * static_cast<size_t>(page_sz) : 0U;
        };
        auto is_valid_utf8 = [](const std::string& s) {
            size_t i = 0U;
            while (i < s.size()) {
                const unsigned char c = static_cast<unsigned char>(s[i]);
                if (c < 0x80U) { ++i; continue; }
                if (c >= 0xC2U && c <= 0xDFU && i + 1U < s.size()) {
                    if ((static_cast<unsigned char>(s[i + 1U]) & 0xC0U) != 0x80U) return false;
                    i += 2U; continue;
                }
                if ((c & 0xF0U) == 0xE0U && i + 2U < s.size()) {
                    const unsigned char c2 = static_cast<unsigned char>(s[i + 1U]);
                    const unsigned char c3 = static_cast<unsigned char>(s[i + 2U]);
                    if ((c2 & 0xC0U) != 0x80U || (c3 & 0xC0U) != 0x80U) return false;
                    const uint32_t cp = ((static_cast<uint32_t>(c) & 0x0FU) << 12U) |
                                        ((static_cast<uint32_t>(c2) & 0x3FU) << 6U) |
                                        (static_cast<uint32_t>(c3) & 0x3FU);
                    if (cp < 0x0800U || (cp >= 0xD800U && cp <= 0xDFFFU)) return false;
                    i += 3U; continue;
                }
                if ((c & 0xF8U) == 0xF0U && i + 3U < s.size()) {
                    const unsigned char c2 = static_cast<unsigned char>(s[i + 1U]);
                    const unsigned char c3 = static_cast<unsigned char>(s[i + 2U]);
                    const unsigned char c4 = static_cast<unsigned char>(s[i + 3U]);
                    if ((c2 & 0xC0U) != 0x80U || (c3 & 0xC0U) != 0x80U || (c4 & 0xC0U) != 0x80U) return false;
                    const uint32_t cp = ((static_cast<uint32_t>(c) & 0x07U) << 18U) |
                                        ((static_cast<uint32_t>(c2) & 0x3FU) << 12U) |
                                        ((static_cast<uint32_t>(c3) & 0x3FU) << 6U) |
                                        (static_cast<uint32_t>(c4) & 0x3FU);
                    if (cp < 0x10000U || cp > 0x10FFFFU) return false;
                    i += 4U; continue;
                }
                return false;
            }
            return true;
        };

        // 23A: 65,535-port worker-bounded discovery load test (concurrency, FD, RSS, linear publish).
        {
            reset();
            output.str("");
            const int fd_before = probe_lowest_fd();
            const size_t rss_before = check_rss ? read_rss_bytes() : 0U;
            load_open_mod = 128; // 511 open ports (128, 256, ..., 65408)
            PortScanConfig load_cfg{};
            load_cfg.ip = "127.0.0.1";
            load_cfg.ports.reserve(65535U);
            for (int p = 1; p <= 65535; ++p) load_cfg.ports.push_back(p);
            load_cfg.pool_size = 16;
            load_cfg.syn_scan = false;
            load_cfg.http_probe = false;
            load_cfg.tls_inspect = false;
            load_cfg.skip_rate_limiting = true;
            CancellationToken load_tok;
            PortScanEngine engine(load_cfg, load_tok);
            const ScanResults load_res = engine.run();
            (void)engine.publish_results(load_res);
            const int fd_after = probe_lowest_fd();
            const size_t rss_after = check_rss ? read_rss_bytes() : 0U;

            check(load_res.scanned_count == 65535U && load_res.open_ports.size() == 511U &&
                      g_result.ports.size() == 511U && connects.load() == 65535,
                  "Item 23: 65,535-port atomic-index scan discovers all open ports and publishes linearly");
            check(peak.load() >= 1 && peak.load() <= 16,
                  "Item 23: 65,535-port scan bounds active concurrency to pool_size");
            check(fd_after == fd_before,
                  "Item 23: 65,535-port scan leaks zero file descriptors");
            if (check_rss) {
                if (rss_before == 0U || rss_after == 0U) {
                    check(false, "Item 23: RSS measurement is unavailable");
                } else {
                    const size_t rss_delta = rss_after > rss_before ? (rss_after - rss_before) : 0U;
                    std::cerr << "Item 23: RSS before=" << rss_before / 1024U << " KiB after="
                              << rss_after / 1024U << " KiB delta=" << rss_delta / 1024U
                              << " KiB (limit 65536 KiB)\n";
                    check(rss_delta < 64U * 1024U * 1024U,
                          "Item 23: 65,535-port worker-bounded scan keeps RSS growth below 64 MiB");
                }
            }
        }

        // 23B: 65,535-port mid-scan cooperative cancellation exits promptly and preserves partial ports.
        {
            reset();
            output.str("");
            load_open_mod = 10;
            cancel_after_connects = 120;
            PortScanConfig cancel_cfg{};
            cancel_cfg.ip = "127.0.0.1";
            cancel_cfg.ports.reserve(65535U);
            for (int p = 1; p <= 65535; ++p) cancel_cfg.ports.push_back(p);
            cancel_cfg.pool_size = 8;
            cancel_cfg.syn_scan = false;
            cancel_cfg.http_probe = false;
            cancel_cfg.tls_inspect = false;
            cancel_cfg.skip_rate_limiting = true;
            const auto t0 = std::chrono::steady_clock::now();
            const ScanResults cancel_res = PortScanEngine(cancel_cfg, g_cancel_token).run();
            const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - t0)
                                        .count();
            check(elapsed_ms < 500 && cancel_res.scanned_count < 2000U &&
                      !cancel_res.open_ports.empty() && banners.load() == 0,
                  "Item 23: 65,535-port mid-scan cancel stops promptly, keeps partial open ports, skips Phase 2");
        }

        // 23C: Single-worker (threads=1) continues remaining ports after Phase 1 and Phase 2 exceptions.
        {
            reset();
            output.str("");
            overrides = PortScanOverrides{};
            overrides.connect = true;
            overrides.threads = 1;
            overrides.http = false;
            overrides.tls = false;
            throw_connect_port = 22; // highest priority, runs first on single worker
            port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {22, 80, 443}, overrides);
            check(g_result.ports.size() == 2U && g_result.ports[0].port == 80 && g_result.ports[1].port == 443 &&
                      g_result.port_scan && g_result.port_scan->error_ports == std::vector<int>{22} &&
                      g_result.errors.size() == 1U,
                  "Item 23: single Phase 1 worker continues scanning remaining ports after an exception");

            reset();
            output.str("");
            overrides = PortScanOverrides{};
            overrides.connect = true;
            overrides.threads = 1;
            overrides.http = true;
            overrides.tls = false;
            throw_vuln_port = 80;
            port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {22, 80, 443}, overrides);
            check(g_result.ports.size() == 3U && tcp_vulns.load() == 3 &&
                      g_result.warnings.size() == 1U &&
                      g_result.warnings[0].find("port 80 enrichment failed") != std::string::npos,
                  "Item 23: single Phase 2 worker continues enriching remaining open ports after an exception");
        }

        // 23D: port_scan() range/bounds validation prevents negative/wrapped reserve and out-of-range ports.
        {
            auto expect_invalid_range = [&](int lo, int hi, const std::vector<int>& sel, const char* msg) {
                reset();
                const int cal_before = calibrations.load();
                bool threw_invalid = false;
                bool threw_other = false;
                try {
                    PortScanOverrides ov{};
                    ov.connect = true; ov.http = false; ov.tls = false;
                    port_scan("127.0.0.1", lo, hi, false, 3, {}, ScanAddrFamily::Auto, sel, ov);
                } catch (const std::invalid_argument&) {
                    threw_invalid = true;
                } catch (...) {
                    threw_other = true;
                }
                check(threw_invalid && !threw_other && calibrations.load() == cal_before, msg);
            };
            expect_invalid_range(100, 50, {}, "Item 23: descending port range 100..50 throws invalid_argument");
            expect_invalid_range(70000, 80000, {}, "Item 23: out-of-bounds range 70000..80000 throws invalid_argument");
            expect_invalid_range(1, 65536, {}, "Item 23: hi > 65535 throws invalid_argument");
            expect_invalid_range(-5, -1, {}, "Item 23: negative range -5..-1 throws invalid_argument");
            expect_invalid_range(-1, 80, {}, "Item 23: negative start throws invalid_argument");
            expect_invalid_range(80, -1, {}, "Item 23: negative end throws invalid_argument");
            expect_invalid_range(65536, 0, {}, "Item 23: single port > 65535 throws invalid_argument");
            expect_invalid_range(0, 0, {0, 80}, "Item 23: selected_ports containing 0 throws invalid_argument");
            expect_invalid_range(0, 0, {-1}, "Item 23: selected_ports containing -1 throws invalid_argument");
            expect_invalid_range(0, 0, {65536}, "Item 23: selected_ports containing 65536 throws invalid_argument");

            reset();
            output.str("");
            overrides = PortScanOverrides{};
            overrides.connect = true; overrides.http = false; overrides.tls = false;
            port_scan("127.0.0.1", 65535, 65535, false, 3, {}, ScanAddrFamily::Auto, {}, overrides);
            check(g_result.ports.size() == 1U && g_result.ports[0].port == 65535,
                  "Item 23: valid boundary range 65535..65535 scans cleanly");
        }

        // 23E: Single-line UTF-8-safe InputGuard::sanitize_output / sanitize_clip & SECURITY HINTS v.desc.
        {
            const std::string hostile =
                std::string("A\x1b[31m\x1b[?25l\x1b]0;pwn\x07\x1b]52;c;xx\x1b\\\x1bP1$r\x1b\\\x1b" "c") +
                "\x9b" "32m\xC2\x9B" "1m" +
                "\xC2\x80\xC2\x85" + // C1 + NEL
                "\r\n\t\v\f" +
                std::string(1, '\0') + "\x7f" +
                "\xE2\x80\xA8\xE2\x80\xA9\xE2\x80\xAE" + // LS, PS, RLO
                "\x80\xC0\xAF\xED\xA0\x80\xF4\x90\x80\x80\xE2\x82\xff" + // invalid UTF-8
                "caf\xC3\xA9 \xD0\x9C\xD0\xBE\xD1\x81\xD0\xBA\xD0\xB2\xD0\xB0 \xE2\x82\xAC \xF0\x9F\x9A\x80";
            const std::string clean = InputGuard::sanitize_output(hostile);
            check(clean.find('\x1b') == std::string::npos &&
                      clean.find('\n') == std::string::npos &&
                      clean.find('\r') == std::string::npos &&
                      clean.find('\t') == std::string::npos &&
                      clean.find('\0') == std::string::npos &&
                      clean.find("\xE2\x80\xA8") == std::string::npos &&
                      clean.find("\xE2\x80\xAE") == std::string::npos &&
                      clean.find("\xEF\xBF\xBD") != std::string::npos &&
                      is_valid_utf8(clean) &&
                      clean.find("caf\xC3\xA9 \xD0\x9C\xD0\xBE\xD1\x81\xD0\xBA\xD0\xB2\xD0\xB0 \xE2\x82\xAC \xF0\x9F\x9A\x80") != std::string::npos,
                  "Item 23: sanitize_output strips CSI/OSC/DCS/C1/bidi/controls/invalid UTF-8 and preserves valid UTF-8");

            // Truncating mid-codepoint (2-, 3-, and 4-byte UTF-8) never produces invalid UTF-8.
            const std::string mb = "\xC3\xA9\xE2\x82\xAC\xF0\x9F\x9A\x80"; // 2 + 3 + 4 = 9 bytes
            for (size_t cap = 0U; cap <= 10U; ++cap) {
                const std::string t1 = InputGuard::sanitize_output(mb, cap);
                const std::string t2 = InputGuard::sanitize_clip(mb, cap);
                check(t1.size() <= cap && is_valid_utf8(t1) &&
                          t2.size() <= cap && is_valid_utf8(t2),
                      "Item 23: sanitize_output and sanitize_clip never split multi-byte UTF-8 codepoints");
            }

            // SECURITY HINTS prints sanitized single-line v.desc.
            reset();
            output.str("");
            custom_tcp_vulns = {VulnHint{"CVE-2026-0001", "bad\x1b[31m\x1b]0;pwn\x07\r\nforged \xD0\x9C\xD0\xBE\xD1\x81\xD0\xBA\xD0\xB2\xD0\xB0", "HIGH"}};
            overrides = PortScanOverrides{};
            overrides.connect = true; overrides.http = false; overrides.tls = false;
            port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80}, overrides);
            const std::string sec_out = output.str();
            const bool saw_sec_section = std::find(sections_seen.begin(), sections_seen.end(),
                                                   "SECURITY HINTS") != sections_seen.end();
            check(saw_sec_section, "Item 23: SECURITY HINTS section rendered");
            check(sec_out.find("bad forged \xD0\x9C\xD0\xBE\xD1\x81\xD0\xBA\xD0\xB2\xD0\xB0\n") != std::string::npos &&
                      sec_out.find("CVE-2026-0001") != std::string::npos &&
                      sec_out.find("bad\x1b") == std::string::npos &&
                      sec_out.find("pwn") == std::string::npos,
                  "Item 23: SECURITY HINTS sanitizes v.desc to single-line valid UTF-8");
        }
    }
    reset();
    {
        // CDN addresses: the first and last of a range, its neighbours, both families.
        const auto is = [](const char* address, const char* owner) {
            const char* const found = shared_edge::owner(address);
            return found != nullptr && std::string(found) == owner;
        };
        check(is("104.16.0.0", "Cloudflare") && is("104.23.255.255", "Cloudflare") && is("104.27.255.255", "Cloudflare") &&
                  is("172.64.0.0", "Cloudflare") && is("172.71.255.255", "Cloudflare") && is("131.0.75.255", "Cloudflare") &&
                  is("::ffff:104.16.0.1", "Cloudflare") && is("2606:4700::1", "Cloudflare") &&
                  is("2a06:98c7:ffff::", "Cloudflare") && is("151.101.0.0", "Fastly") && is("2a04:4e43::1", "Fastly"),
              "CDN ranges are recognized up to their bounds");
        for (const char* address : {"104.15.255.255", "104.28.0.0", "172.63.255.255", "172.72.0.0", "131.0.76.0",
                                    "151.102.0.0", "2606:4701::", "2a06:98c8::", "2a04:4e45::", "127.0.0.1", "::1",
                                    "192.0.2.1", "2001:db8::1", "example.com", "", "104.16.0.0/13"})
            check(shared_edge::owner(address) == nullptr, "not a CDN address");
        bool canonical = true;
        for (const auto& range : shared_edge::RANGES) {
            const auto network = shared_edge::parse(range.network);
            canonical = canonical && network.size != 0U && range.bits > 0 && range.bits < static_cast<int>(network.size * 8U);
            for (int bit = range.bits; canonical && bit < static_cast<int>(network.size * 8U); ++bit)
                canonical = ((network.value[static_cast<std::size_t>(bit / 8)] >> (7 - bit % 8)) & 1) == 0;
        }
        check(canonical, "CDN ranges are networks without host bits");
    }
    reset();
    for (const bool cdn : {true, false}) {
        // The scan itself runs on the stubs above; no packet leaves the test.
        resolved_override = cdn ? "104.16.0.1" : "192.0.2.1";
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.http = overrides.tls = false;
        output.str("");
        port_scan("site.example", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80}, overrides);
        const std::string text = "104.16.0.1 is a shared Cloudflare address";
        const auto shown = output.str().find(text);
        check(cdn ? g_result.warnings.size() == 1 && g_result.warnings[0].find(text) == 0 &&
                        shown != std::string::npos && shown < output.str().find("PHASE 0")
                  : g_result.warnings.empty() && shown == std::string::npos,
              "a CDN target is reported before the first probe, other targets are not");
        check(g_result.errors.empty() && connects.load() > 0, "the CDN warning does not stop the scan");
        reset();
    }
    {
        // Item 24: Preset consistency (TOP100 subset of TOP1000), deduplicated HTTP/TLS tables,
        // and UDP open|filtered terminology.
        auto strictly_sorted_valid = [](const auto& container) {
            for (size_t i = 0; i < container.size(); ++i) {
                if (container[i] < 1 || container[i] > 65535) return false;
                if (i > 0 && container[i] <= container[i - 1]) return false;
            }
            return true;
        };
        check(port_presets::TOP100.size() == 46U && strictly_sorted_valid(port_presets::TOP100),
              "Item 24: TOP100 has 46 strictly sorted unique valid ports");
        check(port_presets::TOP1000.size() == 268U && strictly_sorted_valid(port_presets::TOP1000),
              "Item 24: TOP1000 has 268 strictly sorted unique valid ports");
        bool top100_subset = true;
        for (int p : port_presets::TOP100) {
            if (!std::binary_search(port_presets::TOP1000.begin(), port_presets::TOP1000.end(), p)) {
                top100_subset = false;
                break;
            }
        }
        check(top100_subset, "Item 24: TOP100 is a strict subset of TOP1000");
        check(strictly_sorted_valid(port_presets::HTTP_PORTS) &&
                  strictly_sorted_valid(port_presets::TLS_PORTS) &&
                  port_presets::is_http_port(8000) && port_presets::is_http_port(8888) &&
                  port_presets::is_tls_http_port(443) && port_presets::is_tls_http_port(8443) &&
                  !port_presets::is_tls_port(8000),
              "Item 24: shared HTTP_PORTS and TLS_PORTS are sorted, unique, and include port 8000");

        // UDP scan renders open|filtered in progress, 0-open summary, and SCAN STATS.
        reset();
        output.str("");
        custom_outcomes[53] = {PortProbeState::Filtered, -1, ETIMEDOUT};
        custom_outcomes[123] = {PortProbeState::Closed, -1, ECONNREFUSED};
        overrides = PortScanOverrides{};
        overrides.threads = 1;
        port_scan("127.0.0.1", 0, 0, true, 3, {}, ScanAddrFamily::Auto, {53, 123}, overrides);
        const std::string udp_out = output.str();
        std::string last_udp_p1_label;
        for (const auto& s : progress_events) {
            if (s.total == 2) last_udp_p1_label = s.label;
        }
        check(last_udp_p1_label == "0 open, 1 open|filtered",
              "Item 24: UDP Phase 1 progress uses open|filtered wording");
        check(udp_out.find("1 open|filtered (no UDP response)\n") != std::string::npos &&
                  udp_out.find("[open|filtered] 1\n") != std::string::npos &&
                  udp_out.find("fw silently drops") == std::string::npos &&
                  udp_out.find("[filtered]") == std::string::npos,
              "Item 24: UDP summary and SCAN STATS use open|filtered wording");
    }
    reset();
    {
        // C9: UDP service/risk confirmation separation and merge preservation.
        overrides = PortScanOverrides{};
        overrides.threads = 1;
        fake_udp_payload = "UNVERIFIED_UDP_REPLY";
        custom_udp_vulns = {{"N/A", "Port heuristic: UDP port responded (unverified)", "MED"}};
        port_scan("127.0.0.1", 0, 0, true, 3, {}, ScanAddrFamily::Auto,
                  {53, 111, 123, 161, 2049, 5353, 11211}, overrides);
        const std::map<int, std::string> expected_assumed = {
            {53, "DNS?"}, {111, "RPC?"}, {123, "NTP?"}, {161, "SNMP?"},
            {2049, "NFS?"}, {5353, "mDNS?"}, {11211, "Memcached?"}};
        bool assumed_ok = g_result.ports.size() == expected_assumed.size();
        for (const auto& entry : g_result.ports) {
            const auto it = expected_assumed.find(entry.port);
            if (it == expected_assumed.end() || entry.protocol != "udp" ||
                entry.service != it->second || entry.risk != "LOW") {
                assumed_ok = false;
            }
        }
        check(assumed_ok,
              "C9: all assumed UDP ports keep trailing '?' and risk=LOW when only heuristic hints exist");

        // Confirmed Memcached UDP protocol strips '?' and elevates risk to HIGH.
        reset();
        fake_udp_payload = "VERSION 1.6.22\r\n";
        custom_udp_vulns = {{"N/A",
                             "Memcached UDP protocol responded without authentication (DDoS amplification vector)",
                             "HIGH"}};
        port_scan("127.0.0.1", 0, 0, true, 3, {}, ScanAddrFamily::Auto, {11211}, overrides);
        check(g_result.ports.size() == 1U && g_result.ports[0].port == 11211 &&
                  g_result.ports[0].protocol == "udp" && g_result.ports[0].service == "Memcached" &&
                  g_result.ports[0].risk == "HIGH",
              "C9: confirmed UDP Memcached protocol strips '?' and elevates risk to HIGH");

        // Subsequent empty-reply UDP scan (!vulns_checked) preserves prior confirmed Memcached/HIGH.
        fake_udp_payload.clear();
        custom_udp_vulns.clear();
        port_scan("127.0.0.1", 0, 0, true, 3, {}, ScanAddrFamily::Auto, {11211}, overrides);
        check(g_result.ports.size() == 1U && g_result.ports[0].service == "Memcached" &&
                  g_result.ports[0].risk == "HIGH",
              "C9: unenriched UDP rescan retains previously confirmed UDP service and HIGH risk");

        // Fresh non-empty unconfirmed UDP rescan (vulns_checked == true) replaces service/risk/vulns as a unit.
        fake_udp_payload = "NOT_MEMCACHED_ANYMORE";
        custom_udp_vulns = {{"N/A", "Port heuristic: UDP port 11211 responded (default Memcached; verify service)", "MED"}};
        port_scan("127.0.0.1", 0, 0, true, 3, {}, ScanAddrFamily::Auto, {11211}, overrides);
        check(g_result.ports.size() == 1U && g_result.ports[0].service == "Memcached?" &&
                  g_result.ports[0].risk == "LOW" && g_result.ports[0].vulns.size() == 1U &&
                  g_result.ports[0].vulns[0].find("Port heuristic:") != std::string::npos,
              "C9: fresh unconfirmed UDP rescan replaces prior confirmed service/risk/vulns as a unit");

        // Merging unconfirmed UDP scan results into prior TCP results never clobbers confirmed TCP service labels.
        reset();
        PortEntry tcp22{};
        tcp22.port = 22; tcp22.protocol = "tcp"; tcp22.service = "SSH"; tcp22.risk = "MED";
        PortEntry tcp53{};
        tcp53.port = 53; tcp53.protocol = "tcp"; tcp53.service = "DNS"; tcp53.risk = "LOW";
        g_result.ports = {tcp22, tcp53};
        g_result.open_ports = {{22, "SSH"}, {53, "DNS"}};
        fake_udp_payload = "ARBITRARY_UDP_BYTES";
        port_scan("127.0.0.1", 0, 0, true, 3, {}, ScanAddrFamily::Auto, {22, 53}, overrides);
        check(g_result.ports.size() == 4U &&
                  g_result.ports[0].port == 22 && g_result.ports[0].protocol == "tcp" && g_result.ports[0].service == "SSH" &&
                  g_result.ports[1].port == 22 && g_result.ports[1].protocol == "udp" && g_result.ports[1].service == "unknown" &&
                  g_result.ports[2].port == 53 && g_result.ports[2].protocol == "tcp" && g_result.ports[2].service == "DNS" &&
                  g_result.ports[3].port == 53 && g_result.ports[3].protocol == "udp" && g_result.ports[3].service == "DNS?" &&
                  g_result.open_ports == std::vector<std::pair<int, std::string>>({{22, "SSH"}, {53, "DNS"}}),
              "C9: merging unconfirmed UDP results preserves confirmed TCP labels in legacy open_ports and separates protocols");

        // Empty SECURITY HINTS wording must not claim safety or absence of vulnerabilities.
        reset();
        output.str("");
        overrides = PortScanOverrides{};
        overrides.threads = 1;
        fake_udp_payload = "DNS_BYTES";
        custom_udp_vulns.clear();
        port_scan("127.0.0.1", 0, 0, true, 3, {}, ScanAddrFamily::Auto, {53}, overrides);
        const std::string empty_hints_out = output.str();
        check(empty_hints_out.find("No vulnerability hints matched by bounded probes (not proof of service safety).\n") != std::string::npos &&
                  empty_hints_out.find("No significant information disclosures") == std::string::npos,
              "C9: empty SECURITY HINTS console notice disclaims proof of service safety");
    }
    reset();
    {
        // C5.1: Cancel at smart_banner(80) keeps confirmed smart banner, skips probe_http,
        // and leaves subsequent open port unprobed with service/risk and empty banner.
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.tls = false;
        overrides.http = true;
        cancel_in_smart_banner_port = 80;
        custom_smart_banners[80] = "HTTP/1.1 200 OK";
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80, 8080}, overrides);
        check(http == 0 && banners == 1,
              "C5.1: cancellation in smart_banner(80) skips probe_http and subsequent open ports");
        check(g_result.ports.size() == 2U &&
                  g_result.ports[0].port == 80 && g_result.ports[0].banner == "HTTP/1.1 200 OK" &&
                  !g_result.ports[0].http && !g_result.ports[0].vulns_checked &&
                  g_result.ports[1].port == 8080 && g_result.ports[1].service == "test" &&
                  g_result.ports[1].risk == "LOW" && g_result.ports[1].banner.empty() &&
                  !g_result.ports[1].http && !g_result.ports[1].vulns_checked,
              "C5.1: smart_banner(80) cancellation preserves port 80 banner and keeps port 8080 clean");

        // C5.2: Cancel at probe_http(80) preserves confirmed HTTP metadata + confirmed CVE,
        // filters out port heuristic hints, sets vulns_checked=false, and skips next port.
        reset();
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.tls = false;
        overrides.http = true;
        cancel_in_probe_http_port = 80;
        HttpInfo partial_http{};
        partial_http.status_code = 200;
        partial_http.server = "Apache/2.4.49";
        partial_http.title = "Admin";
        partial_http.interesting_paths = {"/.git/HEAD (200)"};
        custom_http_infos[80] = partial_http;
        custom_tcp_vulns = {
            {"CVE-2021-41773", "Apache HTTP Server path traversal", "CRIT"},
            {"N/A", "Port heuristic: unverified web exposure", "MED"},
        };
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {80, 8080}, overrides);
        check(http == 1 && banners == 1 && g_result.ports.size() == 2U,
              "C5.2: cancellation in probe_http(80) stops before subsequent port 8080");
        const auto& p80 = g_result.ports[0];
        const auto& p8080 = g_result.ports[1];
        check(p80.port == 80 && p80.http && p80.http_status_code == 200 &&
                  p80.http_server == "Apache/2.4.49" && p80.http_title == "Admin" &&
                  p80.http_interesting_paths == std::vector<std::string>{"/.git/HEAD (200)"} &&
                  p80.banner == "HTTP/200 Apache/2.4.49" && p80.version == "Apache/2.4.49" &&
                  !p80.vulns_checked && p80.vulns.size() == 1U &&
                  p80.vulns[0].find("CVE-2021-41773") != std::string::npos &&
                  p80.vulns[0].find("Port heuristic:") == std::string::npos,
              "C5.2: probe_http(80) cancellation preserves HTTP fields + confirmed CVE, drops heuristic, marks vulns_checked=false");
        check(p8080.port == 8080 && p8080.banner.empty() && !p8080.http &&
                  p8080.vulns.empty() && !p8080.vulns_checked,
              "C5.2: subsequent port 8080 is not probed after probe_http(80) cancellation");

        // C5.3: Cancel at probe_tls_http(443) with tls_ok=true and http_ok=false preserves TLS metadata only.
        reset();
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.tls = true;
        overrides.http = true;
        cancel_in_probe_tls_http_port = 443;
        TlsHttpResult partial_tls_http{};
        partial_tls_http.tls_ok = true;
        partial_tls_http.tls.tls_version = "TLSv1.3";
        partial_tls_http.tls.cn = "c5.loopback.test";
        partial_tls_http.tls.self_signed = true;
        partial_tls_http.http_ok = false;
        custom_tls_http_results[443] = partial_tls_http;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {443, 8443}, overrides);
        check(combined == 1 && g_result.ports.size() == 2U,
              "C5.3: cancellation in probe_tls_http(443) stops before port 8443");
        const auto& p443 = g_result.ports[0];
        check(p443.port == 443 && p443.tls && p443.tls_cn == "c5.loopback.test" &&
                  p443.tls_version == "TLSv1.3" && p443.tls_self_signed &&
                  p443.banner == "TLSv1.3" && !p443.http && p443.http_status_code == 0 &&
                  !p443.vulns_checked,
              "C5.3: probe_tls_http(443) cancellation preserves confirmed TLS and omits unconfirmed HTTP");

        // C5.4: Cancel at smart_banner(6379) clears bare RESP "$1234" without PING follow-up,
        // but keeps confirmed "-NOAUTH Authentication required" without PING follow-up.
        reset();
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.tls = false;
        overrides.http = false;
        cancel_in_smart_banner_port = 6379;
        custom_smart_banners[6379] = "$1234";
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {6379}, overrides);
        check(proto_banners == 0 && g_result.ports.size() == 1U &&
                  g_result.ports[0].port == 6379 && g_result.ports[0].banner.empty() &&
                  !g_result.ports[0].vulns_checked,
              "C5.4a: cancellation at smart_banner(6379) clears bare RESP bulk header without calling Redis PING");

        reset();
        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.tls = false;
        overrides.http = false;
        cancel_in_smart_banner_port = 6379;
        custom_smart_banners[6379] = "-NOAUTH Authentication required";
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {6379}, overrides);
        check(proto_banners == 0 && g_result.ports.size() == 1U &&
                  g_result.ports[0].port == 6379 &&
                  g_result.ports[0].banner == "-NOAUTH Authentication required" &&
                  !g_result.ports[0].vulns_checked,
              "C5.4b: cancellation at smart_banner(6379) preserves confirmed -NOAUTH banner without calling Redis PING");

        // C5.5: Multi-stage publish_results merge preserves newly obtained partial fields
        // from a cancelled Phase 2 run without clobbering richer confirmed fields from a prior stage.
        reset();
        PortEntry prior443{};
        prior443.port = 443;
        prior443.protocol = "tcp";
        prior443.service = "HTTPS";
        prior443.risk = "MED";
        prior443.banner = "HTTP/200 PriorApp/2.0";
        prior443.version = "PriorApp/2.0";
        prior443.http = true;
        prior443.http_status_code = 200;
        prior443.http_server = "PriorApp/2.0";
        prior443.http_title = "PriorTitle";
        prior443.vulns = {"CVE-2023-0001:HIGH:Prior confirmed vuln"};
        prior443.vulns_checked = true;
        g_result.ports = {prior443};
        g_result.open_ports = {{443, "HTTPS"}};

        overrides = PortScanOverrides{};
        overrides.connect = true;
        overrides.threads = 1;
        overrides.tls = true;
        overrides.http = true;
        cancel_in_probe_tls_http_port = 443;
        TlsHttpResult stage2_partial{};
        stage2_partial.tls_ok = true;
        stage2_partial.tls.tls_version = "TLSv1.3";
        stage2_partial.tls.cn = "c5-stage2.loopback.test";
        stage2_partial.tls.self_signed = true;
        stage2_partial.http_ok = false;
        custom_tls_http_results[443] = stage2_partial;
        port_scan("127.0.0.1", 0, 0, false, 3, {}, ScanAddrFamily::Auto, {443}, overrides);
        check(g_result.ports.size() == 1U &&
                  g_result.ports[0].port == 443 &&
                  g_result.ports[0].tls && g_result.ports[0].tls_version == "TLSv1.3" &&
                  g_result.ports[0].tls_cn == "c5-stage2.loopback.test" && g_result.ports[0].tls_self_signed &&
                  g_result.ports[0].http && g_result.ports[0].http_status_code == 200 &&
                  g_result.ports[0].http_server == "PriorApp/2.0" &&
                  g_result.ports[0].http_title == "PriorTitle" &&
                  g_result.ports[0].version == "PriorApp/2.0" &&
                  g_result.ports[0].vulns == std::vector<std::string>{"CVE-2023-0001:HIGH:Prior confirmed vuln"} &&
                  g_result.ports[0].vulns_checked,
              "C5.5: publish_results merges cancelled partial TLS fields without clobbering prior confirmed HTTP/version/vulns");
    }
    reset();
    // Lower only this test process's soft limit and restore it after the check.
    struct rlimit original{};
    if (getrlimit(RLIMIT_NOFILE,&original)==0 && original.rlim_cur>=53) {
        struct rlimit limited=original;
        limited.rlim_cur=53;
        if (setrlimit(RLIMIT_NOFILE,&limited)==0) {
            overrides=PortScanOverrides{}; overrides.threads=512; overrides.connect=true;
            overrides.http=false; overrides.tls=false; delay_connect=true;
            port_scan("127.0.0.1",0,0,false,5,{},ScanAddrFamily::Auto,{22,23,24,26},overrides);
            delay_connect=false;
            setrlimit(RLIMIT_NOFILE,&original);
            check(peak==1,"descriptor cap applies after explicit worker override, minimum one");
        }
    }
    std::cout.rdbuf(previous);
    std::cout << checks << " port flag integration checks, " << failures << " failures\n";
    return failures?1:0;
}

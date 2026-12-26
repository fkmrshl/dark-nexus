#include <atomic>
#include <deque>
#include <exception>
#include <limits>
#include <map>
#include <sys/resource.h>
#include <set>
#include <tuple>
#include <type_traits>
#include <unordered_set>
#include "../include/dark_nexus.hpp"
#include "../include/port_scan_engine.hpp"
#include "../include/security.hpp"
#include "../include/shared_edge.hpp"
#include "../include/os_fingerprint.hpp"
#include "../include/port_enrich.hpp"
#include "../include/port_probe.hpp"
#include "../include/port_presets.hpp"
#include "../include/port_vuln.hpp"

using port_presets::TOP1000;
using port_presets::TOP100;

static double default_rate_limit_rps(PortScanConfig::TimingProfile profile) {
    switch (profile) {
        case PortScanConfig::TimingProfile::T0: return 10.0;
        case PortScanConfig::TimingProfile::T1: return 50.0;
        case PortScanConfig::TimingProfile::T2: return 250.0;
        case PortScanConfig::TimingProfile::T3: return 1000.0;
        case PortScanConfig::TimingProfile::T4: return 5000.0;
        case PortScanConfig::TimingProfile::T5: return 10000.0;
    }
    return 1000.0;
}

static double default_rate_limit_burst(PortScanConfig::TimingProfile profile) {
    switch (profile) {
        case PortScanConfig::TimingProfile::T0: return 5.0;
        case PortScanConfig::TimingProfile::T1: return 10.0;
        case PortScanConfig::TimingProfile::T2: return 30.0;
        case PortScanConfig::TimingProfile::T3: return 200.0;
        case PortScanConfig::TimingProfile::T4: return 500.0;
        case PortScanConfig::TimingProfile::T5: return 2000.0;
    }
    return 200.0;
}

static bool is_bare_resp_bulk_header(const std::string& s) {
    if (s.size() < 2U || s[0] != '$') return false;
    for (size_t i = 1U; i < s.size(); ++i) {
        const unsigned char uc = static_cast<unsigned char>(s[i]);
        if (uc < '0' || uc > '9') return false;
    }
    return true;
}

static std::string port_display_clip(std::string value, size_t limit) {
    return InputGuard::sanitize_clip(value, limit, InputGuard::OutputMode::Display);
}

static std::string udp_assumed_service_label(int port) {
    switch (port) {
        case 53: return "DNS?";
        case 111: return "RPC?";
        case 123: return "NTP?";
        case 161: return "SNMP?";
        case 2049: return "NFS?";
        case 5353: return "mDNS?";
        case 11211: return "Memcached?";
        default: return "unknown";
    }
}

static bool is_port_heuristic_vuln_desc(const std::string& desc) {
    return desc.rfind("Port heuristic:", 0U) == 0U;
}

static bool has_confirmed_udp_protocol_vuln(const std::vector<VulnHint>& vulns,
                                            std::string& confirmed_risk_out) {
    confirmed_risk_out = "LOW";
    bool any_confirmed = false;
    for (const auto& v : vulns) {
        if (!port_vuln_is_significant(v.severity) || is_port_heuristic_vuln_desc(v.desc)) {
            continue;
        }
        any_confirmed = true;
        if (v.severity == "CRIT" || v.severity == "HIGH") {
            confirmed_risk_out = "HIGH";
        } else if (v.severity == "MED" && confirmed_risk_out == "LOW") {
            confirmed_risk_out = "MED";
        }
    }
    return any_confirmed;
}

static std::string format_udp_banner(const std::string& raw) {
    if (!port_banner_usable(raw)) return {};
    std::string cleaned = raw;
    cleaned.erase(std::remove(cleaned.begin(), cleaned.end(), '\r'), cleaned.end());
    const auto start = cleaned.find_first_not_of('\n');
    if (start == std::string::npos) return {};
    const auto end = cleaned.find('\n', start);
    cleaned = cleaned.substr(start, end == std::string::npos ? std::string::npos : end - start);
    cleaned = sanitize(cleaned);
    if (!port_banner_usable(cleaned)) return {};
    return cleaned;
}

static void print_port_detail(const std::string& label, const std::string& value) {
    if (value.empty()) return;
    std::cout << BLOOD_RED << "    | " << std::left << std::setw(9) << label
              << WHITE << value << RESET << "\n";
}

static void record_scan_error(ScanResults& results, std::mutex& local_mtx,
                              const std::string& raw_msg) {
    const std::string clean = sanitize(raw_msg);
    {
        std::lock_guard<std::mutex> lk(local_mtx);
        results.errors.push_back(clean);
    }
    {
        std::lock_guard<std::mutex> lk(g_result_mtx);
        g_result.errors.push_back(clean);
    }
    LOG_WARN("port_scan", clean);
}

static const char* port_noun(std::size_t count) {
    return count == 1U ? " port" : " ports";
}

static void record_scan_warning(ScanResults& results, std::mutex& local_mtx,
                                const std::string& raw_msg) {
    const std::string clean = sanitize(raw_msg);
    {
        std::lock_guard<std::mutex> lk(local_mtx);
        results.warnings.push_back(clean);
    }
    {
        std::lock_guard<std::mutex> lk(g_result_mtx);
        g_result.warnings.push_back(clean);
    }
    LOG_WARN("port_scan", clean);
}

static bool by_service_priority(int a, int b) {
    const int a_priority = port_service_priority(a);
    const int b_priority = port_service_priority(b);
    if (a_priority != b_priority) return a_priority > b_priority;
    return a < b;
}

PortScanEngine::PortScanEngine(PortScanConfig cfg, CancellationToken& token) : cfg_(cfg), token_(token) {}

PortProbeOutcome PortScanEngine::probe_connect(int port) {
    return port_probe_connect_ex(cfg_.ip, port, cfg_.connect_ms, cfg_.retry_count);
}

PortProbeOutcome PortScanEngine::probe_syn(int port) {
    return port_probe_syn_ex(cfg_.ip, port, cfg_.connect_ms, cfg_.retry_count);
}

TLSInfo PortScanEngine::inspect_tls(int port) {
    return port_inspect_tls(cfg_.ip, port, cfg_.banner_ms, cfg_.sni_host);
}

TlsHttpResult PortScanEngine::probe_tls_http(int port) {
    const std::string& sni = cfg_.sni_host.empty() ? cfg_.ip : cfg_.sni_host;
    return port_probe_tls_http(cfg_.ip, port, cfg_.banner_ms, sni, 3);
}

HttpInfo PortScanEngine::probe_http(int port) {
    const std::string& sni = cfg_.sni_host.empty() ? cfg_.ip : cfg_.sni_host;
    return port_probe_http(cfg_.ip, port, cfg_.banner_ms, cfg_.aggressive, sni);
}

std::string PortScanEngine::smart_banner(int port) {
    // The generic banner helper actively sends HTTP requests on common web ports.
    // Disabling HTTP enrichment must also disable that path.
    if (!cfg_.http_probe && port_is_http_candidate(port)) return {};
    return ::smart_banner(cfg_.ip, port, cfg_.banner_ms, port_is_tls_candidate(port) != 0);
}

ScanResults PortScanEngine::run() {
    ScopedCancelToken engine_cancel_scope(token_);
    ScanResults results;
    std::mutex mx;
    std::atomic<int> open_c{0}, filt_c{0}, err_c{0};
    std::vector<std::pair<int, int>> raw_probe_errors;

    if (!port_is_cancelled(&token_) && !cfg_.udp_scan && cfg_.tls_inspect &&
        !port_tls_support_compiled()) {
        cfg_.tls_inspect = false;
        {
            std::lock_guard<std::mutex> lk(g_print_mtx);
            std::cout << BLOOD_RED
                      << "  [!] TLS inspection unavailable (built without OpenSSL); skipping TLS probes\n"
                      << RESET;
        }
        record_scan_warning(results, mx,
            "TLS inspection unavailable: built without OpenSSL (HAVE_OPENSSL); skipping TLS probes");
    }

    std::vector<int> sorted_ports;
    sorted_ports.reserve(cfg_.ports.size());
    for (int port : cfg_.ports) {
        if (port < 1 || port > 65535) continue;
        if (cfg_.exclude_ports.count(port) == 0) {
            sorted_ports.push_back(port);
        }
    }
    const int total = static_cast<int>(sorted_ports.size());
    if (!std::is_sorted(sorted_ports.begin(), sorted_ports.end(), by_service_priority)) {
        std::sort(sorted_ports.begin(), sorted_ports.end(), by_service_priority);
    }

    print_section("PHASE 1 // DISCOVERY");
    std::cout << BLOOD_RED << "  sweeping " << WHITE << total << BLOOD_RED
              << port_noun(static_cast<std::size_t>(std::max(total, 0))) << "...\n" << RESET;

    auto scan_start = std::chrono::steady_clock::now();
    std::atomic<int> phase1_done{0};
    std::atomic<std::size_t> scanned_count{0};
    if (total > 0 && !port_is_cancelled(&token_)) {
        const bool try_syn = cfg_.syn_scan && !cfg_.udp_scan && !port_scan_is_v6(cfg_.ip);
        PortSynSessionGuard syn_session(try_syn);
        const auto syn_open = try_syn && !port_is_cancelled(&token_)
            ? syn_session.open_socket() : PortSynSessionOpenResult{};
        if (syn_open.fallback_to_connect && !port_is_cancelled(&token_)) {
            const std::string msg = "TCP SYN discovery unavailable; using TCP connect: " +
                port_errno_message(syn_open.err_code) + " (errno=" + std::to_string(syn_open.err_code) + ")";
            record_scan_warning(results, mx, msg);
            std::cout << BLOOD_RED << "  method: " << WHITE << "TCP connect" << BLOOD_RED
                      << " (SYN unavailable: " << port_errno_message(syn_open.err_code)
                      << "; needs root or CAP_NET_RAW)\n" << RESET;
        }
        const bool has_custom_rate = std::isfinite(cfg_.rate_limit_rps) && cfg_.rate_limit_rps > 0.0;
        const double effective_rps = cfg_.skip_rate_limiting
            ? 0.0
            : (has_custom_rate ? cfg_.rate_limit_rps : default_rate_limit_rps(cfg_.timing));
        const double effective_burst =
            (std::isfinite(cfg_.rate_limit_burst) && cfg_.rate_limit_burst > 0.0)
                ? cfg_.rate_limit_burst
                : (has_custom_rate ? std::max(1.0, effective_rps) : default_rate_limit_burst(cfg_.timing));
        RateLimiter local_rl(effective_rps, effective_burst, RateLimiter::BurstTag{});

        const int psz = std::max(1, std::min(cfg_.pool_size, total));
        std::atomic<size_t> next_idx{0U};
        int last_drawn_prog = 0;

        auto advance_phase1_progress = [&]() {
            const int prog = ++phase1_done;
            if (prog % 200 == 0 || prog == total) {
                std::lock_guard<std::mutex> lk(g_print_mtx);
                if (prog > last_drawn_prog) {
                    last_drawn_prog = prog;
                    const char* filtered_label = cfg_.udp_scan ? " open|filtered" : " filtered";
                    std::string suffix = std::to_string(open_c.load()) + " open, " +
                                         std::to_string(filt_c.load()) + filtered_label;
                    const int errs = err_c.load();
                    if (errs > 0) suffix += ", " + std::to_string(errs) + " errors";
                    draw_progress(prog, total, suffix);
                }
            }
        };

        ThreadPool pool(static_cast<size_t>(psz));
        std::vector<std::future<void>> futs;
        futs.reserve(static_cast<size_t>(psz));

        for (int w = 0; w < psz; ++w) {
            futs.push_back(pool.submit([&] {
                ScopedCancelToken worker_cancel_scope(token_);
                while (!port_is_cancelled(&token_)) {
                    const size_t idx = next_idx.fetch_add(1U, std::memory_order_relaxed);
                    if (idx >= sorted_ports.size()) break;

                    const int p = sorted_ports[idx];
                    try {
                        if (!cfg_.skip_rate_limiting) {
                            if (!local_rl.acquire([this]() { return port_is_cancelled(&token_); })) break;
                        }

                        std::string udp_response;
                        PortProbeOutcome outcome{};
                        // Include probe exceptions in scanned_count.
                        scanned_count.fetch_add(1, std::memory_order_relaxed);
                        if (cfg_.udp_scan) {
                            outcome = port_probe_udp_smart_ex(cfg_.ip, p, cfg_.connect_ms, &udp_response);
                        } else if (try_syn && !syn_open.fallback_to_connect) {
                            outcome = syn_open.err_code == 0 ? probe_syn(p)
                                : PortProbeOutcome{PortProbeState::Error, -1, syn_open.err_code};
                        } else {
                            outcome = probe_connect(p);
                        }

                        if (outcome.state == PortProbeState::Cancelled ||
                            (outcome.state != PortProbeState::Open && port_is_cancelled(&token_))) {
                            scanned_count.fetch_sub(1, std::memory_order_relaxed);
                            break;
                        }

                        if (outcome.state == PortProbeState::Open) {
                            const int lat = std::max(1, outcome.latency_ms);
                            PortResult pr{};
                            pr.port = p;
                            pr.latency_ms = lat;
                            if (cfg_.udp_scan) {
                                pr.service = udp_assumed_service_label(p);
                                pr.risk = "LOW";
                                try {
                                    pr.banner_raw = format_udp_banner(udp_response);
                                    if (!pr.banner_raw.empty()) {
                                        pr.version = port_extract_version(pr.banner_raw, p);
                                    }
                                    pr.vulns = check_udp_port_vulns(p, udp_response);
                                    pr.vulns_checked = !udp_response.empty();
                                    std::string confirmed_risk = "LOW";
                                    if (has_confirmed_udp_protocol_vuln(pr.vulns, confirmed_risk)) {
                                        pr.risk = std::move(confirmed_risk);
                                        if (!pr.service.empty() && pr.service.back() == '?') {
                                            pr.service.pop_back();
                                        }
                                    }
                                } catch (const std::exception& ex) {
                                    record_scan_warning(results, mx,
                                        "port " + std::to_string(p) + "/udp enrichment failed: " + ex.what());
                                } catch (...) {
                                    record_scan_warning(results, mx,
                                        "port " + std::to_string(p) + "/udp enrichment failed: unknown exception");
                                }
                            } else {
                                pr.service = svc(p);
                                pr.risk = risk_label(p);
                            }

                            const std::string open_service = pr.service;
                            {
                                std::lock_guard<std::mutex> lk(mx);
                                results.open_ports.push_back(std::move(pr));
                            }
                            ++open_c;

                            {
                                std::lock_guard<std::mutex> plk(g_print_mtx);
                                std::cout << "\x1B[2K\r" << BLOOD_RED << "  [+] " << WHITE
                                          << std::left << std::setw(6) << p
                                          << "/" << (cfg_.udp_scan ? "udp" : "tcp") << "  " << "open" << "  " << std::setw(16) << open_service
                                          << "(" << lat << "ms)" << RESET << "\n";
                            }

                        } else if (outcome.state == PortProbeState::Filtered ||
                                   outcome.state == PortProbeState::OpenFiltered) {
                            {
                                std::lock_guard<std::mutex> lk(mx);
                                results.filtered_ports.push_back(p);
                            }
                            ++filt_c;
                        } else if (outcome.state == PortProbeState::Error) {
                            {
                                std::lock_guard<std::mutex> lk(mx);
                                results.error_ports.push_back(p);
                                raw_probe_errors.emplace_back(p, outcome.err_code);
                            }
                            ++err_c;
                        }

                        advance_phase1_progress();
                    } catch (const std::exception& ex) {
                        {
                            std::lock_guard<std::mutex> lk(mx);
                            results.error_ports.push_back(p);
                        }
                        ++err_c;
                        record_scan_error(results, mx,
                            "port " + std::to_string(p) + " discovery failed: " + ex.what());
                        advance_phase1_progress();
                    } catch (...) {
                        {
                            std::lock_guard<std::mutex> lk(mx);
                            results.error_ports.push_back(p);
                        }
                        ++err_c;
                        record_scan_error(results, mx,
                            "port " + std::to_string(p) + " discovery failed: unknown exception");
                        advance_phase1_progress();
                    }
                }
            }));
        }
        pool.wait();
        for (auto& f : futs) {
            try {
                f.get();
            } catch (const std::exception& ex) {
                record_scan_error(results, mx,
                    std::string("discovery worker failed: ") + ex.what());
            } catch (...) {
                record_scan_error(results, mx,
                    "discovery worker failed: unknown exception");
            }
        }
    }

    std::sort(results.filtered_ports.begin(), results.filtered_ports.end());
    std::sort(results.error_ports.begin(), results.error_ports.end());
    results.error_ports.erase(std::unique(results.error_ports.begin(), results.error_ports.end()),
                              results.error_ports.end());
    results.scanned_count = scanned_count.load(std::memory_order_relaxed);

    if (!raw_probe_errors.empty()) {
        std::map<int, std::vector<int>> grouped_errors;
        for (const auto& [port, err_code] : raw_probe_errors) {
            grouped_errors[err_code].push_back(port);
        }
        struct ErrorGroup {
            int err_code = 0;
            std::vector<int> ports;
        };
        std::vector<ErrorGroup> ordered_groups;
        ordered_groups.reserve(grouped_errors.size());
        for (auto& [err_code, ports] : grouped_errors) {
            std::sort(ports.begin(), ports.end());
            ordered_groups.push_back(ErrorGroup{err_code, std::move(ports)});
        }
        std::sort(ordered_groups.begin(), ordered_groups.end(),
                  [](const ErrorGroup& a, const ErrorGroup& b) {
                      if (a.ports.front() != b.ports.front()) {
                          return a.ports.front() < b.ports.front();
                      }
                      return a.err_code < b.err_code;
                  });

        const std::string proto = cfg_.udp_scan ? "udp" : "tcp";
        for (const auto& group : ordered_groups) {
            std::string sample;
            const size_t limit = std::min<size_t>(group.ports.size(), 5U);
            for (size_t idx = 0; idx < limit; ++idx) {
                if (idx > 0) sample += ", ";
                sample += std::to_string(group.ports[idx]);
            }
            if (group.ports.size() > 5U) sample += ", ...";

            const std::string noun = group.ports.size() == 1U
                                         ? " port probe failed (port "
                                         : " port probes failed (ports ";
            const std::string msg = std::to_string(group.ports.size()) + " " + proto + noun +
                                    sample + "): " + port_errno_message(group.err_code) +
                                    " (errno=" + std::to_string(group.err_code) + ")";
            record_scan_error(results, mx, msg);
        }
    }

    clear_progress();
    const bool cancelled_after_phase1 = port_is_cancelled(&token_);
    if (cancelled_after_phase1) {
        std::cout << BLOOD_RED << "\n  [!] scan interrupted - partial results\n" << RESET;
    }

    auto scan_end = std::chrono::steady_clock::now();
    results.total_time_s = std::chrono::duration<double>(scan_end - scan_start).count();
    const int done_ports = phase1_done.load(std::memory_order_relaxed);
    if (done_ports > 0) {
        const double rate = static_cast<double>(done_ports) / std::max(results.total_time_s, 0.01);
        const double max_int = static_cast<double>(std::numeric_limits<int>::max());
        results.ports_per_sec = rate >= max_int
            ? std::numeric_limits<int>::max()
            : static_cast<int>(rate);
    } else {
        results.ports_per_sec = 0;
    }

    std::sort(results.open_ports.begin(), results.open_ports.end(),
              [](const PortResult& a, const PortResult& b){ return a.port < b.port; });

    if (!results.open_ports.empty() && !cfg_.udp_scan && !cancelled_after_phase1) {
        print_section("PHASE 2 // DEEP ANALYSIS");
        std::cout << BLOOD_RED << "  analyzing " << WHITE << results.open_ports.size() << BLOOD_RED
                  << " open" << port_noun(results.open_ports.size()) << "...\n" << RESET;

        std::atomic<int> deep_done{0};
        const int deep_total = static_cast<int>(results.open_ports.size());
        int last_deep_drawn = 0;
        std::mutex results_mtx;

        const int dpsz = std::max(1, std::min({cfg_.pool_size, 20, deep_total}));
        std::atomic<size_t> next_deep_idx{0U};
        ThreadPool dpool(static_cast<size_t>(dpsz));
        std::vector<std::future<void>> dfuts;
        dfuts.reserve(static_cast<size_t>(dpsz));
        for (int w = 0; w < dpsz; ++w) {
            dfuts.push_back(dpool.submit([&] {
                ScopedCancelToken worker_cancel_scope(token_);
                while (!port_is_cancelled(&token_)) {
                    const size_t i = next_deep_idx.fetch_add(1U, std::memory_order_relaxed);
                    if (i >= static_cast<size_t>(deep_total)) break;

                    int p = 0;
                    {
                        std::lock_guard<std::mutex> lk(results_mtx);
                        p = results.open_ports[i].port;
                    }

                    std::string b_raw;
                    std::string ver;
                    std::vector<VulnHint> vulns;

                    TLSInfo tls;
                    HttpInfo http;
                    bool is_tls = false;
                    bool is_http = false;
                    bool vulns_checked = false;

                    auto advance_progress = [&]() {
                        const int done = ++deep_done;
                        if (done % 3 == 0 || done == deep_total) {
                            std::lock_guard<std::mutex> lk(g_print_mtx);
                            if (done > last_deep_drawn) {
                                last_deep_drawn = done;
                                draw_progress(done, deep_total, "banners...");
                            }
                        }
                    };

                    bool probes_completed = false;
                    std::exception_ptr enrichment_failure;
                    try {
                        if (cfg_.tls_inspect && cfg_.http_probe && port_is_tls_http_port(p)) {
                            if (!port_is_cancelled(&token_)) {
                                auto r = probe_tls_http(p);
                                tls = std::move(r.tls);
                                http = std::move(r.http);
                                is_tls = r.tls_ok;
                                is_http = r.http_ok && http.status_code > 0;
                                if (is_http)
                                    b_raw = "HTTP/" + std::to_string(http.status_code) +
                                            (http.server.empty() ? "" : " " + http.server);
                                else if (is_tls)
                                    b_raw = tls.tls_version;
                                ver = (is_http && !http.server.empty())
                                          ? http.server
                                          : port_extract_version(b_raw, p);
                                probes_completed = !port_is_cancelled(&token_);
                            }
                        } else {
                            bool skipped_due_to_cancel = false;
                            if (!port_is_tls_candidate(p) && p != 3306 && p != 5432) {
                                if (!port_is_cancelled(&token_)) {
                                    b_raw = smart_banner(p);
                                    if (port_is_cancelled(&token_)) skipped_due_to_cancel = true;
                                } else {
                                    skipped_due_to_cancel = true;
                                }
                            }
                            if (!port_banner_usable(b_raw))
                                b_raw.clear();
                            ver = port_extract_version(b_raw, p);

                            if (!port_is_tls_candidate(p) && b_raw.empty() &&
                                (p == 22 || p == 21 || p == 25 || p == 587 || p == 3306 || p == 5432)) {
                                if (!port_is_cancelled(&token_)) {
                                    std::string probed;
                                    if (p == 22)
                                        probed = port_probe_ssh_banner(cfg_.ip, p, cfg_.banner_ms);
                                    else if (p == 21)
                                        probed = port_probe_ftp_banner(cfg_.ip, p, cfg_.banner_ms);
                                    else if (p == 25 || p == 587)
                                        probed = port_probe_smtp_banner(cfg_.ip, p, cfg_.banner_ms);
                                    else if (p == 3306)
                                        probed = port_probe_mysql_banner(cfg_.ip, p, cfg_.banner_ms);
                                    else if (p == 5432)
                                        probed = port_probe_postgres_banner(cfg_.ip, p, cfg_.banner_ms);
                                    if (port_banner_usable(probed))
                                        b_raw = probed;
                                    if (port_is_cancelled(&token_)) skipped_due_to_cancel = true;
                                } else {
                                    skipped_due_to_cancel = true;
                                }
                            }
                            if (!b_raw.empty() && ver.empty())
                                ver = port_extract_version(b_raw, p);

                            if (cfg_.tls_inspect && port_is_tls_candidate(p)) {
                                if (!port_is_cancelled(&token_)) {
                                    tls = inspect_tls(p);
                                    is_tls = !tls.tls_version.empty() || !tls.cn.empty();
                                    if (is_tls && b_raw.empty())
                                        b_raw = tls.tls_version;
                                    if (port_is_cancelled(&token_)) skipped_due_to_cancel = true;
                                } else {
                                    skipped_due_to_cancel = true;
                                }
                            }

                            if (cfg_.http_probe && port_is_http_candidate(p) && !port_is_tls_candidate(p)) {
                                if (!port_is_cancelled(&token_)) {
                                    http = probe_http(p);
                                    is_http = http.status_code > 0;
                                    if (is_http) {
                                        b_raw = "HTTP/" + std::to_string(http.status_code) +
                                                (http.server.empty() ? "" : " " + http.server);
                                        ver = http.server.empty() ? port_extract_version(b_raw, p) : http.server;
                                    }
                                    if (port_is_cancelled(&token_)) skipped_due_to_cancel = true;
                                } else {
                                    skipped_due_to_cancel = true;
                                }
                            }
                            probes_completed = !skipped_due_to_cancel && !port_is_cancelled(&token_);
                        }

                        if (p == 6379 && (b_raw.empty() || is_bare_resp_bulk_header(b_raw))) {
                            if (!port_is_cancelled(&token_)) {
                                std::string ping_resp = port_probe_redis_ping(cfg_.ip, p, cfg_.banner_ms);
                                if (!ping_resp.empty()) b_raw = ping_resp;
                                else if (is_bare_resp_bulk_header(b_raw)) b_raw.clear();
                                if (port_is_cancelled(&token_)) probes_completed = false;
                            } else {
                                if (is_bare_resp_bulk_header(b_raw)) b_raw.clear();
                                probes_completed = false;
                            }
                        }
                        if (p == 27017 && b_raw.empty()) {
                            if (!port_is_cancelled(&token_)) {
                                std::string mongo_resp = port_probe_mongo_ping(cfg_.ip, p, cfg_.banner_ms);
                                if (!mongo_resp.empty()) b_raw = mongo_resp;
                                if (port_is_cancelled(&token_)) probes_completed = false;
                            } else {
                                probes_completed = false;
                            }
                        }

                        if (!port_banner_usable(b_raw))
                            b_raw.clear();
                        if (!b_raw.empty() && ver.empty())
                            ver = port_extract_version(b_raw, p);

                        const TLSInfo* tls_ptr = is_tls ? &tls : nullptr;
                        const HttpInfo* http_ptr = is_http ? &http : nullptr;
                        const bool has_confirmed_obs = !b_raw.empty() || !ver.empty() || is_tls || is_http;

                        if (probes_completed || has_confirmed_obs) {
                            vulns = check_port_vulns(p, ver, b_raw, tls_ptr, http_ptr);
                            if (!probes_completed) {
                                vulns.erase(std::remove_if(vulns.begin(), vulns.end(), [](const VulnHint& vh) {
                                    return is_port_heuristic_vuln_desc(vh.desc);
                                }), vulns.end());
                            }
                        }
                        vulns_checked = probes_completed && has_confirmed_obs;
                    } catch (...) {
                        enrichment_failure = std::current_exception();
                        if (p == 6379 && is_bare_resp_bulk_header(b_raw)) b_raw.clear();
                        if (!port_banner_usable(b_raw)) b_raw.clear();
                        if (!b_raw.empty() && ver.empty()) {
                            try {
                                ver = port_extract_version(b_raw, p);
                            } catch (...) {
                                // Keep the collected banner if version extraction also fails.
                            }
                        }
                    }

                    // Discovery already populated service and risk for this port.
                    static_assert(std::is_nothrow_move_assignable_v<PortResult>);
                    {
                        std::lock_guard<std::mutex> lk(results_mtx);
                        PortResult& port = results.open_ports[i];
                        port.banner_raw = std::move(b_raw);
                        port.version = std::move(ver);
                        port.vulns = std::move(vulns);
                        port.vulns_checked = vulns_checked;
                        if (is_tls) {
                            port.tls = std::move(tls);
                            port.tls_port = true;
                        }
                        if (is_http) {
                            port.http = std::move(http);
                            port.http_port = true;
                        }
                    }

                    if (enrichment_failure ? port_is_cancelled(&token_) : !probes_completed) break;
                    advance_progress();
                    if (enrichment_failure) {
                        try {
                            std::rethrow_exception(enrichment_failure);
                        } catch (const std::exception& ex) {
                            record_scan_warning(results, mx,
                                "port " + std::to_string(p) + " enrichment failed: " + ex.what());
                        } catch (...) {
                            record_scan_warning(results, mx,
                                "port " + std::to_string(p) + " enrichment failed: unknown exception");
                        }
                    }
                }
            }));
        }
        dpool.wait();
        for (auto& f : dfuts) {
            try {
                f.get();
            } catch (const std::exception& ex) {
                if (!port_is_cancelled(&token_)) {
                    record_scan_warning(results, mx,
                        std::string("enrichment worker failed: ") + ex.what());
                }
            } catch (...) {
                if (!port_is_cancelled(&token_)) {
                    record_scan_warning(results, mx,
                        "enrichment worker failed: unknown exception");
                }
            }
        }
        clear_progress();
        if (port_is_cancelled(&token_)) {
            std::cout << BLOOD_RED << "\n  [!] scan interrupted - partial results\n" << RESET;
        }
    }

    OsFingerprintInput os_input;
    if (!cfg_.udp_scan) {
        for (const auto& pr : results.open_ports) {
            os_input.open_ports.push_back(pr.port);
            std::string extra;
            if (!pr.http.server.empty()) extra += "Server: " + pr.http.server;
            if (!pr.http.powered_by.empty()) {
                if (!extra.empty()) extra += " ";
                extra += "Powered-By: " + pr.http.powered_by;
            }
            if (!pr.tls.cn.empty()) {
                if (!extra.empty()) extra += " ";
                extra += "TLS CN: " + pr.tls.cn;
            }
            os_input.port_signals.push_back(make_os_port_signal(pr.port, pr.banner_raw, extra, true));
            if (extra.find("WAF=") != std::string::npos || extra.find("Cloudflare") != std::string::npos)
                os_input.waf_verdict = extra;
        }
    }
    results.os_hint = fingerprint_os(os_input).verdict;

    return results;
}

static PortEntry make_port_entry(const PortResult& pr, const std::string& protocol) {
    PortEntry entry;
    entry.port = pr.port;
    entry.protocol = protocol;
    entry.service = pr.service;
    const std::string clean_banner = sanitize(pr.banner_raw);
    entry.banner = clean_banner.size() > 200U
        ? clean_banner.substr(0U, InputGuard::utf8_prefix_len(clean_banner, 200U)) + "..."
        : clean_banner;
    entry.version = pr.version;
    entry.risk = pr.risk;
    entry.latency_ms = pr.latency_ms;
    entry.tls = pr.tls_port;
    entry.tls_version = pr.tls.tls_version;
    entry.tls_cn = pr.tls.cn;
    entry.tls_expired = pr.tls.expired;
    entry.tls_cipher = pr.tls.cipher;
    entry.tls_issuer = pr.tls.issuer;
    entry.tls_expiry = pr.tls.expiry;
    entry.tls_sans = pr.tls.sans;
    entry.tls_self_signed = pr.tls.self_signed;
    entry.http = pr.http_port;
    entry.http_status_code = pr.http.status_code;
    entry.http_server = pr.http.server;
    entry.http_powered_by = pr.http.powered_by;
    entry.http_title = pr.http.title;
    entry.http_redirect_location = pr.http.redirect_location;
    entry.http_hsts = pr.http.hsts;
    entry.http_csp = pr.http.csp;
    entry.http_x_frame = pr.http.x_frame;
    entry.http_interesting_paths = pr.http.interesting_paths;
    entry.vulns_checked = pr.vulns_checked;

    for (const auto& vuln : pr.vulns) {
        if (port_vuln_is_significant(vuln.severity)) {
            entry.vulns.push_back(vuln.cve + ":" + vuln.severity + ":" + vuln.desc);
        }
    }
    return entry;
}

template <typename T>
static void fill_empty(T& entry, T& previous) noexcept {
    if (entry.empty()) entry = std::move(previous);
}

static bool is_unconfirmed_service_label(const std::string& label) {
    return label.empty() || label == "unknown" || label.back() == '?';
}

static void prefer_confirmed_service(std::string& current, std::string& previous) noexcept {
    if (current.empty()) {
        current = std::move(previous);
        return;
    }
    if (previous.empty() || previous == "unknown") return;
    if (current == "unknown") {
        current = std::move(previous);
        return;
    }
    if (current.back() == '?' && !is_unconfirmed_service_label(previous)) {
        current = std::move(previous);
    }
}

static int risk_level_rank(const std::string& risk) {
    if (risk == "HIGH") return 3;
    if (risk == "MED") return 2;
    if (risk == "LOW") return 1;
    return 0;
}

static void fill_port_details(PortEntry& entry, PortEntry& previous) {
    fill_empty(entry.service, previous.service);
    if (!entry.vulns_checked) {
        prefer_confirmed_service(entry.service, previous.service);
    }
    fill_empty(entry.banner, previous.banner);
    fill_empty(entry.version, previous.version);
    fill_empty(entry.risk, previous.risk);
    if (!entry.vulns_checked && risk_level_rank(previous.risk) > risk_level_rank(entry.risk)) {
        entry.risk = std::move(previous.risk);
    }
    if (entry.latency_ms <= 0) entry.latency_ms = previous.latency_ms;
    const bool has_handshake = !entry.tls_version.empty() || !entry.tls_cipher.empty();
    const bool has_cert = !entry.tls_cn.empty() || !entry.tls_issuer.empty() ||
                          !entry.tls_expiry.empty() || !entry.tls_sans.empty() ||
                          entry.tls_self_signed || entry.tls_expired;
    const bool has_http = entry.http || entry.http_status_code != 0;
    const bool reused_enrichment = (previous.tls && (!has_handshake || !has_cert)) ||
                                   (!has_http && (previous.http || previous.http_status_code != 0));
    if (!entry.vulns_checked || reused_enrichment) {
        if (entry.vulns.empty()) {
            entry.vulns = std::move(previous.vulns);
        } else if (!previous.vulns.empty()) {
            std::unordered_set<std::string> seen(entry.vulns.begin(), entry.vulns.end());
            for (auto& hint : previous.vulns) {
                if (seen.insert(hint).second) entry.vulns.push_back(std::move(hint));
            }
        }
        entry.vulns_checked = entry.vulns_checked || previous.vulns_checked;
    }

    entry.tls = entry.tls || previous.tls;
    if (!has_handshake) {
        entry.tls_version = std::move(previous.tls_version);
        entry.tls_cipher = std::move(previous.tls_cipher);
    }
    if (!has_cert) {
        entry.tls_cn = std::move(previous.tls_cn);
        entry.tls_issuer = std::move(previous.tls_issuer);
        entry.tls_expiry = std::move(previous.tls_expiry);
        entry.tls_sans = std::move(previous.tls_sans);
        entry.tls_self_signed = previous.tls_self_signed;
        entry.tls_expired = previous.tls_expired;
    }

    if (!has_http) {
        entry.http = previous.http;
        entry.http_status_code = previous.http_status_code;
        entry.http_server = std::move(previous.http_server);
        entry.http_powered_by = std::move(previous.http_powered_by);
        entry.http_title = std::move(previous.http_title);
        entry.http_redirect_location = std::move(previous.http_redirect_location);
        entry.http_hsts = previous.http_hsts;
        entry.http_csp = previous.http_csp;
        entry.http_x_frame = previous.http_x_frame;
        entry.http_interesting_paths = std::move(previous.http_interesting_paths);
    }
}

template <typename Row, typename Less>
static void sort_entries_if_needed(std::vector<Row>& entries, Less less) {
    if (!std::is_sorted(entries.begin(), entries.end(), less)) {
        std::stable_sort(entries.begin(), entries.end(), less);
    }
}

// Keep published rows intact while resolving duplicates, which can allocate.
// Rows with unique keys can move directly once both plans are ready.
template <typename Row, typename Less, typename FillDetails>
static std::vector<Row*> plan_port_merge(std::vector<Row>& existing, std::vector<Row>& scanned,
                                        std::deque<Row>& resolved, Less less, FillDetails fill_details) {
    std::vector<Row*> order;
    order.reserve(existing.size() + scanned.size());
    bool resolving = false;
    auto append = [&](Row& row, bool from_scan) {
        if (order.empty() || less(*order.back(), row)) {
            order.push_back(&row);
            resolving = false;
            return;
        }
        if (!resolving) {
            resolved.push_back(*order.back());
            order.back() = &resolved.back();
            resolving = true;
        }
        if (from_scan) {
            fill_details(row, resolved.back());
            resolved.back() = std::move(row);
        } else {
            Row older = row;
            fill_details(resolved.back(), older);
        }
    };

    auto old_row = existing.begin();
    auto new_row = scanned.begin();
    while (old_row != existing.end() && new_row != scanned.end()) {
        if (less(*new_row, *old_row)) {
            append(*new_row++, true);
        } else {
            append(*old_row++, false);
        }
    }
    for (; old_row != existing.end(); ++old_row) append(*old_row, false);
    for (; new_row != scanned.end(); ++new_row) append(*new_row, true);
    return order;
}

std::string PortScanEngine::publish_results(const ScanResults& r) const {
    const std::string protocol = cfg_.udp_scan ? "udp" : "tcp";
    const auto by_port_protocol = [](const PortEntry& a, const PortEntry& b) {
        return std::tie(a.port, a.protocol) < std::tie(b.port, b.protocol);
    };
    using LegacyPort = std::pair<int, std::string>;
    const auto by_port = [](const LegacyPort& a, const LegacyPort& b) {
        return a.first < b.first;
    };
    const auto fill_service = [](LegacyPort& row, LegacyPort& previous) noexcept {
        prefer_confirmed_service(row.second, previous.second);
    };

    std::vector<PortEntry> scanned;
    scanned.reserve(r.open_ports.size());
    for (const auto& row : r.open_ports) scanned.push_back(make_port_entry(row, protocol));
    sort_entries_if_needed(scanned, by_port_protocol);

    std::vector<LegacyPort> legacy;
    legacy.reserve(scanned.size());
    for (const auto& row : scanned) {
        if (legacy.empty() || legacy.back().first != row.port) {
            legacy.emplace_back(row.port, row.service);
        } else {
            std::string candidate = row.service;
            prefer_confirmed_service(candidate, legacy.back().second);
            legacy.back().second = std::move(candidate);
        }
    }
    std::optional<PortScanReport> report{
        PortScanReport{protocol, legacy.size(), r.scanned_count, r.filtered_ports, r.error_ports,
                       r.total_time_s, r.ports_per_sec}
    };

    std::vector<PortEntry> merged_ports;
    std::vector<LegacyPort> merged_legacy;
    std::deque<PortEntry> resolved_ports;
    std::deque<LegacyPort> resolved_legacy;
    std::string effective_os;
    std::string new_os = r.os_hint;
    {
        std::lock_guard<std::mutex> lk(g_result_mtx);
        const bool update_os = !scanned.empty() &&
            (g_result.os_guess.empty() ||
             (g_result.os_guess == "unknown" && !new_os.empty() && new_os != "unknown"));
        effective_os = update_os ? new_os : g_result.os_guess;

        merged_ports.reserve(g_result.ports.size() + scanned.size());
        merged_legacy.reserve(g_result.open_ports.size() + legacy.size());

        sort_entries_if_needed(g_result.ports, by_port_protocol);
        sort_entries_if_needed(g_result.open_ports, by_port);
        auto port_order = plan_port_merge(g_result.ports, scanned, resolved_ports,
                                          by_port_protocol, fill_port_details);
        auto legacy_order = plan_port_merge(g_result.open_ports, legacy, resolved_legacy,
                                            by_port, fill_service);
        for (auto* port : port_order) merged_ports.push_back(std::move(*port));
        for (auto* port : legacy_order) merged_legacy.push_back(std::move(*port));
        g_result.ports.swap(merged_ports);
        g_result.open_ports.swap(merged_legacy);
        g_result.port_scan.swap(report);
        if (update_os) g_result.os_guess.swap(new_os);
    }
    return effective_os;
}

void PortScanEngine::print_results(const ScanResults& r, const std::string& effective_os) const {
    std::vector<VulnHint> all_vulns;
    if (r.open_ports.empty()) {
        std::cout << "\n" << BLOOD_RED << "  no open ports found\n" << RESET;
        if (!r.filtered_ports.empty()) {
            if (cfg_.udp_scan) {
                std::cout << BLOOD_RED << "  " << WHITE << r.filtered_ports.size() << BLOOD_RED << " open|filtered (no UDP response)\n" << RESET;
            } else {
                std::cout << BLOOD_RED << "  " << WHITE << r.filtered_ports.size() << BLOOD_RED << " filtered (fw silently drops)\n" << RESET;
            }
        }
        if (!r.error_ports.empty()) {
            std::cout << BLOOD_RED << "  " << WHITE << r.error_ports.size() << BLOOD_RED << " probe errors (scan incomplete)\n" << RESET;
        }
    } else {
        print_section("PHASE 3 // RESULTS");
        std::cout << "\n" << BLOOD_RED << BOLD
                  << "  PORT      SERVICE         VERSION                  LATENCY   RISK\n"
                  << "  " << std::string(78, '-') << "\n" << RESET;

        for (const auto& pr : r.open_ports) {
            std::string risk_color = WHITE;
            if (pr.risk == "HIGH") risk_color = BLOOD_RED;

            std::string ver_disp = pr.version.empty() ? "-" : port_display_clip(pr.version, 24);

            std::cout << BLOOD_RED << "  " << WHITE << std::left << std::setw(10) << pr.port
                      << std::setw(16) << sanitize_display(pr.service)
                      << std::setw(25) << ver_disp
                      << std::setw(10) << (std::to_string(pr.latency_ms) + "ms")
                      << risk_color << std::setw(10) << sanitize_display(pr.risk) << RESET << "\n";

            if (!pr.banner_raw.empty())
                print_port_detail("banner", port_display_clip(pr.banner_raw, 96));

            if (pr.tls_port && (!pr.tls.tls_version.empty() || !pr.tls.cn.empty() || !pr.tls.cipher.empty()))
                print_port_tls_enrichment(pr.tls);
            if (pr.http_port && pr.http.status_code > 0) {
                print_port_http_enrichment(pr.http);
                print_port_powered_by_line(pr.http);
            }

            int hint_shown = 0;
            for (const auto& v : pr.vulns) {
                if (!port_vuln_is_significant(v.severity)) continue;
                std::string c_col = WHITE;
                if (v.severity == "CRIT") c_col = BLOOD_RED;
                else if (v.severity == "HIGH") c_col = YELLOW;
                std::cout << BLOOD_RED << "    | " << std::left << std::setw(9) << "hint"
                          << WHITE << "[" << c_col << sanitize_display(v.severity) << WHITE << "] "
                          << sanitize_display(v.cve) << " " << sanitize_display(v.desc) << RESET << "\n";
                if (++hint_shown >= 3) break;
            }

            if ((pr.tls_port || pr.http_port || !pr.banner_raw.empty() || hint_shown > 0) && &pr != &r.open_ports.back())
                std::cout << "\n";

            for (const auto& v : pr.vulns) {
                if (port_vuln_is_significant(v.severity)) all_vulns.push_back(v);
            }
        }
    }

    print_section("SCAN STATS");
    const std::string os_display = effective_os.empty()
        ? (r.os_hint.empty() ? "unknown" : r.os_hint)
        : effective_os;
    std::cout << BLOOD_RED << "  [os guess]      " << WHITE << sanitize_display(os_display) << "\n";
    std::cout << BLOOD_RED << "  [open ports]    " << WHITE << r.open_ports.size() << "\n";
    std::cout << BLOOD_RED << (cfg_.udp_scan ? "  [open|filtered] " : "  [filtered]      ")
              << WHITE << r.filtered_ports.size() << "\n";
    if (!r.error_ports.empty()) {
        std::cout << BLOOD_RED << "  [probe errors]  " << WHITE << r.error_ports.size() << "\n";
    }
    const auto prev_flags = std::cout.flags();
    const auto prev_prec = std::cout.precision();
    std::cout << BLOOD_RED << "  [scan time]     " << WHITE << std::fixed << std::setprecision(2) << r.total_time_s << "s\n";
    std::cout.flags(prev_flags);
    std::cout.precision(prev_prec);
    std::cout << BLOOD_RED << "  [speed]         " << WHITE << r.ports_per_sec << " ports/sec" << RESET << "\n";

    if (!r.open_ports.empty()) {
        print_port_stack_disclosures(r);

        print_section("SECURITY HINTS");
        all_vulns = dedupe_port_vulns(std::move(all_vulns));

        if (all_vulns.empty()) {
            std::cout << WHITE
                      << "  No vulnerability hints matched by bounded probes (not proof of service safety).\n"
                      << RESET;
        } else {
            int vuln_crit = 0, vuln_high = 0, vuln_med = 0;
            for (const auto& v : all_vulns) {
                if (v.severity == "CRIT") vuln_crit++;
                else if (v.severity == "HIGH") vuln_high++;
                else if (v.severity == "MED") vuln_med++;
            }
            std::cout << BLOOD_RED << "  " << WHITE << vuln_crit << BLOOD_RED << " CRIT  "
                      << WHITE << vuln_high << BLOOD_RED << " HIGH  "
                      << WHITE << vuln_med << BLOOD_RED << " MED\n\n" << RESET;

            for (const auto& v : all_vulns) {
                std::string c_col = WHITE;
                if (v.severity == "CRIT") c_col = BLOOD_RED;
                else if (v.severity == "HIGH") c_col = YELLOW;

                std::cout << "  " << c_col << "[" << std::left << std::setw(4) << sanitize_display(v.severity) << "] "
                          << std::setw(14) << sanitize_display(v.cve) << " " << WHITE << sanitize_display(v.desc) << "\n" << RESET;
            }
        }
    }

    const int log_time_s = (!std::isfinite(r.total_time_s) || r.total_time_s <= 0.0)
        ? 0
        : (r.total_time_s >= static_cast<double>(std::numeric_limits<int>::max())
               ? std::numeric_limits<int>::max()
               : static_cast<int>(r.total_time_s));
    LOG_INFO("port_scan", "done target=" + cfg_.ip +
        " open=" + std::to_string(r.open_ports.size()) +
        " filtered=" + std::to_string(r.filtered_ports.size()) +
        " errors=" + std::to_string(r.error_ports.size()) +
        " time=" + std::to_string(log_time_s) + "s");
}

void port_scan(const std::string& ip, int start, int end_port, bool scan_udp, int timing_profile,
               const std::set<int>& exclude_ports, ScanAddrFamily addr_family,
               const std::vector<int>& selected_ports, const PortScanOverrides& overrides) {
    enum class PortSelectionKind { CustomList, Preset1000, SinglePort, Preset100, Range };
    PortSelectionKind selection_kind = PortSelectionKind::Range;
    int range_lo = 0;
    int range_hi = 0;
    std::vector<int> ports;

    if (!selected_ports.empty()) {
        selection_kind = PortSelectionKind::CustomList;
        for (int p : selected_ports) {
            if (p < 1 || p > 65535) {
                throw std::invalid_argument("port out of range (expected 1..65535): " + std::to_string(p));
            }
        }
        ports = selected_ports;
        std::sort(ports.begin(), ports.end());
        ports.erase(std::unique(ports.begin(), ports.end()), ports.end());
    } else if (start < 0 || end_port < 0) {
        throw std::invalid_argument("invalid port range (expected 1..65535)");
    } else if (start == 0 && end_port == 0) {
        selection_kind = PortSelectionKind::Preset1000;
        ports = TOP1000;
    } else if (start > 0 && end_port == 0) {
        if (start > 65535) {
            throw std::invalid_argument("port out of range (expected 1..65535): " + std::to_string(start));
        }
        selection_kind = PortSelectionKind::SinglePort;
        ports = {start};
    } else if (start == 0 && end_port > 0) {
        selection_kind = PortSelectionKind::Preset100;
        ports = TOP100;
    } else {
        if (start > 65535 || end_port > 65535) {
            throw std::invalid_argument("port range out of bounds (expected 1..65535): " +
                                        std::to_string(start) + "-" + std::to_string(end_port));
        }
        if (start > end_port) {
            throw std::invalid_argument("invalid port range (start > end): " +
                                        std::to_string(start) + "-" + std::to_string(end_port));
        }
        selection_kind = PortSelectionKind::Range;
        range_lo = start;
        range_hi = end_port;
        ports.reserve(static_cast<size_t>(range_hi - range_lo) + 1U);
        for (int p = range_lo; p <= range_hi; ++p) ports.push_back(p);
    }

    ports.erase(std::remove_if(ports.begin(), ports.end(), [&](int port) {
        return exclude_ports.count(port) != 0;
    }), ports.end());
    if (ports.empty()) {
        throw std::invalid_argument("no ports remain after applying --exclude");
    }

    std::string scan_ip = resolve_for_scan(ip, addr_family);
    // SIGINT/SIGTERM or the caller's ScopedCancelToken during target resolution (including
    // the bounded system NSS fallback) ends the scan as interrupted, not as a resolve error.
    if (port_is_cancelled()) {
        std::cout << BLOOD_RED << "\n  [!] scan interrupted - partial results\n" << RESET;
        return;
    }
    if (scan_ip.empty()) {
        throw std::runtime_error("cannot resolve target in the requested address family: " + ip);
    }
    {
        std::lock_guard<std::mutex> lk(g_result_mtx);
        if (g_result.resolved_ip.empty()) g_result.resolved_ip = scan_ip;
    }

    print_header("PORT SCAN // " + sanitize_display(scan_ip));

    if (const char* const cdn = shared_edge::owner(scan_ip)) {
        const std::string text = sanitize(scan_ip) + " is a shared " + cdn +
            " address: the open ports are those of the CDN, not of the server behind the site, "
            "and the owner of the site cannot permit a scan of it";
        std::cout << YELLOW << "  [!] " << text << "\n" << RESET;
        {
            std::lock_guard<std::mutex> lk(g_result_mtx);
            g_result.warnings.push_back(text);
        }
        LOG_WARN("port_scan", text);
    }

    PortScanConfig cfg{};
    cfg.ip = scan_ip;
    cfg.udp_scan = scan_udp;
    cfg.syn_scan = !overrides.connect;
    cfg.tls_inspect = overrides.tls;
    cfg.http_probe = overrides.http;
    cfg.aggressive = true;
    cfg.ports = std::move(ports);

    if (addr_family == ScanAddrFamily::IPv4)
        std::cout << BLOOD_RED << "  address: " << WHITE << "IPv4 only\n" << RESET;
    else if (addr_family == ScanAddrFamily::IPv6)
        std::cout << BLOOD_RED << "  address: " << WHITE << "IPv6 only\n" << RESET;
    else
        std::cout << BLOOD_RED << "  address: " << WHITE << "auto (IPv4 preferred, else IPv6)\n" << RESET;

    if (port_scan_is_v6(cfg.ip)) {
        cfg.syn_scan = false;
        std::cout << BLOOD_RED << "  stack: " << WHITE
                  << (cfg.udp_scan ? "IPv6 target (UDP scan)\n" : "IPv6 target (TCP connect scan)\n")
                  << RESET;
    }

    if (timing_profile >= 0 && timing_profile <= 5) {
        cfg.timing = static_cast<PortScanConfig::TimingProfile>(timing_profile);
    } else {
        cfg.timing = PortScanConfig::TimingProfile::T3;
    }
    cfg.exclude_ports = exclude_ports;

    switch (selection_kind) {
        case PortSelectionKind::CustomList:
            std::cout << BLOOD_RED << "  mode: " << WHITE << "custom list"
                      << BLOOD_RED << " (" << WHITE << cfg.ports.size() << BLOOD_RED
                      << port_noun(cfg.ports.size()) << ")\n" << RESET;
            break;
        case PortSelectionKind::Preset1000:
            std::cout << BLOOD_RED << "  mode: " << WHITE << "legacy preset 1000 ("
                      << cfg.ports.size() << " ports)\n" << RESET;
            break;
        case PortSelectionKind::SinglePort:
            std::cout << BLOOD_RED << "  mode: " << WHITE << "single port → " << start << "\n" << RESET;
            break;
        case PortSelectionKind::Preset100:
            std::cout << BLOOD_RED << "  mode: " << WHITE << "legacy preset 100 ("
                      << cfg.ports.size() << " ports)\n" << RESET;
            break;
        case PortSelectionKind::Range:
            std::cout << BLOOD_RED << "  range: " << WHITE << range_lo << "-" << range_hi
                      << BLOOD_RED << " (" << WHITE << cfg.ports.size() << BLOOD_RED
                      << port_noun(cfg.ports.size()) << ")\n" << RESET;
            break;
    }

    if (cfg.udp_scan) {
        std::cout << BLOOD_RED << "\n  [*] UDP SCAN SELECTED - sending protocol-aware probes\n"
                  << "      note: open|filtered = no ICMP unreachable received (normal for UDP)\n"
                  << RESET;
    }

    print_section("PHASE 0 // CALIBRATION");
    std::cout << BLOOD_RED
              << (cfg.udp_scan ? "  using UDP timing defaults; TCP calibration skipped\n"
                               : "  measuring latency on selected ports...\n")
              << RESET;

    int port_count = (int)cfg.ports.size();

    switch (cfg.timing) {
        case PortScanConfig::TimingProfile::T0:
            cfg.connect_ms = 5000; cfg.banner_ms = 10000;
            cfg.retry_count = 3;  cfg.pool_size = 5;
            break;
        case PortScanConfig::TimingProfile::T1:
            cfg.connect_ms = 2000; cfg.banner_ms = 5000;
            cfg.retry_count = 2;  cfg.pool_size = 10;
            break;
        case PortScanConfig::TimingProfile::T2:
            cfg.connect_ms = 1500; cfg.banner_ms = 3000;
            cfg.retry_count = 2;  cfg.pool_size = 30;
            break;
        case PortScanConfig::TimingProfile::T3:
            break;
        default:
            break;
    }

    if (port_is_cancelled()) {
        std::cout << BLOOD_RED << "\n  [!] scan interrupted - partial results\n" << RESET;
        return;
    }

    if (!cfg.udp_scan) {
        std::sort(cfg.ports.begin(), cfg.ports.end(), by_service_priority);
    }
    const auto acfg = cfg.udp_scan ? AdaptiveConfig{1500, 3000, 0, 50, -1}
        : calibrate_port_target(cfg.ip, cfg.ports,
                                overrides.timeout_ms > 0 ? overrides.timeout_ms : 800);

    if (port_is_cancelled()) {
        std::cout << BLOOD_RED << "\n  [!] scan interrupted - partial results\n" << RESET;
        return;
    }

    cfg.median_rtt = acfg.median_rtt;

    if (cfg.timing == PortScanConfig::TimingProfile::T3 ||
        cfg.timing == PortScanConfig::TimingProfile::T4 ||
        cfg.timing == PortScanConfig::TimingProfile::T5) {
        cfg.connect_ms = acfg.connect_ms;
        cfg.banner_ms = acfg.banner_ms;
        cfg.retry_count = acfg.retry_count;
        cfg.pool_size = acfg.pool_size;
    } else {
        cfg.connect_ms = std::max(cfg.connect_ms, acfg.connect_ms);
        cfg.banner_ms  = std::max(cfg.banner_ms, acfg.banner_ms);
    }

    const bool quiet_timing = cfg.timing == PortScanConfig::TimingProfile::T0 ||
                              cfg.timing == PortScanConfig::TimingProfile::T1;
    if (!quiet_timing) {
        if (port_count > 5000) {
            cfg.retry_count = std::min(cfg.retry_count, 1);
            cfg.connect_ms = std::clamp(cfg.connect_ms, 150, 800);
            cfg.pool_size = std::max(cfg.pool_size, 150);
            cfg.skip_rate_limiting = true;
            std::cout << BLOOD_RED << "  [large-range] " << WHITE
                      << "adjusted: timeout=" << cfg.connect_ms << "ms"
                      << " retries=" << cfg.retry_count << " threads=" << cfg.pool_size << "\n" << RESET;
        } else if (port_count > 1000) {
            cfg.retry_count = std::min(cfg.retry_count, 1);
            cfg.pool_size = std::max(cfg.pool_size, 80);
        }
    }

    switch (cfg.timing) {
        case PortScanConfig::TimingProfile::T4:
            cfg.connect_ms  = std::max(100, cfg.connect_ms / 2);
            if (cfg.median_rtt > 0)
                cfg.connect_ms = std::max(cfg.connect_ms, std::min(1500, cfg.median_rtt * 5));
            cfg.banner_ms   = std::max(500, cfg.banner_ms  / 2);
            cfg.retry_count = std::max(cfg.retry_count, 1);
            cfg.pool_size   = cfg.pool_size * 2;
            break;
        case PortScanConfig::TimingProfile::T5:
            cfg.connect_ms  = 50;
            if (cfg.median_rtt > 0)
                cfg.connect_ms = std::max(cfg.connect_ms, std::min(800, cfg.median_rtt * 3));
            cfg.banner_ms   = 300;
            cfg.retry_count = 0;
            cfg.pool_size   = std::min(1000, cfg.pool_size * 4);
            break;
        default:
            break;
    }

    if (cfg.udp_scan) {
        cfg.retry_count = 0;
        if (port_count > 10000) {
            cfg.connect_ms = 400;
            cfg.pool_size = std::min(cfg.pool_size, 50);
        } else if (port_count > 5000) {
            cfg.connect_ms = 600;
            cfg.pool_size = std::min(cfg.pool_size, 75);
        } else if (port_count > 1000) {
            cfg.connect_ms = 1000;
            cfg.pool_size = std::min(cfg.pool_size, 100);
        } else {
            cfg.connect_ms = std::max(cfg.connect_ms, 1200);
            cfg.pool_size = std::min(cfg.pool_size, 100);
        }
    }

    cfg.pool_size = std::clamp(cfg.pool_size, 1, 600);

    // Explicit CLI values take precedence over calibration and timing heuristics.
    if (overrides.threads > 0) cfg.pool_size = overrides.threads;
    if (overrides.timeout_ms > 0) cfg.connect_ms = overrides.timeout_ms;
    if (overrides.banner_timeout_ms > 0) cfg.banner_ms = overrides.banner_timeout_ms;
    if (!cfg.udp_scan && overrides.retries >= 0) cfg.retry_count = overrides.retries;
    if (std::isfinite(overrides.rate_limit_rps) && overrides.rate_limit_rps > 0.0) {
        cfg.rate_limit_rps = overrides.rate_limit_rps;
        cfg.skip_rate_limiting = false;
    }
    if (std::isfinite(overrides.rate_limit_burst) && overrides.rate_limit_burst > 0.0) {
        cfg.rate_limit_burst = overrides.rate_limit_burst;
    }

    // Apply the descriptor limit last, including after an explicit worker override.
    struct rlimit descriptor_limit{};
    if (getrlimit(RLIMIT_NOFILE, &descriptor_limit) == 0 &&
        descriptor_limit.rlim_cur != RLIM_INFINITY) {
        const rlim_t available = descriptor_limit.rlim_cur > 50
                                     ? descriptor_limit.rlim_cur - 50 : 0;
        const rlim_t safe_workers = std::max<rlim_t>(1, available / 3);
        if (static_cast<rlim_t>(cfg.pool_size) > safe_workers) {
            cfg.pool_size = static_cast<int>(safe_workers);
            std::cout << BLOOD_RED << "  [!] file descriptor limit reduces workers to "
                      << WHITE << cfg.pool_size << RESET << "\n";
        }
    }

    std::cout << BLOOD_RED << "  rtt: " << WHITE
              << (cfg.median_rtt >= 0 ? std::to_string(cfg.median_rtt) + "ms" : "n/a")
              << BLOOD_RED << "  timeout: " << WHITE << cfg.connect_ms << "ms"
              << BLOOD_RED << "  retries: " << WHITE << cfg.retry_count
              << BLOOD_RED << "  threads: " << WHITE << cfg.pool_size << "\n" << RESET;

    const bool effective_tls = cfg.tls_inspect && port_tls_support_compiled();
    if (!port_is_cancelled() && !cfg.udp_scan && (effective_tls || cfg.http_probe)) {
        const std::string clean_ptr = port_normalize_sni_host(ptr_lookup(scan_ip));
        cfg.sni_host = port_resolve_sni_host(scan_ip, ip, clean_ptr);
        if (!cfg.sni_host.empty())
            std::cout << BLOOD_RED << "  sni: " << WHITE << sanitize_display(cfg.sni_host) << "\n" << RESET;
        if (!clean_ptr.empty())
            std::cout << BLOOD_RED << "  ptr: " << WHITE << sanitize_display(clean_ptr) << "\n" << RESET;
    }

    // Cancellation during PTR/SNI preparation stops before PHASE 1 // DISCOVERY.
    if (port_is_cancelled()) {
        std::cout << BLOOD_RED << "\n  [!] scan interrupted - partial results\n" << RESET;
        return;
    }

    if (cfg.skip_rate_limiting) {
        std::cout << BLOOD_RED << "  [opt] rate limiter disabled for large scan\n" << RESET;
    } else {
        const bool custom_rate = std::isfinite(cfg.rate_limit_rps) && cfg.rate_limit_rps > 0.0;
        const double rps = custom_rate ? cfg.rate_limit_rps : default_rate_limit_rps(cfg.timing);
        const double burst = (std::isfinite(cfg.rate_limit_burst) && cfg.rate_limit_burst > 0.0)
            ? cfg.rate_limit_burst
            : (custom_rate ? std::max(1.0, rps) : default_rate_limit_burst(cfg.timing));
        std::cout << BLOOD_RED << "  rate: " << WHITE << std::llround(rps) << BLOOD_RED
                  << " probes/s  burst: " << WHITE << std::llround(burst)
                  << BLOOD_RED << (custom_rate ? "  (--rate)" : "") << "\n" << RESET;
    }

    PortScanEngine engine(cfg, g_cancel_token);
    ScanResults res = engine.run();
    const std::string effective_os = engine.publish_results(res);
    engine.print_results(res, effective_os);
}

#include "cli.hpp"
#include "doctor.hpp"
#include "environment.hpp"
#include "dark_nexus.hpp"
#include "output.hpp"
#include "security.hpp"
#include "terminal.hpp"
#include <algorithm>
#include <cerrno>
#include <csignal>
#include <filesystem>
#include <limits>
#include <system_error>

namespace {
volatile std::sig_atomic_t interrupted = 0;

void interrupt_scan(int) {
    if (interrupted) _exit(130);
    interrupted = 1;
    g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
}

void ignore_signal(int signum) {
    struct sigaction action{};
    action.sa_handler = SIG_IGN;
    sigemptyset(&action.sa_mask);
    sigaction(signum, &action, nullptr);
}

class NullBuffer : public std::streambuf {
    int_type overflow(int_type c) override { return traits_type::not_eof(c); }
};

// Keep reports on stdout separate from the existing module status output.
class ScanOutput {
public:
    explicit ScanOutput(const cli::Options& options) : previous_(std::cout.rdbuf()) {
        if (options.quiet) std::cout.rdbuf(&sink_);
        else if (options.output == "-") std::cout.rdbuf(std::cerr.rdbuf());
    }
    ~ScanOutput() { std::cout.flush(); std::cout.rdbuf(previous_); }
private:
    NullBuffer sink_;
    std::streambuf* previous_;
};

ScanAddrFamily family_for(cli::Family family) {
    if (family == cli::Family::IPv4) return ScanAddrFamily::IPv4;
    if (family == cli::Family::IPv6) return ScanAddrFamily::IPv6;
    return ScanAddrFamily::Auto;
}

void require_helper(const std::string& helper) {
    if (!environment::find_in_path(helper, environment::current()).empty()) return;
    throw std::runtime_error("required helper not found on PATH: " + helper);
}

void validate_target(const cli::Options& options) {
    auto is_ip_literal = [](const std::string& value) {
        return InputGuard::is_valid_ipv4(value) || InputGuard::is_valid_ipv6(value);
    };
    auto strip_single_trailing_dot = [](std::string value) {
        if (!value.empty() && value.back() == '.') value.pop_back();
        return value;
    };
    auto is_valid_fqdn = [&](const std::string& value) {
        if (value.empty() || value.find(':') != std::string::npos) return false;
        const std::string stripped = strip_single_trailing_dot(value);
        if (stripped.empty() || stripped.back() == '.') return false;
        if (is_ip_literal(stripped) || InputGuard::is_valid_ipv4(stripped) || InputGuard::is_valid_ipv6(stripped))
            return false;
        return valid_target(stripped);
    };

    if (options.module == "site") {
        if (!InputGuard::is_safe_url(options.target) && !is_ip_literal(options.target) && !is_valid_fqdn(options.target))
            throw cli::Error("site target must be a hostname or an http(s) URL");
    } else if (options.module == "subdomain") {
        const std::string stripped = strip_single_trailing_dot(options.target);
        if (is_ip_literal(options.target) || is_ip_literal(stripped) ||
            InputGuard::is_valid_ipv4(stripped) || InputGuard::is_valid_ipv6(stripped))
            throw cli::Error("subdomain scanning requires a domain name");
        if (!is_valid_fqdn(options.target))
            throw cli::Error("invalid hostname or IP address: " + options.target);
    } else if (!is_ip_literal(options.target) && !is_valid_fqdn(options.target)) {
        throw cli::Error("invalid hostname or IP address: " + options.target);
    }
    if (options.family == cli::Family::IPv4 && InputGuard::is_valid_ipv6(options.target))
        throw cli::Error("IPv6 target conflicts with --ipv4: " + options.target);
    if (options.family == cli::Family::IPv6 && InputGuard::is_valid_ipv4(options.target))
        throw cli::Error("IPv4 target conflicts with --ipv6: " + options.target);
    if (!options.wordlist.empty()) {
        std::error_code error;
        if (!std::filesystem::is_regular_file(options.wordlist, error))
            throw cli::Error("wordlist must be a readable regular file: " + options.wordlist);
        std::ifstream wordlist(options.wordlist);
        if (!wordlist) throw cli::Error("cannot read wordlist: " + options.wordlist);
    }
}

// Validate CLI log, input and report paths before opening logs or writing reports.
bool validate_cli_paths(const cli::Options& options) {
    const std::string log_path = (!options.no_log && !options.log_file.empty()) ? options.log_file : "";
    const std::string explicit_out = (!options.output.empty() && options.output != "-") ? options.output : "";

    if (OutputWriter::is_subdomain_lock_path(log_path) || OutputWriter::is_subdomain_lock_path(explicit_out))
        throw cli::Error("log or output path is reserved for subdomain report locks");
    if (OutputWriter::is_subdomain_auto_report_path(log_path))
        throw cli::Error("--log-file conflicts with an automatic subdomain report path: " + log_path);
    if (OutputWriter::is_subdomain_auto_report_path(explicit_out) &&
        (options.module != "subdomain" ||
         !OutputWriter::is_own_subdomain_auto_report_path(explicit_out, options.target)))
        throw cli::Error("--output conflicts with a reserved automatic subdomain report path: " + explicit_out);

    if (!log_path.empty() && !explicit_out.empty() && OutputWriter::paths_conflict(log_path, explicit_out))
        throw cli::Error("--log-file conflicts with --output: " + log_path);

    if (!options.compare.empty()) {
        if ((!log_path.empty() && OutputWriter::paths_conflict(log_path, options.compare)) ||
            (!explicit_out.empty() && OutputWriter::paths_conflict(explicit_out, options.compare)))
            throw cli::Error("--compare names a file this run would overwrite: " + options.compare);
        OutputWriter::register_protected_input(g_result, options.compare, "earlier trace");
    }

    if (options.module != "subdomain") {
        if (!log_path.empty()) OutputWriter::register_protected_input(g_result, log_path, "log file");
        return false;
    }

    std::string domain = options.target;
    std::transform(domain.begin(), domain.end(), domain.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    if (!domain.empty() && domain.back() == '.') domain.pop_back();

    const auto report_paths = OutputWriter::subdomain_report_paths(domain);
    const std::string lock_file = OutputWriter::subdomain_lock_path(domain);
    const std::vector<std::pair<std::string, std::string>> auto_reports = {
        {report_paths.json_path, "json"},
        {report_paths.csv_path, "csv"},
        {report_paths.checkpoint_path, "json"}
    };

    const std::string wordlist_in = (!options.passive_only && !options.wordlist.empty()) ? options.wordlist : "";
    const std::string resolver_in = auto_find_resolvers();

    auto check_protected = [&](const std::string& input_path, const std::string& kind) {
        if (input_path.empty()) return;
        if (!log_path.empty() && OutputWriter::paths_conflict(input_path, log_path))
            throw cli::Error("log file path conflicts with " + kind + ": " + log_path);
        if (!explicit_out.empty() && OutputWriter::paths_conflict(input_path, explicit_out))
            throw cli::Error("report path conflicts with " + kind + ": " + options.output);
        if (OutputWriter::paths_conflict(input_path, lock_file))
            throw cli::Error("report lock conflicts with " + kind + ": " + lock_file);
        for (const auto& report : auto_reports) {
            if (OutputWriter::paths_conflict(input_path, report.first))
                throw cli::Error("report path conflicts with " + kind + ": " + report.first);
        }
    };

    check_protected(wordlist_in, "input wordlist");
    check_protected(resolver_in, "input DNS resolver file");

    if (!log_path.empty()) {
        if (OutputWriter::paths_conflict(log_path, lock_file))
            throw cli::Error("--log-file conflicts with subdomain report lock: " + lock_file);
        for (const auto& report : auto_reports) {
            if (OutputWriter::paths_conflict(log_path, report.first))
                throw cli::Error("--log-file conflicts with automatic subdomain report: " + report.first);
        }
        for (const auto& candidate_resolver : OutputWriter::resolver_search_paths()) {
            if (OutputWriter::paths_conflict(log_path, candidate_resolver))
                throw cli::Error("--log-file conflicts with DNS resolver search path: " + log_path);
        }
    }

    bool automatic = false;
    if (!explicit_out.empty()) {
        if (OutputWriter::paths_conflict(explicit_out, lock_file))
            throw cli::Error("--output conflicts with subdomain report lock: " + lock_file);
        const std::string requested_dest = OutputWriter::normalize_destination_path(explicit_out);
        for (const auto& report : auto_reports) {
            if (requested_dest != OutputWriter::normalize_destination_path(report.first)) continue;
            if (OutputWriter::format_for(options.output, options.format) != report.second)
                throw cli::Error("--output conflicts with automatic subdomain report format: " + report.first);
            automatic = true;
        }
    }

    if (!wordlist_in.empty()) OutputWriter::register_protected_input(g_result, wordlist_in, "input wordlist");
    if (!resolver_in.empty()) OutputWriter::register_protected_input(g_result, resolver_in, "input DNS resolver file");
    if (!log_path.empty()) OutputWriter::register_protected_input(g_result, log_path, "log file");
    return automatic;
}

void run_module(const cli::Options& options) {
    const auto& module = options.module;
    const auto& target = options.target;
    {
        std::lock_guard<std::mutex> lock(g_result_mtx);
        g_result.scan_type = module == "portscan" ? "port_scan" : module;
    }

    // Domain modules keep the original domain: MX/TXT/WHOIS are not IP queries.
    if (module == "dns") return dns_lookup(target, options.timeout_ms ? options.timeout_ms : 6000);
    if (module == "whois") return whois_lookup(target, options.timeout_ms ? options.timeout_ms : 10000);
    if (module == "site") return site_lookup(target);
    if (module == "subdomain") {
        if (options.wordlist.empty() && !options.passive_only && (options.deep || options.bruteforce))
            throw std::runtime_error(
                "deep / --bruteforce requires a readable DNS wordlist; use --wordlist PATH, "
                "reinstall the project wordlist, or choose --passive-only");
        const bool enrich = !options.no_enrich;
        SubdomainFeatures features;
        features.http = enrich && !options.no_http;
        features.cname = enrich && (options.deep || options.cname || options.service_hints) && !options.no_cname;
        features.tech = features.http && (options.deep || options.tech) && !options.no_tech;
        features.js = features.http && !options.passive_only && (options.deep || options.js) && !options.no_js;
        features.service_hints = features.http && features.cname &&
            (options.deep || options.service_hints) && !options.no_service_hints;
        features.full_addresses = options.full_addresses;
        return subdomain_scan(target, options.wordlist, options.threads ? options.threads : 200,
                              (options.deep || options.permutations) && !options.no_permutations && !options.passive_only,
                              options.deep, enrich,
                              (options.deep || options.deep_passive) && !options.no_deep_passive,
                              options.passive_only, features,
                              options.dns_concurrency, options.dns_retries, options.dns_timeout_ms,
                              options.js_workers, options.js_budget_seconds);
    }

    const auto family = family_for(options.family);
    const auto ip = resolve_for_scan(target, family);
    if (!ip.empty()) {
        std::lock_guard<std::mutex> lock(g_result_mtx);
        g_result.resolved_ip = ip;
    }
    // SIGINT/SIGTERM during target resolution (including the bounded system NSS fallback)
    // ends the run as cancelled (exit 130) before any module work starts, without a
    // spurious "cannot resolve target" error.
    if (interrupted != 0) return;
    if (ip.empty()) throw std::runtime_error("cannot resolve target in the requested address family: " + target);
    if (module != "portscan" && module != "ip-intel" && module != "traceroute" && !InputGuard::is_valid_ipv4(ip))
        throw std::runtime_error(module + " currently requires an IPv4 target");

    if (module == "portscan") {
        PortScanOverrides overrides;
        overrides.threads = options.threads;
        overrides.timeout_ms = options.timeout_ms;
        overrides.banner_timeout_ms = options.banner_timeout_ms;
        overrides.retries = options.retries;
        overrides.connect = options.connect;
        overrides.tls = !options.no_tls;
        overrides.http = !options.no_http;
        overrides.rate_limit_rps = static_cast<double>(options.rate);
        port_scan(ip, 0, options.top_ports == 100 ? 1 : 0, options.udp, options.timing,
                  options.exclude_ports, family, options.ports, overrides);
    } else if (module == "netscan") {
        net_scan(ip.substr(0, ip.rfind('.')));
    } else if (module == "os-detect") {
        os_detect(ip);
    } else if (module == "ip-intel") {
        ip_intel(ip);
    } else if (module == "recon") {
        full_recon(ip);
    } else if (module == "traceroute") {
        TraceConfig config;
        config.max_hops = options.max_hops;
        config.queries_per_hop = options.probes;
        config.timeout_ms = options.timeout_ms ? options.timeout_ms : 2000;
        config.parallel_hops = options.parallel_hops;
        config.dst_port = options.destination_port;
        config.probe_interval_ms = options.probe_interval_ms;
        config.gap_limit = options.gap_limit;
        if (options.rate > 0) config.rate = options.rate;
        config.dns_timeout_ms = options.dns_timeout_ms;
        config.resolve_dns = !options.no_rdns;
        config.as_lookup = !options.no_asn;
        config.detect_mtu = !options.no_mtu;
        config.find_paths = options.paths;
        config.unprivileged = options.unprivileged;
        config.filter_map = options.filter_map;
        config.continuous = options.continuous;
        config.cycles = static_cast<std::uint64_t>(options.cycles);
        config.compare_with = options.compare;
        config.protocol = options.protocol == "tcp" ? TraceConfig::TCP_SYN :
                          options.protocol == "udp" ? TraceConfig::UDP : TraceConfig::ICMP;
        traceroute(ip, config);
    }
}
} // namespace

int main(int argc, char** argv) {
    ignore_signal(SIGXFSZ);
    bool finalized = false;
    bool scan_cancelled = false;
    try {
        cli::Options options = cli::parse({argv + 1, argv + argc});
        const auto color = options.color == cli::Color::Always ? terminal::ColorMode::Always :
                           options.color == cli::Color::Never ? terminal::ColorMode::Never :
                           terminal::ColorMode::Auto;
        terminal::configure(color);
        if (options.help) { std::cout << cli::help(options.doctor ? "doctor" : options.module); return 0; }
        if (options.version) { std::cout << "dark-nexus " DARK_NEXUS_VERSION "\n"; return 0; }
        if (options.list_modules) { std::cout << cli::modules(); return 0; }
        if (options.doctor) {
            ignore_signal(SIGPIPE);
            const auto report = doctor::inspect(environment::current());
            errno = 0;
            if (options.output == "-") {
                std::ostream output(terminal::stdout_buffer());
                if (!doctor::write_json(report, output)) {
                    const int write_err = errno;
                    std::string err = "failed to write doctor report to stdout";
                    if (write_err != 0) err += " (" + std::generic_category().message(write_err) + ")";
                    throw std::runtime_error(err);
                }
            } else if (!doctor::write_text(report, std::cout)) {
                const int write_err = errno;
                std::string err = "failed to write doctor report to stdout";
                if (write_err != 0) err += " (" + std::generic_category().message(write_err) + ")";
                throw std::runtime_error(err);
            }
            return report.exit_code();
        }
        validate_target(options);
        if (options.module == "subdomain") {
            std::transform(options.target.begin(), options.target.end(), options.target.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
            if (!options.target.empty() && options.target.back() == '.') options.target.pop_back();
        }
        const bool needs_raw_discovery =
            cli::needs_raw_socket(options, InputGuard::is_valid_ipv6(options.target));
        if (!drop_privileges(needs_raw_discovery)) throw std::runtime_error("failed to drop privileges");
        if (options.module == "subdomain" && options.wordlist.empty() && !options.passive_only &&
            (options.deep || options.bruteforce))
            options.wordlist = auto_find_wordlist();
        const bool automatic_output = validate_cli_paths(options);
        if (options.module == "subdomain") {
            OutputWriter::hold_subdomain_report_lock(g_result, options.target);
        }
        if (!options.no_log && !options.log_file.empty()) {
            if (!Logger::get().init(options.log_file)) {
                const std::string reason = Logger::get().init_error();
                throw std::runtime_error("cannot open log file: " + sanitize_display(options.log_file) +
                    " (" + (reason.empty() ? "expected a writable regular file without multiple hard links"
                                           : sanitize_display(reason)) + ")");
            }
        }

        struct sigaction action{};
        action.sa_handler = interrupt_scan;
        sigemptyset(&action.sa_mask);
        sigaction(SIGINT, &action, nullptr);
        sigaction(SIGTERM, &action, nullptr);
        ignore_signal(SIGPIPE);
        g_cancel_token.cancelled = false;
        const auto start = std::chrono::steady_clock::now();
        const auto start_text = now_str();
        {
            std::lock_guard<std::mutex> lock(g_result_mtx);
            g_result.target = options.target;
            g_result.scan_type = options.module == "portscan" ? "port_scan" : options.module;
            g_result.start_time = start_text;
            g_result.status = "running";
            g_result.duration_ms = 0;
            g_result.monotonic_start = start;
        }
        LOG_INFO("main", "started module=" + options.module + " target=" + options.target);
        {
            ScanOutput output(options);
            try {
                if (options.module == "dns") require_helper("dig");
                if (options.module == "whois") require_helper("whois");
                run_module(options);
            } catch (const std::exception& error) {
                // Preserve collected records and finish a requested export even
                // when a module fails or the user cancels an operation.
                if (!interrupted) {
                    std::lock_guard<std::mutex> lock(g_result_mtx);
                    g_result.errors.push_back(sanitize(error.what()));
                }
            }
        }
        scan_cancelled = interrupted != 0;
        finalized = true;
        // Command metadata describes the full run, including chained modules.
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        const int final_duration_ms = static_cast<int>(
            std::min<long long>(std::max<long long>(0, elapsed), std::numeric_limits<int>::max()));
        const std::string log_write_warning = Logger::get().write_error_summary();
        {
            std::lock_guard<std::mutex> lock(g_result_mtx);
            if (!log_write_warning.empty() &&
                std::find(g_result.warnings.begin(), g_result.warnings.end(), log_write_warning) ==
                    g_result.warnings.end()) {
                g_result.warnings.push_back(log_write_warning);
            }
            g_result.status = OutputWriter::completion_status(g_result, scan_cancelled);
            g_result.target = options.target;
            g_result.start_time = start_text;
            g_result.end_time = now_str();
            g_result.duration_ms = std::max(g_result.duration_ms, final_duration_ms);
            g_result.monotonic_start.reset();
        }

        bool saved_subdomain_reports = true;
        if (options.module == "subdomain") {
            saved_subdomain_reports = OutputWriter::write_subdomain_reports(g_result);
        }

        bool explicit_report_saved = false;
        bool stdout_report_published = false;
        std::string explicit_format;
        if (!options.output.empty() && !automatic_output) {
            explicit_format = OutputWriter::format_for(options.output, options.format);
            if (options.output == "-") {
                // Commit the run status before streaming: stdout cannot be rewritten.
                if (!scan_cancelled && interrupted != 0) {
                    scan_cancelled = true;
                    g_result.status = OutputWriter::completion_status(g_result, true);
                    if (options.module == "subdomain")
                        saved_subdomain_reports = OutputWriter::write_subdomain_reports(g_result);
                }
                errno = 0;
                std::ostream report(terminal::stdout_buffer());
                stdout_report_published = OutputWriter::write_stream(g_result, report, explicit_format);
                if (!stdout_report_published) {
                    const int write_err = errno;
                    std::string err = "failed to write report to stdout";
                    if (write_err != 0) err += " (" + std::generic_category().message(write_err) + ")";
                    if (std::find(g_result.errors.begin(), g_result.errors.end(), err) == g_result.errors.end())
                        g_result.errors.push_back(err);
                    scan_cancelled = scan_cancelled || (interrupted != 0);
                    g_result.status = OutputWriter::completion_status(g_result, scan_cancelled);
                    if (options.module == "subdomain")
                        saved_subdomain_reports = OutputWriter::write_subdomain_reports(g_result);
                }
            } else {
                const std::filesystem::path path(options.output);
                std::string export_error;
                try {
                    if (path.has_parent_path()) std::filesystem::create_directories(path.parent_path());
                    std::string write_error;
                    if (!OutputWriter::write(g_result, options.output, explicit_format, &write_error)) {
                        export_error = "failed to write report: " + options.output;
                        if (!write_error.empty()) export_error += " (" + write_error + ")";
                    }
                } catch (const std::exception& error) { export_error = error.what(); }
                if (!export_error.empty()) {
                    const std::string clean_err = sanitize(export_error);
                    if (std::find(g_result.errors.begin(), g_result.errors.end(), clean_err) == g_result.errors.end())
                        g_result.errors.push_back(clean_err);
                    scan_cancelled = scan_cancelled || (interrupted != 0);
                    g_result.status = OutputWriter::completion_status(g_result, scan_cancelled);
                    if (options.module == "subdomain")
                        saved_subdomain_reports = OutputWriter::write_subdomain_reports(g_result);
                } else {
                    explicit_report_saved = true;
                }
            }
        }

        if (!stdout_report_published && !scan_cancelled && interrupted != 0) {
            scan_cancelled = true;
            g_result.status = OutputWriter::completion_status(g_result, true);
            if (options.module == "subdomain")
                saved_subdomain_reports = OutputWriter::write_subdomain_reports(g_result);
            if (explicit_report_saved) {
                std::string write_error;
                if (!OutputWriter::write(g_result, options.output, explicit_format, &write_error)) {
                    std::string err = "failed to write report: " + options.output;
                    if (!write_error.empty()) err += " (" + write_error + ")";
                    err = sanitize(err);
                    if (std::find(g_result.errors.begin(), g_result.errors.end(), err) == g_result.errors.end())
                        g_result.errors.push_back(err);
                    if (options.module == "subdomain")
                        saved_subdomain_reports = OutputWriter::write_subdomain_reports(g_result);
                }
            }
        }

        if (options.module == "subdomain" && !options.quiet) {
            const auto report_paths = OutputWriter::subdomain_report_paths(g_result.target);
            const std::string status_detail =
                g_result.status == "failed" ? "failed; scan did not complete" :
                g_result.status == "partial" ? "partial; incomplete scan" :
                g_result.status == "cancelled" ? "cancelled; partial scan" :
                g_result.status;
            if (saved_subdomain_reports) {
                std::cerr << "Subdomain reports saved (status: " << status_detail << "): "
                          << report_paths.json_path << ", " << report_paths.csv_path << ", "
                          << report_paths.checkpoint_path << "\n";
            } else {
                std::cerr << "Subdomain reports could not all be saved (status: " << status_detail
                          << "); see errors below.\n";
            }
        }
        if (explicit_report_saved && !options.quiet)
            std::cerr << "Report saved: " << options.output << '\n';
        for (const auto& error : g_result.errors) std::cerr << "dark-nexus: " << sanitize_display(error) << '\n';
        if (!options.quiet) {
            const bool log_err_already_reported = Logger::get().error_reported();
            for (const auto& warning : g_result.warnings) {
                if (log_err_already_reported && warning == log_write_warning) continue;
                std::cerr << "dark-nexus: warning: " << sanitize_display(warning) << '\n';
            }
        }
        if (scan_cancelled) {
            if (options.module == "subdomain" && !options.quiet && saved_subdomain_reports) {
                std::cerr << "dark-nexus: interrupted. Partial results saved: resolved="
                          << g_result.subdomains.size() << ", candidates=" << g_result.subdomain_candidates.size()
                          << ", DNS name checks=" << g_result.subdomain_dns.candidate_checks << ".\n";
            } else {
                std::cerr << "dark-nexus: interrupted; results may be incomplete\n";
            }
            return 130;
        }
        return g_result.errors.empty() ? 0 : 1;
    } catch (const cli::Error& error) {
        std::cerr << "dark-nexus: " << error.what() << "\nTry 'dark-nexus --help'.\n";
        return 2;
    } catch (const std::exception& error) {
        std::cerr << "dark-nexus: " << error.what() << '\n';
        const bool report_cancelled = finalized ? scan_cancelled : (interrupted != 0);
        return report_cancelled ? 130 : 1;
    }
}

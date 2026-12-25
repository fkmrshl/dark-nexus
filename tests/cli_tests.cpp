#include "../include/cli.hpp"
#include "../include/port_presets.hpp"

#include <functional>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {
int checks = 0;
int failures = 0;

void check(bool condition, const std::string& name) {
    ++checks;
    if (!condition) {
        ++failures;
        std::cerr << "FAIL: " << name << '\n';
    }
}

void rejects(const std::vector<std::string>& args, const std::string& name) {
    try {
        cli::parse(args);
        check(false, name + " (accepted invalid arguments)");
    } catch (const cli::Error& error) {
        check(!std::string(error.what()).empty(), name);
    } catch (...) {
        check(false, name + " (wrong exception type)");
    }
}

void valid_cases() {
    check(cli::parse({}).help, "no arguments shows help");
    check(cli::parse({"--help"}).help, "global help");
    check(cli::parse({"-V"}).version, "version alias");
    check(cli::parse({"--list-modules"}).list_modules, "list modules");
    for (const auto& args : std::vector<std::vector<std::string>> {
            {"doctor"}, {"--doctor"}, {"doctor", "--no-log", "--no-color"},
            {"--doctor", "--json", "-"}, {"doctor", "--output", "-", "--format", "json"}}) {
        const auto options = cli::parse(args);
        check(options.doctor && options.target.empty() && options.module.empty(), "targetless doctor action");
    }
    for (const auto& args : std::vector<std::vector<std::string>> {
            {"--help", "doctor"}, {"--help=doctor"}, {"--doctor", "--help"}, {"doctor", "--help"}})
        check(cli::parse(args).doctor && cli::parse(args).help, "doctor help");
    check(cli::help("doctor").find("CAP_NET_RAW") != std::string::npos, "doctor detailed help");
    check(cli::parse({"--subdomain", "example.test", "--full-addresses"}).full_addresses,
          "complete address presentation is explicitly selectable");
    const auto dns_limits = cli::parse({"--subdomain", "example.test", "--dns-concurrency", "128", "--dns-retries=2", "--dns-timeout", "1000"});
    check(dns_limits.dns_concurrency == 128 && dns_limits.dns_retries == 2 && dns_limits.dns_timeout_ms == 1000,
          "subdomain DNS limits are independent of enrichment threads");
    check(cli::parse({"--subdomain", "example.test", "--dns-retries", "0"}).dns_retries == 0,
          "DNS retries can be disabled");
    const auto deep_dns_defaults = cli::parse({"--subdomain", "example.test", "--mode", "deep"});
    check(deep_dns_defaults.dns_concurrency == subdomain_profile::DEEP_DNS_DEFAULTS.concurrency &&
              deep_dns_defaults.dns_retries == subdomain_profile::DEEP_DNS_DEFAULTS.retries &&
              deep_dns_defaults.dns_timeout_ms == subdomain_profile::DEEP_DNS_DEFAULTS.timeout_ms &&
              cli::parse({"--subdomain", "example.test", "--mode", "D"}).dns_concurrency == 64 &&
              cli::parse({"--subdomain", "example.test", "--mode", "d"}).dns_timeout_ms == 1500,
          "deep mode selects conservative DNS defaults");
    const auto deep_dns_overrides = cli::parse({"--subdomain", "example.test", "--dns-retries", "0",
                                                "--dns-timeout", "800", "--mode", "deep",
                                                "--dns-concurrency", "32"});
    check(deep_dns_overrides.dns_concurrency == 32 && deep_dns_overrides.dns_retries == 0 &&
              deep_dns_overrides.dns_timeout_ms == 800,
          "explicit DNS settings override deep defaults independent of argument order");
    const auto fast_dns_defaults = cli::parse({"--subdomain", "example.test", "--mode", "fast"});
    check(fast_dns_defaults.dns_concurrency == 0 &&
              fast_dns_defaults.dns_retries == subdomain_profile::FAST_DNS_DEFAULTS.retries &&
              fast_dns_defaults.dns_timeout_ms == subdomain_profile::FAST_DNS_DEFAULTS.timeout_ms,
          "fast mode retains its existing DNS defaults");
    const auto js_limits = cli::parse({"--subdomain", "example.test", "--js-workers=8", "--js-budget", "10"});
    check(js_limits.js_workers == 8 && js_limits.js_budget_seconds == 10, "independent JS work limits");
    for (const auto& args : std::vector<std::vector<std::string>> {
            {"--help", "portscan"}, {"--help=portscan"},
            {"--portscan", "--help"}, {"--help", "--portscan"},
            {"--portscan", "127.0.0.1", "--help"}}) {
        const auto options = cli::parse(args);
        check(options.help && options.module == "portscan", "module help in either order");
    }
    const std::vector<std::string> names = {
        "portscan", "netscan", "os-detect", "ip-intel", "dns", "whois",
        "site", "traceroute", "recon", "subdomain"
    };
    for (const auto& name : names) {
        const auto options = cli::parse({"--" + name, "example.com"});
        check(options.module == name && options.target == "example.com", "select " + name);
        check(cli::help(name).find("--" + name) != std::string::npos, "help " + name);
    }
    const auto defaults = cli::parse({"--portscan", "127.0.0.1"});
    check(defaults.top_ports == 1000 && defaults.timing == 3 && defaults.ports.empty(),
          "default port selection");
    check(defaults.threads == 0 && defaults.timeout_ms == 0 && defaults.retries == -1 &&
              defaults.rate == 0 && defaults.log_file.empty() && defaults.format.empty(),
          "unset override defaults");
    check(cli::parse({"--portscan", "x", "--rate=250"}).rate == 250 &&
              cli::parse({"--portscan", "x", "--rate", "1"}).rate == 1 &&
              cli::parse({"--portscan", "x", "--rate", "100000"}).rate == 100000,
          "--rate accepts 1..100000 in both value forms");
    rejects({"--portscan", "x", "--rate", "5", "--rate", "6"}, "--rate given twice");

    const auto ports = cli::parse({"--portscan=127.0.0.1", "-p22,80-82,81,443", "-T4",
                                  "--exclude=81-82,443", "--threads=16", "--timeout=250",
                                  "--retries=2", "--banner-timeout=1000", "--connect",
                                  "--ipv6", "--no-tls", "--no-http"});
    check(ports.ports == std::vector<int>({22, 80, 81, 82, 443}) && ports.top_ports == 0,
          "mixed ranges deduplicate and sort");
    check(ports.exclude_ports == std::set<int>({81, 82, 443}), "exclude ranges");
    check(ports.timing == 4 && ports.threads == 16 && ports.timeout_ms == 250 &&
              ports.retries == 2 && ports.banner_timeout_ms == 1000, "port numeric options");
    check(ports.connect && !ports.udp && ports.family == cli::Family::IPv6 && ports.no_tls &&
              ports.no_http, "port switches");
    check(cli::parse({"--portscan", "x", "-T0"}).timing == 0, "short timing lower bound");
    check(cli::parse({"--portscan", "x", "-T", "5"}).timing == 5, "separate timing value");
    check(cli::parse({"--portscan", "x", "--ports", "1-65535"}).ports.size() == 65535,
          "full port range has no overflow");
    check(cli::parse({"--portscan", "x", "--ipv4"}).family == cli::Family::IPv4, "IPv4 switch");
    for (const auto& item : std::vector<std::pair<std::string, int>> {
            {"0", 1000}, {"0-1", 100}, {"0U", 1000}, {"0-1u", 100}}) {
        const auto legacy = cli::parse({"--portscan", "x", item.first, "-T4"});
        check(legacy.top_ports == item.second && legacy.timing == 4 &&
                  legacy.udp == (item.first.back() == 'U' || item.first.back() == 'u'),
              "legacy preset " + item.first);
    }
    const auto legacy = cli::parse({"--portscan", "x", "22,80-81U", "--no-color"});
    check(legacy.ports == std::vector<int>({22, 80, 81}) && legacy.udp, "legacy explicit UDP ports");
    check(cli::parse({"--portscan", "x", "-T4"}).top_ports == 1000,
          "timing switch is not consumed as legacy ports");
    check(cli::parse({"--portscan", "x", "--top-ports", "100"}).top_ports == 100,
          "top 100 selection");

    const auto global = cli::parse({"--dns=example.com", "-q", "--color", "always", "-o-",
                                   "--format=json", "--log-file", "session.log"});
    check(global.quiet && global.color == cli::Color::Always && global.output == "-" &&
              global.format == "json" && global.log_file == "session.log", "global options");
    check(cli::parse({"--whois", "example.com", "--json", "out.txt"}).format == "json",
          "JSON alias explicitly chooses JSON");
    check(cli::parse({"--dns", "example.test", "--timeout", "100"}).timeout_ms == 100 &&
          cli::parse({"--whois", "example.test", "--timeout", "200"}).timeout_ms == 200,
          "DNS and WHOIS helper deadlines");
    check(cli::parse({"--dns", "x", "--color=auto", "--no-log"}).no_log, "explicit no logging");
    check(cli::parse({"--whois", "--", "-name"}).target == "-name", "delimiter target");
    check(cli::parse({"--whois=--help"}).target == "--help", "inline target can begin with dash");
    check(cli::modules().find("osint") == std::string::npos && cli::help().find("osint") == std::string::npos,
          "removed OSINT is absent from catalog and help");

    const auto sub = cli::parse({"--subdomain", "example.com", "--mode", "D", "--wordlist=names.txt",
                                "--threads", "512", "--no-permutations", "--no-enrich", "--no-deep-passive"});
    check(sub.deep && sub.wordlist == "names.txt" && sub.threads == 512 && sub.no_permutations &&
              sub.no_enrich && sub.no_deep_passive, "subdomain options");
    check(!cli::parse({"--subdomain", "x", "--mode=F", "--wordlist", "names.txt"}).deep,
          "wordlist with fast mode");
    check(cli::parse({"--subdomain", "x", "--mode=deep"}).deep, "long deep mode");
    for (const auto& mode : {"fast", "deep"}) {
        const auto compact = cli::parse({"--subdomain", "example.test", "--mode", mode});
        check(compact.wordlist.empty() && !compact.bruteforce && !compact.passive_only,
              std::string(mode) + " leaves wordlist discovery to execution");
        const auto brute = cli::parse({"--subdomain", "example.test", "--mode", mode,
                                       "--bruteforce", "--wordlist", "selected.txt"});
        check(brute.bruteforce && brute.wordlist == "selected.txt",
              std::string(mode) + " preserves explicit wordlist with brute force");
        const auto passive = cli::parse({"--passive-only", "--subdomain", "example.test",
                                         "--mode", mode, "--no-enrich"});
        check(passive.passive_only && passive.no_enrich && !passive.bruteforce &&
                  passive.wordlist.empty(), std::string(mode) + " passive candidate profile");
    }
    check(cli::parse({"--bruteforce", "--subdomain", "example.test"}).bruteforce,
          "brute force switch before module");
    check(cli::parse({"--subdomain", "example.test", "--wordlist=selected.txt",
                       "--bruteforce"}).wordlist == "selected.txt",
          "explicit wordlist takes priority independent of flag order");
    check(cli::help("subdomain").find("--bruteforce") != std::string::npos &&
              cli::help("subdomain").find("--passive-only") != std::string::npos,
          "subdomain help documents discovery controls");

    using Switch = bool cli::Options::*;
    for (const auto& item : std::vector<std::pair<std::string, Switch>> {
            {"permutations", &cli::Options::permutations}, {"deep-passive", &cli::Options::deep_passive},
            {"http", &cli::Options::http}, {"js", &cli::Options::js}, {"cname", &cli::Options::cname},
            {"tech", &cli::Options::tech}, {"service-hints", &cli::Options::service_hints}}) {
        const auto enabled = cli::parse({"--subdomain", "x", "--mode", "fast", "--" + item.first});
        check(enabled.*item.second && !enabled.deep, "fast profile explicitly enables " + item.first);
        check(cli::help("subdomain").find("--" + item.first) != std::string::npos,
              "help documents " + item.first);
    }
    for (const auto& item : std::vector<std::pair<std::string, Switch>> {
            {"permutations", &cli::Options::no_permutations}, {"deep-passive", &cli::Options::no_deep_passive},
            {"http", &cli::Options::no_http}, {"js", &cli::Options::no_js}, {"cname", &cli::Options::no_cname},
            {"tech", &cli::Options::no_tech}, {"service-hints", &cli::Options::no_service_hints}}) {
        check(cli::parse({"--subdomain", "x", "--mode", "deep", "--no-" + item.first}).*item.second,
              "deep profile explicitly disables " + item.first);
        check(cli::parse({"--no-" + item.first, "--subdomain", "x", "--mode", "deep"}).*item.second,
              "stage override survives later profile " + item.first);
    }
    check(cli::parse({"--subdomain", "x", "--no-enrich", "--permutations", "--deep-passive"}).permutations,
          "no-enrich permits DNS permutation and passive stages");
    check(cli::parse({"--subdomain", "x", "--no-http", "--cname"}).cname,
          "CNAME discovery is independent of HTTP");
    check(cli::parse({"--subdomain", "x", "--passive-only", "--http", "--cname", "--tech"}).tech,
          "passive-only permits metadata enrichment");
    check(cli::parse({"--portscan", "x", "--http"}).http, "positive HTTP switch also applies to portscan");
    check(cli::parse({"--portscan", "x", "--tls"}).tls, "positive TLS switch applies to portscan");
    check(cli::parse({"--portscan", "x", "--tls", "--http"}).tls &&
              cli::parse({"--portscan", "x", "--tls", "--http"}).http,
          "positive TLS and HTTP switches combine cleanly on portscan");
    check(cli::parse({"--portscan", "x", "--udp", "--no-tls", "--no-http"}).udp,
          "UDP accepts negative --no-tls and --no-http switches");
    check(cli::parse({"--portscan", "x", "0", "--udp"}).udp &&
              cli::parse({"--portscan", "x", "0", "--udp"}).top_ports == 1000,
          "legacy preset without U suffix combines cleanly with --udp");
    check(cli::parse({"--portscan", "x", "53", "--udp"}).udp &&
              cli::parse({"--portscan", "x", "53", "--udp"}).ports == std::vector<int>({53}),
          "legacy port without U suffix combines cleanly with --udp");

    // Item 22: short flags containing '=' in attached values and backward-compatible '=value' form.
    check(cli::parse({"--portscan", "x", "-oout=1.json"}).output == "out=1.json",
          "short -o preserves attached value containing '='");
    check(cli::parse({"--portscan", "x", "-odir/a=b=c.json"}).output == "dir/a=b=c.json",
          "short -o preserves attached path containing multiple '='");
    check(cli::parse({"--portscan", "x", "-o=out.json"}).output == "out.json",
          "short -o=value keeps backward compatibility");
    check(cli::parse({"--portscan", "x", "-o=out=1.json"}).output == "out=1.json",
          "short -o=value preserves subsequent '=' in filename");
    check(cli::parse({"--portscan", "x", "-p=80,443"}).ports == std::vector<int>({80, 443}),
          "short -p=value keeps backward compatibility");
    check(cli::parse({"--portscan", "x", "-T=4"}).timing == 4,
          "short -T=value keeps backward compatibility");
    check(cli::parse({"-h=portscan"}).help && cli::parse({"-h=portscan"}).module == "portscan",
          "short -h=module keeps backward compatibility");

    const auto portscan_help = cli::help("portscan");
    check(portscan_help.find("--tls / --no-tls") != std::string::npos &&
              portscan_help.find("--http / --no-http") != std::string::npos &&
              portscan_help.find("TCP only") != std::string::npos &&
              portscan_help.find("conflicts with --udp") != std::string::npos,
          "portscan help documents --tls/--http sync, TCP-only rules, and UDP conflicts");

    const auto trace = cli::parse({"--traceroute", "192.0.2.1", "--protocol=udp", "--max-hops=255",
                                  "--probes=10", "--parallel-hops=32", "--destination-port=65535",
                                  "--timeout=60000", "--no-rdns", "--no-asn", "--no-mtu", "--paths",
                                  "--probe-interval=60000", "--gap-limit=255", "--rate=1000",
                                  "--dns-timeout=5000", "--unprivileged"});
    check(trace.unprivileged && trace.protocol == "udp" && trace.max_hops == 255 && trace.probes == 10 &&
              trace.parallel_hops == 32 && trace.destination_port == 65535 &&
              trace.timeout_ms == 60000 && trace.no_rdns && trace.no_asn && trace.no_mtu && trace.paths &&
              trace.probe_interval_ms == 60000 && trace.gap_limit == 255 &&
              trace.rate == 1000 && trace.dns_timeout_ms == 5000,
          "traceroute options");
    const auto trace_defaults = cli::parse({"--traceroute", "192.0.2.1"});
    check(trace_defaults.probes == 3 && trace_defaults.parallel_hops == 16 &&
              trace_defaults.probe_interval_ms == 1000 && trace_defaults.gap_limit == 5 &&
              trace_defaults.rate == 0 && trace_defaults.dns_timeout_ms == 2000 &&
              trace_defaults.destination_port == 33434 && !trace_defaults.unprivileged,
          "traceroute defaults");
    check(cli::parse({"--traceroute", "192.0.2.1", "--protocol", "tcp"}).destination_port == 80 &&
              cli::parse({"--traceroute", "192.0.2.1", "--protocol", "tcp",
                          "--destination-port", "33434"}).destination_port == 33434 &&
              cli::parse({"--traceroute", "192.0.2.1", "--protocol", "udp"}).destination_port == 33434,
          "traceroute protocol default port");
    check(cli::parse({"--traceroute", "192.0.2.1", "--probe-interval=0"}).probe_interval_ms == 0,
          "traceroute accepts --probe-interval=0");
    check(cli::parse({"--traceroute", "192.0.2.1", "--filtermap"}).filter_map && !trace_defaults.filter_map, "filter map flag");
    rejects({"--traceroute", "192.0.2.1", "--filtermap", "--paths"}, "filter map with paths");
    const auto monitor = cli::parse({"--traceroute", "192.0.2.1", "--continuous", "--cycles=5", "--compare", "a.json"});
    check(monitor.continuous && monitor.cycles == 5 && monitor.compare == "a.json" && !trace_defaults.continuous &&
              trace_defaults.cycles == 0 && trace_defaults.compare.empty(), "continuous mode and comparison flags");
    check(cli::help("traceroute").find("--cycles") != std::string::npos, "traceroute help documents --cycles");
    rejects({"--traceroute", "192.0.2.1", "--cycles=5"}, "cycles without continuous mode");
    rejects({"--traceroute", "192.0.2.1", "--continuous", "--cycles=0"}, "zero cycles");
    rejects({"--traceroute", "192.0.2.1", "--continuous", "--probe-interval=99"}, "continuous mode without a pause");
    rejects({"--traceroute", "192.0.2.1", "--filtermap", "--continuous"}, "filter map with continuous mode");
    rejects({"--traceroute", "192.0.2.1", "--filtermap", "--compare=a.json"}, "filter map with a comparison");
    rejects({"--traceroute", "192.0.2.1", "--compare="}, "comparison without a file");
    check(cli::help().find('\033') == std::string::npos &&
              cli::modules().find('\033') == std::string::npos, "plain help and catalog");
    check(cli::help("portscan").find("--retries") != std::string::npos &&
              cli::help("subdomain").find("--wordlist") != std::string::npos &&
              cli::help("traceroute").find("--max-hops") != std::string::npos, "scoped help options");

    // Help/parser parity: every option a module accepts is listed in that module's help,
    // and every global option is listed in every module's help. A new flag without help
    // text (or help text for a flag the parser rejects) fails here.
    struct ModuleOption { const char* module; const char* flag; const char* value; };
    const std::vector<ModuleOption> module_options = {
        {"portscan", "--ports", "80"}, {"portscan", "--top-ports", "100"},
        {"portscan", "--exclude", "81"}, {"portscan", "--udp", nullptr},
        {"portscan", "--connect", nullptr}, {"portscan", "--ipv4", nullptr},
        {"portscan", "--ipv6", nullptr}, {"portscan", "--timing", "3"},
        {"portscan", "--threads", "2"}, {"portscan", "--timeout", "10"},
        {"portscan", "--retries", "0"}, {"portscan", "--banner-timeout", "10"},
        {"portscan", "--rate", "10"}, {"portscan", "--tls", nullptr},
        {"portscan", "--no-tls", nullptr}, {"portscan", "--http", nullptr},
        {"portscan", "--no-http", nullptr},
        {"subdomain", "--mode", "deep"}, {"subdomain", "--wordlist", "a"},
        {"subdomain", "--bruteforce", nullptr}, {"subdomain", "--passive-only", nullptr},
        {"subdomain", "--threads", "2"}, {"subdomain", "--dns-concurrency", "16"},
        {"subdomain", "--dns-retries", "0"}, {"subdomain", "--dns-timeout", "100"},
        {"subdomain", "--permutations", nullptr}, {"subdomain", "--no-permutations", nullptr},
        {"subdomain", "--deep-passive", nullptr}, {"subdomain", "--no-deep-passive", nullptr},
        {"subdomain", "--http", nullptr}, {"subdomain", "--no-http", nullptr},
        {"subdomain", "--cname", nullptr}, {"subdomain", "--no-cname", nullptr},
        {"subdomain", "--tech", nullptr}, {"subdomain", "--no-tech", nullptr},
        {"subdomain", "--js", nullptr}, {"subdomain", "--no-js", nullptr},
        {"subdomain", "--js-workers", "1"}, {"subdomain", "--js-budget", "1"},
        {"subdomain", "--service-hints", nullptr}, {"subdomain", "--no-service-hints", nullptr},
        {"subdomain", "--no-enrich", nullptr}, {"subdomain", "--full-addresses", nullptr},
        {"traceroute", "--protocol", "udp"}, {"traceroute", "--max-hops", "2"},
        {"traceroute", "--probes", "2"}, {"traceroute", "--parallel-hops", "2"},
        {"traceroute", "--timeout", "10"}, {"traceroute", "--destination-port", "80"},
        {"traceroute", "--no-rdns", nullptr}, {"traceroute", "--no-asn", nullptr},
        {"traceroute", "--no-mtu", nullptr},
        {"traceroute", "--paths", nullptr}, {"traceroute", "--filtermap", nullptr},
        {"traceroute", "--unprivileged", nullptr},
        {"traceroute", "--continuous", nullptr}, {"traceroute", "--compare", "a.json"},
        {"traceroute", "--ipv4", nullptr}, {"traceroute", "--ipv6", nullptr},
        {"traceroute", "--probe-interval", "0"}, {"traceroute", "--gap-limit", "1"},
        {"traceroute", "--rate", "10"}, {"traceroute", "--dns-timeout", "100"},
        {"dns", "--timeout", "10"}, {"whois", "--timeout", "10"},
    };
    for (const auto& item : module_options) {
        std::vector<std::string> args {std::string("--") + item.module, "example.test", item.flag};
        if (item.value) args.push_back(item.value);
        if (std::string(item.flag) == "--exclude") args.insert(args.end(), {"--ports", "80,81"});
        bool accepted = true;
        try { (void)cli::parse(args); } catch (const cli::Error&) { accepted = false; }
        check(accepted, std::string("parser accepts ") + item.flag + " for " + item.module);
        check(cli::help(item.module).find(item.flag) != std::string::npos,
              std::string("help ") + item.module + " lists " + item.flag);
    }
    for (const char* module : {"portscan", "subdomain", "dns", "whois", "ip-intel", "site",
                               "traceroute", "os-detect", "netscan", "recon"}) {
        for (const char* flag : {"--help", "--version", "--list-modules", "--doctor", "--quiet",
                                 "--color", "--no-color", "--output", "--format", "--json",
                                 "--log-file", "--no-log"}) {
            check(cli::help(module).find(flag) != std::string::npos,
                  std::string("help ") + module + " lists global " + flag);
        }
    }
    check(cli::help("portscan").find("-T0..5") != std::string::npos &&
              cli::help("portscan").find("-p, --ports") != std::string::npos,
          "portscan help lists short -T and -p forms");
    check(cli::help().find("NO_COLOR") != std::string::npos &&
              cli::help("subdomain").find("SHODAN_API_KEY") != std::string::npos,
          "help documents environment variables");
}

void invalid_cases() {
    rejects({"--osint", "username"}, "removed OSINT module is rejected");
    rejects({"--help", "osint"}, "removed OSINT help is rejected");
    for (const auto& name : {"permutations", "deep-passive", "http", "js", "cname", "tech", "service-hints"}) {
        rejects({"--subdomain", "x", "--" + std::string(name), "--no-" + std::string(name)},
                "opposite stage switches conflict " + std::string(name));
        rejects({"--subdomain", "x", "--no-" + std::string(name), "--" + std::string(name)},
                "opposite stage switches conflict in reverse order " + std::string(name));
        rejects({"--subdomain", "x", "--" + std::string(name) + "=true"}, "stage switches reject values");
        rejects({"--whois", "x", "--" + std::string(name)}, "stage switches reject unrelated module");
    }
    for (const auto& flag : {"--http", "--cname", "--tech", "--js", "--service-hints"}) {
        rejects({"--subdomain", "x", "--no-enrich", flag}, "explicit enrichment conflicts with no-enrich");
        rejects({"--subdomain", "x", flag, "--no-enrich"}, "no-enrich conflicts independent of order");
    }
    for (const auto& flag : {"--tech", "--js", "--service-hints"}) {
        rejects({"--subdomain", "x", "--no-http", flag}, "HTTP dependent stage conflicts with no-http");
        rejects({"--subdomain", "x", flag, "--no-http"}, "HTTP dependency conflict independent of order");
    }
    rejects({"--subdomain", "x", "--no-cname", "--service-hints"}, "service hints require CNAME");
    rejects({"--subdomain", "x", "--service-hints", "--no-cname"}, "CNAME dependency independent of order");
    for (const auto& flag : {"--permutations", "--js"}) {
        rejects({"--subdomain", "x", "--passive-only", flag}, "passive-only disables active generation");
        rejects({"--subdomain", "x", flag, "--passive-only"}, "passive-only conflict independent of order");
    }
    for (const auto& args : std::vector<std::vector<std::string>> {
            {"doctor", "target"}, {"--doctor=target"}, {"--doctor", "doctor"},
            {"doctor", "--doctor"}, {"--doctor", "--version"}, {"doctor", "--list-modules"},
            {"--doctor", "--dns", "example.com"}, {"doctor", "--ports", "80"},
            {"doctor", "--quiet"}, {"doctor", "--log-file", "diagnostic.log"},
            {"doctor", "--output", "report.json"}, {"doctor", "--json", "report.json"},
            {"doctor", "--output", "-", "--format", "txt"},
            {"doctor", "--output", "-", "--format", "csv"}, {"doctor", "--format", "json"},
            {"--doctor", "--doctor"}, {"--doctor", "--no-log", "--log-file", "x"}})
        rejects(args, "doctor conflicting or unsupported option");
    const std::vector<std::vector<std::string>> invalid = {
        {"--dns"}, {"--dns", ""}, {"--dns", " "}, {"--dns="}, {"--dns", "x\ny"},
        {"--dns", "x", "unexpected"}, {"x"}, {"portscan", "x"}, {"--unknown", "x"},
        {"--portscan", "x", "--prot", "80"}, {"--portscan", "x", "-Z"},
        {"--dns", "x", "--whois", "x"}, {"--dns", "x", "--dns", "x"},
        {"--dns", "x", "--output"}, {"--dns", "x", "--output="},
        {"--dns", "x", "--output", "--help"}, {"--dns", "x", "--format", "json"},
        {"--dns", "x", "-o", "a.json", "--format", "xml"},
        {"--dns", "x", "--json", "a", "--format", "csv"},
        {"--dns", "x", "-o", "a", "--output", "b"},
        {"--dns", "x", "--no-log", "--log-file", "a"},
        {"--dns", "x", "--color", "red"}, {"--dns", "x", "--color=never", "--no-color"},
        {"--dns", "x", "--quiet", "-q"}, {"--dns", "x", "--quiet=true"},
        {"--dns", "x", "--no-color=1"}, {"--help", "absent"}, {"--help=absent"},
        {"--help", "--version"}, {"--help", "-h"}, {"--version", "--dns", "x"},
        {"--list-modules", "--portscan"}, {"--portscan", "x", "--ipv4", "--ipv6"},
        {"--portscan", "x", "--udp", "--connect"}, {"--portscan", "x", "0U", "--connect"},
        {"--portscan", "x", "0U", "--udp"}, {"--portscan", "x", "--udp", "0U"},
        {"--portscan", "x", "0-1u", "--udp"}, {"--portscan", "x", "53U", "--udp"},
        {"--portscan", "x", "--udp", "--retries=1"},
        {"--portscan", "x", "0U", "--retries=0"},
        {"--portscan", "x", "--udp", "--tls"}, {"--portscan", "x", "--udp", "--http"},
        {"--portscan", "x", "0U", "--tls"}, {"--portscan", "x", "0U", "--http"},
        {"--portscan", "x", "--tls", "--no-tls"}, {"--portscan", "x", "--no-tls", "--tls"},
        {"--portscan", "x", "--tls", "--tls"}, {"--portscan", "x", "--tls=true"},
        {"--portscan", "x", "--http", "--no-http"}, {"--portscan", "x", "--no-http", "--http"},
        {"--subdomain", "x", "--tls"}, {"--dns", "x", "--tls"},
        {"--portscan", "x", "-o="}, {"--portscan", "x", "-p80=90"},
        {"--portscan", "x", "-T4=5"}, {"--portscan", "x", "-q=1"}, {"--portscan", "x", "-V=1"},
        {"--portscan", "x", "-p80", "--top-ports=100"},
        {"--portscan", "x", "80", "-p80"}, {"--portscan", "x", "80", "81"},
        {"--portscan", "x", "-p80", "--exclude=80"},
        {"--portscan", "x", "-p80,81", "--exclude=79-82"},
        {"--portscan", "x", "--top-ports", "500"},
        {"--portscan", "x", "--timing=3", "-T4"},
        {"--subdomain", "x", "--mode="}, {"--subdomain", "x", "--mode", "other"},
        {"--subdomain", "x", "--dns-concurrency=15"}, {"--subdomain", "x", "--dns-concurrency=2001"},
        {"--subdomain", "x", "--dns-concurrency=32", "--dns-concurrency=64"},
        {"--subdomain", "x", "--dns-retries=-1"}, {"--subdomain", "x", "--dns-retries=3"},
        {"--subdomain", "x", "--dns-retries=0", "--dns-retries=1"},
        {"--subdomain", "x", "--dns-timeout=99"}, {"--subdomain", "x", "--dns-timeout=5001"},
        {"--dns", "x", "--dns-timeout=1000"},
        {"--dns", "x", "--dns-concurrency=64"}, {"--portscan", "x", "--dns-retries=1"},
        {"--subdomain", "x", "--js-workers=0"}, {"--subdomain", "x", "--js-workers=9"},
        {"--subdomain", "x", "--js-budget=0"}, {"--subdomain", "x", "--js-budget=301"},
        {"--subdomain", "x", "--js-workers=2", "--js-workers=4"},
        {"--dns", "x", "--js-budget=10"}, {"--portscan", "x", "--js-workers=2"},
        {"--subdomain", "x", "--passive-only", "--bruteforce"},
        {"--subdomain", "x", "--bruteforce", "--passive-only"},
        {"--subdomain", "x", "--passive-only", "--wordlist", "a"},
        {"--subdomain", "x", "--wordlist", "a", "--passive-only"},
        {"--subdomain", "x", "--bruteforce=true"},
        {"--subdomain", "x", "--passive-only=false"},
        {"--subdomain", "x", "--bruteforce", "--bruteforce"},
        {"--subdomain", "x", "--passive-only", "--passive-only"},
        {"--subdomain", "x", "--wordlist"}, {"--traceroute", "x", "--protocol=all"},
        {"--traceroute", "x", "--protocol=ICMP"},
        {"--portscan", "x", "--", "--help"}
    };
    int number = 0;
    for (const auto& args : invalid) rejects(args, "invalid case " + std::to_string(++number));

    rejects({"--portscan", "x", "--exclude=1-65535"}, "default preset entirely excluded");
    rejects({"--portscan", "x", "--top-ports=100", "--exclude=1-65535"},
            "explicit preset entirely excluded");
    rejects({"--portscan", "x", "0-1U", "--exclude=1-65535"},
            "legacy UDP preset entirely excluded");
    std::string top100_excluded;
    for (const int port : port_presets::TOP100) {
        if (!top100_excluded.empty()) top100_excluded += ',';
        top100_excluded += std::to_string(port);
    }
    rejects({"--portscan", "x", "--top-ports=100", "--exclude=" + top100_excluded},
            "all ports in selected smaller preset excluded");
    check(cli::parse({"--portscan", "x", "--top-ports=1000", "--exclude=" + top100_excluded}).top_ports == 1000,
          "same exclusions leave ports in larger preset");
    check(cli::parse({"--portscan", "x", "--top-ports=100", "--exclude=80,443"}).top_ports == 100,
          "partial preset exclusions are accepted");

    for (const auto& bad : std::vector<std::string> {
            "", "0", "65536", "-1", "+80", "80x", "80.0", "80,", ",80", "80,,81",
            "80-", "-80", "82-80", "80-81-82", "0-80", "80, 81", "999999999999999999999"}) {
        rejects({"--portscan", "x", "--ports=" + bad}, "invalid ports: " + bad);
        rejects({"--portscan", "x", "--exclude=" + bad}, "invalid excludes: " + bad);
    }
    for (const auto& item : std::vector<std::pair<std::string, std::string>> {
            {"--timing", "6"}, {"--timing", "-1"}, {"--timing", "3x"}, {"-T", "44"},
            {"--threads", "0"}, {"--threads", "513"}, {"--threads", "999999999999999999"},
            {"--timeout", "0"}, {"--timeout", "60001"}, {"--retries", "11"},
            {"--retries", "-1"}, {"--banner-timeout", "0"}, {"--banner-timeout", "60001"},
            {"--rate", "0"}, {"--rate", "100001"}, {"--rate", "-5"}, {"--rate", "1.5"},
            {"--rate", "999999999999999999"}}) {
        rejects({"--portscan", "x", item.first + "=" + item.second}, "port range " + item.first);
    }
    for (const auto& item : std::vector<std::pair<std::string, std::string>> {
            {"--max-hops", "0"}, {"--max-hops", "256"}, {"--probes", "0"}, {"--probes", "11"},
            {"--parallel-hops", "0"}, {"--parallel-hops", "33"},
            {"--destination-port", "0"}, {"--destination-port", "65536"},
            {"--probe-interval", "-1"}, {"--probe-interval", "60001"},
            {"--gap-limit", "0"}, {"--gap-limit", "256"},
            {"--rate", "0"}, {"--rate", "1001"},
            {"--dns-timeout", "99"}, {"--dns-timeout", "5001"}}) {
        rejects({"--traceroute", "x", item.first + "=" + item.second}, "trace range " + item.first);
    }
    rejects({"--subdomain", "x", "--rate", "10"}, "--rate scope subdomain");
    rejects({"--portscan", "x", "--dns-timeout", "100"}, "--dns-timeout scope portscan");
    check(cli::parse({"--portscan", "x", "--rate", "100000"}).rate == 100000,
          "portscan --rate 100000 still accepted");
    // The traceroute range is named even when --rate comes before the module.
    for (const std::vector<std::string>& args : {std::vector<std::string>{"--traceroute", "x", "--rate", "200000"},
                                                 std::vector<std::string>{"--rate", "5000", "--traceroute", "x"}}) {
        try {
            (void)cli::parse(args);
            check(false, "traceroute --rate above 1000 rejected");
        } catch (const cli::Error& error) {
            check(std::string(error.what()).find("1 to 1000") != std::string::npos,
                  "traceroute --rate error names 1..1000");
        }
    }
    const std::vector<std::pair<std::string, std::string>> port_flags = {
        {"--ports", "80"}, {"--top-ports", "100"}, {"--exclude", "80"}, {"--timing", "3"},
        {"--retries", "0"}, {"--banner-timeout", "10"}, {"--udp", ""}, {"--connect", ""},
        {"--ipv4", ""}, {"--ipv6", ""}, {"--no-tls", ""}, {"--no-http", ""}, {"--rate", "10"}
    };
    check(cli::parse({"--traceroute", "::1", "--ipv6"}).family == cli::Family::IPv6, "traceroute IPv6 switch");
    rejects({"--traceroute", "x", "--ipv4", "--ipv6"}, "traceroute family flags are exclusive");
    for (const char* module : {"--subdomain", "--dns", "--whois", "--ip-intel", "--site", "--os-detect",
                               "--netscan", "--recon"}) {
        for (const char* flag : {"--ipv4", "--ipv6"})
            rejects({module, "x", flag}, std::string("family flag scope ") + module + " " + flag);
    }
    for (const auto& item : port_flags) {
        std::vector<std::string> args {"--dns", "x", item.first};
        if (!item.second.empty()) args.push_back(item.second);
        rejects(args, "port flag scope " + item.first);
    }
    for (const auto& item : std::vector<std::pair<std::string, std::string>> {
            {"--threads", "2"}, {"--mode", "deep"}, {"--wordlist", "a"},
            {"--bruteforce", ""}, {"--passive-only", ""},
            {"--no-permutations", ""}, {"--no-enrich", ""}, {"--no-deep-passive", ""},
            {"--protocol", "tcp"}, {"--max-hops", "2"}, {"--probes", "2"},
            {"--parallel-hops", "2"}, {"--destination-port", "80"},
            {"--no-rdns", ""}, {"--no-asn", ""}, {"--no-mtu", ""}, {"--paths", ""}, {"--filtermap", ""},
            {"--continuous", ""}, {"--compare", "a.json"}, {"--unprivileged", ""},
            {"--probe-interval", "10"}, {"--gap-limit", "2"}}) {
        std::vector<std::string> args {"--whois", "x", item.first};
        if (!item.second.empty()) args.push_back(item.second);
        rejects(args, "module scope " + item.first);
    }
    try {
        cli::help("absent");
        check(false, "invalid help module");
    } catch (const cli::Error&) {
        check(true, "invalid help module");
    }
}

void raw_socket_policy() {
    auto raw = [](std::vector<std::string> args, bool ipv6_target = false) {
        return cli::needs_raw_socket(cli::parse(args), ipv6_target);
    };
    check(raw({"--traceroute", "192.0.2.1"}), "raw socket: traceroute");
    check(raw({"--recon", "example.test"}), "raw socket: recon");
    check(raw({"--portscan", "192.0.2.1"}), "raw socket: portscan default");
    check(!raw({"--portscan", "192.0.2.1", "--udp"}), "raw socket: portscan udp");
    check(!raw({"--portscan", "192.0.2.1", "--connect"}), "raw socket: portscan connect");
    check(!raw({"--portscan", "192.0.2.1", "--ipv6"}), "raw socket: portscan --ipv6");
    check(!raw({"--portscan", "2001:db8::1"}, true), "raw socket: portscan IPv6 target");
    check(!raw({"--dns", "example.test"}), "raw socket: dns");
    check(!raw({"--whois", "example.test"}), "raw socket: whois");
    check(!raw({"--subdomain", "example.test"}), "raw socket: subdomain");
    check(!raw({"--ip-intel", "192.0.2.1"}), "raw socket: ip-intel");
}
} // namespace

int main() {
    try {
        valid_cases();
        invalid_cases();
        raw_socket_policy();
    } catch (const std::exception& error) {
        std::cerr << "Unexpected exception: " << error.what() << '\n';
        return 1;
    }
    std::cout << checks << " CLI checks, " << failures << " failures\n";
    return failures == 0 ? 0 : 1;
}

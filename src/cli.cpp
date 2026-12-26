#include "../include/cli.hpp"
#include "../include/port_presets.hpp"

#include <algorithm>
#include <cctype>
#include <initializer_list>
#include <sstream>
#include <utility>

namespace cli {
namespace {

const std::vector<std::pair<std::string, std::string>>& catalog() {
    static const std::vector<std::pair<std::string, std::string>> entries = {
        {"portscan", "Discover TCP or UDP ports and identify services"},
        {"subdomain", "Discover subdomains from passive sources and DNS"},
        {"dns", "Inspect DNS records for a domain"},
        {"whois", "Query domain or IP registration data"},
        {"ip-intel", "Collect IP, network and service information"},
        {"site", "Resolve a website URL and collect IP information"},
        {"traceroute", "Measure the route to a host"},
        {"os-detect", "Estimate an operating system from network signals"},
        {"netscan", "Discover hosts on an IPv4 /24 network"},
        {"recon", "Run the combined IP reconnaissance workflow"}
    };
    return entries;
}

bool is_module(const std::string& value) {
    const auto& entries = catalog();
    return std::any_of(entries.begin(), entries.end(), [&](const auto& entry) {
        return entry.first == value;
    });
}

void require_text(const std::string& value, const std::string& name) {
    if (value.empty() || std::all_of(value.begin(), value.end(), [](unsigned char c) {
            return std::isspace(c) != 0;
        })) {
        throw Error(name + " must not be empty");
    }
    if (std::any_of(value.begin(), value.end(), [](unsigned char c) {
            return std::iscntrl(c) != 0;
        })) {
        throw Error(name + " contains a control character");
    }
}

int integer(const std::string& value, int low, int high, const std::string& flag) {
    if (value.empty()) throw Error(flag + " requires an integer");
    int result = 0;
    for (char ch : value) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c < '0' || c > '9') {
            throw Error(flag + " requires an integer from " + std::to_string(low) +
                        " to " + std::to_string(high));
        }
        const int digit = c - '0';
        if (result > (high - digit) / 10 || digit > high) {
            throw Error(flag + " must be from " + std::to_string(low) +
                        " to " + std::to_string(high));
        }
        result = result * 10 + digit;
    }
    if (result < low || result > high) {
        throw Error(flag + " must be from " + std::to_string(low) +
                    " to " + std::to_string(high));
    }
    return result;
}

std::set<int> port_set(const std::string& specification, const std::string& flag) {
    if (specification.empty()) throw Error(flag + " requires a port list");
    std::set<int> result;
    std::size_t start = 0;
    while (start < specification.size()) {
        const auto comma = specification.find(',', start);
        const auto token = specification.substr(start, comma == std::string::npos
                                                          ? comma : comma - start);
        const auto dash = token.find('-');
        int first, last;
        if (dash == std::string::npos) {
            first = last = integer(token, 1, 65535, flag);
        } else {
            first = integer(token.substr(0, dash), 1, 65535, flag);
            last = integer(token.substr(dash + 1), 1, 65535, flag);
            if (first > last) throw Error(flag + " has a descending port range: " + token);
        }
        for (int port = first; port <= last; ++port) result.insert(port);
        if (comma == std::string::npos) break;
        start = comma + 1;
        if (start == specification.size()) throw Error(flag + " has an empty port entry");
    }
    return result;
}

} // namespace

Options parse(const std::vector<std::string>& args) {
    Options options;
    if (args.empty()) {
        options.help = true;
        return options;
    }

    std::set<std::string> seen;
    std::vector<std::string> positional;
    // Retain the spelling for useful diagnostics when checking module scope.
    std::vector<std::pair<std::string, std::string>> scoped;
    bool delimiter = false;
    bool explicit_target = false;
    bool port_selection = false;
    // --rate limits depend on the module, which may be named after the flag.
    std::string rate_text;
    auto once = [&](const std::string& key, const std::string& spelling) {
        if (!seen.insert(key).second) throw Error("duplicate or conflicting option: " + spelling);
    };
    auto select_module = [&](const std::string& name) {
        if (!is_module(name)) throw Error("unknown module: " + name);
        once("module", "--" + name);
        options.module = name;
    };

    for (std::size_t index = 0; index < args.size(); ++index) {
        const std::string& argument = args[index];
        if (!delimiter && argument == "--") {
            delimiter = true;
            continue;
        }
        if (delimiter || argument.empty() || argument.front() != '-') {
            positional.push_back(argument);
            continue;
        }

        std::string flag = argument;
        bool attached = false;
        std::string inline_value;
        if (argument.size() > 2 && argument[0] == '-' && argument[1] == '-') {
            const auto equal = argument.find('=');
            if (equal != std::string::npos) {
                flag = argument.substr(0, equal);
                attached = true;
                inline_value = argument.substr(equal + 1);
            }
        } else if (argument.size() > 2 && argument[0] == '-' && argument[1] != '-') {
            if (argument[1] == 'T' || argument[1] == 'p' || argument[1] == 'o') {
                flag = argument.substr(0, 2);
                attached = true;
                inline_value = argument[2] == '=' ? argument.substr(3) : argument.substr(2);
            } else if (argument[2] == '=') {
                flag = argument.substr(0, 2);
                attached = true;
                inline_value = argument.substr(3);
            }
        }
        auto value = [&]() {
            if (attached) {
                require_text(inline_value, flag);
                return inline_value;
            }
            if (index + 1 >= args.size() || args[index + 1] == "--" ||
                (!args[index + 1].empty() && args[index + 1][0] == '-' && args[index + 1] != "-")) {
                throw Error(flag + " requires a value");
            }
            std::string result = args[++index];
            require_text(result, flag);
            return result;
        };
        auto switch_option = [&](bool& field, const std::string& key) {
            if (attached) throw Error(flag + " does not take a value");
            once(key, flag);
            field = true;
        };
        auto scope = [&](const std::string& names) { scoped.emplace_back(flag, names); };

        if (flag.size() > 2 && flag.substr(0, 2) == "--" && is_module(flag.substr(2))) {
            select_module(flag.substr(2));
            if (attached) {
                options.target = value();
                explicit_target = true;
            }
        } else if (flag == "--doctor") {
            switch_option(options.doctor, "doctor");
        } else if (flag == "--help" || flag == "-h") {
            once("help", flag);
            options.help = true;
            if (attached) {
                const auto subject = value();
                if (subject == "doctor") { once("doctor", "doctor"); options.doctor = true; }
                else select_module(subject);
            }
        } else if (flag == "--version" || flag == "-V") {
            switch_option(options.version, "version");
        } else if (flag == "--list-modules") {
            switch_option(options.list_modules, "list-modules");
        } else if (flag == "--quiet" || flag == "-q") {
            switch_option(options.quiet, "quiet");
        } else if (flag == "--no-log") {
            switch_option(options.no_log, "no-log");
        } else if (flag == "--log-file") {
            once("log-file", flag);
            options.log_file = value();
        } else if (flag == "--color") {
            once("color", flag);
            const auto color = value();
            if (color == "auto") options.color = Color::Auto;
            else if (color == "always") options.color = Color::Always;
            else if (color == "never") options.color = Color::Never;
            else throw Error("--color must be auto, always or never");
        } else if (flag == "--no-color") {
            if (attached) throw Error(flag + " does not take a value");
            once("color", flag);
            options.color = Color::Never;
        } else if (flag == "--output" || flag == "-o" || flag == "--json") {
            once("output", flag);
            options.output = value();
            if (flag == "--json") {
                once("format", flag);
                options.format = "json";
            }
        } else if (flag == "--format") {
            once("format", flag);
            options.format = value();
            if (options.format != "json" && options.format != "csv" && options.format != "txt") {
                throw Error("--format must be json, csv or txt");
            }
        } else if (flag == "--ipv4" || flag == "--ipv6") {
            if (attached) throw Error(flag + " does not take a value");
            once("family", flag);
            options.family = flag == "--ipv4" ? Family::IPv4 : Family::IPv6;
            scope("portscan traceroute");
        } else if (flag == "--ports" || flag == "-p") {
            once("port-selection", flag);
            const auto ports = port_set(value(), flag);
            options.ports.assign(ports.begin(), ports.end());
            options.top_ports = 0;
            port_selection = true;
            scope("portscan");
        } else if (flag == "--top-ports") {
            once("port-selection", flag);
            options.top_ports = integer(value(), 100, 1000, flag);
            if (options.top_ports != 100 && options.top_ports != 1000) {
                throw Error("--top-ports must be 100 or 1000");
            }
            port_selection = true;
            scope("portscan");
        } else if (flag == "--exclude") {
            once("exclude", flag);
            options.exclude_ports = port_set(value(), flag);
            scope("portscan");
        } else if (flag == "--timing" || flag == "-T") {
            once("timing", flag);
            options.timing = integer(value(), 0, 5, flag);
            scope("portscan");
        } else if (flag == "--threads") {
            once("threads", flag);
            options.threads = integer(value(), 1, 512, flag);
            scope("portscan subdomain");
        } else if (flag == "--timeout") {
            once("timeout", flag);
            options.timeout_ms = integer(value(), 1, 60000, flag);
            scope("portscan traceroute dns whois");
        } else if (flag == "--banner-timeout") {
            once("banner-timeout", flag);
            options.banner_timeout_ms = integer(value(), 1, 60000, flag);
            scope("portscan");
        } else if (flag == "--rate") {
            once("rate", flag);
            rate_text = value();
            scope("portscan traceroute");
        } else if (flag == "--retries") {
            once("retries", flag);
            options.retries = integer(value(), 0, 10, flag);
            scope("portscan");
        } else if (flag == "--udp") {
            switch_option(options.udp, "udp");
            scope("portscan");
        } else if (flag == "--connect") {
            switch_option(options.connect, "connect");
            scope("portscan");
        } else if (flag == "--tls") {
            switch_option(options.tls, "tls");
            scope("portscan");
        } else if (flag == "--no-tls") {
            switch_option(options.no_tls, "tls");
            scope("portscan");
        } else if (flag == "--no-http") {
            switch_option(options.no_http, "http");
            scope("portscan subdomain");
        } else if (flag == "--http") {
            switch_option(options.http, "http");
            scope("portscan subdomain");
        } else if (flag == "--mode") {
            once("mode", flag);
            const auto mode = value();
            if (mode == "deep" || mode == "D" || mode == "d") options.deep = true;
            else if (mode == "fast" || mode == "F" || mode == "f") options.deep = false;
            else throw Error("--mode must be fast or deep (F or D)");
            scope("subdomain");
        } else if (flag == "--dns-concurrency") {
            once("dns-concurrency", flag);
            options.dns_concurrency = integer(value(), 16, 2000, flag);
            scope("subdomain");
        } else if (flag == "--dns-retries") {
            once("dns-retries", flag);
            options.dns_retries = integer(value(), 0, 2, flag);
            scope("subdomain");
        } else if (flag == "--dns-timeout") {
            once("dns-timeout", flag);
            options.dns_timeout_ms = integer(value(), 100, 5000, flag);
            scope("subdomain traceroute");
        } else if (flag == "--js-workers") {
            once("js-workers", flag);
            options.js_workers = integer(value(), 1, 8, flag);
            scope("subdomain");
        } else if (flag == "--js-budget") {
            once("js-budget", flag);
            options.js_budget_seconds = integer(value(), 1, 300, flag);
            scope("subdomain");
        } else if (flag == "--wordlist") {
            once("wordlist", flag);
            options.wordlist = value();
            scope("subdomain");
        } else if (flag == "--bruteforce") {
            switch_option(options.bruteforce, "bruteforce");
            scope("subdomain");
        } else if (flag == "--passive-only") {
            switch_option(options.passive_only, "passive-only");
            scope("subdomain");
        } else if (flag == "--full-addresses") {
            switch_option(options.full_addresses, "full-addresses");
            scope("subdomain");
        } else if (flag == "--permutations" || flag == "--no-permutations") {
            switch_option(flag == "--permutations" ? options.permutations : options.no_permutations, "permutations");
            scope("subdomain");
        } else if (flag == "--no-enrich") {
            switch_option(options.no_enrich, "no-enrich");
            scope("subdomain");
        } else if (flag == "--deep-passive" || flag == "--no-deep-passive") {
            switch_option(flag == "--deep-passive" ? options.deep_passive : options.no_deep_passive, "deep-passive");
            scope("subdomain");
        } else if (flag == "--js" || flag == "--no-js") {
            switch_option(flag == "--js" ? options.js : options.no_js, "js");
            scope("subdomain");
        } else if (flag == "--cname" || flag == "--no-cname") {
            switch_option(flag == "--cname" ? options.cname : options.no_cname, "cname");
            scope("subdomain");
        } else if (flag == "--tech" || flag == "--no-tech") {
            switch_option(flag == "--tech" ? options.tech : options.no_tech, "tech");
            scope("subdomain");
        } else if (flag == "--service-hints" || flag == "--no-service-hints") {
            switch_option(flag == "--service-hints" ? options.service_hints : options.no_service_hints, "service-hints");
            scope("subdomain");
        } else if (flag == "--protocol") {
            once("protocol", flag);
            options.protocol = value();
            if (options.protocol != "icmp" && options.protocol != "udp" && options.protocol != "tcp") {
                throw Error("--protocol must be icmp, udp or tcp");
            }
            scope("traceroute");
        } else if (flag == "--max-hops") {
            once("max-hops", flag);
            options.max_hops = integer(value(), 1, 255, flag);
            scope("traceroute");
        } else if (flag == "--probes") {
            once("probes", flag);
            options.probes = integer(value(), 1, 10, flag);
            scope("traceroute");
        } else if (flag == "--parallel-hops") {
            once("parallel-hops", flag);
            options.parallel_hops = integer(value(), 1, 32, flag);
            scope("traceroute");
        } else if (flag == "--probe-interval") {
            once("probe-interval", flag);
            options.probe_interval_ms = integer(value(), 0, 60000, flag);
            scope("traceroute");
        } else if (flag == "--gap-limit") {
            once("gap-limit", flag);
            options.gap_limit = integer(value(), 1, 255, flag);
            scope("traceroute");
        } else if (flag == "--destination-port") {
            once("destination-port", flag);
            options.destination_port = integer(value(), 1, 65535, flag);
            scope("traceroute");
        } else if (flag == "--no-rdns") {
            switch_option(options.no_rdns, "no-rdns");
            scope("traceroute");
        } else if (flag == "--no-asn") {
            switch_option(options.no_asn, "no-asn");
            scope("traceroute");
        } else if (flag == "--continuous") {
            switch_option(options.continuous, "continuous");
            scope("traceroute");
        } else if (flag == "--cycles") {
            once("cycles", flag);
            options.cycles = integer(value(), 1, 1000000000, flag);
            scope("traceroute");
        } else if (flag == "--compare") {
            once("compare", flag);
            options.compare = value();
            if (options.compare.empty()) throw Error("--compare needs a file name");
            scope("traceroute");
        } else if (flag == "--filtermap") {
            switch_option(options.filter_map, "filtermap");
            scope("traceroute");
        } else if (flag == "--paths") {
            switch_option(options.paths, "paths");
            scope("traceroute");
        } else if (flag == "--unprivileged") {
            switch_option(options.unprivileged, "unprivileged");
            scope("traceroute");
        } else if (flag == "--no-mtu") {
            switch_option(options.no_mtu, "no-mtu");
            scope("traceroute");
        } else {
            throw Error("unknown option: " + argument);
        }
    }

    if (options.module.empty() && !positional.empty() && positional.front() == "doctor") {
        once("doctor", "doctor");
        options.doctor = true;
        positional.erase(positional.begin());
    }
    if (options.doctor) {
        if (!options.module.empty() || !options.target.empty() || !positional.empty())
            throw Error("doctor does not accept a target or a scan module");
        if (options.version || options.list_modules || !scoped.empty())
            throw Error("doctor cannot be combined with other actions or scan options");
        if (options.quiet || !options.log_file.empty())
            throw Error("doctor does not accept --quiet or --log-file");
        if ((!options.output.empty() && options.output != "-") ||
            (!options.format.empty() && options.format != "json"))
            throw Error("doctor supports stdout text or JSON only; use --json -");
        if (!options.format.empty() && options.output.empty()) throw Error("--format requires --output");
        return options;
    }
    if (options.help && options.module.empty() && !positional.empty()) {
        select_module(positional.front());
        positional.erase(positional.begin());
    }
    if (!explicit_target && !positional.empty()) {
        options.target = positional.front();
        require_text(options.target, "target");
        positional.erase(positional.begin());
    }
    if (!options.target.empty()) require_text(options.target, "target");
    else if (explicit_target || (!options.help && !options.version && !options.list_modules)) {
        throw Error("a target is required; see --help");
    }

    if (!positional.empty() && options.module == "portscan") {
        if (port_selection) throw Error("positional ports conflict with --ports or --top-ports");
        auto legacy = positional.front();
        positional.erase(positional.begin());
        if (!legacy.empty() && (legacy.back() == 'U' || legacy.back() == 'u')) {
            once("udp", legacy);
            options.udp = true;
            legacy.pop_back();
        }
        if (legacy == "0") options.top_ports = 1000;
        else if (legacy == "0-1") options.top_ports = 100;
        else {
            const auto ports = port_set(legacy, "ports");
            options.ports.assign(ports.begin(), ports.end());
            options.top_ports = 0;
        }
    }
    if (!positional.empty()) throw Error("unexpected argument: " + positional.front());

    const int actions = static_cast<int>(options.help) + static_cast<int>(options.version) +
                        static_cast<int>(options.list_modules);
    if (actions > 1) throw Error("choose one of --help, --version or --list-modules");
    if ((options.version || options.list_modules) &&
        (!options.module.empty() || !options.target.empty() || !scoped.empty())) {
        throw Error("--version and --list-modules cannot be combined with a scan");
    }
    if (options.module.empty() && !options.help && !options.version && !options.list_modules) {
        throw Error("a module is required; see --list-modules");
    }
    if (options.no_log && !options.log_file.empty()) throw Error("--no-log conflicts with --log-file");
    if (!options.format.empty() && options.output.empty()) throw Error("--format requires --output");
    if (options.udp && options.connect) throw Error("--udp conflicts with --connect");
    if (options.udp && seen.count("retries")) throw Error("--retries is only available for TCP scans");
    if (options.udp && (options.tls || options.http))
        throw Error("--tls and --http are only available for TCP scans");
    if (options.passive_only && (!options.wordlist.empty() || options.bruteforce))
        throw Error("--passive-only conflicts with --wordlist and --bruteforce");
    if (options.passive_only && (options.js || options.permutations))
        throw Error("--passive-only conflicts with --js and --permutations");
    if (options.no_enrich && (options.http || options.cname || options.tech || options.js || options.service_hints))
        throw Error("--no-enrich conflicts with explicitly enabled enrichment stages");
    if (options.no_http && (options.tech || options.js || options.service_hints))
        throw Error("--tech, --js and --service-hints require HTTP; remove --no-http");
    if (options.no_cname && options.service_hints)
        throw Error("--service-hints requires CNAME lookup; remove --no-cname");
    for (const auto& item : scoped) {
        std::istringstream names(item.second);
        std::string name;
        bool allowed = false;
        while (names >> name) allowed = allowed || options.module == name;
        if (!allowed) throw Error(item.first + " is only available for " + item.second);
    }
    if (seen.count("rate"))
        options.rate = integer(rate_text, 1, options.module == "traceroute" ? 1000 : 100000, "--rate");
    if (options.filter_map && (options.paths || options.continuous || !options.compare.empty()))
        throw Error("--filtermap conflicts with --paths, --continuous and --compare");
    if (options.cycles != 0 && !options.continuous) throw Error("--cycles requires --continuous");
    if (options.continuous && options.probe_interval_ms < 100)
        throw Error("--continuous needs a --probe-interval of at least 100 ms");
    if (options.module == "traceroute") {
        if (!seen.count("dns-timeout")) options.dns_timeout_ms = 2000;
        if (options.protocol == "tcp" && !seen.count("destination-port")) options.destination_port = 80;
    }
    if (options.module == "subdomain" && options.deep) {
        const auto defaults = subdomain_profile::dns_defaults(true);
        if (!seen.count("dns-concurrency")) options.dns_concurrency = defaults.concurrency;
        if (!seen.count("dns-retries")) options.dns_retries = defaults.retries;
        if (!seen.count("dns-timeout")) options.dns_timeout_ms = defaults.timeout_ms;
    }
    if (options.module == "portscan" && !options.exclude_ports.empty()) {
        const auto& selected = options.top_ports == 0 ? options.ports :
                               options.top_ports == 100 ? port_presets::TOP100 : port_presets::TOP1000;
        if (std::all_of(selected.begin(), selected.end(), [&](int port) {
                return options.exclude_ports.count(port) != 0;
            })) {
            throw Error("--exclude removes every selected port");
        }
    }
    return options;
}

std::string modules() {
    std::ostringstream out;
    for (const auto& entry : catalog()) {
        out << "  --" << entry.first;
        out << std::string(15 - entry.first.size(), ' ') << entry.second << '\n';
    }
    return out.str();
}

std::string help(const std::string& module) {
    if (module == "doctor") {
        return "dark-nexus doctor | local environment\n\n"
               "Usage: dark-nexus doctor [--json -] [--no-color]\n"
               "       dark-nexus --doctor [--output - --format json]\n\n"
               "Inspect core network helper paths, DNS wordlists and\n"
               "effective CAP_NET_RAW metadata. No helpers are executed, no network\n"
               "requests are sent, and no system files are changed.\n\n"
               "Missing core helpers: exit 1 (affected workflows are listed).\n"
               "Optional helpers, wordlist or raw capabilities: warnings, exit 0.\n"
               "Invalid arguments: exit 2. Root capabilities are checked before\n"
               "scan privilege dropping; run doctor as your normal user.\n\n"
               "Only stdout text or JSON is supported; no target is accepted.\n";
    }
    if (!module.empty() && !is_module(module)) throw Error("unknown module: " + module);
    std::ostringstream out;
    out << "dark-nexus | network intelligence\n\n"
        << "Usage: dark-nexus --" << (module.empty() ? "<module>" : module)
        << " <target> [options]\n"
        << "       dark-nexus --help [module]\n\n";
    if (module.empty()) out << "       dark-nexus doctor [--json -]\n\n";
    if (module.empty()) out << "Modules\n" << modules() << '\n';
    else {
        for (const auto& entry : catalog()) {
            if (entry.first == module) out << entry.second << "\n\n";
        }
    }
    out << "Global options\n"
        << "  -h, --help [module]      Show help, or help for a module\n"
        << "  -V, --version            Show version\n"
        << "      --list-modules       List available modules\n"
        << "      --doctor             Inspect local dependencies without running scans\n"
        << "  -q, --quiet              Suppress scan output; keep errors and exports\n"
        << "      --color MODE         auto (default), always or never\n"
        << "      --no-color           Disable ANSI colors\n"
        << "  -o, --output PATH        Export to .json, .csv or .txt; '-' writes to stdout\n"
        << "      --format FORMAT      json, csv or txt; requires --output\n"
        << "      --json PATH          Export JSON (alias for --output + --format json)\n"
        << "      --log-file PATH      Enable logging to this file\n"
        << "      --no-log             Disable logging (default)\n";
    if (module == "portscan") {
        out << "\nPort scan options\n"
            << "  -p, --ports SPEC         Ports/ranges, e.g. 22,80,443,8000-8010\n"
            << "      --top-ports PRESET   100 = 46 common ports, 1000 = 268 ports (default);\n"
            << "                         the names are not port counts; conflicts with\n"
            << "                         --ports. For every port use --ports 1-65535\n"
            << "      --exclude SPEC       Skip listed ports/ranges\n"
            << "      --udp                Use UDP probes (0 retries; skips TCP enrichment)\n"
            << "      --connect            Use TCP connect probes; conflicts with --udp\n"
            << "      --ipv4 / --ipv6      Restrict the address family (mutually exclusive)\n"
            << "  -T0..5, --timing N       Timing profile (default: 3)\n"
            << "      --threads N          Worker count, 1..512 (default: timing profile)\n"
            << "      --timeout MS         Probe timeout, 1..60000 (default: timing profile)\n"
            << "      --retries N          TCP retry count, 0..10 (default: timing profile; TCP only)\n"
            << "      --banner-timeout MS  Banner timeout, 1..60000 (default: timing profile)\n"
            << "      --rate N             Max discovery probes per second, 1..100000\n"
            << "                         (default: timing profile, 10/s at -T0 to 10000/s at -T5)\n"
            << "      --tls / --no-tls     Enable/disable TLS enrichment (TCP only; default: on)\n"
            << "      --http / --no-http   Enable/disable HTTP enrichment (TCP only; default: on)\n"
            << "                         Sends active requests: /, /.git/HEAD, /admin, /.env,\n"
            << "                         /api/v1, /swagger-ui.html; --no-http disables them\n"
            << "\nLegacy: --portscan TARGET [PORTS]; 0=preset 1000, 0-1=preset 100; conflicts with\n"
            << "--ports and --top-ports. Suffix U/u=UDP; conflicts with --udp and --connect.\n"
            << "Example: dark-nexus --portscan 127.0.0.1 -p 22,80,443 -T3 --output ports.json\n";
    } else if (module == "dns" || module == "whois") {
        out << "\nLookup options\n"
            << "      --timeout MS         Per-helper deadline, 1..60000 (default: "
            << (module == "dns" ? "6000" : "10000") << ")\n";
        if (module == "dns")
            out << "                         Total DNS budget: 60 seconds; enrichment is bounded.\n"
                << "                         IP targets perform reverse PTR lookup.\n";
        out << "\nIncomplete lookups exit 1; requested reports retain partial data.\n";
    } else if (module == "subdomain") {
        out << "\nSubdomain options\n"
            << "      --mode MODE          fast (default) or deep; F/D or f/d are accepted\n"
            << "      --wordlist PATH      Explicit DNS wordlist (either profile)\n"
            << "      --bruteforce         Use the large discovered wordlist in fast mode too\n"
            << "      --passive-only       Skip wordlist, permutations and JavaScript discovery\n"
            << "      --threads N          Enrichment workers, 1..512 (default: 200)\n"
            << "      --dns-concurrency N  Candidate A/AAAA queries in flight, 16..2000\n"
            << "                         Defaults: 256 fast, 64 deep; adapts to DNS errors\n"
            << "      --dns-retries N      Retry temporary DNS failures; defaults: 1 fast, 2 deep\n"
            << "      --dns-timeout MS     Initial DNS query timeout; defaults: 500ms fast, 1500ms deep\n"
            << "                         Retries use longer timeouts, capped at 5000 ms\n"
            << "      --permutations / --no-permutations   Bounded name variants\n"
            << "      --deep-passive / --no-deep-passive   Additional passive sources\n"
            << "      --http / --no-http                   HTTP metadata checks\n"
            << "      --cname / --no-cname                 CNAME DNS annotations\n"
            << "      --tech / --no-tech                   Technology/WAF (requires HTTP)\n"
            << "      --js / --no-js                       Script discovery (requires HTTP)\n"
            << "      --js-workers N       Parallel JS page/script requests, 1..8 (default: 4)\n"
            << "      --js-budget SEC      Total JS discovery budget, 1..300 (default: 30)\n"
            << "      --service-hints / --no-service-hints Service inspection (HTTP + CNAME)\n"
            << "      --no-enrich          Disable HTTP, CNAME, tech, JS and service hints\n"
            << "      --full-addresses     Print every address; compact console shows +N otherwise\n"
            << "\nFast defaults to the compact built-in wordlist and HTTP checks. Deep\n"
            << "requires the installed large wordlist and enables all stages above.\n"
            << "--wordlist PATH overrides automatic selection; --passive-only skips\n"
            << "wordlists, permutations and JS discovery. Optional stages can also be\n"
            << "enabled in fast mode. Wildcard protection always remains enabled.\n"
            << "\nEnvironment (optional passive sources, used only when set):\n"
            << "  VT_API_KEY, SHODAN_API_KEY, ST_API_KEY, CENSYS_API_ID + CENSYS_API_SECRET\n"
            << "\nExample: dark-nexus --subdomain example.com --mode deep --output names.json\n";
    } else if (module == "traceroute") {
        out << "\nTraceroute options\n"
            << "      --protocol MODE      icmp (default), udp or tcp\n"
            << "      --ipv4 / --ipv6      Force the address family (mutually exclusive);\n"
            << "                         a name uses IPv4 if it has an A record, else IPv6\n"
            << "      --max-hops N         Hop limit, 1..255 (default: 40)\n"
            << "      --probes N           Probes per hop, 1..10 (default: 3)\n"
            << "      --parallel-hops N    Hops probed at the same time, 1..32 (default: 16)\n"
            << "      --probe-interval MS  Pause between probes to one hop, 0..60000 (default: 1000)\n"
            << "      --rate N             Max probes per second, 1..1000 (default: 25)\n"
            << "      --gap-limit N        Stop after N silent hops in a row, 1..255 (default: 5)\n"
            << "      --timeout MS         Probe timeout, 1..60000 (default: 2000)\n"
            << "      --destination-port N UDP/TCP destination port, 1..65535\n"
            << "                         (default: 33434 for UDP, 80 for TCP)\n"
            << "      --dns-timeout MS     Reverse DNS / ASN lookup deadline, 100..5000 (default: 2000)\n"
            << "      --no-rdns            Skip reverse DNS lookups\n"
            << "      --no-asn             Skip ASN lookups\n"
            << "      --no-mtu             Do not set DF; skip path MTU discovery\n"
            << "      --paths              Then look for parallel paths (load balancing), 6 or more\n"
            << "                         flows per hop\n"
            << "      --filtermap          Trace with ICMP, UDP and TCP (80, 443) in turn and show\n"
            << "                         where each protocol is filtered; conflicts with --paths,\n"
            << "                         --continuous and --compare\n"
            << "      --continuous         After the trace keep probing every hop, one round per\n"
            << "                         --probe-interval, and show live statistics; keys: q quit,\n"
            << "                         p pause, r reset, n names (Ctrl-C ends as well)\n"
            << "      --cycles N           Stop --continuous after N rounds\n"
            << "      --compare FILE       Compare with an earlier trace (JSON report)\n"
            << "      --unprivileged       Use ping / UDP sockets instead of raw ones, as without\n"
            << "                         CAP_NET_RAW (automatic then); ICMP and UDP only\n"
            << "\nExample: dark-nexus --traceroute 192.0.2.1 --protocol udp --max-hops 20\n";
    } else if (module.empty()) {
        out << "\nExamples\n"
            << "  dark-nexus --dns example.com\n"
            << "  dark-nexus --portscan 127.0.0.1 --ports 22,80,443 -T3\n"
            << "  dark-nexus --subdomain example.com --mode deep --output names.json\n"
            << "\nEnvironment\n"
            << "  NO_COLOR                 Disable colors when --color is auto\n"
            << "\nModule options: --help portscan, subdomain, traceroute, dns or whois.\n"
            << "Local environment check: --help doctor.\n";
    }
    out << "\nUse --key=value for long options; '--' ends option parsing.\n";
    return out.str();
}

bool needs_raw_socket(const Options& options, bool target_is_ipv6) {
    if (options.module == "recon" || options.module == "traceroute") return true;
    return options.module == "portscan" && !options.udp && !options.connect &&
           options.family != Family::IPv6 && !target_is_ipv6;
}

} // namespace cli

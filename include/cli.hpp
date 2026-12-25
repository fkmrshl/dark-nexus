#pragma once

#include "subdomain_profile.hpp"
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace cli {

class Error : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

enum class Color { Auto, Always, Never };
enum class Family { Auto, IPv4, IPv6 };

struct Options {
    std::string module, target, output, format, log_file, wordlist;
    bool help = false, version = false, list_modules = false, doctor = false;
    bool quiet = false, no_log = false;
    Color color = Color::Auto;
    Family family = Family::Auto;
    int timing = 3, threads = 0, timeout_ms = 0, retries = -1;
    int banner_timeout_ms = 0;
    // Discovery probes per second (also caps traceroute probes per second); 0 keeps the module default.
    int rate = 0;
    int dns_concurrency = 0;
    int dns_retries = subdomain_profile::FAST_DNS_DEFAULTS.retries;
    int dns_timeout_ms = subdomain_profile::FAST_DNS_DEFAULTS.timeout_ms;
    int js_workers = 4, js_budget_seconds = 30;
    std::vector<int> ports;
    std::set<int> exclude_ports;
    // Zero means that an explicit port list is present in ports.
    int top_ports = 1000;
    bool udp = false, connect = false, tls = false, no_tls = false, no_http = false;
    bool deep = false, no_permutations = false, no_enrich = false;
    bool no_deep_passive = false;
    bool bruteforce = false, passive_only = false;
    bool permutations = false, deep_passive = false, http = false;
    bool js = false, cname = false, tech = false, service_hints = false;
    bool no_js = false, no_cname = false, no_tech = false, no_service_hints = false;
    bool full_addresses = false;
    std::string protocol = "icmp";
    int max_hops = 40, probes = 3, parallel_hops = 16;
    int probe_interval_ms = 1000, gap_limit = 5;
    int destination_port = 33434;
    bool no_rdns = false, no_asn = false, no_mtu = false, paths = false, filter_map = false, unprivileged = false;
    bool continuous = false;
    int cycles = 0;  // of --continuous; 0: until Ctrl-C
    std::string compare;
};

// Arguments exclude argv[0]. Parsing and validation perform no network or file I/O.
Options parse(const std::vector<std::string>& args);
std::string help(const std::string& module = "");
std::string modules();
// True when the selected module needs CAP_NET_RAW after startup, so the privilege
// drop must keep it. Pure decision; no I/O.
bool needs_raw_socket(const Options& options, bool target_is_ipv6);

} // namespace cli

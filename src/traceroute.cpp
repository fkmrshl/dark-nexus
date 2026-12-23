#include "../include/dark_nexus.hpp"
#include "../include/security.hpp"
#include "../include/trace_analyze.hpp"
#include "../include/trace_compare.hpp"
#include "../include/trace_runner.hpp"

#include "../include/output.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <stdexcept>

namespace {

std::uint8_t wire_protocol(TraceConfig::Protocol protocol) {
    switch (protocol) {
        case TraceConfig::UDP: return trace::kProtoUdp;
        case TraceConfig::TCP_SYN: return trace::kProtoTcp;
        case TraceConfig::ICMP: break;
    }
    return trace::kProtoIcmp;
}

const char* proto_label(TraceConfig::Protocol protocol) {
    switch (protocol) {
        case TraceConfig::ICMP: return "ICMP";
        case TraceConfig::UDP: return "UDP";
        case TraceConfig::TCP_SYN: return "TCP SYN";
    }
    return "unknown";
}

const char* proto_key(TraceConfig::Protocol protocol) {
    switch (protocol) {
        case TraceConfig::ICMP: return "icmp";
        case TraceConfig::UDP: return "udp";
        case TraceConfig::TCP_SYN: return "tcp";
    }
    return "unknown";
}

std::string interface_addr_text(const trace::InterfaceInfo& info) {
    char text[INET6_ADDRSTRLEN] = {};
    if (info.afi == trace::kAfiIpv4) {
        in_addr addr{};
        std::memcpy(&addr, info.addr.data(), sizeof(addr));
        if (inet_ntop(AF_INET, &addr, text, sizeof(text)) == nullptr) return "";
        return text;
    }
    if (info.afi == trace::kAfiIpv6) {
        in6_addr addr{};
        std::memcpy(&addr, info.addr.data(), sizeof(addr));
        if (inet_ntop(AF_INET6, &addr, text, sizeof(text)) == nullptr) return "";
        return text;
    }
    return "";
}

const char* interface_role_name(trace::InterfaceRole role) {
    switch (role) {
        case trace::InterfaceRole::Incoming: return "incoming";
        case trace::InterfaceRole::SubIp: return "sub-ip";
        case trace::InterfaceRole::Outgoing: return "outgoing";
        case trace::InterfaceRole::NextHop: return "next-hop";
    }
    return "unknown";
}

std::vector<TraceMplsLabel> report_labels(const std::vector<trace::MplsEntry>& stack) {
    std::vector<TraceMplsLabel> labels;
    for (const auto& entry : stack) labels.push_back(TraceMplsLabel{entry.label, entry.tc, entry.bottom, entry.ttl});
    return labels;
}

TraceInterfaceInfo report_interface(const trace::InterfaceInfo& entry) {
    TraceInterfaceInfo info;
    info.role = interface_role_name(entry.role);
    if (entry.has_ifindex) info.ifindex = static_cast<int64_t>(entry.ifindex);
    info.addr = interface_addr_text(entry);
    if (entry.has_name) info.name = entry.name;
    if (entry.has_mtu) info.mtu = static_cast<int64_t>(entry.mtu);
    return info;
}

std::string ms(double value) {
    std::ostringstream output;
    output << std::fixed << std::setprecision(1) << value;
    return output.str();
}

std::string fit(const std::string& text, std::size_t width) {
    if (text.size() <= width) return text;
    return width > 3U ? text.substr(0, width - 3U) + "..." : text.substr(0, width);
}

TraceHop to_trace_hop(const trace::RowReport& report, bool detect_mtu) {
    const trace::HopRow& row = report.row;
    TraceHop hop;
    hop.ttl = row.ttl;
    hop.sent = row.sent;
    hop.received = row.received;
    hop.late = row.late;
    hop.duplicates = row.duplicates;
    hop.loss_pct = row.loss_pct;
    hop.reached = row.reached;
    hop.annotation = row.annotation;
    hop.mtu = detect_mtu ? row.mtu : 0;
    for (std::size_t i = 0; i < row.responders.size(); ++i) {
        const trace::Responder& source = row.responders[i];
        TraceResponder responder;
        responder.addr = source.addr.text();
        if (i < report.info.size()) {
            responder.hostname = report.info[i].hostname;
            responder.asn = report.info[i].asn;
        }
        responder.replies = source.count;
        responder.rtts_ms = source.rtts;
        responder.min_rtt_ms = source.min_ms;
        responder.avg_rtt_ms = source.avg_ms;
        responder.max_rtt_ms = source.max_ms;
        responder.stddev_ms = source.stddev_ms;
        responder.jitter_ms = source.jitter_ms;
        responder.reply = trace::reply_kind_name(source.kind);
        responder.icmp_type = source.icmp_type;
        responder.icmp_code = source.icmp_code;
        responder.mpls = report_labels(source.mpls);
        for (const auto& entry : source.interfaces) responder.interfaces.push_back(report_interface(entry));
        hop.responders.push_back(std::move(responder));
    }
    if (!hop.responders.empty()) {
        const TraceResponder& primary = hop.responders.front();
        hop.addr = primary.addr;
        hop.hostname = primary.hostname;
        hop.asn = primary.asn;
        hop.avg_rtt_ms = primary.avg_rtt_ms;
        hop.min_rtt_ms = primary.min_rtt_ms;
        hop.max_rtt_ms = primary.max_rtt_ms;
        hop.jitter_ms = primary.jitter_ms;
    }
    return hop;
}

TracePathMtu to_path_mtu(const trace::PathMtuResult& result, const std::vector<TraceHop>& hops) {
    TracePathMtu out;
    out.status = trace::path_mtu_status_name(result.status);
    out.mtu = static_cast<int>(result.mtu);
    out.failed = static_cast<int>(result.failed);
    out.interface_mtu = static_cast<int>(result.interface_mtu);
    out.ttl = result.ttl;
    out.probes = result.probes;
    for (const trace::MtuLimit& source : result.limits) {
        TraceMtuLimit limit;
        limit.addr = source.from.text();
        limit.mtu = static_cast<int>(source.mtu);
        for (const TraceHop& hop : hops) {
            for (const TraceResponder& responder : hop.responders)
                if (limit.ttl == 0 && responder.addr == limit.addr) limit.ttl = hop.ttl;
        }
        out.limits.push_back(std::move(limit));
    }
    return out;
}

TracePaths to_paths(const trace::TraceOutcome& outcome) {
    TracePaths out;
    const trace::PathsResult& result = outcome.paths;
    out.error = outcome.paths_error;
    out.status = !out.error.empty() ? "failed" : !result.measured ? "skipped" : result.complete ? "complete" : "partial";
    out.flows = result.flows;
    out.probes = result.probes;
    out.routes = result.routes;
    for (std::size_t h = 0; h < result.hops.size(); ++h) {
        const trace::PathHop& source = result.hops[h];
        TracePathHop hop;
        hop.ttl = source.ttl;
        hop.probes = source.probes;
        hop.flows = source.flows;
        hop.complete = source.complete;
        for (std::size_t n = 0; n < source.nodes.size(); ++n) {
            const trace::PathNode& from = source.nodes[n];
            TracePathNode node;
            node.addr = from.addr.text();
            if (h < outcome.path_info.size() && n < outcome.path_info[h].size()) {
                node.hostname = outcome.path_info[h][n].hostname;
                node.asn = outcome.path_info[h][n].asn;
            }
            node.flows = from.flows;
            node.reached = from.reached;
            node.min_rtt_ms = from.min_ms;
            for (const auto& next : from.next) node.next.push_back(next.text());
            for (const auto& stack : from.mpls) node.mpls.push_back(report_labels(stack));
            for (const auto& entry : from.interfaces) node.interfaces.push_back(report_interface(entry));
            hop.nodes.push_back(std::move(node));
        }
        out.hops.push_back(std::move(hop));
    }
    return out;
}

// ADDRESS column: the IPv6 width fits the longest numeric address (39).
constexpr int kAddressWidthV4 = 18;
constexpr int kAddressWidthV6 = 41;

void print_columns(const TraceConfig& cfg, int address_width) {
    std::cout << "  " << std::left << std::setw(5) << "HOP" << std::setw(address_width) << "ADDRESS";
    if (cfg.resolve_dns) std::cout << std::setw(27) << "HOSTNAME";
    std::cout << std::setw(10) << "AVG ms" << std::setw(10) << "MIN ms" << std::setw(10) << "MAX ms";
    if (cfg.show_jitter) std::cout << std::setw(11) << "JITTER ms";
    if (cfg.show_loss) std::cout << std::setw(8) << "LOSS";
    if (cfg.as_lookup) std::cout << "AS";
    std::cout << '\n';
}

// One line per responder; the first carries the hop number, loss and notes.
void print_hop(const TraceConfig& cfg, const TraceHop& hop, int address_width) {
    std::ostringstream line;
    line << std::left;
    if (hop.responders.empty()) {
        // sent counts finished probes only: 0 after Ctrl-C or an error.
        line << "  " << std::setw(5) << hop.ttl << (hop.sent > 0 ? "*  request timeout" : "*  not measured");
        if (!hop.annotation.empty()) line << "  " << hop.annotation;
        line << '\n';
        std::cout << line.str() << std::flush;
        return;
    }
    for (std::size_t i = 0; i < hop.responders.size(); ++i) {
        const TraceResponder& r = hop.responders[i];
        line << "  " << std::setw(5) << (i == 0 ? std::to_string(hop.ttl) : std::string()) << std::setw(address_width)
             << r.addr;
        if (cfg.resolve_dns) line << std::setw(27) << fit(sanitize(r.hostname), 26);
        line << std::setw(10) << ms(r.avg_rtt_ms) << std::setw(10) << ms(r.min_rtt_ms) << std::setw(10)
             << ms(r.max_rtt_ms);
        if (cfg.show_jitter) line << std::setw(11) << ms(r.jitter_ms);
        if (cfg.show_loss) line << std::setw(8) << (i == 0 ? trace::loss_label(hop.loss_pct) : std::string());
        if (cfg.as_lookup) line << sanitize(r.asn);
        if (i == 0) {
            if (!hop.annotation.empty()) line << "  " << hop.annotation;
            if (hop.mtu > 0) line << "  MTU " << hop.mtu;
        }
        line << '\n';
        for (const auto& extra : trace_extension_lines(r)) line << "       " << extra << '\n';
    }
    std::cout << line.str() << std::flush;
}

std::string outcome_text(const trace::TraceOutcome& outcome, const std::vector<TraceHop>& hops, int gap_limit) {
    switch (outcome.reason) {
        case trace::StopReason::Cancelled: return "interrupted";
        case trace::StopReason::Destination: return "destination reached";
        case trace::StopReason::Unreachable: {
            std::string text = "destination not reached (unreachable";
            // The stop row is the last one; scan from there.
            for (auto it = hops.rbegin(); it != hops.rend(); ++it) {
                const TraceHop& hop = *it;
                if (hop.annotation.empty()) continue;
                text += " " + hop.annotation + " at hop " + std::to_string(hop.ttl);
                break;
            }
            return text + ")";
        }
        case trace::StopReason::GapLimit:
            return "destination not reached (" + std::to_string(gap_limit) + " silent hops in a row)";
        case trace::StopReason::MaxHops: return "destination not reached (max hops)";
        case trace::StopReason::Error: return "stopped: " + sanitize(outcome.error);
        case trace::StopReason::None: break;
    }
    return "destination not reached";
}

trace::TraceRequest make_request(const TraceConfig& cfg, const trace::Address& address) {
    trace::TraceRequest request;
    request.protocol = wire_protocol(cfg.protocol);
    request.target = address;
    request.dport = static_cast<std::uint16_t>(cfg.dst_port);
    request.max_hops = cfg.max_hops;
    request.probes = cfg.queries_per_hop;
    request.window = cfg.parallel_hops;
    request.probe_interval = trace::Millis(cfg.probe_interval_ms);
    request.rate = static_cast<double>(cfg.rate);
    request.timeout = trace::Millis(cfg.timeout_ms);
    request.gap_limit = cfg.gap_limit;
    request.dont_fragment = cfg.detect_mtu;
    request.path_mtu = cfg.detect_mtu;
    request.find_paths = cfg.find_paths;
    request.enrich.rdns = cfg.resolve_dns;
    request.enrich.asn = cfg.as_lookup;
    request.enrich.lookup_timeout = trace::Millis(cfg.dns_timeout_ms);
    // c-ares doubles the per-try timeout each round and randomizes it down to
    // half, so `tries` tries last at least timeout * 2^(tries-1): pick enough
    // tries that the resolver keeps trying until the lookup deadline.
    request.enrich.resolver_timeout_ms = std::min(1000, cfg.dns_timeout_ms);
    request.enrich.resolver_tries = 2;
    while (request.enrich.resolver_tries < 4 &&
           (request.enrich.resolver_timeout_ms << (request.enrich.resolver_tries - 1)) < cfg.dns_timeout_ms)
        ++request.enrich.resolver_tries;
    return request;
}

// The report is built from the rows as they stand at the end: replies that
// arrived after a hop was printed show up as `late` there.
TraceRun to_run(const TraceConfig& cfg, const std::string& target_ip, const trace::TraceOutcome& outcome) {
    TraceRun run;
    run.hops.reserve(outcome.rows.size());
    for (const auto& row : outcome.rows) run.hops.push_back(to_trace_hop(row, cfg.detect_mtu));
    TraceReport& info = run.info;
    info.address = target_ip;
    info.protocol = proto_key(cfg.protocol);
    info.port = cfg.protocol == TraceConfig::ICMP ? 0 : cfg.dst_port;
    info.max_hops = cfg.max_hops;
    info.probes = cfg.queries_per_hop;
    info.parallel_hops = cfg.parallel_hops;
    info.probe_interval_ms = cfg.probe_interval_ms;
    info.timeout_ms = cfg.timeout_ms;
    info.gap_limit = cfg.gap_limit;
    info.rate = cfg.rate;
    info.stop_reason = trace::stop_reason_name(outcome.reason);
    info.error = outcome.error;
    info.reached = outcome.reached;
    info.destination_ttl = outcome.dest_ttl;
    info.duration_ms = outcome.duration_ms;
    info.probes_sent = outcome.counters.sent;
    info.send_retries = outcome.counters.send_retries;
    info.replies = outcome.counters.replies;
    info.unmatched = outcome.counters.unmatched;
    info.duplicates = outcome.counters.duplicates;
    info.late = outcome.counters.late;
    info.udp_unattributed = outcome.counters.udp_unattributed;
    info.serial_mode = outcome.serial_mode;
    info.enrichment_error = outcome.enrich_error;
    info.path_mtu = to_path_mtu(outcome.path_mtu, run.hops);
    info.paths = to_paths(outcome);
    info.analysis = analyze_trace(info, run.hops);
    return run;
}

void store_run(const TraceRun& run, std::optional<TraceFilterMap> filter) {
    std::lock_guard<std::mutex> lock(g_result_mtx);
    g_result.trace = run.hops;
    g_result.trace_info = run.info;
    g_result.trace_filter = std::move(filter);
    if (g_result.resolved_ip.empty()) g_result.resolved_ip = run.info.address;
}

void print_analysis(const TraceAnalysis& analysis) {
    if (analysis.verdict.empty()) return;
    std::cout << "\n  Analysis: " << sanitize(analysis.summary) << '\n';
    for (const auto& finding : analysis.findings) {
        std::cout << (finding.severity == "warning" ? "    ! " : "    - ");
        if (finding.ttl > 0) std::cout << "hop " << finding.ttl << ": ";
        std::cout << sanitize(finding.text) << '\n';
    }
}

// Traces the target with every protocol in turn, never in parallel: routers
// limit their ICMP errors per destination, so the runs would starve each other.
void trace_filter_map(const std::string& target, const std::string& target_ip, const trace::Address& address,
                      const TraceConfig& config) {
    struct Probe {
        TraceConfig::Protocol protocol;
        int port;
    };
    std::vector<Probe> probes = {{TraceConfig::ICMP, 0}};
    probes.push_back({TraceConfig::UDP, config.protocol == TraceConfig::UDP ? config.dst_port : 33434});
    if (config.protocol == TraceConfig::TCP_SYN && config.dst_port != 80 && config.dst_port != 443)
        probes.push_back({TraceConfig::TCP_SYN, config.dst_port});
    probes.push_back({TraceConfig::TCP_SYN, 80});
    probes.push_back({TraceConfig::TCP_SYN, 443});

    print_header("Filter map · " + sanitize(target));
    std::cout << "  " << target_ip << "  " << config.max_hops << " hops  " << config.queries_per_hop << " probes/hop  "
              << config.timeout_ms << " ms timeout  " << config.rate << " probes/s\n\n";
    std::vector<TraceRun> runs;
    std::string error;
    for (const Probe& probe : probes) {
        TraceConfig cfg = config;
        cfg.protocol = probe.protocol;
        if (probe.port != 0) cfg.dst_port = probe.port;
        trace::TraceRequest request = make_request(cfg, address);
        request.path_mtu = false;
        request.find_paths = false;
        const trace::TraceOutcome outcome = trace::run_trace(request, {}, g_cancel_token.cancelled);
        runs.push_back(to_run(cfg, target_ip, outcome));
        std::cout << "  " << std::left << std::setw(12) << trace_run_label(runs.back().info.protocol, runs.back().info.port)
                  << outcome_text(outcome, runs.back().hops, cfg.gap_limit) << '\n'
                  << std::flush;
        if (outcome.reason == trace::StopReason::Error) error = outcome.error;
        if (outcome.reason == trace::StopReason::Error || outcome.reason == trace::StopReason::Cancelled) break;
    }
    const TraceFilterMap map = build_filter_map(runs);
    // The hop table of the report: the first protocol that gets through.
    const auto best = std::find_if(runs.begin(), runs.end(), [](const TraceRun& run) { return run.info.reached; });
    store_run(best != runs.end() ? *best : runs.front(), map);

    std::cout << '\n';
    for (const auto& line : trace_filter_lines(map)) std::cout << "  " << line << '\n';
    std::cout << std::flush;
    LOG_INFO("traceroute", "filter map done target=" + sanitize(target) + " runs=" + std::to_string(runs.size()));
    if (!error.empty()) throw std::runtime_error("traceroute stopped: " + sanitize(error));
}

}  // namespace

void traceroute(const std::string& target) {
    traceroute(target, TraceConfig{});
}

void traceroute(const std::string& target, const TraceConfig& config) {
    TraceConfig cfg = config;
    cfg.target = target;
    if (cfg.max_hops < 1 || cfg.max_hops > 255 || cfg.queries_per_hop < 1 || cfg.queries_per_hop > 10 ||
        cfg.parallel_hops < 1 || cfg.parallel_hops > 32 || cfg.timeout_ms < 1 || cfg.timeout_ms > 600000 ||
        cfg.probe_interval_ms < 0 || cfg.probe_interval_ms > 60000 || cfg.rate < 1 ||
        cfg.rate > static_cast<int>(trace::kMaxRate) || cfg.gap_limit < 1 || cfg.gap_limit > 255 ||
        cfg.dns_timeout_ms < 1 || cfg.dns_timeout_ms > 60000 || cfg.dst_port < 1 || cfg.dst_port > 65535 ||
        (cfg.protocol != TraceConfig::ICMP && cfg.protocol != TraceConfig::UDP &&
         cfg.protocol != TraceConfig::TCP_SYN))
        throw std::invalid_argument("invalid traceroute configuration");

    // IPv4 when the name has an A record, otherwise IPv6; the CLI passes an
    // address already resolved in the family the user asked for.
    const std::string target_ip = resolve_for_scan(target, ScanAddrFamily::Auto);
    const trace::Address address = trace::Address::parse(target_ip);
    if (address.empty())
        throw std::runtime_error("could not resolve traceroute target: " + sanitize(target));

    // Every protocol needs raw ICMP reception for intermediate hops. Fail once
    // with a useful error instead of returning an entire table of false timeouts.
    {
        FdGuard permission_check(socket(address.is_v6() ? AF_INET6 : AF_INET, SOCK_RAW | SOCK_CLOEXEC,
                                        address.is_v6() ? int{IPPROTO_ICMPV6} : int{IPPROTO_ICMP}));
        if (permission_check.get() < 0)
            throw std::runtime_error("traceroute requires raw socket access (CAP_NET_RAW): " +
                                     std::string(std::strerror(errno)));
    }

    if (cfg.filter_map) {
        trace_filter_map(target, target_ip, address, cfg);
        return;
    }

    print_header("Traceroute · " + sanitize(target));
    std::cout << "  " << target_ip << "  " << proto_label(cfg.protocol);
    if (cfg.protocol != TraceConfig::ICMP) std::cout << "  port " << cfg.dst_port;
    std::cout << "  " << cfg.max_hops << " hops  " << cfg.queries_per_hop << " probes/hop  " << cfg.timeout_ms
              << " ms timeout  " << cfg.probe_interval_ms << " ms interval  " << cfg.rate << " probes/s\n\n";
    const int address_width = address.is_v6() ? kAddressWidthV6 : kAddressWidthV4;
    print_columns(cfg, address_width);

    int printed = 0;
    int timeouts = 0;
    const trace::RowSink sink = [&](const trace::RowReport& report) {
        const TraceHop hop = to_trace_hop(report, cfg.detect_mtu);
        print_hop(cfg, hop, address_width);
        ++printed;
        if (hop.responders.empty() && hop.sent > 0) ++timeouts;
    };
    const trace::TraceOutcome outcome = trace::run_trace(make_request(cfg, address), sink, g_cancel_token.cancelled);

    const TraceRun run = to_run(cfg, target_ip, outcome);
    const TraceReport& info = run.info;
    store_run(run, std::nullopt);

    std::cout << "\n  " << printed << " hops  " << timeouts << " timeouts  "
              << outcome_text(outcome, run.hops, cfg.gap_limit) << '\n';
    const std::string path_mtu = trace_path_mtu_text(info);
    if (!path_mtu.empty()) std::cout << "  " << sanitize(path_mtu) << '\n';
    for (const auto& line : trace_paths_lines(info.paths)) std::cout << "  " << line << '\n';
    if (outcome.counters.late > 0U)
        std::cout << "  " << outcome.counters.late << " late replies (after their hop was shown; counted in the report)\n";
    if (outcome.serial_mode)
        std::cout << "  open UDP port: hops after the last router were probed one at a time\n";
    if (!outcome.enrich_error.empty())
        std::cout << "  name and AS lookups unavailable: " << sanitize(outcome.enrich_error) << '\n';
    print_analysis(info.analysis);
    std::cout << std::flush;
    LOG_INFO("traceroute", "done target=" + sanitize(target) + " hops=" + std::to_string(printed) +
                               " stop=" + trace::stop_reason_name(outcome.reason));
    if (outcome.reason == trace::StopReason::Error)
        throw std::runtime_error("traceroute stopped: " + sanitize(outcome.error));
}

void full_recon(const std::string& ip) {
    if (g_cancel_token.cancelled.load(std::memory_order_relaxed)) return;
    print_header("Recon · " + ip);
    ip_intel(ip);
    if (g_cancel_token.cancelled.load(std::memory_order_relaxed)) return;
    dns_lookup(ip);
    if (g_cancel_token.cancelled.load(std::memory_order_relaxed)) return;
    os_detect(ip);
    if (g_cancel_token.cancelled.load(std::memory_order_relaxed)) return;
    port_scan(ip, 0, 0, false);
}

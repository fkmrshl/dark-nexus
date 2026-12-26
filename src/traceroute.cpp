#include "../include/dark_nexus.hpp"
#include "../include/security.hpp"
#include "../include/trace_analyze.hpp"
#include "../include/trace_compare.hpp"
#include "../include/trace_runner.hpp"

#include "../include/output.hpp"

#include "../include/terminal.hpp"

#include <arpa/inet.h>
#include <algorithm>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <sys/ioctl.h>
#include <poll.h>
#include <termios.h>
#include <unistd.h>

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

// The hop's own fields repeat its first responder.
void set_primary(TraceHop& hop) {
    if (hop.responders.empty()) return;
    const TraceResponder& primary = hop.responders.front();
    hop.addr = primary.addr;
    hop.hostname = primary.hostname;
    hop.asn = primary.asn;
    hop.avg_rtt_ms = primary.avg_rtt_ms;
    hop.min_rtt_ms = primary.min_rtt_ms;
    hop.max_rtt_ms = primary.max_rtt_ms;
    hop.jitter_ms = primary.jitter_ms;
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
    for (const trace::ProbeSample& sample : row.samples) hop.probe_log.push_back({sample.at_ms, sample.rtt_ms});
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
        responder.quotes = source.quotes;
        responder.quote_changes = trace::quote_change_names(source.quote_changes);
        responder.quoted_ttl = source.quoted_ttl;
        hop.responders.push_back(std::move(responder));
    }
    set_primary(hop);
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

std::string column(const std::string& text, std::size_t width) {
    std::string out = fit(text, width - 1U);
    out.append(width - out.size(), ' ');
    return out;
}

// One line per address, like mtr. Every line is cut to fewer than `columns` (0:
// no limit): a redraw knows how many screen lines it wrote, and clearing the
// rest of a line does not hit a character in the last column.
std::vector<std::string> monitor_table(const TraceConfig& cfg, const trace::MonitorReport& report, int address_width, std::size_t columns) {
    const std::size_t width = static_cast<std::size_t>(address_width);
    std::vector<std::string> lines;
    std::string head = "  " + column("HOP", 5) + column("ADDRESS", width);
    if (cfg.resolve_dns) head += column("HOSTNAME", 27);
    for (const char* name : {"LOSS", "SENT", "LAST ms", "AVG ms", "BEST ms", "WORST ms", "STDEV"}) head += column(name, 10);
    if (cfg.as_lookup) head += "AS";
    lines.push_back(std::move(head));
    for (std::size_t h = 0; h < report.hops.size(); ++h) {
        const trace::MonitorHop& hop = report.hops[h];
        if (hop.addresses.empty()) {
            std::string line = "  " + column(std::to_string(hop.ttl), 5) + column("*", width);
            if (cfg.resolve_dns) line += column("", 27);
            lines.push_back(line + column(trace::loss_label(hop.loss_pct()), 10) + std::to_string(hop.sent));
            continue;
        }
        for (std::size_t i = 0; i < hop.addresses.size(); ++i) {
            const trace::MonitorAddress& from = hop.addresses[i];
            const bool named = h < report.info.size() && i < report.info[h].size();
            std::string line = "  " + column(i == 0U ? std::to_string(hop.ttl) : std::string(), 5) + column(from.addr.text(), width);
            if (cfg.resolve_dns) line += column(named ? sanitize(report.info[h][i].hostname) : std::string(), 27);
            line += column(i == 0U ? trace::loss_label(hop.loss_pct()) : std::string(), 10);
            line += column(i == 0U ? std::to_string(hop.sent) : std::string(), 10);
            for (const double value : {from.rtt.last_ms(), from.rtt.mean_ms(), from.rtt.min_ms(), from.rtt.max_ms(), from.rtt.stddev_ms()})
                line += column(from.rtt.count() > 0U ? ms(value) : std::string(), 10);  // none since a reset
            if (cfg.as_lookup && named) line += sanitize(report.info[h][i].asn);
            lines.push_back(std::move(line));
        }
    }
    for (std::string& line : lines) {
        if (columns > 0U && line.size() >= columns) {
            std::size_t cut = columns - 1U;  // not inside a UTF-8 character
            while (cut > 0U && (static_cast<unsigned char>(line[cut]) & 0xC0U) == 0x80U) --cut;
            line.resize(cut);
        }
        const std::size_t end = line.find_last_not_of(' ');
        line.resize(end == std::string::npos ? 0U : end + 1U);
    }
    return lines;
}

// Keys for the live table: the terminal stops echoing and waiting for Enter
// while it runs, and gets its settings back on every way out (RAII). Only for
// a terminal this process owns in the foreground: a background job would be
// stopped by the change.
class KeyInput {
public:
    KeyInput() {
        if (::isatty(STDIN_FILENO) == 0 || !foreground()) return;
        if (::tcgetattr(STDIN_FILENO, &saved_) != 0) return;
        raw_ = saved_;
        raw_.c_lflag &= ~static_cast<tcflag_t>(ICANON | ECHO);  // ISIG stays: Ctrl-C works as before
        raw_.c_cc[VMIN] = 0;
        raw_.c_cc[VTIME] = 0;
        active_ = ::tcsetattr(STDIN_FILENO, TCSANOW, &raw_) == 0;
    }
    ~KeyInput() {
        // In the background (Ctrl-Z, bg) the shell owns the terminal's settings.
        if (active_ && foreground()) (void)::tcsetattr(STDIN_FILENO, TCSANOW, &saved_);
    }
    KeyInput(const KeyInput&) = delete;
    KeyInput& operator=(const KeyInput&) = delete;
    bool active() const { return active_; }
    // The keys typed since the last call; never waits.
    std::string take() {
        std::string keys;
        // A background job must not read the terminal (SIGTTIN would stop it).
        if (!active_ || !foreground()) return keys;
        // Back in the foreground after Ctrl-Z: the shell has reset the settings.
        termios now{};
        if (::tcgetattr(STDIN_FILENO, &now) == 0 &&
            ((now.c_lflag & static_cast<tcflag_t>(ICANON | ECHO)) != 0U || now.c_cc[VMIN] != 0 || now.c_cc[VTIME] != 0))
            (void)::tcsetattr(STDIN_FILENO, TCSANOW, &raw_);
        char chunk[32];
        for (int i = 0; i < 8; ++i) {
            pollfd input{STDIN_FILENO, POLLIN, 0};
            if (::poll(&input, 1, 0) <= 0 || (input.revents & POLLIN) == 0) break;  // never wait for a key
            const ssize_t got = ::read(STDIN_FILENO, chunk, sizeof(chunk));
            if (got <= 0) break;  // 0: nothing typed (VMIN 0); EINTR or EAGAIN: try at the next refresh
            keys.append(chunk, static_cast<std::size_t>(got));
        }
        return keys;
    }

private:
    static bool foreground() { return ::tcgetpgrp(STDIN_FILENO) == ::getpgrp(); }
    termios saved_{};
    termios raw_{};
    bool active_ = false;
};

// Redraws a block of lines in place.
class LiveBlock {
public:
    void draw(std::vector<std::string> lines, std::size_t columns) {
        winsize size{};
        if (::ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_row > 0U && lines.size() + 1U > size.ws_row) {
            // Lines scrolled off the screen cannot be redrawn. One row is the
            // cursor's, one the note's.
            const std::size_t shown = size.ws_row > 2U ? size.ws_row - 2U : 0U;
            std::string note = "  ... " + std::to_string(lines.size() - shown) + " more lines";
            note.resize(std::min(note.size(), columns - 1U));
            lines.resize(shown);
            if (size.ws_row > 1U) lines.push_back(std::move(note));
        }
        std::string out;
        if (drawn_ > 0U) out += "\033[" + std::to_string(drawn_) + "A";
        for (const std::string& line : lines) out += "\r" + line + "\033[K\n";
        out += "\033[J";
        std::cout << out << std::flush;
        drawn_ = lines.size();
    }
    bool drawn() const { return drawn_ > 0U; }
    void clear() {
        if (drawn_ > 0U) std::cout << "\033[" << drawn_ << "A\r\033[J" << std::flush;
        drawn_ = 0;
    }

private:
    std::size_t drawn_ = 0;
};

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
    request.continuous = cfg.continuous;
    request.cycles = cfg.cycles;
    request.unprivileged = cfg.unprivileged;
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

int clamp_count(std::uint64_t value) {
    return static_cast<int>(std::min<std::uint64_t>(value, static_cast<std::uint64_t>(std::numeric_limits<int>::max())));
}

// The hop table of the continuous mode. What a trace learns only once (labels,
// interfaces, link MTU) is taken over from the trace before it.
std::vector<TraceHop> to_monitor_hops(const trace::MonitorReport& report, const std::vector<TraceHop>& traced, trace::Family family) {
    std::vector<TraceHop> hops;
    for (std::size_t h = 0; h < report.hops.size(); ++h) {
        const trace::MonitorHop& source = report.hops[h];
        const auto before = std::find_if(traced.begin(), traced.end(), [&](const TraceHop& hop) { return hop.ttl == source.ttl; });
        TraceHop hop;
        hop.ttl = source.ttl;
        hop.sent = clamp_count(source.sent);
        hop.received = clamp_count(source.received);
        hop.loss_pct = source.loss_pct();
        hop.reached = source.reached;
        if (source.kind == trace::ReplyKind::Unreachable)
            hop.annotation = trace::unreachable_annotation(family, static_cast<std::uint8_t>(source.icmp_code));
        for (std::size_t i = 0; i < source.addresses.size(); ++i) {
            const trace::MonitorAddress& from = source.addresses[i];
            TraceResponder responder;
            responder.addr = from.addr.text();
            if (h < report.info.size() && i < report.info[h].size()) {
                responder.hostname = report.info[h][i].hostname;
                responder.asn = report.info[h][i].asn;
            }
            responder.replies = clamp_count(from.replies);
            responder.min_rtt_ms = from.rtt.min_ms();
            responder.avg_rtt_ms = from.rtt.mean_ms();
            responder.max_rtt_ms = from.rtt.max_ms();
            responder.stddev_ms = from.rtt.stddev_ms();
            responder.jitter_ms = from.rtt.jitter_ms();
            responder.reply = trace::reply_kind_name(from.kind);
            responder.icmp_type = from.icmp_type;
            responder.icmp_code = from.icmp_code;
            if (before != traced.end()) {
                for (const TraceResponder& known : before->responders) {
                    if (known.addr != responder.addr) continue;
                    responder.mpls = known.mpls;
                    responder.interfaces = known.interfaces;
                    responder.quotes = known.quotes;
                    responder.quote_changes = known.quote_changes;
                    responder.quoted_ttl = known.quoted_ttl;
                    if (i == 0U) hop.mtu = before->mtu;
                }
            }
            hop.responders.push_back(std::move(responder));
        }
        set_primary(hop);
        hops.push_back(std::move(hop));
    }
    return hops;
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
    info.unmatched = outcome.counters.unmatched + outcome.unprivileged_unmatched;
    info.unprivileged = cfg.unprivileged;
    info.duplicates = outcome.counters.duplicates;
    info.late = outcome.counters.late;
    info.udp_unattributed = outcome.counters.udp_unattributed;
    info.serial_mode = outcome.serial_mode;
    info.enrichment_error = outcome.enrich_error;
    info.path_mtu = to_path_mtu(outcome.path_mtu, run.hops);
    info.paths = to_paths(outcome);
    if (outcome.monitor) {
        const trace::MonitorReport& monitor = *outcome.monitor;
        info.monitor.cycles = monitor.cycles;
        info.monitor.seconds = monitor.seconds;
        info.monitor.change_count = monitor.change_count;
        info.monitor.error = monitor.error;
        for (const auto& c : monitor.changes)
            info.monitor.changes.push_back(TraceMonitorChange{c.cycle, c.ttl, c.before.text(), c.after.text()});
        if (monitor.measured) {  // else ended in the first round: the trace's own table says more
            run.hops = to_monitor_hops(monitor, run.hops, trace::Address::parse(target_ip).family());
            info.reached = monitor.reached;
            info.destination_ttl = monitor.reached ? monitor.last_ttl : 0;
            // The reason belongs to this table, not to the trace before it.
            if (monitor.reached) info.stop_reason = trace::stop_reason_name(trace::StopReason::Destination);
            else if (!run.hops.empty() && !run.hops.back().annotation.empty())
                info.stop_reason = trace::stop_reason_name(trace::StopReason::Unreachable);
            else if (outcome.reached) info.stop_reason = "target_lost";
        }
    }
    info.analysis = analyze_trace(info, run.hops);
    return run;
}

void store_run(const TraceRun& run, std::optional<TraceFilterMap> filter, std::optional<TraceDiff> diff) {
    std::lock_guard<std::mutex> lock(g_result_mtx);
    g_result.trace = run.hops;
    g_result.trace_info = run.info;
    g_result.trace_filter = std::move(filter);
    g_result.trace_diff = std::move(diff);
    if (g_result.resolved_ip.empty()) g_result.resolved_ip = run.info.address;
}

void print_analysis(const TraceAnalysis& analysis) {
    if (analysis.verdict.empty()) return;
    std::cout << "\n  Analysis: " << sanitize(analysis.summary) << '\n';
    for (const auto& finding : trace_display_findings(analysis.findings)) {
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
    // Without raw sockets: no TCP, and ICMP only through ping sockets.
    const bool tcp = !config.unprivileged;
    const bool icmp = !config.unprivileged || trace::ping_sockets_allowed(address);
    std::vector<Probe> probes;
    if (icmp) probes.push_back({TraceConfig::ICMP, 0});
    probes.push_back({TraceConfig::UDP, config.protocol == TraceConfig::UDP ? config.dst_port : 33434});
    if (tcp && config.protocol == TraceConfig::TCP_SYN && config.dst_port != 80 && config.dst_port != 443)
        probes.push_back({TraceConfig::TCP_SYN, config.dst_port});
    if (tcp) probes.push_back({TraceConfig::TCP_SYN, 80});
    if (tcp) probes.push_back({TraceConfig::TCP_SYN, 443});

    print_header("Filter map · " + sanitize(target));
    std::cout << "  " << target_ip << "  " << config.max_hops << " hops  " << config.queries_per_hop << " probes/hop  "
              << config.timeout_ms << " ms timeout  " << config.rate << " probes/s\n";
    if (config.unprivileged)
        std::cout << "  unprivileged mode (no CAP_NET_RAW): TCP " << (icmp ? "is" : "and ICMP are") << " not tested\n";
    std::cout << '\n';
    std::vector<TraceRun> runs;
    std::string error;
    for (const Probe& probe : probes) {
        TraceConfig cfg = config;
        cfg.protocol = probe.protocol;
        if (probe.port != 0) cfg.dst_port = probe.port;
        trace::TraceRequest request = make_request(cfg, address);
        request.path_mtu = false;
        request.find_paths = false;
        request.continuous = false;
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
    store_run(best != runs.end() ? *best : runs.front(), map, std::nullopt);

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
         cfg.protocol != TraceConfig::TCP_SYN) ||
        (cfg.continuous && cfg.probe_interval_ms < 100))
        throw std::invalid_argument("invalid traceroute configuration");

    std::optional<ScanResult> earlier;  // a bad file is reported before any probe is sent
    if (!cfg.compare_with.empty()) earlier = load_trace_report(cfg.compare_with);

    // IPv4 when the name has an A record, otherwise IPv6; the CLI passes an
    // address already resolved in the family the user asked for.
    const std::string target_ip = resolve_for_scan(target, ScanAddrFamily::Auto);
    const trace::Address address = trace::Address::parse(target_ip);
    if (address.empty())
        throw std::runtime_error("could not resolve traceroute target: " + sanitize(target));

    // Raw sockets when allowed; otherwise ICMP through ping sockets and UDP
    // through a plain socket, reading router errors from the error queue.
    // TCP has no such way: fail once with a useful error instead of a table
    // of false timeouts.
    if (!cfg.unprivileged && !trace::raw_sockets_allowed(address)) cfg.unprivileged = true;
    if (cfg.unprivileged && !cfg.filter_map) {
        if (cfg.protocol == TraceConfig::TCP_SYN)
            throw std::runtime_error("TCP traceroute requires raw socket access (CAP_NET_RAW); "
                                     "--protocol icmp or udp works without it");
        if (cfg.protocol == TraceConfig::UDP && cfg.find_paths)
            throw std::runtime_error("--paths with UDP needs raw socket access (CAP_NET_RAW): without it every UDP probe "
                                     "has a source port of its own; --protocol icmp works");
        if (cfg.protocol == TraceConfig::ICMP && !trace::ping_sockets_allowed(address))
            throw std::runtime_error("ICMP traceroute without CAP_NET_RAW needs ping sockets "
                                     "(net.ipv4.ping_group_range must include your group); --protocol udp needs neither");
    }

    // No route (e.g. --ipv6 without an IPv6 uplink): fail before the table.
    trace::check_route(address, cfg.protocol == TraceConfig::ICMP ? std::uint16_t{33434} : static_cast<std::uint16_t>(cfg.dst_port));

    if (cfg.filter_map) {
        trace_filter_map(target, target_ip, address, cfg);
        return;
    }

    print_header("Traceroute · " + sanitize(target));
    std::cout << "  " << target_ip << "  " << proto_label(cfg.protocol);
    if (cfg.protocol != TraceConfig::ICMP) std::cout << "  port " << cfg.dst_port;
    std::cout << "  " << cfg.max_hops << " hops  " << cfg.queries_per_hop << " probes/hop  " << cfg.timeout_ms
              << " ms timeout  " << cfg.probe_interval_ms << " ms interval  " << cfg.rate << " probes/s\n";
    if (cfg.unprivileged)
        std::cout << "  unprivileged mode (no CAP_NET_RAW): no MPLS labels, interface data or middlebox checks"
                  << (cfg.protocol == TraceConfig::UDP ? "; a source port per probe, load balancers may mix paths" : "")
                  << '\n';
    std::cout << '\n';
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
    LiveBlock live;
    std::optional<KeyInput> keys;  // the continuous mode's, while it runs
    bool paused = false;
    bool redraw = false;
    bool names = cfg.resolve_dns;
    bool monitor_header = false;
    bool monitor_done = false;
    const auto start_monitor = [&] {
        if (monitor_header) return;
        monitor_header = true;
        if (!monitor_done && terminal::interactive()) keys.emplace();
        const bool typed = keys && keys->active();
        std::cout << "\n  Continuous mode, one round per " << cfg.probe_interval_ms << " ms"
                  << (cfg.cycles == 0U ? std::string(typed ? ", q or Ctrl-C ends it" : ", Ctrl-C ends it")
                                       : ", " + std::to_string(cfg.cycles) + " rounds")
                  << "\n\n"
                  << std::flush;
    };
    const trace::MonitorSink monitor_sink = [&](const trace::MonitorReport& report) {
        start_monitor();
        if (!terminal::interactive()) return trace::MonitorAction::Continue;
        trace::MonitorAction action = trace::MonitorAction::Continue;
        bool changed = redraw;  // the view changed: draw once even while paused
        redraw = false;
        for (const char key : keys ? keys->take() : std::string()) {
            if (key == '\033') break;  // an escape sequence (arrows, F keys): its letters are not keys
            switch (key) {
                case 'q': case 'Q': action = trace::MonitorAction::Stop; break;
                case 'r': case 'R': if (action != trace::MonitorAction::Stop) action = trace::MonitorAction::Reset; break;
                case 'p': case 'P': paused = !paused; changed = true; break;
                case 'n': case 'N': names = cfg.resolve_dns && !names; changed = true; break;
                default: break;
            }
        }
        if (action == trace::MonitorAction::Stop) return action;
        // The reset happens after this refresh: show its result on the next one.
        if (action == trace::MonitorAction::Reset) redraw = true;
        // A reset shows on the next refresh; a paused table stays as it is.
        if (paused && !changed && action == trace::MonitorAction::Continue && live.drawn()) return action;
        TraceConfig shown = cfg;
        shown.resolve_dns = names;
        const auto columns = static_cast<std::size_t>(std::max(term_width(), 1));
        auto lines = monitor_table(shown, report, address_width, columns);
        if (keys && keys->active()) {
            std::string help = paused ? "  paused: p resumes, r resets, q quits" : "  keys: q quit  p pause  r reset statistics";
            if (cfg.resolve_dns && !paused) help += "  n names";
            help.resize(std::min(help.size(), columns - 1U));
            lines.push_back("");
            lines.push_back(std::move(help));
        }
        live.draw(std::move(lines), columns);
        return action;
    };
    const trace::TraceOutcome outcome =
        trace::run_trace(make_request(cfg, address), sink, g_cancel_token.cancelled, monitor_sink);
    monitor_done = true;
    keys.reset();  // the terminal's own settings again
    if (outcome.monitor) {
        start_monitor();
        live.clear();
        for (const auto& line : monitor_table(cfg, *outcome.monitor, address_width, 0)) std::cout << line << '\n';
    }

    const TraceRun run = to_run(cfg, target_ip, outcome);
    const TraceReport& info = run.info;
    std::optional<TraceDiff> diff;
    if (earlier) {
        diff = compare_traces(TraceRun{*earlier->trace_info, earlier->trace}, run);
        diff->baseline = earlier->start_time;
    }
    store_run(run, std::nullopt, diff);

    std::vector<TraceHop> traced;  // the continuous mode has replaced the trace's own rows in the report
    for (const auto& row : outcome.rows) traced.push_back(to_trace_hop(row, cfg.detect_mtu));
    std::cout << "\n  " << printed << " hops  " << timeouts << " timeouts  "
              << outcome_text(outcome, traced, cfg.gap_limit) << '\n';
    const std::string path_mtu = trace_path_mtu_text(info);
    if (!path_mtu.empty()) std::cout << "  " << sanitize(path_mtu) << '\n';
    for (const auto& line : trace_paths_lines(info.paths)) std::cout << "  " << line << '\n';
    if (outcome.counters.late > 0U)
        std::cout << "  " << outcome.counters.late << " late replies (after their hop was shown; counted in the report)\n";
    if (outcome.serial_mode)
        std::cout << "  open UDP port: hops after the last router were probed one at a time\n";
    if (!outcome.enrich_error.empty())
        std::cout << "  name and AS lookups unavailable: " << sanitize(outcome.enrich_error) << '\n';
    for (const auto& line : trace_monitor_lines(info.monitor)) std::cout << "  " << line << '\n';
    if (cfg.continuous && !outcome.monitor && outcome.reason != trace::StopReason::Cancelled && outcome.reason != trace::StopReason::Error)
        std::cout << "  nothing to monitor: no hop answered\n";
    print_analysis(info.analysis);
    if (diff) {
        std::cout << '\n';
        for (const auto& line : trace_diff_lines(*diff)) std::cout << "  " << line << '\n';
    }
    std::cout << std::flush;
    LOG_INFO("traceroute", "done target=" + sanitize(target) + " hops=" + std::to_string(printed) +
                               " stop=" + trace::stop_reason_name(outcome.reason));
    if (outcome.reason == trace::StopReason::Error)
        throw std::runtime_error("traceroute stopped: " + sanitize(outcome.error));
    // The trace itself is complete and stored, but not all that was asked for.
    if (!outcome.paths_error.empty()) throw std::runtime_error("path search failed: " + sanitize(outcome.paths_error));
    if (outcome.monitor && !outcome.monitor->error.empty())
        throw std::runtime_error("continuous mode ended early: " + sanitize(outcome.monitor->error));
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

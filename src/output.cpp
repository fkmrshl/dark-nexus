#include "output.hpp"
#include "trace_compare.hpp"
#include "atomic_file.hpp"
#include "security.hpp"
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <iomanip>
#include <cstdlib>
#include <curl/curl.h>
#include <fcntl.h>
#include <filesystem>
#include <array>
#include <cstdint>
#include <ctime>
#include <limits>
#include <map>
#include <sstream>
#include <string_view>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

std::string trace_path_mtu_text(const TraceReport& info) {
    const TracePathMtu& m = info.path_mtu;
    if (m.status.empty() || m.status == "skipped") return "";
    const std::string where = (info.reached && m.ttl >= info.destination_ttl) || m.ttl <= 0 ? std::string() : " up to hop " + std::to_string(m.ttl);
    if (m.status == "incomplete") return "Path MTU not determined: the search was cut short";
    if (m.status == "unknown" || m.mtu <= 0) return "Path MTU unknown: large probes got no answer";
    // Exact when a router named it, the interface sets it or the next size failed.
    const bool named = std::any_of(m.limits.begin(), m.limits.end(),
                                   [&](const TraceMtuLimit& limit) { return limit.mtu == m.mtu; });
    std::string text = "Path MTU " + std::to_string(m.mtu);
    if (!named && m.mtu != m.interface_mtu && m.failed > m.mtu + 1) text += "-" + std::to_string(m.failed - 1);
    text += where;
    if (m.status == "black_hole") return text + ": larger packets vanish without an ICMP error";
    if (m.mtu == m.interface_mtu) return text + " (the interface MTU)";
    for (auto it = m.limits.rbegin(); it != m.limits.rend(); ++it) {
        if (it->mtu != m.mtu && it->mtu != 0) continue;
        return text + (it->ttl > 0 ? " (limited after hop " + std::to_string(it->ttl) + ")"
                                   : " (limited by " + sanitize_display(it->addr) + ")");
    }
    return text;
}

std::vector<TraceFinding> trace_display_findings(const std::vector<TraceFinding>& findings) {
    std::vector<int> hops;
    for (const auto& f : findings)
        if (f.kind == "rate_limited" && f.ttl > 0) hops.push_back(f.ttl);
    if (hops.size() < 2U) return findings;
    std::string list;
    for (std::size_t i = 0; i < hops.size(); ++i)
        list += (i == 0U ? "" : i + 1U == hops.size() ? " and " : ", ") + std::to_string(hops[i]);
    std::vector<TraceFinding> out;
    bool merged = false;
    for (const auto& f : findings) {
        if (f.kind != "rate_limited" || f.ttl <= 0) {
            out.push_back(f);
        } else if (!merged) {
            merged = true;
            out.push_back(TraceFinding{0, "rate_limited", "info",
                                       "Hops " + list + " leave more probes unanswered than later hops: these routers limit or "
                                       "deprioritize their own ICMP replies; the excess is not packet loss."});
        }
    }
    return out;
}

std::vector<std::string> trace_paths_lines(const TracePaths& p) {
    if (p.status.empty() || p.status == "skipped") return {};
    if (p.status == "failed") return {"Paths: search failed: " + sanitize_display(p.error)};
    if (std::all_of(p.hops.begin(), p.hops.end(), [](const TracePathHop& h) { return h.nodes.empty(); }))
        return {"Paths: no hop answered the search"};
    std::vector<std::string> lines;
    std::string first;
    const bool several = std::any_of(p.hops.begin(), p.hops.end(), [](const TracePathHop& h) { return h.nodes.size() > 1U; });
    // A lower bound: a flow without an answer at some hop may have taken one more route.
    if (several) first = "Paths: at least " + std::to_string(p.routes) + " routes seen with " + std::to_string(p.flows) + " flows";
    else first = "Paths: one route for all " + std::to_string(p.flows) + " flows, no load balancing seen";
    if (p.status != "complete") first += " (incomplete)";
    lines.push_back(std::move(first));
    std::size_t width = 0;
    for (const auto& hop : p.hops)
        if (hop.nodes.size() > 1U)
            for (const auto& node : hop.nodes) width = std::max(width, sanitize_display(node.addr).size());
    for (const auto& hop : p.hops) {
        if (hop.nodes.size() < 2U) continue;
        bool head = true;
        for (const auto& node : hop.nodes) {
            std::string label = "hop " + std::to_string(hop.ttl);
            if (!head) label.assign(label.size(), ' ');
            std::string addr = sanitize_display(node.addr);
            if (addr.size() < width) addr.append(width - addr.size(), ' ');
            std::string line = "  " + label + "  " + addr + "  " + std::to_string(node.flows) + "/" + std::to_string(hop.flows) + " flows";
            if (node.reached) line += "  target";
            for (std::size_t i = 0; i < node.next.size(); ++i) line += (i == 0U ? "  -> " : ", ") + sanitize_display(node.next[i]);
            if (!node.hostname.empty()) line += "  " + sanitize_display(node.hostname);
            if (!node.asn.empty()) line += "  " + sanitize_display(node.asn);
            lines.push_back(std::move(line));
            head = false;
        }
    }
    return lines;
}

std::vector<std::string> trace_filter_lines(const TraceFilterMap& map) {
    std::vector<std::string> lines;
    const auto pad = [](std::string text, std::size_t width) {
        if (text.size() < width) text.append(width - text.size(), ' ');
        return text;
    };
    // Per hop the first address any protocol met: the target's, else a router's
    // own, and only then that of a router that refused the probe.
    std::map<int, std::string> addresses;
    for (const int rank : {0, 1, 2}) {
        for (const auto& run : map.runs) {
            for (const auto& hop : run.hops) {
                std::string& known = addresses[hop.ttl];
                if (known.empty() && rank == (hop.reached ? 0 : hop.annotation.empty() ? 1 : 2)) known = hop.addr;
            }
        }
    }
    std::size_t width = 7;
    for (const auto& entry : addresses) width = std::max(width, sanitize_display(entry.second).size());
    std::string head = pad("HOP", 5) + pad("ADDRESS", width + 2U);
    for (const auto& run : map.runs) head += pad(sanitize_display(trace_run_label(run.protocol, run.port)), 11);
    lines.push_back(std::move(head));
    for (const auto& [ttl, addr] : addresses) {
        std::string line = pad(std::to_string(ttl), 5) + pad(addr.empty() ? "*" : sanitize_display(addr), width + 2U);
        for (const auto& run : map.runs) {
            const int row = ttl;
            const auto hop = std::find_if(run.hops.begin(), run.hops.end(), [row](const TraceFilterHop& h) { return h.ttl == row; });
            std::string cell = "-";  // this run ended before the hop
            if (hop != run.hops.end()) {
                if (!hop->annotation.empty()) cell = sanitize_display(hop->annotation, 9U);
                else if (hop->reached) cell = "target";
                else if (hop->addr.empty()) cell = "*";
                else cell = hop->addr == addr ? "ok" : "other";
            }
            line += pad(cell, 11);
        }
        lines.push_back(std::move(line));
    }
    for (auto& line : lines) line.erase(line.find_last_not_of(' ') + 1U);
    lines.push_back("");
    lines.push_back("Filter map: " + sanitize_display(map.summary));
    for (const auto& finding : map.findings) lines.push_back("  ! " + sanitize_display(finding));
    return lines;
}

std::vector<std::string> trace_monitor_lines(const TraceMonitorReport& m) {
    if (m.cycles == 0U && m.error.empty()) return {};
    std::ostringstream head;
    head << "Monitored " << m.cycles << (m.cycles == 1U ? " cycle" : " cycles") << " in " << std::fixed << std::setprecision(0)
         << (std::isfinite(m.seconds) ? m.seconds : 0.0) << " s: ";
    if (m.change_count == 0U) head << "no route changes";
    else head << m.change_count << (m.change_count == 1U ? " route change" : " route changes");
    std::vector<std::string> lines = {head.str()};
    constexpr std::size_t kShown = 20;
    for (std::size_t i = 0; i < m.changes.size() && i < kShown; ++i) {
        const auto& c = m.changes[i];
        lines.push_back("  cycle " + std::to_string(c.cycle) + ": hop " + std::to_string(c.ttl) + " changed from " +
                        sanitize_display(c.before) + " to " + sanitize_display(c.after));
    }
    if (m.change_count > std::min(m.changes.size(), kShown))
        lines.push_back("  and " + std::to_string(m.change_count - std::min(m.changes.size(), kShown)) + " more");
    if (!m.error.empty()) lines.push_back("  ended early: " + sanitize_display(m.error));
    return lines;
}

std::vector<std::string> trace_diff_lines(const TraceDiff& diff) {
    std::vector<std::string> lines = {"Compared with the trace of " +
                                      (diff.baseline.empty() ? std::string("unknown date") : sanitize_display(diff.baseline)) +
                                      ": " + sanitize_display(diff.summary)};
    for (const auto& c : diff.changes) lines.push_back("  - " + sanitize_display(c.text));
    return lines;
}

ScanResult load_trace_report(const std::string& path) {
    constexpr std::size_t kMaxBytes = 64U * 1024U * 1024U;
    const std::string shown = sanitize_display(path);
    const auto refuse = [&](const char* why) { throw std::runtime_error("cannot read the earlier trace: " + shown + why); };
    // Not blocking: the name may lead to a FIFO.
    const FdGuard fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    struct stat status{};
    if (fd.get() < 0) refuse("");
    if (::fstat(fd.get(), &status) != 0 || !S_ISREG(status.st_mode)) refuse(" is not a regular file");
    if (::fcntl(fd.get(), F_SETFL, 0) != 0) refuse("");  // a network file may take time
    std::string text;
    std::array<char, 65536> chunk{};
    while (text.size() <= kMaxBytes) {  // the size a file reports may be wrong
        const ssize_t got = ::read(fd.get(), chunk.data(), chunk.size());
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) refuse("");
        if (got == 0) break;
        text.append(chunk.data(), static_cast<std::size_t>(got));
    }
    if (text.size() > kMaxBytes) refuse(" is larger than 64 MiB");
    ScanResult result;
    try {
        result = json::parse(text).get<ScanResult>();
    } catch (const json::exception&) {
        throw std::runtime_error("cannot read the earlier trace: " + shown + " is not a JSON report of this tool");
    }
    if (result.trace.empty()) refuse(" has no trace in it");
    if (!result.trace_info) refuse(" was written by an older version, without the details a comparison needs");
    return result;
}

std::vector<std::string> trace_extension_lines(const TraceResponder& r) {
    std::vector<std::string> lines;
    if (!r.mpls.empty()) {
        std::string line = "MPLS ";
        for (std::size_t i = 0; i < r.mpls.size(); ++i) {
            const TraceMplsLabel& entry = r.mpls[i];
            if (i != 0) line += ", ";
            line += "L=" + std::to_string(entry.label) + " TC=" + std::to_string(entry.tc) +
                    " S=" + (entry.bottom ? "1" : "0") + " TTL=" + std::to_string(entry.ttl);
        }
        lines.push_back(std::move(line));
    }
    for (const TraceInterfaceInfo& info : r.interfaces) {
        std::string role;
        if (info.role == "incoming") role = "in";
        else if (info.role == "sub-ip") role = "sub-ip";
        else if (info.role == "outgoing") role = "out";
        else if (info.role == "next-hop") role = "next-hop";
        else role = sanitize_display(info.role);
        std::string line = "if " + role + ":";
        if (!info.name.empty()) line += " " + sanitize_display(info.name, 63U);
        if (info.ifindex >= 0) line += " #" + std::to_string(info.ifindex);
        if (!info.addr.empty()) line += " " + sanitize_display(info.addr);
        if (info.mtu >= 0) line += " mtu " + std::to_string(info.mtu);
        lines.push_back(std::move(line));
    }
    return lines;
}

namespace {

constexpr std::size_t kMaxUnshortenedDomain = 228;
constexpr std::size_t kMaxShortenedHead = 192;

std::string lower_ascii_text(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}

std::string http_scheme_label(const std::string& url) {
    const std::string lower = lower_ascii_text(url);
    if (lower.rfind("https://", 0) == 0) return "HTTPS";
    if (lower.rfind("http://", 0) == 0) return "HTTP";
    return "HTTP";
}

std::string classify_http_issue(const SubdomainHttpObservation& obs) {
    if (obs.cancelled) return "cancelled";

    const std::string clean_err = sanitize_display(obs.error, 80U);
    const bool timed_out = obs.timed_out || obs.transport_code == CURLE_OPERATION_TIMEDOUT;

    if (obs.http_code > 0) {
        if (obs.truncated && !obs.headers_complete) return "headers truncated at local limit";
        if (obs.truncated) return "body truncated at local limit";
        if (timed_out && !obs.headers_complete) return "header timeout";
        if (timed_out) return "body timeout";
        if (!obs.headers_complete) return "incomplete headers";
        if (clean_err.empty()) return "transfer incomplete";
        return "transfer incomplete: " + clean_err;
    }

    if (timed_out) return "timeout";
    if (obs.truncated && !obs.headers_complete) return "headers truncated at local limit";
    switch (obs.transport_code) {
        case CURLE_PEER_FAILED_VERIFICATION:
        case CURLE_SSL_ISSUER_ERROR:
        case CURLE_SSL_INVALIDCERTSTATUS:
            return "TLS certificate verification failed";
        case CURLE_SSL_PINNEDPUBKEYNOTMATCH:
            return "TLS peer public key mismatch";
        case CURLE_SSL_CERTPROBLEM:
            return "TLS local certificate error";
        case CURLE_SSL_CACERT_BADFILE:
            return "TLS CA file error";
        case CURLE_SSL_ENGINE_NOTFOUND:
        case CURLE_SSL_ENGINE_SETFAILED:
        case CURLE_SSL_ENGINE_INITFAILED:
        case CURLE_SSL_CIPHER:
            return clean_err.empty() ? "TLS configuration error" : clean_err;
        case CURLE_SSL_CONNECT_ERROR:
            return "TLS handshake failed";
        case CURLE_COULDNT_CONNECT:
            return clean_err.empty() ? "could not connect" : clean_err;
    }
    if (!clean_err.empty()) return clean_err;
    return "request failed";
}
std::filesystem::path normalized_entry_fs_path(const std::filesystem::path& raw_path) {
    std::error_code ec;
    const auto absolute = std::filesystem::absolute(raw_path, ec);
    const auto base = ec ? raw_path : absolute;
    const auto name = base.filename();
    if (!name.empty() && name != "." && name != "..") {
        const auto parent = base.parent_path();
        if (!parent.empty()) {
            ec.clear();
            const auto canonical_parent = std::filesystem::weakly_canonical(parent, ec);
            const auto resolved_parent = ec ? parent.lexically_normal() : canonical_parent;
            return (resolved_parent / name).lexically_normal();
        }
        return base.lexically_normal();
    }
    ec.clear();
    const auto canonical = std::filesystem::weakly_canonical(base, ec);
    return (ec ? base : canonical).lexically_normal();
}

std::filesystem::path resolved_target_fs_path(const std::filesystem::path& raw_path) {
    auto current = normalized_entry_fs_path(raw_path);
    for (int depth = 0; depth < 40; ++depth) {
        std::error_code ec;
        const auto status = std::filesystem::symlink_status(current, ec);
        if (ec || status.type() != std::filesystem::file_type::symlink) break;
        const auto target = std::filesystem::read_symlink(current, ec);
        if (ec) break;
        const auto next = target.is_absolute() ? target : (current.parent_path() / target);
        current = normalized_entry_fs_path(next);
    }
    return current;
}

bool needs_csv_text_prefix(const std::string& value) {
    // Some spreadsheet importers trim leading spaces or normalize fullwidth operators.
    const auto start = value.find_first_not_of(' ');
    if (start == std::string::npos) return false;
    const auto first = static_cast<unsigned char>(value[start]);
    if (first < 0x20 || first == '=' || first == '+' || first == '-' || first == '@') return true;
    for (const char* prefix : {u8"＝", u8"＋", u8"－", u8"＠", u8"\uFEFF", u8"\u3000"})
        if (value.compare(start, std::char_traits<char>::length(prefix), prefix) == 0) return true;
    return false;
}

std::string csv(std::string value) {
    if (needs_csv_text_prefix(value)) value.insert(0, 1, '\'');
    if (value.find_first_of(",\"\r\n") == std::string::npos) return value;
    std::string result = "\"";
    for (const char c : value) result += c == '"' ? "\"\"" : std::string(1, c);
    return result + '"';
}

void csv_row(std::ostream& out, const std::string& type, const ScanResult& result,
             const std::string& identifier, const std::string& value, const json& details) {
    out << csv(type) << ',' << csv(result.target) << ',' << csv(identifier) << ','
        << csv(value) << ',' << csv(details.dump(-1, ' ', false, json::error_handler_t::replace)) << '\n';
}

// One row per open port; a host without open ports gets a row of its own.
void write_network_scan_csv(const ScanResult& result, const NetworkScanReport& scan, std::ostream& out) {
    for (const auto& host : scan.hosts) {
        json details = host;
        details.erase("ports");
        if (host.ports.empty()) csv_row(out, "network_host", result, host.ip, host.hostname, details);
        for (const auto& port : host.ports) {
            details["port"] = port.port;
            details["banner"] = port.banner;
            csv_row(out, "network_port", result, host.ip + ":" + std::to_string(port.port), port.service, details);
        }
    }
}

void write_csv_report(const ScanResult& result, std::ostream& out) {
    out << "record_type,target,identifier,value,details\n";
    json metadata = {{"schema_version", result.schema_version}, {"resolved_ip", result.resolved_ip},
                     {"start_time", result.start_time}, {"end_time", result.end_time},
                     {"duration_ms", result.duration_ms}, {"status", result.status}};
    if (OutputWriter::has_subdomain_report_data(result)) {
        metadata["subdomain_dns"] = result.subdomain_dns;
        metadata["subdomain_counts"] = {{"resolved", result.subdomains.size()},
                                        {"candidates", result.subdomain_candidates.size()},
                                        {"total", result.subdomains.size() + result.subdomain_candidates.size()}};
        metadata["subdomain_coverage"] = OutputWriter::subdomain_coverage(result);
    }
    if (result.port_scan) metadata["port_scan"] = *result.port_scan;
    if (result.network_scan)
        metadata["network_scan"] = {{"subnet", result.network_scan->subnet},
                                    {"probed_ports", result.network_scan->probed_ports},
                                    {"host_count", result.network_scan->hosts.size()}};
    if (result.trace_info) metadata["trace_info"] = *result.trace_info;
    if (result.trace_filter) metadata["trace_filter"] = *result.trace_filter;
    if (result.trace_diff) metadata["trace_diff"] = *result.trace_diff;
    csv_row(out, "metadata", result, result.scan_type, result.tool_version, metadata);
    for (const auto& error : result.errors)
        csv_row(out, "error", result, "", error, json::object());
    for (const auto& warning : result.warnings)
        csv_row(out, "warning", result, "", warning, json::object());
    if (!result.geo_country.empty() || !result.geo_city.empty())
        csv_row(out, "geo", result, result.resolved_ip, result.geo_country,
                {{"city", result.geo_city}, {"isp", result.geo_isp}, {"as", result.geo_as},
                 {"proxy", result.proxy}, {"hosting", result.hosting}});
    if (!result.os_guess.empty()) csv_row(out, "os", result, result.resolved_ip, result.os_guess, json::object());
    for (const auto& port : result.ports)
        csv_row(out, "port", result, std::to_string(port.port), port.service, json(port));
    if (result.network_scan) write_network_scan_csv(result, *result.network_scan, out);
    for (const auto& subdomain : result.subdomains)
        csv_row(out, "subdomain", result, subdomain.sub, subdomain.title, json(subdomain));
    for (const auto& candidate : result.subdomain_candidates)
        csv_row(out, "subdomain_candidate", result, candidate.sub, candidate.dns_status, json(candidate));
    for (const auto& hop : result.trace)
        csv_row(out, "trace", result, std::to_string(hop.ttl), hop.addr, json(hop));
    for (const auto& record : result.dns_records)
        csv_row(out, "dns", result, "", record, json::object());
    for (const auto& record : result.whois_records)
        csv_row(out, "whois", result, "", record, json::object());
}

std::string trace_loss_text(double pct) {
    if (!(pct > 0.0)) return "0%";
    if (pct >= 100.0) return "100%";
    return std::to_string(std::lround(pct)) + "%";
}

std::string trace_avg_text(double ms) {
    std::ostringstream text;
    text << std::fixed << std::setprecision(2) << ms;
    return text.str();
}

std::string trace_stop_text(const TraceReport& info, const std::vector<TraceHop>& trace) {
    if (info.stop_reason == "destination")
        return "destination reached at hop " + std::to_string(info.destination_ttl);
    if (info.stop_reason == "unreachable") {
        // The stop row is the last annotated one (normally the last row).
        for (auto it = trace.rbegin(); it != trace.rend(); ++it)
            if (!it->annotation.empty())
                return "unreachable " + sanitize_display(it->annotation) + " at hop " + std::to_string(it->ttl);
        return "unreachable";
    }
    if (info.stop_reason == "gap_limit") return std::to_string(info.gap_limit) + " silent hops";
    if (info.stop_reason == "max_hops") return "max hops reached";
    if (info.stop_reason == "target_lost") return "the destination was reached but does not answer any more";
    if (info.stop_reason == "cancelled") return "interrupted";
    if (info.stop_reason == "error") return "error: " + sanitize_display(info.error);
    return sanitize_display(info.stop_reason);
}

void write_extension_lines(const TraceResponder& responder, std::ostream& out) {
    for (const auto& line : trace_extension_lines(responder)) out << "      " << line << '\n';
}

void write_trace_text(const ScanResult& r, std::ostream& out) {
    out << "\nTrace";
    if (r.trace_info) {
        out << "  " << sanitize_display(r.trace_info->protocol) << " to " << sanitize_display(r.trace_info->address)
            << ", " << trace_stop_text(*r.trace_info, r.trace);
    }
    out << '\n';
    for (const auto& hop : r.trace) {
        out << hop.ttl;
        const bool silent = hop.received == 0 && hop.addr.empty();
        if (silent) {
            out << "  *";
            if (!hop.annotation.empty()) out << "  " << sanitize_display(hop.annotation);
            out << '\n';
        } else {
            out << "  " << sanitize_display(hop.addr);
            if (!hop.hostname.empty()) out << "  " << sanitize_display(hop.hostname);
            out << "  " << trace_avg_text(hop.avg_rtt_ms) << " ms  loss " << trace_loss_text(hop.loss_pct);
            if (!hop.asn.empty()) out << "  " << sanitize_display(hop.asn);
            if (!hop.annotation.empty()) out << "  " << sanitize_display(hop.annotation);
            if (hop.mtu != 0) out << "  MTU " << hop.mtu;
            out << '\n';
            if (!hop.responders.empty()) write_extension_lines(hop.responders.front(), out);
        }
        // The hop line shows the primary responder (the first one); list the rest.
        for (std::size_t i = silent ? 0U : 1U; i < hop.responders.size(); ++i) {
            const TraceResponder& responder = hop.responders[i];
            out << "    " << sanitize_display(responder.addr);
            if (!responder.hostname.empty()) out << "  " << sanitize_display(responder.hostname);
            out << "  " << trace_avg_text(responder.avg_rtt_ms) << " ms";
            if (!responder.asn.empty()) out << "  " << sanitize_display(responder.asn);
            out << '\n';
            write_extension_lines(responder, out);
        }
    }
    if (r.trace_info) {
        const std::string path_mtu = trace_path_mtu_text(*r.trace_info);
        if (!path_mtu.empty()) out << path_mtu << '\n';
        for (const auto& line : trace_paths_lines(r.trace_info->paths)) out << line << '\n';
        for (const auto& line : trace_monitor_lines(r.trace_info->monitor)) out << line << '\n';
    }
    if (r.trace_filter) {
        for (const auto& line : trace_filter_lines(*r.trace_filter)) out << line << '\n';
    }
    if (r.trace_info && !r.trace_info->analysis.verdict.empty()) {
        const TraceAnalysis& analysis = r.trace_info->analysis;
        out << "Analysis (" << sanitize_display(analysis.verdict) << "): " << sanitize_display(analysis.summary) << '\n';
        for (const auto& finding : trace_display_findings(analysis.findings)) {
            // "  hop 3 [warning]: text", "  hop 2: text"; whole-trace findings: "  text".
            std::string label = finding.ttl > 0 ? "hop " + std::to_string(finding.ttl) : std::string();
            if (finding.severity == "warning") label += label.empty() ? "[warning]" : " [warning]";
            out << "  " << (label.empty() ? std::string() : label + ": ") << sanitize_display(finding.text) << '\n';
        }
    }
    if (r.trace_diff) {
        for (const auto& line : trace_diff_lines(*r.trace_diff)) out << line << '\n';
    }
}

void write_port_scan_text(const PortScanReport& scan, std::ostream& out) {
    const auto write_ports = [&](const char* label, const std::vector<int>& ports) {
        out << "  " << label << " (" << ports.size() << "):";
        for (const int port : ports) out << ' ' << port;
        out << '\n';
    };
    out << "\nPort scan (" << sanitize_display(scan.protocol) << ")\n"
        << "  Scanned: " << scan.scanned_count << '\n'
        << "  Open: " << scan.open_count << '\n';
    write_ports(scan.protocol == "udp" ? "Open|filtered" : "Filtered", scan.filtered_ports);
    write_ports("Probe errors", scan.error_ports);
    out << "  Scan time: " << scan.total_time_s << " s\n"
        << "  Speed: " << scan.ports_per_sec << " ports/sec\n";
}

void write_network_scan_text(const NetworkScanReport& scan, std::ostream& out) {
    out << "\nNetwork scan (" << sanitize_display(scan.subnet) << ")\n  Hosts: " << scan.hosts.size() << '\n';
    for (const auto& host : scan.hosts) {
        out << sanitize_display(host.ip);
        if (!host.hostname.empty()) out << "  [" << sanitize_display(host.hostname) << ']';
        out << "  OS: " << sanitize_display(host.os_guess) << "  found by: " << sanitize_display(host.found_by)
            << "  ports checked: " << host.ports_checked << '/' << scan.probed_ports.size() << '\n';
        for (const auto& port : host.ports)
            out << "  " << port.port << "/tcp  " << sanitize_display(port.service)
                << "  " << sanitize_display(port.banner) << '\n';
    }
}

void write_port_text(const PortEntry& p, std::ostream& out) {
    const auto write_field = [&](const char* label, const std::string& value) {
        if (!value.empty()) out << "  " << label << ": " << sanitize_display(value) << '\n';
    };
    const auto yes_no = [](bool value) { return value ? "yes" : "no"; };
    out << p.port << '/' << sanitize_display(p.protocol) << "  " << sanitize_display(p.service)
        << "  " << sanitize_display(p.version) << "  " << sanitize_display(p.banner) << '\n';
    write_field("Risk", p.risk);
    out << "  Latency: " << p.latency_ms << " ms\n";
    if (p.tls) {
        out << "  TLS: yes\n";
        write_field("TLS version", p.tls_version);
        write_field("TLS CN", p.tls_cn);
        write_field("TLS cipher", p.tls_cipher);
        write_field("TLS issuer", p.tls_issuer);
        write_field("TLS expiry", p.tls_expiry);
        for (const auto& name : p.tls_sans) write_field("TLS SAN", name);
        out << "  TLS expired: " << yes_no(p.tls_expired) << '\n'
            << "  TLS self-signed: " << yes_no(p.tls_self_signed) << '\n';
    }
    if (p.http) {
        out << "  HTTP status: " << p.http_status_code << '\n';
        write_field("HTTP server", p.http_server);
        write_field("HTTP powered by", p.http_powered_by);
        write_field("HTTP title", p.http_title);
        write_field("HTTP redirect", p.http_redirect_location);
        out << "  HTTP HSTS: " << yes_no(p.http_hsts) << '\n'
            << "  HTTP CSP: " << yes_no(p.http_csp) << '\n'
            << "  HTTP X-Frame-Options: " << yes_no(p.http_x_frame) << '\n';
        for (const auto& path : p.http_interesting_paths) write_field("HTTP interesting path", path);
    }
    for (const auto& hint : p.vulns) write_field("Vulnerability hint", hint);
}

void write_text_report(const ScanResult& r, std::ostream& out) {
    out << "Dark Nexus / " << sanitize_display(r.scan_type) << '\n'
        << "Target: " << sanitize_display(r.target) << '\n'
        << "Resolved IP: " << sanitize_display(r.resolved_ip) << '\n'
        << "Started: " << sanitize_display(r.start_time) << "\nEnded: " << sanitize_display(r.end_time)
        << "\nDuration: " << r.duration_ms << " ms\n"
        << "Status: " << sanitize_display(r.status) << '\n';
    if (r.scan_type == "subdomain") {
        const auto& skip = r.subdomain_dns.skipped_candidates;
        const uint64_t unchecked = skip.probe_failure + skip.inconclusive +
            skip.unprobeable + skip.scope_limit;
        const auto coverage = OutputWriter::subdomain_coverage(r);
        out << "Coverage: " << coverage.at("status").get<std::string>()
            << " (checked=" << r.subdomain_dns.candidate_checks
            << " incomplete=" << r.subdomain_dns.incomplete_checks
            << " unchecked_skipped=" << unchecked
            << " [probe_failure=" << skip.probe_failure
            << " inconclusive=" << skip.inconclusive
            << " unprobeable=" << skip.unprobeable
            << " scope_limit=" << skip.scope_limit << ']'
            << " wildcard_filtered=" << skip.wildcard << ")\n";
    }
    for (const auto& error : r.errors) out << "Error: " << sanitize_display(error) << '\n';
    for (const auto& warning : r.warnings) out << "Warning: " << sanitize_display(warning) << '\n';
    if (!r.geo_country.empty() || !r.geo_city.empty())
        out << "\nLocation: " << sanitize_display(r.geo_country) << ", " << sanitize_display(r.geo_city)
            << "\nISP: " << sanitize_display(r.geo_isp) << "\nAS: " << sanitize_display(r.geo_as) << '\n';
    if (!r.os_guess.empty()) out << "\nOS: " << sanitize_display(r.os_guess) << '\n';
    if (r.port_scan) write_port_scan_text(*r.port_scan, out);
    if (r.network_scan) write_network_scan_text(*r.network_scan, out);
    if (!r.ports.empty()) {
        out << "\nPorts\n";
        for (const auto& p : r.ports) write_port_text(p, out);
    }
    if (!r.subdomains.empty()) {
        out << "\nSubdomains\n";
        for (const auto& s : r.subdomains) {
            out << sanitize_display(s.sub);
            for (const auto& ip : s.ips) out << "  " << sanitize_display(ip);
            for (const auto& ip : s.ipv6) out << "  " << sanitize_display(ip);
            if (s.ipv4_status == "failed")
                out << "  [IPv4 lookup failed" << (s.ipv4_error.empty() ? "" : ": " + sanitize_display(s.ipv4_error)) << ']';
            if (s.ipv6_status == "failed")
                out << "  [IPv6 lookup failed" << (s.ipv6_error.empty() ? "" : ": " + sanitize_display(s.ipv6_error)) << ']';
            if (s.wildcard_match) out << "  [possible wildcard]";
            const auto http_summary = OutputWriter::summarize_subdomain_http(s.http_observations, s.http_code);
            if (http_summary.has_status) out << "  " << http_summary.status_token;
            if (!http_summary.note.empty()) out << "  " << http_summary.note;
            out << "  " << sanitize_display(s.title) << '\n';
        }
    }
    if (!r.subdomain_candidates.empty()) {
        out << "\nUncertain subdomain candidates (excluded from resolved results)\n";
        for (const auto& s : r.subdomain_candidates) {
            out << sanitize_display(s.sub) << "  [" << sanitize_display(s.dns_status) << ']';
            for (const auto& ip : s.ips) out << "  " << sanitize_display(ip);
            for (const auto& ip : s.ipv6) out << "  " << sanitize_display(ip);
            if (s.ipv4_status == "failed")
                out << "  [IPv4 lookup failed" << (s.ipv4_error.empty() ? "" : ": " + sanitize_display(s.ipv4_error)) << ']';
            if (s.ipv6_status == "failed")
                out << "  [IPv6 lookup failed" << (s.ipv6_error.empty() ? "" : ": " + sanitize_display(s.ipv6_error)) << ']';
            out << '\n';
        }
    }
    if (!r.trace.empty() || r.trace_info) write_trace_text(r, out);
    if (!r.dns_records.empty()) {
        out << "\nDNS\n";
        for (const auto& record : r.dns_records) out << sanitize_display(record) << '\n';
    }
    if (!r.whois_records.empty()) {
        out << "\nWHOIS\n";
        for (const auto& record : r.whois_records) out << sanitize_display(record) << '\n';
    }
}
uint32_t rotr(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32u - n));
}

std::string sha256_prefix16(const std::string& input) {
    static constexpr std::array<uint32_t, 64> k = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    std::array<uint32_t, 8> h = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    std::vector<uint8_t> data;
    data.reserve(((input.size() + 9u + 63u) / 64u) * 64u);
    for (const char ch : input) data.push_back(static_cast<uint8_t>(static_cast<unsigned char>(ch)));
    const uint64_t bit_len = static_cast<uint64_t>(input.size()) * 8u;
    data.push_back(0x80u);
    while (data.size() % 64u != 56u) data.push_back(0u);
    for (int shift = 56; shift >= 0; shift -= 8)
        data.push_back(static_cast<uint8_t>((bit_len >> shift) & 0xffu));

    for (std::size_t offset = 0; offset < data.size(); offset += 64u) {
        std::array<uint32_t, 64> w{};
        for (std::size_t i = 0; i < 16u; ++i) {
            const std::size_t base = offset + i * 4u;
            w[i] = (static_cast<uint32_t>(data[base]) << 24) |
                   (static_cast<uint32_t>(data[base + 1u]) << 16) |
                   (static_cast<uint32_t>(data[base + 2u]) << 8) |
                   static_cast<uint32_t>(data[base + 3u]);
        }
        for (std::size_t i = 16u; i < 64u; ++i) {
            const uint32_t s0 = rotr(w[i - 15u], 7u) ^ rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
            const uint32_t s1 = rotr(w[i - 2u], 17u) ^ rotr(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
            w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (std::size_t i = 0; i < 64u; ++i) {
            const uint32_t S1 = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = hh + S1 + ch + k[i] + w[i];
            const uint32_t S0 = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(16);
    for (std::size_t i = 0; i < 2u; ++i) {
        for (int shift = 28; shift >= 0; shift -= 4)
            out.push_back(hex[(h[i] >> shift) & 0xfu]);
    }
    return out;
}
} // namespace

std::string OutputWriter::format_for(const std::string& path, const std::string& requested) {
    if (!requested.empty()) {
        if (requested != "json" && requested != "csv" && requested != "txt")
            throw std::invalid_argument("unsupported report format: " + requested);
        return requested;
    }
    if (path == "-") return "json";
    auto extension = std::filesystem::path(path).extension().string();
    std::transform(extension.begin(), extension.end(), extension.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (extension == ".json") return "json";
    if (extension == ".csv") return "csv";
    return "txt";
}

std::string OutputWriter::to_json_str(const ScanResult& result) {
    return json(result).dump(2, ' ', false, json::error_handler_t::replace);
}

bool OutputWriter::write_stream(const ScanResult& result, std::ostream& out, const std::string& format) {
    if (format == "json") out << to_json_str(result) << '\n';
    else if (format == "csv") write_csv_report(result, out);
    else if (format == "txt") write_text_report(result, out);
    else return false;
    out.flush();
    return out.good();
}

bool OutputWriter::write(const ScanResult& result, const std::string& path,
                         const std::string& format, std::string* error_out) {
    auto fail = [&](const std::string& message) {
        if (error_out) *error_out = message;
        return false;
    };
    if (error_out) error_out->clear();
    if (path.empty()) return fail("invalid output filename");
    if (is_subdomain_lock_path(path)) {
        return fail("output path is reserved for subdomain report locks: " + path);
    }
    if (result.subdomain_report_lock_failed ||
        (result.subdomain_report_lock && !result.subdomain_report_lock->matches(result.target))) {
        return fail("subdomain report lock does not match the publication destination");
    }
    if (is_subdomain_auto_report_path(path) &&
        (!result.subdomain_report_lock || !is_own_subdomain_auto_report_path(path, result.target))) {
        return fail("output path conflicts with a reserved automatic subdomain report path: " + path);
    }
    for (const auto& item : result.protected_inputs) {
        if (paths_conflict(item.path, path)) {
            return fail("report path conflicts with " + item.description + ": " + path);
        }
    }
    std::ostringstream out;
    if (!write_stream(result, out, format_for(path, format))) {
        return fail("failed to render report: " + path);
    }
    std::string write_error;
    if (!write_atomic_file(path, out.str(), write_error)) {
        return fail(write_error.empty() ? ("cannot write " + path) : write_error);
    }
    return true;
}

bool OutputWriter::write_json(const ScanResult& result, const std::string& path, std::string* error_out) {
    return write(result, path, "json", error_out);
}

bool OutputWriter::write_csv(const ScanResult& result, const std::string& path, std::string* error_out) {
    return write(result, path, "csv", error_out);
}

std::string OutputWriter::completion_status(const ScanResult& r, bool cancelled) {
    if (cancelled) return "cancelled";
    if (r.errors.empty()) return "complete";
    if (!r.ports.empty() || !r.subdomains.empty() || !r.subdomain_candidates.empty() ||
        !r.trace.empty() || !r.dns_records.empty() || !r.whois_records.empty() ||
        (r.network_scan && !r.network_scan->hosts.empty()) ||
        !r.open_ports.empty() || !r.os_guess.empty() || !r.geo_country.empty() || !r.geo_city.empty())
        return "partial";
    // Closed ports are counted in scanned_count and have no report rows.
    if (r.port_scan && (!r.port_scan->filtered_ports.empty() ||
                        r.port_scan->scanned_count > r.port_scan->error_ports.size()))
        return "partial";
    return "failed";
}

bool OutputWriter::has_subdomain_report_data(const ScanResult& r) {
    if (r.scan_type == "subdomain") return true;
    if (!r.subdomains.empty() || !r.subdomain_candidates.empty()) return true;
    const auto& d = r.subdomain_dns;
    return d.candidate_checks != 0 || d.incomplete_checks != 0 || d.partial_checks != 0 ||
        d.ipv4_failed_checks != 0 || d.ipv6_failed_checks != 0 ||
        d.dropped_observations != 0 || d.dropped_addresses != 0 ||
        d.retry_checks != 0 || d.recovered_checks != 0 ||
        d.submitted_queries != 0 || d.unattempted_queries != 0 ||
        d.deadline_queries != 0 || d.temporary_failures != 0 ||
        d.batches != 0 || d.retry_batches != 0 || d.elapsed_ms != 0 ||
        d.concurrency_initial != 0 || d.concurrency_min != 0 || d.concurrency_final != 0 ||
        d.stopped_early || !d.stop_reason.empty() ||
        d.skipped_candidates.wildcard != 0 || d.skipped_candidates.probe_failure != 0 ||
        d.skipped_candidates.inconclusive != 0 || d.skipped_candidates.unprobeable != 0 ||
        d.skipped_candidates.scope_limit != 0 ||
        d.wildcard_scopes.total != 0 || d.wildcard_scopes.clear != 0 || d.wildcard_scopes.wildcard != 0 ||
        d.wildcard_scopes.probe_failure != 0 || d.wildcard_scopes.inconclusive != 0 ||
        d.wildcard_scopes.unprobeable != 0 || d.wildcard_scopes.cancelled != 0 ||
        d.wildcard_scopes.limit != 0 || d.wildcard_scopes.limit_reached ||
        d.transient_failures.timeout_queries != 0 || d.transient_failures.servfail_queries != 0 ||
        d.transient_failures.refused_queries != 0 || d.transient_failures.other_queries != 0 ||
        d.transient_failures.deadline_queries != 0 ||
        d.wildcard_retries.retry_batches != 0 || d.wildcard_retries.retry_probes != 0 ||
        d.wildcard_retries.recovered_probes != 0 || d.wildcard_retries.timeout_queries != 0 ||
        d.wildcard_retries.resolver_error_queries != 0 || d.wildcard_retries.deadline_queries != 0 ||
        !d.wordlist.source.empty() || !d.wordlist.path.empty() ||
        d.wordlist.lines_read != 0 || d.wordlist.size_bytes.has_value();
}

json OutputWriter::subdomain_coverage(const ScanResult& r) {
    return subdomain_coverage(r.subdomain_dns, r.status);
}

json OutputWriter::subdomain_coverage(const SubdomainDnsStats& dns, const std::string& run_status) {
    const auto& skip = dns.skipped_candidates;
    const uint64_t unchecked = skip.probe_failure + skip.inconclusive +
        skip.unprobeable + skip.scope_limit;
    const bool cancelled = run_status == "cancelled";
    std::string state = "complete";
    if (cancelled) state = "cancelled";
    else if (dns.stopped_early) state = "stopped_early";
    else if (run_status == "failed") state = "failed";
    else if (dns.incomplete_checks > 0 && unchecked > 0) state = "incomplete_dns_and_unchecked_scopes";
    else if (dns.incomplete_checks > 0) state = "incomplete_dns";
    else if (unchecked > 0) state = "partial_unchecked_scopes";
    const bool complete = state == "complete";
    return {
        {"status", state},
        {"complete", complete},
        {"checked_candidates", dns.candidate_checks},
        {"incomplete_dns_checks", dns.incomplete_checks},
        {"wildcard_filtered_candidates", skip.wildcard},
        {"unchecked_candidates", unchecked},
        {"unchecked_reasons", {
            {"probe_failure", skip.probe_failure},
            {"inconclusive", skip.inconclusive},
            {"unprobeable", skip.unprobeable},
            {"scope_limit", skip.scope_limit}
        }},
        {"stopped_early", dns.stopped_early}
    };
}

SubdomainHttpSummary OutputWriter::summarize_subdomain_http(
    const std::vector<SubdomainHttpObservation>& observations,
    const std::string& fallback_code) {
    SubdomainHttpSummary summary;
    if (observations.empty()) {
        const std::string clean = sanitize_display(fallback_code);
        if (!clean.empty() && clean != "0") {
            summary.status_token = "HTTP " + clean;
            summary.has_status = true;
        } else {
            summary.status_token = "-";
        }
        return summary;
    }

    const auto& last = observations.back();
    const std::string last_scheme = http_scheme_label(last.requested_url);
    if (last.http_code > 0) {
        summary.status_token = last_scheme + " " + std::to_string(last.http_code);
        summary.has_status = true;
    } else {
        summary.status_token = "-";
        summary.has_status = false;
    }

    if (observations.size() == 1) {
        if (last.cancelled || last.http_code <= 0 || !last.headers_complete || !last.body_complete) {
            summary.note = "[" + last_scheme + " " + classify_http_issue(last) + "]";
        }
        return summary;
    }

    const auto& first = observations.front();
    const std::string first_scheme = http_scheme_label(first.requested_url);
    const std::string first_issue = classify_http_issue(first);
    if (last.http_code > 0) {
        std::string tail = (!last.cancelled && last.headers_complete && last.body_complete) ?
            "" : (", " + classify_http_issue(last));
        summary.note = "[" + first_scheme + " " + first_issue + " -> " + summary.status_token + tail + "]";
    } else {
        summary.note = "[" + first_scheme + " " + first_issue + "; " +
            last_scheme + " " + classify_http_issue(last) + "]";
    }
    return summary;
}

json OutputWriter::subdomain_checkpoint(const ScanResult& r, bool final) {
    json report = r;
    if (!report.contains("subdomain_candidates")) report["subdomain_candidates"] = r.subdomain_candidates;
    if (!report.contains("subdomain_dns")) report["subdomain_dns"] = r.subdomain_dns;
    if (!report.contains("subdomain_counts")) {
        report["subdomain_counts"] = {{"resolved", r.subdomains.size()},
                                      {"candidates", r.subdomain_candidates.size()},
                                      {"total", r.subdomains.size() + r.subdomain_candidates.size()}};
    }
    if (!report.contains("subdomain_coverage")) report["subdomain_coverage"] = OutputWriter::subdomain_coverage(r);
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
    char timestamp[21] = {};
    if (gmtime_r(&now, &utc) != nullptr)
        std::strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%SZ", &utc);
    report["checkpoint"] = {{"final", final}, {"saved_at", timestamp}};
    if (!final) {
        report["status"] = "running";
        report["end_time"] = "";
        if (r.monotonic_start.has_value()) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - *r.monotonic_start).count();
            const int monotonic_ms = static_cast<int>(
                std::min<long long>(std::max<long long>(0, elapsed), std::numeric_limits<int>::max()));
            report["duration_ms"] = std::max(r.duration_ms, monotonic_ms);
        }
        report["subdomain_coverage"]["status"] = "running";
        report["subdomain_coverage"]["complete"] = false;
    }
    return report;
}

SubdomainReportPaths OutputWriter::subdomain_report_paths(const std::string& raw_domain) {
    std::string domain = raw_domain;
    std::transform(domain.begin(), domain.end(), domain.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (!domain.empty() && domain.back() == '.') domain.pop_back();
    SubdomainReportPaths paths;
    if (domain.size() <= kMaxUnshortenedDomain) {
        paths.prefix = domain;
        paths.shortened = false;
    } else {
        paths.shortened = true;
        std::string head = domain.substr(0, std::min(domain.size(), kMaxShortenedHead));
        while (!head.empty() && (head.back() == '.' || head.back() == '-')) head.pop_back();
        const std::string digest = sha256_prefix16(domain);
        paths.prefix = head.empty() ? ("domain_" + digest) : (head + "_" + digest);
    }
    paths.json_path = paths.prefix + "_subdomains.json";
    paths.csv_path = paths.prefix + "_subdomains.csv";
    paths.checkpoint_path = paths.prefix + "_subdomains_checkpoint.json";
    return paths;
}

std::string OutputWriter::subdomain_lock_path(const std::string& domain) {
    return "." + subdomain_report_paths(domain).prefix + "_subdomains.lock";
}

bool OutputWriter::is_subdomain_lock_path(const std::string& path) {
    if (path.empty()) return false;
    auto reserved = [](const std::filesystem::path& candidate) {
        const auto name = candidate.filename().string();
        constexpr std::string_view suffix = "_subdomains.lock";
        return name.size() > suffix.size() && name.front() == '.' &&
            name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0;
    };
    return reserved(normalized_entry_fs_path(path)) || reserved(resolved_target_fs_path(path));
}

bool OutputWriter::is_subdomain_auto_report_path(const std::string& path) {
    if (path.empty()) return false;
    auto reserved = [](const std::filesystem::path& candidate) {
        const std::string name = candidate.filename().string();
        for (std::string_view suffix : {"_subdomains_checkpoint.json", "_subdomains.json", "_subdomains.csv"}) {
            if (name.size() <= suffix.size() ||
                name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) continue;
            const std::string prefix = name.substr(0, name.size() - suffix.size());
            if (prefix == lower_ascii_text(prefix) && prefix.size() <= kMaxUnshortenedDomain &&
                InputGuard::is_valid_host(prefix) && !InputGuard::is_valid_ipv4(prefix) &&
                !InputGuard::is_valid_ipv6(prefix)) return true;
            const auto separator = prefix.rfind('_');
            // A shortened prefix trims a trailing dot or the hyphens of the last label.
            constexpr std::size_t max_label_hyphens = 61;
            if (separator < kMaxShortenedHead - max_label_hyphens ||
                separator > kMaxShortenedHead || prefix.size() - separator != 17) return false;
            const std::string head = prefix.substr(0, separator);
            return head == lower_ascii_text(head) && InputGuard::is_valid_host(head) &&
                std::all_of(prefix.begin() + static_cast<std::ptrdiff_t>(separator + 1), prefix.end(),
                            [](char ch) { return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'); });
        }
        return false;
    };
    return reserved(normalized_entry_fs_path(path)) || reserved(resolved_target_fs_path(path));
}

bool OutputWriter::is_own_subdomain_auto_report_path(const std::string& path, const std::string& domain) {
    const auto requested = normalized_entry_fs_path(path);
    const auto reports = subdomain_report_paths(domain);
    return requested == normalized_entry_fs_path(reports.json_path) ||
        requested == normalized_entry_fs_path(reports.csv_path) ||
        requested == normalized_entry_fs_path(reports.checkpoint_path);
}

SubdomainReportLock::~SubdomainReportLock() {
    release();
}

SubdomainReportLock::SubdomainReportLock(SubdomainReportLock&& other) noexcept
    : fd_(other.fd_),
      lock_path_(std::move(other.lock_path_)),
      owner_pid_(other.owner_pid_) {
    other.fd_ = -1;
}

SubdomainReportLock& SubdomainReportLock::operator=(SubdomainReportLock&& other) noexcept {
    if (this != &other) {
        release();
        fd_ = other.fd_;
        lock_path_ = std::move(other.lock_path_);
        owner_pid_ = other.owner_pid_;
        other.fd_ = -1;
    }
    return *this;
}

void SubdomainReportLock::release() noexcept {
    // Keep the sentinel inode stable across runs.
    if (fd_ >= 0) close(fd_);
    fd_ = -1;
    lock_path_.clear();
    owner_pid_ = -1;
}

bool SubdomainReportLock::matches(const std::string& domain) const {
    if (fd_ < 0 || owner_pid_ != getpid() ||
        lock_path_ != OutputWriter::normalize_destination_path(OutputWriter::subdomain_lock_path(domain)))
        return false;
    struct stat fd_st{};
    struct stat path_st{};
    return fstat(fd_, &fd_st) == 0 && lstat(lock_path_.c_str(), &path_st) == 0 &&
        fd_st.st_dev == path_st.st_dev && fd_st.st_ino == path_st.st_ino;
}

SubdomainReportLock SubdomainReportLock::acquire(const std::string& raw_domain) {
    std::string domain = lower_ascii_text(raw_domain);
    if (!domain.empty() && domain.back() == '.') domain.pop_back();
    if (!InputGuard::is_valid_host(domain) || InputGuard::is_valid_ipv4(domain) ||
        InputGuard::is_valid_ipv6(domain)) {
        throw std::runtime_error("invalid subdomain report lock target");
    }
    const auto report_paths = OutputWriter::subdomain_report_paths(domain);
    const std::string rel_lock_path = OutputWriter::subdomain_lock_path(domain);
    const std::string lock_path = OutputWriter::normalize_destination_path(rel_lock_path);

    for (int attempt = 0; attempt < 8; ++attempt) {
        FdGuard fd(open(lock_path.c_str(), O_RDWR | O_CREAT | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW, 0600));
        if (fd.get() < 0) {
            throw std::runtime_error("cannot open subdomain report lock " + lock_path + ": " + std::strerror(errno));
        }
        struct stat fd_st{};
        if (fstat(fd.get(), &fd_st) != 0 || !S_ISREG(fd_st.st_mode)) {
            throw std::runtime_error("subdomain report lock is not a regular file: " + lock_path);
        }
        while (flock(fd.get(), LOCK_EX | LOCK_NB) != 0) {
            if (errno == EINTR) continue;
            if (errno == EWOULDBLOCK || errno == EAGAIN) {
                throw std::runtime_error("another subdomain scan for " + report_paths.prefix +
                                         " is already active in this directory");
            }
            throw std::runtime_error("cannot lock subdomain reports " + lock_path + ": " + std::strerror(errno));
        }
        struct stat path_st{};
        if (fstat(fd.get(), &fd_st) == 0 && lstat(lock_path.c_str(), &path_st) == 0 &&
            S_ISREG(fd_st.st_mode) && fd_st.st_dev == path_st.st_dev && fd_st.st_ino == path_st.st_ino) {
            SubdomainReportLock lock;
            lock.lock_path_ = lock_path;
            lock.owner_pid_ = getpid();
            lock.fd_ = fd.release();
            return lock;
        }
    }
    throw std::runtime_error("cannot stabilize subdomain report lock " + lock_path);
}

void OutputWriter::hold_subdomain_report_lock(ScanResult& r, const std::string& domain) {
    r.subdomain_report_lock_failed = true;
    if (r.subdomain_report_lock) {
        if (!r.subdomain_report_lock->matches(domain))
            throw std::runtime_error("subdomain scan already has a lock for a different report destination");
    } else {
        r.subdomain_report_lock = std::make_shared<const SubdomainReportLock>(SubdomainReportLock::acquire(domain));
    }
    r.subdomain_report_lock_failed = false;
}

std::vector<std::string> OutputWriter::resolver_search_paths() {
    const char* h_env = std::getenv("HOME");
    const std::string h = (h_env && *h_env) ? h_env : "/root";
    return {
        "./resolvers.txt",
        "./resolvers_trusted.txt",
        h + "/resolvers.txt",
        "/usr/share/wordlists/resolvers.txt",
        "/opt/resolvers.txt",
    };
}

std::string auto_find_resolvers() {
    for (const auto& p : OutputWriter::resolver_search_paths()) {
        struct stat st{};
        if (access(p.c_str(), F_OK) == 0 || lstat(p.c_str(), &st) == 0) return p;
    }
    return "";
}

std::string OutputWriter::normalize_destination_path(const std::string& path) {
    if (path.empty()) return "";
    return normalized_entry_fs_path(path).string();
}

bool OutputWriter::paths_conflict(const std::string& first, const std::string& second) {
    if (first.empty() || second.empty()) return false;
    std::error_code error;
    if (std::filesystem::equivalent(first, second, error)) return true;
    const auto entry_a = normalized_entry_fs_path(first);
    const auto entry_b = normalized_entry_fs_path(second);
    if (entry_a == entry_b) return true;
    const auto target_a = resolved_target_fs_path(first);
    const auto target_b = resolved_target_fs_path(second);
    return target_a == target_b || entry_a == target_b || target_a == entry_b;
}

void OutputWriter::validate_wordlist_destination(const std::string& wordlist, const std::string& output) {
    if (!wordlist.empty() && paths_conflict(wordlist, output))
        throw std::runtime_error("report path conflicts with input wordlist: " + output);
}

void OutputWriter::validate_resolver_destination(const std::string& resolvers, const std::string& output) {
    if (!resolvers.empty() && paths_conflict(resolvers, output))
        throw std::runtime_error("report path conflicts with input DNS resolver file: " + output);
}

void OutputWriter::register_protected_input(ScanResult& r, const std::string& path, const std::string& description) {
    if (path.empty()) return;
    for (const auto& item : r.protected_inputs) {
        if (item.path == path && item.description == description) return;
    }
    r.protected_inputs.push_back({path, description});
}

bool OutputWriter::write_subdomain_reports(ScanResult& r) {
    const bool cancelled = r.status == "cancelled";
    std::string domain = r.target;
    std::transform(domain.begin(), domain.end(), domain.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (!domain.empty() && domain.back() == '.') domain.pop_back();
    if (!InputGuard::is_valid_host(domain) || InputGuard::is_valid_ipv4(domain) ||
        InputGuard::is_valid_ipv6(domain)) {
        const std::string error = "invalid subdomain report target";
        if (std::find(r.errors.begin(), r.errors.end(), error) == r.errors.end()) r.errors.push_back(error);
        r.status = completion_status(r, cancelled);
        return false;
    }
    r.target = domain;
    const auto report_paths = subdomain_report_paths(domain);
    const std::array<std::string, 3> paths = {
        report_paths.json_path, report_paths.csv_path, report_paths.checkpoint_path};
    std::vector<ProtectedInputPath> protected_inputs = r.protected_inputs;
    const std::string auto_resolvers = auto_find_resolvers();
    if (!auto_resolvers.empty()) {
        bool already = false;
        for (const auto& item : protected_inputs) {
            if (item.path == auto_resolvers && item.description == "input DNS resolver file") {
                already = true;
                break;
            }
        }
        if (!already) protected_inputs.push_back({auto_resolvers, "input DNS resolver file"});
    }
    for (const auto& target_path : paths) {
        for (const auto& item : protected_inputs) {
            if (paths_conflict(item.path, target_path)) {
                const std::string error = item.description == "log file" ?
                    ("--log-file conflicts with automatic subdomain report: " + target_path) :
                    ("report path conflicts with " + item.description + ": " + target_path);
                if (std::find(r.errors.begin(), r.errors.end(), error) == r.errors.end()) r.errors.push_back(error);
                r.status = completion_status(r, cancelled);
                return false;
            }
        }
    }
    SubdomainReportLock export_lock;
    try {
        if (r.subdomain_report_lock_failed)
            throw std::runtime_error("subdomain report publication denied because scan preflight did not acquire its lock");
        if (r.subdomain_report_lock) {
            if (!r.subdomain_report_lock->matches(domain))
                throw std::runtime_error("subdomain report lock no longer matches the publication destination");
        } else {
            const auto lock_path = subdomain_lock_path(domain);
            for (const auto& item : protected_inputs) {
                if (paths_conflict(item.path, lock_path))
                    throw std::runtime_error("report lock conflicts with " + item.description + ": " + lock_path);
            }
            export_lock = SubdomainReportLock::acquire(domain);
        }
    } catch (const std::runtime_error& error) {
        r.subdomain_report_lock_failed = true;
        if (std::find(r.errors.begin(), r.errors.end(), error.what()) == r.errors.end())
            r.errors.push_back(error.what());
        r.status = completion_status(r, cancelled);
        return false;
    }
    if (report_paths.shortened) {
        const std::string warning = "Automatic subdomain report filenames shortened to fit filesystem limits: " +
            report_paths.json_path + ", " + report_paths.csv_path + ", " + report_paths.checkpoint_path;
        if (std::find(r.warnings.begin(), r.warnings.end(), warning) == r.warnings.end())
            r.warnings.push_back(warning);
    }
    const auto by_name = [](const SubEntry& a, const SubEntry& b) { return a.sub < b.sub; };
    std::sort(r.subdomains.begin(), r.subdomains.end(), by_name);
    std::sort(r.subdomain_candidates.begin(), r.subdomain_candidates.end(), by_name);
    std::array<bool, 3> failed{};
    for (std::size_t pass = 0; pass < paths.size() + 1; ++pass) {
        bool new_failure = false;
        for (std::size_t i = 0; i < paths.size(); ++i) {
            if (failed[i]) continue;
            std::ostringstream stream;
            bool rendered = true;
            if (i == 2) stream << subdomain_checkpoint(r, true).dump(2, ' ', false, json::error_handler_t::replace) << '\n';
            else rendered = write_stream(r, stream, i == 0 ? "json" : "csv");
            std::string error;
            if (!rendered || !write_atomic_file(paths[i], stream.str(), error, paths[i] == report_paths.checkpoint_path)) {
                if (error.empty()) error = "cannot render " + paths[i];
                if (std::find(r.errors.begin(), r.errors.end(), error) == r.errors.end()) r.errors.push_back(error);
                failed[i] = true;
                new_failure = true;
                r.status = completion_status(r, cancelled);
            }
        }
        if (!new_failure) break;
    }
    return std::none_of(failed.begin(), failed.end(), [](bool value) { return value; });
}

#include "output.hpp"
#include "atomic_file.hpp"
#include "bidi_cases.hpp"
#include "security.hpp"
#include <iostream>
#include <sstream>
#include <filesystem>
#include <fstream>
#include <cstdlib>
#include <csignal>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

struct TempDirectory {
    std::filesystem::path previous = std::filesystem::current_path();
    std::filesystem::path path;
    TempDirectory() {
        char pattern[] = "/tmp/dark-nexus-output-XXXXXX";
        const char* created = mkdtemp(pattern);
        if (!created) throw std::runtime_error("mkdtemp failed");
        path = created;
        std::filesystem::current_path(path);
    }
    ~TempDirectory() {
        std::error_code error;
        std::filesystem::current_path(previous, error);
        std::filesystem::remove_all(path, error);
    }
};

json read_json(const std::string& path) {
    std::ifstream in(path);
    return json::parse(in);
}

bool test_port_scan_reports() {
    auto legacy = json::parse(R"({
        "schema_version":"2.0", "tool_version":"dark-nexus/2.0",
        "scan_type":"port_scan", "target":"127.0.0.1", "resolved_ip":"127.0.0.1",
        "start_time":"fixture-start", "end_time":"fixture-end", "duration_ms":250,
        "geo":{"country":"", "city":"", "isp":"", "as":"", "proxy":false, "hosting":false},
        "os":"unknown", "subdomains":[], "trace":[], "dns_records":[],
        "ports":[{"port":443,"protocol":"tcp","service":"https","banner":"fixture banner",
                  "version":"Fixture/1","risk":"HIGH","latency_ms":7,"tls":true,
                  "tls_version":"TLSv1.3","tls_cn":"example.test","tls_expired":true,
                  "vulns":["fixture:HIGH:fixture hint"]}]
    })");
    const auto legacy_port = legacy.at("ports").at(0);
    ScanResult report = legacy.get<ScanResult>();
    if (report.port_scan || json(report).contains("port_scan") || json(report).contains("open_ports")) return false;

    report.port_scan = PortScanReport{"tcp", 1U, 5U, {80}, {81}, 0.25, 4};
    auto& port = report.ports.at(0);
    port.tls_cipher = "TLS_AES_128_GCM_SHA256";
    port.tls_issuer = "Fixture CA";
    port.tls_expiry = "Jan 1 00:00:00 2030 GMT";
    port.tls_sans = {"example.test", "alias.example.test"};
    port.tls_self_signed = true;
    port.http = true;
    port.http_status_code = 200;
    port.http_server = "fixture-server";
    port.http_powered_by = "fixture-runtime";
    port.http_title = "fixture title";
    port.http_redirect_location = "/next";
    port.http_hsts = true;
    port.http_csp = true;
    port.http_x_frame = true;
    port.http_interesting_paths = {"/health", "/status"};

    const auto encoded = json::parse(OutputWriter::to_json_str(report));
    const json expected_summary = {{"protocol", "tcp"}, {"open_count", 1}, {"scanned_count", 5},
        {"filtered_ports", {80}}, {"filtered_count", 1}, {"error_ports", {81}}, {"error_count", 1},
        {"total_time_s", 0.25}, {"ports_per_sec", 4}};
    auto expected_port = legacy_port;
    expected_port.update({{"tls_cipher", "TLS_AES_128_GCM_SHA256"}, {"tls_issuer", "Fixture CA"},
        {"tls_expiry", "Jan 1 00:00:00 2030 GMT"}, {"tls_sans", {"example.test", "alias.example.test"}},
        {"tls_self_signed", true}, {"http", true}, {"http_status_code", 200}, {"http_server", "fixture-server"},
        {"http_powered_by", "fixture-runtime"}, {"http_title", "fixture title"},
        {"http_redirect_location", "/next"}, {"http_hsts", true}, {"http_csp", true},
        {"http_x_frame", true}, {"http_interesting_paths", {"/health", "/status"}}});
    if (encoded.at("schema_version") != "3.0" || encoded.at("port_scan") != expected_summary ||
        encoded.at("ports").at(0) != expected_port || json(encoded.get<ScanResult>()) != encoded) return false;
    // Item 24: Non-subdomain port_scan reports omit irrelevant subdomain_* metadata blocks.
    if (encoded.contains("subdomain_candidates") || encoded.contains("subdomain_dns") ||
        encoded.contains("subdomain_counts") || encoded.contains("subdomain_coverage")) return false;
    // Backward compatibility: older port_scan JSON containing empty subdomain_* keys still parses cleanly.
    auto with_legacy_subdomain_noise = encoded;
    with_legacy_subdomain_noise["subdomain_candidates"] = json::array();
    with_legacy_subdomain_noise["subdomain_dns"] = json(SubdomainDnsStats{});
    with_legacy_subdomain_noise["subdomain_counts"] = {{"resolved", 0}, {"candidates", 0}, {"total", 0}};
    with_legacy_subdomain_noise["subdomain_coverage"] = {{"status", "complete"}, {"complete", true}};
    if (json(with_legacy_subdomain_noise.get<ScanResult>()) != encoded) return false;

    std::ostringstream csv, txt;
    if (!OutputWriter::write_stream(report, csv, "csv") || !OutputWriter::write_stream(report, txt, "txt")) return false;
    const auto csv_text = csv.str();
    if (csv_text.find("subdomain_dns") != std::string::npos ||
        csv_text.find("subdomain_counts") != std::string::npos ||
        csv_text.find("subdomain_coverage") != std::string::npos) return false;
    for (const char* token : {"port,127.0.0.1,443,https,", "\"\"port_scan\"\":{",
         "\"\"filtered_ports\"\":[80]", "\"\"error_ports\"\":[81]", "\"\"scanned_count\"\":5", "\"\"tls_self_signed\"\":true",
         "\"\"http_title\"\":\"\"fixture title\"\""}) {
        if (csv_text.find(token) == std::string::npos) return false;
    }
    const auto txt_text = txt.str();
    for (const char* token : {"Port scan (tcp)", "Scanned: 5", "Open: 1", "Filtered (1): 80", "Probe errors (1): 81",
         "Scan time: 0.25 s", "Speed: 4 ports/sec", "Risk: HIGH", "Latency: 7 ms", "TLS: yes",
         "TLS cipher: TLS_AES_128_GCM_SHA256", "TLS issuer: Fixture CA", "TLS expiry: Jan 1 00:00:00 2030 GMT",
         "TLS SAN: alias.example.test", "TLS self-signed: yes", "HTTP status: 200", "HTTP title: fixture title",
         "HTTP HSTS: yes", "Vulnerability hint: fixture:HIGH:fixture hint"}) {
        if (txt_text.find(token) == std::string::npos) return false;
    }

    // Item 24: UDP text reports label unanswered probes "Open|filtered" while JSON keeps filtered_ports.
    auto udp_report = report;
    udp_report.port_scan->protocol = "udp";
    udp_report.port_scan->filtered_ports = {53};
    std::ostringstream udp_txt;
    if (!OutputWriter::write_stream(udp_report, udp_txt, "txt")) return false;
    if (udp_txt.str().find("Port scan (udp)\n") == std::string::npos ||
        udp_txt.str().find("  Open|filtered (1): 53\n") == std::string::npos ||
        udp_txt.str().find("  Filtered (") != std::string::npos) return false;

    auto zero_open = report;
    zero_open.ports.clear();
    zero_open.port_scan->open_count = 0;
    const auto empty_report = json(zero_open);
    if (!empty_report.at("ports").empty() || empty_report.at("port_scan").at("open_count") != 0 ||
        empty_report.at("port_scan").at("error_ports") != json::array({81})) return false;

    for (const char* version : {"2.0", "3.0"}) {
        legacy["schema_version"] = version;
        ScanResult reused = report;
        legacy.get_to(reused);
        const auto& old_port = reused.ports.at(0);
        if (reused.schema_version != "3.0" || reused.status != "complete" ||
            !reused.errors.empty() || !reused.warnings.empty() || reused.port_scan ||
            old_port.http || old_port.http_status_code != 0 ||
            old_port.tls_self_signed || !old_port.tls_sans.empty() || !old_port.tls_cipher.empty() ||
            !old_port.tls || !old_port.tls_expired || old_port.latency_ms != 7 || old_port.vulns != port.vulns) return false;
    }

    auto malformed = encoded;
    malformed["port_scan"]["filtered_ports"] = "invalid";
    try {
        (void)malformed.get<ScanResult>();
        return false;
    } catch (const json::type_error&) {}
    malformed = encoded;
    malformed["ports"][0]["tls_sans"] = 42;
    try {
        (void)malformed.get<ScanResult>();
        return false;
    } catch (const json::type_error&) {}
    for (const auto& [path, value] : std::vector<std::pair<json::json_pointer, json>>{
             {json::json_pointer("/port_scan/scanned_count"), -1},
             {json::json_pointer("/port_scan/ports_per_sec"), 1e200},
             {json::json_pointer("/port_scan/error_ports/0"), 65536},
             {json::json_pointer("/port_scan/filtered_ports/0"), 1.5},
             {json::json_pointer("/ports/0/http_status_code"), 1e200}}) {
        malformed = encoded;
        malformed[path] = value;
        try {
            (void)malformed.get<ScanResult>();
            return false;
        } catch (const json::type_error&) {}
    }
    return true;
}

bool test_network_scan_reports() {
    ScanResult report;
    report.scan_type = "netscan";
    report.target = "192.0.2.5";
    if (json(report).contains("network_scan")) return false;
    if (json(report).get<ScanResult>().network_scan) return false;

    report.network_scan = NetworkScanReport{"192.0.2.0/24", {22, 8080}, {
        {"192.0.2.5", "nas.example", "Linux", "ping", 2, {{22, "SSH", "=SSH \x1b[31m, \"fixture\""}, {8080, "HTTP-Alt", ""}}},
        {"192.0.2.9", "", "unknown", "tcp", 1, {}}}};
    const json expected = json::parse(R"({"subnet":"192.0.2.0/24","probed_ports":[22,8080],"hosts":[
        {"ip":"192.0.2.5","hostname":"nas.example","os_guess":"Linux","found_by":"ping","ports_checked":2,
         "ports":[{"port":22,"service":"SSH","banner":"=SSH \u001b[31m, \"fixture\""},
                  {"port":8080,"service":"HTTP-Alt","banner":""}]},
        {"ip":"192.0.2.9","hostname":"","os_guess":"unknown","found_by":"tcp","ports_checked":1,"ports":[]}]})");
    const json encoded = json::parse(OutputWriter::to_json_str(report));
    if (encoded.at("network_scan") != expected || !encoded.at("ports").empty()) return false;
    if (json(encoded.get<ScanResult>()).at("network_scan") != expected) return false;

    std::ostringstream csv_out, txt_out;
    if (!OutputWriter::write_stream(report, csv_out, "csv") || !OutputWriter::write_stream(report, txt_out, "txt"))
        return false;
    for (const char* token : {"network_port,192.0.2.5,192.0.2.5:22,SSH,", "network_port,192.0.2.5,192.0.2.5:8080,HTTP-Alt,",
                              "network_host,192.0.2.5,192.0.2.9,,", "\"\"host_count\"\":2"}) {
        if (csv_out.str().find(token) == std::string::npos) return false;
    }
    if (csv_out.str().find("network_host,192.0.2.5,192.0.2.5,") != std::string::npos) return false;
    for (const char* token : {"Network scan (192.0.2.0/24)", "192.0.2.5  [nas.example]  OS: Linux  found by: ping  ports checked: 2/2",
                              "  22/tcp  SSH", "192.0.2.9  OS: unknown  found by: tcp  ports checked: 1/2"}) {
        if (txt_out.str().find(token) == std::string::npos) return false;
    }
    if (txt_out.str().find('\x1b') != std::string::npos) return false;

    report.errors = {"fixture"};
    if (OutputWriter::completion_status(report, false) != "partial") return false;
    report.network_scan->hosts.clear();
    return OutputWriter::completion_status(report, false) == "failed";
}

bool test_port_scan_completion_status() {
    struct Fixture {
        const char* name;
        std::optional<PortScanReport> summary;
        std::vector<std::string> errors;
        const char* status;
        bool cancelled = false;
        bool recon_data = false;
    };
    const PortScanReport audit{"tcp", 0, 3, {80}, {81}, 0.25, 12};
    const PortScanReport all_errors{"tcp", 0, 2, {}, {80, 81}, 0.25, 8};
    const std::string probe_error = "1 probe failed (errno=113)";
    const std::string grouped_error = "2 probes failed (errno=113)";
    const std::string warning = "optional enrichment unavailable";
    const Fixture fixtures[] = {
        {"audit mixed zero-open", audit, {probe_error}, "partial"},
        {"closed and error", PortScanReport{"tcp", 0, 2, {}, {81}, 0.25, 8}, {probe_error}, "partial"},
        {"UDP open|filtered and error", PortScanReport{"udp", 0, 2, {53}, {81}, 0.25, 8}, {probe_error}, "partial"},
        {"filtered result and later error on same port", PortScanReport{"tcp", 0, 1, {80}, {80}, 0.25, 4},
         {probe_error}, "partial"},
        {"open and error", PortScanReport{"tcp", 1, 2, {}, {81}, 0.25, 8}, {probe_error}, "partial"},
        {"all probes failed, one diagnostic", all_errors, {grouped_error}, "failed"},
        {"all probes failed after prior recon data", all_errors, {grouped_error}, "partial", false, true},
        {"closed with warning only", PortScanReport{"tcp", 0, 1, {}, {}, 0.25, 4}, {}, "complete"},
        {"filtered with warning only", PortScanReport{"tcp", 0, 1, {80}, {}, 0.25, 4}, {}, "complete"},
        {"error before summary", std::nullopt, {"cannot prepare scan"}, "failed"},
        {"empty summary with error", PortScanReport{"tcp", 0, 0, {}, {}, 0, 0}, {"discovery failed"}, "failed"},
        {"error count exceeds scanned count", PortScanReport{"tcp", 0, 1, {}, {80, 81}, 0.25, 4},
         {grouped_error}, "failed"},
        {"cancelled before discovery", std::nullopt, {}, "cancelled", true},
        {"cancelled with results and error", audit, {probe_error}, "cancelled", true},
    };

    bool passed = true;
    for (const auto& fixture : fixtures) {
        const auto check = [&](bool ok, const std::string& field) {
            if (!ok) {
                std::cerr << "FAIL: C10 " << fixture.name << ": " << field << '\n';
                passed = false;
            }
        };
        ScanResult report;
        report.scan_type = fixture.recon_data ? "recon" : "port_scan";
        report.target = "192.0.2.10";
        report.port_scan = fixture.summary;
        report.errors = fixture.errors;
        report.warnings = {warning};
        if (fixture.recon_data || (fixture.summary && fixture.summary->open_count > 0)) {
            PortEntry port{};
            port.port = 443;
            port.protocol = "tcp";
            port.service = "https";
            report.ports.push_back(port);
        }
        report.status = OutputWriter::completion_status(report, fixture.cancelled);
        if (report.status != fixture.status) {
            check(false, "expected " + std::string(fixture.status) + ", got " + report.status);
            continue;
        }

        json summary;
        std::ostringstream txt_summary;
        if (const auto& scan = fixture.summary) {
            summary = {{"protocol", scan->protocol}, {"scanned_count", scan->scanned_count},
                       {"open_count", scan->open_count}, {"filtered_ports", scan->filtered_ports},
                       {"filtered_count", scan->filtered_ports.size()}, {"error_ports", scan->error_ports},
                       {"error_count", scan->error_ports.size()}, {"total_time_s", scan->total_time_s},
                       {"ports_per_sec", scan->ports_per_sec}};
            const auto append_ports = [&](const char* label, const std::vector<int>& ports) {
                txt_summary << "  " << label << " (" << ports.size() << "):";
                for (int port : ports) txt_summary << ' ' << port;
                txt_summary << '\n';
            };
            txt_summary << "Port scan (" << scan->protocol << ")\n  Scanned: " << scan->scanned_count
                        << "\n  Open: " << scan->open_count << '\n';
            append_ports(scan->protocol == "udp" ? "Open|filtered" : "Filtered", scan->filtered_ports);
            append_ports("Probe errors", scan->error_ports);
        }

        std::ostringstream json_out, csv_out, txt_out;
        if (!OutputWriter::write_stream(report, json_out, "json") ||
            !OutputWriter::write_stream(report, csv_out, "csv") ||
            !OutputWriter::write_stream(report, txt_out, "txt")) {
            check(false, "report rendering failed");
            continue;
        }

        const auto encoded = json::parse(json_out.str());
        check(encoded.at("schema_version") == "3.0" && encoded.at("status") == fixture.status &&
              encoded.at("errors") == fixture.errors && encoded.at("warnings") == json::array({warning}) &&
              encoded.at("ports") == json(report.ports) &&
              encoded.contains("port_scan") == fixture.summary.has_value() &&
              encoded.value("port_scan", json{}) == summary, "JSON status, summary or diagnostics");

        json metadata = {{"schema_version", "3.0"}, {"resolved_ip", ""}, {"start_time", ""},
                         {"end_time", ""}, {"duration_ms", 0}, {"status", fixture.status}};
        if (fixture.summary) metadata["port_scan"] = summary;
        std::string csv_prefix = "record_type,target,identifier,value,details\nmetadata," +
            report.target + ',' + report.scan_type + ',' + report.tool_version + ",\"";
        for (const char c : metadata.dump()) {
            if (c == '"') csv_prefix += '"';
            csv_prefix += c;
        }
        csv_prefix += "\"\n";
        std::string txt_diagnostics = "Status: " + std::string(fixture.status) + '\n';
        for (const auto& error : fixture.errors) {
            csv_prefix += "error," + report.target + ",," + error + ",{}\n";
            txt_diagnostics += "Error: " + error + '\n';
        }
        csv_prefix += "warning," + report.target + ",," + warning + ",{}\n";
        txt_diagnostics += "Warning: " + warning + '\n';
        check(csv_out.str().compare(0, csv_prefix.size(), csv_prefix) == 0, "CSV status, summary or diagnostics");
        const auto text = txt_out.str();
        check(text.find(txt_diagnostics) != std::string::npos &&
              (fixture.summary ? text.find(txt_summary.str()) != std::string::npos
                               : text.find("Port scan (") == std::string::npos),
              "TXT status, summary or diagnostics");

        if (fixture.summary && fixture.summary->scanned_count == 3 && !fixture.cancelled) {
            auto historical = encoded;
            historical["status"] = "failed";
            check(json(historical.get<ScanResult>()) == historical, "stored schema 3.0 status and data");
        }
    }
    if (passed) std::cout << "C10: " << sizeof(fixtures) / sizeof(fixtures[0]) << " report fixtures passed\n";
    return passed;
}

bool test_trace_reports() {
    bool ok = true;
    const auto check = [&](bool cond, const std::string& label) {
        if (!cond) { std::cerr << "trace report check failed: " << label << '\n'; ok = false; }
    };
    ScanResult result;
    result.scan_type = "traceroute";
    result.target = "192.0.2.1";
    result.resolved_ip = "192.0.2.1";
    TraceResponder r1;
    r1.addr = "198.51.100.1"; r1.replies = 3; r1.rtts_ms = {1.0, 1.5, 2.0};
    r1.reply = "time-exceeded"; r1.icmp_type = 11; r1.icmp_code = 0;
    r1.mpls.push_back({16001, 0, true, 1});
    TraceHop h1;
    h1.ttl = 1; h1.addr = "198.51.100.1"; h1.hostname = "r1.example.test"; h1.avg_rtt_ms = 1.5;
    h1.loss_pct = 0; h1.sent = 3; h1.received = 3; h1.responders.push_back(r1);
    TraceHop h2;
    h2.ttl = 2; h2.avg_rtt_ms = -1; h2.loss_pct = 100; h2.sent = 3; h2.received = 0;
    h2.probe_log = {{40.5, -1.0}, {1040.5, -1.0}, {2040.5, -1.0}};
    TraceResponder d1, d2;
    d1.addr = "192.0.2.1"; d1.replies = 2;
    d2.addr = "198.51.100.7"; d2.replies = 1; d2.asn = "AS64497";
    TraceHop h3;
    h3.ttl = 3; h3.addr = "192.0.2.1"; h3.reached = true; h3.mtu = 1400; h3.sent = 3; h3.received = 3;
    h3.avg_rtt_ms = 3.0;
    h3.responders = {d1, d2};
    result.trace = {h1, h2, h3};
    TraceReport info;
    info.address = "192.0.2.1"; info.protocol = "udp"; info.port = 33434; info.max_hops = 30; info.probes = 3;
    info.parallel_hops = 16; info.probe_interval_ms = 1000; info.timeout_ms = 2000; info.gap_limit = 5;
    info.rate = 25; info.stop_reason = "destination"; info.reached = true; info.destination_ttl = 3;
    info.duration_ms = 1234.5; info.probes_sent = 9; info.replies = 7; info.udp_unattributed = 1;
    info.serial_mode = true; info.enrichment_error = "fixture";
    info.analysis.verdict = "loss";
    info.analysis.summary = "Loss at hop 2.";
    info.analysis.findings = {{2, "loss", "warning", "3 of 3 probes lost."},
                              {3, "rtt_spike", "info", "One slow probe."},
                              {0, "late", "info", "Replies arrived late."}};
    info.path_mtu = {"ok", 1400, 1500, 1500, 3, 2, {{"192.0.2.9", 2, 1400}}};
    result.trace_info = info;

    const json encoded = json(result);
    check(encoded.contains("trace_info"), "trace_info key present");
    check(encoded["trace_info"]["analysis"]["findings"].size() == 3 &&
              encoded["trace_info"]["analysis"]["verdict"] == "loss", "analysis in json");
    check(encoded["trace"][1]["probe_log"][1] == json({{"at_ms", 1040.5}, {"rtt_ms", -1.0}}) &&
              encoded["trace"][0]["probe_log"].empty(), "probe log in json");
    const auto decoded = encoded.get<ScanResult>();
    check(json(decoded) == encoded, "round trip");
    check(decoded.trace_info.has_value() && decoded.trace_info->serial_mode &&
              decoded.trace_info->destination_ttl == 3, "decoded trace_info");
    check(decoded.trace.size() == 3 && decoded.trace[0].responders.size() == 1 &&
              decoded.trace[0].responders[0].mpls.size() == 1 &&
              decoded.trace[0].responders[0].mpls[0].label == 16001 &&
              decoded.trace[0].responders[0].mpls[0].bottom, "mpls label round trip");
    check(decoded.trace.size() == 3 && decoded.trace[2].responders.size() == 2, "hop 3 responders");

    {
        const auto& a = decoded.trace_info->analysis;
        check(a.verdict == "loss" && a.summary == "Loss at hop 2." && a.findings.size() == 3 &&
                  a.findings[0].ttl == 2 && a.findings[0].kind == "loss" &&
                  a.findings[0].severity == "warning" && a.findings[2].ttl == 0 &&
                  a.findings[1].text == "One slow probe.", "analysis round trip");
        json no_analysis = encoded;
        no_analysis["trace_info"].erase("analysis");
        const auto old = no_analysis.get<ScanResult>();
        check(old.trace_info && old.trace_info->analysis.verdict.empty() &&
                  old.trace_info->analysis.findings.empty(), "missing analysis loads empty");
    }

    ScanResult plain = result;
    plain.trace_info.reset();
    const json plain_json = json(plain);
    check(!plain_json.contains("trace_info"), "no trace_info key without info");
    check(!plain_json.get<ScanResult>().trace_info.has_value(), "decode without trace_info");

    json legacy = encoded;
    legacy["trace"] = json::array({{{"ttl", 1}, {"addr", "198.51.100.1"}, {"hostname", "h"},
                                    {"avg_rtt_ms", 2.0}, {"loss_pct", 0.0}, {"asn", "AS64496"}}});
    legacy["trace_info"] = nullptr;
    const auto legacy_result = legacy.get<ScanResult>();
    check(!legacy_result.trace_info.has_value(), "null trace_info decodes to empty");
    check(legacy_result.trace.size() == 1 && legacy_result.trace[0].sent == 0 &&
              legacy_result.trace[0].responders.empty() && legacy_result.trace[0].mtu == 0 &&
              legacy_result.trace[0].asn == "AS64496", "legacy hop");

    std::ostringstream csv, txt;
    check(OutputWriter::write_stream(result, csv, "csv") && OutputWriter::write_stream(result, txt, "txt"),
          "render csv and txt");
    const auto csv_text = csv.str();
    check(csv_text.find("trace_info") != std::string::npos && csv_text.find("serial_mode") != std::string::npos,
          "csv metadata trace_info");
    check(csv_text.find("responders") != std::string::npos && csv_text.find("16001") != std::string::npos,
          "csv trace row");
    const auto text = txt.str();
    check(text.find("Trace  udp to 192.0.2.1, destination reached at hop 3") != std::string::npos, "text header");
    check(text.find("\n2  *\n") != std::string::npos, "text silent hop");
    check(text.find("MTU 1400") != std::string::npos, "text mtu");
    check(text.find("198.51.100.7") != std::string::npos, "text extra responder");
    check(text.find("r1.example.test") != std::string::npos, "text hostname");
    check(text.find("MTU 0") == std::string::npos, "no MTU 0");
    check(text.find("198.51.100.7  0.00 ms  AS64497") != std::string::npos, "text secondary responder ASN");

    check(decoded.trace_info->path_mtu.status == "ok" && decoded.trace_info->path_mtu.limits.size() == 1U &&
              decoded.trace_info->path_mtu.limits[0].ttl == 2, "path MTU round trip");
    {
        TracePaths p;
        check(trace_paths_lines(p).empty(), "no paths block in older reports");
        p.status = "skipped";
        check(trace_paths_lines(p).empty(), "no paths block when skipped");
        p.status = "complete"; p.flows = 6; p.routes = 1; p.probes = 6;
        TracePathNode a, b;
        a.addr = "192.0.2.6"; a.flows = 6; a.next = {"192.0.2.10"};
        b.addr = "192.0.2.18"; b.flows = 5; b.reached = true; b.hostname = "x\x1b[2Jy"; b.asn = "AS64496";
        b.mpls = {{{100, 0, true, 1}}, {{200, 0, true, 1}}};
        p.hops = {{1, 6, 6, true, {a}}};
        check(trace_paths_lines(p) == std::vector<std::string>{"Paths: one route for all 6 flows, no load balancing seen"},
              "single route line");
        p.hops.push_back({2, 12, 11, true, {a, b}});
        p.flows = 11; p.routes = 2; p.status = "partial";
        const auto lines = trace_paths_lines(p);
        check(lines.size() == 3U && lines[0] == "Paths: at least 2 routes seen with 11 flows (incomplete)" &&
                  lines[1] == "  hop 2  192.0.2.6   6/11 flows  -> 192.0.2.10" &&
                  lines[2] == "         192.0.2.18  5/11 flows  target  xy  AS64496", "paths table");
        const auto back = json(p).get<TracePaths>();
        check(json(back) == json(p) && back.hops[1].nodes[1].mpls.size() == 2U, "paths round trip");
        p.hops = {{1, 6, 0, false, {}}, {2, 6, 0, false, {}}}; p.routes = 0;
        check(trace_paths_lines(p) == std::vector<std::string>{"Paths: no hop answered the search"}, "no route is claimed");
        p.status = "failed"; p.error = "a\x1b[2Jb";
        check(trace_paths_lines(p) == std::vector<std::string>{"Paths: search failed: ab"}, "failed search");
    }
    check(text.find("\nPath MTU 1400 (limited after hop 2)\n") != std::string::npos, "text path MTU");
    {
        TraceMonitorReport m;
        check(trace_monitor_lines(m).empty(), "no monitor block without the continuous mode");
        m.cycles = 1; m.seconds = 1.2;
        check(trace_monitor_lines(m) == std::vector<std::string>{"Monitored 1 cycle in 1 s: no route changes"}, "quiet monitor");
        m.cycles = 120; m.seconds = 119.6; m.change_count = 150;
        for (std::uint64_t i = 1; i <= 100; ++i) m.changes.push_back({i, 2, "192.0.2.6", i == 1U ? "\x1b[2J192.0.2.18" : "192.0.2.18"});
        const auto lines = trace_monitor_lines(m);
        check(lines.size() == 22U && lines[0] == "Monitored 120 cycles in 120 s: 150 route changes" &&
                  lines[1] == "  cycle 1: hop 2 changed from 192.0.2.6 to 192.0.2.18" && lines[21] == "  and 130 more", "monitor block");
        m.changes.resize(1); m.change_count = 1; m.error = "send\x1b[2J failed";
        check(trace_monitor_lines(m).back() == "  ended early: send failed", "monitor error");
        ScanResult monitored = result;
        monitored.trace_info->monitor = m;
        TraceDiff d;
        d.summary = "1 difference to the earlier trace."; d.baseline = "2026-01-02 03:04:05";
        d.changes = {{"hop_changed", 2, 2, "hop 2 is 192.0.2.18 now, it was 192.0.2.6.\x1b[2J"}};
        monitored.trace_diff = d;
        check(trace_diff_lines(d) == std::vector<std::string>{
                  "Compared with the trace of 2026-01-02 03:04:05: 1 difference to the earlier trace.",
                  "  - hop 2 is 192.0.2.18 now, it was 192.0.2.6."}, "difference block");
        const json j = monitored;
        const auto back = j.get<ScanResult>();
        check(json(back) == j && back.trace_diff->changes[0].ttl_before == 2 && back.trace_info->monitor.changes[0].cycle == 1U,
              "monitor and differences round trip");
        check(!encoded.contains("trace_diff"), "no differences without --compare");
        std::ostringstream out;
        check(OutputWriter::write_stream(monitored, out, "txt") && out.str().find("Monitored 120 cycles") != std::string::npos &&
                  out.str().find("Compared with the trace of") != std::string::npos, "monitor and differences in text");

        const auto dir = std::filesystem::temp_directory_path() / ("dark-nexus-trace-" + std::to_string(getpid()));
        std::filesystem::create_directories(dir);
        const auto file = [&](const char* name, const std::string& content) {
            std::ofstream(dir / name, std::ios::binary) << content;
            return (dir / name).string();
        };
        const auto refused = [](const std::string& path) {
            try {
                (void)load_trace_report(path);
            } catch (const std::runtime_error&) {
                return true;
            }
            return false;
        };
        const auto loaded = load_trace_report(file("good.json", OutputWriter::to_json_str(monitored)));
        check(json(loaded) == j, "earlier trace loads");
        const auto reason = [&](const char* name, ScanResult report) {
            try {
                (void)load_trace_report(file(name, OutputWriter::to_json_str(report)));
            } catch (const std::runtime_error& error) {
                return std::string(error.what());
            }
            return std::string();
        };
        ScanResult old = result;
        old.trace_info.reset();
        check(reason("old.json", old).find("older version") != std::string::npos &&
                  reason("none.json", ScanResult{}).find("no trace in it") != std::string::npos, "reports without trace details");
        ScanResult other;
        check(refused((dir / "missing.json").string()) && refused(dir.string()) && refused(file("cut.json", "{\"trace\": [")) &&
                  refused(file("types.json", "{\"schema_version\": 3, \"trace\": 5}")) && refused(file("list.json", "[1, 2]")) &&
                  refused(file("empty.json", "")) && refused(file("other.json", OutputWriter::to_json_str(other))),
              "files without a trace are refused");
        check(refused(file("deep.json", std::string(5000000, '['))) &&
                  refused(file("deep2.json", "{\"trace\": " + std::string(1000000, '[') + std::string(1000000, ']') + "}")),
              "deep nesting is refused, not a crash");
        const std::string large = file("large.json", OutputWriter::to_json_str(monitored));
        std::filesystem::resize_file(large, 64U * 1024U * 1024U + 1U);
        const std::string fifo = (dir / "fifo").string();
        check(refused(large) && ::mkfifo(fifo.c_str(), 0600) == 0 && refused(fifo) && refused("/proc/self/maps"),
              "large files and files of unknown size are refused");
        std::filesystem::remove_all(dir);
    }
    {
        check(!result.trace_filter && !encoded.contains("trace_filter"), "no filter map without --filtermap");
        TraceFilterMap map;
        map.summary = "ICMP reaches the target; TCP 443 does not.";
        map.findings = {"TCP 443: hop 2 (192.0.2.6) rejects it (!X)\x1b[2J."};
        map.runs = {{"icmp", 0, "reached", 4, "203.0.113.10", "",
                     {{1, "192.0.2.2", "", false}, {2, "192.0.2.6", "", false}, {3, "", "", false}, {4, "203.0.113.10", "", true}}},
                    {"tcp", 443, "rejected", 2, "192.0.2.6", "!X", {{1, "192.0.2.3", "", false}, {2, "192.0.2.6", "!X", false}}}};
        const std::vector<std::string> expected = {
            "HOP  ADDRESS       ICMP       TCP 443", "1    192.0.2.2     ok         other", "2    192.0.2.6     ok         !X",
            "3    *             *          -", "4    203.0.113.10  target     -", "",
            "Filter map: ICMP reaches the target; TCP 443 does not.", "  ! TCP 443: hop 2 (192.0.2.6) rejects it (!X)."};
        check(trace_filter_lines(map) == expected, "filter map table");
        // A router that refuses one protocol does not stand for the hop others reach.
        TraceFilterMap refused = map;
        refused.runs = {{"icmp", 0, "rejected", 2, "192.0.2.6", "!X", {{1, "192.0.2.2", "", false}, {2, "192.0.2.6", "", false}, {3, "192.0.2.6", "!X", false}, {4, "192.0.2.6", "!X", false}}},
                        {"tcp", 80, "reached", 4, "203.0.113.10", "", {{1, "192.0.2.2", "", false}, {2, "192.0.2.6", "", false}, {3, "192.0.2.10", "", false}, {4, "203.0.113.10", "", true}}}};
        const auto lines = trace_filter_lines(refused);
        check(lines[3] == "3    192.0.2.10    !X         ok" && lines[4] == "4    203.0.113.10  !X         target", "filter map addresses");
        ScanResult mapped = result;
        mapped.trace_filter = map;
        const json j = mapped;
        const auto back = j.get<ScanResult>();
        check(back.trace_filter && json(back) == j && back.trace_filter->runs[1].hops[1].annotation == "!X", "filter map round trip");
        json without = j;
        without["trace_filter"] = nullptr;
        check(!without.get<ScanResult>().trace_filter, "null filter map");
        std::ostringstream map_txt, map_csv;
        check(OutputWriter::write_stream(mapped, map_txt, "txt") && OutputWriter::write_stream(mapped, map_csv, "csv") &&
                  map_txt.str().find("\n2    192.0.2.6     ok         !X\n") != std::string::npos &&
                  map_csv.str().find("trace_filter") != std::string::npos, "filter map in text and csv");
    }
    {
        TraceReport m = info;
        const auto line = [&](TracePathMtu value) {
            m.path_mtu = std::move(value);
            return trace_path_mtu_text(m);
        };
        check(line({}).empty() && line({"skipped", 0, 0, 0, 0, 0, {}}).empty(), "no path MTU line when not measured");
        check(line({"ok", 1500, 0, 1500, 3, 1, {}}) == "Path MTU 1500 (the interface MTU)", "interface MTU");
        check(line({"ok", 1380, 1392, 1500, 3, 9, {{"192.0.2.9", 0, 0}}}) == "Path MTU 1380-1391 (limited by 192.0.2.9)",
              "range when the router gave no value");
        check(line({"black_hole", 1400, 1412, 1500, 3, 20, {}}) ==
                  "Path MTU 1400-1411: larger packets vanish without an ICMP error", "black hole");
        check(line({"unknown", 0, 1500, 1500, 3, 6, {}}) == "Path MTU unknown: large probes got no answer", "unknown");
        check(line({"incomplete", 0, 1500, 1500, 3, 2, {}}) == "Path MTU not determined: the search was cut short", "cut short");
        // The continuous mode met the target further away than the search went.
        m.destination_ttl = 6;
        check(line({"ok", 1500, 0, 1500, 3, 1, {}}) == "Path MTU 1500 up to hop 3 (the interface MTU)", "path got longer");
        m.reached = false;
        check(line({"ok", 1500, 0, 1500, 7, 1, {}}) == "Path MTU 1500 up to hop 7 (the interface MTU)", "partial path");
        check(line({"ok", 1400, 1500, 1500, 0, 1, {{"a\x1b[2J", 0, 1400}}}).find('\x1b') == std::string::npos,
              "path MTU text sanitized");
        json no_mtu = encoded;
        no_mtu["trace_info"].erase("path_mtu");
        check(no_mtu.get<ScanResult>().trace_info->path_mtu.status.empty(), "older report without path MTU");
    }

    check(text.find("Analysis (loss): Loss at hop 2.\n  hop 2 [warning]: 3 of 3 probes lost.\n"
                    "  hop 3: One slow probe.\n  Replies arrived late.\n") != std::string::npos,
          "text analysis block");
    {
        ScanResult hostile = result;
        hostile.trace_info->analysis.verdict = "x\x1b[2Jy";
        hostile.trace_info->analysis.findings[0].text = "a\x1b[2Jb";
        std::ostringstream hostile_out;
        check(OutputWriter::write_stream(hostile, hostile_out, "txt") &&
                  hostile_out.str().find('\x1b') == std::string::npos &&
                  hostile_out.str().find("Analysis (") != std::string::npos, "analysis text sanitized");
        ScanResult none = result;
        none.trace_info->analysis = TraceAnalysis{};
        std::ostringstream none_out;
        check(OutputWriter::write_stream(none, none_out, "txt") &&
                  none_out.str().find("Analysis") == std::string::npos, "no analysis block when empty");

        // Several rate-limited hops: one line where the first was, the JSON keeps all.
        ScanResult limited = result;
        limited.trace_info->analysis.findings = {{3, "rate_limited", "info", "hop 3 leaves 67%."},
                                                 {4, "rtt_jump", "info", "RTT grows."},
                                                 {5, "rate_limited", "info", "hop 5 leaves 33%."},
                                                 {7, "rate_limited", "info", "hop 7 leaves 67%."}};
        const auto shown = trace_display_findings(limited.trace_info->analysis.findings);
        check(shown.size() == 2U && shown[0].ttl == 0 && shown[0].kind == "rate_limited" && shown[1].kind == "rtt_jump" &&
                  shown[0].text.rfind("Hops 3, 5 and 7 leave more probes unanswered than later hops", 0) == 0,
              "rate-limited hops merged for display");
        std::ostringstream limited_out;
        check(OutputWriter::write_stream(limited, limited_out, "txt") &&
                  limited_out.str().find("  Hops 3, 5 and 7 leave") != std::string::npos &&
                  limited_out.str().find("hop 5 leaves 33%") == std::string::npos, "text report shows the merged line");
        check(json(limited)["trace_info"]["analysis"]["findings"].size() == 4U, "JSON keeps one finding per hop");
        const std::vector<TraceFinding> single = {{3, "rate_limited", "info", "hop 3 leaves 67%."}};
        check(trace_display_findings(single).size() == 1U && trace_display_findings(single)[0].ttl == 3,
              "one rate-limited hop keeps its own line");
    }

    ScanResult unreachable = result;
    unreachable.trace_info->stop_reason = "unreachable";
    unreachable.trace[2].annotation = "!X";
    std::ostringstream stop_row;
    check(OutputWriter::write_stream(unreachable, stop_row, "txt") &&
              stop_row.str().find("Trace  udp to 192.0.2.1, unreachable !X at hop 3\n") != std::string::npos,
          "text unreachable stop names code and hop");
    unreachable.trace.clear();
    std::ostringstream no_rows;
    check(OutputWriter::write_stream(unreachable, no_rows, "txt") &&
              no_rows.str().find("Trace  udp to 192.0.2.1, unreachable\n") != std::string::npos &&
              no_rows.str().find("hop 0") == std::string::npos,
          "text unreachable without rows");

    // MPLS labels and RFC 5837 interfaces.
    TraceResponder ext;
    ext.addr = "198.51.100.9"; ext.replies = 1; ext.avg_rtt_ms = 2.0;
    ext.mpls.push_back({24005, 0, false, 1});
    ext.mpls.push_back({16, 5, true, 254});
    TraceInterfaceInfo full;
    full.role = "incoming"; full.ifindex = 3; full.addr = "192.0.2.6"; full.name = "eth1"; full.mtu = 1500;
    TraceInterfaceInfo partial;
    partial.role = "outgoing"; partial.ifindex = 7; partial.mtu = 9000;
    ext.interfaces = {full, partial};
    const json ext_json = json(ext);
    const auto ext_back = ext_json.get<TraceResponder>();
    check(ext_back.mpls.size() == 2 && ext_back.mpls[1].label == 16 && ext_back.mpls[1].tc == 5 &&
              ext_back.mpls[1].bottom && ext_back.mpls[1].ttl == 254 && !ext_back.mpls[0].bottom,
          "ext mpls round trip");
    check(ext_back.interfaces.size() == 2 && ext_back.interfaces[0].role == "incoming" &&
              ext_back.interfaces[0].ifindex == 3 && ext_back.interfaces[0].addr == "192.0.2.6" &&
              ext_back.interfaces[0].name == "eth1" && ext_back.interfaces[0].mtu == 1500 &&
              ext_back.interfaces[1].role == "outgoing" && ext_back.interfaces[1].ifindex == 7 &&
              ext_back.interfaces[1].addr.empty() && ext_back.interfaces[1].name.empty() &&
              ext_back.interfaces[1].mtu == 9000,
          "ext interfaces round trip");
    json old_responder = ext_json;
    old_responder.erase("interfaces");
    check(old_responder.get<TraceResponder>().interfaces.empty(), "report without interfaces loads");

    const auto ext_lines = trace_extension_lines(ext);
    check(ext_lines.size() == 3 &&
              ext_lines[0] == "MPLS L=24005 TC=0 S=0 TTL=1, L=16 TC=5 S=1 TTL=254" &&
              ext_lines[1] == "if in: eth1 #3 192.0.2.6 mtu 1500" && ext_lines[2] == "if out: #7 mtu 9000",
          "extension lines exact");
    check(trace_extension_lines(TraceResponder{}).empty(), "no extension lines");
    TraceResponder hostile;
    TraceInterfaceInfo evil;
    evil.role = "sub-ip"; evil.name = std::string("a\x1b[2J\nb");
    TraceInterfaceInfo longname;
    longname.role = "next-hop"; longname.name = std::string(100, 'x');
    TraceInterfaceInfo bare;
    bare.role = "incoming";
    hostile.interfaces = {evil, longname, bare};
    const auto hostile_lines = trace_extension_lines(hostile);
    check(hostile_lines.size() == 3, "hostile line count");
    for (const auto& line : hostile_lines)
        check(line.find('\x1b') == std::string::npos && line.find('\n') == std::string::npos, "no control bytes");
    check(hostile_lines.size() == 3 && hostile_lines[1].size() <= std::string("if next-hop: ").size() + 63U,
          "name truncated");
    check(hostile_lines.size() == 3 && hostile_lines[2] == "if in:", "empty interface line");

    ScanResult shown = result;
    shown.trace[2].responders[0] = ext;
    TraceResponder second;
    second.addr = "203.0.113.5"; second.replies = 1;
    TraceInterfaceInfo second_if;
    second_if.role = "outgoing"; second_if.name = "ge-0/0/1";
    second.interfaces.push_back(second_if);
    shown.trace[2].responders[1] = second;
    std::ostringstream shown_text;
    check(OutputWriter::write_stream(shown, shown_text, "txt"), "render extension text");
    const auto shown_str = shown_text.str();
    const auto primary_pos = shown_str.find("\n3  192.0.2.1");
    const auto mpls_pos = shown_str.find("\n      MPLS L=24005 TC=0 S=0 TTL=1, L=16 TC=5 S=1 TTL=254\n      if in: eth1 #3 192.0.2.6 mtu 1500\n      if out: #7 mtu 9000\n");
    const auto second_pos = shown_str.find("    203.0.113.5  0.00 ms\n      if out: ge-0/0/1\n");
    check(primary_pos != std::string::npos && mpls_pos != std::string::npos && mpls_pos > primary_pos &&
              second_pos != std::string::npos && second_pos > mpls_pos,
          "text extension lines placement");
    return ok;
}

bool test_unicode_display() {
    bool passed = true;
    const auto check = [&](bool ok, const std::string& label) {
        if (!ok) {
            std::cerr << "FAIL: C11 " << label << '\n';
            passed = false;
        }
    };

    constexpr auto display = InputGuard::OutputMode::Display;
    const std::string ordinary = u8"café € 🚀 العربية עברית \u200c\u200d";
    for (const auto& test : bidi_cases) {
        const std::string marked = "A" + std::string(test.utf8) + ordinary;
        const std::string clean = "A" + ordinary;
        const std::string label = std::string("U+") + test.hex;
        check(sanitize_display(marked, clean.size()) == clean, label + " display and byte budget");
        check(InputGuard::sanitize_clip(marked, clean.size(), display) == clean,
              label + " display clipping after filtering");
        check(InputGuard::sanitize_output(marked) == (test.legacy_keeps ? marked : clean) &&
                  InputGuard::sanitize_clip(marked, marked.size()) == (test.legacy_keeps ? marked : clean),
              label + " legacy output and clipping");

        ScanResult report;
        report.warnings.push_back(marked);
        std::ostringstream text;
        check(OutputWriter::write_stream(report, text, "txt") &&
                  text.str().find("Warning: " + clean + "\n") != std::string::npos &&
                  text.str().find(test.utf8) == std::string::npos,
              label + " TXT display");
    }

    const std::string replacement = "\xEF\xBF\xBD";
    for (const std::string_view bad : {
             "\x80", "\xC0\xAF", "\xE0\x80\x80", "\xF0\x8F\xBF\xBF", "\xED\xA0\x80",
             "\xF4\x90\x80\x80", "\xF5\x80\x80\x80", "\xFF", "\xC3", "\xE2\x82", "\xF0\x9F\x9A"}) {
        std::string expected;
        for (size_t i = 0; i < bad.size(); ++i) expected += replacement;
        const std::string input(bad);
        check(sanitize_display(input) == expected &&
                  sanitize_display(input + ordinary) == expected + ordinary &&
                  InputGuard::sanitize_output(input + ordinary) == expected + ordinary,
              "malformed UTF-8 recovered one byte at a time");
    }

    for (const std::string scalar : {u8"é", u8"€", u8"🚀", u8"\U0010ffff"}) {
        const std::string marked = std::string("\xD8\x9C") + scalar;
        check(sanitize_display(marked, 0U).empty() &&
                  sanitize_display(marked, scalar.size() - 1U).empty() &&
                  sanitize_display(marked, scalar.size()) == scalar &&
                  InputGuard::sanitize_clip(marked + "abcdef", scalar.size() + 3U, display) == scalar + "...",
              "display clipping preserves complete UTF-8 scalars");
    }
    check(sanitize_display("\xFF" "Z", 2U).empty() &&
              sanitize_display("\xFF" "Z", 3U) == replacement &&
              sanitize_display("\xFF" "Z", 4U) == replacement + "Z",
          "replacement character fits atomically");

    const std::string ansi = "a\x1B[31m\x9B" "32m\xC2\x9B" "1m\x1B]0;title\x07\x1BPdata\x1B\\b";
    const std::string osc_alm = "a\x1B]0;\xD8\x9C" "hidden\x07" "b";
    check(sanitize_display(ansi) == "ab" && InputGuard::sanitize_output(ansi) == "ab" &&
              sanitize_display(osc_alm) == "ab" && InputGuard::sanitize_output(osc_alm) == "ahiddenb",
          "CSI and OSC removal, including UTF-8 within an OSC payload");
    const std::string controls = std::string("a\0\x01\x7F", 4U) + "\xC2\x80\xC2\x85"
        "\r\n\t\v\f\xE2\x80\xA8\xE2\x80\xA9" "b";
    check(sanitize_display(controls) == "a       b" &&
              sanitize_display("a\rX\nb") == "a X b" &&
              InputGuard::sanitize_output(controls) == "a       b",
          "single-line control handling");
    return passed;
}

// Pure classification only: no traffic is sent to any address below. "Public"
// cases are range-boundary values adjacent to the reserved blocks.
static bool test_public_ip_classifier() {
    bool ok = true;
    const auto expect = [&](const char* ip, bool want) {
        if (InputGuard::is_public_ip(ip) != want) {
            std::cerr << "is_public_ip(" << ip << ") expected " << (want ? "true" : "false") << '\n';
            ok = false;
        }
    };
    for (const char* ip : {"127.0.0.1", "127.255.255.255", "0.0.0.0", "10.0.0.1", "172.16.0.1",
                           "172.31.255.255", "192.168.1.1", "100.64.0.1", "100.127.255.255",
                           "169.254.1.1", "192.0.0.8", "192.0.2.10", "198.18.0.1", "198.19.255.255",
                           "198.51.100.7", "203.0.113.9", "224.0.0.1", "239.255.255.250",
                           "240.0.0.1", "255.255.255.255",
                           "::", "::1", "fc00::1", "fd12:3456::1", "fe80::1", "febf::1", "fec0::1",
                           "ff02::1", "2001:db8::1", "100::1", "::ffff:127.0.0.1", "::ffff:192.168.0.1",
                           "::ffff:192.0.2.1", "::127.0.0.1",
                           "", "example.com", "localhost", "256.1.1.1", "1.2.3", "::g"}) {
        expect(ip, false);
    }
    for (const char* ip : {"100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.0",
                           "198.17.255.255", "198.20.0.0", "223.255.255.255",
                           "2001:db9::1", "2000::1", "::ffff:100.128.0.0"}) {
        expect(ip, true);
    }
    return ok;
}

int main() {
    if (!test_public_ip_classifier()) return 1;
    if (!test_unicode_display()) return 1;
    if (!test_port_scan_reports()) {
        std::cerr << "Port Scan report serialization or compatibility check failed\n";
        return 1;
    }
    if (!test_network_scan_reports()) {
        std::cerr << "Network scan report check failed\n";
        return 1;
    }
    if (!test_port_scan_completion_status()) return 1;
    if (!test_trace_reports()) return 1;
    ScanResult result;
    result.target = "example.test";
    result.scan_type = "fixture";
    PortEntry port;
    port.port = 443; port.protocol = "tcp"; port.service = "https";
    port.banner = "quoted \"value\", newline\ninvalid byte: \xff";
    result.ports.push_back(port);
    SubEntry subdomain;
    subdomain.sub = "ipv6.example.test";
    subdomain.title = "  =title, \"quoted\"";
    subdomain.ipv6 = {"2001:db8::42"};
    subdomain.wildcard_match = true;
    subdomain.ipv4_status = "failed";
    subdomain.ipv4_error = "fixture A timeout";
    subdomain.ipv6_status = "resolved";
    subdomain.stack = {"nginx"};
    subdomain.discovery_sources = {"fixture"};
    subdomain.doh_fallback = "used";
    SubdomainHttpObservation http;
    http.requested_url = http.effective_url = "https://ipv6.example.test";
    http.method = "GET"; http.http_code = 200; http.transport_code = 23;
    http.headers_complete = true; http.truncated = true;
    http.primary_ip = "2001:db8::42"; http.dns_pinned = true;
    http.error = "fixture capture limit";
    subdomain.http_code = "200";
    subdomain.http_observations.push_back(http);
    result.subdomains.push_back(subdomain);
    SubEntry candidate = subdomain;
    candidate.sub = "uncertain.example.test";
    candidate.dns_status = "wildcard";
    result.subdomain_candidates.push_back(candidate);
    result.dns_records.push_back("example.test. 60 IN A 127.0.0.1");
    result.whois_records = {"Repeated: one", "Repeated: two"};
    result.status = "partial";
    result.errors = {"helper failed, partial reply"};
    result.warnings = {"optional lookup unavailable"};
    result.subdomain_dns.candidate_checks = 1200;
    result.subdomain_dns.ipv4_failed_checks = 3;
    result.subdomain_dns.ipv6_failed_checks = 1;
    result.subdomain_dns.submitted_queries = 4800;
    result.subdomain_dns.stopped_early = true;
    result.subdomain_dns.stop_reason = "fixture outage";
    result.subdomain_dns.skipped_candidates.wildcard = 3;
    result.subdomain_dns.skipped_candidates.probe_failure = 2;
    result.subdomain_dns.skipped_candidates.scope_limit = 1;
    result.subdomain_dns.wildcard_scopes.total = 2;
    result.subdomain_dns.wildcard_scopes.wildcard = 1;
    result.subdomain_dns.wildcard_scopes.probe_failure = 1;
    result.subdomain_dns.wildcard_scopes.limit = 64;
    std::ostringstream json_out;
    if (!OutputWriter::write_stream(result, json_out, "json")) return 1;
    const auto parsed = json::parse(json_out.str());
    if (parsed.at("schema_version") != "3.0") return 1;
    if (parsed.at("subdomain_counts") != json({{"resolved", 1}, {"candidates", 1}, {"total", 2}})) return 1;
    if (parsed.contains("osint") || parsed.contains("osint_hits")) return 1;
    if (parsed.at("ports").at(0).at("port") != 443 || parsed.at("dns_records").size() != 1) return 1;
    if (parsed.at("subdomains").at(0).at("ipv6").at(0) != "2001:db8::42" ||
        parsed.at("subdomains").at(0).at("wildcard_match") != true) return 1;
    if (parsed.at("status") != "partial" || parsed.at("whois_records").size() != 2 ||
        parsed.at("errors").size() != 1 || parsed.at("warnings").size() != 1) return 1;
    const auto roundtrip = parsed.get<ScanResult>();
    if (roundtrip.subdomains.at(0).title != subdomain.title) return 1;
    if (json(roundtrip.subdomain_dns) != json(result.subdomain_dns) ||
        parsed.at("tool_version") != "dark-nexus/" DARK_NEXUS_VERSION) return 1;
    if (roundtrip.subdomains[0].stack != subdomain.stack ||
        roundtrip.subdomains[0].discovery_sources != subdomain.discovery_sources ||
        roundtrip.subdomains[0].doh_fallback != "used" ||
        roundtrip.subdomains[0].ipv4_status != "failed" ||
        roundtrip.subdomains[0].ipv4_error != "fixture A timeout" ||
        roundtrip.subdomains[0].ipv6_status != "resolved" ||
        !roundtrip.subdomains[0].ipv6_error.empty() ||
        roundtrip.subdomain_dns.ipv4_failed_checks != 3 ||
        roundtrip.subdomain_dns.ipv6_failed_checks != 1) return 1;
    if (roundtrip.subdomains[0].http_observations.size() != 1 ||
        !roundtrip.subdomains[0].http_observations[0].truncated ||
        roundtrip.subdomains[0].http_observations[0].body_complete ||
        roundtrip.subdomains[0].http_observations[0].http_code != 200 ||
        roundtrip.subdomains[0].http_observations[0].primary_ip != "2001:db8::42" ||
        !roundtrip.subdomains[0].http_observations[0].dns_pinned) return 1;
    auto legacy_http = parsed["subdomains"][0]["http_observations"][0];
    legacy_http.erase("primary_ip"); legacy_http.erase("dns_pinned");
    const auto old_http = legacy_http.get<SubdomainHttpObservation>();
    if (!old_http.primary_ip.empty() || old_http.dns_pinned || old_http.http_code != 200) return 1;
    if (roundtrip.subdomain_candidates.size() != 1 ||
        roundtrip.subdomain_candidates[0].dns_status != "wildcard") return 1;
    if (roundtrip.status != "partial" || roundtrip.whois_records != result.whois_records ||
        roundtrip.errors != result.errors || roundtrip.warnings != result.warnings) return 1;
    auto legacy = parsed;
    legacy["schema_version"] = "2.0";
    legacy["osint"] = json::array({{{"platform", "legacy fixture"}, {"url", "https://example.test/legacy"}}});
    legacy["osint_hits"] = {"https://example.test/legacy"};
    for (const auto* field : {"stack", "discovery_sources", "doh_fallback"}) legacy["subdomains"][0].erase(field);
    legacy["subdomains"][0].erase("ipv6");
    legacy["subdomains"][0].erase("wildcard_match");
    legacy["subdomains"][0].erase("dns_status");
    legacy["subdomains"][0].erase("ipv4_status");
    legacy["subdomains"][0].erase("ipv6_status");
    legacy["subdomains"][0].erase("ipv4_error");
    legacy["subdomains"][0].erase("ipv6_error");
    legacy["subdomains"][0].erase("http_observations");
    legacy.erase("subdomain_candidates");
    legacy.erase("subdomain_dns");
    for (const auto* field : {"status", "errors", "warnings", "whois_records"}) legacy.erase(field);
    const auto old_report = legacy.get<ScanResult>();
    if (old_report.subdomain_dns.candidate_checks != 0 || old_report.subdomain_dns.stopped_early ||
        old_report.subdomain_dns.skipped_candidates.wildcard != 0 ||
        old_report.subdomain_dns.skipped_candidates.probe_failure != 0 ||
        old_report.subdomain_dns.wildcard_scopes.total != 0 ||
        old_report.subdomain_dns.wildcard_scopes.limit_reached ||
        old_report.subdomain_dns.transient_failures.timeout_queries != 0 ||
        old_report.subdomain_dns.wildcard_retries.retry_batches != 0) return 1;
    auto legacy3 = parsed;
    legacy3.at("subdomain_dns").erase("skipped_candidates");
    legacy3.at("subdomain_dns").erase("wildcard_scopes");
    legacy3.at("subdomain_dns").erase("ipv4_failed_checks");
    legacy3.at("subdomain_dns").erase("ipv6_failed_checks");
    legacy3.at("subdomain_dns").erase("transient_failures");
    legacy3.at("subdomain_dns").erase("wildcard_retries");
    const auto old3_report = legacy3.get<ScanResult>();
    if (old3_report.subdomain_dns.candidate_checks != 1200 ||
        old3_report.subdomain_dns.ipv4_failed_checks != 0 ||
        old3_report.subdomain_dns.ipv6_failed_checks != 0 ||
        old3_report.subdomain_dns.skipped_candidates.wildcard != 0 ||
        old3_report.subdomain_dns.skipped_candidates.probe_failure != 0 ||
        old3_report.subdomain_dns.skipped_candidates.inconclusive != 0 ||
        old3_report.subdomain_dns.skipped_candidates.unprobeable != 0 ||
        old3_report.subdomain_dns.skipped_candidates.scope_limit != 0 ||
        old3_report.subdomain_dns.wildcard_scopes.total != 0 ||
        old3_report.subdomain_dns.wildcard_scopes.clear != 0 ||
        old3_report.subdomain_dns.wildcard_scopes.wildcard != 0 ||
        old3_report.subdomain_dns.wildcard_scopes.probe_failure != 0 ||
        old3_report.subdomain_dns.wildcard_scopes.inconclusive != 0 ||
        old3_report.subdomain_dns.wildcard_scopes.unprobeable != 0 ||
        old3_report.subdomain_dns.wildcard_scopes.cancelled != 0 ||
        old3_report.subdomain_dns.wildcard_scopes.limit != 0 ||
        old3_report.subdomain_dns.wildcard_scopes.limit_reached) return 1;
    if (!old_report.subdomains.at(0).ipv6.empty() || old_report.subdomains.at(0).wildcard_match ||
        !old_report.subdomains.at(0).stack.empty() || !old_report.subdomains.at(0).discovery_sources.empty() ||
        !old_report.subdomains.at(0).doh_fallback.empty()) return 1;
    if (!old_report.subdomains.at(0).http_observations.empty()) return 1;
    if (!old_report.subdomain_candidates.empty() || old_report.subdomains.at(0).dns_status != "resolved" ||
        !old_report.subdomains.at(0).ipv4_status.empty() || !old_report.subdomains.at(0).ipv6_status.empty() ||
        !old_report.subdomains.at(0).ipv4_error.empty() || !old_report.subdomains.at(0).ipv6_error.empty() ||
        old_report.subdomain_dns.ipv4_failed_checks != 0 || old_report.subdomain_dns.ipv6_failed_checks != 0) return 1;
    if (old_report.status != "complete" || !old_report.errors.empty() ||
        !old_report.warnings.empty() || !old_report.whois_records.empty()) return 1;
    const auto legacy_roundtrip = json(old_report);
    if (legacy_roundtrip.at("schema_version") != "3.0" ||
        legacy_roundtrip.contains("osint") || legacy_roundtrip.contains("osint_hits") ||
        legacy_roundtrip.at("subdomains").size() != 1) return 1;
    std::ostringstream csv_out, text_out;
    if (!OutputWriter::write_stream(result, csv_out, "csv") ||
        csv_out.str().find("record_type,target,identifier,value,details\n") != 0 ||
        csv_out.str().find("port,example.test,443,https,") == std::string::npos ||
        csv_out.str().find("dns,example.test,") == std::string::npos ||
        csv_out.str().find("whois,example.test,,Repeated: two,") == std::string::npos ||
        csv_out.str().find("error,example.test,") == std::string::npos ||
        csv_out.str().find("warning,example.test,") == std::string::npos) return 1;
    if (csv_out.str().find("subdomain_candidate,example.test,uncertain.example.test,wildcard,") == std::string::npos)
        return 1;
    if (csv_out.str().find("\"\"skipped_candidates\"\":{\"\"inconclusive\"\":0,\"\"probe_failure\"\":2,\"\"scope_limit\"\":1,\"\"unprobeable\"\":0,\"\"wildcard\"\":3}") == std::string::npos ||
        csv_out.str().find("\"\"wildcard_scopes\"\":{\"\"cancelled\"\":0,\"\"clear\"\":0,\"\"inconclusive\"\":0,\"\"limit\"\":64,\"\"limit_reached\"\":false,\"\"probe_failure\"\":1,\"\"total\"\":2,\"\"unprobeable\"\":0,\"\"wildcard\"\":1}") == std::string::npos)
        return 1;
    if (csv_out.str().find("subdomain,example.test,ipv6.example.test,\"'  =title, \"\"quoted\"\"\",") == std::string::npos ||
        csv_out.str().find("\"\"ipv4_status\"\":\"\"failed\"\"") == std::string::npos ||
        csv_out.str().find("\"\"ipv4_failed_checks\"\":3") == std::string::npos ||
        csv_out.str().find("\"\"ipv6_failed_checks\"\":1") == std::string::npos)
        return 1;
    for (const std::string prefix : {"=", "+", "-", "@", "\t", "  +", u8"＝", u8"\uFEFF="}) {
        ScanResult sample;
        sample.warnings = {prefix + "text"};
        std::ostringstream stream;
        if (!OutputWriter::write_stream(sample, stream, "csv") ||
            stream.str().find(",,'" + sample.warnings.front() + ",") == std::string::npos) return 1;
    }
    if (!OutputWriter::write_stream(result, text_out, "txt") ||
        text_out.str().find("443/tcp") == std::string::npos ||
        text_out.str().find("Status: partial") == std::string::npos ||
        text_out.str().find("Repeated: two") == std::string::npos ||
        text_out.str().find("2001:db8::42") == std::string::npos ||
        text_out.str().find("[IPv4 lookup failed: fixture A timeout]") == std::string::npos ||
        text_out.str().find("Error: helper failed") == std::string::npos) return 1;
    if (text_out.str().find("Uncertain subdomain candidates") == std::string::npos ||
        text_out.str().find("uncertain.example.test  [wildcard]") == std::string::npos) return 1;
    if (OutputWriter::format_for("report.JSON") != "json" ||
        OutputWriter::format_for("-") != "json" ||
        OutputWriter::format_for("report.txt", "csv") != "csv") return 1;
    std::ostringstream invalid;
    if (OutputWriter::write_stream(result, invalid, "bad")) return 1;
    if (OutputWriter::write(result, "/nonexistent-dark-nexus-directory/report.json")) return 1;
    const auto running = OutputWriter::subdomain_checkpoint(result, false);
    const auto final = OutputWriter::subdomain_checkpoint(result, true);
    if (running.at("status") != "running" || running.at("end_time") != "" ||
        running.at("checkpoint").at("final") != false || final.at("status") != result.status ||
        final.at("checkpoint").at("final") != true || final.at("checkpoint").at("saved_at").get<std::string>().size() != 20 ||
        running.contains("results") || running.contains("rows")) return 1;
    ScanResult mono = result;
    mono.duration_ms = 0;
    mono.monotonic_start = std::chrono::steady_clock::now() - std::chrono::milliseconds(50);
    const auto mono_running = OutputWriter::subdomain_checkpoint(mono, false);
    const auto mono_final = OutputWriter::subdomain_checkpoint(mono, true);
    if (mono_running.at("status") != "running" || !mono_running.at("end_time").get<std::string>().empty() ||
        mono_running.at("duration_ms").get<int>() < 40 || mono_final.at("duration_ms").get<int>() != 0) return 1;
    ScanResult empty;
    empty.errors.push_back("error");
    if (OutputWriter::completion_status(empty, false) != "failed" ||
        OutputWriter::completion_status(empty, true) != "cancelled" ||
        OutputWriter::completion_status(result, false) != "partial") return 1;
    ScanResult candidate_only = empty;
    candidate_only.subdomain_candidates.push_back(candidate);
    if (OutputWriter::completion_status(candidate_only, false) != "partial" ||
        OutputWriter::completion_status(candidate_only, true) != "cancelled") return 1;
    empty.errors.clear();
    if (OutputWriter::completion_status(empty, false) != "complete") return 1;
    TempDirectory temp;
    ScanResult report = result;
    report.target = "Example.Test.";
    report.errors.clear(); report.status = "complete";
    SubEntry first; first.sub = "aaa.example.test";
    report.subdomains.push_back(first);
    if (!OutputWriter::write_subdomain_reports(report) || report.target != "example.test") return 1;
    const auto disk = read_json("example.test_subdomains.json");
    auto checkpoint = read_json("example.test_subdomains_checkpoint.json");
    checkpoint.erase("checkpoint");
    if (disk != json::parse(OutputWriter::to_json_str(report)) || checkpoint != disk || disk.at("subdomains")[0].at("sub") != first.sub) return 1;
    std::ifstream csv_file("example.test_subdomains.csv");
    std::ostringstream csv_disk; csv_disk << csv_file.rdbuf();
    std::ostringstream csv_expected; OutputWriter::write_stream(report, csv_expected, "csv");
    if (csv_disk.str() != csv_expected.str() || csv_disk.str().find("subdomain_counts") == std::string::npos) return 1;
    std::filesystem::create_directory("explicit.json");
    if (OutputWriter::write(report, "explicit.json") || !std::filesystem::is_directory("explicit.json")) return 1;
    std::filesystem::create_directory("failure.test_subdomains.csv");
    report.target = "failure.test";
    if (OutputWriter::write_subdomain_reports(report) || report.status != "partial" ||
        report.errors.size() != 1 || !std::filesystem::is_directory("failure.test_subdomains.csv")) return 1;
    const auto failed_json = read_json("failure.test_subdomains.json");
    auto failed_checkpoint = read_json("failure.test_subdomains_checkpoint.json");
    failed_checkpoint.erase("checkpoint");
    if (failed_json != json::parse(OutputWriter::to_json_str(report)) || failed_checkpoint != failed_json) return 1;
    report.target = "../bad"; report.status = "cancelled";
    if (OutputWriter::write_subdomain_reports(report) || report.status != "cancelled") return 1;
    report.target = "127.0.0.1";
    if (OutputWriter::write_subdomain_reports(report) || report.status != "cancelled") return 1;

    auto make_long_domain = [](std::size_t length, char tail_tag) {
        const std::string suffix = ".example.test";
        const std::size_t body_len = length - suffix.size();
        std::string body;
        while (body.size() < body_len) {
            if (!body.empty()) body.push_back('.');
            const std::size_t remaining = body_len - body.size();
            const std::size_t chunk = remaining > 63 ? (remaining == 64 ? 62 : 63) : remaining;
            body.append(chunk, 'a');
        }
        body.back() = tail_tag;
        return body + suffix;
    };
    const auto standard_paths = OutputWriter::subdomain_report_paths("Example.Test.");
    if (standard_paths.shortened || standard_paths.prefix != "example.test" ||
        standard_paths.json_path != "example.test_subdomains.json" ||
        standard_paths.csv_path != "example.test_subdomains.csv" ||
        standard_paths.checkpoint_path != "example.test_subdomains_checkpoint.json") return 1;

    const std::string d228 = make_long_domain(228, 'a');
    const auto p228 = OutputWriter::subdomain_report_paths(d228);
    if (p228.shortened || p228.checkpoint_path.size() != 255) return 1;
    ScanResult r228;
    r228.target = d228; r228.scan_type = "subdomain";
    if (!OutputWriter::write_subdomain_reports(r228) || r228.target != d228 || !r228.warnings.empty()) return 1;
    if (read_json(p228.json_path).at("target") != d228 ||
        read_json(p228.checkpoint_path).at("target") != d228) return 1;
    {
        std::ifstream csv228(p228.csv_path);
        std::ostringstream buf; buf << csv228.rdbuf();
        if (buf.str().find("metadata," + d228 + ",") == std::string::npos) return 1;
    }

    const std::string d229 = make_long_domain(229, 'a');
    const auto p229 = OutputWriter::subdomain_report_paths(d229);
    if (!p229.shortened || p229.checkpoint_path.size() > 255) return 1;
    ScanResult r229;
    r229.target = d229; r229.scan_type = "subdomain";
    if (!OutputWriter::write_subdomain_reports(r229) || r229.target != d229 || r229.warnings.size() != 1) return 1;
    if (!OutputWriter::write_subdomain_reports(r229) || r229.warnings.size() != 1) return 1;
    if (read_json(p229.json_path).at("target") != d229 ||
        read_json(p229.checkpoint_path).at("target") != d229) return 1;
    {
        std::ifstream csv229(p229.csv_path);
        std::ostringstream buf; buf << csv229.rdbuf();
        if (buf.str().find("metadata," + d229 + ",") == std::string::npos) return 1;
    }

    const std::string d253a = make_long_domain(253, 'a');
    const std::string d253b = make_long_domain(253, 'b');
    if (d253a.substr(0, 220) != d253b.substr(0, 220) || d253a == d253b) return 1;
    const auto p253a = OutputWriter::subdomain_report_paths(d253a);
    const auto p253b = OutputWriter::subdomain_report_paths(d253b);
    if (!p253a.shortened || !p253b.shortened || p253a.prefix == p253b.prefix ||
        p253a.json_path == p253b.json_path || p253a.csv_path == p253b.csv_path ||
        p253a.checkpoint_path == p253b.checkpoint_path ||
        p253a.checkpoint_path.size() > 255 || p253b.checkpoint_path.size() > 255) return 1;
    ScanResult r253a, r253b;
    r253a.target = d253a; r253a.scan_type = "subdomain";
    r253b.target = d253b; r253b.scan_type = "subdomain";
    if (!OutputWriter::write_subdomain_reports(r253a) || !OutputWriter::write_subdomain_reports(r253b)) return 1;
    if (read_json(p253a.json_path).at("target") != d253a ||
        read_json(p253a.checkpoint_path).at("target") != d253a ||
        read_json(p253b.json_path).at("target") != d253b ||
        read_json(p253b.checkpoint_path).at("target") != d253b) return 1;
    {
        std::ifstream csv_a(p253a.csv_path), csv_b(p253b.csv_path);
        std::ostringstream buf_a, buf_b; buf_a << csv_a.rdbuf(); buf_b << csv_b.rdbuf();
        if (buf_a.str().find("metadata," + d253a + ",") == std::string::npos ||
            buf_b.str().find("metadata," + d253b + ",") == std::string::npos) return 1;
    }

    std::string atomic_err;
    const std::string name255 = std::string(250, 'x') + ".json";
    if (!write_atomic_file(name255, "{\"ok\":true}\n", atomic_err)) return 1;
    {
        std::ifstream written(name255);
        std::ostringstream buf; buf << written.rdbuf();
        if (buf.str() != "{\"ok\":true}\n") return 1;
    }
    std::atomic<bool> cancelled{true};
    if (write_atomic_file(name255, "replacement", atomic_err, true, &cancelled)) return 1;
    if (read_json(name255) != json{{"ok", true}}) return 1;
    const auto drop_dir = temp.path / "drop";
    std::filesystem::create_directory(drop_dir);
    std::filesystem::permissions(drop_dir, std::filesystem::perms::owner_write | std::filesystem::perms::owner_exec);
    const bool drop_ok = write_atomic_file((drop_dir / "report").string(), "report", atomic_err);
    std::filesystem::permissions(drop_dir, std::filesystem::perms::owner_all);
    if (!drop_ok) return 1;
    const std::string name256 = std::string(251, 'x') + ".json";
    if (write_atomic_file(name256, "{\"ok\":true}\n", atomic_err) || atomic_err.empty()) return 1;
    for (const auto& entry : std::filesystem::directory_iterator(temp.path)) {
        if (entry.path().filename().string().find(".tmp.") != std::string::npos) return 1;
    }

    const auto conflict_dir = temp.path / "conflicts";
    std::filesystem::create_directory(conflict_dir);
    std::filesystem::create_directory(conflict_dir / "sub");
    std::filesystem::create_directory_symlink(conflict_dir, conflict_dir / "alias");
    std::filesystem::current_path(conflict_dir);

    if (!OutputWriter::paths_conflict("alias/sub/../future.json", "future.json")) return 1;
    if (OutputWriter::paths_conflict("future.json", "other.json")) return 1;
    std::filesystem::create_symlink("future.json", "dangling.log");
    if (!OutputWriter::paths_conflict("dangling.log", "future.json") ||
        !OutputWriter::paths_conflict("future.json", "dangling.log")) return 1;
    {
        std::ofstream real("real.txt");
        real << "keep\n";
    }
    std::filesystem::create_symlink("real.txt", "link.txt");
    std::filesystem::create_hard_link("real.txt", "hard.txt");
    if (!OutputWriter::paths_conflict("real.txt", "link.txt") ||
        !OutputWriter::paths_conflict("real.txt", "hard.txt")) return 1;

    {
        std::ofstream chk("example.test_subdomains_checkpoint.json");
        chk << "127.0.0.1\n";
    }
    std::filesystem::create_symlink("example.test_subdomains_checkpoint.json", "resolvers.txt");
    bool threw_resolver_conflict = false;
    try {
        OutputWriter::validate_resolver_destination("resolvers.txt", "example.test_subdomains_checkpoint.json");
    } catch (const std::runtime_error& err) {
        threw_resolver_conflict = std::string(err.what()).find("conflicts with input DNS resolver file") != std::string::npos;
    }
    if (!threw_resolver_conflict) return 1;

    ScanResult resolver_conflict;
    resolver_conflict.target = "example.test";
    resolver_conflict.scan_type = "subdomain";
    if (OutputWriter::write_subdomain_reports(resolver_conflict) ||
        resolver_conflict.status != "failed" ||
        resolver_conflict.errors.empty() ||
        resolver_conflict.errors[0].find("conflicts with input DNS resolver file") == std::string::npos) return 1;
    {
        std::ifstream chk("example.test_subdomains_checkpoint.json");
        std::ostringstream buf;
        buf << chk.rdbuf();
        if (buf.str() != "127.0.0.1\n") return 1;
    }
    if (std::filesystem::exists("example.test_subdomains.json") ||
        std::filesystem::exists("example.test_subdomains.csv")) return 1;

    {
        std::ofstream log("protected.log");
        log << "LOG_MARKER\n";
    }
    ScanResult protected_write;
    protected_write.target = "example.test";
    protected_write.scan_type = "whois";
    OutputWriter::register_protected_input(protected_write, "protected.log", "log file");
    if (OutputWriter::write(protected_write, "alias/protected.log", "json")) return 1;
    {
        std::ifstream log("protected.log");
        std::ostringstream buf;
        buf << log.rdbuf();
        if (buf.str() != "LOG_MARKER\n") return 1;
    }
    std::filesystem::current_path(temp.path);

    // P2: subdomain_coverage, transient_failures/wildcard_retries roundtrip, summarize_subdomain_http, SubdomainReportLock
    {
        ScanResult wildcard_only;
        wildcard_only.scan_type = "subdomain";
        wildcard_only.target = "example.test";
        wildcard_only.status = "complete";
        wildcard_only.subdomain_dns.candidate_checks = 10;
        wildcard_only.subdomain_dns.skipped_candidates.wildcard = 3;
        wildcard_only.subdomain_dns.transient_failures.timeout_queries = 4;
        wildcard_only.subdomain_dns.transient_failures.servfail_queries = 2;
        wildcard_only.subdomain_dns.wildcard_retries.retry_batches = 1;
        wildcard_only.subdomain_dns.wildcard_retries.retry_probes = 3;
        wildcard_only.subdomain_dns.wildcard_retries.recovered_probes = 3;
        const auto cov_wc = OutputWriter::subdomain_coverage(wildcard_only);
        if (cov_wc.at("status") != "complete" || cov_wc.at("complete") != true ||
            cov_wc.at("wildcard_filtered_candidates") != 3 || cov_wc.at("unchecked_candidates") != 0) return 1;
        const auto roundtrip_stats = json::parse(OutputWriter::to_json_str(wildcard_only)).get<ScanResult>();
        if (roundtrip_stats.subdomain_dns.transient_failures.timeout_queries != 4 ||
            roundtrip_stats.subdomain_dns.transient_failures.servfail_queries != 2 ||
            roundtrip_stats.subdomain_dns.wildcard_retries.recovered_probes != 3) return 1;

        ScanResult unchecked_scope = wildcard_only;
        unchecked_scope.subdomain_dns.skipped_candidates.scope_limit = 5;
        const auto cov_partial = OutputWriter::subdomain_coverage(unchecked_scope);
        if (cov_partial.at("status") != "partial_unchecked_scopes" ||
            cov_partial.at("complete") != false ||
            cov_partial.at("unchecked_candidates") != 5 ||
            cov_partial.at("unchecked_reasons").at("scope_limit") != 5) return 1;
        const auto running_cov = OutputWriter::subdomain_checkpoint(unchecked_scope, false);
        if (running_cov.at("subdomain_coverage").at("status") != "running" ||
            running_cov.at("subdomain_coverage").at("complete") != false) return 1;
        std::ostringstream txt_cov, csv_cov;
        if (!OutputWriter::write_stream(unchecked_scope, txt_cov, "txt") ||
            txt_cov.str().find("Coverage: partial_unchecked_scopes") == std::string::npos ||
            txt_cov.str().find("scope_limit=5") == std::string::npos) return 1;
        if (!OutputWriter::write_stream(unchecked_scope, csv_cov, "csv") ||
            csv_cov.str().find("partial_unchecked_scopes") == std::string::npos) return 1;

        ScanResult failed_cov = wildcard_only;
        failed_cov.status = "failed";
        failed_cov.errors.push_back("No healthy DNS resolvers");
        const auto cov_failed = OutputWriter::subdomain_coverage(failed_cov);
        if (cov_failed.at("status") != "failed" || cov_failed.at("complete") != false) return 1;
    }

    {
        SubdomainHttpObservation https_ok;
        https_ok.requested_url = "https://a.example.test";
        https_ok.http_code = 200;
        https_ok.headers_complete = true;
        https_ok.body_complete = true;
        const auto s_ok = OutputWriter::summarize_subdomain_http({https_ok});
        if (!s_ok.has_status || s_ok.status_token != "HTTPS 200" || !s_ok.note.empty()) return 1;

        SubdomainHttpObservation https_trunc = https_ok;
        https_trunc.body_complete = false;
        https_trunc.truncated = true;
        const auto s_trunc = OutputWriter::summarize_subdomain_http({https_trunc});
        if (s_trunc.status_token != "HTTPS 200" || s_trunc.note != "[HTTPS body truncated at local limit]") return 1;

        SubdomainHttpObservation https_to = https_ok;
        https_to.body_complete = false;
        https_to.timed_out = true;
        const auto s_to = OutputWriter::summarize_subdomain_http({https_to});
        if (s_to.status_token != "HTTPS 200" || s_to.note != "[HTTPS body timeout]") return 1;

        SubdomainHttpObservation https_cert;
        https_cert.requested_url = "https://b.example.test";
        https_cert.transport_code = 60;
        https_cert.error = "SSL certificate problem";
        SubdomainHttpObservation http_fb = https_ok;
        http_fb.requested_url = "http://b.example.test";
        const auto s_fb = OutputWriter::summarize_subdomain_http({https_cert, http_fb});
        if (!s_fb.has_status || s_fb.status_token != "HTTP 200" ||
            s_fb.note != "[HTTPS TLS certificate verification failed -> HTTP 200]") return 1;

        SubdomainHttpObservation http_connect;
        http_connect.requested_url = "http://c.example.test";
        http_connect.transport_code = 7;
        const auto s_connect = OutputWriter::summarize_subdomain_http({https_cert, http_connect});
        if (s_connect.has_status || s_connect.status_token != "-" ||
            s_connect.note != "[HTTPS TLS certificate verification failed; HTTP could not connect]") return 1;
        http_connect.error = "Network is unreachable";
        if (OutputWriter::summarize_subdomain_http({http_connect}).note != "[HTTP Network is unreachable]") return 1;

        SubdomainHttpObservation tls_failure = https_cert;
        tls_failure.transport_code = 58;
        if (OutputWriter::summarize_subdomain_http({tls_failure}).note != "[HTTPS TLS local certificate error]") return 1;
        tls_failure.transport_code = 77;
        if (OutputWriter::summarize_subdomain_http({tls_failure}).note != "[HTTPS TLS CA file error]") return 1;
        tls_failure.transport_code = 35;
        if (OutputWriter::summarize_subdomain_http({tls_failure}).note != "[HTTPS TLS handshake failed]") return 1;
        tls_failure.cancelled = true;
        if (OutputWriter::summarize_subdomain_http({tls_failure}).note != "[HTTPS cancelled]") return 1;

        SubdomainHttpObservation ssl_shutdown_after_200 = https_ok;
        ssl_shutdown_after_200.body_complete = false;
        ssl_shutdown_after_200.transport_code = 80;
        ssl_shutdown_after_200.error = "SSL shutdown\nfailed";
        const auto s_shut = OutputWriter::summarize_subdomain_http({ssl_shutdown_after_200});
        if (s_shut.status_token != "HTTPS 200" ||
            s_shut.note != "[HTTPS transfer incomplete: SSL shutdown failed]") return 1;
    }

    {
        const auto lock_dir = temp.path / "locks";
        std::filesystem::create_directory(lock_dir);
        std::filesystem::current_path(lock_dir);
        const std::string sentinel = ".example.test_subdomains.lock";
        {
            std::ofstream file(sentinel);
            file << "existing sentinel contents";
        }
        {
            auto l1 = SubdomainReportLock::acquire("Example.Test.");
            if (!l1.matches("example.test")) return 1;
            std::filesystem::current_path(temp.path);
            l1.release();
            if (!std::filesystem::exists(lock_dir / sentinel)) return 1;
            std::filesystem::current_path(lock_dir);
        }
        {
            ScanResult losing_run;
            losing_run.target = "example.test";
            ScanResult owning_run;
            owning_run.target = "example.test";
            OutputWriter::hold_subdomain_report_lock(owning_run, owning_run.target);
            ScanResult late_export;
            late_export.target = owning_run.target;
            if (OutputWriter::write_subdomain_reports(late_export)) return 1;
            bool denied = false;
            try {
                OutputWriter::hold_subdomain_report_lock(losing_run, losing_run.target);
            } catch (const std::runtime_error&) {
                denied = true;
            }
            if (!denied || OutputWriter::write_subdomain_reports(losing_run)) return 1;
            if (!OutputWriter::write_subdomain_reports(owning_run)) return 1;
            if (!OutputWriter::write_subdomain_reports(owning_run)) return 1;
            std::filesystem::current_path(temp.path);
            if (OutputWriter::write_subdomain_reports(owning_run)) return 1;
            std::filesystem::current_path(lock_dir);
            owning_run.subdomain_report_lock.reset();
            if (OutputWriter::write_subdomain_reports(late_export)) return 1;
            if (OutputWriter::write_subdomain_reports(losing_run)) return 1;
            if (!read_json("example.test_subdomains.json").at("errors").empty()) return 1;
            if (OutputWriter::write_json(owning_run, ".another.test_subdomains.lock")) return 1;
        }
        int pipe_fds[2]{-1, -1};
        if (pipe(pipe_fds) != 0) return 1;
        const pid_t child = fork();
        if (child < 0) return 1;
        if (child == 0) {
            close(pipe_fds[0]);
            try {
                auto child_lock = SubdomainReportLock::acquire("example.test");
                const char ready = '1';
                (void)write(pipe_fds[1], &ready, 1);
                close(pipe_fds[1]);
                pause();
            } catch (...) {
                close(pipe_fds[1]);
                _exit(2);
            }
            _exit(0);
        }
        close(pipe_fds[1]);
        char signal_byte = 0;
        if (read(pipe_fds[0], &signal_byte, 1) != 1 || signal_byte != '1') {
            close(pipe_fds[0]);
            kill(child, SIGKILL);
            waitpid(child, nullptr, 0);
            return 1;
        }
        close(pipe_fds[0]);
        bool blocked = false;
        try {
            auto contender = SubdomainReportLock::acquire("example.test");
        } catch (const std::runtime_error& err) {
            blocked = std::string(err.what()).find("already active") != std::string::npos;
        }
        kill(child, SIGKILL);
        int status = 0;
        waitpid(child, &status, 0);
        if (!blocked) return 1;
        auto recovered_lock = SubdomainReportLock::acquire("example.test");
        recovered_lock.release();
        std::ifstream sentinel_file(sentinel);
        std::string sentinel_contents;
        std::getline(sentinel_file, sentinel_contents);
        if (sentinel_contents != "existing sentinel contents") return 1;
        std::filesystem::current_path(temp.path);
    }

    // Item 22: OutputWriter::write / write_json / write_csv propagate error_out from guards and write_atomic_file.
    {
        ScanResult sample;
        sample.scan_type = "port_scan";
        sample.target = "127.0.0.1";
        sample.status = "complete";

        std::string err;
        if (OutputWriter::write(sample, "", "json", &err) || err != "invalid output filename") return 1;

        err.clear();
        if (OutputWriter::write_json(sample, ".example.test_subdomains.lock", &err) ||
            err.find("reserved for subdomain report locks") == std::string::npos) return 1;

        err.clear();
        if (OutputWriter::write_csv(sample, "example.test_subdomains.csv", &err) ||
            err.find("reserved automatic subdomain report path") == std::string::npos) return 1;

        ScanResult protected_res = sample;
        const auto guarded_file = temp.path / "guarded_log.jsonl";
        OutputWriter::register_protected_input(protected_res, guarded_file.string(), "log file");
        err.clear();
        if (OutputWriter::write(protected_res, guarded_file.string(), "json", &err) ||
            err.find("conflicts with log file") == std::string::npos) return 1;

        // Existing directory destination fails inside write_atomic_file and propagates the OS reason.
        const auto existing_dir = temp.path / "dir_as_output";
        std::filesystem::create_directory(existing_dir);
        err.clear();
        if (OutputWriter::write(sample, existing_dir.string(), "json", &err) ||
            err.find("cannot write") == std::string::npos) return 1;

        // Read-only parent directory fails inside write_atomic_file (skip assertion only if running as root).
        if (::geteuid() != 0) {
            const auto ro_dir = temp.path / "readonly_dir";
            std::filesystem::create_directory(ro_dir);
            struct ChmodGuard {
                std::filesystem::path p;
                ~ChmodGuard() { (void)::chmod(p.c_str(), 0700); }
            } ro_guard{ro_dir};
            if (::chmod(ro_dir.c_str(), 0500) != 0) return 1;
            err.clear();
            if (OutputWriter::write_json(sample, (ro_dir / "out.json").string(), &err) ||
                err.find("cannot create output") == std::string::npos) return 1;
        }

        // Successful write clears any stale error_out string.
        err = "stale error";
        const auto ok_path = temp.path / "clean_out.json";
        if (!OutputWriter::write(sample, ok_path.string(), "json", &err) || !err.empty()) return 1;
    }

    // Item 23: Text reports enforce single-line, ANSI/OSC-free, valid UTF-8 output.
    {
        ScanResult hostile;
        hostile.scan_type = "port_scan";
        hostile.target = "127.0.0.1";
        hostile.resolved_ip = "127.0.0.1";
        hostile.status = "complete";
        hostile.os_guess = "Linux\x1b[31m\x1b]0;title\x07\r\nForgedOS";
        hostile.warnings = {"warn\x1b[?25l\nforged_warn\xE2\x80\xA8Москва"};
        hostile.errors = {"err\x9b" "31m\xff\xfe" "café"};
        PortEntry hp;
        hp.port = 80;
        hp.protocol = "tcp";
        hp.service = "http";
        hp.banner = "Banner\x1b[31m\r\nForgedBanner\xff";
        hp.http = true;
        hp.http_status_code = 200;
        hp.http_title = "Title\x1b]52;c;abc\x1b\\\nМосква";
        hp.tls = true;
        hp.tls_cn = "cn\xE2\x80\xAE.example.test\nforged";
        hp.vulns = {"CVE-0000:HIGH:desc\x1b[31m\nforged_vuln"};
        hostile.ports.push_back(hp);

        SubEntry sub;
        sub.sub = "utf8.example.test";
        SubdomainHttpObservation obs;
        obs.http_code = 0;
        // 39 * 2-byte 'é' (78 bytes) + 3-byte '€' (bytes 78..80) -> must clip cleanly at 78 bytes, not tear '€'.
        for (int k = 0; k < 39; ++k) obs.error += "\xC3\xA9";
        obs.error += "\xE2\x82\xAC";
        sub.http_observations.push_back(obs);
        hostile.subdomains.push_back(sub);

        std::ostringstream txt_out;
        if (!OutputWriter::write_stream(hostile, txt_out, "txt")) return 1;
        const std::string text = txt_out.str();
        if (text.find('\x1b') != std::string::npos || text.find('\xff') != std::string::npos ||
            text.find("\xE2\x80\xA8") != std::string::npos || text.find("\xE2\x80\xAE") != std::string::npos) {
            return 1;
        }
        if (text.find("OS: Linux ForgedOS\n") == std::string::npos ||
            text.find("Warning: warn forged_warn Москва\n") == std::string::npos ||
            text.find("Error: err\xEF\xBF\xBD\xEF\xBF\xBD" "caf\xC3\xA9\n") == std::string::npos ||
            text.find("HTTP title: Title Москва\n") == std::string::npos ||
            text.find("TLS CN: cn.example.test forged\n") == std::string::npos ||
            text.find("Vulnerability hint: CVE-0000:HIGH:desc forged_vuln\n") == std::string::npos) {
            return 1;
        }
        const auto summary = OutputWriter::summarize_subdomain_http(sub.http_observations, "");
        std::string expected_78;
        for (int k = 0; k < 39; ++k) expected_78 += "\xC3\xA9";
        if (summary.note != "[HTTP " + expected_78 + "]") return 1;
    }

    std::cout << "report serialization, escaping and errors passed\n";
}

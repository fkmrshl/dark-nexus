#include "output.hpp"
#include "atomic_file.hpp"
#include <iostream>
#include <sstream>
#include <filesystem>
#include <fstream>
#include <cstdlib>
#include <csignal>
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

int main() {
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
        parsed.at("tool_version") != "dark-nexus/2.1.0") return 1;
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

    std::cout << "report serialization, escaping and errors passed\n";
}

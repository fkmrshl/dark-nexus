#include "../src/subdomain_common.hpp"
#include "dns_response.hpp"
#include "json_guard.hpp"
#include "process.hpp"
#include <algorithm>
#include <iostream>
#include <nlohmann/json.hpp>
#include <deque>

namespace {
int checks = 0, failures = 0;
std::deque<CurlResponse> responses;
std::vector<std::string> requested;
std::string process_mode;
std::vector<std::vector<std::string>> process_calls;
void check(bool okay, const std::string& label) {
    ++checks;
    if (!okay) { ++failures; std::cerr << "FAIL: " << label << '\n'; }
}
void queue(const std::string& body, long status = 200, bool complete = true) {
    CurlResponse response;
    response.body = body;
    response.http_code = status;
    response.transport_code = complete ? 0 : 28;
    response.success = complete && status >= 200 && status < 300;
    if (!complete) response.error = "fixture timeout";
    responses.push_back(std::move(response));
}
CurlResponse next(const std::string& url) {
    requested.push_back(url);
    if (responses.empty()) throw std::logic_error("unexpected fixture request");
    auto response = std::move(responses.front());
    responses.pop_front();
    return response;
}
std::string doh(const std::string& answer, int status = 0) {
    return "{\"Status\":" + std::to_string(status) + ",\"Answer\":" + answer + "}";
}
}

void subdomain_warning(const std::string& warning) { g_result.warnings.push_back(warning); }
CurlResponse libcurl_get(const std::string& url, const std::string&, const std::string&, int,
                         const std::vector<std::string>&, SubdomainHttpMode) { return next(url); }
CurlResponse libcurl_post(const std::string& url, const std::string&, int,
                          const std::vector<std::string>&, const std::string&, const std::string&) { return next(url); }
ProcessResult run_process(const std::vector<std::string>& args, int, const std::atomic<bool>*, std::size_t) {
    process_calls.push_back(args);
    ProcessResult result;
    if (process_mode == "failure") { result.code = 9; return result; }
    result.code = 0;
    result.out = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr ra; QUERY: 1\n";
    const auto& type = args.back();
    if (type == "MX") result.out += "example.test. 60 IN MX 10 mail.example.test.\n";
    if (type == "NS") result.out += "example.test. 60 IN NS ns.example.test.\n";
    if (type == "SRV") result.out += "example.test. 60 IN SRV 0 0 443 srv.example.test.\n";
    if (type == "TXT") result.out += "example.test. 60 IN TXT \"v=spf1 include:txt.example.test -all\"\n";
    return result;
}

int main() {
    for (const auto& name : {"WWW.Example.Test.", " *.api.example.test ", "deep.api.example.test"})
        check(normalize_subdomain_name(name, "example.test").has_value(), "strict child name normalized");
    for (const auto& name : {"example.test", "notexample.test", "foo.example.test.evil", "bad_name.example.test",
            "@api.example.test", "+trace", "10 mail.example.test", "a..example.test"})
        check(!normalize_subdomain_name(name, "example.test"), "invalid or out-of-scope name rejected");
    const auto root_variants = generate_permutations({"API.Example.Test."}, "example.test");
    const std::set<std::string> root_names(root_variants.begin(), root_variants.end());
    check(root_names.count("api-dev.example.test") && root_names.count("apidev.example.test") &&
          root_names.count("dev-api.example.test") && root_names.count("devapi.example.test"),
          "direct child permutations retain existing normalized forms");
    const auto nested_variants = generate_permutations({"api.dev.example.test"}, "example.test");
    const std::set<std::string> nested_names(nested_variants.begin(), nested_variants.end());
    check(nested_names.count("api-dev.dev.example.test") && nested_names.count("apidev.dev.example.test") &&
          nested_names.count("dev-api.dev.example.test") && nested_names.count("devapi.dev.example.test") &&
          !nested_names.count("api-dev.example.test"), "nested child permutations preserve direct parent scope");
    check(std::all_of(nested_variants.begin(), nested_variants.end(), [](const auto& name) {
              const std::string suffix = ".dev.example.test";
              return name.size() > suffix.size() && name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0;
          }), "every nested permutation remains in its seed branch");
    check(generate_permutations({"example.test", "api.foreign.test", "api.example.test.evil", "bad_name.example.test"},
                                "example.test").empty(), "apex, malformed and foreign seeds cannot generate candidates");
    const auto script_urls = extract_script_urls(R"(
        <script src="assets/app.js?x=1&amp;y=2#fragment"></script>
        <SCRIPT SRC = '/bundle.JS'></SCRIPT>
        <script src=//cdn.example.test/lib.js></script>
        <link href = "https://example.test/apex.js" rel="preload">
        <script src="../shared.js"></script>
        <script src="https://cdn.example.test:8443/port.js#v"></script>
        <script src="https://foreign.test/a.js"></script>
        <script src="https://cdn.example.test.evil/a.js"></script>
        <script src="https://user:pass@cdn.example.test/a.js"></script>
        <script src="ftp://cdn.example.test/a.js"></script>
        <script src="https://*.cdn.example.test/wildcard.js"></script>
        <script data-src="/lazy.js"></script>
        <div title="src='/quoted.js'"></div>
        <!-- <script src="/comment.js"></script> -->
        <script src="/not-script.json"></script>
    )", "https://www.example.test/path/index.html", "example.test");
    check(script_urls == std::set<std::string>({
        "https://www.example.test/path/assets/app.js?x=1&y=2",
        "https://www.example.test/bundle.JS", "https://cdn.example.test/lib.js",
        "https://example.test/apex.js", "https://www.example.test/shared.js",
        "https://cdn.example.test:8443/port.js"}),
        "script attributes resolve normal URL forms and exclude foreign or misleading attributes");
    check(extract_script_urls("<script src='/app.js'>", "https://foreign.test/", "example.test").empty(),
          "script page base must remain within scan scope");
    check(extract_script_urls("<script src='/app.js'>", "https://www.example.test/", "example.test", 0).empty(),
          "zero script budget performs no discovery");
    std::string many_scripts;
    for (int index = 0; index < 100; ++index)
        many_scripts += "<script src='/app" + std::to_string(index) + ".js'></script>";
    check(extract_script_urls(many_scripts, "https://www.example.test/", "example.test").size() == 50 &&
          extract_script_urls(many_scripts, "https://www.example.test/", "example.test", 2).size() == 2,
          "script discovery respects configured and absolute URL budgets");
    check(extract_script_urls("<script title='" + std::string(100000, 'x') +
          "' src='/after.js'></script><script src='" + std::string(100000, 'x') + ".js'>",
          "https://www.example.test/", "example.test") == std::set<std::string>({"https://www.example.test/after.js"}),
          "large attributes are scanned without recursion and overlong URLs are skipped");
    check(extract_script_urls(std::string(1024 * 1024, 'x') + "<script src='/past-cap.js'>",
                              "https://www.example.test/", "example.test").empty(),
          "HTML discovery is bounded to its capture limit");
    std::set<std::string> names;
    extract_subs("https://api.example.test/path www.example.test.evil notexample.test foo.example.test", "example.test", names);
    check(names == std::set<std::string>({"api.example.test", "foo.example.test"}), "text extraction respects full hostname boundary");
    names.clear();
    extract_subs(std::string(10000, 'a') + ".api.example.test other.example.test", "example.test", names);
    check(names == std::set<std::string>({"other.example.test"}), "overlong token cannot become a suffix candidate");

    queue(R"([{"name_value":"api.example.test\nwww.example.test","common_name":"*.deep.example.test"},{"name_value":"evil.test\nnotexample.test"}])");
    names.clear();
    check(passive_crtsh("example.test", names), "crt.sh accepts valid certificate entries");
    check(names == std::set<std::string>({"api.example.test", "www.example.test", "deep.example.test"}), "crt.sh JSON newlines and wildcard names decoded");
    names.clear();
    queue("[]");
    check(passive_crtsh("example.test", names) && names.empty(), "empty crt.sh response is successful");
    for (const auto* body : {"[", "{}", "[{}]"}) {
        queue(body);
        check(!passive_crtsh("example.test", names) && names.empty(), "malformed crt.sh response fails without names");
    }
    queue("api.example.test,192.0.2.1\nnotexample.test,192.0.2.2\nwww.example.test.evil,192.0.2.3\n");
    check(passive_hackertarget("example.test", names), "HackerTarget accepts valid host records");
    check(names == std::set<std::string>({"api.example.test"}), "HackerTarget hostname boundary enforced");
    queue("<html>api.example.test</html>", 429);
    names.clear(); const auto before = g_result.warnings.size();
    check(!passive_crtsh("example.test", names), "rate-limited crt.sh response fails");
    check(names.empty() && g_result.warnings.size() > before, "rate-limited body cannot become passive evidence");
    queue("[{\"name_value\":\"api.example.test\"}]", 200, false);
    names.clear(); passive_crtsh("example.test", names);
    check(names.empty(), "partial failed HTTP body cannot become passive evidence");
    queue("invalid JSON");
    names.clear(); passive_crtsh("example.test", names);
    check(names.empty(), "malformed JSON cannot become passive evidence");
    queue("{\"nested\":" + std::string(100, '[') + "\"api.example.test\"" + std::string(100, ']') + "}");
    names.clear(); passive_crtsh("example.test", names);
    check(names.empty(), "deep JSON is rejected without unbounded recursion");
    setenv("ST_API_KEY", "fixture", 1);
    queue(R"({"subdomains":["api","deep.app","bad_name","foreign.test"],"other":"foo.example.test.evil"})");
    names.clear(); passive_securitytrails("example.test", names);
    check(names.count("api.example.test") && names.count("deep.app.example.test") && !names.count("bad_name.example.test"), "provider relative labels normalized");
    setenv("VT_API_KEY", "fixture", 1);
    queue(R"({"data":[{"id":"api.example.test"}],"meta":{"cursor":"safe&injected=1"}})");
    queue(R"({"data":[{"id":"www.example.test"}]})");
    names.clear(); passive_virustotal("example.test", names);
    check(names.size() == 2 && requested.back().find("cursor=safe%26injected%3D1") != std::string::npos, "pagination token URL encoded");

    const auto valid = doh(R"([{"name":"example.test.","type":5,"data":"alias.example.test."},{"name":"alias.example.test.","type":1,"data":"192.0.2.1"}])");
    auto result = dns_response::parse_doh_response(valid, "EXAMPLE.TEST", 1);
    check(result.valid && result.addresses == std::vector<std::string>({"192.0.2.1"}), "DoH reachable CNAME address accepted");
    result = dns_response::parse_doh_response(doh("[]", 3), "example.test", 1);
    check(result.valid && result.status == 3 && result.addresses.empty(), "DoH NXDOMAIN is a valid negative");
    const auto ipv6 = doh(R"([{"name":"example.test.","type":28,"data":"2001:0db8:0:0::1"}])");
    result = dns_response::parse_doh_response(ipv6, "example.test", 28);
    check(result.valid && result.addresses == std::vector<std::string>({"2001:db8::1"}), "DoH IPv6 address canonicalized");
    for (const auto& body : {
            R"({"Status":4294967296,"Answer":[]})", R"({"Status":18446744073709551615})",
            R"({"Status":0,"Answer":[{"name":"example.test","type":4294967297,"data":"192.0.2.1"}]})",
            R"({"Status":0,"Question":[{"name":"example.test","type":4294967297}]})",
            R"({"Status":0,"TC":true,"Answer":[]})", R"({"Status":2,"Answer":[]})",
            R"({"Status":0,"Answer":[{"name":"foreign.test","type":1,"data":"192.0.2.1"}]})",
            R"({"Status":0,"Answer":[{"name":"example.test","type":1,"data":"999.0.2.1"}]})",
            R"({"Status":0,"Answer":[{"name":"example.test","type":1,"data":"192.0.2.1\u0000evil"}]})",
            R"({"Status":3,"Answer":[{"name":"example.test","type":1,"data":"192.0.2.1"}]})",
            R"({"Status":0,"Answer":[{"name":"example.test","type":5,"data":"alias.example.test"},{"name":"alias.example.test","type":5,"data":"example.test"}]})"}) {
        result = dns_response::parse_doh_response(body, "example.test", 1);
        check(!result.valid && result.addresses.empty() && !result.error.empty(), "malformed or unrelated DoH answer rejected");
    }
    const auto nested = "{\"Status\":0,\"extra\":" + std::string(100, '[') + "0" + std::string(100, ']') + "}";
    check(!dns_response::parse_doh_response(nested, "example.test", 1).valid, "DoH JSON nesting capped");

    {
        auto nested_objs = [](std::size_t depth) {
            std::string body;
            body.reserve(depth * 6 + 2);
            for (std::size_t i = 0; i < depth; ++i) body += "{\"a\":";
            body += '0';
            body.append(depth, '}');
            return body;
        };
        auto shallow_array = [](std::size_t count, const std::string& elem) {
            std::string body;
            body.reserve(count * (elem.size() + 1) + 2);
            body.push_back('[');
            for (std::size_t i = 0; i < count; ++i) {
                if (i > 0) body.push_back(',');
                body += elem;
            }
            body.push_back(']');
            return body;
        };
        auto dup_keys_obj = [](std::size_t count) {
            std::string body = "{";
            body.reserve(count * 6 + 2);
            for (std::size_t i = 0; i < count; ++i) {
                if (i > 0) body.push_back(',');
                body += "\"a\":0";
            }
            body.push_back('}');
            return body;
        };
        const auto ok_arr = json_guard::parse_bounded(std::string(32, '[') + "0" + std::string(32, ']'));
        check(ok_arr.ok() && ok_arr.status == json_guard::Status::Ok, "depth 32 JSON arrays allowed");
        const auto deep_arr = json_guard::parse_bounded(std::string(33, '[') + "0" + std::string(33, ']'));
        check(!deep_arr.ok() && deep_arr.status == json_guard::Status::TooDeep, "depth 33 JSON array rejected");
        const auto ok_obj = json_guard::parse_bounded(nested_objs(32));
        check(ok_obj.ok() && ok_obj.status == json_guard::Status::Ok, "depth 32 JSON objects allowed");
        const auto deep_obj = json_guard::parse_bounded(nested_objs(33));
        check(!deep_obj.ok() && deep_obj.status == json_guard::Status::TooDeep, "depth 33 JSON object rejected");
        const auto extreme_deep = json_guard::parse_bounded(std::string(400000, '[') + "0" + std::string(400000, ']'));
        check(!extreme_deep.ok() && extreme_deep.status == json_guard::Status::TooDeep,
              "400000-level JSON aborted safely without stack overflow");
        const auto shallow_scalars = json_guard::parse_bounded(shallow_array(70000, "0"));
        check(!shallow_scalars.ok() && shallow_scalars.status == json_guard::Status::TooManyNodes,
              "70000-scalar shallow JSON bomb rejected");
        const auto shallow_arrays = json_guard::parse_bounded(shallow_array(70000, "[]"));
        check(!shallow_arrays.ok() && shallow_arrays.status == json_guard::Status::TooManyNodes,
              "70000-array shallow JSON bomb rejected");
        const auto dup_bomb = json_guard::parse_bounded(dup_keys_obj(70000));
        check(!dup_bomb.ok() && dup_bomb.status == json_guard::Status::TooManyNodes,
              "70000-duplicate-key JSON bomb rejected");
        const auto dup_valid = json_guard::parse_bounded(R"({"a":1,"a":2})");
        check(dup_valid.ok() && dup_valid.value["a"] == 2, "duplicate keys keep last value when within limits");
        const auto oversized = json_guard::parse_bounded("[]" + std::string(1024 * 1024, ' '));
        check(!oversized.ok() && oversized.status == json_guard::Status::TooLarge, "over-1MiB JSON rejected");
        for (const std::string& bad : {std::string(""), std::string("{"), std::string("{} []")}) {
            const auto malformed = json_guard::parse_bounded(bad);
            check(!malformed.ok() && malformed.status == json_guard::Status::Malformed, "malformed JSON rejected");
        }

        const auto extreme_doh = "{\"Status\":0,\"extra\":" + std::string(400000, '[') + "0" + std::string(400000, ']') + "}";
        const auto r_deep_doh = dns_response::parse_doh_response(extreme_doh, "example.test", 1);
        check(!r_deep_doh.valid && r_deep_doh.error.find("nesting") != std::string::npos,
              "DoH parser rejects 400000-level nested JSON");
        const auto shallow_doh = "{\"Status\":0,\"Answer\":[],\"extra\":" + shallow_array(70000, "0") + "}";
        const auto r_nodes_doh = dns_response::parse_doh_response(shallow_doh, "example.test", 1);
        check(!r_nodes_doh.valid && r_nodes_doh.error.find("element count") != std::string::npos,
              "DoH parser rejects 70000-node shallow JSON bomb");

        queue(std::string(400000, '[') + "\"api.example.test\"" + std::string(400000, ']'));
        names.clear(); g_result.warnings.clear(); passive_crtsh("example.test", names);
        check(names.empty() && !g_result.warnings.empty() &&
              g_result.warnings.back().find("JSON nesting exceeded limit") != std::string::npos,
              "passive parser rejects 400000-level nested JSON");
        queue(shallow_array(70000, "{}"));
        names.clear(); g_result.warnings.clear(); passive_crtsh("example.test", names);
        check(names.empty() && !g_result.warnings.empty() &&
              g_result.warnings.back().find("JSON element count exceeded limit") != std::string::npos,
              "passive parser rejects 70000-element shallow JSON bomb");
        queue("[]" + std::string(1024 * 1024, ' '));
        names.clear(); g_result.warnings.clear(); passive_crtsh("example.test", names);
        check(names.empty() && !g_result.warnings.empty() &&
              g_result.warnings.back().find("JSON response exceeded size limit") != std::string::npos,
              "passive parser rejects >1MiB JSON response");
    }

    queue(doh("[]", 3));
    std::string provider;
    check(doh_query("example.test", "A", &provider).empty() && provider == "cloudflare", "valid negative does not cascade to second resolver");
    names.clear();
    check(dns_extra_records("example.test", "127.0.0.1:5353", names), "passive DNS reports successful replies");
    check(names == std::set<std::string>({"mail.example.test", "ns.example.test", "srv.example.test", "txt.example.test"}), "passive DNS records parsed by type");
    check(process_calls.size() == 4, "passive DNS issues all four record types");
    for (const auto& args : process_calls)
        check(args.at(2) == "@127.0.0.1" && args.at(3) == "-p" && args.at(4) == "5353",
              "passive DNS explicitly uses selected IPv4 address and port");
    for (const auto* endpoint : {"[::1]", "[::1]:5353"}) {
        process_calls.clear();
        check(dns_extra_records("example.test", endpoint, names), "passive DNS accepts selected IPv6 endpoint");
        for (const auto& args : process_calls)
            check(args.at(2) == "@::1" && args.at(3) == "-p" &&
                  args.at(4) == (std::string(endpoint) == "[::1]" ? "53" : "5353"),
                  "passive DNS passes bare IPv6 and explicit or default port");
    }
    for (const auto* endpoint : {"[fe80::1]%1", "[fe80::1]:5353%1"}) {
        process_calls.clear();
        check(dns_extra_records("example.test", endpoint, names), "passive DNS accepts selected scoped IPv6 endpoint");
        for (const auto& args : process_calls)
            check(args.at(2) == "@fe80::1%1" && args.at(3) == "-p" &&
                  args.at(4) == (std::string(endpoint) == "[fe80::1]%1" ? "53" : "5353"),
                  "passive DNS retains the IPv6 zone and separates the port");
    }
    process_calls.clear();
    for (const auto* endpoint : {"", "resolver.example.test", "127.0.0.1:0", "[::1", "[::1]junk", "[::1]:",
                                 "127.0.0.1%1", "[::1]%1", "[2001:db8::1]%1", "[fe80::1]", "[fe80::1]%", "[fe80::1]%0",
                                 "[fe80::1]%lo", "[fe80::1]%4294967296", "[fe80::1]%1%1"})
        check(!dns_extra_records("example.test", endpoint, names), "passive DNS rejects invalid resolver endpoint");
    check(process_calls.empty(), "invalid resolver endpoints never launch dig");
    process_mode = "failure";
    names.clear();
    check(!dns_extra_records("example.test", "127.0.0.1", names), "passive DNS reports total helper failure");
    check(names.empty(), "failed DNS helper cannot become passive evidence");
    const auto count = requested.size();
    g_cancel_token.cancelled = true;
    check(extract_script_urls("<script src='/app.js'>", "https://www.example.test/", "example.test").empty(),
          "pre-cancelled script discovery returns immediately");
    names.clear(); passive_crtsh("example.test", names); passive_dnsdumpster("example.test", names);
    check(doh_query("example.test").empty() && requested.size() == count, "pre-cancelled sources start no HTTP requests");
    g_cancel_token.cancelled = false;
    check(responses.empty(), "all HTTP fixtures consumed");

    check(match_cname_service("app.github.io") && match_cname_service("app.github.io")->service == "GitHub Pages",
          "CNAME matches github.io");
    check(match_cname_service("APP.GITHUB.IO.") && match_cname_service("APP.GITHUB.IO.")->service == "GitHub Pages",
          "CNAME normalizes trailing dot and case");
    check(match_cname_service("bucket.s3.amazonaws.com") &&
          match_cname_service("bucket.s3.amazonaws.com")->service == "AWS S3",
          "CNAME matches global s3.amazonaws.com");
    check(match_cname_service("bucket.s3.us-east-1.amazonaws.com") &&
          match_cname_service("bucket.s3.us-east-1.amazonaws.com")->service == "AWS S3",
          "CNAME matches regional s3.<region>.amazonaws.com");
    check(match_cname_service("bucket.s3-us-west-2.amazonaws.com") &&
          match_cname_service("bucket.s3-us-west-2.amazonaws.com")->service == "AWS S3",
          "CNAME matches regional s3-<region>.amazonaws.com");
    check(match_cname_service("bucket.s3-website-us-east-1.amazonaws.com") &&
          match_cname_service("bucket.s3-website-us-east-1.amazonaws.com")->service == "AWS S3 Website",
          "CNAME matches regional s3-website-<region>.amazonaws.com");
    check(match_cname_service("bucket.s3-website.eu-central-1.amazonaws.com") &&
          match_cname_service("bucket.s3-website.eu-central-1.amazonaws.com")->service == "AWS S3 Website",
          "CNAME matches regional s3-website.<region>.amazonaws.com");
    check(match_cname_service("site.pantheonsite.io") &&
          match_cname_service("site.pantheonsite.io")->service == "Pantheon",
          "CNAME matches pantheonsite.io");
    for (const auto* non_match : {"notgithub.io", "evil.s3-website.example.test",
                                  "amazonaws.com", "s3.amazonaws.com.evil.test", "example.test"}) {
        check(!match_cname_service(non_match), "CNAME rejects lookalike domain");
    }

    std::cout << checks << " subdomain source checks, " << failures << " failures\n";
    return failures ? 1 : 0;
}

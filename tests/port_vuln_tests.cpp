#include "port_vuln.hpp"

#include <atomic>
#include <iostream>
#include <string>
#include <thread>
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

bool has_cve(const std::vector<VulnHint>& hints, const std::string& cve) {
    for (const auto& h : hints) {
        if (h.cve == cve) return true;
    }
    return false;
}

bool has_desc_substr(const std::vector<VulnHint>& hints, const std::string& needle) {
    for (const auto& h : hints) {
        if (h.desc.find(needle) != std::string::npos) return true;
    }
    return false;
}

void valid_boundary_checks() {
    // Apache 2.4.x
    {
        HttpInfo http{};
        http.status_code = 200;
        http.x_frame = true;
        http.server = "Apache/2.4.49";
        auto v = check_port_vulns(8080, http.server, "HTTP/200 Apache/2.4.49", nullptr, &http);
        check(has_cve(v, "CVE-2021-41773") && has_cve(v, "CVE-2022-26377"),
              "Apache/2.4.49 triggers CVE-2021-41773 and CVE-2022-26377");

        http.server = "Apache/2.4.50";
        v = check_port_vulns(8080, http.server, "HTTP/200 Apache/2.4.50", nullptr, &http);
        check(has_cve(v, "CVE-2021-42013") && has_cve(v, "CVE-2022-26377"),
              "Apache/2.4.50 triggers CVE-2021-42013 and CVE-2022-26377");

        http.server = "Apache/2.4.53";
        v = check_port_vulns(8080, http.server, "HTTP/200 Apache/2.4.53", nullptr, &http);
        check(has_cve(v, "CVE-2022-26377"), "Apache/2.4.53 triggers CVE-2022-26377");

        http.server = "Apache/2.4.54";
        v = check_port_vulns(8080, http.server, "HTTP/200 Apache/2.4.54", nullptr, &http);
        check(!has_cve(v, "CVE-2022-26377"), "Apache/2.4.54 does not trigger CVE-2022-26377");

        http.server = "Apache/2.4.xyz Apache/2.4.49";
        v = check_port_vulns(8080, http.server, "HTTP/200 " + http.server, nullptr, &http);
        check(has_cve(v, "CVE-2021-41773") && has_cve(v, "CVE-2022-26377"),
              "malformed Apache prefix skipped to match valid subsequent version");
    }

    // nginx 1.x.y
    {
        HttpInfo http{};
        http.status_code = 200;
        http.x_frame = true;
        http.server = "nginx/1.19.9";
        auto v = check_port_vulns(80, http.server, "HTTP/200 nginx/1.19.9", nullptr, &http);
        check(has_cve(v, "CVE-2021-23017"), "nginx/1.19.9 triggers CVE-2021-23017");

        http.server = "nginx/1.20.0";
        v = check_port_vulns(80, http.server, "HTTP/200 nginx/1.20.0", nullptr, &http);
        check(has_cve(v, "CVE-2021-23017"), "nginx/1.20.0 triggers CVE-2021-23017");

        http.server = "nginx/1.20.1";
        v = check_port_vulns(80, http.server, "HTTP/200 nginx/1.20.1", nullptr, &http);
        check(!has_cve(v, "CVE-2021-23017"), "nginx/1.20.1 does not trigger CVE-2021-23017");

        http.server = "nginx/1.24.0";
        v = check_port_vulns(80, http.server, "HTTP/200 nginx/1.24.0", nullptr, &http);
        check(!has_cve(v, "CVE-2021-23017"), "nginx/1.24.0 does not trigger CVE-2021-23017");
    }

    // PHP X-Powered-By
    {
        HttpInfo http{};
        http.status_code = 200;
        http.x_frame = true;
        http.powered_by = "PHP/5.6.40";
        auto v = check_port_vulns(80, "", "HTTP/200", nullptr, &http);
        check(has_desc_substr(v, "End-of-life PHP"), "PHP/5.6.40 triggers EOL hint");

        http.powered_by = "PHP/7.3.33";
        v = check_port_vulns(80, "", "HTTP/200", nullptr, &http);
        check(has_desc_substr(v, "End-of-life PHP"), "PHP/7.3.33 triggers EOL hint");

        http.powered_by = "PHP/7.4.33";
        v = check_port_vulns(80, "", "HTTP/200", nullptr, &http);
        check(has_desc_substr(v, "End-of-life PHP"), "PHP/7.4.33 triggers EOL hint");

        http.powered_by = "PHP/7.4";
        v = check_port_vulns(80, "", "HTTP/200", nullptr, &http);
        check(has_desc_substr(v, "End-of-life PHP"), "PHP/7.4 triggers EOL hint");

        http.powered_by = "PHP/8.0.30";
        v = check_port_vulns(80, "", "HTTP/200", nullptr, &http);
        check(has_desc_substr(v, "End-of-life PHP"), "PHP/8.0.30 triggers EOL hint");

        http.powered_by = "PHP/8.1.29";
        v = check_port_vulns(80, "", "HTTP/200", nullptr, &http);
        check(!has_desc_substr(v, "End-of-life PHP"), "PHP/8.1.29 does not trigger EOL hint");

        http.powered_by = "PHP/8.2.15";
        v = check_port_vulns(80, "", "HTTP/200", nullptr, &http);
        check(!has_desc_substr(v, "End-of-life PHP"), "PHP/8.2.15 does not trigger EOL hint");
    }

    // Apache token boundary non-false-positives
    {
        HttpInfo http{};
        http.status_code = 200;
        http.x_frame = true;
        http.server = "Apache/2.4.490";
        auto v = check_port_vulns(8080, http.server, "HTTP/200 " + http.server, nullptr, &http);
        check(!has_cve(v, "CVE-2021-41773") && !has_cve(v, "CVE-2022-26377"),
              "Apache/2.4.490 does not trigger Apache 2.4.49/2.4.54 CVEs");

        http.server = "Apache/2.4.501";
        v = check_port_vulns(8080, http.server, "HTTP/200 " + http.server, nullptr, &http);
        check(!has_cve(v, "CVE-2021-42013") && !has_cve(v, "CVE-2022-26377"),
              "Apache/2.4.501 does not trigger Apache 2.4.50/2.4.54 CVEs");

        http.server = "NotApache/2.4.49";
        v = check_port_vulns(8080, http.server, "HTTP/200 " + http.server, nullptr, &http);
        check(!has_cve(v, "CVE-2021-41773") && !has_cve(v, "CVE-2022-26377"),
              "NotApache/2.4.49 does not match Apache prefix");
    }

    // OpenSSH on port 22 (CVE-2024-6387 only <4.4p1 and 8.5p1..9.7p1)
    {
        auto v = check_port_vulns(22, "SSH-2.0-OpenSSH_4.3p2", "SSH-2.0-OpenSSH_4.3p2", nullptr, nullptr);
        check(has_cve(v, "CVE-2024-6387") && !has_cve(v, "CVE-2023-38408") && !has_cve(v, "CVE-2021-41617"),
              "OpenSSH_4.3p2 (<4.4p1) triggers CVE-2024-6387 only");

        v = check_port_vulns(22, "SSH-2.0-OpenSSH_4.4p1", "SSH-2.0-OpenSSH_4.4p1", nullptr, nullptr);
        check(v.empty(), "OpenSSH_4.4p1 does not trigger CVE-2024-6387");

        v = check_port_vulns(22, "SSH-2.0-OpenSSH_7.9p1", "SSH-2.0-OpenSSH_7.9p1", nullptr, nullptr);
        check(!has_cve(v, "CVE-2024-6387") && has_cve(v, "CVE-2023-38408") && has_cve(v, "CVE-2021-41617"),
              "OpenSSH_7.9p1 does NOT trigger CVE-2024-6387, triggers 2023/2021 CVEs");

        v = check_port_vulns(22, "SSH-2.0-OpenSSH_8.4p1", "SSH-2.0-OpenSSH_8.4p1", nullptr, nullptr);
        check(!has_cve(v, "CVE-2024-6387") && has_cve(v, "CVE-2023-38408") && has_cve(v, "CVE-2021-41617"),
              "OpenSSH_8.4p1 does NOT trigger CVE-2024-6387");

        v = check_port_vulns(22, "SSH-2.0-OpenSSH_8.5p1", "SSH-2.0-OpenSSH_8.5p1", nullptr, nullptr);
        check(has_cve(v, "CVE-2024-6387") && has_cve(v, "CVE-2023-38408") && has_cve(v, "CVE-2021-41617"),
              "OpenSSH_8.5p1 triggers CVE-2024-6387, CVE-2023-38408, and CVE-2021-41617");

        v = check_port_vulns(22, "SSH-2.0-OpenSSH_8.9p1", "SSH-2.0-OpenSSH_8.9p1", nullptr, nullptr);
        check(has_cve(v, "CVE-2024-6387") && has_cve(v, "CVE-2023-38408") && !has_cve(v, "CVE-2021-41617"),
              "OpenSSH_8.9 triggers 2024/2023 CVEs only");

        v = check_port_vulns(22, "SSH-2.0-OpenSSH_9.3p1", "SSH-2.0-OpenSSH_9.3p1", nullptr, nullptr);
        check(has_cve(v, "CVE-2024-6387") && has_cve(v, "CVE-2023-38408"),
              "OpenSSH_9.3p1 triggers CVE-2024-6387 and CVE-2023-38408");

        v = check_port_vulns(22, "SSH-2.0-OpenSSH_9.3p2", "SSH-2.0-OpenSSH_9.3p2", nullptr, nullptr);
        check(has_cve(v, "CVE-2024-6387") && !has_cve(v, "CVE-2023-38408"),
              "OpenSSH_9.3p2 triggers CVE-2024-6387 only");

        v = check_port_vulns(22, "SSH-2.0-OpenSSH_9.7p1", "SSH-2.0-OpenSSH_9.7p1", nullptr, nullptr);
        check(has_cve(v, "CVE-2024-6387") && !has_cve(v, "CVE-2023-38408"),
              "OpenSSH_9.7p1 triggers CVE-2024-6387 only");

        v = check_port_vulns(22, "SSH-2.0-OpenSSH_9.8p1", "SSH-2.0-OpenSSH_9.8p1", nullptr, nullptr);
        check(v.empty(), "OpenSSH_9.8 does not trigger legacy OpenSSH CVEs");

        v = check_port_vulns(22, "OpenSSH 8.4", "OpenSSH 8.4", nullptr, nullptr);
        check(!has_cve(v, "CVE-2024-6387") && has_cve(v, "CVE-2021-41617"),
              "space-separated OpenSSH 8.4 matched without false CVE-2024-6387");
    }

    // Port 21 FTP negative-anonymous and exact version boundary
    {
        auto v = check_port_vulns(21, "", "220 Welcome (no anonymous login allowed)", nullptr, nullptr);
        check(v.empty(), "FTP banner saying no anonymous login does not trigger anonymous hint");
        v = check_port_vulns(21, "", "220 Welcome vsFTPd 2.3.40", nullptr, nullptr);
        check(v.empty(), "vsFTPd 2.3.40 does not trigger vsFTPd 2.3.4 backdoor");
    }

    // Port 3306 MySQL vs MariaDB
    {
        auto v = check_port_vulns(3306, "MariaDB/10.5.6", "MariaDB/5.5.5-10.5.6-MariaDB (mysql_native_password)",
                                  nullptr, nullptr);
        check(v.empty(), "MariaDB 10.5.6 does not trigger MySQL 5.6 EOL false positive");

        v = check_port_vulns(3306, "MariaDB/10.5.6.1", "MariaDB/10.5.6.1-MariaDB (client_ed25519)",
                             nullptr, nullptr);
        check(v.empty(), "MariaDB with client_ed25519 does not trigger auth plugin false positive");

        v = check_port_vulns(3306, "MySQL/8.0.36", "MySQL/8.0.36-0ubuntu0.25.6.1 (caching_sha2_password)",
                             nullptr, nullptr);
        check(v.empty(), "MySQL 8.0.36 with ubuntu 25.6.1 suffix does not trigger MySQL 5.6 EOL");

        v = check_port_vulns(3306, "", "MySQL ERROR 1130: Host '127.0.0.1' is not allowed to connect",
                             nullptr, nullptr);
        check(v.empty(), "MySQL ERROR 1130 ACL message produces 0 false vuln hints");

        v = check_port_vulns(3306, "MySQL/5.6.51", "MySQL/5.6.51 (mysql_native_password)", nullptr, nullptr);
        check(v.size() == 1U && v[0].severity == "HIGH" && has_desc_substr(v, "MySQL 5.6 reached EOL"),
              "MySQL 5.6.51 triggers HIGH EOL hint (not CRIT)");

        v = check_port_vulns(3306, "MySQL/5.7.44", "MySQL/5.7.44 (mysql_native_password)", nullptr, nullptr);
        check(v.size() == 1U && v[0].severity == "HIGH" && !has_cve(v, "CVE-2022-21417") &&
                  has_desc_substr(v, "MySQL 5.7 reached EOL"),
              "MySQL 5.7.44 triggers HIGH EOL without bogus CVE-2022-21417");

        v = check_port_vulns(3306, "MySQL/5.7.37", "MySQL/5.7.37 (mysql_native_password)", nullptr, nullptr);
        check(v.size() == 1U && v[0].severity == "HIGH" && has_cve(v, "CVE-2022-21417"),
              "MySQL 5.7.37 triggers CVE-2022-21417");

        v = check_port_vulns(3306, "", "", nullptr, nullptr);
        check(v.empty(),
              "C7-1: empty banner from discarded truncated MySQL handshake emits 0 false auth-plugin hints");

        v = check_port_vulns(3306, "", "MySQL ERROR 1045: Access denied for client/2.0 to MySQL", nullptr, nullptr);
        check(v.empty(),
              "C7-1: MySQL ERROR 1045 with version-like text emits 0 hints");
    }

    // Port 6379 Redis positive-only checks
    {
        for (const char* b : {"-NOAUTH Authentication required.",
                              "-NOPERM User has no permissions",
                              "-DENIED Redis is running in protected mode",
                              "HTTP/1.1 400 Bad Request",
                              "+OK Dovecot ready.",
                              "$4123"}) {
            auto v = check_port_vulns(6379, "", b, nullptr, nullptr);
            check(v.empty(), std::string("Redis port 6379 suppresses false CRIT for: ") + b);
        }
        auto v_pong = check_port_vulns(6379, "", "+PONG", nullptr, nullptr);
        check(v_pong.size() == 1U && v_pong[0].severity == "MED" && has_desc_substr(v_pong, "Redis PING"),
              "Redis +PONG emits MED hint (not CRIT)");

        auto v_info = check_port_vulns(6379, "Redis/7.2.4", "Redis/7.2.4 (PONG, INFO unauthenticated)",
                                       nullptr, nullptr);
        check(v_info.size() == 1U && v_info[0].severity == "HIGH" && has_desc_substr(v_info, "Redis INFO"),
              "Redis INFO unauthenticated emits HIGH hint (not CRIT)");

        check(check_port_vulns(6379, "", "+PONG extra", nullptr, nullptr).empty(),
              "C7-1: Redis port 6379 rejects non-exact +PONG with trailing text");
        check(check_port_vulns(6379, "", "+PONG garbage payload", nullptr, nullptr).empty(),
              "C7-1: Redis port 6379 rejects +PONG with space-delimited suffix");
    }

    // Port 27017 MongoDB checks
    {
        auto v_wire = check_port_vulns(27017, "", "MongoDB (wire v21, handshake ok)", nullptr, nullptr);
        check(v_wire.size() == 1U && v_wire[0].severity == "MED" &&
                  has_desc_substr(v_wire, "MongoDB wire service exposed"),
              "MongoDB handshake emits MED hint without false CRIT");

        auto v_auth = check_port_vulns(27017, "", "MongoDB (auth required)", nullptr, nullptr);
        check(v_auth.empty(), "MongoDB auth-required response emits 0 hints");

        auto v_bare = check_port_vulns(27017, "", "", nullptr, nullptr);
        check(v_bare.size() == 1U && v_bare[0].severity == "MED" &&
                  v_bare[0].desc.rfind("Port heuristic: ", 0U) == 0U,
              "bare port 27017 emits MED Port heuristic only");

        check(check_port_vulns(27017, "", "MongoDB ERROR 59: no such command: 'isMaster'", nullptr, nullptr).empty(),
              "C7-2 RED port 27017: MongoDB ERROR 59 emits 0 hints");
        check(check_port_vulns(27017, "", "MongoDB ERROR 352: OP_QUERY is no longer supported", nullptr, nullptr).empty(),
              "C7-2 RED port 27017: MongoDB ERROR 352 emits 0 hints");
        check(check_port_vulns(27017, "", "MongoDB ERROR 59: handshake ok", nullptr, nullptr).empty(),
              "C7-2 RED port 27017: MongoDB ERROR containing handshake ok emits 0 hints");
        check(check_port_vulns(27017, "", "MongoDB fake banner", nullptr, nullptr).empty(),
              "C7-2 RED port 27017: unconfirmed MongoDB fake banner emits 0 hints");

        auto v_ver = check_port_vulns(27017, "MongoDB/7.0.12", "MongoDB/7.0.12 (handshake ok)", nullptr, nullptr);
        check(v_ver.size() == 1U && v_ver[0].severity == "MED" &&
                  has_desc_substr(v_ver, "MongoDB wire service exposed"),
              "C7-2 port 27017: confirmed MongoDB/7.0.12 (handshake ok) emits MED hint");
    }

    // Port 11211 Memcached TCP & UDP checks
    {
        for (const char* b : {"{\"status\":\"ok\",\"api_version\":1}",
                              "HTTP/1.1 401 Unauthorized",
                              "CLIENT_ERROR bad command line format"}) {
            auto v = check_port_vulns(11211, "", b, nullptr, nullptr);
            check(!has_desc_substr(v, "Memcached ASCII protocol") && v.empty(),
                  std::string("Memcached TCP ignores non-Memcached reply: ") + b);
        }
        auto v_ver = check_port_vulns(11211, "Memcached/1.6.22", "VERSION 1.6.22", nullptr, nullptr);
        check(v_ver.size() == 1U && v_ver[0].severity == "HIGH" &&
                  has_desc_substr(v_ver, "Memcached ASCII protocol"),
              "Memcached VERSION 1.6.22 emits single HIGH hint");

        auto v_stat = check_port_vulns(11211, "", "STAT pid 1234", nullptr, nullptr);
        check(v_stat.size() == 1U && v_stat[0].severity == "HIGH" &&
                  has_desc_substr(v_stat, "Memcached ASCII protocol"),
              "Memcached STAT pid emits single HIGH hint");

        const std::string udp_hdr("\x00\x00\x00\x00\x00\x01\x00\x00VERSION 1.6.22\r\n", 24);
        auto uv_ver = check_udp_port_vulns(11211, udp_hdr);
        check(uv_ver.size() == 1U && uv_ver[0].severity == "HIGH" &&
                  has_desc_substr(uv_ver, "Memcached UDP protocol"),
              "Memcached UDP frame + VERSION emits HIGH hint");

        auto uv_non = check_udp_port_vulns(11211, "random-non-memcached-udp");
        check(uv_non.size() == 1U && uv_non[0].severity == "MED" &&
                  uv_non[0].desc.rfind("Port heuristic: ", 0U) == 0U,
              "non-Memcached UDP 11211 emits MED Port heuristic only");
    }

    // Bare-port heuristics vs confirmed service hints
    {
        const int bare_ports[] = {23, 1433, 2375, 2379, 3389, 4444, 5432, 5900, 5901, 5984, 6000, 9200, 9300, 11211, 27017, 50070};
        for (int bp : bare_ports) {
            auto bv = check_port_vulns(bp, "", "", nullptr, nullptr);
            check(bv.size() == 1U && bv[0].severity == "MED" &&
                      bv[0].desc.rfind("Port heuristic: ", 0U) == 0U,
                  "bare port " + std::to_string(bp) + " emits single MED Port heuristic (zero CRIT)");
        }

        HttpInfo es_open{};
        es_open.status_code = 200;
        es_open.x_frame = true;
        auto v_es_open = check_port_vulns(9200, "", "{\"cluster_name\":\"prod\"}", nullptr, &es_open);
        check(v_es_open.size() == 1U && v_es_open[0].severity == "CRIT" &&
                  has_desc_substr(v_es_open, "Elasticsearch responded with cluster metadata"),
              "confirmed open Elasticsearch 9200 emits single CRIT without duplicate bare heuristic");

        HttpInfo es_auth{};
        es_auth.status_code = 401;
        auto v_es_auth = check_port_vulns(9200, "", "{\"error\":{\"type\":\"security_exception\"}}", nullptr, &es_auth);
        check(v_es_auth.empty(), "Elasticsearch 401/security_exception emits 0 vuln hints");

        auto v_docker = check_port_vulns(2375, "Docker/26.1.0", "{\"ApiVersion\":\"1.45\"}", nullptr, nullptr);
        check(v_docker.size() == 1U && v_docker[0].severity == "CRIT" &&
                  has_desc_substr(v_docker, "Unencrypted Docker Engine API"),
              "confirmed Docker 2375 emits single CRIT without duplicate bare heuristic");

        auto v_pg_ok = check_port_vulns(5432, "PostgreSQL/16.4", "PostgreSQL/16.4 (AuthenticationOk)", nullptr, nullptr);
        check(v_pg_ok.size() == 1U && v_pg_ok[0].severity == "CRIT",
              "confirmed PostgreSQL AuthenticationOk emits CRIT");
        auto v_pg_sasl = check_port_vulns(5432, "", "PostgreSQL (SASL SCRAM-SHA-256 auth)", nullptr, nullptr);
        check(v_pg_sasl.size() == 1U && v_pg_sasl[0].severity == "MED" &&
                  has_desc_substr(v_pg_sasl, "auth active"),
              "confirmed PostgreSQL SASL emits MED (not HIGH)");
    }
}

void overflowing_version_checks() {
    // Huge Apache, nginx, PHP versions must NOT throw and must still return other valid hints.
    const std::string huge_numbers[] = {
        "2147483648",
        "999999999999",
        "999999999999999999999999999999"
    };
    for (const auto& huge : huge_numbers) {
        HttpInfo http{};
        http.status_code = 200;
        http.x_frame = false; // Expect missing X-Frame-Options MED hint to survive.
        http.server = "Apache/2.4." + huge + " nginx/1." + huge + ".0 nginx/1.20." + huge +
                      " nginx/1.18." + huge;
        http.powered_by = "PHP/" + huge + ".0 PHP/7." + huge + " PHP/8." + huge;
        bool threw = false;
        std::vector<VulnHint> v;
        try {
            v = check_port_vulns(8080, http.server, "HTTP/200 " + http.server, nullptr, &http);
        } catch (...) {
            threw = true;
        }
        check(!threw, "overflowing web versions do not throw (" + huge + ")");
        check(!has_cve(v, "CVE-2022-26377") && !has_cve(v, "CVE-2021-23017") &&
                  !has_desc_substr(v, "End-of-life PHP"),
              "overflowing web versions emit no bogus version CVEs (" + huge + ")");
        check(has_desc_substr(v, "missing X-Frame-Options"),
              "overflowing web versions still preserve non-version HTTP security hints (" + huge + ")");

        bool ssh_threw = false;
        std::vector<VulnHint> sv;
        try {
            const std::string b = "SSH-2.0-OpenSSH_" + huge + ".1 OpenSSH_9." + huge;
            sv = check_port_vulns(22, b, b, nullptr, nullptr);
            auto sv_p = check_port_vulns(22, "OpenSSH_8.5p" + huge, "OpenSSH_8.5p" + huge, nullptr, nullptr);
            if (!sv_p.empty()) ssh_threw = true;
        } catch (...) {
            ssh_threw = true;
        }
        check(!ssh_threw && sv.empty(),
              "overflowing OpenSSH versions do not throw or emit bogus CVEs (" + huge + ")");
    }
}

void concurrent_tsan_stress() {
    constexpr int kThreads = 24;
    constexpr int kIters = 200;
    std::atomic<int> bad{0};
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t] {
            for (int i = 0; i < kIters; ++i) {
                HttpInfo http{};
                http.status_code = 200;
                http.x_frame = false;
                if ((t + i) % 3 == 0) {
                    http.server = "Apache/2.4.999999999999999 nginx/1.999999999999999.0";
                    http.powered_by = "PHP/999999999999999.0";
                    auto v = check_port_vulns(8080, http.server, "HTTP/200 " + http.server, nullptr, &http);
                    v = dedupe_port_vulns(std::move(v));
                    if (!has_desc_substr(v, "missing X-Frame-Options") ||
                        has_cve(v, "CVE-2022-26377")) {
                        ++bad;
                    }
                } else if ((t + i) % 3 == 1) {
                    http.server = "Apache/2.4.49 nginx/1.19.8";
                    http.powered_by = "PHP/7.3.33";
                    auto v = check_port_vulns(80, http.server, "HTTP/200 " + http.server, nullptr, &http);
                    v = dedupe_port_vulns(std::move(v));
                    if (!has_cve(v, "CVE-2021-41773") || !has_cve(v, "CVE-2021-23017") ||
                        !has_desc_substr(v, "End-of-life PHP")) {
                        ++bad;
                    }
                } else {
                    auto v = check_port_vulns(22, "SSH-2.0-OpenSSH_8.9p1", "SSH-2.0-OpenSSH_8.9p1",
                                              nullptr, nullptr);
                    auto uv = check_udp_port_vulns(161, "snmp-reply");
                    if (!has_cve(v, "CVE-2024-6387") || uv.empty()) {
                        ++bad;
                    }
                }
            }
        });
    }
    for (auto& w : workers) w.join();
    check(bad.load() == 0, "24-thread concurrent port_vuln stress completes race-free with exact hints");

    // Item 24: Port 8000 is part of the unified HTTP_PORTS table and receives web CVE checks.
    {
        HttpInfo http{};
        http.status_code = 200;
        http.server = "Apache/2.4.49";
        const auto v = check_port_vulns(8000, http.server, "HTTP/200 Apache/2.4.49", nullptr, &http);
        check(has_cve(v, "CVE-2021-41773"),
              "Item 24: Apache 2.4.49 on port 8000 triggers CVE-2021-41773 via shared HTTP_PORTS");
    }

    // C9: Unverified UDP port 161 response must be labeled as a Port heuristic, not a confirmed SNMP service.
    {
        const auto uv_nonempty = check_udp_port_vulns(161, "snmp-reply");
        check(uv_nonempty.size() == 1U && uv_nonempty[0].severity == "MED" &&
                  uv_nonempty[0].desc.rfind("Port heuristic: ", 0U) == 0U &&
                  uv_nonempty[0].desc.find("SNMP service responded") == std::string::npos,
              "C9: unverified UDP 161 reply emits MED Port heuristic instead of confirmed SNMP claim");
        const auto uv_empty = check_udp_port_vulns(161, "");
        check(uv_empty.empty(), "C9: empty UDP 161 reply emits zero vuln hints");
    }
}

} // namespace

int main() {
    valid_boundary_checks();
    overflowing_version_checks();
    concurrent_tsan_stress();
    std::cout << checks << " port vuln checks, " << failures << " failures\n";
    return failures == 0 ? 0 : 1;
}

#include "../include/port_vuln.hpp"
#include "../include/port_presets.hpp"
#include "../include/security.hpp"
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <string_view>

static bool parse_nonneg_int_span(const char* begin, const char* end, int& out) {
    if (begin >= end) return false;
    int value = 0;
    const auto [ptr, ec] = std::from_chars(begin, end, value);
    if (ec != std::errc{} || ptr != end || value < 0) return false;
    out = value;
    return true;
}

static bool read_digit_token(const std::string& s, size_t pos, size_t& end_out) {
    size_t end = pos;
    while (end < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[end]);
        if (c < '0' || c > '9') break;
        ++end;
    }
    end_out = end;
    return end > pos;
}

static bool has_left_token_boundary(const std::string& s, size_t pos) {
    if (pos == 0U) return true;
    const unsigned char prev = static_cast<unsigned char>(s[pos - 1U]);
    return std::isalnum(prev) == 0;
}

static bool has_right_version_boundary(const std::string& s, size_t end_pos) {
    if (end_pos >= s.size()) return true;
    const unsigned char next = static_cast<unsigned char>(s[end_pos]);
    return std::isdigit(next) == 0 && next != '.';
}

static bool find_prefixed_single_version(const std::string& hay,
                                         const char* prefix,
                                         int& v1_out,
                                         std::string& v1_raw_out,
                                         size_t start_from = 0U,
                                         size_t* match_end_out = nullptr) {
    const size_t prefix_len = std::strlen(prefix);
    size_t search_from = start_from;
    while (search_from < hay.size()) {
        const size_t pos = hay.find(prefix, search_from);
        if (pos == std::string::npos) return false;
        if (!has_left_token_boundary(hay, pos)) {
            search_from = pos + 1U;
            continue;
        }
        const size_t d_start = pos + prefix_len;
        size_t d_end = d_start;
        if (!read_digit_token(hay, d_start, d_end) || !has_right_version_boundary(hay, d_end)) {
            search_from = pos + 1U;
            continue;
        }
        if (parse_nonneg_int_span(hay.data() + d_start, hay.data() + d_end, v1_out)) {
            v1_raw_out = hay.substr(d_start, d_end - d_start);
            if (match_end_out) *match_end_out = d_end;
            return true;
        }
        search_from = d_end;
    }
    return false;
}

static bool find_prefixed_pair_version(const std::string& hay,
                                       const char* prefix,
                                       int& v1_out,
                                       int& v2_out,
                                       std::string& v1_raw_out,
                                       std::string& v2_raw_out) {
    const size_t prefix_len = std::strlen(prefix);
    size_t search_from = 0U;
    while (search_from < hay.size()) {
        const size_t pos = hay.find(prefix, search_from);
        if (pos == std::string::npos) return false;
        if (!has_left_token_boundary(hay, pos)) {
            search_from = pos + 1U;
            continue;
        }
        const size_t d1_start = pos + prefix_len;
        size_t d1_end = d1_start;
        if (!read_digit_token(hay, d1_start, d1_end) ||
            d1_end >= hay.size() || hay[d1_end] != '.') {
            search_from = pos + 1U;
            continue;
        }
        const size_t d2_start = d1_end + 1U;
        size_t d2_end = d2_start;
        if (!read_digit_token(hay, d2_start, d2_end)) {
            search_from = pos + 1U;
            continue;
        }
        if (d2_end < hay.size() && hay[d2_end] == '.' &&
            (d2_end + 1U >= hay.size() ||
             std::isdigit(static_cast<unsigned char>(hay[d2_end + 1U])) == 0)) {
            search_from = pos + 1U;
            continue;
        }
        int parsed1 = 0;
        int parsed2 = 0;
        if (parse_nonneg_int_span(hay.data() + d1_start, hay.data() + d1_end, parsed1) &&
            parse_nonneg_int_span(hay.data() + d2_start, hay.data() + d2_end, parsed2)) {
            v1_out = parsed1;
            v2_out = parsed2;
            v1_raw_out = hay.substr(d1_start, d1_end - d1_start);
            v2_raw_out = hay.substr(d2_start, d2_end - d2_start);
            return true;
        }
        search_from = d2_end;
    }
    return false;
}

static bool find_openssh_version(const std::string& hay,
                                 int& major_out,
                                 int& minor_out,
                                 int& patch_out) {
    constexpr size_t kPrefixLen = 7U; // "openssh"
    size_t search_from = 0U;
    while (search_from < hay.size()) {
        const size_t pos = hay.find("openssh", search_from);
        if (pos == std::string::npos) return false;
        if (!has_left_token_boundary(hay, pos)) {
            search_from = pos + 1U;
            continue;
        }
        const size_t sep_pos = pos + kPrefixLen;
        if (sep_pos >= hay.size()) return false;
        const unsigned char sep = static_cast<unsigned char>(hay[sep_pos]);
        if (sep != '_' && std::isspace(sep) == 0) {
            search_from = pos + 1U;
            continue;
        }
        const size_t d1_start = sep_pos + 1U;
        size_t d1_end = d1_start;
        if (!read_digit_token(hay, d1_start, d1_end) ||
            d1_end >= hay.size() || hay[d1_end] != '.') {
            search_from = pos + 1U;
            continue;
        }
        const size_t d2_start = d1_end + 1U;
        size_t d2_end = d2_start;
        if (!read_digit_token(hay, d2_start, d2_end)) {
            search_from = pos + 1U;
            continue;
        }
        int parsed_major = 0;
        int parsed_minor = 0;
        if (!parse_nonneg_int_span(hay.data() + d1_start, hay.data() + d1_end, parsed_major) ||
            !parse_nonneg_int_span(hay.data() + d2_start, hay.data() + d2_end, parsed_minor)) {
            search_from = d2_end;
            continue;
        }

        int parsed_patch = -1;
        size_t token_end = d2_end;
        if (d2_end + 1U < hay.size() && hay[d2_end] == 'p') {
            size_t p_end = d2_end + 1U;
            if (read_digit_token(hay, d2_end + 1U, p_end)) {
                if (!parse_nonneg_int_span(hay.data() + d2_end + 1U, hay.data() + p_end, parsed_patch)) {
                    search_from = p_end;
                    continue;
                }
                token_end = p_end;
            }
        }
        if (token_end < hay.size() && hay[token_end] == '.') {
            search_from = token_end;
            continue;
        }
        major_out = parsed_major;
        minor_out = parsed_minor;
        patch_out = parsed_patch;
        return true;
    }
    return false;
}

static bool find_mysql_version(const std::string& bl,
                               int& major_out,
                               int& minor_out,
                               int& patch_out,
                               bool& has_patch_out,
                               std::string& maj_raw_out,
                               std::string& min_raw_out,
                               std::string& patch_raw_out) {
    auto try_parse_at = [&](size_t start) -> bool {
        size_t d1_end = start;
        if (!read_digit_token(bl, start, d1_end) || d1_end >= bl.size() || bl[d1_end] != '.') {
            return false;
        }
        const size_t d2_start = d1_end + 1U;
        size_t d2_end = d2_start;
        if (!read_digit_token(bl, d2_start, d2_end)) return false;

        int parsed_maj = 0;
        int parsed_min = 0;
        if (!parse_nonneg_int_span(bl.data() + start, bl.data() + d1_end, parsed_maj) ||
            !parse_nonneg_int_span(bl.data() + d2_start, bl.data() + d2_end, parsed_min)) {
            return false;
        }

        int parsed_patch = 0;
        bool has_patch = false;
        std::string patch_raw;
        if (d2_end + 1U < bl.size() && bl[d2_end] == '.') {
            const size_t d3_start = d2_end + 1U;
            size_t d3_end = d3_start;
            if (read_digit_token(bl, d3_start, d3_end) && has_right_version_boundary(bl, d3_end)) {
                if (parse_nonneg_int_span(bl.data() + d3_start, bl.data() + d3_end, parsed_patch)) {
                    has_patch = true;
                    patch_raw = bl.substr(d3_start, d3_end - d3_start);
                }
            }
        } else if (!has_right_version_boundary(bl, d2_end)) {
            return false;
        }

        major_out = parsed_maj;
        minor_out = parsed_min;
        patch_out = parsed_patch;
        has_patch_out = has_patch;
        maj_raw_out = bl.substr(start, d1_end - start);
        min_raw_out = bl.substr(d2_start, d2_end - d2_start);
        patch_raw_out = std::move(patch_raw);
        return true;
    };

    size_t pos = bl.find("mysql/");
    if (pos != std::string::npos && has_left_token_boundary(bl, pos)) {
        return try_parse_at(pos + 6U);
    }
    const bool has_mysql_context =
        bl.find("mysql") != std::string::npos ||
        bl.find("caching_sha2_password") != std::string::npos ||
        bl.find("mysql_native_password") != std::string::npos;
    if (has_mysql_context && !bl.empty() &&
        std::isdigit(static_cast<unsigned char>(bl[0])) != 0) {
        return try_parse_at(0U);
    }
    return false;
}

static bool match_exact_product_version(const std::string& hay, const char* token) {
    const size_t tlen = std::strlen(token);
    size_t from = 0U;
    while (from < hay.size()) {
        const size_t pos = hay.find(token, from);
        if (pos == std::string::npos) return false;
        if (has_left_token_boundary(hay, pos) && has_right_version_boundary(hay, pos + tlen)) {
            return true;
        }
        from = pos + 1U;
    }
    return false;
}

static bool is_memcached_unauth_reply(std::string_view raw, bool allow_udp_header) {
    if (raw.empty()) return false;
    if (allow_udp_header && raw.size() > 8U &&
        static_cast<uint8_t>(raw[6]) == 0x00U && static_cast<uint8_t>(raw[7]) == 0x00U &&
        (static_cast<uint8_t>(raw[4]) != 0x00U || static_cast<uint8_t>(raw[5]) != 0x00U)) {
        raw.remove_prefix(8U);
    }

    auto iequals_prefix = [](std::string_view s, std::string_view pfx) -> bool {
        if (s.size() < pfx.size()) return false;
        for (size_t i = 0U; i < pfx.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(s[i])) !=
                std::tolower(static_cast<unsigned char>(pfx[i]))) {
                return false;
            }
        }
        return true;
    };

    if (iequals_prefix(raw, "VERSION ")) {
        if (raw.size() <= 8U) return false;
        const unsigned char d = static_cast<unsigned char>(raw[8]);
        return d >= '0' && d <= '9';
    }
    if (iequals_prefix(raw, "STAT ")) {
        size_t pos = 5U;
        size_t key_len = 0U;
        while (pos < raw.size()) {
            const unsigned char uc = static_cast<unsigned char>(raw[pos]);
            if (std::isalnum(uc) != 0 || uc == '_') {
                ++key_len;
                ++pos;
                continue;
            }
            break;
        }
        return key_len > 0U && pos < raw.size() && raw[pos] == ' ';
    }
    return false;
}

static std::string vuln_lower_copy(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}

static int vuln_sev_rank(const std::string& severity) {
    if (severity == "CRIT") return 0;
    if (severity == "HIGH") return 1;
    if (severity == "MED") return 2;
    return 3;
}

bool port_vuln_is_significant(const std::string& severity) {
    return severity == "CRIT" || severity == "HIGH" || severity == "MED";
}

static void add_vuln_hint(std::vector<VulnHint>& out, std::set<std::string>& seen,
                          const std::string& cve, const std::string& desc,
                          const std::string& severity) {
    if (!port_vuln_is_significant(severity)) return;
    std::string key = cve + "|" + desc;
    if (seen.insert(key).second) out.push_back({cve, desc, severity});
}

static std::string fingerprint_text(const std::string& banner,
                                    const std::string& version,
                                    const HttpInfo* http) {
    std::string hay = vuln_lower_copy(banner) + " " + vuln_lower_copy(version);
    if (http && !http->server.empty()) hay += " " + vuln_lower_copy(http->server);
    if (http && !http->powered_by.empty()) hay += " " + vuln_lower_copy(http->powered_by);
    return hay;
}

static void check_web_version_cves(const std::string& hay,
                                   std::vector<VulnHint>& out,
                                   std::set<std::string>& seen) {
    size_t search_from = 0U;
    int patch = 0;
    std::string patch_raw;
    size_t match_end = 0U;
    while (find_prefixed_single_version(hay, "apache/2.4.", patch, patch_raw, search_from, &match_end)) {
        if (patch == 49) {
            add_vuln_hint(out, seen, "CVE-2021-41773", "Apache 2.4.49 path traversal/RCE", "CRIT");
        } else if (patch == 50) {
            add_vuln_hint(out, seen, "CVE-2021-42013", "Apache 2.4.50 RCE", "CRIT");
        }
        if (patch < 54) {
            add_vuln_hint(out, seen, "CVE-2022-26377", "Apache 2.4." + patch_raw + " SSRF", "HIGH");
        }
        search_from = match_end;
    }

    int minor = 0;
    int ng_patch = 0;
    std::string minor_raw;
    std::string ng_patch_raw;
    if (find_prefixed_pair_version(hay, "nginx/1.", minor, ng_patch, minor_raw, ng_patch_raw)) {
        if (minor < 20 || (minor == 20 && ng_patch < 1))
            add_vuln_hint(out, seen, "CVE-2021-23017",
                          "nginx resolver overflow (1." + minor_raw + "." + ng_patch_raw + ")", "HIGH");
    }
}

static void check_tls_hints(int port,
                            const TLSInfo* tls,
                            std::vector<VulnHint>& out,
                            std::set<std::string>& seen) {
    if (!tls || !port_presets::is_tls_port(port)) return;

    if (tls->expired) add_vuln_hint(out, seen, "N/A", "TLS certificate expired", "HIGH");
    if (tls->self_signed) add_vuln_hint(out, seen, "N/A", "TLS certificate is self-signed", "MED");

    const std::string& ver = tls->tls_version;
    if (ver.find("TLSv1.0") != std::string::npos || ver.find("TLSv1.1") != std::string::npos)
        add_vuln_hint(out, seen, "N/A", "Deprecated TLS version negotiated (" + ver + ")", "HIGH");

    if (!tls->cipher.empty()) {
        std::string cipher = vuln_lower_copy(tls->cipher);
        if (cipher.find("null") != std::string::npos || cipher.find("export") != std::string::npos ||
            cipher.find("des") != std::string::npos || cipher.find("rc4") != std::string::npos)
            add_vuln_hint(out, seen, "N/A", "Weak TLS cipher negotiated: " + tls->cipher, "HIGH");
    }
}

static void check_http_security_hints(int port,
                                      const HttpInfo* http,
                                      std::vector<VulnHint>& out,
                                      std::set<std::string>& seen) {
    if (!http || http->status_code <= 0) return;

    const bool https = port_presets::is_tls_http_port(port);

    if (https && !http->hsts)
        add_vuln_hint(out, seen, "N/A", "HTTPS response missing Strict-Transport-Security", "MED");
    if (https && http->status_code == 200 && !http->csp)
        add_vuln_hint(out, seen, "N/A", "HTTPS response missing Content-Security-Policy", "MED");
    if (http->status_code == 200 && !http->x_frame)
        add_vuln_hint(out, seen, "N/A", "HTTP 200 response missing X-Frame-Options", "MED");

    if (!http->powered_by.empty()) {
        std::string powered = vuln_lower_copy(http->powered_by);
        int major = 0;
        int minor = 0;
        std::string maj_raw;
        std::string min_raw;
        if (find_prefixed_pair_version(powered, "php/", major, minor, maj_raw, min_raw)) {
            const bool php_eol = (major >= 1 && major < 7) ||
                                 (major == 7 && minor <= 4) ||
                                 (major == 8 && minor == 0);
            if (php_eol)
                add_vuln_hint(out, seen, "N/A", "End-of-life PHP disclosed (" + InputGuard::sanitize_output(http->powered_by) + ")", "HIGH");
        }
    }
}

static void check_redirect_hints(int port,
                                 const HttpInfo* http,
                                 std::vector<VulnHint>& out,
                                 std::set<std::string>& seen) {
    if (!http || http->status_code < 300 || http->status_code >= 400) return;
    if (http->redirect_location.empty()) return;

    std::string loc = vuln_lower_copy(http->redirect_location);
    const bool https_port = port_presets::is_tls_http_port(port);

    if (https_port && loc.rfind("http://", 0) == 0)
        add_vuln_hint(out, seen, "N/A", "HTTPS redirects to cleartext HTTP: " + http->redirect_location, "HIGH");
    if ((port == 80 || port == 8080) && loc.rfind("http://", 0) == 0 && loc.find("https://") == std::string::npos)
        add_vuln_hint(out, seen, "N/A", "HTTP redirect does not upgrade to HTTPS", "MED");
}

static void check_port_exposure_hints(int port,
                                      const std::string& bl,
                                      bool has_banner,
                                      const TLSInfo* tls,
                                      const HttpInfo* http,
                                      std::vector<VulnHint>& out,
                                      std::set<std::string>& seen) {
    (void)tls;
    if (http) {
        // An HTTP service on a bare default port (e.g. HTTP on 4444 or 9200) is assessed by HTTP/service checks.
        return;
    }

    switch (port) {
        case 1433:
            add_vuln_hint(out, seen, "N/A",
                          "Port heuristic: port 1433 open (default MSSQL; verify auth and network ACLs)", "MED");
            break;
        case 2379:
            add_vuln_hint(out, seen, "N/A",
                          "Port heuristic: port 2379 open (default etcd API; verify mTLS and auth)", "MED");
            break;
        case 3389:
            add_vuln_hint(out, seen, "N/A",
                          "Port heuristic: port 3389 open (default RDP; verify NLA and network ACLs)", "MED");
            break;
        case 4444:
            add_vuln_hint(out, seen, "N/A",
                          "Port heuristic: port 4444 open (used by custom apps and common C2/Metasploit listeners; verify service)",
                          "MED");
            break;
        case 5900:
        case 5901:
            add_vuln_hint(out, seen, "N/A",
                          "Port heuristic: port " + std::to_string(port) +
                              " open (default VNC; verify auth and encryption)",
                          "MED");
            break;
        case 5984:
            add_vuln_hint(out, seen, "N/A",
                          "Port heuristic: port 5984 open (default CouchDB HTTP API; verify admin auth)", "MED");
            break;
        case 6000:
            add_vuln_hint(out, seen, "N/A",
                          "Port heuristic: port 6000 open (default X11 display server; verify access control)", "MED");
            break;
        case 9300:
            add_vuln_hint(out, seen, "N/A",
                          "Port heuristic: port 9300 open (default Elasticsearch transport; verify TLS and ACLs)", "MED");
            break;
        case 50070:
            add_vuln_hint(out, seen, "N/A",
                          "Port heuristic: port 50070 open (legacy Hadoop NameNode HTTP; verify service and auth)", "MED");
            break;
        case 11211:
            if (!has_banner) {
                add_vuln_hint(out, seen, "N/A",
                              "Port heuristic: port 11211 open (default Memcached; verify auth and UDP exposure)",
                              "MED");
            }
            break;
        case 27017:
            if (!has_banner ||
                (bl.rfind("mongodb", 0U) != 0U && bl.find("auth required") == std::string::npos)) {
                add_vuln_hint(out, seen, "N/A",
                              "Port heuristic: port 27017 open (default MongoDB; verify service and auth)", "MED");
            }
            break;
        default:
            break;
    }
}

std::vector<VulnHint> check_port_vulns(int port,
                                       const std::string& version,
                                       const std::string& banner,
                                       const TLSInfo* tls,
                                       const HttpInfo* http) {
    std::vector<VulnHint> vulns;
    std::set<std::string> seen;

    std::string bl = vuln_lower_copy(banner);
    std::string hay = fingerprint_text(banner, version, http);
    const bool has_banner = !banner.empty();

    check_port_exposure_hints(port, bl, has_banner, tls, http, vulns, seen);

    if (port == 22) {
        int major = 0;
        int minor = 0;
        int patch = -1;
        if (find_openssh_version(hay, major, minor, patch)) {
            const bool cve_6387 = (major < 4) ||
                                  (major == 4 && minor < 4) ||
                                  (major == 4 && minor == 4 && patch == 0) ||
                                  (major == 8 && minor >= 5) ||
                                  (major == 9 && minor < 8);
            if (cve_6387)
                add_vuln_hint(vulns, seen, "CVE-2024-6387", "OpenSSH regreSSHion (signal handler race)", "CRIT");

            const bool ge_5_4 = (major > 5) || (major == 5 && minor >= 4);
            const bool le_9_3p1 = (major < 9) ||
                                  (major == 9 && minor < 3) ||
                                  (major == 9 && minor == 3 && patch <= 1);
            if (ge_5_4 && le_9_3p1)
                add_vuln_hint(vulns, seen, "CVE-2023-38408", "OpenSSH agent forwarding RCE", "HIGH");

            const bool cve_41617 = (major == 6 && minor >= 2) ||
                                   (major == 7) ||
                                   (major == 8 && minor < 8);
            if (cve_41617)
                add_vuln_hint(vulns, seen, "CVE-2021-41617", "OpenSSH privilege escalation", "MED");
        }
    }

    if (port == 21 && has_banner) {
        const bool anon_negated = bl.find("no anonymous") != std::string::npos ||
                                  bl.find("anonymous disabled") != std::string::npos ||
                                  bl.find("anonymous not allowed") != std::string::npos ||
                                  bl.find("anonymous access denied") != std::string::npos ||
                                  bl.find("disallow anonymous") != std::string::npos;
        if (!anon_negated &&
            (bl.find("anonymous") != std::string::npos || bl.find("230 login") != std::string::npos)) {
            add_vuln_hint(vulns, seen, "N/A", "FTP banner suggests anonymous login allowed", "MED");
        }
        if (match_exact_product_version(hay, "vsftpd 2.3.4"))
            add_vuln_hint(vulns, seen, "CVE-2011-2523", "vsFTPd 2.3.4 backdoor", "CRIT");
        if (match_exact_product_version(hay, "proftpd 1.3.5"))
            add_vuln_hint(vulns, seen, "CVE-2015-3306", "ProFTPD 1.3.5 mod_copy RCE", "CRIT");
    }

    if (port_presets::is_http_port(port)) check_web_version_cves(hay, vulns, seen);

    if (port == 3306 && has_banner) {
        const bool is_mariadb = bl.find("mariadb") != std::string::npos;
        const bool is_mysql_err = bl.rfind("mysql error", 0U) == 0U;
        if (!is_mariadb && !is_mysql_err) {
            int maj = 0;
            int min = 0;
            int patch = 0;
            bool has_patch = false;
            std::string maj_raw;
            std::string min_raw;
            std::string patch_raw;
            if (find_mysql_version(bl, maj, min, patch, has_patch, maj_raw, min_raw, patch_raw)) {
                if ((maj == 5 && min <= 6) || (maj >= 3 && maj < 5)) {
                    add_vuln_hint(vulns, seen, "N/A",
                                  "MySQL " + maj_raw + "." + min_raw + " reached EOL (no upstream security patches)",
                                  "HIGH");
                } else if (maj == 5 && min == 7) {
                    if (has_patch && patch <= 37) {
                        add_vuln_hint(vulns, seen, "CVE-2022-21417",
                                      "MySQL 5.7." + patch_raw + " EOL / InnoDB vulnerability", "HIGH");
                    } else {
                        add_vuln_hint(vulns, seen, "N/A",
                                      "MySQL 5.7 reached EOL (no upstream security patches)", "HIGH");
                    }
                }
            }
        }
        if (bl.rfind("mysql/", 0U) == 0U || bl.rfind("mariadb/", 0U) == 0U) {
            const bool known_auth =
                bl.find("mysql_native_password") != std::string::npos ||
                bl.find("caching_sha2_password") != std::string::npos ||
                bl.find("sha256_password") != std::string::npos ||
                bl.find("client_ed25519") != std::string::npos ||
                bl.find("auth_gssapi_client") != std::string::npos ||
                bl.find("mysql_clear_password") != std::string::npos ||
                bl.find("parsec") != std::string::npos;
            if (!known_auth) {
                add_vuln_hint(vulns, seen, "N/A", "MySQL/MariaDB handshake without expected auth plugin", "HIGH");
            }
        }
    }

    if (port == 5432) {
        if (has_banner && bl.find("(authenticationok)") != std::string::npos) {
            add_vuln_hint(vulns, seen, "N/A",
                          "PostgreSQL accepted startup without password (AuthenticationOk / trust)", "CRIT");
        } else if (has_banner && !tls && bl.find("(cleartext password auth)") != std::string::npos) {
            add_vuln_hint(vulns, seen, "N/A",
                          "PostgreSQL requests cleartext password over unencrypted connection", "HIGH");
        } else if (has_banner && bl.rfind("postgresql", 0U) == 0U) {
            add_vuln_hint(vulns, seen, "N/A",
                          "PostgreSQL exposed on network (auth active; verify network ACLs)", "MED");
        } else if (!has_banner && !http) {
            add_vuln_hint(vulns, seen, "N/A",
                          "Port heuristic: port 5432 open (default PostgreSQL; verify service, auth, and ACLs)",
                          "MED");
        }
    }

    if (port == 6379 && has_banner) {
        if (bl[0] != '-') {
            if (bl.find("info unauthenticated") != std::string::npos ||
                bl.find("redis_version:") != std::string::npos ||
                bl.find("valkey_version:") != std::string::npos ||
                bl.rfind("# server", 0U) == 0U) {
                add_vuln_hint(vulns, seen, "N/A",
                              "Redis INFO accessible without authentication", "HIGH");
            } else if (bl == "+pong" || bl.find("(pong") != std::string::npos) {
                add_vuln_hint(vulns, seen, "N/A",
                              "Redis PING responded without auth error (verify ACLs and requirepass)", "MED");
            }
        }
    }

    if (port == 23) {
        if (has_banner && (bl.find("login:") != std::string::npos || bl.find("telnet") != std::string::npos)) {
            add_vuln_hint(vulns, seen, "N/A", "Telnet service exposes cleartext credentials", "HIGH");
        } else if (!http && !tls) {
            add_vuln_hint(vulns, seen, "N/A",
                          "Port heuristic: port 23 open (default Telnet; verify cleartext exposure)", "MED");
        }
    }

    if (port == 2375 && !tls) {
        if (hay.find("docker/") != std::string::npos || bl.find("\"apiversion\"") != std::string::npos) {
            add_vuln_hint(vulns, seen, "N/A", "Unencrypted Docker Engine API exposed on port 2375", "CRIT");
        } else if (!http) {
            add_vuln_hint(vulns, seen, "N/A",
                          "Port heuristic: port 2375 open (default unencrypted Docker API; verify service and TLS)",
                          "MED");
        }
    }

    if (port == 161 && has_banner)
        add_vuln_hint(vulns, seen, "N/A", "SNMP service responded to probe (verify community strings)", "MED");

    if (port == 9200) {
        const bool auth_blocked =
            (http && (http->status_code == 401 || http->status_code == 403)) ||
            bl.find("security_exception") != std::string::npos;
        const bool http_ok = !http || (http->status_code >= 200 && http->status_code < 300);
        if (!auth_blocked && has_banner && http_ok &&
            (bl.find("\"cluster_name\"") != std::string::npos ||
             bl.find("you know, for search") != std::string::npos)) {
            add_vuln_hint(vulns, seen, "N/A",
                          "Elasticsearch responded with cluster metadata without authentication", "CRIT");
        } else if (!auth_blocked && !http) {
            add_vuln_hint(vulns, seen, "N/A",
                          "Port heuristic: port 9200 open (default Elasticsearch HTTP; verify service and auth)",
                          "MED");
        }
    }

    if (port == 27017 && has_banner) {
        if (bl.rfind("mongodb", 0U) == 0U &&
            bl.find("handshake ok") != std::string::npos &&
            bl.find("auth required") == std::string::npos &&
            bl.rfind("mongodb error", 0U) != 0U) {
            add_vuln_hint(vulns, seen, "N/A",
                          "MongoDB wire service exposed on network (handshake succeeds pre-auth; verify authorization)",
                          "MED");
        }
    }

    if (port == 11211 && has_banner) {
        const bool memcached_err =
            bl.rfind("client_error", 0U) == 0U ||
            bl.rfind("error", 0U) == 0U ||
            bl.rfind("server_error", 0U) == 0U;
        if (!memcached_err && is_memcached_unauth_reply(banner, false)) {
            add_vuln_hint(vulns, seen, "N/A",
                          "Memcached ASCII protocol responded without authentication", "HIGH");
        }
    }

    check_tls_hints(port, tls, vulns, seen);
    check_http_security_hints(port, http, vulns, seen);
    check_redirect_hints(port, http, vulns, seen);

    return vulns;
}

std::vector<VulnHint> check_udp_port_vulns(int port, const std::string& raw_response) {
    std::vector<VulnHint> vulns;
    std::set<std::string> seen;
    if (port == 161 && !raw_response.empty()) {
        add_vuln_hint(vulns, seen, "N/A",
                      "Port heuristic: UDP port 161 responded (default SNMP; verify service and community strings)",
                      "MED");
    }
    if (port == 11211) {
        if (!raw_response.empty() && is_memcached_unauth_reply(raw_response, true)) {
            add_vuln_hint(vulns, seen, "N/A",
                          "Memcached UDP protocol responded without authentication (DDoS amplification vector)",
                          "HIGH");
        } else {
            add_vuln_hint(vulns, seen, "N/A",
                          "Port heuristic: UDP port 11211 responded (default Memcached; verify service)",
                          "MED");
        }
    }
    return vulns;
}

std::vector<VulnHint> dedupe_port_vulns(std::vector<VulnHint> vulns) {
    std::set<std::string> seen;
    std::vector<VulnHint> deduped;
    deduped.reserve(vulns.size());

    for (auto& vuln : vulns) {
        if (!port_vuln_is_significant(vuln.severity)) continue;
        std::string key = vuln.cve + "|" + vuln.desc;
        if (seen.insert(key).second) deduped.push_back(std::move(vuln));
    }

    std::sort(deduped.begin(), deduped.end(), [](const VulnHint& a, const VulnHint& b) {
        return vuln_sev_rank(a.severity) < vuln_sev_rank(b.severity);
    });
    return deduped;
}

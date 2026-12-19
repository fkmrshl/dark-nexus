#pragma once

#include "unicode_display.hpp"

#include <string>
#include <string_view>
#include <vector>
#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <cstring>
#include <cerrno>
#include <thread>
#include <type_traits>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>
#include <sys/capability.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <pwd.h>
#include <grp.h>

static constexpr size_t MAX_BANNER_LEN   = 512;
static constexpr size_t MAX_DOMAIN_LEN   = 253;
static constexpr size_t MAX_PAYLOAD_LEN  = 65536;
static constexpr size_t MAX_OUTPUT_LEN   = 1048576;
static constexpr size_t MAX_PATH_LEN     = 4096;

struct InputGuard {
    static bool is_valid_host(const std::string& s) {
        if (s.empty() || s.size() > MAX_DOMAIN_LEN) return false;
        if (s.find('\0') != std::string::npos) return false;
        bool labels_ok = (s.front() != '.' && s.back() != '.');
        size_t start = 0U;
        while (labels_ok && start < s.size()) {
            const size_t dot = s.find('.', start);
            const size_t end = (dot == std::string::npos) ? s.size() : dot;
            const size_t len = end - start;
            if (len == 0U || len > 63U || s[start] == '-' || s[end - 1U] == '-') {
                labels_ok = false;
                break;
            }
            for (size_t i = start; i < end; ++i) {
                const unsigned char c = static_cast<unsigned char>(s[i]);
                const bool alnum = (c >= 'a' && c <= 'z') ||
                                   (c >= 'A' && c <= 'Z') ||
                                   (c >= '0' && c <= '9');
                if (!alnum && c != '-') {
                    labels_ok = false;
                    break;
                }
            }
            if (dot == std::string::npos) break;
            start = dot + 1U;
        }
        if (labels_ok) return true;
        return is_valid_ipv4(s) || is_valid_ipv6(s);
    }

    static bool is_valid_ipv4(const std::string& s) {
        if (s.empty() || s.size() > 15 || s.find('\0') != std::string::npos) return false;
        in_addr addr{};
        return inet_pton(AF_INET, s.c_str(), &addr) == 1;
    }

    static bool is_valid_ipv6(const std::string& s) {
        if (s.empty() || s.size() > 45 || s.find('\0') != std::string::npos) return false;
        in6_addr addr{};
        return inet_pton(AF_INET6, s.c_str(), &addr) == 1;
    }

    // Host-order IPv4 address that is globally routable (not loopback, private,
    // CGNAT, link-local, documentation, benchmarking, multicast or reserved).
    static bool is_public_ipv4_host_order(std::uint32_t h) {
        return !((h & 0xFF000000U) == 0x00000000U ||  // 0.0.0.0/8
                 (h & 0xFF000000U) == 0x0A000000U ||  // 10.0.0.0/8
                 (h & 0xFFC00000U) == 0x64400000U ||  // 100.64.0.0/10
                 (h & 0xFF000000U) == 0x7F000000U ||  // 127.0.0.0/8
                 (h & 0xFFFF0000U) == 0xA9FE0000U ||  // 169.254.0.0/16
                 (h & 0xFFF00000U) == 0xAC100000U ||  // 172.16.0.0/12
                 (h & 0xFFFFFF00U) == 0xC0000000U ||  // 192.0.0.0/24
                 (h & 0xFFFFFF00U) == 0xC0000200U ||  // 192.0.2.0/24
                 (h & 0xFFFF0000U) == 0xC0A80000U ||  // 192.168.0.0/16
                 (h & 0xFFFE0000U) == 0xC6120000U ||  // 198.18.0.0/15
                 (h & 0xFFFFFF00U) == 0xC6336400U ||  // 198.51.100.0/24
                 (h & 0xFFFFFF00U) == 0xCB007100U ||  // 203.0.113.0/24
                 h >= 0xE0000000U);                   // 224.0.0.0/4 + 240.0.0.0/4
    }

    // True only for a literal IPv4/IPv6 address that third-party lookup services
    // (geolocation, WHOIS, DNSBL) could meaningfully answer for. Hostnames,
    // malformed input and special-purpose ranges return false.
    static bool is_public_ip(const std::string& s) {
        if (is_valid_ipv4(s)) {
            in_addr a4{};
            if (inet_pton(AF_INET, s.c_str(), &a4) != 1) return false;
            return is_public_ipv4_host_order(ntohl(a4.s_addr));
        }
        if (!is_valid_ipv6(s)) return false;
        in6_addr a6{};
        if (inet_pton(AF_INET6, s.c_str(), &a6) != 1) return false;
        const unsigned char* b = a6.s6_addr;
        bool zero_prefix10 = true;
        for (std::size_t i = 0U; i < 10U; ++i) zero_prefix10 = zero_prefix10 && b[i] == 0U;
        if (zero_prefix10 && b[10] == 0xFFU && b[11] == 0xFFU) {  // ::ffff:0:0/96
            const std::uint32_t h = (static_cast<std::uint32_t>(b[12]) << 24U) |
                                    (static_cast<std::uint32_t>(b[13]) << 16U) |
                                    (static_cast<std::uint32_t>(b[14]) << 8U) |
                                    static_cast<std::uint32_t>(b[15]);
            return is_public_ipv4_host_order(h);
        }
        if (zero_prefix10 && b[10] == 0U && b[11] == 0U) return false;  // ::, ::1, deprecated ::/96
        if ((b[0] & 0xFEU) == 0xFCU) return false;                       // fc00::/7 ULA
        if (b[0] == 0xFEU && (b[1] & 0xC0U) == 0x80U) return false;      // fe80::/10 link-local
        if (b[0] == 0xFEU && (b[1] & 0xC0U) == 0xC0U) return false;      // fec0::/10 site-local
        if (b[0] == 0xFFU) return false;                                 // ff00::/8 multicast
        if (b[0] == 0x20U && b[1] == 0x01U && b[2] == 0x0DU && b[3] == 0xB8U) return false;  // 2001:db8::/32
        if (b[0] == 0x01U && b[1] == 0x00U) {                            // 100::/64 discard-only
            bool rest_zero = true;
            for (std::size_t i = 2U; i < 8U; ++i) rest_zero = rest_zero && b[i] == 0U;
            if (rest_zero) return false;
        }
        return true;
    }

    static bool is_valid_dns_hostname(const std::string& raw, bool allow_trailing_dot = false) {
        if (raw.empty() || raw.find('\0') != std::string::npos) return false;
        std::string_view s(raw);
        if (allow_trailing_dot && s.size() > 1U && s.back() == '.') {
            s.remove_suffix(1U);
        }
        if (s.empty() || s.size() > MAX_DOMAIN_LEN || s.front() == '.' || s.back() == '.') {
            return false;
        }
        size_t start = 0U;
        bool last_label_has_non_digit = false;
        while (start < s.size()) {
            const size_t dot = s.find('.', start);
            const size_t end = (dot == std::string_view::npos) ? s.size() : dot;
            const size_t len = end - start;
            if (len == 0U || len > 63U || s[start] == '-' || s[end - 1U] == '-') return false;
            bool label_has_non_digit = false;
            for (size_t i = start; i < end; ++i) {
                const unsigned char c = static_cast<unsigned char>(s[i]);
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-') {
                    label_has_non_digit = true;
                } else if (!(c >= '0' && c <= '9')) {
                    return false;
                }
            }
            last_label_has_non_digit = label_has_non_digit;
            if (dot == std::string_view::npos) break;
            start = dot + 1U;
        }
        if (!last_label_has_non_digit) return false;
        const std::string candidate(s);
        return !is_valid_ipv4(candidate) && !is_valid_ipv6(candidate);
    }

    static std::string format_http_host(const std::string& raw) {
        if (raw.empty() || raw.size() > 263U) return {};
        for (char ch : raw) {
            const unsigned char c = static_cast<unsigned char>(ch);
            if (c <= 0x20U || c >= 0x7fU) return {};
        }

        auto parse_port_1_65535 = [](std::string_view p) -> bool {
            if (p.empty() || p.size() > 5U) return false;
            int value = 0;
            for (char ch : p) {
                const unsigned char c = static_cast<unsigned char>(ch);
                if (c < '0' || c > '9') return false;
                value = value * 10 + static_cast<int>(c - '0');
            }
            return value >= 1 && value <= 65535;
        };

        if (is_valid_ipv6(raw)) {
            return "[" + raw + "]";
        }

        if (raw.front() != '[') {
            const size_t pct = raw.find('%');
            if (pct != std::string::npos) {
                const std::string addr_part = raw.substr(0U, pct);
                if (pct + 1U < raw.size() && is_valid_ipv6(addr_part)) {
                    return "[" + addr_part + "]";
                }
                return {};
            }
        }

        if (raw.front() == '[') {
            const size_t close_b = raw.find(']');
            if (close_b == std::string::npos || close_b <= 1U) return {};
            std::string inner = raw.substr(1U, close_b - 1U);
            const size_t pct = inner.find('%');
            if (pct != std::string::npos) {
                if (pct + 1U >= inner.size()) return {};
                inner.erase(pct);
            }
            if (!is_valid_ipv6(inner)) return {};
            if (close_b + 1U == raw.size()) return "[" + inner + "]";
            if (raw[close_b + 1U] != ':') return {};
            const std::string_view port_sv = std::string_view(raw).substr(close_b + 2U);
            if (!parse_port_1_65535(port_sv)) return {};
            return "[" + inner + "]:" + std::string(port_sv);
        }

        if (raw.find('[') != std::string::npos || raw.find(']') != std::string::npos) return {};

        std::string host_part = raw;
        std::string port_suffix;
        const size_t colon = raw.find(':');
        if (colon != std::string::npos) {
            if (raw.find(':', colon + 1U) != std::string::npos) return {};
            host_part = raw.substr(0U, colon);
            const std::string_view port_sv = std::string_view(raw).substr(colon + 1U);
            if (!parse_port_1_65535(port_sv)) return {};
            port_suffix = ":" + std::string(port_sv);
        }

        if (is_valid_ipv4(host_part)) {
            return host_part + port_suffix;
        }
        if (host_part.size() > 1U && host_part.back() == '.') {
            host_part.pop_back();
        }
        if (is_valid_dns_hostname(host_part, false)) {
            return host_part + port_suffix;
        }
        return {};
    }

    static bool is_valid_port(int p) {
        return p >= 1 && p <= 65535;
    }

    static bool is_safe_path(const std::string& s) {
        if (s.empty() || s.size() > MAX_PATH_LEN) return false;
        if (s.find("..") != std::string::npos) return false;
        if (s.find('\0') != std::string::npos) return false;
        for (char ch : s) {
            const unsigned char c = static_cast<unsigned char>(ch);
            const bool ok = (c >= 'a' && c <= 'z') ||
                            (c >= 'A' && c <= 'Z') ||
                            (c >= '0' && c <= '9') ||
                            c == '_' || c == '-' || c == '.' || c == '/';
            if (!ok) return false;
        }
        return true;
    }

    static bool is_safe_url(const std::string& s) {
        if (s.empty() || s.size() > MAX_PAYLOAD_LEN) return false;
        if (s.find('\'') != std::string::npos) return false;
        if (s.find('"')  != std::string::npos) return false;
        if (s.find('\n') != std::string::npos) return false;
        if (s.find('\r') != std::string::npos) return false;
        if (s.find('\0') != std::string::npos) return false;
        return s.find("http://") == 0 || s.find("https://") == 0;
    }

    static size_t skip_csi_body(const std::string& s, size_t pos) {
        size_t j = pos;
        while (j < s.size()) {
            const unsigned char b = static_cast<unsigned char>(s[j]);
            if (b >= 0x30U && b <= 0x3FU) { ++j; continue; }
            break;
        }
        while (j < s.size()) {
            const unsigned char b = static_cast<unsigned char>(s[j]);
            if (b >= 0x20U && b <= 0x2FU) { ++j; continue; }
            break;
        }
        if (j < s.size()) {
            const unsigned char b = static_cast<unsigned char>(s[j]);
            if (b >= 0x40U && b <= 0x7EU) ++j;
        }
        return j;
    }

    enum class OutputMode { Legacy, Display };

    static size_t skip_st_terminated(const std::string& s, size_t pos,
                                     OutputMode mode) {
        size_t j = pos;
        while (j < s.size()) {
            const unsigned char b = static_cast<unsigned char>(s[j]);
            if (b == 0x07U) return j + 1U;
            if (b == 0x1BU && j + 1U < s.size() &&
                static_cast<unsigned char>(s[j + 1U]) == '\\') {
                return j + 2U;
            }
            if (b == 0x9CU) return j + 1U;
            if (b == 0xC2U && j + 1U < s.size() &&
                static_cast<unsigned char>(s[j + 1U]) == 0x9CU) {
                return j + 2U;
            }
            // A continuation byte inside a valid UTF-8 scalar cannot be an 8-bit ST.
            if (mode == OutputMode::Display && b >= 0xC2U) {
                const auto scalar = unicode::decode_utf8_prefix(std::string_view(s).substr(j));
                if (scalar.length != 0U) {
                    j += scalar.length;
                    continue;
                }
            }
            ++j;
        }
        return j;
    }

    // Given valid UTF-8, return the largest byte prefix <= max_bytes ending on a codepoint boundary.
    static size_t utf8_prefix_len(std::string_view s, size_t max_bytes) {
        if (s.size() <= max_bytes) return s.size();
        size_t len = max_bytes;
        while (len > 0U && (static_cast<unsigned char>(s[len]) & 0xC0U) == 0x80U) {
            --len;
        }
        return len;
    }

    // Legacy callers keep the embedding, override and isolate filter. Display also
    // removes ALM, LRM and RLM. Both modes normalize line controls and replace
    // unhandled invalid UTF-8 bytes with U+FFFD within the output byte budget.
    static std::string sanitize_output(const std::string& s,
                                       size_t max_len = MAX_OUTPUT_LEN,
                                       OutputMode mode = OutputMode::Legacy) {
        std::string out;
        out.reserve(std::min(s.size(), max_len));
        size_t i = 0U;
        while (i < s.size() && out.size() < max_len) {
            const unsigned char c = static_cast<unsigned char>(s[i]);
            if (c == 0x1BU) {
                const size_t next = i + 1U;
                if (next >= s.size()) { i = next; continue; }
                const unsigned char b1 = static_cast<unsigned char>(s[next]);
                if (b1 == '[') {
                    i = skip_csi_body(s, next + 1U);
                    continue;
                }
                if (b1 == ']' || b1 == 'P' || b1 == 'X' || b1 == '^' || b1 == '_') {
                    i = skip_st_terminated(s, next + 1U, mode);
                    continue;
                }
                if (b1 >= 0x20U && b1 <= 0x2FU) {
                    size_t j = next + 1U;
                    while (j < s.size()) {
                        const unsigned char bm = static_cast<unsigned char>(s[j]);
                        if (bm >= 0x20U && bm <= 0x2FU) { ++j; continue; }
                        break;
                    }
                    if (j < s.size()) {
                        const unsigned char bf = static_cast<unsigned char>(s[j]);
                        if (bf >= 0x30U && bf <= 0x7EU) ++j;
                    }
                    i = j;
                    continue;
                }
                if (b1 >= 0x30U && b1 <= 0x7EU) {
                    i = next + 1U;
                    continue;
                }
                i = next;
                continue;
            }
            if (c == '\r' || c == '\n' || c == '\t' || c == '\v' || c == '\f') {
                if (c == '\r' && i + 1U < s.size() && s[i + 1U] == '\n') i += 2U;
                else ++i;
                if (out.size() + 1U > max_len) break;
                out.push_back(' ');
                continue;
            }
            if (c < 0x20U || c == 0x7FU) {
                ++i;
                continue;
            }
            if (c < 0x80U) {
                if (out.size() + 1U > max_len) break;
                out.push_back(static_cast<char>(c));
                ++i;
                continue;
            }
            if (c == 0x9BU) {
                i = skip_csi_body(s, i + 1U);
                continue;
            }
            const auto scalar = unicode::decode_utf8_prefix(std::string_view(s).substr(i));
            if (scalar.length == 0U) {
                if (unicode::replacement_character.size() > max_len - out.size()) break;
                out.append(unicode::replacement_character);
                ++i;
                continue;
            }

            const auto cp = scalar.value;
            if (cp == 0x009BU) {
                i = skip_csi_body(s, i + scalar.length);
                continue;
            }
            if (cp == 0x0085U || cp == 0x2028U || cp == 0x2029U) {
                out.push_back(' ');
            } else if (cp > 0x009FU &&
                       !(unicode::is_bidi_control(cp) &&
                         (mode == OutputMode::Display || cp >= 0x202AU))) {
                if (scalar.length > max_len - out.size()) break;
                out.append(s.data() + i, scalar.length);
            }
            i += scalar.length;
        }
        return out;
    }

    static std::string sanitize_clip(const std::string& s, size_t limit,
                                     OutputMode mode = OutputMode::Legacy) {
        const size_t probe_limit =
            (limit <= MAX_OUTPUT_LEN - 4U) ? (limit + 4U) : MAX_OUTPUT_LEN;
        std::string cleaned = sanitize_output(s, probe_limit, mode);
        if (cleaned.size() <= limit) return cleaned;
        if (limit <= 3U) return cleaned.substr(0U, utf8_prefix_len(cleaned, limit));
        return cleaned.substr(0U, utf8_prefix_len(cleaned, limit - 3U)) + "...";
    }

    static std::string sanitize_banner(const std::string& s) {
        return sanitize_output(s, MAX_BANNER_LEN);
    }

    static std::string sanitize_domain_output(const std::string& s) {
        return sanitize_output(s, MAX_DOMAIN_LEN * 4);
    }
};

struct SafeJson {
    static std::string escape(const std::string& s) {
        std::string out;
        out.reserve(s.size() * 2);
        for (size_t i = 0; i < s.size(); ) {
            unsigned char c = static_cast<unsigned char>(s[i]);
            if (c == '"')       { out += "\\\""; i++; }
            else if (c == '\\') { out += "\\\\"; i++; }
            else if (c == '\n') { out += "\\n";  i++; }
            else if (c == '\r') { out += "\\r";  i++; }
            else if (c == '\t') { out += "\\t";  i++; }
            else if (c < 0x20 || c == 0x7f) {
                char buf[8];
                snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf; i++;
            }
            else if (c >= 0x80) {
                unsigned char c2 = (i+1 < s.size()) ? static_cast<unsigned char>(s[i+1]) : 0;
                unsigned char c3 = (i+2 < s.size()) ? static_cast<unsigned char>(s[i+2]) : 0;
                unsigned char c4 = (i+3 < s.size()) ? static_cast<unsigned char>(s[i+3]) : 0;
                if ((c & 0xE0U) == 0xC0U && (c2 & 0xC0U) == 0x80U) {
                    uint32_t cp = (static_cast<uint32_t>(c & 0x1FU) << 6U) | static_cast<uint32_t>(c2 & 0x3FU);
                    if (cp >= 0x80U) { out += s[i]; out += s[i+1]; }
                    i += 2;
                } else if ((c & 0xF0U) == 0xE0U && (c2 & 0xC0U) == 0x80U && (c3 & 0xC0U) == 0x80U) {
                    uint32_t cp = (static_cast<uint32_t>(c & 0x0FU) << 12U) |
                                  (static_cast<uint32_t>(c2 & 0x3FU) << 6U) |
                                  static_cast<uint32_t>(c3 & 0x3FU);
                    if (cp >= 0x0800U && (cp < 0xD800U || cp > 0xDFFFU))
                    { out += s[i]; out += s[i+1]; out += s[i+2]; }
                    i += 3;
                } else if ((c & 0xF8U) == 0xF0U && (c2 & 0xC0U) == 0x80U && (c3 & 0xC0U) == 0x80U && (c4 & 0xC0U) == 0x80U) {
                    uint32_t cp = (static_cast<uint32_t>(c & 0x07U) << 18U) |
                                  (static_cast<uint32_t>(c2 & 0x3FU) << 12U) |
                                  (static_cast<uint32_t>(c3 & 0x3FU) << 6U) |
                                  static_cast<uint32_t>(c4 & 0x3FU);
                    if (cp >= 0x10000U && cp <= 0x10FFFFU) {
                        cp -= 0x10000;
                        char buf[14];
                        snprintf(buf, sizeof(buf), "\\u%04x\\u%04x",
                                 0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF));
                        out += buf;
                    }
                    i += 4;
                } else {
                    char buf[8]; snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf; i++;
                }
            }
            else { out += static_cast<char>(c); i++; }
        }
        return out;
    }

    static std::string val(const std::string& key, const std::string& value) {
        return "\"" + escape(key) + "\":\"" + escape(value) + "\"";
    }
};
inline std::string sanitize(const std::string& s) {
    return InputGuard::sanitize_output(s);
}

inline std::string sanitize_display(const std::string& s, size_t max_len = MAX_OUTPUT_LEN) {
    return InputGuard::sanitize_output(s, max_len, InputGuard::OutputMode::Display);
}

class RateLimiter {
public:
    struct BurstTag {};

    explicit RateLimiter(double rps, double burst_factor = 2.0) {
        init_locked(rps, burst_factor, false);
    }

    RateLimiter(double rps, double max_burst_tokens, BurstTag) {
        init_locked(rps, max_burst_tokens, true);
    }

    static RateLimiter with_burst(double rps, double max_burst_tokens) {
        return RateLimiter(rps, max_burst_tokens, BurstTag{});
    }

    RateLimiter(const RateLimiter&) = delete;
    RateLimiter& operator=(const RateLimiter&) = delete;
    RateLimiter(RateLimiter&&) = delete;
    RateLimiter& operator=(RateLimiter&&) = delete;

    void configure(double rps, double burst_factor = 2.0) {
        std::lock_guard<std::mutex> lk(mtx_);
        init_locked(rps, burst_factor, false);
        cv_.notify_all();
    }

    void configure_burst(double rps, double max_burst_tokens) {
        std::lock_guard<std::mutex> lk(mtx_);
        init_locked(rps, max_burst_tokens, true);
        cv_.notify_all();
    }

    void cancel() {
        std::lock_guard<std::mutex> lk(mtx_);
        cancelled_ = true;
        cv_.notify_all();
    }

    bool is_cancelled() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return cancelled_;
    }

    bool enabled() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return rate_ > 0.0;
    }

    double rate() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return rate_;
    }

    double max_tokens() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return max_tokens_;
    }

    template <typename CancelFn,
              std::enable_if_t<std::is_invocable_r_v<bool, CancelFn&>, int> = 0>
    bool acquire(CancelFn&& is_cancelled) {
        std::unique_lock<std::mutex> lk(mtx_);
        for (;;) {
            if (cancelled_ || is_cancelled()) return false;
            if (rate_ <= 0.0) return true;
            refill();
            if (tokens_ >= 1.0) {
                tokens_ -= 1.0;
                return true;
            }
            const double deficit = std::max(0.0, 1.0 - tokens_);
            const double wait_s = deficit / rate_;
            constexpr double kMinSliceSec = 0.00005; // 50 us floor avoids busy spin
            constexpr double kMaxSliceSec = 0.010;   // <= 10 ms slice for prompt cancellation
            const double clamped_s = std::clamp(wait_s, kMinSliceSec, kMaxSliceSec);
            const auto wait_us = std::chrono::microseconds(
                std::max<long long>(50, static_cast<long long>(clamped_s * 1e6)));
            cv_.wait_for(lk, wait_us, [&]() { return cancelled_ || is_cancelled(); });
        }
    }

    bool acquire(const std::atomic<bool>& cancelled) {
        return acquire([&cancelled]() {
            return cancelled.load(std::memory_order_relaxed);
        });
    }

    void acquire() {
        (void)acquire([]() { return false; });
    }

    bool try_acquire() {
        std::lock_guard<std::mutex> lk(mtx_);
        if (cancelled_) return false;
        if (rate_ <= 0.0) return true;
        refill();
        if (tokens_ >= 1.0) {
            tokens_ -= 1.0;
            return true;
        }
        return false;
    }

private:
    void init_locked(double rps, double burst_arg, bool explicit_burst) {
        if (!std::isfinite(rps) || rps <= 0.0) {
            rate_ = 0.0;
            max_tokens_ = 0.0;
            tokens_ = 0.0;
        } else {
            rate_ = rps;
            const double safe_burst =
                (std::isfinite(burst_arg) && burst_arg > 0.0) ? burst_arg : 1.0;
            double cap = explicit_burst ? safe_burst : (rate_ * safe_burst);
            if (!std::isfinite(cap)) {
                cap = std::max(1.0, rate_);
            }
            max_tokens_ = std::max(1.0, cap);
            tokens_ = max_tokens_;
        }
        last_ = std::chrono::steady_clock::now();
    }

    void refill() {
        const auto now = std::chrono::steady_clock::now();
        const double dt = std::max(0.0, std::chrono::duration<double>(now - last_).count());
        last_ = now;
        if (rate_ > 0.0) {
            const double added = dt * rate_;
            if (std::isfinite(added)) {
                tokens_ = std::min(max_tokens_, tokens_ + added);
            } else {
                tokens_ = max_tokens_;
            }
        }
    }

    double rate_ = 0.0;
    double max_tokens_ = 0.0;
    double tokens_ = 0.0;
    bool cancelled_ = false;
    std::chrono::steady_clock::time_point last_ = std::chrono::steady_clock::now();
    mutable std::mutex mtx_;
    std::condition_variable cv_;
};

inline constexpr unsigned int net_raw_cap_index = CAP_NET_RAW / 32;
inline constexpr uint32_t net_raw_cap_mask = uint32_t{1} << (CAP_NET_RAW % 32);

inline bool read_effective_net_raw(bool& effective) {
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct data[2] = {};
    const bool read = capget(&header, data) == 0;
    effective = read && (data[net_raw_cap_index].effective & net_raw_cap_mask) != 0;
    return read;
}

inline bool has_cap_net_raw() {
    bool effective = false;
    read_effective_net_raw(effective);
    return effective;
}

inline bool drop_privileges(bool retain_net_raw = false) {
    if (geteuid() != 0) return true;

    const auto parse_id = [](const char* input, auto& id) {
        if (!input) return true;
        const char* end = input + std::strlen(input);
        const auto parsed = std::from_chars(input, end, id);
        return parsed.ec == std::errc{} && parsed.ptr == end
            && id != std::numeric_limits<std::decay_t<decltype(id)>>::max();
    };
    uid_t target_uid = 65534;
    gid_t target_gid = 65534;
    if (!parse_id(std::getenv("SUDO_UID"), target_uid) ||
        !parse_id(std::getenv("SUDO_GID"), target_gid)) return false;
    if (target_uid == 0 || target_gid == 0) {
        target_uid = 65534;
        target_gid = 65534;
    }

    // KEEP_CAPS temporarily retains the permitted set across the UID change.
    const bool keep_raw = retain_net_raw && has_cap_net_raw() &&
        prctl(PR_SET_KEEPCAPS, 1L, 0L, 0L, 0L) == 0;
    if (setgroups(0, nullptr) != 0) return false;
    if (setresgid(target_gid, target_gid, target_gid) != 0) return false;
    if (setresuid(target_uid, target_uid, target_uid) != 0) return false;
    if (keep_raw && prctl(PR_SET_KEEPCAPS, 0L, 0L, 0L, 0L) != 0) return false;

    // No capabilities should be inherited by subprocesses. Clearing the
    // inheritable set also removes any ambient bits from the ambient set.
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct data[2] = {};
    if (keep_raw) {
        data[net_raw_cap_index].effective = net_raw_cap_mask;
        data[net_raw_cap_index].permitted = net_raw_cap_mask;
    }
    if (capset(&header, data) != 0) return false;

    return true;
}

class SecureBuffer {
public:
    explicit SecureBuffer(size_t cap) : buf_(cap, '\0'), used_(0) {}

    char*  data()     { return buf_.data(); }
    size_t capacity() { return buf_.size(); }
    size_t used()     { return used_; }

    bool append(const char* src, size_t n) {
        if (used_ + n > buf_.size()) n = buf_.size() - used_;
        if (n == 0) return false;
        std::memcpy(buf_.data() + used_, src, n);
        used_ += n;
        return true;
    }

    std::string str() const {
        return InputGuard::sanitize_output(std::string(buf_.data(), used_));
    }

    void clear() { std::fill(buf_.begin(), buf_.end(), '\0'); used_ = 0; }
    ~SecureBuffer() { clear(); }

private:
    std::vector<char> buf_;
    size_t            used_;
};

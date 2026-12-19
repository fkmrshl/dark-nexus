#include "../include/port_enrich.hpp"
#include "../include/port_presets.hpp"
#include "../include/port_probe.hpp"
#include "../include/security.hpp"
#include "../include/user_agents.hpp"
#include <atomic>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <string_view>
#include <type_traits>
#include <utility>

#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <openssl/bio.h>
#endif

namespace {

std::string lower_copy(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string resolve_http_host_value(const std::string& ip,
                                    const std::string& preferred_host,
                                    int port,
                                    bool is_tls) {
    if (!preferred_host.empty()) {
        std::string formatted = port_format_http_host(preferred_host, port, is_tls);
        if (!formatted.empty()) return formatted;
    }
    std::string fallback = port_format_http_host(ip, port, is_tls);
    if (!fallback.empty()) return fallback;
    std::string local = port_format_http_host("localhost", port, is_tls);
    return local.empty() ? std::string("localhost") : local;
}

std::string build_http_get_request(const std::string& path,
                                   const std::string& host_header,
                                   int port,
                                   bool is_tls) {
    std::string formatted = port_format_http_host(host_header, port, is_tls);
    if (formatted.empty()) {
        formatted = port_format_http_host("localhost", port, is_tls);
        if (formatted.empty()) formatted = "localhost";
    }
    return "GET " + path + " HTTP/1.1\r\n"
           "Host: " + formatted + "\r\n"
           "User-Agent: " + random_ua() + "\r\n"
           "Accept: */*\r\n"
           "Connection: close\r\n\r\n";
}

bool is_generic_loopback_ptr_name(const std::string& sni) {
    if (sni == "localhost" || sni == "localhost.localdomain" ||
        sni == "ip6-localhost" || sni == "ip6-loopback") {
        return true;
    }
    constexpr const char* kSuffix = ".localhost";
    constexpr size_t kSuffixLen = 10U;
    return sni.size() > kSuffixLen &&
           sni.compare(sni.size() - kSuffixLen, kSuffixLen, kSuffix) == 0;
}

void print_detail_prefix(const std::string& label) {
    std::cout << BLOOD_RED << "    | " << std::left << std::setw(9) << label << WHITE;
}

bool is_redirect_status(int code) {
    return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
}

bool is_unsafe_redirect_byte(unsigned char ch) {
    return ch <= 0x20U || ch == 0x7fU || ch == '\\';
}

bool is_unambiguous_redirect_path(std::string_view path) {
    // A next request must have a path that cannot be read as a new authority.
    return !path.empty() && path.front() == '/' && path.compare(0U, 2U, "//") != 0 &&
           path.find('#') == std::string_view::npos &&
           std::none_of(path.begin(), path.end(), is_unsafe_redirect_byte);
}

constexpr size_t kMaxHttpTitleBodyBytes = 16384U;
constexpr size_t kMaxRedirectLocationBytes = 4096U;

int remaining_ms_until(std::chrono::steady_clock::time_point deadline) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return 0;
    const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    if (rem <= 0) return 0;
    return static_cast<int>(std::min<long long>(rem, std::numeric_limits<int>::max()));
}

bool tcp_connect_until(const std::string& ip,
                       int port,
                       std::chrono::steady_clock::time_point deadline,
                       int fd) {
    const int budget = remaining_ms_until(deadline);
    if (budget <= 0) return false;
    return port_tcp_connect_to(ip, port, budget, fd);
}

bool tcp_send_all_until(int fd,
                        const void* data,
                        size_t len,
                        std::chrono::steady_clock::time_point deadline) {
    const auto* ptr = static_cast<const uint8_t*>(data);
    size_t sent = 0U;
    while (sent < len && !port_is_cancelled()) {
        const ssize_t n = send(fd, ptr + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            short revents = 0;
            if (port_poll_until(fd, POLLOUT, deadline, &revents) != PortWaitStatus::Ready ||
                (revents & (POLLERR | POLLNVAL | POLLHUP)) != 0 ||
                (revents & POLLOUT) == 0) {
                return false;
            }
            continue;
        }
        return false;
    }
    return sent == len;
}

template <typename WaitFn, typename RecvFn, typename StopPred>
bool recv_until_impl(std::string& out,
                     size_t max_bytes,
                     WaitFn&& wait_ready,
                     RecvFn&& recv_once,
                     StopPred&& stop_pred,
                     bool* clean_eof = nullptr) {
    auto is_complete = [&](const std::string& data, bool eof) -> bool {
        if constexpr (std::is_invocable_v<StopPred&, const std::string&, bool>) {
            return stop_pred(data, eof);
        } else {
            (void)eof;
            return stop_pred(data);
        }
    };

    bool saw_clean_eof = false;
    if (clean_eof) *clean_eof = false;
    char chunk[4096];
    bool hit_eof_or_err = false;
    while (out.size() < max_bytes && !port_is_cancelled()) {
        short revents = 0;
        if (wait_ready(revents) != PortWaitStatus::Ready ||
            (revents & POLLNVAL) != 0) {
            break;
        }
        if ((revents & (POLLIN | POLLHUP | POLLERR)) == 0) continue;

        while (out.size() < max_bytes && !port_is_cancelled()) {
            const size_t want = std::min<size_t>(sizeof(chunk), max_bytes - out.size());
            int err_no = 0;
            ssize_t n = 0;
            do {
                err_no = 0;
                n = recv_once(chunk, want, err_no);
            } while (n < 0 && err_no == EINTR);

            if (n > 0) {
                out.append(chunk, static_cast<size_t>(n));
                if (is_complete(out, false)) return true;
                continue;
            }
            if (n == 0) {
                saw_clean_eof = true;
                if (clean_eof) *clean_eof = true;
                hit_eof_or_err = true;
                break;
            }
            if (err_no == EAGAIN || err_no == EWOULDBLOCK) {
                if ((revents & (POLLHUP | POLLERR)) != 0) hit_eof_or_err = true;
                break;
            }
            hit_eof_or_err = true;
            break;
        }
        if (hit_eof_or_err) break;
    }
    if (port_is_cancelled() && !is_complete(out, saw_clean_eof)) {
        return false;
    }
    return !out.empty();
}

template <typename StopPred>
bool tcp_recv_until(int fd,
                    std::string& out,
                    size_t max_bytes,
                    std::chrono::steady_clock::time_point deadline,
                    StopPred&& stop_pred,
                    bool* clean_eof = nullptr) {
    return recv_until_impl(
        out,
        max_bytes,
        [&](short& revents) { return port_poll_until(fd, POLLIN, deadline, &revents); },
        [fd](char* buf, size_t want, int& err_out) -> ssize_t {
            const ssize_t n = recv(fd, buf, want, 0);
            if (n < 0) err_out = errno;
            return n;
        },
        std::forward<StopPred>(stop_pred),
        clean_eof);
}

std::string_view trim_ows_view(std::string_view sv) {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) sv.remove_prefix(1U);
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) sv.remove_suffix(1U);
    return sv;
}

bool valid_http_field_value(std::string_view value) {
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return ch == '\t' || (ch >= 0x20U && ch != 0x7fU);
    });
}

int parse_http_status_code(std::string_view line) {
    if (line.size() < 12U || line.substr(0U, 7U) != "HTTP/1." ||
        line[7] < '0' || line[7] > '9' || line[8] != ' ') {
        return 0;
    }
    const auto code = line.substr(9U, 3U);
    if (code[0] < '1' || code[0] > '5' || code[1] < '0' || code[1] > '9' ||
        code[2] < '0' || code[2] > '9') {
        return 0;
    }
    if (line.size() > 12U && (line[12] != ' ' || !valid_http_field_value(line.substr(13U)))) {
        return 0;
    }
    return (code[0] - '0') * 100 + (code[1] - '0') * 10 + (code[2] - '0');
}

bool is_ascii_ws(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool find_closing_title_tag(std::string_view body_lower, size_t from_pos, size_t& close_pos_out) {
    size_t search = from_pos;
    while (search < body_lower.size()) {
        const size_t pos = body_lower.find("</title", search);
        if (pos == std::string_view::npos) return false;
        const size_t after = pos + 7U;
        if (after < body_lower.size() && (body_lower[after] == '>' || is_ascii_ws(body_lower[after]))) {
            const size_t gt = body_lower.find('>', after);
            if (gt != std::string_view::npos) {
                close_pos_out = pos;
                return true;
            }
            return false;
        }
        search = pos + 7U;
    }
    return false;
}

bool find_html_title_span(std::string_view body_lower,
                          size_t& content_start_out,
                          size_t& content_end_out) {
    size_t search = 0U;
    while (search < body_lower.size()) {
        const size_t pos = body_lower.find("<title", search);
        if (pos == std::string_view::npos) return false;
        const size_t after = pos + 6U;
        if (after >= body_lower.size()) return false;
        if (body_lower[after] != '>' && !is_ascii_ws(body_lower[after])) {
            search = after;
            continue;
        }
        const size_t open_gt = body_lower.find('>', after);
        if (open_gt == std::string_view::npos) return false;
        size_t close_pos = 0U;
        if (!find_closing_title_tag(body_lower, open_gt + 1U, close_pos)) return false;
        content_start_out = open_gt + 1U;
        content_end_out = close_pos;
        return true;
    }
    return false;
}

std::string extract_html_title(std::string_view body) {
    if (body.empty()) return {};
    const size_t cap = std::min<size_t>(body.size(), 65536U);
    const std::string_view bounded = body.substr(0U, cap);
    const std::string lower = lower_copy(std::string(bounded));

    size_t content_start = 0U;
    size_t content_end = 0U;
    if (!find_html_title_span(lower, content_start, content_end)) return {};

    std::string collapsed;
    collapsed.reserve(std::min<size_t>(content_end - content_start, 96U));
    bool in_ws = true;
    for (size_t i = content_start; i < content_end; ++i) {
        const char ch = bounded[i];
        if (is_ascii_ws(ch)) {
            if (!in_ws) {
                collapsed.push_back(' ');
                in_ws = true;
            }
        } else {
            collapsed.push_back(ch);
            in_ws = false;
        }
    }
    while (!collapsed.empty() && collapsed.back() == ' ') collapsed.pop_back();
    std::string clean = InputGuard::sanitize_output(collapsed, 84U);
    if (clean.size() > 80U) {
        clean = clean.substr(0U, InputGuard::utf8_prefix_len(clean, 80U)) + "...";
    }
    return clean;
}

bool parse_content_length_value(std::string_view val, size_t& out_len) {
    val = trim_ows_view(val);
    if (val.empty()) return false;
    size_t parsed = 0U;
    const auto res = std::from_chars(val.data(), val.data() + val.size(), parsed);
    if (res.ec != std::errc{} || res.ptr != val.data() + val.size()) return false;
    out_len = parsed;
    return true;
}

constexpr size_t kMaxHttpResponseBytes = 65536U;

enum class HttpHeadState { Incomplete, Invalid, Complete };

struct HttpResponseHead {
    HttpHeadState state = HttpHeadState::Incomplete;
    int status_code = 0;
    size_t body_start = 0U;
    bool had_informational = false;
    bool has_content_length = false;
    size_t content_length = 0U;
    bool transfer_encoded = false;
    bool content_encoded = false;
    bool non_html_content_type = false;
    bool hsts = false;
    bool csp = false;
    bool x_frame = false;
    std::optional<std::string_view> server;
    std::optional<std::string_view> powered_by;
    std::string_view location;
};

bool valid_http_field_name(std::string_view name) {
    return !name.empty() && std::all_of(name.begin(), name.end(), [](char ch) {
        constexpr std::string_view punctuation = "!#$%&'*+-.^`_|~";
        return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
               (ch >= '0' && ch <= '9') || punctuation.find(ch) != std::string_view::npos;
    });
}

HttpResponseHead invalid_http_head() {
    HttpResponseHead head;
    head.state = HttpHeadState::Invalid;
    return head;
}

void observe_http_field(std::optional<std::string_view>& observed, std::string_view value) {
    if (!observed) observed = value;
    else if (*observed != value) observed = std::string_view{};
}

HttpResponseHead parse_http_head(std::string_view raw) {
    raw = raw.substr(0U, kMaxHttpResponseBytes);
    bool had_informational = false;
    size_t offset = 0U;
    while (offset < raw.size()) {
        const size_t status_end = raw.find('\n', offset);
        if (status_end == std::string_view::npos) return {};

        const bool crlf = status_end > offset && raw[status_end - 1U] == '\r';
        HttpResponseHead head;
        head.status_code = parse_http_status_code(raw.substr(offset, status_end - offset - crlf));
        if (head.status_code == 0) return invalid_http_head();
        offset = status_end + 1U;

        bool seen_location = false;
        while (true) {
            const size_t end = raw.find('\n', offset);
            if (end == std::string_view::npos) return {};
            const bool line_crlf = end > offset && raw[end - 1U] == '\r';
            if (line_crlf != crlf) return invalid_http_head();
            const auto line = raw.substr(offset, end - offset - line_crlf);
            offset = end + 1U;
            if (line.empty()) break;

            const size_t colon = line.find(':');
            if (colon == std::string_view::npos || !valid_http_field_name(line.substr(0U, colon))) {
                return invalid_http_head();
            }
            const auto value = trim_ows_view(line.substr(colon + 1U));
            if (!valid_http_field_value(value)) return invalid_http_head();
            const auto name = lower_copy(std::string(line.substr(0U, colon)));

            if (name == "content-length") {
                size_t length = 0U;
                if (!parse_content_length_value(value, length) ||
                    (head.has_content_length && length != head.content_length)) {
                    return invalid_http_head();
                }
                head.content_length = length;
                head.has_content_length = true;
            } else if (name == "transfer-encoding") {
                if (value.empty()) return invalid_http_head();
                head.transfer_encoded = true;
            } else if (name == "content-encoding") {
                if (value.empty()) return invalid_http_head();
                head.content_encoded |= lower_copy(std::string(value)) != "identity";
            } else if (name == "content-type" && !value.empty()) {
                const auto type = lower_copy(std::string(trim_ows_view(value.substr(0U, value.find(';')))));
                const bool xml_suffix = type.size() > 4U &&
                                        type.compare(type.size() - 4U, 4U, "+xml") == 0 &&
                                        type.find('/') != std::string::npos;
                head.non_html_content_type |= type != "text/html" && type != "text/xml" &&
                                              type != "application/xml" && !xml_suffix;
            } else if (name == "server") {
                observe_http_field(head.server, value);
            } else if (name == "x-powered-by") {
                observe_http_field(head.powered_by, value);
            } else if (name == "strict-transport-security") {
                head.hsts |= !value.empty();
            } else if (name == "content-security-policy") {
                head.csp |= !value.empty();
            } else if (name == "x-frame-options") {
                head.x_frame |= !value.empty();
            } else if (name == "location") {
                head.location = seen_location ? std::string_view{} : value;
                seen_location = true;
            }
        }

        if (head.transfer_encoded && head.has_content_length) return invalid_http_head();
        const bool informational = head.status_code < 200;
        if ((informational || head.status_code == 204) &&
            (head.has_content_length || head.transfer_encoded)) {
            return invalid_http_head();
        }
        if (informational && head.status_code != 101) {
            had_informational = true;
            continue;
        }
        head.state = HttpHeadState::Complete;
        head.body_start = offset;
        head.had_informational = had_informational;
        return head;
    }
    return {};
}

bool http_has_no_body(int status_code) {
    return status_code == 101 || status_code == 204 || status_code == 205 || status_code == 304;
}

std::string_view http_body_prefix(std::string_view raw, const HttpResponseHead& head) {
    if (http_has_no_body(head.status_code) || head.transfer_encoded || head.content_encoded) {
        return {};
    }
    const auto body = raw.substr(0U, kMaxHttpResponseBytes).substr(head.body_start);
    return head.has_content_length ? body.substr(0U, head.content_length) : body;
}

bool http_response_read_complete(const std::string& raw, size_t max_bytes) {
    if (raw.size() >= max_bytes) return true;
    const auto head = parse_http_head(raw);
    if (head.state != HttpHeadState::Complete) return head.state == HttpHeadState::Invalid;
    if (http_has_no_body(head.status_code) || is_redirect_status(head.status_code) ||
        head.transfer_encoded || head.content_encoded || head.non_html_content_type) {
        return true;
    }

    const auto body = http_body_prefix(raw, head);
    if (body.size() >= kMaxHttpTitleBodyBytes ||
        (head.has_content_length && body.size() == head.content_length)) {
        return true;
    }

    const auto body_lower = lower_copy(std::string(body));
    size_t content_start = 0U;
    size_t content_end = 0U;
    return find_html_title_span(body_lower, content_start, content_end);
}

bool http_path_response_complete(const std::string& raw, size_t max_bytes, bool clean_eof = false) {
    if (raw.size() >= max_bytes) return true;
    const auto head = parse_http_head(raw);
    if (head.state != HttpHeadState::Complete) return head.state == HttpHeadState::Invalid;
    if (head.had_informational || head.status_code != 200 ||
        head.transfer_encoded || head.content_encoded) {
        return true;
    }
    if (head.has_content_length) {
        const size_t body_size = raw.size() - head.body_start;
        return body_size >= head.content_length;
    }
    return clean_eof;
}

void publish_http_response(std::string_view raw, const HttpResponseHead& head, HttpInfo& info) {
    if (head.state != HttpHeadState::Complete) return;
    HttpInfo parsed;
    parsed.status_code = head.status_code;
    parsed.server = InputGuard::sanitize_output(std::string(head.server.value_or(std::string_view{})));
    parsed.powered_by = InputGuard::sanitize_output(std::string(head.powered_by.value_or(std::string_view{})));
    parsed.hsts = head.hsts;
    parsed.csp = head.csp;
    parsed.x_frame = head.x_frame;
    if (!head.non_html_content_type) parsed.title = extract_html_title(http_body_prefix(raw, head));

    if (!head.location.empty() && head.location.size() <= kMaxRedirectLocationBytes &&
        std::none_of(head.location.begin(), head.location.end(), is_unsafe_redirect_byte)) {
        const std::string location(head.location);
        // A display filter must never rewrite the target of an outgoing request.
        if (InputGuard::sanitize_output(location) == location) parsed.redirect_location = location;
    }

    parsed.interesting_paths = std::move(info.interesting_paths);
    info = std::move(parsed);
}

bool http_body_looks_like_git_head(std::string_view body) {
    while (!body.empty() && is_ascii_ws(body.front())) body.remove_prefix(1U);
    if (body.empty()) return false;
    if (body.size() >= 10U && body.substr(0U, 10U) == "ref: refs/") return true;
    if (body.size() >= 40U) {
        bool all_hex = true;
        for (size_t i = 0U; i < 40U; ++i) {
            if (!std::isxdigit(static_cast<unsigned char>(body[i]))) {
                all_hex = false;
                break;
            }
        }
        if (all_hex && (body.size() == 40U || is_ascii_ws(body[40U]))) return true;
    }
    return false;
}

bool http_body_looks_like_dotenv(std::string_view body) {
    std::string_view trimmed = body;
    while (!trimmed.empty() && is_ascii_ws(trimmed.front())) trimmed.remove_prefix(1U);
    if (trimmed.empty()) return false;
    if (trimmed.front() == '<' || trimmed.front() == '{' || trimmed.front() == '[') return false;

    size_t pos = 0U;
    while (pos < body.size()) {
        const size_t nl = body.find('\n', pos);
        std::string_view line = (nl == std::string_view::npos)
                                    ? body.substr(pos)
                                    : body.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? body.size() : nl + 1U;
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1U);
        line = trim_ows_view(line);
        if (line.empty() || line.front() == '#') continue;

        if (line.size() > 7U && line.substr(0U, 6U) == "export" &&
            (line[6U] == ' ' || line[6U] == '\t')) {
            line = trim_ows_view(line.substr(6U));
        }

        const size_t eq = line.find('=');
        if (eq == std::string_view::npos || eq == 0U || eq > 128U) continue;
        const unsigned char first = static_cast<unsigned char>(line[0U]);
        if (!(std::isalpha(first) || first == '_')) continue;
        bool valid_key = true;
        for (size_t i = 1U; i < eq; ++i) {
            const unsigned char ch = static_cast<unsigned char>(line[i]);
            if (!(std::isalnum(ch) || ch == '_')) {
                valid_key = false;
                break;
            }
        }
        if (valid_key) return true;
    }
    return false;
}

template <typename WaitFn, typename RecvFn>
HttpResponseHead collect_http_main_observation(WaitFn&& wait_ready,
                                               RecvFn&& recv_once,
                                               HttpInfo& info) {
    std::string res;
    (void)recv_until_impl(
        res,
        kMaxHttpResponseBytes,
        std::forward<WaitFn>(wait_ready),
        std::forward<RecvFn>(recv_once),
        [](const std::string& response) {
            return http_response_read_complete(response, kMaxHttpResponseBytes);
        });
    const auto head = parse_http_head(res);
    publish_http_response(res, head, info);
    return head;
}

template <typename WaitFn, typename RecvFn>
bool collect_http_path_observation(const std::string& path,
                                   WaitFn&& wait_ready,
                                   RecvFn&& recv_once,
                                   HttpInfo& info) {
    std::string pres;
    bool clean_eof = false;
    if (!recv_until_impl(
            pres,
            4096U,
            std::forward<WaitFn>(wait_ready),
            std::forward<RecvFn>(recv_once),
            [](const std::string& s, bool eof) {
                return http_path_response_complete(s, 4096U, eof);
            },
            &clean_eof)) {
        return false;
    }

    const auto path_head = parse_http_head(pres);
    if (path_head.state != HttpHeadState::Complete || path_head.had_informational ||
        path_head.status_code != 200) {
        return false;
    }

    auto body = http_body_prefix(pres, path_head);
    const bool body_complete = path_head.has_content_length
                                   ? body.size() == path_head.content_length
                                   : clean_eof;
    if (!body_complete) body = {};

    std::string entry = InputGuard::sanitize_output(path);
    if (path == "/.git/HEAD" && http_body_looks_like_git_head(body)) {
        entry += " (git repo exposed)";
    } else if (path == "/.env" && http_body_looks_like_dotenv(body)) {
        entry += " (env file exposed)";
    }
    info.interesting_paths.push_back(std::move(entry));
    return true;
}

bool parse_strict_port(const std::string& s, int& port_out) {
    if (s.empty() || s.size() > 5U) return false;
    int value = 0;
    for (char ch : s) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c < '0' || c > '9') return false;
        value = value * 10 + static_cast<int>(c - '0');
    }
    if (value < 1 || value > 65535) return false;
    port_out = value;
    return true;
}

std::string unwrap_ipv6_brackets(const std::string& host) {
    if (host.size() >= 2U && host.front() == '[' && host.back() == ']') {
        return host.substr(1U, host.size() - 2U);
    }
    return host;
}

bool same_tls_redirect_host(const std::string& candidate_raw, const std::string& base_raw) {
    std::string cand = unwrap_ipv6_brackets(candidate_raw);
    std::string base = unwrap_ipv6_brackets(base_raw);
    if (cand.empty() || base.empty()) return false;

    in6_addr cand6{};
    in6_addr base6{};
    const bool cand_is_v6 = (inet_pton(AF_INET6, cand.c_str(), &cand6) == 1);
    const bool base_is_v6 = (inet_pton(AF_INET6, base.c_str(), &base6) == 1);
    if (cand_is_v6 || base_is_v6) {
        return cand_is_v6 && base_is_v6 && std::memcmp(&cand6, &base6, sizeof(in6_addr)) == 0;
    }

    in_addr cand4{};
    in_addr base4{};
    const bool cand_is_v4 = (inet_pton(AF_INET, cand.c_str(), &cand4) == 1);
    const bool base_is_v4 = (inet_pton(AF_INET, base.c_str(), &base4) == 1);
    if (cand_is_v4 || base_is_v4) {
        return cand_is_v4 && base_is_v4 && cand4.s_addr == base4.s_addr;
    }

    if (cand.size() > 1U && cand.back() == '.') cand.pop_back();
    if (base.size() > 1U && base.back() == '.') base.pop_back();
    return lower_copy(cand) == lower_copy(base);
}

bool parse_https_authority_and_path(const std::string& rest,
                                    std::string& host_out,
                                    int& port_out,
                                    std::string& path_out) {
    const size_t auth_end = rest.find_first_of("/?");
    const std::string authority = (auth_end == std::string::npos) ? rest : rest.substr(0U, auth_end);
    if (authority.empty() || authority.find('@') != std::string::npos) return false;

    if (auth_end == std::string::npos) {
        path_out = "/";
    } else if (rest[auth_end] == '?') {
        path_out = "/" + rest.substr(auth_end);
    } else {
        path_out = rest.substr(auth_end);
    }
    if (!is_unambiguous_redirect_path(path_out)) return false;

    if (authority.front() == '[') {
        const size_t close_b = authority.find(']');
        if (close_b == std::string::npos || close_b <= 1U) return false;
        const std::string v6_host = authority.substr(1U, close_b - 1U);
        in6_addr tmp6{};
        if (inet_pton(AF_INET6, v6_host.c_str(), &tmp6) != 1) return false;

        if (close_b + 1U == authority.size()) {
            port_out = 443;
        } else if (authority[close_b + 1U] == ':') {
            if (!parse_strict_port(authority.substr(close_b + 2U), port_out)) return false;
        } else {
            return false;
        }
        host_out = v6_host;
        return true;
    }

    if (authority.find(']') != std::string::npos) return false;

    const size_t first_colon = authority.find(':');
    if (first_colon == std::string::npos) {
        host_out = authority;
        port_out = 443;
        return !host_out.empty();
    }
    if (authority.find(':', first_colon + 1U) != std::string::npos) {
        return false;
    }
    host_out = authority.substr(0U, first_colon);
    if (host_out.empty()) return false;
    return parse_strict_port(authority.substr(first_colon + 1U), port_out);
}

#ifdef HAVE_OPENSSL
struct SSL_CTX_Deleter {
    void operator()(SSL_CTX* ctx) const noexcept {
        if (ctx) SSL_CTX_free(ctx);
    }
};

struct SSL_Deleter {
    void operator()(SSL* ssl) const noexcept {
        if (ssl) SSL_free(ssl);
    }
};

struct X509_Deleter {
    void operator()(X509* cert) const noexcept {
        if (cert) X509_free(cert);
    }
};

struct GENERAL_NAMES_Deleter {
    void operator()(STACK_OF(GENERAL_NAME)* names) const noexcept {
        if (names) sk_GENERAL_NAME_pop_free(names, GENERAL_NAME_free);
    }
};

struct OpenSslBytesDeleter {
    void operator()(unsigned char* ptr) const noexcept {
        if (ptr) OPENSSL_free(ptr);
    }
};

using SSL_CTX_ptr = std::unique_ptr<SSL_CTX, SSL_CTX_Deleter>;
using SSL_ptr = std::unique_ptr<SSL, SSL_Deleter>;
using X509_ptr = std::unique_ptr<X509, X509_Deleter>;
using GENERAL_NAMES_ptr = std::unique_ptr<STACK_OF(GENERAL_NAME), GENERAL_NAMES_Deleter>;
using OpenSslBytes_ptr = std::unique_ptr<unsigned char, OpenSslBytesDeleter>;

constexpr size_t kMaxTlsSans = 128U;
constexpr int kMaxGeneralNamesInspect = 1024;
constexpr size_t kMaxX509FieldLen = 255U;
constexpr size_t kMaxX509TimeLen = 128U;
constexpr size_t kMaxX509RawConvertBytes = 1024U;

size_t asn1_string_length_safe(const ASN1_STRING* value) {
    if (!value) return 0U;
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    return ASN1_STRING_get_length(value);
#else
    const int len = ASN1_STRING_length(value);
    return len > 0 ? static_cast<size_t>(len) : 0U;
#endif
}

size_t utf8_valid_non_c1_len(const unsigned char* data, size_t remaining) {
    if (!data || remaining == 0U) return 0U;
    const unsigned char c0 = data[0];
    if (c0 >= 0xC2U && c0 <= 0xDFU) {
        if (remaining < 2U) return 0U;
        const unsigned char c1 = data[1];
        if ((c1 & 0xC0U) != 0x80U) return 0U;
        if (c0 == 0xC2U && c1 <= 0x9FU) return 0U; // Exclude C1 controls U+0080..U+009F.
        return 2U;
    }
    if (c0 >= 0xE0U && c0 <= 0xEFU) {
        if (remaining < 3U) return 0U;
        const unsigned char c1 = data[1];
        const unsigned char c2 = data[2];
        if ((c1 & 0xC0U) != 0x80U || (c2 & 0xC0U) != 0x80U) return 0U;
        if (c0 == 0xE0U && c1 < 0xA0U) return 0U; // Overlong.
        if (c0 == 0xEDU && c1 >= 0xA0U) return 0U; // UTF-16 surrogates U+D800..U+DFFF.
        return 3U;
    }
    if (c0 >= 0xF0U && c0 <= 0xF4U) {
        if (remaining < 4U) return 0U;
        const unsigned char c1 = data[1];
        const unsigned char c2 = data[2];
        const unsigned char c3 = data[3];
        if ((c1 & 0xC0U) != 0x80U || (c2 & 0xC0U) != 0x80U || (c3 & 0xC0U) != 0x80U) return 0U;
        if (c0 == 0xF0U && c1 < 0x90U) return 0U; // Overlong.
        if (c0 == 0xF4U && c1 >= 0x90U) return 0U; // Above U+10FFFF.
        return 4U;
    }
    return 0U;
}

std::string format_x509_bytes(const unsigned char* data,
                              size_t len,
                              size_t max_out_len,
                              bool allow_utf8) {
    if (!data || len == 0U || max_out_len == 0U) return {};
    static constexpr char kHex[] = "0123456789abcdef";
    const size_t scan_limit = (len > max_out_len && max_out_len <= std::numeric_limits<size_t>::max() - 4U)
                                  ? std::min<size_t>(len, max_out_len + 4U)
                                  : std::min<size_t>(len, max_out_len);
    std::string out;
    out.reserve(std::min<size_t>(scan_limit, max_out_len));
    size_t i = 0U;
    while (i < scan_limit && out.size() < max_out_len) {
        const unsigned char c = data[i];
        if (c == 0x00U) {
            if (out.size() + 2U > max_out_len) break;
            out.append("\\0", 2U);
            ++i;
            continue;
        }
        if (c >= 0x20U && c < 0x7fU) {
            out.push_back(static_cast<char>(c));
            ++i;
            continue;
        }
        if (allow_utf8 && c >= 0x80U) {
            const size_t seq_len = utf8_valid_non_c1_len(data + i, scan_limit - i);
            if (seq_len > 0U) {
                if (out.size() + seq_len > max_out_len) break;
                out.append(reinterpret_cast<const char*>(data + i), seq_len);
                i += seq_len;
                continue;
            }
        }
        if (out.size() + 4U > max_out_len) break;
        out.push_back('\\');
        out.push_back('x');
        out.push_back(kHex[c >> 4U]);
        out.push_back(kHex[c & 0x0fU]);
        ++i;
    }
    return out;
}

std::string extract_x509_common_name(const X509_NAME* name) {
    if (!name) return {};
    const int index = X509_NAME_get_index_by_NID(name, NID_commonName, -1);
    if (index < 0) return {};
    const X509_NAME_ENTRY* entry = X509_NAME_get_entry(name, index);
    const ASN1_STRING* value = entry ? X509_NAME_ENTRY_get_data(entry) : nullptr;
    if (!value) return {};
    const unsigned char* raw_data = ASN1_STRING_get0_data(value);
    const size_t raw_len = asn1_string_length_safe(value);
    if (!raw_data || raw_len == 0U) return {};

    if (raw_len <= kMaxX509RawConvertBytes) {
        unsigned char* utf8_raw = nullptr;
        ERR_set_mark();
        const int utf8_len = ASN1_STRING_to_UTF8(&utf8_raw, value);
        ERR_pop_to_mark();
        OpenSslBytes_ptr utf8_guard(utf8_raw);
        if (utf8_len > 0 && utf8_guard) {
            return format_x509_bytes(utf8_guard.get(),
                                     static_cast<size_t>(utf8_len),
                                     kMaxX509FieldLen,
                                     true);
        }
        if (utf8_len == 0) {
            return {};
        }
    }

    return format_x509_bytes(raw_data, raw_len, kMaxX509FieldLen, true);
}

std::string openssl_err_stack() {
    std::string msg;
    unsigned long err = 0;
    size_t count = 0U;
    while ((err = ERR_get_error()) != 0 && count < 8U) {
        char buf[256];
        ERR_error_string_n(err, buf, sizeof(buf));
        if (!msg.empty()) msg += "; ";
        msg += buf;
        ++count;
    }
    ERR_clear_error();
    return msg;
}

const char* ssl_error_label(int ssl_err) {
    switch (ssl_err) {
        case SSL_ERROR_NONE: return "NONE";
        case SSL_ERROR_SSL: return "SSL";
        case SSL_ERROR_WANT_READ: return "WANT_READ";
        case SSL_ERROR_WANT_WRITE: return "WANT_WRITE";
        case SSL_ERROR_WANT_X509_LOOKUP: return "WANT_X509_LOOKUP";
        case SSL_ERROR_SYSCALL: return "SYSCALL";
        case SSL_ERROR_ZERO_RETURN: return "ZERO_RETURN";
        case SSL_ERROR_WANT_CONNECT: return "WANT_CONNECT";
        case SSL_ERROR_WANT_ACCEPT: return "WANT_ACCEPT";
        default: return "UNKNOWN";
    }
}

void log_tls_handshake_fail(const std::string& log_ctx,
                            const char* stage,
                            SSL* ssl,
                            int ssl_ret,
                            int ssl_err,
                            int saved_errno) {
    const std::string stack = openssl_err_stack();
    std::string msg = log_ctx;
    if (stage && *stage != '\0') {
        msg += ' ';
        msg += stage;
    }
    msg += " ssl_err=";
    msg += ssl_error_label(ssl_err);
    msg += "(" + std::to_string(ssl_err) + ")";
    if (ssl_ret != 1) {
        msg += " ret=" + std::to_string(ssl_ret);
    }
    if (ssl && ssl_err == SSL_ERROR_SYSCALL && saved_errno != 0) {
        msg += " errno=" + std::to_string(saved_errno) +
               "(" + port_errno_message(saved_errno) + ")";
    }
    if (!stack.empty()) {
        msg += " openssl=[" + stack + "]";
    }
    LOG_WARN("port_scan_tls", msg);
}

void safe_ssl_shutdown(SSL* ssl) {
    if (!ssl || port_is_cancelled()) return;
    ERR_clear_error();
    (void)SSL_shutdown(ssl);
    ERR_clear_error();
}

bool ssl_connect_until(SSL* ssl,
                       int fd,
                       std::chrono::steady_clock::time_point deadline,
                       const std::string& log_ctx) {
    int last_ret = -1;
    int last_err = SSL_ERROR_NONE;
    int last_errno = 0;

    while (!port_is_cancelled()) {
        if (remaining_ms_until(deadline) <= 0) {
            log_tls_handshake_fail(log_ctx, "deadline", ssl, last_ret, last_err, last_errno);
            return false;
        }

        ERR_clear_error();
        errno = 0;
        const int ret = SSL_connect(ssl);
        const int call_errno = errno;
        last_ret = ret;
        if (ret == 1) return true;

        const int err = SSL_get_error(ssl, ret);
        last_err = err;
        last_errno = call_errno;
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            const short events = (err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
            errno = 0;
            if (port_poll_until(fd, events, deadline) != PortWaitStatus::Ready) {
                const int poll_errno = errno;
                log_tls_handshake_fail(log_ctx, "poll", ssl, ret, err, poll_errno);
                return false;
            }
            continue;
        }
        log_tls_handshake_fail(log_ctx, "handshake", ssl, ret, err, call_errno);
        return false;
    }
    log_tls_handshake_fail(log_ctx, "cancelled", ssl, last_ret, last_err, last_errno);
    return false;
}

bool is_cert_self_signed(X509* cert) {
    if (!cert) return false;
    const X509_NAME* subj = X509_get_subject_name(cert);
    const X509_NAME* iss = X509_get_issuer_name(cert);
    if (!subj || !iss || X509_NAME_cmp(subj, iss) != 0) {
        return false;
    }
    const int issued_rc = X509_check_issued(cert, cert);
    if (issued_rc != X509_V_OK && issued_rc != X509_V_ERR_KEYUSAGE_NO_CERTSIGN) {
        return false;
    }
    ERR_set_mark();
    EVP_PKEY* pubkey = X509_get0_pubkey(cert);
    const int verified = pubkey ? X509_verify(cert, pubkey) : 0;
    ERR_pop_to_mark();
    return verified == 1;
}

void populate_tls_from_ssl(SSL* ssl, TLSInfo& tls) {
    if (!ssl) return;
    const char* ver = SSL_get_version(ssl);
    tls.tls_version = ver ? InputGuard::sanitize_output(ver) : std::string{};
    const SSL_CIPHER* cipher = SSL_get_current_cipher(ssl);
    if (cipher) {
        const char* name = SSL_CIPHER_get_name(cipher);
        if (name) tls.cipher = InputGuard::sanitize_output(name);
    }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    X509_ptr cert(SSL_get1_peer_certificate(ssl));
#else
    X509_ptr cert(SSL_get_peer_certificate(ssl));
#endif
    port_populate_tls_cert_fields(tls, cert.get());
}

bool tls_handshake_on_socket(int fd, SSL_CTX_ptr& ctx, SSL_ptr& ssl, TLSInfo& tls,
                             const std::string& ip, int port,
                             std::chrono::steady_clock::time_point deadline,
                             const std::string& sni_host) {
    (void)ip;
    if (remaining_ms_until(deadline) <= 0 || port_is_cancelled()) return false;

    const std::string normalized_sni = port_normalize_sni_host(sni_host);
    const std::string log_ctx =
        "port=" + std::to_string(port) +
        " sni=" + (normalized_sni.empty() ? std::string("<none>") : normalized_sni);

    ERR_clear_error();
    ctx = SSL_CTX_ptr(SSL_CTX_new(TLS_client_method()));
    if (!ctx) {
        LOG_WARN("port_scan_tls", log_ctx + " SSL_CTX_new failed " + openssl_err_stack());
        return false;
    }
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_NONE, nullptr);
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
    SSL_CTX_set_options(ctx.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
#endif

    ERR_clear_error();
    ssl = SSL_ptr(SSL_new(ctx.get()));
    if (!ssl) {
        LOG_WARN("port_scan_tls", log_ctx + " SSL_new failed " + openssl_err_stack());
        return false;
    }

    SSL_set_fd(ssl.get(), fd);
    if (!normalized_sni.empty()) {
        ERR_clear_error();
        if (SSL_set_tlsext_host_name(ssl.get(), normalized_sni.c_str()) != 1) {
            LOG_WARN("port_scan_tls", log_ctx + " SNI set failed " + openssl_err_stack());
            return false;
        }
    }

    if (!ssl_connect_until(ssl.get(), fd, deadline, log_ctx))
        return false;

    populate_tls_from_ssl(ssl.get(), tls);
    return true;
}

bool ssl_write_all_until(SSL* ssl, int fd, const std::string& data,
                         std::chrono::steady_clock::time_point deadline,
                         const std::string& log_ctx) {
    size_t sent = 0U;
    while (sent < data.size() && !port_is_cancelled()) {
        if (remaining_ms_until(deadline) <= 0) return false;

        const int chunk = static_cast<int>(std::min<size_t>(data.size() - sent, 16384U));
        ERR_clear_error();
        errno = 0;
        const int ret = SSL_write(ssl, data.data() + sent, chunk);
        const int call_errno = errno;
        if (ret > 0) {
            sent += static_cast<size_t>(ret);
            continue;
        }
        const int err = SSL_get_error(ssl, ret);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            const short events = (err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
            if (port_poll_until(fd, events, deadline) != PortWaitStatus::Ready) return false;
            continue;
        }
        log_tls_handshake_fail(log_ctx, "write", ssl, ret, err, call_errno);
        return false;
    }
    return sent == data.size();
}

bool ssl_read_http_response_until(SSL* ssl, int fd, std::string& out,
                                  std::chrono::steady_clock::time_point deadline,
                                  size_t max_bytes) {
    out.clear();
    if (max_bytes == 0U) return false;
    std::vector<char> buf(4096);

    while (out.size() < max_bytes && !port_is_cancelled()) {
        if (remaining_ms_until(deadline) <= 0) break;

        const size_t want = std::min<size_t>(buf.size(), max_bytes - out.size());
        ERR_clear_error();
        errno = 0;
        const int ret = SSL_read(ssl, buf.data(), static_cast<int>(want));
        if (ret > 0) {
            out.append(buf.data(), static_cast<size_t>(ret));
            if (http_response_read_complete(out, max_bytes)) break;
            continue;
        }
        if (ret == 0) {
            ERR_clear_error();
            break;
        }
        const int err = SSL_get_error(ssl, ret);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            const short events = (err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
            if (port_poll_until(fd, events, deadline) != PortWaitStatus::Ready) break;
            continue;
        }
        ERR_clear_error();
        break;
    }
    return !out.empty();
}
#else
void warn_no_openssl_once() {
    static std::atomic<bool> warned{false};
    if (!warned.exchange(true, std::memory_order_relaxed)) {
        LOG_WARN("port_scan_tls",
                 "TLS inspection requested, but dark-nexus was built without OpenSSL (HAVE_OPENSSL)");
    }
}
#endif

}

#ifdef HAVE_OPENSSL
std::string port_asn1_time_to_string(const ASN1_TIME* t) {
    if (!t) return {};
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), &BIO_free);
    if (!bio) return {};
    ERR_set_mark();
    const int printed = ASN1_TIME_print(bio.get(), t);
    ERR_pop_to_mark();
    if (printed != 1) return {};
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio.get(), &mem);
    if (!mem || !mem->data || mem->length == 0U) return {};
    return format_x509_bytes(reinterpret_cast<const unsigned char*>(mem->data),
                             mem->length,
                             kMaxX509TimeLen,
                             false);
}

void port_populate_tls_cert_fields(TLSInfo& tls, X509* cert) {
    tls.cn.clear();
    tls.issuer.clear();
    tls.sans.clear();
    tls.expiry.clear();
    tls.self_signed = false;
    tls.expired = false;
    if (!cert) return;

    tls.cn = extract_x509_common_name(X509_get_subject_name(cert));
    tls.issuer = extract_x509_common_name(X509_get_issuer_name(cert));

    ERR_set_mark();
    GENERAL_NAMES_ptr sans(static_cast<STACK_OF(GENERAL_NAME)*>(
        X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr)));
    ERR_pop_to_mark();
    if (sans) {
        const int num_sans = sk_GENERAL_NAME_num(sans.get());
        const int inspect_limit = num_sans > 0 ? std::min(num_sans, kMaxGeneralNamesInspect) : 0;
        for (int i = 0; i < inspect_limit && tls.sans.size() < kMaxTlsSans; ++i) {
            const GENERAL_NAME* gen = sk_GENERAL_NAME_value(sans.get(), i);
            if (!gen || gen->type != GEN_DNS || !gen->d.dNSName) continue;
            const unsigned char* data = ASN1_STRING_get0_data(gen->d.dNSName);
            const size_t len = asn1_string_length_safe(gen->d.dNSName);
            if (!data || len == 0U) continue;
            std::string san = format_x509_bytes(data, len, kMaxX509FieldLen, false);
            if (!san.empty()) {
                tls.sans.push_back(std::move(san));
            }
        }
    }

    tls.self_signed = is_cert_self_signed(cert);

    const ASN1_TIME* not_after = X509_get0_notAfter(cert);
    if (not_after) {
        tls.expiry = port_asn1_time_to_string(not_after);
        int day = 0;
        int sec = 0;
        ERR_set_mark();
        if (ASN1_TIME_diff(&day, &sec, nullptr, not_after) == 1) {
            tls.expired = (day < 0 || sec < 0);
        }
        ERR_pop_to_mark();
    }
}
#endif

bool port_is_tls_http_port(int port) {
    return port_presets::is_tls_http_port(port);
}

bool port_is_http_candidate(int port) {
    return port_presets::is_http_port(port);
}

bool port_is_tls_candidate(int port) {
    return port_presets::is_tls_port(port);
}

int port_service_priority(int port) {
    if (port == 80 || port == 443 || port == 22 || port == 445 || port == 3389 || port == 8080)
        return 100;
    if (port == 21 || port == 25 || port == 53 || port == 110 || port == 143 || port == 3306 || port == 5432)
        return 50;
    return 10;
}

namespace {

bool scan_dotted_version_span(std::string_view s,
                              size_t start,
                              bool allow_ssh_p_suffix,
                              size_t& end_out) {
    if (start >= s.size()) return false;
    auto is_digit = [](char c) {
        const unsigned char uc = static_cast<unsigned char>(c);
        return uc >= '0' && uc <= '9';
    };

    size_t pos = start;
    if (!is_digit(s[pos])) return false;

    size_t dot_count = 0U;
    while (pos < s.size()) {
        while (pos < s.size() && is_digit(s[pos])) ++pos;
        if (pos < s.size() && s[pos] == '.') {
            if (pos + 1U >= s.size() || !is_digit(s[pos + 1U])) break;
            ++dot_count;
            ++pos;
            continue;
        }
        break;
    }
    if (dot_count == 0U) return false;

    if (allow_ssh_p_suffix && pos + 1U < s.size() &&
        (s[pos] == 'p' || s[pos] == 'P') && is_digit(s[pos + 1U])) {
        ++pos;
        while (pos < s.size() && is_digit(s[pos])) ++pos;
    }

    if (pos < s.size() && s[pos] == '.') return false;
    end_out = pos;
    return end_out > start;
}

bool is_rejected_version_product(const std::string& product_lower) {
    static const char* const kRejected[] = {
        "http", "https", "tls", "tlsv1", "ssl", "sslv2", "sslv3",
        "ssh", "utf", "iso", "sha", "scram-sha", "hmac-sha",
        "md", "aes", "rsa", "ecdsa", "pkcs", "rfc", "cve", "ipv"
    };
    for (const char* prefix : kRejected) {
        if (product_lower == prefix) return true;
    }
    return false;
}

bool is_version_token_left_boundary(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
           c == '(' || c == '[' || c == ',' || c == ';' || c == ':';
}

bool is_version_token_right_boundary(char c) {
    const unsigned char uc = static_cast<unsigned char>(c);
    return !std::isalnum(uc) && c != '.';
}

uint32_t read_le32_u8(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8U) |
           (static_cast<uint32_t>(p[2]) << 16U) |
           (static_cast<uint32_t>(p[3]) << 24U);
}

uint64_t read_le64_u8(const uint8_t* p) {
    return static_cast<uint64_t>(p[0]) |
           (static_cast<uint64_t>(p[1]) << 8U) |
           (static_cast<uint64_t>(p[2]) << 16U) |
           (static_cast<uint64_t>(p[3]) << 24U) |
           (static_cast<uint64_t>(p[4]) << 32U) |
           (static_cast<uint64_t>(p[5]) << 40U) |
           (static_cast<uint64_t>(p[6]) << 48U) |
           (static_cast<uint64_t>(p[7]) << 56U);
}

bool skip_bson_cstring(const uint8_t* data, size_t limit, size_t& pos, std::string* key_out) {
    if (pos >= limit) return false;
    size_t end = pos;
    while (end < limit && data[end] != 0x00U) {
        if (key_out) {
            const uint8_t b = data[end];
            if (b < 0x20U || b > 0x7eU) return false;
        }
        ++end;
    }
    if (end >= limit) return false;
    const size_t slen = end - pos;
    if (key_out) {
        if (slen == 0U || slen > 128U) return false;
        key_out->assign(reinterpret_cast<const char*>(data + pos), slen);
    }
    pos = end + 1U;
    return true;
}

bool read_bson_utf8(const uint8_t* data, size_t limit, size_t& pos, std::string& out) {
    if ((limit - pos) < 4U) return false;
    const uint32_t slen = read_le32_u8(data + pos);
    pos += 4U;
    if (slen < 1U || static_cast<size_t>(slen) > (limit - pos)) return false;
    const size_t end = pos + static_cast<size_t>(slen);
    if (data[end - 1U] != 0x00U) return false;
    out.assign(reinterpret_cast<const char*>(data + pos), static_cast<size_t>(slen) - 1U);
    pos = end;
    return true;
}

struct BsonValue {
    std::string str_val;
    double double_val = 0.0;
    int64_t int_val = 0;
    bool bool_val = false;
    bool has_double = false;
    bool has_i32 = false;
    bool has_i64 = false;
    bool has_bool = false;
    bool has_utf8 = false;
};

bool skip_bson_value(uint8_t etype,
                     const uint8_t* data,
                     size_t limit,
                     size_t& pos,
                     BsonValue* out) {
    if (out) *out = BsonValue{};

    switch (etype) {
        case 0x01U: { // double (IEEE-754 binary64 LE)
            static_assert(sizeof(double) == sizeof(uint64_t), "double must be 64-bit");
            if ((limit - pos) < 8U) return false;
            const uint64_t raw_bits = read_le64_u8(data + pos);
            double dval = 0.0;
            std::memcpy(&dval, &raw_bits, sizeof(dval));
            if (out) {
                out->double_val = dval;
                out->has_double = true;
            }
            pos += 8U;
            return true;
        }
        case 0x09U: // UTC datetime
        case 0x11U: // Timestamp
            if ((limit - pos) < 8U) return false;
            pos += 8U;
            return true;
        case 0x12U: { // int64
            if ((limit - pos) < 8U) return false;
            const uint64_t raw_i64 = read_le64_u8(data + pos);
            int64_t signed_i64 = 0;
            std::memcpy(&signed_i64, &raw_i64, sizeof(signed_i64));
            if (out) {
                out->int_val = signed_i64;
                out->has_i64 = true;
            }
            pos += 8U;
            return true;
        }
        case 0x02U: { // UTF-8 string
            std::string tmp;
            if (!read_bson_utf8(data, limit, pos, out ? out->str_val : tmp)) return false;
            if (out) out->has_utf8 = true;
            return true;
        }
        case 0x0DU: // JavaScript code
        case 0x0EU: { // Symbol
            std::string tmp;
            return read_bson_utf8(data, limit, pos, tmp);
        }
        case 0x03U: // embedded document
        case 0x04U: { // array
            if ((limit - pos) < 4U) return false;
            const uint32_t sub_len = read_le32_u8(data + pos);
            if (sub_len < 5U || static_cast<size_t>(sub_len) > (limit - pos)) return false;
            const size_t sub_end = pos + static_cast<size_t>(sub_len);
            if (data[sub_end - 1U] != 0x00U) return false;
            pos = sub_end;
            return true;
        }
        case 0x05U: { // binary
            if ((limit - pos) < 5U) return false;
            const uint32_t blen = read_le32_u8(data + pos);
            pos += 5U;
            if (static_cast<size_t>(blen) > (limit - pos)) return false;
            pos += static_cast<size_t>(blen);
            return true;
        }
        case 0x06U: // undefined (deprecated)
        case 0x0AU: // null
        case 0x7FU: // MaxKey
        case 0xFFU: // MinKey
            return true;
        case 0x07U: // ObjectId
            if ((limit - pos) < 12U) return false;
            pos += 12U;
            return true;
        case 0x08U: // boolean
            if ((limit - pos) < 1U || data[pos] > 0x01U) return false;
            if (out) {
                out->bool_val = (data[pos] == 0x01U);
                out->has_bool = true;
            }
            pos += 1U;
            return true;
        case 0x0BU: // regex (two cstrings)
            return skip_bson_cstring(data, limit, pos, nullptr) &&
                   skip_bson_cstring(data, limit, pos, nullptr);
        case 0x0CU: { // DBPointer
            std::string tmp;
            if (!read_bson_utf8(data, limit, pos, tmp)) return false;
            if ((limit - pos) < 12U) return false;
            pos += 12U;
            return true;
        }
        case 0x0FU: { // JavaScript code w/ scope
            if ((limit - pos) < 4U) return false;
            const uint32_t total_len = read_le32_u8(data + pos);
            if (total_len < 14U || static_cast<size_t>(total_len) > (limit - pos)) return false;
            pos += static_cast<size_t>(total_len);
            return true;
        }
        case 0x10U: { // int32
            if ((limit - pos) < 4U) return false;
            const uint32_t raw_i32 = read_le32_u8(data + pos);
            int32_t signed_i32 = 0;
            std::memcpy(&signed_i32, &raw_i32, sizeof(signed_i32));
            if (out) {
                out->int_val = static_cast<int64_t>(signed_i32);
                out->has_i32 = true;
            }
            pos += 4U;
            return true;
        }
        case 0x13U: // decimal128
            if ((limit - pos) < 16U) return false;
            pos += 16U;
            return true;
        default:
            return false;
    }
}

bool is_clean_printable_version(std::string_view v, size_t max_len) {
    if (v.empty() || v.size() > max_len) return false;
    const unsigned char first = static_cast<unsigned char>(v[0]);
    if (first < '0' || first > '9') return false;
    for (char ch : v) {
        const unsigned char uc = static_cast<unsigned char>(ch);
        if (!(std::isalnum(uc) || ch == '.' || ch == '_' || ch == '-' || ch == '+')) {
            return false;
        }
    }
    return true;
}

bool is_ascii_alnum(unsigned char ch) {
    return (ch >= '0' && ch <= '9') ||
           (ch >= 'A' && ch <= 'Z') ||
           (ch >= 'a' && ch <= 'z');
}

unsigned char ascii_lower(unsigned char ch) {
    return (ch >= 'A' && ch <= 'Z') ? static_cast<unsigned char>(ch + ('a' - 'A')) : ch;
}

PortProtoParseResult parse_resp_error_status(std::string_view raw, size_t max_line_bytes) {
    if (raw.empty() || raw[0] != '-' || raw.size() > max_line_bytes) {
        return {PortProtoReplyStatus::Invalid, {}};
    }
    size_t i = 1U;
    size_t code_len = 0U;
    while (i < raw.size()) {
        const unsigned char uc = static_cast<unsigned char>(raw[i]);
        if (uc >= 'A' && uc <= 'Z') {
            ++code_len;
            ++i;
            if (code_len > 16U) return {PortProtoReplyStatus::Invalid, {}};
            continue;
        }
        break;
    }
    if (i == raw.size()) return {PortProtoReplyStatus::Partial, {}};
    if (code_len < 2U) return {PortProtoReplyStatus::Invalid, {}};

    if (raw[i] == '\r') {
        if (i + 1U == raw.size()) return {PortProtoReplyStatus::Partial, {}};
        if (raw[i + 1U] != '\n' || i + 2U != raw.size()) {
            return {PortProtoReplyStatus::Invalid, {}};
        }
        return {PortProtoReplyStatus::Refused,
                InputGuard::sanitize_output(std::string(raw.substr(0U, i)), 120U)};
    }
    if (raw[i] == ' ') {
        for (size_t j = i + 1U; j < raw.size(); ++j) {
            const unsigned char uc = static_cast<unsigned char>(raw[j]);
            if (uc == '\r') {
                if (j + 1U == raw.size()) return {PortProtoReplyStatus::Partial, {}};
                if (raw[j + 1U] != '\n' || j + 2U != raw.size()) {
                    return {PortProtoReplyStatus::Invalid, {}};
                }
                return {PortProtoReplyStatus::Refused,
                        InputGuard::sanitize_output(std::string(raw.substr(0U, j)), 120U)};
            }
            if (uc < 0x20U || uc >= 0x7fU) {
                return {PortProtoReplyStatus::Invalid, {}};
            }
        }
        return {PortProtoReplyStatus::Partial, {}};
    }
    return {PortProtoReplyStatus::Invalid, {}};
}

std::string extract_redis_info_version_from_payload(std::string_view payload) {
    std::string valkey_ver;
    std::string redis_ver;
    size_t pos = 0U;
    while (pos < payload.size()) {
        const size_t nl = payload.find('\n', pos);
        if (nl == std::string_view::npos) break;
        size_t line_end = nl;
        if (line_end > pos && payload[line_end - 1U] == '\r') --line_end;
        const std::string_view line = payload.substr(pos, line_end - pos);
        pos = nl + 1U;
        if (line.find('\r') != std::string_view::npos ||
            line.find('\0') != std::string_view::npos) {
            continue;
        }
        if (line.rfind("valkey_version:", 0U) == 0U) {
            const std::string_view val = trim_ows_view(line.substr(15U));
            if (valkey_ver.empty() && is_clean_printable_version(val, 32U)) {
                valkey_ver.assign(val);
            }
        } else if (line.rfind("redis_version:", 0U) == 0U) {
            const std::string_view val = trim_ows_view(line.substr(14U));
            if (redis_ver.empty() && is_clean_printable_version(val, 32U)) {
                redis_ver.assign(val);
            }
        }
    }
    if (!valkey_ver.empty()) {
        return InputGuard::sanitize_output("Valkey/" + valkey_ver + " (PONG, INFO unauthenticated)",
                                           120U);
    }
    if (!redis_ver.empty()) {
        return InputGuard::sanitize_output("Redis/" + redis_ver + " (PONG, INFO unauthenticated)",
                                           120U);
    }
    return {};
}

std::string send_and_recv_mongo_frame(const std::string& ip,
                                      int port,
                                      std::chrono::steady_clock::time_point deadline,
                                      const uint8_t* probe_bytes,
                                      size_t probe_len,
                                      uint32_t expected_response_to,
                                      bool& connected_ok,
                                      bool& timed_out,
                                      bool& peer_closed_empty) {
    connected_ok = false;
    timed_out = false;
    peer_closed_empty = false;

    if (port_is_cancelled() || remaining_ms_until(deadline) <= 0) {
        timed_out = true;
        return {};
    }
    FdGuard sock(port_tcp_socket(ip));
    if (sock.get() < 0) return {};
    if (!tcp_connect_until(ip, port, deadline, sock.get())) {
        if (remaining_ms_until(deadline) <= 0) timed_out = true;
        return {};
    }
    connected_ok = true;
    if (!tcp_send_all_until(sock.get(), probe_bytes, probe_len, deadline)) {
        if (remaining_ms_until(deadline) <= 0) timed_out = true;
        return {};
    }

    std::string resp;
    bool clean_eof = false;
    const bool recv_ok = tcp_recv_until(
        sock.get(), resp, 8192U, deadline,
        [expected_response_to](const std::string& s) {
            return port_parse_mongo_response_status(
                       reinterpret_cast<const uint8_t*>(s.data()), s.size(), expected_response_to)
                       .status != PortProtoReplyStatus::Partial;
        },
        &clean_eof);
    if (!recv_ok) {
        if (resp.empty()) {
            if (port_is_cancelled() || remaining_ms_until(deadline) <= 0) {
                timed_out = true;
            } else if (clean_eof) {
                peer_closed_empty = true;
            }
        }
        return {};
    }
    const PortProtoParseResult parsed = port_parse_mongo_response_status(
        reinterpret_cast<const uint8_t*>(resp.data()), resp.size(), expected_response_to);
    if (parsed.status == PortProtoReplyStatus::Confirmed ||
        parsed.status == PortProtoReplyStatus::Refused) {
        return parsed.banner;
    }
    return {};
}

} // namespace

std::string port_extract_version(const std::string& banner_raw, int port) {
    (void)port;
    if (banner_raw.empty()) return {};
    if (banner_raw[0] == '-') return {};
    {
        const std::string low_prefix =
            lower_copy(banner_raw.substr(0U, std::min<size_t>(banner_raw.size(), 20U)));
        if (low_prefix.rfind("mysql error", 0U) == 0U ||
            low_prefix.rfind("mongodb error", 0U) == 0U ||
            low_prefix.rfind("postgresql fatal", 0U) == 0U ||
            low_prefix.rfind("postgresql error", 0U) == 0U) {
            return {};
        }
    }

    if (banner_raw.rfind("SSH-", 0U) == 0U) {
        const size_t end = banner_raw.find_first_of("\r\n");
        const size_t len = std::min<size_t>((end == std::string::npos) ? banner_raw.size() : end, 80U);
        return InputGuard::sanitize_output(banner_raw.substr(0U, len), 80U);
    }

    if (banner_raw.rfind("MariaDB/5.5.5-", 0U) == 0U) {
        size_t ver_end = 0U;
        if (scan_dotted_version_span(banner_raw, 14U, false, ver_end)) {
            const std::string ver_part = banner_raw.substr(14U, ver_end - 14U);
            if (ver_part.size() <= 48U) {
                return InputGuard::sanitize_output("MariaDB/" + ver_part, 64U);
            }
        }
    }

    if (banner_raw.rfind("VERSION ", 0U) == 0U) {
        size_t ver_end = 0U;
        if (scan_dotted_version_span(banner_raw, 8U, false, ver_end) &&
            (ver_end == banner_raw.size() ||
             banner_raw[ver_end] == ' ' || banner_raw[ver_end] == '\t' ||
             banner_raw[ver_end] == '\r' || banner_raw[ver_end] == '\n')) {
            const std::string ver_part = banner_raw.substr(8U, ver_end - 8U);
            if (ver_part.size() <= 48U) {
                return InputGuard::sanitize_output("Memcached/" + ver_part, 64U);
            }
        }
    }

    const std::string_view sv(banner_raw);
    for (size_t pos = 0U; pos < sv.size(); ++pos) {
        if (pos > 0U && !is_version_token_left_boundary(sv[pos - 1U])) continue;
        const unsigned char first = static_cast<unsigned char>(sv[pos]);
        if (!std::isalpha(first)) continue;

        size_t tok_end = pos;
        while (tok_end < sv.size()) {
            const unsigned char ch = static_cast<unsigned char>(sv[tok_end]);
            if (std::isalnum(ch) || ch == '_' || ch == '-') {
                ++tok_end;
                continue;
            }
            break;
        }

        // Case 1: <Product>/<Version>
        if (tok_end < sv.size() && sv[tok_end] == '/') {
            const size_t prod_len = tok_end - pos;
            if (prod_len >= 2U && prod_len <= 40U) {
                size_t ver_end = 0U;
                if (scan_dotted_version_span(sv, tok_end + 1U, true, ver_end)) {
                    const size_t total_len = ver_end - pos;
                    if (total_len <= 64U &&
                        (ver_end == sv.size() || is_version_token_right_boundary(sv[ver_end]))) {
                        const std::string prod_lower = lower_copy(std::string(sv.substr(pos, prod_len)));
                        if (!is_rejected_version_product(prod_lower)) {
                            return InputGuard::sanitize_output(std::string(sv.substr(pos, total_len)), 64U);
                        }
                        pos = ver_end - 1U;
                        continue;
                    }
                }
            }
        }

        // Case 2: <Product>[-_]<Version> inside [pos, tok_end)
        for (size_t sep = pos + 2U; sep + 1U < tok_end; ++sep) {
            if (sv[sep] != '-' && sv[sep] != '_') continue;
            const unsigned char next_ch = static_cast<unsigned char>(sv[sep + 1U]);
            if (next_ch < '0' || next_ch > '9') continue;

            const size_t prod_len = sep - pos;
            if (prod_len < 2U || prod_len > 40U) continue;

            size_t ver_end = 0U;
            if (scan_dotted_version_span(sv, sep + 1U, true, ver_end)) {
                const size_t total_len = ver_end - pos;
                if (total_len <= 64U &&
                    (ver_end == sv.size() || is_version_token_right_boundary(sv[ver_end]))) {
                    const std::string prod_lower = lower_copy(std::string(sv.substr(pos, prod_len)));
                    if (!is_rejected_version_product(prod_lower)) {
                        return InputGuard::sanitize_output(std::string(sv.substr(pos, total_len)), 64U);
                    }
                    pos = ver_end - 1U;
                    break;
                }
            }
        }
    }

    return {};
}

bool port_banner_usable(const std::string& s) {
    if (s.size() < 5) return false;
    size_t non_ws = 0;
    size_t printable = 0;
    for (char ch : s) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (!std::isspace(c)) {
            non_ws++;
            if (c >= 32 && c < 127) printable++;
        }
    }
    if (non_ws == 0) return false;
    return printable * 2 >= non_ws;
}

std::string port_format_http_host(const std::string& host) {
    return InputGuard::format_http_host(host);
}

std::string port_format_http_host(const std::string& host, int port, bool is_tls) {
    if (!InputGuard::is_valid_port(port)) return {};
    std::string formatted = InputGuard::format_http_host(host);
    if (formatted.empty()) return {};

    // Strip any embedded port from the validated host so the actual target
    // connection port and scheme govern RFC 9110 Section 7.2 formatting.
    if (formatted.front() == '[') {
        const size_t close_b = formatted.find(']');
        if (close_b == std::string::npos) return {};
        if (close_b + 1U < formatted.size()) {
            formatted.erase(close_b + 1U);
        }
    } else {
        const size_t colon = formatted.find(':');
        if (colon != std::string::npos) {
            formatted.erase(colon);
        }
    }

    const int default_port = is_tls ? 443 : 80;
    if (port == default_port) return formatted;
    return formatted + ":" + std::to_string(port);
}

std::string port_normalize_sni_host(const std::string& candidate) {
    if (candidate.empty() || candidate.find('\0') != std::string::npos) return {};
    if (candidate.find('[') != std::string::npos || candidate.find(']') != std::string::npos ||
        candidate.find(':') != std::string::npos || candidate.find('%') != std::string::npos) {
        return {};
    }
    if (InputGuard::is_valid_ipv4(candidate) || InputGuard::is_valid_ipv6(candidate)) {
        return {};
    }
    std::string stripped = candidate;
    if (stripped.size() > 1U && stripped.back() == '.') {
        stripped.pop_back();
    }
    if (!InputGuard::is_valid_dns_hostname(stripped, false)) {
        return {};
    }
    return lower_copy(stripped);
}

std::string port_resolve_sni_host(const std::string& scan_ip,
                                  const std::string& target_hint,
                                  const std::string& ptr_hostname) {
    (void)scan_ip;
    std::string raw_target;
    {
        std::lock_guard<std::mutex> lk(g_result_mtx);
        raw_target = g_result.target;
    }
    std::string sni = port_normalize_sni_host(raw_target);
    if (!sni.empty()) return sni;
    sni = port_normalize_sni_host(target_hint);
    if (!sni.empty()) return sni;
    sni = port_normalize_sni_host(ptr_hostname);
    if (!sni.empty() && !is_generic_loopback_ptr_name(sni)) return sni;
    return {};
}

std::string port_resolve_sni_host(const std::string& scan_ip) {
    std::string raw_target;
    {
        std::lock_guard<std::mutex> lk(g_result_mtx);
        raw_target = g_result.target;
    }
    std::string sni = port_normalize_sni_host(raw_target);
    if (!sni.empty()) return sni;
    sni = port_normalize_sni_host(ptr_lookup(scan_ip));
    if (!sni.empty() && !is_generic_loopback_ptr_name(sni)) return sni;
    return {};
}

void port_parse_http_response(const std::string& raw, HttpInfo& info) {
    publish_http_response(raw, parse_http_head(raw), info);
}

PortProtoParseResult port_parse_mysql_handshake_status(const uint8_t* data, size_t len) {
    if (!data || len == 0U) return {PortProtoReplyStatus::Invalid, {}};
    if (len < 4U) return {PortProtoReplyStatus::Partial, {}};

    const uint32_t payload_len = static_cast<uint32_t>(data[0]) |
                                 (static_cast<uint32_t>(data[1]) << 8U) |
                                 (static_cast<uint32_t>(data[2]) << 16U);
    if (data[3] != 0x00U || payload_len < 2U || payload_len > 4096U) {
        return {PortProtoReplyStatus::Invalid, {}};
    }
    if (len < 5U) return {PortProtoReplyStatus::Partial, {}};

    const uint8_t proto = data[4];
    if (proto != 0x0aU && proto != 0xffU) {
        return {PortProtoReplyStatus::Invalid, {}};
    }

    const size_t pkt_end = 4U + static_cast<size_t>(payload_len);
    if (len < pkt_end) return {PortProtoReplyStatus::Partial, {}};

    if (proto == 0x0aU) {
        size_t ver_end = 5U;
        while (ver_end < pkt_end && data[ver_end] != 0x00U) ++ver_end;
        if (ver_end >= pkt_end || ver_end == 5U || (ver_end - 5U) > 128U) {
            return {PortProtoReplyStatus::Invalid, {}};
        }
        if (!is_ascii_alnum(data[5])) return {PortProtoReplyStatus::Invalid, {}};

        std::string version;
        version.reserve(ver_end - 5U);
        for (size_t i = 5U; i < ver_end; ++i) {
            if (data[i] < 0x20U || data[i] >= 0x7fU) {
                return {PortProtoReplyStatus::Invalid, {}};
            }
            version.push_back(static_cast<char>(data[i]));
        }

        size_t pos = ver_end + 1U;
        // Mandatory 15-byte block: conn_id[4] + auth_part1[8] + filler[1] + cap_lo[2].
        if ((pkt_end - pos) < 15U) return {PortProtoReplyStatus::Invalid, {}};
        if (data[pos + 12U] != 0x00U) return {PortProtoReplyStatus::Invalid, {}};
        const uint16_t cap_lo = static_cast<uint16_t>(
            static_cast<uint16_t>(data[pos + 13U]) |
            static_cast<uint16_t>(static_cast<uint16_t>(data[pos + 14U]) << 8U));
        pos += 15U;

        std::string auth_plugin;
        const size_t rem = pkt_end - pos;
        if (rem == 0U || rem == 3U) {
            // Minimal valid HandshakeV10 (optionally with charset + status).
        } else if (rem < 16U) {
            return {PortProtoReplyStatus::Invalid, {}};
        } else {
            // charset[1] + status[2] + cap_hi[2] + auth_data_len[1] + reserved[10].
            const uint16_t cap_hi = static_cast<uint16_t>(
                static_cast<uint16_t>(data[pos + 3U]) |
                static_cast<uint16_t>(static_cast<uint16_t>(data[pos + 4U]) << 8U));
            const uint8_t auth_data_len = data[pos + 5U];
            pos += 16U;
            if ((cap_lo & 0x8000U) != 0U) {
                const size_t salt2_len =
                    (auth_data_len > 8U)
                        ? std::max<size_t>(13U, static_cast<size_t>(auth_data_len) - 8U)
                        : 13U;
                if ((pkt_end - pos) < salt2_len) {
                    return {PortProtoReplyStatus::Invalid, {}};
                }
                pos += salt2_len;
            }
            if ((cap_hi & 0x0008U) != 0U) {
                if (pos >= pkt_end) return {PortProtoReplyStatus::Invalid, {}};
                size_t pend = pos;
                while (pend < pkt_end && data[pend] != 0x00U) {
                    if ((pend - pos) >= 64U) return {PortProtoReplyStatus::Invalid, {}};
                    ++pend;
                }
                if (pend == pos) return {PortProtoReplyStatus::Invalid, {}};
                for (size_t i = pos; i < pend; ++i) {
                    const unsigned char ch = data[i];
                    if (!(is_ascii_alnum(ch) || ch == '_' || ch == '-' || ch == '.')) {
                        return {PortProtoReplyStatus::Invalid, {}};
                    }
                }
                auth_plugin.assign(reinterpret_cast<const char*>(data + pos), pend - pos);
            }
        }

        const std::string low_ver = lower_copy(version);
        std::string out = (low_ver.find("mariadb") != std::string::npos ? "MariaDB/" : "MySQL/") + version;
        if (!auth_plugin.empty()) out += " (" + auth_plugin + ")";
        return {PortProtoReplyStatus::Confirmed, InputGuard::sanitize_output(out, 160U)};
    }

    // proto == 0xffU (ERR_Packet)
    if (pkt_end < 8U) return {PortProtoReplyStatus::Invalid, {}};
    const uint16_t err_code = static_cast<uint16_t>(
        static_cast<uint16_t>(data[5]) |
        static_cast<uint16_t>(static_cast<uint16_t>(data[6]) << 8U));
    if (err_code < 1000U || err_code > 5999U) return {PortProtoReplyStatus::Invalid, {}};

    size_t msg_pos = 7U;
    if (data[msg_pos] == static_cast<uint8_t>('#')) {
        if ((pkt_end - msg_pos) < 6U) return {PortProtoReplyStatus::Invalid, {}};
        for (size_t i = 1U; i < 6U; ++i) {
            if (!is_ascii_alnum(data[msg_pos + i])) {
                return {PortProtoReplyStatus::Invalid, {}};
            }
        }
        msg_pos += 6U;
    }
    if (msg_pos >= pkt_end) return {PortProtoReplyStatus::Invalid, {}};

    for (size_t i = msg_pos; i < pkt_end; ++i) {
        const uint8_t b = data[i];
        if (b < 0x20U || b >= 0x7fU) return {PortProtoReplyStatus::Invalid, {}};
    }

    const std::string full_msg(reinterpret_cast<const char*>(data + msg_pos), pkt_end - msg_pos);
    const std::string low_msg = lower_copy(full_msg);
    if (low_msg.find("mysql") == std::string::npos &&
        low_msg.find("mariadb") == std::string::npos) {
        return {PortProtoReplyStatus::Invalid, {}};
    }
    const std::string display_msg = full_msg.substr(0U, std::min<size_t>(full_msg.size(), 100U));
    return {PortProtoReplyStatus::Refused,
            InputGuard::sanitize_output("MySQL ERROR " + std::to_string(err_code) + ": " + display_msg, 160U)};
}

std::string port_parse_mysql_handshake(const uint8_t* data, size_t len) {
    const PortProtoParseResult parsed = port_parse_mysql_handshake_status(data, len);
    if (parsed.status == PortProtoReplyStatus::Confirmed ||
        parsed.status == PortProtoReplyStatus::Refused) {
        return parsed.banner;
    }
    return {};
}

PortProtoParseResult port_parse_redis_ping_status(std::string_view raw) {
    if (raw.empty()) return {PortProtoReplyStatus::Invalid, {}};
    if (raw[0] == '+') {
        static constexpr std::string_view kExpected = "+pong\r\n";
        if (raw.size() > kExpected.size()) return {PortProtoReplyStatus::Invalid, {}};
        for (size_t i = 1U; i < raw.size(); ++i) {
            const unsigned char got = static_cast<unsigned char>(raw[i]);
            const unsigned char exp = static_cast<unsigned char>(kExpected[i]);
            if (exp >= 'a' && exp <= 'z') {
                if (ascii_lower(got) != exp) return {PortProtoReplyStatus::Invalid, {}};
            } else if (got != exp) {
                return {PortProtoReplyStatus::Invalid, {}};
            }
        }
        if (raw.size() < kExpected.size()) return {PortProtoReplyStatus::Partial, {}};
        return {PortProtoReplyStatus::Confirmed, "+PONG"};
    }
    if (raw[0] == '$') {
        static constexpr std::string_view kExpected = "$4\r\npong\r\n";
        if (raw.size() > kExpected.size()) return {PortProtoReplyStatus::Invalid, {}};
        for (size_t i = 1U; i < raw.size(); ++i) {
            const unsigned char got = static_cast<unsigned char>(raw[i]);
            const unsigned char exp = static_cast<unsigned char>(kExpected[i]);
            if (exp >= 'a' && exp <= 'z') {
                if (ascii_lower(got) != exp) return {PortProtoReplyStatus::Invalid, {}};
            } else if (got != exp) {
                return {PortProtoReplyStatus::Invalid, {}};
            }
        }
        if (raw.size() < kExpected.size()) return {PortProtoReplyStatus::Partial, {}};
        return {PortProtoReplyStatus::Confirmed, "+PONG"};
    }
    if (raw[0] == '-') {
        return parse_resp_error_status(raw, 256U);
    }
    return {PortProtoReplyStatus::Invalid, {}};
}

PortProtoParseResult port_parse_redis_info_status(std::string_view raw) {
    constexpr size_t kMaxRedisInfoBulkBytes = 16384U;
    if (raw.empty()) return {PortProtoReplyStatus::Invalid, {}};
    if (raw[0] == '-') return parse_resp_error_status(raw, 1024U);
    if (raw[0] != '$') return {PortProtoReplyStatus::Invalid, {}};
    if (raw.size() == 1U) return {PortProtoReplyStatus::Partial, {}};

    size_t i = 1U;
    while (i < raw.size()) {
        const unsigned char uc = static_cast<unsigned char>(raw[i]);
        if (uc >= '0' && uc <= '9') {
            ++i;
            continue;
        }
        break;
    }
    const size_t digits_len = i - 1U;
    if (digits_len == 0U) return {PortProtoReplyStatus::Invalid, {}};
    if (digits_len > 1U && raw[1] == '0') return {PortProtoReplyStatus::Invalid, {}};

    size_t bulk_len = 0U;
    const auto fc = std::from_chars(raw.data() + 1U, raw.data() + i, bulk_len);
    if (fc.ec != std::errc{} || fc.ptr != raw.data() + i || bulk_len > kMaxRedisInfoBulkBytes) {
        return {PortProtoReplyStatus::Invalid, {}};
    }

    if (i == raw.size()) return {PortProtoReplyStatus::Partial, {}};
    if (raw[i] != '\r') return {PortProtoReplyStatus::Invalid, {}};
    if (i + 1U == raw.size()) return {PortProtoReplyStatus::Partial, {}};
    if (raw[i + 1U] != '\n') return {PortProtoReplyStatus::Invalid, {}};

    const size_t payload_start = i + 2U;
    const size_t frame_end = payload_start + bulk_len + 2U;
    if (raw.size() > frame_end) return {PortProtoReplyStatus::Invalid, {}};
    if (raw.size() == payload_start + bulk_len + 1U) {
        if (raw[payload_start + bulk_len] != '\r') {
            return {PortProtoReplyStatus::Invalid, {}};
        }
        return {PortProtoReplyStatus::Partial, {}};
    }
    if (raw.size() < frame_end) return {PortProtoReplyStatus::Partial, {}};
    if (raw[payload_start + bulk_len] != '\r' || raw[payload_start + bulk_len + 1U] != '\n') {
        return {PortProtoReplyStatus::Invalid, {}};
    }

    const std::string ver_banner =
        extract_redis_info_version_from_payload(raw.substr(payload_start, bulk_len));
    if (ver_banner.empty()) return {PortProtoReplyStatus::Invalid, {}};
    return {PortProtoReplyStatus::Confirmed, ver_banner};
}

std::string port_parse_postgres_response(const uint8_t* data, size_t len) {
    if (!data || len == 0U) return {};
    if (len == 1U) {
        if (data[0] == 'S') return "PostgreSQL (SSL supported)";
        if (data[0] == 'N') return "PostgreSQL (SSL disabled)";
        return {};
    }
    if (len < 5U) return {};

    auto read_be32 = [](const uint8_t* p) -> uint32_t {
        return (static_cast<uint32_t>(p[0]) << 24U) |
               (static_cast<uint32_t>(p[1]) << 16U) |
               (static_cast<uint32_t>(p[2]) << 8U) |
               static_cast<uint32_t>(p[3]);
    };

    const uint8_t tag = data[0];
    const uint32_t msg_len = read_be32(data + 1U);
    if (msg_len < 4U || msg_len > 32768U) return {};
    const size_t msg_end = std::min<size_t>(len, 1U + static_cast<size_t>(msg_len));

    if (tag == 'E') {
        std::string severity;
        std::string sqlstate;
        std::string message;
        size_t pos = 5U;
        while (pos < msg_end) {
            const uint8_t field_tag = data[pos++];
            if (field_tag == 0x00U) break;
            size_t end = pos;
            while (end < msg_end && data[end] != 0x00U) ++end;
            if (end >= msg_end) break;
            const std::string val(reinterpret_cast<const char*>(data + pos), end - pos);
            if ((field_tag == 'S' || field_tag == 'V') && severity.empty()) {
                severity = val;
            } else if (field_tag == 'C' && sqlstate.empty()) {
                sqlstate = val;
            } else if (field_tag == 'M' && message.empty()) {
                message = val;
            }
            pos = end + 1U;
        }
        if (severity.empty() && message.empty()) return {};
        std::string out = "PostgreSQL";
        if (!severity.empty()) out += " " + severity;
        if (!sqlstate.empty()) out += " (" + sqlstate + ")";
        if (!message.empty()) out += ": " + message;
        return InputGuard::sanitize_output(out, 140U);
    }

    if (tag == 'R') {
        if (msg_len < 8U || msg_end < 9U) return {};
        const uint32_t auth_type = read_be32(data + 5U);
        if (auth_type == 0U) {
            size_t pos = 1U + static_cast<size_t>(msg_len);
            while (pos + 5U <= len) {
                const uint8_t sub_tag = data[pos];
                const uint32_t sub_len = read_be32(data + pos + 1U);
                if (sub_len < 4U || sub_len > 32768U) break;
                const size_t sub_end = pos + 1U + static_cast<size_t>(sub_len);
                if (sub_end > len) break;
                if (sub_tag == 'S' && sub_end > pos + 5U) {
                    const size_t kstart = pos + 5U;
                    size_t kend = kstart;
                    while (kend < sub_end && data[kend] != 0x00U) ++kend;
                    if (kend < sub_end &&
                        std::string_view(reinterpret_cast<const char*>(data + kstart), kend - kstart) ==
                            "server_version") {
                        const size_t vstart = kend + 1U;
                        size_t vend = vstart;
                        while (vend < sub_end && data[vend] != 0x00U) ++vend;
                        if (vend > vstart && vend < sub_end && (vend - vstart) <= 64U) {
                            std::string ver(reinterpret_cast<const char*>(data + vstart), vend - vstart);
                            return InputGuard::sanitize_output("PostgreSQL/" + ver + " (AuthenticationOk)", 140U);
                        }
                    }
                }
                pos = sub_end;
            }
            return "PostgreSQL (AuthenticationOk)";
        }
        if (auth_type == 3U) return "PostgreSQL (cleartext password auth)";
        if (auth_type == 5U && msg_len == 12U) return "PostgreSQL (MD5 password auth)";
        if (auth_type == 10U) {
            size_t mend = 9U;
            while (mend < msg_end && data[mend] != 0x00U && (mend - 9U) < 48U) ++mend;
            if (mend > 9U && mend < msg_end) {
                bool printable = true;
                for (size_t i = 9U; i < mend; ++i) {
                    if (data[i] < 0x20U || data[i] >= 0x7fU) {
                        printable = false;
                        break;
                    }
                }
                if (printable) {
                    std::string mech(reinterpret_cast<const char*>(data + 9U), mend - 9U);
                    return InputGuard::sanitize_output("PostgreSQL (SASL " + mech + " auth)", 140U);
                }
            }
            return "PostgreSQL (SASL auth)";
        }
        if (msg_len <= 1024U &&
            (auth_type == 2U || (auth_type >= 6U && auth_type <= 12U))) {
            return "PostgreSQL (auth required)";
        }
    }

    return {};
}

PortProtoParseResult port_parse_mongo_response_status(const uint8_t* data,
                                                      size_t len,
                                                      uint32_t expected_response_to) {
    if (!data || expected_response_to == 0U || len == 0U) {
        return {PortProtoReplyStatus::Invalid, {}};
    }
    if (len < 4U) return {PortProtoReplyStatus::Partial, {}};

    const uint32_t msg_len = read_le32_u8(data);
    if (msg_len < 21U || msg_len > 8192U) {
        return {PortProtoReplyStatus::Invalid, {}};
    }
    if (len < 12U) return {PortProtoReplyStatus::Partial, {}};

    const uint32_t response_to = read_le32_u8(data + 8U);
    if (response_to != expected_response_to) {
        return {PortProtoReplyStatus::Invalid, {}};
    }
    if (len < 16U) return {PortProtoReplyStatus::Partial, {}};

    const uint32_t op_code = read_le32_u8(data + 12U);
    if (op_code == 1U) {
        if (msg_len < 41U) return {PortProtoReplyStatus::Invalid, {}};
        if (len >= 36U) {
            const uint32_t number_returned = read_le32_u8(data + 32U);
            if (number_returned < 1U || number_returned > 16U) {
                return {PortProtoReplyStatus::Invalid, {}};
            }
        }
    } else if (op_code == 2013U) {
        if (msg_len < 26U) return {PortProtoReplyStatus::Invalid, {}};
        if (len >= 20U) {
            const uint32_t flag_bits = read_le32_u8(data + 16U);
            if ((flag_bits & ~0x00010003U) != 0U) {
                return {PortProtoReplyStatus::Invalid, {}};
            }
            const size_t checksum_len = ((flag_bits & 0x01U) != 0U) ? 4U : 0U;
            if (static_cast<size_t>(msg_len) < 26U + checksum_len) {
                return {PortProtoReplyStatus::Invalid, {}};
            }
        }
        if (len >= 21U && data[20] != 0x00U) {
            return {PortProtoReplyStatus::Invalid, {}};
        }
    } else {
        return {PortProtoReplyStatus::Invalid, {}};
    }

    if (len < static_cast<size_t>(msg_len)) {
        return {PortProtoReplyStatus::Partial, {}};
    }

    bool query_failure = false;
    uint32_t number_returned = 0U;
    size_t bson_off = 0U;
    size_t bson_limit = static_cast<size_t>(msg_len);
    if (op_code == 1U) {
        const uint32_t response_flags = read_le32_u8(data + 16U);
        query_failure = ((response_flags & 0x02U) != 0U);
        number_returned = read_le32_u8(data + 32U);
        bson_off = 36U;
    } else {
        const uint32_t flag_bits = read_le32_u8(data + 16U);
        const size_t checksum_len = ((flag_bits & 0x01U) != 0U) ? 4U : 0U;
        bson_off = 21U;
        bson_limit = static_cast<size_t>(msg_len) - checksum_len;
    }

    if (bson_limit < bson_off || (bson_limit - bson_off) < 5U) {
        return {PortProtoReplyStatus::Invalid, {}};
    }
    const uint32_t doc_len = read_le32_u8(data + bson_off);
    if (doc_len < 5U || static_cast<size_t>(doc_len) > (bson_limit - bson_off)) {
        return {PortProtoReplyStatus::Invalid, {}};
    }
    const size_t doc_end = bson_off + static_cast<size_t>(doc_len);
    if (data[doc_end - 1U] != 0x00U) {
        return {PortProtoReplyStatus::Invalid, {}};
    }
    if (op_code == 1U && number_returned == 1U && doc_end != bson_limit) {
        return {PortProtoReplyStatus::Invalid, {}};
    }

    enum class OkState {
        Missing,
        True,
        False,
        Invalid
    };

    OkState ok_state = OkState::Missing;
    bool has_handshake_field = false;
    int max_wire_ver = 0;
    std::string version_str;
    std::string errmsg_str;
    std::string dollar_err_str;
    std::string code_name_str;
    int64_t err_code = 0;

    size_t pos = bson_off + 4U;
    const size_t elem_limit = doc_end - 1U;
    while (pos < elem_limit) {
        const uint8_t etype = data[pos++];
        if (etype == 0x00U) return {PortProtoReplyStatus::Invalid, {}};

        std::string key;
        if (!skip_bson_cstring(data, elem_limit, pos, &key)) {
            return {PortProtoReplyStatus::Invalid, {}};
        }

        BsonValue val;
        if (!skip_bson_value(etype, data, elem_limit, pos, &val)) {
            return {PortProtoReplyStatus::Invalid, {}};
        }

        const std::string key_low = lower_copy(key);
        if (key_low == "ok") {
            OkState parsed_ok = OkState::Invalid;
            if (val.has_double) {
                if (std::isfinite(val.double_val)) {
                    if (val.double_val == 1.0) parsed_ok = OkState::True;
                    else if (val.double_val == 0.0) parsed_ok = OkState::False;
                }
            } else if (val.has_i32 || val.has_i64) {
                if (val.int_val == 1) parsed_ok = OkState::True;
                else if (val.int_val == 0) parsed_ok = OkState::False;
            } else if (val.has_bool) {
                parsed_ok = val.bool_val ? OkState::True : OkState::False;
            }

            if (ok_state == OkState::Invalid || parsed_ok == OkState::Invalid) {
                ok_state = OkState::Invalid;
            } else if (ok_state != OkState::Missing && ok_state != parsed_ok) {
                ok_state = OkState::Invalid;
            } else {
                ok_state = parsed_ok;
            }
        } else if (key_low == "ismaster" || key_low == "iswritableprimary" || key_low == "hellook") {
            if (val.has_bool) has_handshake_field = true;
        } else if (key_low == "maxwireversion") {
            if ((val.has_i32 || val.has_i64) && val.int_val >= 0) {
                has_handshake_field = true;
                if (val.int_val > 0 && val.int_val <= 100) {
                    max_wire_ver = static_cast<int>(val.int_val);
                }
            }
        } else if (key_low == "minwireversion") {
            if ((val.has_i32 || val.has_i64) && val.int_val >= 0) {
                has_handshake_field = true;
            }
        } else if (key_low == "maxbsonobjectsize") {
            if ((val.has_i32 || val.has_i64) && val.int_val > 0) {
                has_handshake_field = true;
            }
        }

        if (key == "version" && val.has_utf8 && is_clean_printable_version(val.str_val, 48U)) {
            version_str = std::move(val.str_val);
        } else if (key == "errmsg" && val.has_utf8 && !val.str_val.empty()) {
            errmsg_str = std::move(val.str_val);
        } else if (key == "$err" && val.has_utf8 && !val.str_val.empty()) {
            dollar_err_str = std::move(val.str_val);
        } else if (key == "code" && (val.has_i32 || val.has_i64) && val.int_val > 0) {
            err_code = val.int_val;
        } else if (key == "codeName" && val.has_utf8 && !val.str_val.empty()) {
            code_name_str = std::move(val.str_val);
        }
    }

    if (pos != elem_limit) return {PortProtoReplyStatus::Invalid, {}};
    if (ok_state == OkState::Invalid) return {PortProtoReplyStatus::Invalid, {}};

    const bool has_error_field =
        !errmsg_str.empty() || !dollar_err_str.empty() || err_code > 0 || !code_name_str.empty();
    const bool has_error = query_failure || has_error_field;

    if (ok_state == OkState::True && has_handshake_field && !has_error) {
        if (!version_str.empty()) {
            return {PortProtoReplyStatus::Confirmed,
                    InputGuard::sanitize_output("MongoDB/" + version_str + " (handshake ok)", 120U)};
        }
        if (max_wire_ver > 0) {
            return {PortProtoReplyStatus::Confirmed,
                    "MongoDB (wire v" + std::to_string(max_wire_ver) + ", handshake ok)"};
        }
        return {PortProtoReplyStatus::Confirmed, "MongoDB (handshake ok)"};
    }

    if ((ok_state == OkState::False && (has_error || has_handshake_field)) ||
        (ok_state == OkState::True && has_error) ||
        (query_failure && (has_error_field || has_handshake_field))) {
        auto has_auth_marker = [](const std::string& s) {
            return s.find("unauthorized") != std::string::npos ||
                   s.find("not authorized") != std::string::npos ||
                   s.find("authentication") != std::string::npos;
        };
        if (err_code == 13 || err_code == 18 ||
            has_auth_marker(lower_copy(errmsg_str)) ||
            has_auth_marker(lower_copy(dollar_err_str)) ||
            has_auth_marker(lower_copy(code_name_str))) {
            return {PortProtoReplyStatus::Refused, "MongoDB (auth required)"};
        }

        const std::string& primary_msg =
            !errmsg_str.empty() ? errmsg_str : (!dollar_err_str.empty() ? dollar_err_str : code_name_str);
        std::string out = "MongoDB ERROR";
        if (err_code > 0) out += " " + std::to_string(err_code);
        if (!primary_msg.empty()) {
            out += ": " + primary_msg;
        } else if (query_failure) {
            out += ": query failure";
        }
        return {PortProtoReplyStatus::Refused, InputGuard::sanitize_output(out, 120U)};
    }

    return {PortProtoReplyStatus::Invalid, {}};
}

std::string port_parse_mongo_response(const uint8_t* data, size_t len, uint32_t expected_response_to) {
    const PortProtoParseResult parsed =
        port_parse_mongo_response_status(data, len, expected_response_to);
    if (parsed.status == PortProtoReplyStatus::Confirmed ||
        parsed.status == PortProtoReplyStatus::Refused) {
        return parsed.banner;
    }
    return {};
}

std::string port_probe_redis_ping(const std::string& ip, int port, int timeout_ms) {
    if (port_is_cancelled()) return {};
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(std::max(1, timeout_ms));
    FdGuard sock(port_tcp_socket(ip));
    if (sock.get() < 0) return {};
    if (!tcp_connect_until(ip, port, deadline, sock.get())) return {};

    static const char kPing[] = "PING\r\n";
    if (!tcp_send_all_until(sock.get(), kPing, sizeof(kPing) - 1U, deadline)) return {};

    std::string resp;
    if (!tcp_recv_until(sock.get(), resp, 256U, deadline, [](const std::string& s) {
            return port_parse_redis_ping_status(s).status != PortProtoReplyStatus::Partial;
        })) {
        return {};
    }

    const PortProtoParseResult ping = port_parse_redis_ping_status(resp);
    if (ping.status == PortProtoReplyStatus::Refused) {
        return ping.banner;
    }
    if (ping.status != PortProtoReplyStatus::Confirmed) {
        return {};
    }

    if (remaining_ms_until(deadline) > 0 && !port_is_cancelled()) {
        static const char kInfo[] = "INFO server\r\n";
        if (tcp_send_all_until(sock.get(), kInfo, sizeof(kInfo) - 1U, deadline)) {
            std::string info_resp;
            if (tcp_recv_until(sock.get(), info_resp, 16384U, deadline, [](const std::string& s) {
                    return port_parse_redis_info_status(s).status != PortProtoReplyStatus::Partial;
                })) {
                const PortProtoParseResult info = port_parse_redis_info_status(info_resp);
                if (info.status == PortProtoReplyStatus::Confirmed) {
                    return info.banner;
                }
            }
        }
    }
    return "+PONG";
}

std::string port_probe_mongo_ping(const std::string& ip, int port, int timeout_ms) {
    if (port_is_cancelled()) return {};
    static const uint8_t kMongoIsMasterProbe[] = {
        0x3a,0x00,0x00,0x00, 0x01,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00, 0xd4,0x07,0x00,0x00,
        0x00,0x00,0x00,0x00,
        0x61,0x64,0x6d,0x69,0x6e,0x2e,0x24,0x63,0x6d,0x64,0x00,
        0x00,0x00,0x00,0x00, 0x01,0x00,0x00,0x00,
        0x13,0x00,0x00,0x00, 0x10,0x69,0x73,0x4d,
        0x61,0x73,0x74,0x65,0x72,0x00, 0x01,0x00,0x00,0x00, 0x00
    };
    static const uint8_t kMongoHelloOpMsgProbe[] = {
        0x34,0x00,0x00,0x00, 0x02,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00, 0xdd,0x07,0x00,0x00,
        0x00,0x00,0x00,0x00, 0x00,
        0x1f,0x00,0x00,0x00,
        0x10, 'h','e','l','l','o',0x00, 0x01,0x00,0x00,0x00,
        0x02, '$','d','b',0x00, 0x06,0x00,0x00,0x00, 'a','d','m','i','n',0x00,
        0x00
    };
    static_assert(sizeof(kMongoIsMasterProbe) == 0x3aU, "OP_QUERY probe size mismatch");
    static_assert(sizeof(kMongoHelloOpMsgProbe) == 0x34U, "OP_MSG probe size mismatch");

    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(std::max(1, timeout_ms));
    bool connected_ok = false;
    bool timed_out = false;
    bool peer_closed_empty = false;
    const std::string res1 = send_and_recv_mongo_frame(
        ip, port, deadline, kMongoIsMasterProbe, sizeof(kMongoIsMasterProbe), 1U,
        connected_ok, timed_out, peer_closed_empty);
    if (!res1.empty()) return res1;

    if (connected_ok && !timed_out && peer_closed_empty &&
        remaining_ms_until(deadline) > 0 && !port_is_cancelled()) {
        bool conn2 = false;
        bool to2 = false;
        bool closed2 = false;
        const std::string res2 = send_and_recv_mongo_frame(
            ip, port, deadline, kMongoHelloOpMsgProbe, sizeof(kMongoHelloOpMsgProbe), 2U,
            conn2, to2, closed2);
        if (!res2.empty()) return res2;
    }
    return {};
}

std::string port_probe_ssh_banner(const std::string& ip, int port, int timeout_ms) {
    if (port_is_cancelled()) return {};
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(std::max(1, timeout_ms));
    FdGuard sock(port_tcp_socket(ip));
    if (sock.get() < 0) return {};
    if (!tcp_connect_until(ip, port, deadline, sock.get())) return {};

    std::string resp;
    if (!tcp_recv_until(sock.get(), resp, 512U, deadline, [](const std::string& s) {
            size_t pos = 0U;
            while (pos < s.size()) {
                const size_t nl = s.find('\n', pos);
                if (nl == std::string::npos) return false;
                if (s.compare(pos, 4U, "SSH-") == 0) return true;
                pos = nl + 1U;
            }
            return false;
        })) {
        return {};
    }

    size_t pos = 0U;
    while (pos < resp.size()) {
        const size_t nl = resp.find('\n', pos);
        const size_t end = (nl == std::string::npos) ? resp.size() : nl;
        if (resp.compare(pos, 4U, "SSH-") == 0) {
            size_t len = end - pos;
            if (len > 0U && resp[pos + len - 1U] == '\r') --len;
            return InputGuard::sanitize_output(resp.substr(pos, std::min<size_t>(len, 100U)));
        }
        if (nl == std::string::npos) break;
        pos = nl + 1U;
    }
    return {};
}

std::string port_probe_ftp_banner(const std::string& ip, int port, int timeout_ms) {
    if (port_is_cancelled()) return {};
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(std::max(1, timeout_ms));
    FdGuard sock(port_tcp_socket(ip));
    if (sock.get() < 0) return {};
    if (!tcp_connect_until(ip, port, deadline, sock.get())) return {};

    std::string resp;
    if (!tcp_recv_until(sock.get(), resp, 512U, deadline, [](const std::string& s) {
            size_t pos = 0U;
            while (pos < s.size()) {
                const size_t nl = s.find('\n', pos);
                if (nl == std::string::npos) return false;
                const size_t line_len = nl - pos;
                if (line_len < 4U || s.compare(pos, 4U, "220-") != 0) return true;
                pos = nl + 1U;
            }
            return false;
        })) {
        return {};
    }

    if (resp.size() < 3U || resp.compare(0U, 3U, "220") != 0) return {};
    if (resp.size() > 3U && resp[3] != ' ' && resp[3] != '-' && resp[3] != '\r' && resp[3] != '\n') {
        return {};
    }
    const size_t nl = resp.find_first_of("\r\n");
    const std::string first = (nl == std::string::npos) ? resp : resp.substr(0U, nl);
    return InputGuard::sanitize_output(first.substr(0U, std::min<size_t>(first.size(), 100U)));
}

std::string port_probe_smtp_banner(const std::string& ip, int port, int timeout_ms) {
    if (port_is_cancelled()) return {};
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(std::max(1, timeout_ms));
    FdGuard sock(port_tcp_socket(ip));
    if (sock.get() < 0) return {};
    if (!tcp_connect_until(ip, port, deadline, sock.get())) return {};

    std::string resp;
    if (!tcp_recv_until(sock.get(), resp, 512U, deadline, [](const std::string& s) {
            size_t pos = 0U;
            while (pos < s.size()) {
                const size_t nl = s.find('\n', pos);
                if (nl == std::string::npos) return false;
                const size_t line_len = nl - pos;
                if (line_len < 4U || s.compare(pos, 4U, "220-") != 0) return true;
                pos = nl + 1U;
            }
            return false;
        })) {
        return {};
    }

    if (resp.size() < 3U || resp.compare(0U, 3U, "220") != 0) return {};
    if (resp.size() > 3U && resp[3] != ' ' && resp[3] != '-' && resp[3] != '\r' && resp[3] != '\n') {
        return {};
    }
    const size_t nl = resp.find_first_of("\r\n");
    std::string first = (nl == std::string::npos) ? resp : resp.substr(0U, nl);

    if (first.size() < 5U && remaining_ms_until(deadline) > 0) {
        static const char kEhlo[] = "EHLO probe.local\r\n";
        if (tcp_send_all_until(sock.get(), kEhlo, sizeof(kEhlo) - 1U, deadline)) {
            std::string ehlo_resp;
            if (tcp_recv_until(sock.get(), ehlo_resp, 512U, deadline, [](const std::string& s) {
                    return s.find('\n') != std::string::npos;
                })) {
                const size_t enl = ehlo_resp.find_first_of("\r\n");
                const std::string efirst = (enl == std::string::npos) ? ehlo_resp : ehlo_resp.substr(0U, enl);
                if (efirst.size() >= 5U) first = efirst;
            }
        }
    }

    return InputGuard::sanitize_output(first.substr(0U, std::min<size_t>(first.size(), 100U)));
}

std::string port_probe_mysql_banner(const std::string& ip, int port, int timeout_ms) {
    if (port_is_cancelled()) return {};
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(std::max(1, timeout_ms));
    FdGuard sock(port_tcp_socket(ip));
    if (sock.get() < 0) return {};
    if (!tcp_connect_until(ip, port, deadline, sock.get())) return {};

    std::string resp;
    if (!tcp_recv_until(sock.get(), resp, 4100U, deadline, [](const std::string& s) {
            return port_parse_mysql_handshake_status(
                       reinterpret_cast<const uint8_t*>(s.data()), s.size())
                       .status != PortProtoReplyStatus::Partial;
        })) {
        return {};
    }

    const PortProtoParseResult parsed = port_parse_mysql_handshake_status(
        reinterpret_cast<const uint8_t*>(resp.data()), resp.size());
    if (parsed.status == PortProtoReplyStatus::Confirmed ||
        parsed.status == PortProtoReplyStatus::Refused) {
        return parsed.banner;
    }
    return {};
}

std::string port_probe_postgres_banner(const std::string& ip, int port, int timeout_ms) {
    if (port_is_cancelled()) return {};
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(std::max(1, timeout_ms));

    static const uint8_t kPgStartupV3[] = {
        0x00, 0x00, 0x00, 0x29,
        0x00, 0x03, 0x00, 0x00,
        'u', 's', 'e', 'r', 0x00, 'p', 'o', 's', 't', 'g', 'r', 'e', 's', 0x00,
        'd', 'a', 't', 'a', 'b', 'a', 's', 'e', 0x00, 'p', 'o', 's', 't', 'g', 'r', 'e', 's', 0x00,
        0x00
    };

    auto read_be32 = [](const std::string& s, size_t off) -> uint32_t {
        return (static_cast<uint32_t>(static_cast<uint8_t>(s[off])) << 24U) |
               (static_cast<uint32_t>(static_cast<uint8_t>(s[off + 1U])) << 16U) |
               (static_cast<uint32_t>(static_cast<uint8_t>(s[off + 2U])) << 8U) |
               static_cast<uint32_t>(static_cast<uint8_t>(s[off + 3U]));
    };

    {
        FdGuard sock(port_tcp_socket(ip));
        if (sock.get() < 0) return {};
        if (!tcp_connect_until(ip, port, deadline, sock.get())) return {};

        if (!tcp_send_all_until(sock.get(), kPgStartupV3, sizeof(kPgStartupV3), deadline)) return {};

        std::string resp;
        const bool recv_ok = tcp_recv_until(sock.get(), resp, 2048U, deadline, [&](const std::string& s) {
            if (s.empty()) return false;
            const uint8_t tag = static_cast<uint8_t>(s[0]);
            if (tag != 'E' && tag != 'R') return true;
            if (s.size() < 5U) return false;
            const uint32_t mlen = read_be32(s, 1U);
            if (mlen < 4U || mlen > 32768U) return true;
            const size_t first_end = 1U + static_cast<size_t>(mlen);
            if (s.size() < first_end) return false;
            if (tag == 'E') return true;
            if (mlen < 8U) return true;
            const uint32_t auth_type = read_be32(s, 5U);
            if (auth_type != 0U) return true;

            size_t pos = first_end;
            while (pos + 5U <= s.size()) {
                const uint8_t stag = static_cast<uint8_t>(s[pos]);
                const uint32_t slen = read_be32(s, pos + 1U);
                if (slen < 4U || slen > 32768U) return true;
                const size_t send_pos = pos + 1U + static_cast<size_t>(slen);
                if (s.size() < send_pos) return false;
                if (stag == 'Z' || stag == 'E') return true;
                if (stag == 'S' && send_pos > pos + 5U &&
                    s.compare(pos + 5U, 15U, "server_version\0", 15U) == 0) {
                    return true;
                }
                pos = send_pos;
            }
            return false;
        });

        // Cancellation can interrupt an optional follow-up after the first complete frame.
        if (port_is_cancelled()) {
            if (resp.size() < 5U || read_be32(resp, 1U) > resp.size() - 1U) return {};
        } else if (!recv_ok && !resp.empty()) {
            return {};
        }

        if (resp.size() >= 5U && (resp[0] == 'E' || resp[0] == 'R')) {
            std::string parsed = port_parse_postgres_response(
                reinterpret_cast<const uint8_t*>(resp.data()), resp.size());
            if (!parsed.empty()) return parsed;
        }
        if (!resp.empty()) return {};
    }

    // Fallback for strict SSLRequest-only proxies if StartupMessage got immediate EOF.
    if (port_is_cancelled() || remaining_ms_until(deadline) <= 0) return {};
    static const uint8_t kPgSslRequest[] = {
        0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f
    };
    FdGuard ssl_sock(port_tcp_socket(ip));
    if (ssl_sock.get() < 0) return {};
    if (!tcp_connect_until(ip, port, deadline, ssl_sock.get())) return {};
    if (!tcp_send_all_until(ssl_sock.get(), kPgSslRequest, sizeof(kPgSslRequest), deadline)) return {};

    std::string ssl_resp;
    if (!tcp_recv_until(ssl_sock.get(), ssl_resp, 512U, deadline, [&](const std::string& s) {
            if (s.empty()) return false;
            if (s[0] == 'S' || s[0] == 'N') return true;
            if (s[0] != 'E') return true;
            if (s.size() < 5U) return false;
            const uint32_t mlen = read_be32(s, 1U);
            return mlen < 4U || mlen > 32768U || s.size() >= 1U + static_cast<size_t>(mlen);
        })) {
        return {};
    }
    return port_parse_postgres_response(
        reinterpret_cast<const uint8_t*>(ssl_resp.data()), ssl_resp.size());
}

bool port_tls_support_compiled() {
#ifdef HAVE_OPENSSL
    return true;
#else
    return false;
#endif
}

TLSInfo port_inspect_tls(const std::string& ip, int port, int timeout_ms, const std::string& sni_host) {
    TLSInfo tls{};
#ifdef HAVE_OPENSSL
    if (port < 1 || port > 65535 || port_is_cancelled()) return tls;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, timeout_ms));

    FdGuard sock(port_tcp_socket(ip));
    if (sock.get() < 0) return tls;
    if (!tcp_connect_until(ip, port, deadline, sock.get())) return tls;

    SSL_CTX_ptr ctx;
    SSL_ptr ssl;
    if (!tls_handshake_on_socket(sock.get(), ctx, ssl, tls, ip, port, deadline, sni_host))
        return tls;
    safe_ssl_shutdown(ssl.get());
#else
    (void)ip;
    (void)port;
    (void)timeout_ms;
    (void)sni_host;
    warn_no_openssl_once();
#endif
    return tls;
}

bool port_resolve_tls_redirect(const std::string& location,
                               const std::string& base_host,
                               int base_port,
                               const std::string& current_path,
                               std::string& next_path_out) {
    next_path_out.clear();
    if (!InputGuard::is_valid_port(base_port)) return false;
    if (!InputGuard::is_valid_ipv6(unwrap_ipv6_brackets(base_host)) &&
        !InputGuard::is_valid_ipv4(base_host) &&
        !InputGuard::is_valid_dns_hostname(base_host, true)) return false;

    const size_t first = location.find_first_not_of(" \t");
    if (first == std::string::npos) return false;
    const size_t last = location.find_last_not_of(" \t");
    std::string loc = location.substr(first, last - first + 1U);
    if (loc.size() > kMaxRedirectLocationBytes ||
        std::any_of(loc.begin(), loc.end(), is_unsafe_redirect_byte)) return false;

    const size_t hash_pos = loc.find('#');
    if (hash_pos != std::string::npos) loc.erase(hash_pos);
    if (loc.empty()) return false;

    const size_t delim = loc.find_first_of("/?");
    const size_t colon = loc.find(':');
    if (colon != std::string::npos && (delim == std::string::npos || colon < delim)) {
        if (colon == 0U || !std::isalpha(static_cast<unsigned char>(loc[0]))) return false;
        for (size_t i = 1U; i < colon; ++i) {
            const unsigned char c = static_cast<unsigned char>(loc[i]);
            if (!std::isalnum(c) && c != '+' && c != '-' && c != '.') return false;
        }
        if (lower_copy(loc.substr(0U, colon)) != "https") return false;
        if (loc.compare(colon, 3U, "://") != 0) return false;

        std::string parsed_host;
        int parsed_port = 0;
        std::string parsed_path;
        if (!parse_https_authority_and_path(loc.substr(colon + 3U),
                                            parsed_host, parsed_port, parsed_path)) {
            return false;
        }
        if (parsed_port != base_port || !same_tls_redirect_host(parsed_host, base_host)) {
            return false;
        }
        next_path_out = std::move(parsed_path);
        return true;
    }

    if (loc.rfind("//", 0) == 0) {
        std::string parsed_host;
        int parsed_port = 0;
        std::string parsed_path;
        if (!parse_https_authority_and_path(loc.substr(2U),
                                            parsed_host, parsed_port, parsed_path)) {
            return false;
        }
        if (parsed_port != base_port || !same_tls_redirect_host(parsed_host, base_host)) {
            return false;
        }
        next_path_out = std::move(parsed_path);
        return true;
    }

    if (loc[0] == '/') {
        next_path_out = std::move(loc);
        return true;
    }

    if (!is_unambiguous_redirect_path(current_path)) return false;
    std::string base_p = current_path;
    const size_t q = base_p.find('?');
    if (q != std::string::npos) base_p.erase(q);

    if (loc[0] == '?') {
        next_path_out = base_p + loc;
        return true;
    }

    const size_t last_slash = base_p.rfind('/');
    const std::string dir = (last_slash == std::string::npos)
                                ? "/"
                                : base_p.substr(0U, last_slash + 1U);
    next_path_out = dir + loc;
    return true;
}

TlsHttpResult port_probe_tls_http(const std::string& ip, int port, int timeout_ms,
                                  const std::string& sni_host, int max_redirects) {
    TlsHttpResult result{};
#ifdef HAVE_OPENSSL
    if (port < 1 || port > 65535 || port_is_cancelled()) return result;

    const auto overall_deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, timeout_ms));

    const std::string normalized_sni = port_normalize_sni_host(sni_host);
    const std::string base_host = !normalized_sni.empty() ? normalized_sni : ip;
    const int connect_port = port;
    const std::string http_host = resolve_http_host_value(ip, base_host, connect_port, true);
    const int max_hops = std::max(0, max_redirects);
    std::string path = "/";
    std::unordered_set<std::string> visited_paths;
    visited_paths.insert(path);

    for (int hop = 0; hop <= max_hops; ++hop) {
        if (port_is_cancelled() || remaining_ms_until(overall_deadline) <= 0) break;

        FdGuard sock(port_tcp_socket(ip));
        if (sock.get() < 0) break;
        if (!tcp_connect_until(ip, connect_port, overall_deadline, sock.get())) break;

        SSL_CTX_ptr ctx;
        SSL_ptr ssl;
        TLSInfo hop_tls;
        if (!tls_handshake_on_socket(sock.get(), ctx, ssl, hop_tls, ip, connect_port,
                                     overall_deadline, normalized_sni))
            break;

        if (hop == 0) {
            result.tls = hop_tls;
            result.tls_ok = !hop_tls.tls_version.empty() || !hop_tls.cn.empty();
        }

        const std::string log_ctx =
            "port=" + std::to_string(connect_port) +
            " sni=" + (normalized_sni.empty() ? std::string("<none>") : normalized_sni);
        const std::string req = build_http_get_request(path, http_host, connect_port, true);
        if (!ssl_write_all_until(ssl.get(), sock.get(), req, overall_deadline, log_ctx))
            break;

        std::string raw;
        if (!ssl_read_http_response_until(ssl.get(), sock.get(), raw, overall_deadline,
                                          kMaxHttpResponseBytes))
            break;
        const auto head = parse_http_head(raw);
        if (head.state != HttpHeadState::Complete) break;

        HttpInfo hop_http;
        publish_http_response(raw, head, hop_http);
        safe_ssl_shutdown(ssl.get());

        result.http = std::move(hop_http);
        result.http_ok = true;

        // Publish the final observation without opening a new request after a 1xx response.
        if (head.had_informational || !is_redirect_status(head.status_code) || hop >= max_hops)
            break;

        std::string next_path;
        if (!port_resolve_tls_redirect(result.http.redirect_location, base_host, connect_port,
                                       path, next_path))
            break;

        if (!visited_paths.insert(next_path).second)
            break;

        path = std::move(next_path);
    }
#else
    (void)ip;
    (void)port;
    (void)timeout_ms;
    (void)sni_host;
    (void)max_redirects;
    warn_no_openssl_once();
#endif
    return result;
}

HttpInfo port_probe_http(const std::string& ip, int port, int timeout_ms, bool aggressive,
                         const std::string& host_header) {
    HttpInfo info{};
    if (port_is_cancelled() || port_is_tls_candidate(port)) return info;

    const int effective_timeout_ms = std::max(1, timeout_ms);
    const auto overall_deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(effective_timeout_ms);

    FdGuard sock(port_tcp_socket(ip));
    if (sock.get() < 0) return info;
    if (!tcp_connect_until(ip, port, overall_deadline, sock.get())) return info;

    const std::string host = resolve_http_host_value(ip, host_header, port, false);
    const std::string req = build_http_get_request("/", host, port, false);
    if (!tcp_send_all_until(sock.get(), req.data(), req.size(), overall_deadline)) return info;

    const auto head = collect_http_main_observation(
        [&](short& revents) { return port_poll_until(sock.get(), POLLIN, overall_deadline, &revents); },
        [fd = sock.get()](char* buf, size_t want, int& err_out) -> ssize_t {
            const ssize_t n = recv(fd, buf, want, 0);
            if (n < 0) err_out = errno;
            return n;
        },
        info);

    if (aggressive && !head.had_informational && !port_is_cancelled() &&
        (info.status_code == 200 || info.status_code == 403 || info.status_code == 401)) {
        const std::vector<std::string> paths = {
            "/.git/HEAD", "/admin", "/.env", "/api/v1", "/swagger-ui.html"
        };
        for (size_t idx = 0U; idx < paths.size(); ++idx) {
            if (port_is_cancelled()) break;
            const int rem = remaining_ms_until(overall_deadline);
            if (rem <= 0) break;

            const int paths_left = static_cast<int>(paths.size() - idx);
            const int path_budget_ms = std::min(1000, std::max(1, rem / paths_left));
            const auto path_deadline = std::min(
                overall_deadline,
                std::chrono::steady_clock::now() + std::chrono::milliseconds(path_budget_ms));

            const std::string& path = paths[idx];
            FdGuard psock(port_tcp_socket(ip));
            if (psock.get() < 0) continue;
            if (!tcp_connect_until(ip, port, path_deadline, psock.get())) continue;

            const std::string preq = build_http_get_request(path, host, port, false);
            if (!tcp_send_all_until(psock.get(), preq.data(), preq.size(), path_deadline)) continue;

            (void)collect_http_path_observation(
                path,
                [&](short& revents) {
                    return port_poll_until(psock.get(), POLLIN, path_deadline, &revents);
                },
                [fd = psock.get()](char* buf, size_t want, int& err_out) -> ssize_t {
                    const ssize_t n = recv(fd, buf, want, 0);
                    if (n < 0) err_out = errno;
                    return n;
                },
                info);
        }
    }

    return info;
}

void port_collect_http_main_response(PortHttpStreamOps& stream,
                                     HttpInfo& info,
                                     bool* allow_aggressive_paths_out) {
    const auto head = collect_http_main_observation(
        [&](short& revents) { return stream.wait_readable(revents); },
        [&](char* buf, size_t want, int& err_out) { return stream.recv_bytes(buf, want, err_out); },
        info);
    if (allow_aggressive_paths_out) {
        *allow_aggressive_paths_out =
            !head.had_informational &&
            (info.status_code == 200 || info.status_code == 403 || info.status_code == 401);
    }
}

bool port_collect_http_path_response(const std::string& path,
                                     PortHttpStreamOps& stream,
                                     HttpInfo& info) {
    return collect_http_path_observation(
        path,
        [&](short& revents) { return stream.wait_readable(revents); },
        [&](char* buf, size_t want, int& err_out) { return stream.recv_bytes(buf, want, err_out); },
        info);
}

void print_port_http_enrichment(const HttpInfo& http) {
    if (http.status_code <= 0) return;

    print_detail_prefix("http");
    std::cout << http.status_code;
    if (!http.redirect_location.empty())
        std::cout << " -> " << sanitize_display(http.redirect_location);
    if (!http.server.empty())
        std::cout << " | Server: " << sanitize_display(http.server);
    if (!http.title.empty())
        std::cout << " | Title: " << sanitize_display(http.title);
    std::cout << RESET << "\n";

    if (!http.interesting_paths.empty()) {
        print_detail_prefix("paths");
        size_t limit = std::min(http.interesting_paths.size(), size_t{5});
        for (size_t i = 0; i < limit; ++i) {
            if (i > 0) std::cout << ", ";
            std::cout << sanitize_display(http.interesting_paths[i]);
        }
        if (http.interesting_paths.size() > limit) std::cout << ", ...";
        std::cout << RESET << "\n";
    }

    print_detail_prefix("headers");
    std::cout
              << "HSTS=" << (http.hsts ? "yes" : "no")
              << " CSP=" << (http.csp ? "yes" : "no")
              << " X-Frame=" << (http.x_frame ? "yes" : "no")
              << RESET << "\n";
}

void print_port_powered_by_line(const HttpInfo& http) {
    if (http.powered_by.empty()) return;
    print_detail_prefix("stack");
    std::cout << sanitize_display(http.powered_by) << RESET << "\n";
}

void print_port_stack_disclosures(const ScanResults& r) {
    std::vector<std::pair<int, std::string>> rows;
    for (const auto& pr : r.open_ports) {
        if (!pr.http_port || pr.http.powered_by.empty()) continue;
        rows.push_back({pr.port, pr.http.powered_by});
    }
    if (rows.empty()) return;

    print_section("STACK DISCLOSURES");
    for (const auto& row : rows) {
        std::cout << BLOOD_RED << "  " << WHITE << std::left << std::setw(8) << row.first
                  << sanitize_display(row.second) << RESET << "\n";
    }
}

void print_port_tls_enrichment(const TLSInfo& tls) {
    if (tls.tls_version.empty() && tls.cn.empty() && tls.cipher.empty()) return;

    if (!tls.tls_version.empty() || !tls.cipher.empty()) {
        print_detail_prefix("tls");
        if (!tls.tls_version.empty()) std::cout << sanitize_display(tls.tls_version);
        if (!tls.cipher.empty()) {
            if (!tls.tls_version.empty()) std::cout << " / ";
            std::cout << sanitize_display(tls.cipher);
        }
        std::cout << RESET << "\n";
    }

    if (!tls.cn.empty() || !tls.issuer.empty() || !tls.expiry.empty() || tls.expired || tls.self_signed) {
        print_detail_prefix("cert");
        if (!tls.cn.empty()) std::cout << "CN=" << sanitize_display(tls.cn);
        if (!tls.issuer.empty()) std::cout << " | Issuer: " << sanitize_display(tls.issuer);
        if (!tls.expiry.empty()) std::cout << " | exp: " << sanitize_display(tls.expiry);
        if (tls.expired) std::cout << " (expired)";
        if (tls.self_signed) std::cout << " (self-signed)";
        std::cout << RESET << "\n";
    }

    if (!tls.sans.empty()) {
        print_detail_prefix("sans");
        size_t limit = std::min(tls.sans.size(), size_t{8});
        for (size_t i = 0; i < limit; ++i) {
            if (i) std::cout << ", ";
            std::cout << sanitize_display(tls.sans[i]);
        }
        if (tls.sans.size() > 8) std::cout << ", ...";
        std::cout << RESET << "\n";
    }
}

std::vector<std::string> port_format_tls_summary_lines(const TLSInfo& tls) {
    std::vector<std::string> lines;
    if (!tls.tls_version.empty() || !tls.cipher.empty()) {
        std::string line = "protocol: ";
        if (!tls.tls_version.empty()) line += sanitize_display(tls.tls_version);
        if (!tls.cipher.empty()) {
            if (!tls.tls_version.empty()) line += " / ";
            line += sanitize_display(tls.cipher);
        }
        lines.push_back(std::move(line));
    }
    if (!tls.cn.empty()) {
        lines.push_back("subject: CN=" + sanitize_display(tls.cn));
    }
    if (!tls.issuer.empty()) {
        lines.push_back("issuer: " + sanitize_display(tls.issuer));
    }
    if (!tls.expiry.empty() || tls.expired || tls.self_signed) {
        std::string line = "notAfter: " + (tls.expiry.empty() ? std::string("unknown") : sanitize_display(tls.expiry));
        if (tls.expired) line += " (expired)";
        if (tls.self_signed) line += " (self-signed)";
        lines.push_back(std::move(line));
    }
    return lines;
}

std::vector<std::string> port_build_openssl_sclient_args(const std::string& ip, int port,
                                                         const std::string& sni_host) {
    const int bounded_port = std::clamp(port, 1, 65535);
    std::vector<std::string> args = {
        "openssl", "s_client", "-connect",
        InputGuard::format_http_host(ip) + ":" + std::to_string(bounded_port)
    };
    const std::string norm_sni = port_normalize_sni_host(sni_host);
    if (!norm_sni.empty()) {
        args.push_back("-servername");
        args.push_back(norm_sni);
    }
    return args;
}

#include "subdomain_common.hpp"
#include "../include/security.hpp"
#include "../include/user_agents.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <chrono>
#include <curl/curl.h>
#include <cstring>
#include <limits>
#include <memory>
#include <nlohmann/json.hpp>
#include <sys/socket.h>
#include <thread>
#include <utility>

std::string sanitize_subdomain_text(const std::string& value, std::size_t limit) {
    auto single_line = value;
    for (auto& byte : single_line) if (byte == '\n' || byte == '\r' || byte == '\t') byte = ' ';
    const auto clean = InputGuard::sanitize_output(single_line, limit);
    const auto encoded = nlohmann::json(clean).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    auto text = nlohmann::json::parse(encoded).get<std::string>();
    if (text.size() > limit) {
        text.resize(limit);
        while (!text.empty() && (static_cast<unsigned char>(text.back()) & 0xc0) == 0x80) text.pop_back();
        if (!text.empty() && static_cast<unsigned char>(text.back()) >= 0xc0) text.pop_back();
    }
    return text;
}

void subdomain_warning(const std::string& message) {
    if (g_cancel_token.cancelled.load(std::memory_order_relaxed)) return;
    const auto text = sanitize_subdomain_text(message, 1024);
    std::lock_guard<std::mutex> lock(g_result_mtx);
    if (g_result.warnings.size() >= 64 || std::find(g_result.warnings.begin(), g_result.warnings.end(), text) != g_result.warnings.end()) return;
    g_result.warnings.push_back(text);
}

void http_jitter() {
    std::uniform_int_distribution<int> delay(5, 40);
    if (!g_cancel_token.cancelled.load(std::memory_order_relaxed))
        std::this_thread::sleep_for(std::chrono::milliseconds(delay(tl_rng)));
}

namespace {
bool public_http_peer(const curl_sockaddr& peer) {
    if (peer.family == AF_INET && peer.addrlen == sizeof(sockaddr_in)) {
        sockaddr_in address{};
        std::memcpy(&address, &peer.addr, sizeof(address));
        const auto ip = ntohl(address.sin_addr.s_addr);
        const auto first = ip >> 24;
        const auto second = (ip >> 16) & 0xff;
        const auto prefix = ip >> 8;
        return first != 0 && first != 10 && first != 127 && first < 224 &&
            !(first == 100 && second >= 64 && second <= 127) &&
            !(first == 169 && second == 254) &&
            !(first == 172 && second >= 16 && second <= 31) &&
            !(first == 192 && second == 168) &&
            !(first == 198 && (second == 18 || second == 19)) &&
            prefix != 0xc00000 && prefix != 0xc00002 && prefix != 0xc05863 &&
            prefix != 0xc63364 && prefix != 0xcb0071;
    }
    if (peer.family == AF_INET6 && peer.addrlen == sizeof(sockaddr_in6)) {
        sockaddr_in6 address{};
        std::memcpy(&address, &peer.addr, sizeof(address));
        const auto* bytes = address.sin6_addr.s6_addr;
        // Allow global unicast and reject special-purpose and documentation prefixes.
        return (bytes[0] & 0xe0) == 0x20 &&
            !(bytes[0] == 0x20 && bytes[1] == 0x01 &&
              (bytes[2] < 2 || (bytes[2] == 0x0d && bytes[3] == 0xb8))) &&
            !(bytes[0] == 0x20 && bytes[1] == 0x02) &&
            !(bytes[0] == 0x3f && bytes[1] == 0xff && (bytes[2] & 0xf0) == 0);
    }
    return false;
}

curl_socket_t open_public_http_socket(void*, curlsocktype purpose, curl_sockaddr* peer) {
    if (purpose != CURLSOCKTYPE_IPCXN || !public_http_peer(*peer)) return CURL_SOCKET_BAD;
    return socket(peer->family, peer->socktype | SOCK_CLOEXEC, peer->protocol);
}

struct Transfer {
    CurlResponse response;
    std::size_t body_limit = 1024 * 1024, header_limit = 64 * 1024;
    std::size_t body_bytes = 0, header_bytes = 0;
    bool target = false, final_header_block = false;
    std::optional<std::chrono::steady_clock::time_point> deadline;
};

bool transfer_stopped(Transfer& transfer) {
    if (g_cancel_token.cancelled.load(std::memory_order_relaxed)) {
        transfer.response.cancelled = true;
        return true;
    }
    if (transfer.deadline && std::chrono::steady_clock::now() >= *transfer.deadline) {
        transfer.response.timed_out = true;
        return true;
    }
    return false;
}

std::size_t body_callback(char* data, std::size_t size, std::size_t count, void* opaque) {
    auto& transfer = *static_cast<Transfer*>(opaque);
    if (size && count > std::numeric_limits<std::size_t>::max() / size) { transfer.response.truncated = true; return 0; }
    const auto bytes = size * count;
    if (transfer_stopped(transfer)) return 0;
    const auto available = transfer.body_limit - transfer.body_bytes;
    const auto captured = std::min(bytes, available);
    if (bytes > available && !transfer.target) { transfer.response.truncated = true; return 0; }
    try { transfer.response.body.append(data, captured); }
    catch (...) { transfer.response.callback_failed = true; return 0; }
    transfer.body_bytes += captured;
    if (captured != bytes) { transfer.response.truncated = true; return 0; }
    return bytes;
}

std::size_t header_callback(char* data, std::size_t size, std::size_t count, void* opaque) {
    auto& transfer = *static_cast<Transfer*>(opaque);
    if (size && count > std::numeric_limits<std::size_t>::max() / size) { transfer.response.truncated = true; transfer.response.headers_complete = false; return 0; }
    const auto bytes = size * count;
    if (transfer_stopped(transfer)) return 0;
    if (bytes > transfer.header_limit - transfer.header_bytes) { transfer.response.truncated = true; transfer.response.headers_complete = false; return 0; }
    transfer.header_bytes += bytes;
    const bool status_line = bytes >= 5 && std::memcmp(data, "HTTP/", 5) == 0;
    // Trailer fields are bounded but must not replace the original response metadata.
    if (transfer.response.headers_complete && !status_line) return bytes;
    if (status_line) {
        transfer.response.headers.clear();
        transfer.response.body.clear();
        transfer.response.headers_complete = false;
        const auto* space = static_cast<const char*>(std::memchr(data, ' ', bytes));
        transfer.final_header_block = space && static_cast<std::size_t>(space - data) + 3 < bytes &&
            ((space[1] >= '2' && space[1] <= '9') || (space[1] == '1' && space[2] == '0' && space[3] == '1'));
    }
    try { transfer.response.headers.append(data, bytes); }
    catch (...) { transfer.response.callback_failed = true; transfer.response.headers_complete = false; return 0; }
    if ((bytes == 2 && data[0] == '\r' && data[1] == '\n') || (bytes == 1 && data[0] == '\n'))
        transfer.response.headers_complete = transfer.final_header_block;
    return bytes;
}

int progress_callback(void* opaque, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
    return transfer_stopped(*static_cast<Transfer*>(opaque)) ? 1 : 0;
}

CurlResponse request(const std::string& url, const std::string& host, const std::string& ua, int timeout_s,
                     const std::vector<std::string>& headers, SubdomainHttpMode mode,
                     const std::string* post = nullptr, const std::string& credentials = "", bool head = false,
                     std::optional<std::chrono::steady_clock::time_point> deadline = std::nullopt,
                     const std::vector<std::string>& addresses = {}, bool restrict_unpinned = false) {
    Transfer transfer;
    transfer.deadline = deadline;
    transfer.response.requested_url = url;
    transfer.response.method = post ? "POST" : head ? "HEAD" : "GET";
    if (mode == SubdomainHttpMode::TargetProbe) { transfer.body_limit = 50000; transfer.target = true; }
    if (g_cancel_token.cancelled.load(std::memory_order_relaxed)) {
        transfer.response.cancelled = true;
        transfer.response.error = "cancelled";
        return transfer.response;
    }
    if (!InputGuard::is_safe_url(url) || (!host.empty() && !InputGuard::is_valid_host(host))) {
        transfer.response.error = "invalid HTTP URL or host";
        return transfer.response;
    }
    long timeout_ms = static_cast<long>(std::clamp(timeout_s, 1, 60)) * 1000;
    if (deadline) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            *deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) {
            transfer.response.timed_out = true;
            transfer.response.transport_code = static_cast<int>(CURLE_OPERATION_TIMEDOUT);
            transfer.response.error = "HTTP deadline exceeded";
            return transfer.response;
        }
        timeout_ms = static_cast<long>(std::min<long long>(timeout_ms, remaining));
    }
    // Lists must outlive the easy handle that references them.
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> fields(nullptr, &curl_slist_free_all);
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> resolve(nullptr, &curl_slist_free_all);
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> owner(curl_easy_init(), &curl_easy_cleanup);
    CURL* handle = owner.get();
    if (!handle) { transfer.response.error = "cannot initialize HTTP client"; return transfer.response; }
    if (restrict_unpinned && addresses.empty() &&
        (curl_easy_setopt(handle, CURLOPT_PROXY, "") != CURLE_OK ||
         curl_easy_setopt(handle, CURLOPT_OPENSOCKETFUNCTION, open_public_http_socket) != CURLE_OK)) {
        transfer.response.error = "cannot restrict HTTP destination";
        return transfer.response;
    }
    for (const auto& header : headers) {
        if (header.find_first_of("\r\n") != std::string::npos || header.find('\0') != std::string::npos) {
            transfer.response.error = "invalid HTTP header";
            return transfer.response;
        }
        auto* next = curl_slist_append(fields.get(), header.c_str());
        if (!next) {
            transfer.response.error = "cannot allocate HTTP headers";
            return transfer.response;
        }
        fields.release();
        fields.reset(next);
    }
    if (!addresses.empty()) {
        if (addresses.size() > 256) { transfer.response.error = "too many pinned addresses"; return transfer.response; }
        std::unique_ptr<CURLU, decltype(&curl_url_cleanup)> parsed(curl_url(), &curl_url_cleanup);
        if (!parsed || curl_url_set(parsed.get(), CURLUPART_URL, url.c_str(), 0) != CURLUE_OK) {
            transfer.response.error = "cannot parse pinned URL"; return transfer.response;
        }
        char* raw_host = nullptr;
        char* raw_port = nullptr;
        const auto host_status = curl_url_get(parsed.get(), CURLUPART_HOST, &raw_host, 0);
        const auto port_status = curl_url_get(parsed.get(), CURLUPART_PORT, &raw_port, CURLU_DEFAULT_PORT);
        std::unique_ptr<char, decltype(&curl_free)> url_host(raw_host, &curl_free), url_port(raw_port, &curl_free);
        if (host_status != CURLUE_OK || port_status != CURLUE_OK || !url_host || !url_port) {
            transfer.response.error = "cannot parse pinned URL host or port"; return transfer.response;
        }
        // Pinned probes require a DNS name: libcurl can bypass resolve entries for IP literals.
        std::string hostname(url_host.get());
        if (hostname.size() >= 2 && hostname.front() == '[' && hostname.back() == ']')
            hostname = hostname.substr(1, hostname.size() - 2);
        unsigned char host_bytes[16];
        if (inet_pton(AF_INET, hostname.c_str(), host_bytes) == 1 ||
            inet_pton(AF_INET6, hostname.c_str(), host_bytes) == 1) {
            transfer.response.error = "pinned HTTP request requires a DNS hostname"; return transfer.response;
        }
        std::string entry = std::string(url_host.get()) + ":" + url_port.get() + ":";
        for (std::size_t i = 0; i < addresses.size(); ++i) {
            unsigned char bytes[16];
            const auto& address = addresses[i];
            if (address.find('\0') != std::string::npos) { transfer.response.error = "invalid pinned address"; return transfer.response; }
            const bool ipv4 = inet_pton(AF_INET, address.c_str(), bytes) == 1;
            const bool ipv6 = inet_pton(AF_INET6, address.c_str(), bytes) == 1;
            if (!ipv4 && !ipv6) { transfer.response.error = "invalid pinned address"; return transfer.response; }
            if (i) entry += ',';
            entry += ipv6 ? "[" + address + "]" : address;
        }
        resolve.reset(curl_slist_append(nullptr, entry.c_str()));
        if (!resolve || curl_easy_setopt(handle, CURLOPT_RESOLVE, resolve.get()) != CURLE_OK ||
            curl_easy_setopt(handle, CURLOPT_PROXY, "") != CURLE_OK) {
            transfer.response.error = "cannot configure pinned HTTP request"; return transfer.response;
        }
        transfer.response.dns_pinned = true;
    }
    curl_easy_setopt(handle, CURLOPT_URL, url.c_str());
    curl_easy_setopt(handle, CURLOPT_USERAGENT, ua.c_str());
    curl_easy_setopt(handle, CURLOPT_HTTPHEADER, fields.get());
    curl_easy_setopt(handle, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(handle, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(handle, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(handle, CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L);
    curl_easy_setopt(handle, CURLOPT_MAXREDIRS, 3L);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(handle, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(handle, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(handle, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
    curl_easy_setopt(handle, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
#endif
    curl_easy_setopt(handle, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(handle, CURLOPT_CONNECTTIMEOUT_MS, std::min(timeout_ms, 3000L));
    curl_easy_setopt(handle, CURLOPT_NOSIGNAL, 1L);
    if (!head && mode == SubdomainHttpMode::Verified) curl_easy_setopt(handle, CURLOPT_MAXFILESIZE_LARGE, static_cast<curl_off_t>(transfer.body_limit));
    curl_easy_setopt(handle, CURLOPT_ACCEPT_ENCODING, "");
    curl_easy_setopt(handle, CURLOPT_HEADERFUNCTION, header_callback);
    curl_easy_setopt(handle, CURLOPT_HEADERDATA, &transfer);
    curl_easy_setopt(handle, CURLOPT_WRITEFUNCTION, body_callback);
    curl_easy_setopt(handle, CURLOPT_WRITEDATA, &transfer);
    curl_easy_setopt(handle, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(handle, CURLOPT_XFERINFOFUNCTION, progress_callback);
    curl_easy_setopt(handle, CURLOPT_XFERINFODATA, &transfer);
    if (head) curl_easy_setopt(handle, CURLOPT_NOBODY, 1L);
    if (post) {
        curl_easy_setopt(handle, CURLOPT_POSTFIELDS, post->data());
        curl_easy_setopt(handle, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(post->size()));
    }
    if (!credentials.empty()) curl_easy_setopt(handle, CURLOPT_USERPWD, credentials.c_str());
    const auto result = curl_easy_perform(handle);
    transfer.response.transport_code = static_cast<int>(result);
    transfer.response.cancelled = transfer.response.cancelled || g_cancel_token.cancelled.load(std::memory_order_relaxed);
    transfer.response.timed_out = transfer.response.timed_out || result == CURLE_OPERATION_TIMEDOUT;
    transfer.response.truncated = transfer.response.truncated || result == CURLE_FILESIZE_EXCEEDED;
    long code = 0;
    curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &code);
    char* effective = nullptr;
    if (curl_easy_getinfo(handle, CURLINFO_EFFECTIVE_URL, &effective) == CURLE_OK && effective)
        transfer.response.effective_url = effective;
    char* primary_ip = nullptr;
    if (curl_easy_getinfo(handle, CURLINFO_PRIMARY_IP, &primary_ip) == CURLE_OK && primary_ip)
        transfer.response.primary_ip = primary_ip;
    if (code == 101 || code >= 200) transfer.response.http_code = code;
    transfer.response.body_complete = result == CURLE_OK && !transfer.response.cancelled &&
        !transfer.response.truncated && !transfer.response.callback_failed && transfer.response.headers_complete;
    transfer.response.success = transfer.response.body_complete && code >= 200 && code < 300;
    if (!transfer.response.body_complete) {
        transfer.response.error = transfer.response.cancelled ? "cancelled" : transfer.response.callback_failed ? "cannot buffer HTTP response" :
            transfer.response.timed_out && deadline ? "HTTP deadline exceeded" :
            transfer.response.truncated ? "HTTP response exceeded the capture limit" :
            result != CURLE_OK ? curl_easy_strerror(result) : "incomplete HTTP headers";
    }
    return transfer.response;
}
}

CurlResponse libcurl_get(const std::string& url, const std::string& host, const std::string& ua, int timeout_s,
                         const std::vector<std::string>& headers, SubdomainHttpMode mode) {
    return request(url, host, ua, timeout_s, headers, mode);
}

CurlResponse libcurl_get_deadline(const std::string& url, std::chrono::steady_clock::time_point deadline,
                                 const std::vector<std::string>& addresses) {
    return request(url, "", random_ua(), 5, {}, SubdomainHttpMode::Verified, nullptr, "", false,
                   deadline, addresses, true);
}

CurlResponse libcurl_post(const std::string& url, const std::string& ua, int timeout_s,
                          const std::vector<std::string>& headers, const std::string& body,
                          const std::string& credentials) {
    return request(url, "", ua, timeout_s, headers, SubdomainHttpMode::Verified, &body, credentials);
}

CurlResponse fast_probe(const std::string& sub, int timeout_s, bool head, const std::vector<std::string>& addresses) {
    auto host = sub;
    const auto colon = host.rfind(':');
    if (colon != std::string::npos && host.find(':') == colon) host.resize(colon);
    auto response = request("https://" + sub, host, random_ua(), timeout_s, {}, SubdomainHttpMode::TargetProbe, nullptr, "", head, std::nullopt, addresses);
    std::vector<SubdomainHttpObservation> attempts;
    attempts.push_back(response);
    if (!response.http_code && !response.cancelled) {
        response = request("http://" + sub, host, random_ua(), timeout_s, {}, SubdomainHttpMode::TargetProbe, nullptr, "", head, std::nullopt, addresses);
        attempts.push_back(response);
    }
    response.attempts = std::move(attempts);
    return response;
}

namespace {

std::string to_lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string trim_ascii_ws(const std::string& s) {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    const auto last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

bool is_token_char(char ch) {
    const auto c = static_cast<unsigned char>(ch);
    return std::isalnum(c) != 0 || c == '-' || c == '_' || c == '.';
}

bool is_cookie_attr(const std::string& name) {
    return name == "path" || name == "domain" || name == "expires" || name == "max-age" ||
           name == "samesite" || name == "secure" || name == "httponly" ||
           name == "priority" || name == "partitioned";
}

struct ParsedHttp {
    std::vector<std::pair<std::string, std::string>> headers;
    std::vector<std::string> cookie_names;

    bool has_header(const std::string& name) const {
        for (const auto& h : headers) if (h.first == name) return true;
        return false;
    }

    bool has_header_prefix(const std::string& prefix) const {
        for (const auto& h : headers) if (h.first.rfind(prefix, 0) == 0) return true;
        return false;
    }

    bool header_contains(const std::string& name, const std::string& substr) const {
        for (const auto& h : headers) {
            if (h.first == name && h.second.find(substr) != std::string::npos) return true;
        }
        return false;
    }

    bool header_has_token(const std::string& name, const std::string& token) const {
        if (token.empty()) return false;
        for (const auto& h : headers) {
            if (h.first != name) continue;
            std::size_t pos = 0;
            while ((pos = h.second.find(token, pos)) != std::string::npos) {
                const bool left_ok = pos == 0 || !is_token_char(h.second[pos - 1]);
                const std::size_t end = pos + token.size();
                const bool right_ok = end == h.second.size() || !is_token_char(h.second[end]);
                if (left_ok && right_ok) return true;
                pos += token.size();
            }
        }
        return false;
    }

    bool has_cookie_exact(const std::string& name) const {
        for (const auto& c : cookie_names) if (c == name) return true;
        return false;
    }

    bool has_cookie_prefix(const std::string& prefix) const {
        for (const auto& c : cookie_names) if (c.rfind(prefix, 0) == 0) return true;
        return false;
    }
};

ParsedHttp parse_http_context(const std::string& raw_headers, const std::string& raw_cookies) {
    ParsedHttp ctx;
    std::size_t start = 0;
    while (start < raw_headers.size()) {
        const auto nl = raw_headers.find('\n', start);
        const auto end = nl == std::string::npos ? raw_headers.size() : nl;
        std::string line = raw_headers.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const std::string lc_line = to_lower_ascii(line);
        if (lc_line.rfind("http/", 0) == 0) {
            // Keep only the final HTTP response block (discard proxy CONNECT / 1xx interim headers).
            ctx.headers.clear();
            ctx.cookie_names.clear();
        } else {
            const auto colon = lc_line.find(':');
            if (colon != std::string::npos) {
                const std::string name = trim_ascii_ws(lc_line.substr(0, colon));
                if (!name.empty() && name.find_first_of(" \t") == std::string::npos) {
                    const std::string val = trim_ascii_ws(lc_line.substr(colon + 1));
                    ctx.headers.emplace_back(name, val);
                    if (name == "set-cookie") {
                        const auto semi = val.find(';');
                        const std::string pair = val.substr(0, semi);
                        const auto eq = pair.find('=');
                        if (eq != std::string::npos) {
                            const std::string cname = trim_ascii_ws(pair.substr(0, eq));
                            if (!cname.empty()) ctx.cookie_names.push_back(cname);
                        }
                    }
                }
            }
        }
        if (nl == std::string::npos) break;
        start = nl + 1;
    }

    if (!raw_cookies.empty() && raw_cookies != raw_headers) {
        const std::string lc_cookies = to_lower_ascii(raw_cookies);
        if (lc_cookies.find("set-cookie:") != std::string::npos) {
            std::size_t pos = 0;
            while (pos < lc_cookies.size()) {
                const auto nl = lc_cookies.find('\n', pos);
                const auto end = nl == std::string::npos ? lc_cookies.size() : nl;
                std::string line = trim_ascii_ws(lc_cookies.substr(pos, end - pos));
                if (line.rfind("set-cookie:", 0) == 0) {
                    const std::string rest = trim_ascii_ws(line.substr(11));
                    const auto semi = rest.find(';');
                    const std::string pair = rest.substr(0, semi);
                    const auto eq = pair.find('=');
                    if (eq != std::string::npos) {
                        const std::string cname = trim_ascii_ws(pair.substr(0, eq));
                        if (!cname.empty()) ctx.cookie_names.push_back(cname);
                    }
                }
                if (nl == std::string::npos) break;
                pos = nl + 1;
            }
        } else {
            std::size_t pos = 0;
            while (pos < lc_cookies.size()) {
                const auto sep = lc_cookies.find_first_of(";\n", pos);
                const auto end = sep == std::string::npos ? lc_cookies.size() : sep;
                const std::string seg = lc_cookies.substr(pos, end - pos);
                const auto eq = seg.find('=');
                if (eq != std::string::npos) {
                    const std::string cname = trim_ascii_ws(seg.substr(0, eq));
                    if (!cname.empty() && cname.find_first_of(" \t:") == std::string::npos && !is_cookie_attr(cname)) {
                        ctx.cookie_names.push_back(cname);
                    }
                }
                if (sep == std::string::npos) break;
                pos = sep + 1;
            }
        }
    }

    std::sort(ctx.cookie_names.begin(), ctx.cookie_names.end());
    ctx.cookie_names.erase(std::unique(ctx.cookie_names.begin(), ctx.cookie_names.end()), ctx.cookie_names.end());
    return ctx;
}

std::string extract_html_generators(const std::string& body_lower) {
    std::string out;
    std::size_t cursor = 0;
    const std::size_t limit = body_lower.size();
    while (cursor < limit) {
        const auto lt = body_lower.find('<', cursor);
        if (lt == std::string::npos) break;
        if (lt + 5 >= limit || body_lower.compare(lt, 5, "<meta") != 0) {
            cursor = lt + 1;
            continue;
        }
        const unsigned char after = static_cast<unsigned char>(body_lower[lt + 5]);
        if (!std::isspace(after) && after != '>' && after != '/') {
            cursor = lt + 5;
            continue;
        }
        const auto gt = body_lower.find('>', lt + 5);
        const std::size_t tag_end = gt == std::string::npos ? limit : gt;
        std::size_t p = lt + 5;
        std::string meta_name;
        std::string meta_content;
        while (p < tag_end) {
            while (p < tag_end && (std::isspace(static_cast<unsigned char>(body_lower[p])) || body_lower[p] == '/')) ++p;
            const std::size_t attr_start = p;
            while (p < tag_end && !std::isspace(static_cast<unsigned char>(body_lower[p])) &&
                   body_lower[p] != '=' && body_lower[p] != '>') ++p;
            if (p == attr_start) { ++p; continue; }
            const std::string attr = body_lower.substr(attr_start, p - attr_start);
            while (p < tag_end && std::isspace(static_cast<unsigned char>(body_lower[p]))) ++p;
            if (p >= tag_end || body_lower[p] != '=') continue;
            ++p;
            while (p < tag_end && std::isspace(static_cast<unsigned char>(body_lower[p]))) ++p;
            if (p >= tag_end) break;
            std::string val;
            if (body_lower[p] == '"' || body_lower[p] == '\'') {
                const char q = body_lower[p++];
                const auto v_end = body_lower.find(q, p);
                const std::size_t end_idx = (v_end == std::string::npos || v_end > tag_end) ? tag_end : v_end;
                val = body_lower.substr(p, end_idx - p);
                p = end_idx < tag_end ? end_idx + 1 : tag_end;
            } else {
                const std::size_t v_start = p;
                while (p < tag_end && !std::isspace(static_cast<unsigned char>(body_lower[p]))) ++p;
                val = body_lower.substr(v_start, p - v_start);
            }
            if (attr == "name") meta_name = trim_ascii_ws(val);
            else if (attr == "content") meta_content = trim_ascii_ws(val);
        }
        if (meta_name == "generator" && !meta_content.empty()) {
            out += meta_content;
            out.push_back('\n');
        }
        cursor = tag_end < limit ? tag_end + 1 : limit;
    }
    return out;
}

struct WafSignal {
    enum Kind { HeaderExists, HeaderToken, HeaderContains, CookieExact, CookiePrefix, BodyPhrase };
    Kind kind;
    const char* key;
    const char* value;
    int weight;
    bool strong;
};

struct WafRule {
    const char* name;
    const char* confidence;
    std::vector<WafSignal> signals;
};

const std::vector<WafRule>& waf_db() {
    static const std::vector<WafRule> db = {
        {"Cloudflare", "high", {
            {WafSignal::HeaderExists,   "cf-ray",          "",                              2, true},
            {WafSignal::HeaderToken,    "server",          "cloudflare",                    1, false},
            {WafSignal::HeaderExists,   "cf-cache-status", "",                              1, false},
            {WafSignal::HeaderExists,   "cf-mitigated",    "",                              1, false},
            {WafSignal::CookieExact,    "cf_clearance",    "",                              2, true},
            {WafSignal::CookieExact,    "__cf_bm",         "",                              2, true},
            {WafSignal::CookieExact,    "__cfduid",        "",                              1, false},
            {WafSignal::BodyPhrase,     "",                "attention required! | cloudflare", 2, true},
            {WafSignal::BodyPhrase,     "",                "cloudflare ray id:",            2, true},
        }},
        {"Akamai", "high", {
            {WafSignal::HeaderExists,   "akamai-origin-hop",    "",                      2, true},
            {WafSignal::HeaderExists,   "x-akamai-transformed", "",                      2, true},
            {WafSignal::HeaderExists,   "akamai-grn",           "",                      2, true},
            {WafSignal::HeaderToken,    "server",               "akamaighost",           2, true},
            {WafSignal::HeaderExists,   "x-check-cacheable",    "",                      1, false},
            {WafSignal::CookieExact,    "ak_bmsc",              "",                      2, true},
            {WafSignal::CookieExact,    "bm_sz",                "",                      2, true},
            {WafSignal::BodyPhrase,     "",                     "access denied - akamai", 2, true},
        }},
        {"AWS WAF", "high", {
            {WafSignal::HeaderExists,   "x-amzn-waf-action", "",                              2, true},
            {WafSignal::HeaderContains, "x-amzn-errortype",  "webacl",                        2, true},
            {WafSignal::CookieExact,    "aws-waf-token",     "",                              2, true},
            {WafSignal::CookiePrefix,   "awswaf",            "",                              2, true},
            {WafSignal::BodyPhrase,     "",                  "request blocked by aws waf",    2, true},
        }},
        {"Imperva", "high", {
            {WafSignal::HeaderExists,   "x-iinfo",       "",                      2, true},
            {WafSignal::HeaderContains, "x-cdn",         "incapsula",             2, true},
            {WafSignal::HeaderContains, "x-cdn",         "imperva",               2, true},
            {WafSignal::CookiePrefix,   "incap_ses_",    "",                      2, true},
            {WafSignal::CookiePrefix,   "visid_incap_",  "",                      2, true},
            {WafSignal::BodyPhrase,     "",              "incapsula incident id", 2, true},
            {WafSignal::BodyPhrase,     "",              "powered by incapsula",  2, true},
        }},
        {"F5 BIG-IP", "high", {
            {WafSignal::HeaderExists,   "x-wa-info",   "",                              2, true},
            {WafSignal::HeaderToken,    "server",      "bigip",                         2, true},
            {WafSignal::HeaderToken,    "server",      "big-ip",                        2, true},
            {WafSignal::CookiePrefix,   "bigipserver", "",                              2, true},
            {WafSignal::CookiePrefix,   "f5_st",       "",                              2, true},
            {WafSignal::BodyPhrase,     "",            "the requested url was rejected. please consult with your administrator.", 2, true},
        }},
        {"Sucuri", "high", {
            {WafSignal::HeaderExists,   "x-sucuri-id",    "",                                         2, true},
            {WafSignal::HeaderExists,   "x-sucuri-cache", "",                                         2, true},
            {WafSignal::HeaderToken,    "server",         "sucuri",                                   2, true},
            {WafSignal::BodyPhrase,     "",               "sucuri website firewall - access denied",  2, true},
            {WafSignal::BodyPhrase,     "",               "access denied - sucuri website firewall",  2, true},
        }},
        {"Barracuda", "medium", {
            {WafSignal::HeaderToken,    "server",                  "barracuda",                        2, true},
            {WafSignal::CookieExact,    "barra_counter_session",   "",                                 2, true},
            {WafSignal::CookieExact,    "bni__barracuda_lb_cookie","",                                 2, true},
            {WafSignal::BodyPhrase,     "",                        "barracuda web application firewall", 2, true},
        }},
        {"ModSecurity", "medium", {
            {WafSignal::HeaderExists,   "x-mod-security-message", "",                                       2, true},
            {WafSignal::HeaderToken,    "server",                 "mod_security",                           2, true},
            {WafSignal::HeaderToken,    "server",                 "modsecurity",                            2, true},
            {WafSignal::BodyPhrase,     "",                       "this error was generated by mod_security", 2, true},
        }},
        {"Fortinet", "high", {
            {WafSignal::HeaderExists,   "x-waf-event-info", "",                              2, true},
            {WafSignal::CookieExact,    "fortiwafsid",      "",                              2, true},
            {WafSignal::BodyPhrase,     "",                 "fortiweb application firewall", 2, true},
            {WafSignal::BodyPhrase,     "",                 "fortigate application control", 2, true},
        }},
        {"Citrix ADC", "medium", {
            {WafSignal::HeaderContains, "via",  "ns-cache", 2, true},
            {WafSignal::CookiePrefix,   "nsc_", "",         2, true},
        }},
        {"DDoS-Guard", "medium", {
            {WafSignal::HeaderToken,    "server",   "ddos-guard", 2, true},
            {WafSignal::CookiePrefix,   "__ddg1_",  "",           2, true},
            {WafSignal::CookiePrefix,   "__ddg2_",  "",           2, true},
        }},
        {"Qrator", "medium", {
            {WafSignal::HeaderToken,    "server", "qrator", 2, true},
        }},
        {"Wallarm", "medium", {
            {WafSignal::HeaderExists,   "x-wallarm-node", "", 2, true},
        }},
        {"Reblaze", "medium", {
            {WafSignal::HeaderExists,   "x-reblaze-protection", "", 2, true},
            {WafSignal::CookieExact,    "rbzid",                "", 2, true},
        }},
        {"StackPath", "medium", {
            {WafSignal::HeaderExists,   "x-sp-url", "",          2, true},
            {WafSignal::HeaderToken,    "server",   "stackpath", 2, true},
        }},
    };
    return db;
}

} // namespace

WAFInfo detect_waf(const std::string& hdrs, const std::string& body, const std::string& cookies) {
    const ParsedHttp http = parse_http_context(hdrs, cookies);
    const std::string b = to_lower_ascii(body.substr(0, 50000));
    std::string best_name;
    std::string best_conf;
    int best_score = 0;

    for (const auto& rule : waf_db()) {
        int score = 0;
        bool strong_non_body = false;
        for (const auto& sig : rule.signals) {
            bool matched = false;
            switch (sig.kind) {
                case WafSignal::HeaderExists:   matched = http.has_header(sig.key); break;
                case WafSignal::HeaderToken:    matched = http.header_has_token(sig.key, sig.value); break;
                case WafSignal::HeaderContains: matched = http.header_contains(sig.key, sig.value); break;
                case WafSignal::CookieExact:    matched = http.has_cookie_exact(sig.key); break;
                case WafSignal::CookiePrefix:   matched = http.has_cookie_prefix(sig.key); break;
                case WafSignal::BodyPhrase:     matched = b.find(sig.value) != std::string::npos; break;
            }
            if (!matched) continue;
            score += sig.weight;
            if (sig.strong && sig.kind != WafSignal::BodyPhrase) strong_non_body = true;
        }
        if (score >= 2 && score > best_score) {
            best_score = score;
            best_name = rule.name;
            if (strong_non_body) {
                best_conf = (score >= 4 && std::string(rule.confidence) == "medium") ? "high" : rule.confidence;
            } else {
                best_conf = "medium";
            }
        }
    }
    if (best_score >= 2) return {best_name, best_conf};
    return {};
}

TechInfo detect_tech(const std::string& headers, const std::string& body, const std::string& cookies) {
    TechInfo info;
    const ParsedHttp http = parse_http_context(headers, cookies);
    const std::string b = to_lower_ascii(body.substr(0, 50000));
    const std::string generators = extract_html_generators(b);

    if (http.header_contains("x-powered-by", "php"))     { info.language = "PHP";     info.stack.push_back("PHP"); }
    if (http.header_contains("x-powered-by", "asp.net")) { info.language = "C#/.NET"; info.stack.push_back("ASP.NET"); }
    if (http.header_contains("x-powered-by", "express")) { info.language = "Node.js"; info.stack.push_back("Express"); }
    if (http.header_contains("x-powered-by", "next.js")) { info.language = "Node.js"; info.stack.push_back("Next.js"); }

    if (http.has_cookie_exact("phpsessid")) {
        info.session_cookie = "PHPSESSID";
        if (info.language.empty()) info.language = "PHP";
    }
    if (http.has_cookie_exact("jsessionid")) {
        if (info.session_cookie.empty()) info.session_cookie = "JSESSIONID";
        if (info.language.empty()) info.language = "Java";
        info.stack.push_back("Java/Servlet");
    }
    if (http.has_cookie_exact("asp.net_sessionid")) {
        if (info.session_cookie.empty()) info.session_cookie = "ASP.NET_Session";
        if (info.language.empty()) info.language = "C#/.NET";
    }
    if (http.has_cookie_exact("laravel_session")) {
        info.stack.push_back("Laravel");
        if (info.language.empty()) info.language = "PHP";
    }
    if (http.has_cookie_exact("csrftoken")) {
        info.stack.push_back("Django");
        if (info.language.empty()) info.language = "Python";
    }
    if (http.has_cookie_prefix("_rails")) {
        info.stack.push_back("Rails");
        if (info.language.empty()) info.language = "Ruby";
    }

    if (http.header_has_token("server", "nginx"))         info.stack.push_back("nginx");
    if (http.header_has_token("server", "apache"))        info.stack.push_back("Apache");
    if (http.header_has_token("server", "microsoft-iis")) { info.stack.push_back("IIS"); if (info.language.empty()) info.language = "C#/.NET"; }
    if (http.header_has_token("server", "litespeed"))     info.stack.push_back("LiteSpeed");
    if (http.header_has_token("server", "openresty"))     info.stack.push_back("OpenResty");
    if (http.header_has_token("server", "caddy"))         info.stack.push_back("Caddy");
    if (http.header_has_token("server", "gunicorn"))      { info.stack.push_back("Gunicorn"); if (info.language.empty()) info.language = "Python"; }
    if (http.header_has_token("server", "envoy"))         info.stack.push_back("Envoy");
    if (http.header_has_token("server", "traefik"))       info.stack.push_back("Traefik");

    if (http.has_header("x-varnish") || http.header_has_token("via", "varnish")) info.stack.push_back("Varnish");
    if (http.has_header("x-amz-cf-id")) {
        info.stack.push_back("AWS CloudFront");
        info.stack.push_back("AWS");
    }
    if (http.has_header_prefix("x-amz-") || http.has_header_prefix("x-amzn-")) info.stack.push_back("AWS");
    if (http.has_header_prefix("x-ms-"))   info.stack.push_back("Azure");
    if (http.has_header_prefix("x-goog-")) info.stack.push_back("GCP");

    if (generators.find("wordpress") != std::string::npos ||
        http.header_contains("link", "wp-json") ||
        b.find("/wp-content/") != std::string::npos ||
        b.find("/wp-includes/") != std::string::npos) {
        info.cms = "WordPress";
    } else if (generators.find("joomla") != std::string::npos ||
               b.find("/media/jui/") != std::string::npos ||
               b.find("/components/com_") != std::string::npos ||
               b.find("/media/system/js/") != std::string::npos) {
        info.cms = "Joomla";
    } else if (generators.find("drupal") != std::string::npos ||
               http.has_header("x-drupal-cache") ||
               http.has_header("x-drupal-dynamic-cache") ||
               http.header_contains("x-generator", "drupal") ||
               b.find("/sites/default/files/") != std::string::npos ||
               b.find("drupal-settings-json") != std::string::npos ||
               b.find("data-drupal-selector") != std::string::npos) {
        info.cms = "Drupal";
    } else if (http.has_header("x-shopid") ||
               http.has_header("x-shopify-stage") ||
               b.find("cdn.shopify.com/") != std::string::npos) {
        info.cms = "Shopify";
    } else if (generators.find("ghost") != std::string::npos ||
               http.has_header("x-ghost-cache-status") ||
               b.find("ghost-url") != std::string::npos ||
               b.find("/ghost/api/") != std::string::npos) {
        info.cms = "Ghost";
    } else if (http.has_header("x-magento-vary") ||
               http.has_header("x-magento-tags") ||
               b.find("text/x-magento-init") != std::string::npos ||
               b.find("mage/cookies") != std::string::npos) {
        info.cms = "Magento";
    } else if (http.header_contains("x-powered-cms", "bitrix") ||
               b.find("/bitrix/js/") != std::string::npos ||
               b.find("/bitrix/templates/") != std::string::npos ||
               b.find("/bitrix/cache/") != std::string::npos) {
        info.cms = "Bitrix";
    }

    if (http.has_header("x-nextjs-cache") ||
        http.has_header("x-nextjs-matched-path") ||
        b.find("id=\"__next\"") != std::string::npos ||
        b.find("id='__next'") != std::string::npos ||
        b.find("/_next/static/") != std::string::npos ||
        b.find("__next_data__") != std::string::npos) {
        info.stack.push_back("Next.js");
    }
    if (b.find("data-reactroot") != std::string::npos ||
        b.find("data-reactid") != std::string::npos ||
        b.find("__react_devtools_global_hook__") != std::string::npos ||
        b.find("react-dom") != std::string::npos) {
        info.stack.push_back("React");
    }
    if (b.find("__vue__") != std::string::npos ||
        b.find("data-v-app") != std::string::npos ||
        b.find("vue.runtime") != std::string::npos ||
        b.find("vue.global") != std::string::npos) {
        info.stack.push_back("Vue.js");
    }
    if (b.find("ng-version=") != std::string::npos ||
        b.find("ng-app=") != std::string::npos ||
        b.find("ng-server-context=") != std::string::npos) {
        info.stack.push_back("Angular");
    }
    if (b.find("jquery.min.js") != std::string::npos ||
        b.find("jquery.js") != std::string::npos ||
        b.find("jquery.slim") != std::string::npos ||
        b.find("jquery-1.") != std::string::npos ||
        b.find("jquery-2.") != std::string::npos ||
        b.find("jquery-3.") != std::string::npos ||
        b.find("jquery-4.") != std::string::npos) {
        info.stack.push_back("jQuery");
    }

    std::sort(info.stack.begin(), info.stack.end());
    info.stack.erase(std::unique(info.stack.begin(), info.stack.end()), info.stack.end());
    return info;
}

std::string parse_title(const std::string& body) {
    auto lower = body.substr(0, 50000);
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    auto start = lower.find("<title");
    if (start == std::string::npos || start + 6 >= lower.size() ||
        (lower[start + 6] != '>' && !std::isspace(static_cast<unsigned char>(lower[start + 6])))) return "";
    start = lower.find('>', start + 6);
    if (start == std::string::npos) return "";
    const auto end = lower.find("</title>", start + 1);
    if (end == std::string::npos) return "";
    std::string t = body.substr(start + 1, end - start - 1);
    auto a = t.find_first_not_of(" \t\r\n");
    auto z = t.find_last_not_of(" \t\r\n");
    if (a==std::string::npos) return "";
    t = t.substr(a, z-a+1);
    const bool shortened = t.size() > 60;
    return sanitize_subdomain_text(t, 60) + (shortened ? "..." : "");
}

#include "port_enrich.hpp"
#include "port_probe.hpp"
#include "bidi_cases.hpp"

#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

ScanResult g_result;
std::mutex g_print_mtx, g_result_mtx;
CancellationToken g_cancel_token;

static std::string fake_ptr_reply;
std::string ptr_lookup(const std::string&) { return fake_ptr_reply; }
void print_section(const std::string&) {}

namespace {

int checks = 0, failures = 0;

void check(bool condition, const std::string& name) {
    ++checks;
    if (!condition) {
        ++failures;
        std::cerr << "FAIL: " << name << '\n';
    }
}

void check_unicode_compatibility(HttpInfo& http, const BidiCase& test,
                                 const std::string& location, const std::string& label) {
    port_parse_http_response("HTTP/1.1 302 Found\r\nLocation: " + location + "\r\n\r\n", http);
    std::string next_path = "/stale";
    if (test.legacy_keeps) {
        check(http.status_code == 302 && http.redirect_location == location &&
                  port_resolve_tls_redirect(http.redirect_location, "example.test", 443, "/", next_path) &&
                  next_path == location,
              label + " preserves the C6/C12 parse and redirect result");
    } else {
        check(http.status_code == 302 && http.redirect_location.empty() &&
                  !port_resolve_tls_redirect(http.redirect_location, "example.test", 443, "/", next_path) &&
                  next_path.empty(),
              label + " keeps 302 with unpublished Location and rejects redirect under C6");
    }
}

enum class DisplayMode { Combined, TerminalOnly };

void unicode_display_checks(DisplayMode mode) {
    for (const auto& test : bidi_cases) {
        const std::string location = std::string("/pre") + test.utf8 + "post";
        const std::string label = std::string("C11 U+") + test.hex;

        HttpInfo http;
        if (mode == DisplayMode::Combined) {
            check_unicode_compatibility(http, test, location, label);
        } else {
            http.status_code = 302;
        }

        http.redirect_location = location;
        http.title = u8"العربية עברית";
        std::ostringstream capture;
        auto* previous = std::cout.rdbuf(capture.rdbuf());
        print_port_http_enrichment(http);
        std::cout.rdbuf(previous);
        const std::string printed = capture.str();
        check(printed.find(u8"302 -> /prepost | Title: العربية עברית\n") != std::string::npos &&
                  printed.find(test.utf8) == std::string::npos && http.redirect_location == location,
              label + " removed only from terminal display");
    }
}

void redirect_parser_unit_checks() {
    std::string next_path;

    // 1. Valid same-origin origin-form & relative paths.
    check(port_resolve_tls_redirect("/login", "127.0.0.1", 8443, "/", next_path) &&
              next_path == "/login",
          "origin-form redirect /login allowed");
    check(port_resolve_tls_redirect("/a/b?k=v", "example.test", 8443, "/", next_path) &&
              next_path == "/a/b?k=v",
          "origin-form redirect with query allowed");
    check(port_resolve_tls_redirect("  /trimmed#section  ", "example.test", 8443, "/", next_path) &&
              next_path == "/trimmed",
          "OWS trimmed and #fragment stripped from redirect");
    check(port_resolve_tls_redirect("login", "example.test", 8443, "/", next_path) &&
              next_path == "/login",
          "relative redirect from root resolves under /");
    check(port_resolve_tls_redirect("step2", "example.test", 8443, "/wizard/step1", next_path) &&
              next_path == "/wizard/step2",
          "relative redirect resolves against current directory");
    check(port_resolve_tls_redirect("?p=2", "example.test", 8443, "/items?p=1", next_path) &&
              next_path == "/items?p=2",
          "query-only redirect replaces current query");

    // 2. Valid same-origin absolute https:// and scheme-relative // URLs.
    check(port_resolve_tls_redirect("https://127.0.0.1:8443/app", "127.0.0.1", 8443, "/", next_path) &&
              next_path == "/app",
          "same-origin https IPv4 with explicit port allowed");
    check(port_resolve_tls_redirect("HTTPS://Example.TEST:8443/app#top", "example.test.", 8443, "/", next_path) &&
              next_path == "/app",
          "case-insensitive scheme/host and trailing dot normalized");
    check(port_resolve_tls_redirect("https://example.test/root", "example.test", 443, "/", next_path) &&
              next_path == "/root",
          "implicit HTTPS port 443 matches scanned port 443");
    check(port_resolve_tls_redirect("https://example.test?q=1", "example.test", 443, "/", next_path) &&
              next_path == "/?q=1",
          "authority followed directly by query normalizes to /?q=1");
    check(port_resolve_tls_redirect("https://[::1]:8443/v6", "::1", 8443, "/", next_path) &&
              next_path == "/v6",
          "same-origin bracketed IPv6 with explicit port allowed");
    check(port_resolve_tls_redirect("https://[0:0:0:0:0:0:0:1]:8443/v6", "::1", 8443, "/", next_path) &&
              next_path == "/v6",
          "canonical IPv6 form [0:0:0:0:0:0:0:1] matches ::1");
    check(port_resolve_tls_redirect("https://[::1]/v6root", "::1", 443, "/", next_path) &&
              next_path == "/v6root",
          "same-origin bracketed IPv6 with implicit port 443 allowed");
    check(port_resolve_tls_redirect("//example.test:8443/net", "example.test", 8443, "/", next_path) &&
              next_path == "/net",
          "same-origin scheme-relative // URL allowed");

    // 3. Out-of-scope redirects MUST be rejected.
    check(!port_resolve_tls_redirect("https://127.0.0.1:4443/secret", "127.0.0.1", 8443, "/", next_path),
          "cross-port https redirect rejected");
    check(!port_resolve_tls_redirect("https://127.0.0.1/secret", "127.0.0.1", 8443, "/", next_path),
          "implicit port 443 rejected when scanning port 8443");
    check(!port_resolve_tls_redirect("http://127.0.0.1:8443/down", "127.0.0.1", 8443, "/", next_path),
          "http:// scheme downgrade on same port rejected");
    check(!port_resolve_tls_redirect("http://127.0.0.1/down", "127.0.0.1", 8443, "/", next_path),
          "http:// scheme downgrade to port 80 rejected");
    check(!port_resolve_tls_redirect("ftp://127.0.0.1:8443/x", "127.0.0.1", 8443, "/", next_path),
          "ftp:// scheme rejected");
    check(!port_resolve_tls_redirect("ws://127.0.0.1:8443/x", "127.0.0.1", 8443, "/", next_path),
          "ws:// scheme rejected");
    check(!port_resolve_tls_redirect("javascript:alert(1)", "127.0.0.1", 8443, "/", next_path),
          "javascript: URI rejected");
    check(!port_resolve_tls_redirect("https://evil.test:8443/x", "example.test", 8443, "/", next_path),
          "cross-host https redirect rejected");
    check(!port_resolve_tls_redirect("//evil.test/x", "example.test", 8443, "/", next_path),
          "scheme-relative cross-host //evil.test/x rejected (not treated as local path)");
    check(!port_resolve_tls_redirect("//evil.test:8443/x", "example.test", 8443, "/", next_path),
          "scheme-relative cross-host //evil.test:8443/x rejected");

    // 4. A bracketed IPv6 host cannot change the approved endpoint.
    check(!port_resolve_tls_redirect("https://[2001:db8::4860]/", "127.0.0.1", 4860, "/", next_path),
          "IPv6 address ending in :4860 does not match the IPv4 target on port 4860");
    check(!port_resolve_tls_redirect("https://[2001:db8::4860]/", "::1", 4860, "/", next_path),
          "IPv6 address ending in :4860 does not match the IPv6 target on port 4860");
    check(!port_resolve_tls_redirect("https://[2001:db8::4860]/", "::1", 443, "/", next_path),
          "different IPv6 host rejected on port 443");
    check(!port_resolve_tls_redirect("https://2001:db8::4860/", "::1", 4860, "/", next_path),
          "unbracketed IPv6 authority rejected");

    // 5. Malformed authorities, out-of-range ports, userinfo, and control/whitespace injection.
    const char* bad_locations[] = {
        "https://[::1:8443/",
        "https://[::1]extra/",
        "https://127.0.0.1:0/",
        "https://127.0.0.1:65536/",
        "https://127.0.0.1:999999999/",
        "https://127.0.0.1:8443x/",
        "https://127.0.0.1:/",
        "https://user@127.0.0.1:8443/",
        "https:///missing-host",
        "192.0.2.1:8443/x",
        "",
        "   ",
        "#only-fragment",
        "/bad space",
        "/crlf\r\nEvil: 1",
        "/tab\tchar"
    };
    for (const char* loc : bad_locations) {
        check(!port_resolve_tls_redirect(loc, "127.0.0.1", 8443, "/", next_path),
              std::string("malformed redirect rejected: '") + loc + "'");
    }
}

void redirect_scope_unit_checks() {
    const std::string allowed_host = "scope.test";
    constexpr int allowed_port = 8443;
    const auto rejected = [](const std::string& location, const std::string& host,
                             int port, const std::string& current_path, const char* name) {
        std::string next_path = "/previous";
        check(!port_resolve_tls_redirect(location, host, port, current_path, next_path) &&
                  next_path.empty(), name);
    };

    rejected("https://scope.test:9443/", allowed_host, allowed_port, "/",
             "excluded port is rejected in an absolute redirect");
    rejected("//scope.test:9443/", allowed_host, allowed_port, "/",
             "excluded port is rejected in a network-path reference");
    rejected("https://scope.test:8443//outside.test:9443/", allowed_host, allowed_port, "/",
             "absolute redirect cannot produce a network-path request target");
    rejected("//scope.test:8443//outside.test:9443/", allowed_host, allowed_port, "/",
             "network-path redirect cannot produce another network-path request target");
    rejected("next", allowed_host, allowed_port, "//outside.test:9443/",
             "relative redirect requires an unambiguous current path");
    rejected("?q=1", allowed_host, allowed_port, "",
             "query-only redirect requires a current path");
    rejected("/next", "scope.test:8443", allowed_port, "/",
             "malformed base host cannot authorize a path");
    rejected("/next", allowed_host, 0, "/", "missing base port cannot authorize a path");

    HttpInfo response;
    const auto parse_location = [&response](const std::string& fields) -> const std::string& {
        port_parse_http_response("HTTP/1.1 302 Found\r\n" + fields + "\r\n", response);
        return response.redirect_location;
    };
    rejected(parse_location("Location: https://scope.test:8443//outside.test:9443/\r\n"),
             allowed_host, allowed_port, "/", "same-authority Location yields no ambiguous next path");
    rejected(parse_location("Location: /first\r\nLocation: /second\r\n"),
             allowed_host, allowed_port, "/", "duplicate Location fields authorize no next path");
    rejected(parse_location("Location: /back\\slash\r\n"),
             allowed_host, allowed_port, "/", "Location with a backslash authorizes no next path");
    std::string next_path;
    check(port_resolve_tls_redirect(parse_location("Location: https://scope.test:8443/app//item?q=1\r\n"),
                                    allowed_host, allowed_port, "/", next_path) &&
              next_path == "/app//item?q=1", "an unambiguous path is preserved byte for byte");
}

struct LocalTlsServer {
    FdGuard listen_fd{-1};
    SSL_CTX* ctx = nullptr;
    int port = 0;
    std::atomic<bool> stop{false};
    std::atomic<int> tcp_accepts{0};
    std::mutex mu;
    std::unordered_map<std::string, std::string> routes;
    std::unordered_map<std::string, std::pair<std::string, std::string>> split_routes;
    std::unordered_map<std::string, int> delay_ms_routes;
    CancellationToken* cancel_after_write = nullptr;
    std::vector<std::string> seen_paths;
    std::vector<std::string> seen_hosts;
    std::vector<std::string> seen_snis;
    std::thread worker;

    bool init_cert(const std::string& cn) {
        EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1");
        if (!pkey) return false;
        X509* x509 = X509_new();
        if (!x509) {
            EVP_PKEY_free(pkey);
            return false;
        }
        ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
        X509_gmtime_adj(X509_getm_notBefore(x509), -60);
        X509_gmtime_adj(X509_getm_notAfter(x509), 3600);
        X509_set_pubkey(x509, pkey);
        X509_NAME* name = X509_NAME_new();
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(cn.c_str()),
                                   -1, -1, 0);
        X509_set_subject_name(x509, name);
        X509_set_issuer_name(x509, name);
        X509_NAME_free(name);
        const bool signed_ok = X509_sign(x509, pkey, EVP_sha256()) > 0;
        ctx = SSL_CTX_new(TLS_server_method());
        const bool loaded = signed_ok && ctx &&
                            SSL_CTX_use_certificate(ctx, x509) == 1 &&
                            SSL_CTX_use_PrivateKey(ctx, pkey) == 1;
        X509_free(x509);
        EVP_PKEY_free(pkey);
        return loaded;
    }

    bool init_cert_from_existing(X509* x509, EVP_PKEY* pkey) {
        ctx = SSL_CTX_new(TLS_server_method());
        return ctx && x509 && pkey &&
               SSL_CTX_use_certificate(ctx, x509) == 1 &&
               SSL_CTX_use_PrivateKey(ctx, pkey) == 1;
    }

    static int record_sni_cb(SSL* ssl, int*, void* arg) {
        auto* self = static_cast<LocalTlsServer*>(arg);
        const char* sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
        std::lock_guard<std::mutex> lk(self->mu);
        self->seen_snis.push_back(sni ? std::string(sni) : std::string());
        return SSL_TLSEXT_ERR_OK;
    }

    bool bind_and_start(bool v6) {
        if (ctx) {
            SSL_CTX_set_tlsext_servername_callback(ctx, &record_sni_cb);
            SSL_CTX_set_tlsext_servername_arg(ctx, this);
        }
        listen_fd = FdGuard(socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0));
        if (listen_fd.get() < 0) return false;
        int one = 1;
        setsockopt(listen_fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_storage ss{};
        socklen_t len = 0;
        if (v6) {
            auto* sa = reinterpret_cast<sockaddr_in6*>(&ss);
            sa->sin6_family = AF_INET6;
            sa->sin6_addr = in6addr_loopback;
            len = sizeof(*sa);
        } else {
            auto* sa = reinterpret_cast<sockaddr_in*>(&ss);
            sa->sin_family = AF_INET;
            sa->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            len = sizeof(*sa);
        }
        if (bind(listen_fd.get(), reinterpret_cast<sockaddr*>(&ss), len) != 0) return false;
        if (listen(listen_fd.get(), 16) != 0) return false;
        socklen_t got = len;
        if (getsockname(listen_fd.get(), reinterpret_cast<sockaddr*>(&ss), &got) != 0) return false;
        port = ntohs(v6 ? reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port
                        : reinterpret_cast<sockaddr_in*>(&ss)->sin_port);

        worker = std::thread([this] { serve_loop(); });
        return true;
    }

    bool start(bool v6, const std::string& cn) {
        if (!init_cert(cn)) return false;
        return bind_and_start(v6);
    }

    bool start_with_cert(bool v6, X509* x509, EVP_PKEY* pkey) {
        if (!init_cert_from_existing(x509, pkey)) return false;
        return bind_and_start(v6);
    }

    void reset_observations(std::unordered_map<std::string, std::string> new_routes) {
        std::lock_guard<std::mutex> lk(mu);
        routes = std::move(new_routes);
        split_routes.clear();
        delay_ms_routes.clear();
        cancel_after_write = nullptr;
        seen_paths.clear();
        seen_hosts.clear();
        seen_snis.clear();
        tcp_accepts.store(0);
    }

    void set_cancel_after_write(CancellationToken* tok) {
        std::lock_guard<std::mutex> lk(mu);
        cancel_after_write = tok;
    }

    void set_route_delay(const std::string& path, int delay_ms) {
        std::lock_guard<std::mutex> lk(mu);
        delay_ms_routes[path] = delay_ms;
    }

    void set_split_route(const std::string& path, std::string chunk1, std::string chunk2) {
        std::lock_guard<std::mutex> lk(mu);
        split_routes[path] = {std::move(chunk1), std::move(chunk2)};
    }

    void serve_loop() {
        while (!stop.load()) {
            pollfd pfd{listen_fd.get(), POLLIN, 0};
            if (poll(&pfd, 1, 20) <= 0) continue;
            FdGuard client(accept(listen_fd.get(), nullptr, nullptr));
            if (client.get() < 0) continue;
            ++tcp_accepts;

            struct timeval tv{};
            tv.tv_sec = 1;
            tv.tv_usec = 0;
            setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(client.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

            SSL* ssl = SSL_new(ctx);
            if (!ssl) continue;
            SSL_set_fd(ssl, client.get());
            if (SSL_accept(ssl) == 1) {
                char req_buf[2048];
                const int n = SSL_read(ssl, req_buf, static_cast<int>(sizeof(req_buf) - 1));
                if (n > 0) {
                    req_buf[n] = '\0';
                    const std::string req(req_buf, static_cast<size_t>(n));
                    std::string path = "/";
                    if (req.rfind("GET ", 0) == 0) {
                        const size_t sp = req.find(' ', 4);
                        if (sp != std::string::npos) path = req.substr(4, sp - 4);
                    }
                    std::string host;
                    const size_t hpos = req.find("Host: ");
                    if (hpos != std::string::npos) {
                        const size_t hend = req.find("\r\n", hpos + 6);
                        if (hend != std::string::npos) host = req.substr(hpos + 6, hend - (hpos + 6));
                    }
                    std::string reply;
                    std::pair<std::string, std::string> split_reply;
                    bool is_split = false;
                    int route_delay_ms = 0;
                    {
                        std::lock_guard<std::mutex> lk(mu);
                        seen_paths.push_back(path);
                        seen_hosts.push_back(host);
                        const auto dit = delay_ms_routes.find(path);
                        if (dit != delay_ms_routes.end()) route_delay_ms = dit->second;
                        const auto sit = split_routes.find(path);
                        if (sit != split_routes.end()) {
                            split_reply = sit->second;
                            is_split = true;
                        } else {
                            const auto it = routes.find(path);
                            if (it != routes.end()) {
                                reply = it->second;
                            } else {
                                reply = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
                            }
                        }
                    }
                    if (route_delay_ms > 0) {
                        const auto end_delay = std::chrono::steady_clock::now() +
                                               std::chrono::milliseconds(route_delay_ms);
                        while (!stop.load() && std::chrono::steady_clock::now() < end_delay) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(10));
                        }
                    }
                    if (is_split) {
                        if (!split_reply.first.empty()) {
                            (void)SSL_write(ssl, split_reply.first.data(),
                                            static_cast<int>(split_reply.first.size()));
                        }
                        std::this_thread::sleep_for(std::chrono::milliseconds(15));
                        if (!split_reply.second.empty()) {
                            (void)SSL_write(ssl, split_reply.second.data(),
                                            static_cast<int>(split_reply.second.size()));
                        }
                    } else if (!reply.empty()) {
                        (void)SSL_write(ssl, reply.data(), static_cast<int>(reply.size()));
                    }
                    CancellationToken* cancel_tok = nullptr;
                    {
                        std::lock_guard<std::mutex> lk(mu);
                        cancel_tok = cancel_after_write;
                    }
                    if (cancel_tok) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(25));
                        cancel_tok->cancelled.store(true, std::memory_order_relaxed);
                        const auto wait_end = std::chrono::steady_clock::now() +
                                              std::chrono::milliseconds(1000);
                        while (!stop.load() && std::chrono::steady_clock::now() < wait_end) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(10));
                        }
                    }
                }
                SSL_shutdown(ssl);
            }
            SSL_free(ssl);
        }
    }

    ~LocalTlsServer() {
        stop = true;
        if (worker.joinable()) worker.join();
        if (ctx) SSL_CTX_free(ctx);
    }
};

void tls_http_redirect_server_checks() {
    LocalTlsServer primary;
    LocalTlsServer forbidden;
    check(primary.start(false, "primary.loopback.test"), "start primary IPv4 TLS fixture");
    check(forbidden.start(false, "forbidden.loopback.test"), "start forbidden IPv4 TLS fixture");

    forbidden.reset_observations({
        {"/secret", "HTTP/1.1 200 OK\r\nServer: ForbiddenTLS/9.9\r\nContent-Length: 0\r\n\r\n"},
        {"/plain",  "HTTP/1.1 200 OK\r\nServer: ForbiddenTLS/9.9\r\nContent-Length: 0\r\n\r\n"},
    });

    // 1. Cross-port redirect must NEVER contact forbidden port or contaminate report.
    primary.reset_observations({
        {"/", "HTTP/1.1 302 Found\r\nServer: PrimaryTLS/1.0\r\n"
              "Location: https://127.0.0.1:" + std::to_string(forbidden.port) + "/secret\r\n"
              "Content-Length: 0\r\n\r\n"},
    });
    {
        const auto res = port_probe_tls_http("127.0.0.1", primary.port, 2000, "127.0.0.1", 3);
        check(forbidden.tcp_accepts.load() == 0,
              "cross-port HTTPS redirect makes zero TCP connections to target port");
        check(primary.tcp_accepts.load() == 1,
              "cross-port HTTPS redirect stops after hop 0");
        check(res.tls_ok && res.tls.cn == "primary.loopback.test",
              "cross-port redirect preserves primary port TLS certificate");
        check(res.http_ok && res.http.status_code == 302 && res.http.server == "PrimaryTLS/1.0",
              "cross-port redirect preserves primary port HTTP status and Server header");
    }

    // 2. Plaintext http:// redirect must not be followed and must preserve redirect_location.
    const std::string plain_loc = "http://127.0.0.1:" + std::to_string(forbidden.port) + "/plain";
    primary.reset_observations({
        {"/", "HTTP/1.1 301 Moved Permanently\r\nServer: PrimaryTLS/1.0\r\n"
              "Location: " + plain_loc + "\r\nContent-Length: 0\r\n\r\n"},
    });
    {
        const auto res = port_probe_tls_http("127.0.0.1", primary.port, 2000, "127.0.0.1", 3);
        check(forbidden.tcp_accepts.load() == 0 && primary.tcp_accepts.load() == 1,
              "http:// redirect from HTTPS does not connect to forbidden port or retry");
        check(res.http_ok && res.http.status_code == 301 && res.http.redirect_location == plain_loc,
              "http:// redirect preserves 301 and redirect_location for security hints");
    }

    // 3. Cross-host, scheme-relative //evil.test, and IPv6 [2001:4860::1] redirects must stop at hop 0.
    const std::vector<std::string> foreign_locs = {
        "https://evil.test:" + std::to_string(primary.port) + "/pwn",
        "//evil.test:" + std::to_string(primary.port) + "/pwn",
        "https://[2001:4860::1]/pwn",
    };
    for (const auto& loc : foreign_locs) {
        primary.reset_observations({
            {"/", "HTTP/1.1 302 Found\r\nServer: PrimaryTLS/1.0\r\n"
                  "Location: " + loc + "\r\nContent-Length: 0\r\n\r\n"},
        });
        const auto res = port_probe_tls_http("127.0.0.1", primary.port, 2000, "127.0.0.1", 3);
        check(primary.tcp_accepts.load() == 1 && res.http_ok && res.http.status_code == 302,
              "foreign redirect blocked at hop 0: " + loc);
    }

    // 4a. Same-origin redirect IS followed cleanly on the scanned port.
    primary.reset_observations({
        {"/", "HTTP/1.1 302 Found\r\nServer: HopZero/1.0\r\n"
              "Location: /dashboard\r\nContent-Length: 0\r\n\r\n"},
        {"/dashboard", "HTTP/1.1 200 OK\r\nServer: FinalApp/2.0\r\nContent-Type: text/html\r\n\r\n"
                       "<html><head><title>Home</title></head></html>"},
    });
    {
        const auto res = port_probe_tls_http("127.0.0.1", primary.port, 2000, "127.0.0.1", 3);
        check(primary.tcp_accepts.load() == 2, "same-origin redirect follows hop 1 on same port");
        check(res.tls_ok && res.tls.cn == "primary.loopback.test",
              "same-origin redirect preserves hop 0 TLS info");
        check(res.http_ok && res.http.status_code == 200 &&
              res.http.server == "FinalApp/2.0" && res.http.title == "Home",
              "same-origin redirect captures final 200 OK Server and title");
    }

    // 4b. Broken/non-HTTP response on hop 1 must NOT wipe out hop 0's valid HTTP 302 result.
    primary.reset_observations({
        {"/", "HTTP/1.1 302 Found\r\nServer: HopZero/1.0\r\n"
              "Location: /garbage\r\nContent-Length: 0\r\n\r\n"},
        {"/garbage", "NOT_AN_HTTP_RESPONSE\r\n\r\n"},
    });
    {
        const auto res = port_probe_tls_http("127.0.0.1", primary.port, 2000, "127.0.0.1", 3);
        check(primary.tcp_accepts.load() == 2, "broken hop 1 was attempted");
        check(res.tls_ok && res.tls.cn == "primary.loopback.test",
              "broken hop 1 preserves hop 0 TLS info");
        check(res.http_ok && res.http.status_code == 302 && res.http.server == "HopZero/1.0",
              "broken non-HTTP hop 1 does not clobber hop 0 valid HTTP info");
    }

    // 4c. Redirect loop stops immediately on cycle detection.
    primary.reset_observations({
        {"/", "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n"},
        {"/loop", "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n"},
    });
    {
        const auto res = port_probe_tls_http("127.0.0.1", primary.port, 2000, "127.0.0.1", 5);
        check(primary.tcp_accepts.load() == 2 && res.http_ok && res.http.status_code == 302,
              "redirect cycle stops immediately without burning remaining max_redirects");
    }

    // 5. Real IPv6 [::1] TLS server with bracketed IPv6 same-origin redirect.
    LocalTlsServer v6_server;
    check(v6_server.start(true, "ipv6.loopback.test"), "start IPv6 [::1] TLS fixture");
    if (v6_server.port > 0) {
        v6_server.reset_observations({
            {"/", "HTTP/1.1 302 Found\r\nServer: IPv6Hop0/1.0\r\n"
                  "Location: https://[::1]:" + std::to_string(v6_server.port) + "/v6ok\r\n"
                  "Content-Length: 0\r\n\r\n"},
            {"/v6ok", "HTTP/1.1 200 OK\r\nServer: IPv6Final/2.0\r\n\r\n"
                      "<html><title>IPv6OK</title></html>"},
        });
        const auto res = port_probe_tls_http("::1", v6_server.port, 2000, "::1", 3);
        check(v6_server.tcp_accepts.load() == 2,
              "IPv6 bracketed same-origin redirect follows hop 1 on [::1]");
        check(res.tls_ok && res.tls.cn == "ipv6.loopback.test",
              "IPv6 TLS probe extracts peer certificate CN");
        check(res.http_ok && res.http.status_code == 200 && res.http.title == "IPv6OK",
              "IPv6 same-origin redirect captures final 200 OK title");
        {
            const std::string expected_v6_host =
                (v6_server.port == 443) ? std::string("[::1]")
                                        : ("[::1]:" + std::to_string(v6_server.port));
            std::lock_guard<std::mutex> lk(v6_server.mu);
            check(v6_server.seen_hosts == std::vector<std::string>({expected_v6_host, expected_v6_host}),
                  "IPv6 TLS+HTTP sends bracketed Host with non-default port on every redirect hop");
            check(v6_server.seen_snis == std::vector<std::string>({"", ""}),
                  "IPv6 TLS+HTTP omits RFC 6066 forbidden IPv6 literal from TLS SNI");
        }
        v6_server.reset_observations({
            {"/", "HTTP/1.1 200 OK\r\nServer: VHostTLS/1.0\r\nContent-Length: 0\r\n\r\n"},
        });
        const auto vhost_res = port_probe_tls_http("::1", v6_server.port, 2000, "VHost.Loopback.Test.", 0);
        check(vhost_res.tls_ok && vhost_res.http_ok && vhost_res.http.status_code == 200,
              "TLS+HTTP with FQDN trailing dot completes handshake and HTTP request");
        {
            const std::string expected_vhost =
                (v6_server.port == 443) ? std::string("vhost.loopback.test")
                                        : ("vhost.loopback.test:" + std::to_string(v6_server.port));
            std::lock_guard<std::mutex> lk(v6_server.mu);
            check(v6_server.seen_snis == std::vector<std::string>({"vhost.loopback.test"}),
                  "TLS+HTTP strips trailing root dot and lowercases SNI per RFC 6066");
            check(v6_server.seen_hosts == std::vector<std::string>({expected_vhost}),
                  "TLS+HTTP sends normalized Host header with non-default port for FQDN target");
        }
        v6_server.reset_observations({});
        const auto direct_ip_tls = port_inspect_tls("127.0.0.1", primary.port, 2000, "127.0.0.1");
        const auto direct_v6_tls = port_inspect_tls("::1", v6_server.port, 2000, "::1");
        const auto direct_fqdn_tls = port_inspect_tls("::1", v6_server.port, 2000, "Inspect.Loopback.Test.");
        check(!direct_ip_tls.tls_version.empty() && !direct_v6_tls.tls_version.empty() &&
                  !direct_fqdn_tls.tls_version.empty(),
              "port_inspect_tls succeeds without IP SNI and with normalized FQDN SNI");
        {
            std::lock_guard<std::mutex> lk(primary.mu);
            check(!primary.seen_snis.empty() && primary.seen_snis.back().empty(),
                  "port_inspect_tls omits IPv4 literal from TLS SNI");
        }
        {
            std::lock_guard<std::mutex> lk(v6_server.mu);
            check(v6_server.seen_snis == std::vector<std::string>({"", "inspect.loopback.test"}),
                  "port_inspect_tls omits IPv6 literal SNI and strips trailing dot on FQDN SNI");
        }
    }
}

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { if (p) EVP_PKEY_free(p); }
};
struct X509Deleter {
    void operator()(X509* x) const noexcept { if (x) X509_free(x); }
};
struct X509NameDeleter {
    void operator()(X509_NAME* n) const noexcept { if (n) X509_NAME_free(n); }
};
struct Asn1TimeDeleter {
    void operator()(ASN1_TIME* t) const noexcept { if (t) ASN1_TIME_free(t); }
};
struct GeneralNamesDeleter {
    void operator()(STACK_OF(GENERAL_NAME)* s) const noexcept {
        if (s) sk_GENERAL_NAME_pop_free(s, GENERAL_NAME_free);
    }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using X509NamePtr = std::unique_ptr<X509_NAME, X509NameDeleter>;
using Asn1TimePtr = std::unique_ptr<ASN1_TIME, Asn1TimeDeleter>;
using GeneralNamesPtr = std::unique_ptr<STACK_OF(GENERAL_NAME), GeneralNamesDeleter>;

X509NamePtr make_cn_name(int asn1_type, const unsigned char* bytes, size_t len) {
    X509NamePtr name(X509_NAME_new());
    if (!name) return nullptr;
    if (X509_NAME_add_entry_by_NID(name.get(), NID_commonName, asn1_type,
                                   bytes, static_cast<int>(len), -1, 0) != 1) {
        return nullptr;
    }
    return name;
}

void set_asn1_bytes(ASN1_STRING* str, const void* data, size_t len) {
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    ASN1_STRING_set1_data(str, static_cast<const uint8_t*>(data), len);
#else
    ASN1_STRING_set(str, data, static_cast<int>(len));
#endif
}

void push_dns_san(STACK_OF(GENERAL_NAME)* sans, const std::string& raw, bool set_data = true) {
    GENERAL_NAME* gen = GENERAL_NAME_new();
    gen->type = GEN_DNS;
    gen->d.dNSName = ASN1_IA5STRING_new();
    if (set_data) {
        set_asn1_bytes(gen->d.dNSName, raw.data(), raw.size());
    }
    sk_GENERAL_NAME_push(sans, gen);
}

void push_ip4_san(STACK_OF(GENERAL_NAME)* sans, unsigned char a, unsigned char b,
                  unsigned char c, unsigned char d) {
    GENERAL_NAME* gen = GENERAL_NAME_new();
    gen->type = GEN_IPADD;
    gen->d.iPAddress = ASN1_OCTET_STRING_new();
    const unsigned char ip[4] = {a, b, c, d};
    ASN1_OCTET_STRING_set(gen->d.iPAddress, ip, 4);
    sk_GENERAL_NAME_push(sans, gen);
}

X509Ptr make_signed_cert(EVP_PKEY* pkey,
                         const X509_NAME* subject,
                         const X509_NAME* issuer,
                         STACK_OF(GENERAL_NAME)* sans,
                         long not_after_offset = 3600) {
    X509Ptr cert(X509_new());
    if (!cert) return nullptr;
    X509_set_version(cert.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 42);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), not_after_offset);
    X509_set_pubkey(cert.get(), pkey);
    if (subject && X509_set_subject_name(cert.get(), subject) != 1) return nullptr;
    if (issuer && X509_set_issuer_name(cert.get(), issuer) != 1) return nullptr;
    if (sans) {
        X509_add1_ext_i2d(cert.get(), NID_subject_alt_name, sans, 0, X509V3_ADD_REPLACE);
    }
    if (X509_sign(cert.get(), pkey, EVP_sha256()) <= 0) return nullptr;
    return cert;
}

std::string hex_escape_range(unsigned int lo, unsigned int hi) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    for (unsigned int v = lo; v <= hi; ++v) {
        out.push_back('\\');
        out.push_back('x');
        out.push_back(kHex[(v >> 4U) & 0x0fU]);
        out.push_back(kHex[v & 0x0fU]);
    }
    return out;
}

void x509_parsing_hardening_checks() {
    ERR_clear_error();

    // 1. Null and malformed ASN1_TIME handling (RAII BIO, no OpenSSL error queue pollution).
    check(port_asn1_time_to_string(nullptr).empty(),
          "port_asn1_time_to_string(nullptr) returns empty string");
    {
        Asn1TimePtr bad_time(ASN1_TIME_new());
        const char* garbage = "not-a-valid-time";
        set_asn1_bytes(bad_time.get(), garbage, std::strlen(garbage));
        check(port_asn1_time_to_string(bad_time.get()).empty(),
              "port_asn1_time_to_string rejects malformed ASN1_TIME cleanly");
        check(ERR_peek_error() == 0UL,
              "malformed ASN1_TIME does not pollute OpenSSL error queue");
    }

    // 2. port_populate_tls_cert_fields(tls, nullptr) resets cert fields and keeps TLS session info.
    {
        TLSInfo tls{};
        tls.tls_version = "TLSv1.3";
        tls.cipher = "TLS_AES_256_GCM_SHA384";
        tls.cn = "stale.test";
        tls.issuer = "stale-ca.test";
        tls.sans = {"stale1.test"};
        tls.expiry = "Jan  1 00:00:00 2099 GMT";
        tls.self_signed = true;
        tls.expired = true;
        port_populate_tls_cert_fields(tls, nullptr);
        check(tls.tls_version == "TLSv1.3" && tls.cipher == "TLS_AES_256_GCM_SHA384",
              "null cert preserves TLS session version and cipher");
        check(tls.cn.empty() && tls.issuer.empty() && tls.sans.empty() &&
                  tls.expiry.empty() && !tls.self_signed && !tls.expired,
              "null cert clears all certificate-derived fields");
    }

    EvpPkeyPtr pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"));
    check(pkey != nullptr, "generate EC key for synthetic X.509 tests");
    if (!pkey) return;

    // 3. Embedded NUL in CN, Issuer, and SANs must neither truncate nor mask.
    {
        const std::string nul_cn("good.example.test\0.evil.test", 28);
        const std::string nul_issuer("ca\0.spoof.test", 14);
        auto subj = make_cn_name(V_ASN1_UTF8STRING,
                                 reinterpret_cast<const unsigned char*>(nul_cn.data()),
                                 nul_cn.size());
        auto iss = make_cn_name(V_ASN1_UTF8STRING,
                                reinterpret_cast<const unsigned char*>(nul_issuer.data()),
                                nul_issuer.size());
        GeneralNamesPtr sans(sk_GENERAL_NAME_new_null());
        push_dns_san(sans.get(), std::string("pay\0pal.test", 12));
        push_dns_san(sans.get(), std::string("trusted.test\0.attacker.test", 27));
        push_dns_san(sans.get(), std::string("\0", 1));

        auto cert = make_signed_cert(pkey.get(), subj.get(), iss.get(), sans.get());
        check(cert != nullptr, "create synthetic cert with embedded NUL CN/Issuer/SANs");
        if (cert) {
            TLSInfo tls{};
            port_populate_tls_cert_fields(tls, cert.get());
            check(tls.cn == "good.example.test\\0.evil.test",
                  "embedded NUL in CN is visibly escaped (not truncated or masked)");
            check(tls.issuer == "ca\\0.spoof.test",
                  "embedded NUL in Issuer is visibly escaped");
            check(tls.sans.size() == 3U &&
                      tls.sans[0] == "pay\\0pal.test" &&
                      tls.sans[1] == "trusted.test\\0.attacker.test" &&
                      tls.sans[2] == "\\0",
                  "embedded NUL in SANs (including single-NUL SAN) is visibly escaped");
            check(!tls.expiry.empty() && !tls.expired,
                  "valid certificate expiry is formatted and marked non-expired");
        }
    }

    // 4. Control characters, ANSI escapes, and newlines in CN and SANs are escaped (single-line, unmasked).
    {
        const std::string ctrl_cn = "host.test\r\n    | hint [CRIT] fake";
        auto subj = make_cn_name(V_ASN1_UTF8STRING,
                                 reinterpret_cast<const unsigned char*>(ctrl_cn.data()),
                                 ctrl_cn.size());
        GeneralNamesPtr sans(sk_GENERAL_NAME_new_null());
        push_dns_san(sans.get(), "col\x1b[31mor.test");
        push_dns_san(sans.get(), "tab\tline\nend.test");

        auto cert = make_signed_cert(pkey.get(), subj.get(), subj.get(), sans.get());
        check(cert != nullptr, "create synthetic cert with control/ANSI chars");
        if (cert) {
            TLSInfo tls{};
            port_populate_tls_cert_fields(tls, cert.get());
            check(tls.cn == "host.test\\x0d\\x0a    | hint [CRIT] fake",
                  "CRLF injection in CN is escaped to single-line hex");
            check(tls.sans.size() == 2U &&
                      tls.sans[0] == "col\\x1b[31mor.test" &&
                      tls.sans[1] == "tab\\x09line\\x0aend.test",
                  "ESC/TAB/LF in SANs are escaped and not silently stripped");
            check(tls.cn.find('\n') == std::string::npos &&
                      tls.cn.find('\r') == std::string::npos &&
                      tls.sans[0].find('\x1b') == std::string::npos,
                  "no raw control or ESC bytes remain in CN or SANs");
        }
    }

    // 5. BMPString (UTF-16BE), valid UTF-8, and C1 control UTF-8 in CN.
    {
        const std::string ascii = "bmp.example.test";
        std::vector<unsigned char> bmp;
        bmp.reserve(ascii.size() * 2U);
        for (char c : ascii) {
            bmp.push_back(0x00U);
            bmp.push_back(static_cast<unsigned char>(c));
        }
        auto subj = make_cn_name(V_ASN1_BMPSTRING, bmp.data(), bmp.size());
        auto cert = make_signed_cert(pkey.get(), subj.get(), subj.get(), nullptr);
        check(cert != nullptr, "create synthetic cert with BMPString CN");
        if (cert) {
            TLSInfo tls{};
            port_populate_tls_cert_fields(tls, cert.get());
            check(tls.cn == "bmp.example.test",
                  "BMPString UTF-16BE CN decodes cleanly without NUL artifacts");
        }
    }
    {
        // Valid UTF-8 "tüv.example.test" followed by C1 CSI (U+009B = 0xC2 0x9B).
        const std::string utf8_cn = "t\xc3\xbcv.example.test\xc2\x9b" "31m";
        auto subj = make_cn_name(V_ASN1_UTF8STRING,
                                 reinterpret_cast<const unsigned char*>(utf8_cn.data()),
                                 utf8_cn.size());
        auto cert = make_signed_cert(pkey.get(), subj.get(), subj.get(), nullptr);
        check(cert != nullptr, "create synthetic cert with valid UTF-8 and C1 control CN");
        if (cert) {
            TLSInfo tls{};
            port_populate_tls_cert_fields(tls, cert.get());
            check(tls.cn == "t\xc3\xbcv.example.test\\xc2\\x9b" "31m",
                  "valid UTF-8 in CN is preserved while C1 control U+009B is escaped");
        }
    }

    // 6. Full binary byte range 0x80..0xFF in malformed UTF8String CN and IA5String SANs.
    {
        std::vector<unsigned char> bad_cn_bytes;
        for (unsigned int b = 0x80U; b <= 0x9FU; ++b) bad_cn_bytes.push_back(static_cast<unsigned char>(b));
        bad_cn_bytes.push_back(0xFEU);
        bad_cn_bytes.push_back(0xFFU);
        const std::string placeholder = "placeholder.example.test";
        auto subj = make_cn_name(V_ASN1_UTF8STRING,
                                 reinterpret_cast<const unsigned char*>(placeholder.data()),
                                 placeholder.size());

        GeneralNamesPtr sans(sk_GENERAL_NAME_new_null());
        for (unsigned int base = 0x80U; base <= 0xE0U; base += 0x20U) {
            std::string chunk;
            chunk.reserve(32U);
            for (unsigned int b = base; b < base + 0x20U; ++b) {
                chunk.push_back(static_cast<char>(static_cast<unsigned char>(b)));
            }
            push_dns_san(sans.get(), chunk);
        }

        auto cert = make_signed_cert(pkey.get(), subj.get(), subj.get(), sans.get());
        check(cert != nullptr, "create synthetic cert with 0x80..0xFF bytes in CN and SANs");
        if (cert) {
            const X509_NAME_ENTRY* entry = X509_NAME_get_entry(X509_get_subject_name(cert.get()), 0);
            ASN1_STRING* cn_asn1 = entry ? const_cast<ASN1_STRING*>(X509_NAME_ENTRY_get_data(entry)) : nullptr;
            check(cn_asn1 != nullptr, "locate subject CN ASN1_STRING for malformed UTF-8 test");
            if (cn_asn1) {
                set_asn1_bytes(cn_asn1, bad_cn_bytes.data(), bad_cn_bytes.size());
            }
            ERR_clear_error();
            TLSInfo tls{};
            port_populate_tls_cert_fields(tls, cert.get());
            const std::string expected_cn = hex_escape_range(0x80U, 0x9FU) + "\\xfe\\xff";
            check(tls.cn == expected_cn,
                  "malformed UTF8String CN bytes 0x80..0x9F,0xFE..0xFF escape cleanly");
            check(ERR_peek_error() == 0UL,
                  "malformed UTF8String fallback leaves OpenSSL error queue clean");
            check(tls.sans.size() == 4U &&
                      tls.sans[0] == hex_escape_range(0x80U, 0x9FU) &&
                      tls.sans[1] == hex_escape_range(0xA0U, 0xBFU) &&
                      tls.sans[2] == hex_escape_range(0xC0U, 0xDFU) &&
                      tls.sans[3] == hex_escape_range(0xE0U, 0xFFU),
                  "all 128 high byte values 0x80..0xFF in SANs escape deterministically");
        }
    }

    // 7. Empty/null-data SANs, non-DNS SANs, overlong SANs, boundary 253+NUL SAN, and >128 SAN cap.
    {
        const std::string cn_str = "bounded.example.test";
        auto subj = make_cn_name(V_ASN1_UTF8STRING,
                                 reinterpret_cast<const unsigned char*>(cn_str.data()),
                                 cn_str.size());
        GeneralNamesPtr sans(sk_GENERAL_NAME_new_null());
        // Uninitialized IA5String (data == nullptr, len == 0), explicit empty "", and non-DNS IP.
        push_dns_san(sans.get(), "", false);
        push_dns_san(sans.get(), "", true);
        push_ip4_san(sans.get(), 127, 0, 0, 1);

        // Overlong SANs.
        push_dns_san(sans.get(), std::string(1000U, 'a'));
        push_dns_san(sans.get(), std::string(253U, 'b') + std::string("\0.evil.test", 11));
        push_dns_san(sans.get(), std::string(100U, static_cast<char>(0xFFU)));

        auto cert = make_signed_cert(pkey.get(), subj.get(), subj.get(), sans.get());
        check(cert != nullptr, "create synthetic cert with empty/non-DNS/overlong SANs");
        if (cert) {
            TLSInfo tls{};
            port_populate_tls_cert_fields(tls, cert.get());
            check(tls.sans.size() == 3U,
                  "empty, null-data, and non-DNS SANs are skipped cleanly");
            check(tls.sans.size() == 3U && tls.sans[0] == std::string(255U, 'a'),
                  "1000-byte SAN is capped at exactly 255 bytes");
            check(tls.sans.size() == 3U &&
                      tls.sans[1].size() == 255U &&
                      tls.sans[1] == std::string(253U, 'b') + "\\0",
                  "253-byte hostname followed by NUL preserves \\0 at 255-byte boundary");
            check(tls.sans.size() == 3U &&
                      tls.sans[2].size() == 252U &&
                      tls.sans[2].substr(0, 4) == "\\xff" &&
                      tls.sans[2].substr(248, 4) == "\\xff",
                  "100x 0xFF SAN caps at 252 bytes without splitting \\xff escape");
        }
    }
    {
        const std::string cn_str = "many-sans.example.test";
        auto subj = make_cn_name(V_ASN1_UTF8STRING,
                                 reinterpret_cast<const unsigned char*>(cn_str.data()),
                                 cn_str.size());
        GeneralNamesPtr sans(sk_GENERAL_NAME_new_null());
        for (int i = 0; i < 5; ++i) push_dns_san(sans.get(), "", true);
        for (int i = 0; i < 200; ++i) {
            push_dns_san(sans.get(), "s" + std::to_string(i) + ".example.test");
        }
        auto cert = make_signed_cert(pkey.get(), subj.get(), subj.get(), sans.get());
        check(cert != nullptr, "create synthetic cert with 5 empty + 200 valid SANs");
        if (cert) {
            TLSInfo tls{};
            port_populate_tls_cert_fields(tls, cert.get());
            check(tls.sans.size() == 128U &&
                      tls.sans.front() == "s0.example.test" &&
                      tls.sans.back() == "s127.example.test",
                  "SAN list caps at 128 entries and empty SANs do not starve valid entries");
        }
    }

    // 8. Live loopback TLS handshake with synthetic hostile X.509 cert + 0x80..0xFF HTTP headers.
    {
        const std::string nul_cn("wire.example.test\0.spoof.test", 29);
        auto subj = make_cn_name(V_ASN1_UTF8STRING,
                                 reinterpret_cast<const unsigned char*>(nul_cn.data()),
                                 nul_cn.size());
        GeneralNamesPtr sans(sk_GENERAL_NAME_new_null());
        push_dns_san(sans.get(), "", true);
        push_dns_san(sans.get(), std::string("san\0.spoof.test", 15));
        push_dns_san(sans.get(), std::string(400U, 'z'));
        for (int i = 0; i < 140; ++i) {
            push_dns_san(sans.get(), "live" + std::to_string(i) + ".example.test");
        }
        auto cert = make_signed_cert(pkey.get(), subj.get(), subj.get(), sans.get());
        check(cert != nullptr, "create live loopback hostile X.509 cert");
        if (cert) {
            LocalTlsServer srv;
            check(srv.start_with_cert(false, cert.get(), pkey.get()),
                  "start loopback TLS server with synthetic hostile X.509 cert");
            std::string high_bytes;
            for (unsigned int b = 0x80U; b <= 0xFFU; ++b) {
                high_bytes.push_back(static_cast<char>(static_cast<unsigned char>(b)));
            }
            srv.reset_observations({
                {"/", "HTTP/1.1 200 OK\r\nX-Bin: " + high_bytes +
                      "\r\nSeRvEr: LoopbackTLS/1.0\r\nContent-Length: 0\r\n\r\n"},
            });

            const TLSInfo direct_tls = port_inspect_tls("127.0.0.1", srv.port, 2000, "127.0.0.1");
            check(direct_tls.cn == "wire.example.test\\0.spoof.test",
                  "port_inspect_tls over loopback preserves escaped NUL in CN");
            check(direct_tls.sans.size() == 128U &&
                      direct_tls.sans[0] == "san\\0.spoof.test" &&
                      direct_tls.sans[1] == std::string(255U, 'z') &&
                      direct_tls.sans[2] == "live0.example.test",
                  "port_inspect_tls over loopback caps SAN count/length and escapes NUL SAN");

            const TlsHttpResult res = port_probe_tls_http("127.0.0.1", srv.port, 2000, "127.0.0.1", 0);
            check(res.tls_ok && res.tls.cn == "wire.example.test\\0.spoof.test" &&
                      res.tls.sans.size() == 128U,
                  "port_probe_tls_http over loopback safely parses hostile X.509 cert");
            check(res.http_ok && res.http.status_code == 200 && res.http.server == "LoopbackTLS/1.0",
                  "port_probe_tls_http safely lowers HTTP headers containing 0x80..0xFF bytes");
        }
    }
}

struct LoopbackTcpFixture {
    FdGuard listen_fd{-1};
    int port = 0;
    std::atomic<bool> stop{false};
    std::thread worker;

    bool start(std::function<void(FdGuard)> handler, bool ipv6 = false) {
        listen_fd = FdGuard(socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0));
        if (listen_fd.get() < 0) return false;
        int one = 1;
        setsockopt(listen_fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (ipv6) {
            setsockopt(listen_fd.get(), IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
            sockaddr_in6 addr6{};
            addr6.sin6_family = AF_INET6;
            addr6.sin6_addr = in6addr_loopback;
            addr6.sin6_port = 0;
            if (bind(listen_fd.get(), reinterpret_cast<sockaddr*>(&addr6), sizeof(addr6)) != 0) return false;
            if (listen(listen_fd.get(), 16) != 0) return false;
            socklen_t len = sizeof(addr6);
            if (getsockname(listen_fd.get(), reinterpret_cast<sockaddr*>(&addr6), &len) != 0) return false;
            port = ntohs(addr6.sin6_port);
        } else {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            if (bind(listen_fd.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return false;
            if (listen(listen_fd.get(), 16) != 0) return false;
            socklen_t len = sizeof(addr);
            if (getsockname(listen_fd.get(), reinterpret_cast<sockaddr*>(&addr), &len) != 0) return false;
            port = ntohs(addr.sin_port);
        }
        worker = std::thread([this, h = std::move(handler)]() {
            while (!stop.load()) {
                pollfd pfd{listen_fd.get(), POLLIN, 0};
                if (poll(&pfd, 1, 20) <= 0) continue;
                FdGuard client(accept(listen_fd.get(), nullptr, nullptr));
                if (client.get() < 0) continue;
                h(std::move(client));
            }
        });
        return true;
    }

    ~LoopbackTcpFixture() {
        stop = true;
        if (worker.joinable()) worker.join();
    }
};

std::vector<uint8_t> build_mysql_v10_packet(const std::string& version,
                                            const std::string& auth_plugin,
                                            bool include_plugin_cap = true) {
    std::vector<uint8_t> body;
    body.push_back(0x0aU);
    body.insert(body.end(), version.begin(), version.end());
    body.push_back(0x00U);
    for (int i = 0; i < 4; ++i) body.push_back(0x01U); // conn_id
    for (int i = 0; i < 8; ++i) body.push_back(0x41U); // auth_part_1
    body.push_back(0x00U); // filler
    body.push_back(0xffU); body.push_back(0xf7U); // cap_lo (CLIENT_SECURE_CONNECTION = 0x8000)
    body.push_back(0x21U); // charset
    body.push_back(0x02U); body.push_back(0x00U); // status
    body.push_back(include_plugin_cap ? 0x0fU : 0x00U); // cap_hi (CLIENT_PLUGIN_AUTH = 0x0008)
    body.push_back(0x00U);
    body.push_back(0x15U); // auth_plugin_data_len = 21
    for (int i = 0; i < 10; ++i) body.push_back(0x00U); // reserved
    for (int i = 0; i < 12; ++i) body.push_back(0x42U); // auth_part_2
    body.push_back(0x00U);
    if (!auth_plugin.empty()) {
        body.insert(body.end(), auth_plugin.begin(), auth_plugin.end());
        body.push_back(0x00U);
    }
    std::vector<uint8_t> pkt;
    pkt.push_back(static_cast<uint8_t>(body.size() & 0xffU));
    pkt.push_back(static_cast<uint8_t>((body.size() >> 8U) & 0xffU));
    pkt.push_back(static_cast<uint8_t>((body.size() >> 16U) & 0xffU));
    pkt.push_back(0x00U);
    pkt.insert(pkt.end(), body.begin(), body.end());
    return pkt;
}

std::vector<uint8_t> build_mysql_err_packet(uint16_t err_code, const std::string& body_after_code) {
    const size_t payload_len = 3U + body_after_code.size();
    std::vector<uint8_t> pkt;
    pkt.push_back(static_cast<uint8_t>(payload_len & 0xffU));
    pkt.push_back(static_cast<uint8_t>((payload_len >> 8U) & 0xffU));
    pkt.push_back(static_cast<uint8_t>((payload_len >> 16U) & 0xffU));
    pkt.push_back(0x00U);
    pkt.push_back(0xffU);
    pkt.push_back(static_cast<uint8_t>(err_code & 0xffU));
    pkt.push_back(static_cast<uint8_t>((err_code >> 8U) & 0xffU));
    pkt.insert(pkt.end(), body_after_code.begin(), body_after_code.end());
    return pkt;
}

std::vector<uint8_t> build_mysql_minimal_v10(const std::string& version,
                                             uint8_t filler,
                                             size_t trailing_after_ver_nul) {
    std::vector<uint8_t> body;
    body.push_back(0x0aU);
    body.insert(body.end(), version.begin(), version.end());
    body.push_back(0x00U);
    for (size_t i = 0U; i < trailing_after_ver_nul; ++i) {
        if (i < 4U) body.push_back(0x01U);       // conn_id
        else if (i < 12U) body.push_back(0x41U); // auth_part_1
        else if (i == 12U) body.push_back(filler);
        else body.push_back(0x00U);              // cap_lo / charset / status
    }
    std::vector<uint8_t> pkt;
    pkt.push_back(static_cast<uint8_t>(body.size() & 0xffU));
    pkt.push_back(static_cast<uint8_t>((body.size() >> 8U) & 0xffU));
    pkt.push_back(static_cast<uint8_t>((body.size() >> 16U) & 0xffU));
    pkt.push_back(0x00U);
    pkt.insert(pkt.end(), body.begin(), body.end());
    return pkt;
}

std::vector<uint8_t> build_pg_frame(uint8_t tag, const std::vector<uint8_t>& payload) {
    const uint32_t mlen = static_cast<uint32_t>(4U + payload.size());
    std::vector<uint8_t> out;
    out.push_back(tag);
    out.push_back(static_cast<uint8_t>((mlen >> 24U) & 0xffU));
    out.push_back(static_cast<uint8_t>((mlen >> 16U) & 0xffU));
    out.push_back(static_cast<uint8_t>((mlen >> 8U) & 0xffU));
    out.push_back(static_cast<uint8_t>(mlen & 0xffU));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

void http_response_validation_checks() {
    const auto parse = [](const std::string& raw) {
        HttpInfo info;
        port_parse_http_response(raw, info);
        return info;
    };
    const std::string early = "HTTP/1.1 103 Early Hints\r\nServer: Interim\r\n"
                              "Strict-Transport-Security: max-age=100\r\n\r\n";
    const std::string complete = "HTTP/1.1 200 OK\r\nServer: Final\r\n\r\n<title>Final</title>";
    const auto final = parse(early + "HTTP/1.1 100 Continue\r\n\r\n" + complete);
    check(final.status_code == 200 && final.server == "Final" && final.title == "Final" && !final.hsts,
          "C6: interim headers do not contribute fields to the final response");
    check(parse(early).status_code == 0 &&
              parse(early + "HTTP/1.1 200 OK\r\nServer: Incomplete").status_code == 0,
          "C6/C5: interim-only and partially received final headers remain unknown");
    const auto switching =
        parse("HTTP/1.1 101 Switching Protocols\r\nUpgrade: example\r\n\r\n" + complete);
    check(switching.status_code == 101 && switching.server.empty() && switching.title.empty(),
          "C6: upgraded bytes are outside the HTTP message");

    struct InvalidResponse {
        const char* response;
        const char* reason;
    };
    for (const auto& fixture : {
             InvalidResponse{"HTTP/1.1 200 OK\r\nServer: Incomplete\r\n", "missing terminator"},
             InvalidResponse{"HTTP/1.1 200 OK\r\n Server: Folded\r\n\r\n", "folded field"},
             InvalidResponse{"HTTP/1.1 200 OK\r\nServer : Invalid\r\n\r\n", "invalid field name"},
             InvalidResponse{"HTTP/1.1 +20 Invalid\r\nServer: Misleading\r\n\r\n", "invalid status"},
             InvalidResponse{"HTTP/1.1 200 OK\r\nServer: Mixed\n\r\n", "mixed line endings"},
             InvalidResponse{"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nAB",
                             "conflicting lengths"},
             InvalidResponse{"HTTP/1.1 200 OK\r\nContent-Length: 999999999999999999999999\r\n\r\n",
                             "length overflow"},
             InvalidResponse{"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
                             "ambiguous framing"},
             InvalidResponse{"HTTP/1.1 200 OK\r\nX-Note: Invalid\rX\r\n\r\n", "field control byte"},
             InvalidResponse{"HTTP/1.1 103 Early Hints\r\nContent-Length: 3\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
                             "framed interim response"},
         }) {
        const auto info = parse(fixture.response);
        check(info.status_code == 0 && info.server.empty() && info.title.empty(),
              std::string("C6: reject ") + fixture.reason);
    }

    const std::string status_and_field = "HTTP/1.1 200 OK\r\nX-Pad: ";
    constexpr size_t limit = 65536U;
    const auto at_limit = status_and_field + std::string(limit - status_and_field.size() - 4U, 'A') + "\r\n\r\n";
    check(parse(at_limit).status_code == 200 &&
              parse(at_limit.substr(0U, limit - 1U)).status_code == 0 &&
              parse(status_and_field + std::string(limit, 'A') + "\r\n\r\n").status_code == 0,
          "C6/C5: require the complete header terminator within the buffer limit");
    const auto lf = parse("HTTP/1.0 200 OK\nServer: Compatible\n\n");
    check(lf.status_code == 200 && lf.server == "Compatible",
          "C6: consistently LF-delimited HTTP/1.0 remains readable");

    const auto bounded = parse("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n"
                               "Content-Length: 1\r\n\r\nX<title>Outside body</title>");
    const auto chunked = parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                               "0\r\n\r\n<title>Not a decoded body</title>");
    const auto compressed = parse("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n<title>Encoded</title>");
    const auto non_html = parse("HTTP/1.1 200 OK\r\nContent-Type: text/plain; note=html\r\n\r\n"
                                "<title>Plain text</title>");
    const auto no_body = parse("HTTP/1.1 304 Not Modified\r\nContent-Length: 21\r\n\r\n"
                               "<title>No body</title>");
    check(bounded.status_code == 200 && bounded.title.empty() &&
              chunked.status_code == 200 && chunked.title.empty() &&
              compressed.status_code == 200 && compressed.title.empty() &&
              non_html.status_code == 200 && non_html.title.empty() &&
              no_body.status_code == 304 && no_body.title.empty(),
          "C6: title observations stay within an eligible unencoded body");

    const auto ambiguous = parse("HTTP/1.1 200 OK\r\nServer: First\r\nServer: Second\r\nServer: First\r\n"
                                 "X-Powered-By: Same\r\nX-Powered-By: Same\r\n\r\n");
    check(ambiguous.status_code == 200 && ambiguous.server.empty() && ambiguous.powered_by == "Same",
          "C6: conflicting metadata stays unknown while identical observations agree");

    const std::string redirect = "HTTP/1.1 302 Found\r\nLocation: ";
    check(parse(redirect + "\t/path?name=value#section \t\r\n\r\n").redirect_location ==
              "/path?name=value#section",
          "C6: Location preserves the exact value after HTTP OWS");
    check(parse(redirect + "/first\r\nLocation: /second\r\n\r\n").redirect_location.empty() &&
              parse(redirect + "/some\xE2\x80\xAE" "path\r\n\r\n").redirect_location.empty() &&
              parse(redirect + "/" + std::string(4096U, 'x') + "\r\n\r\n").redirect_location.empty(),
          "C6: ambiguous, transformed and overlong Location values stay unpublished");

    auto confirmed = parse(complete);
    port_parse_http_response(early, confirmed);
    check(confirmed.status_code == 200 && confirmed.server == "Final" && confirmed.title == "Final",
          "C6/C5: an incomplete later observation preserves the earlier confirmed result");

    // C6 P3: autonomous synthetic stream checks (no sockets or network operations).
    struct ScriptedHttpStream final : PortHttpStreamOps {
        enum class StepKind {
            DataChunk,
            CleanEof,
            WouldBlock,
            ReadError,
            WaitCancelled,
            WaitTimeout
        };
        struct Step {
            StepKind kind = StepKind::CleanEof;
            std::string payload;
            int err_code = 0;
            short revents = POLLIN;
            bool cancel_on_step = false;
        };

        std::vector<Step> steps;
        CancellationToken* token = nullptr;
        size_t idx = 0U;
        size_t chunk_offset = 0U;
        int wait_calls = 0;
        int recv_calls = 0;

        PortWaitStatus wait_readable(short& revents_out) override {
            ++wait_calls;
            revents_out = 0;
            if (idx >= steps.size()) return PortWaitStatus::Timeout;
            const auto& step = steps[idx];
            if (step.kind == StepKind::WaitCancelled) {
                if (step.cancel_on_step && token) {
                    token->cancelled.store(true, std::memory_order_relaxed);
                }
                ++idx;
                return PortWaitStatus::Cancelled;
            }
            if (step.kind == StepKind::WaitTimeout) {
                if (step.cancel_on_step && token) {
                    token->cancelled.store(true, std::memory_order_relaxed);
                }
                ++idx;
                return PortWaitStatus::Timeout;
            }
            revents_out = step.revents;
            return PortWaitStatus::Ready;
        }

        ssize_t recv_bytes(char* buf, size_t max_len, int& err_out) override {
            ++recv_calls;
            err_out = 0;
            if (idx >= steps.size()) return 0;
            const auto& step = steps[idx];
            if (step.kind == StepKind::DataChunk) {
                const size_t avail = step.payload.size() - chunk_offset;
                const size_t n = std::min<size_t>(avail, max_len);
                if (n > 0U) std::memcpy(buf, step.payload.data() + chunk_offset, n);
                chunk_offset += n;
                if (chunk_offset >= step.payload.size()) {
                    const bool trigger_cancel = step.cancel_on_step;
                    chunk_offset = 0U;
                    ++idx;
                    if (trigger_cancel && token) {
                        token->cancelled.store(true, std::memory_order_relaxed);
                    }
                }
                return static_cast<ssize_t>(n);
            }
            if (step.kind == StepKind::CleanEof) {
                const bool trigger_cancel = step.cancel_on_step;
                ++idx;
                if (trigger_cancel && token) {
                    token->cancelled.store(true, std::memory_order_relaxed);
                }
                return 0;
            }
            if (step.kind == StepKind::WouldBlock) {
                const bool trigger_cancel = step.cancel_on_step;
                ++idx;
                if (trigger_cancel && token) {
                    token->cancelled.store(true, std::memory_order_relaxed);
                }
                err_out = EAGAIN;
                return -1;
            }
            if (step.kind == StepKind::ReadError) {
                const int err = step.err_code != 0 ? step.err_code : ECONNRESET;
                const bool trigger_cancel = step.cancel_on_step;
                ++idx;
                if (trigger_cancel && token) {
                    token->cancelled.store(true, std::memory_order_relaxed);
                }
                err_out = err;
                return -1;
            }
            err_out = EAGAIN;
            return -1;
        }
    };

    // 1. Cancellation before receiving a completed result.
    {
        CancellationToken token;
        token.cancelled.store(true, std::memory_order_relaxed);
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nref: refs/heads/main\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, false},
        };
        HttpInfo path_info{};
        const bool ok = port_collect_http_path_response("/.git/HEAD", stream, path_info);
        check(!ok && path_info.interesting_paths.empty() &&
                  stream.wait_calls == 0 && stream.recv_calls == 0,
              "C6 P3: pre-cancelled path probe performs no reads and publishes nothing");

        HttpInfo main_info{};
        bool allow_paths = true;
        port_collect_http_main_response(stream, main_info, &allow_paths);
        check(main_info.status_code == 0 && !allow_paths &&
                  stream.wait_calls == 0 && stream.recv_calls == 0,
              "C6 P3: pre-cancelled main probe performs no reads and publishes nothing");
    }
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        stream.steps = {
            {ScriptedHttpStream::StepKind::WaitCancelled, "", 0, 0, true},
        };
        HttpInfo info{};
        const bool ok = port_collect_http_path_response("/.git/HEAD", stream, info);
        check(!ok && info.interesting_paths.empty() &&
                  stream.wait_calls == 1 && stream.recv_calls == 0,
              "C6 P3: cancellation during wait before data yields no path result");
    }

    // 2. Cancellation after receiving a completed result (EOF-delimited and Content-Length).
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk,
             "ref: refs/heads/main\n", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, true},
        };
        HttpInfo info{};
        const bool ok = port_collect_http_path_response("/.git/HEAD", stream, info);
        check(ok && token.cancelled.load(std::memory_order_relaxed) &&
                  info.interesting_paths == std::vector<std::string>{"/.git/HEAD (git repo exposed)"},
              "C6 P3: cancellation after clean EOF preserves completed unframed /.git/HEAD result");
    }
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n# cfg\nDB_PASSWORD=synth_value\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, true},
        };
        HttpInfo info{};
        const bool ok = port_collect_http_path_response("/.env", stream, info);
        check(ok && token.cancelled.load(std::memory_order_relaxed) &&
                  info.interesting_paths == std::vector<std::string>{"/.env (env file exposed)"},
              "C6 P3: cancellation after clean EOF preserves completed unframed /.env result");
    }
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 21\r\n\r\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk,
             "ref: refs/heads/main\n", 0, POLLIN, true},
        };
        HttpInfo info{};
        const bool ok = port_collect_http_path_response("/.git/HEAD", stream, info);
        check(ok && token.cancelled.load(std::memory_order_relaxed) &&
                  info.interesting_paths == std::vector<std::string>{"/.git/HEAD (git repo exposed)"},
              "C6 P3: cancellation on completing Content-Length body preserves /.git/HEAD result");
    }
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nServer: Synth/1.0\r\nContent-Type: text/html\r\n\r\n"
             "<html><title>Ready</title></html>",
             0, POLLIN, true},
        };
        HttpInfo info{};
        bool allow_paths = false;
        port_collect_http_main_response(stream, info, &allow_paths);
        check(info.status_code == 200 && info.server == "Synth/1.0" &&
                  info.title == "Ready" && allow_paths,
              "C6 P3: cancellation on completing main HTTP response preserves confirmed metadata");
    }
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nServer: SynthEof/1.0\r\nContent-Type: text/html\r\n\r\n"
             "<p>no title</p>",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, true},
        };
        HttpInfo info{};
        bool allow_paths = false;
        port_collect_http_main_response(stream, info, &allow_paths);
        check(info.status_code == 200 && info.server == "SynthEof/1.0" &&
                  info.title.empty() && allow_paths,
              "C6 P3: cancellation after main HTTP clean EOF preserves confirmed headers");
    }

    // 3. Incomplete or invalid data on cancellation must not be published as complete.
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream mid_hdr;
        mid_hdr.token = &token;
        mid_hdr.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nServer: Trun", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::WouldBlock, "", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::WaitCancelled, "", 0, 0, true},
        };
        HttpInfo info{};
        check(!port_collect_http_path_response("/admin", mid_hdr, info) &&
                  info.interesting_paths.empty(),
              "C6 P3: truncated headers cancelled mid-stream are not published");

        token.cancelled.store(false, std::memory_order_relaxed);
        ScriptedHttpStream eof_hdr;
        eof_hdr.token = &token;
        eof_hdr.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nServer: Trun", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, true},
        };
        HttpInfo main_info{};
        port_collect_http_main_response(eof_hdr, main_info);
        check(main_info.status_code == 0 && main_info.server.empty(),
              "C6 P3: truncated main headers with EOF and cancel remain unpublished");

        token.cancelled.store(false, std::memory_order_relaxed);
        ScriptedHttpStream path_eof_hdr;
        path_eof_hdr.token = &token;
        path_eof_hdr.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nServer: Trun", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, true},
        };
        check(!port_collect_http_path_response("/admin", path_eof_hdr, info) &&
                  info.interesting_paths.empty(),
              "C6 P3: truncated path headers with EOF and cancel are rejected");
    }
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream interim_only;
        interim_only.token = &token;
        interim_only.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 103 Early Hints\r\nLink: </app.js>\r\n\r\n", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, true},
        };
        HttpInfo info{};
        check(!port_collect_http_path_response("/.git/HEAD", interim_only, info) &&
                  info.interesting_paths.empty(),
              "C6 P3: 103 interim-only response with EOF and cancel is rejected");
    }
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream unframed_no_eof;
        unframed_no_eof.token = &token;
        unframed_no_eof.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nref: refs/heads/main\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::WouldBlock, "", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::WaitCancelled, "", 0, 0, true},
        };
        HttpInfo info{};
        check(!port_collect_http_path_response("/.git/HEAD", unframed_no_eof, info) &&
                  info.interesting_paths.empty(),
              "C6 P3: unframed path body cancelled before EOF is not treated as complete");
    }
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream cl_mid_cancel;
        cl_mid_cancel.token = &token;
        cl_mid_cancel.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 200\r\n\r\n"
             "# cfg\nDB_PASSWORD=partial\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::WouldBlock, "", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::WaitCancelled, "", 0, 0, true},
        };
        HttpInfo info{};
        check(!port_collect_http_path_response("/.env", cl_mid_cancel, info) &&
                  info.interesting_paths.empty(),
              "C6 P3: truncated Content-Length path body cancelled mid-stream is not published");

        token.cancelled.store(false, std::memory_order_relaxed);
        ScriptedHttpStream cl_eof_cancel;
        cl_eof_cancel.token = &token;
        cl_eof_cancel.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 200\r\n\r\n"
             "# cfg\nDB_PASSWORD=partial\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, true},
        };
        check(!port_collect_http_path_response("/.env", cl_eof_cancel, info) &&
                  info.interesting_paths.empty(),
              "C6 P3: truncated Content-Length path body with premature EOF and cancel is rejected");
    }
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream reset_cancel;
        reset_cancel.token = &token;
        reset_cancel.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nref: refs/heads/main\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::ReadError, "", ECONNRESET, POLLIN, true},
        };
        HttpInfo info{};
        check(!port_collect_http_path_response("/.git/HEAD", reset_cancel, info) &&
                  info.interesting_paths.empty(),
              "C6 P3: read error (ECONNRESET) with cancel does not pass as clean EOF");
    }

    // 4. Clean completion without cancellation (including existing truncated CL non-cancelled contract).
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        HttpInfo info{};

        ScriptedHttpStream git_ok;
        git_ok.steps = {
            {ScriptedHttpStream::StepKind::DataChunk, "HTTP/1.1 200 OK\r\n", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk, "Content-Type: text/plain\r\n\r\n", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk, "ref: refs/heads/main\n", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, false},
        };
        ScriptedHttpStream env_trunc_no_cancel;
        env_trunc_no_cancel.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 200\r\n\r\n"
             "# cfg\nDB_PASSWORD=partial\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, false},
        };
        ScriptedHttpStream not_found;
        not_found.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", 0, POLLIN, false},
        };

        const bool r1 = port_collect_http_path_response("/.git/HEAD", git_ok, info);
        const bool r2 = port_collect_http_path_response("/.env", env_trunc_no_cancel, info);
        const bool r3 = port_collect_http_path_response("/admin", not_found, info);
        check(r1 && r2 && !r3 &&
                  info.interesting_paths ==
                      std::vector<std::string>{"/.git/HEAD (git repo exposed)", "/.env"},
              "C6 P3: non-cancelled paths complete cleanly and preserve truncated-CL contract");
    }

    // 5. No duplicate publication across multi-path sequence with post-EOF cancellation and re-parse.
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        HttpInfo info{};
        const std::vector<std::string> paths = {"/.git/HEAD", "/admin", "/.env", "/api/v1"};
        std::vector<ScriptedHttpStream> streams(paths.size());
        for (auto& s : streams) s.token = &token;

        streams[0].steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nref: refs/heads/main\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, false},
        };
        streams[1].steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>Admin</h1>",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, true},
        };
        streams[2].steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nDB_PASSWORD=should_not_run\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, false},
        };
        streams[3].steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", 0, POLLIN, false},
        };

        for (size_t i = 0U; i < paths.size(); ++i) {
            if (port_is_cancelled()) break;
            (void)port_collect_http_path_response(paths[i], streams[i], info);
        }
        check(info.interesting_paths ==
                      std::vector<std::string>{"/.git/HEAD (git repo exposed)", "/admin"} &&
                  streams[2].wait_calls == 0 && streams[2].recv_calls == 0 &&
                  streams[3].wait_calls == 0 && streams[3].recv_calls == 0,
              "C6 P3: post-EOF cancel preserves completed path once and stops remaining paths");

        port_parse_http_response(complete, info);
        check(info.status_code == 200 &&
                  info.interesting_paths ==
                      std::vector<std::string>{"/.git/HEAD (git repo exposed)", "/admin"},
              "C6 P3: subsequent HTTP response publication preserves paths without duplication");
    }

    // C6 predicates (A [P2] path response completion & B [P3] HTML title read predicate).
    // A0: Unframed path body < 1024 bytes with clean EOF and post-EOF cancellation (C6 P3 regression).
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        const std::string body = std::string(500U, '#') + "\nAPP_SECRET=small_ok\n";
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body, 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, true},
        };
        HttpInfo info{};
        const bool ok = port_collect_http_path_response("/.env", stream, info);
        check(ok && token.cancelled.load(std::memory_order_relaxed) &&
                  info.interesting_paths == std::vector<std::string>{"/.env (env file exposed)"},
              "C6 A0: unframed path body < 1024 bytes with clean EOF and cancel preserves content conclusion");
    }
    // A1: Unframed path body > 1024 bytes with key content after byte 1024 and clean EOF.
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + std::string(1024U, '#') + "\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk,
             "# tail\nDB_PASSWORD=after_1024\n", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, false},
        };
        HttpInfo info{};
        const bool ok = port_collect_http_path_response("/.env", stream, info);
        check(ok && info.interesting_paths == std::vector<std::string>{"/.env (env file exposed)"},
              "C6 A1: unframed /.env body > 1024 bytes reads through clean EOF and preserves content conclusion");
    }
    // A2: Unframed path body of exactly 1024 bytes in one chunk + clean EOF with simultaneous cancel.
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        const std::string tail = "\nDB_PASSWORD=exact_1024\n";
        const std::string body = std::string(1024U - tail.size(), '#') + tail;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body, 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, true},
        };
        HttpInfo info{};
        const bool ok = port_collect_http_path_response("/.env", stream, info);
        check(ok && token.cancelled.load(std::memory_order_relaxed) &&
                  info.interesting_paths == std::vector<std::string>{"/.env (env file exposed)"},
              "C6 A2: unframed 1024-byte /.env body waits for clean EOF and survives post-EOF cancel");
    }
    // A3: Unframed /.git/HEAD body > 1024 bytes with leading whitespace and clean EOF.
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        const std::string body = std::string(1050U, ' ') + "ref: refs/heads/main\n";
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body, 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, false},
        };
        HttpInfo info{};
        const bool ok = port_collect_http_path_response("/.git/HEAD", stream, info);
        check(ok && info.interesting_paths == std::vector<std::string>{"/.git/HEAD (git repo exposed)"},
              "C6 A3: unframed /.git/HEAD body > 1024 bytes reads to clean EOF and detects exposed git repo");
    }
    // A4: Unframed path body > 1024 bytes cancelled before EOF must not be treated as complete.
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" +
                 std::string(1100U, '#') + "\nDB_PASSWORD=unconfirmed\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::WouldBlock, "", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::WaitCancelled, "", 0, 0, true},
        };
        HttpInfo info{};
        const bool ok = port_collect_http_path_response("/.env", stream, info);
        check(!ok && info.interesting_paths.empty(),
              "C6 A4: unframed path body > 1024 bytes cancelled before EOF is not published");
    }
    // A5: Unframed path body > 1024 bytes interrupted by ECONNRESET before EOF (no cancel).
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" +
                 std::string(1100U, '#') + "\nDB_PASSWORD=reset_before_eof\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::ReadError, "", ECONNRESET, POLLIN, false},
        };
        HttpInfo info{};
        const bool ok = port_collect_http_path_response("/.env", stream, info);
        check(ok && info.interesting_paths == std::vector<std::string>{"/.env"} &&
                  stream.recv_calls >= 2,
              "C6 A5: unframed path body > 1024 bytes interrupted before EOF suppresses content conclusion");
    }
    // A6: Unframed path body exceeding 4096-byte cap stops at max_bytes without content conclusion.
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nDB_PASSWORD=over_limit\n" +
                 std::string(4200U, '#'),
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, false},
        };
        HttpInfo info{};
        const bool ok = port_collect_http_path_response("/.env", stream, info);
        check(ok && info.interesting_paths == std::vector<std::string>{"/.env"} &&
                  stream.idx == 0U,
              "C6 A6: unframed path body reaching max_bytes cap stops bounded without content conclusion");
    }
    // A7: Content-Length > 1024 bytes (within cap) completes exactly at Content-Length without waiting for EOF.
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.token = &token;
        const std::string tail = "\nDB_PASSWORD=cl_after_1024\n";
        const std::string part1 = std::string(1100U, '#');
        const std::string part2 = tail + std::string(1200U - part1.size() - tail.size(), '#');
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1200\r\n\r\n" + part1,
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk, part2, 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::WaitTimeout, "", 0, 0, false},
        };
        HttpInfo info{};
        const bool ok = port_collect_http_path_response("/.env", stream, info);
        check(ok && info.interesting_paths == std::vector<std::string>{"/.env (env file exposed)"} &&
                  stream.wait_calls == 1 && stream.recv_calls == 2,
              "C6 A7: Content-Length > 1024 path body completes at declared length without waiting for EOF");
    }
    // A8: Transfer-Encoding, Content-Encoding, non-200, and 1xx -> 200 path responses.
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream te_stream;
        te_stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk,
             "14\r\nDB_PASSWORD=chunked\n\r\n0\r\n\r\n", 0, POLLIN, false},
        };
        HttpInfo te_info{};
        const bool te_ok = port_collect_http_path_response("/.env", te_stream, te_info);

        ScriptedHttpStream ce_stream;
        ce_stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n\r\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk,
             "DB_PASSWORD=gzip\n", 0, POLLIN, false},
        };
        HttpInfo ce_info{};
        const bool ce_ok = port_collect_http_path_response("/.env", ce_stream, ce_info);

        ScriptedHttpStream interim_final;
        interim_final.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n"
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nDB_PASSWORD=interim\n",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, false},
        };
        HttpInfo if_info{};
        const bool if_ok = port_collect_http_path_response("/.env", interim_final, if_info);

        check(te_ok && te_info.interesting_paths == std::vector<std::string>{"/.env"} &&
                  te_stream.recv_calls == 1 &&
                  ce_ok && ce_info.interesting_paths == std::vector<std::string>{"/.env"} &&
                  ce_stream.recv_calls == 1 &&
                  !if_ok && if_info.interesting_paths.empty(),
              "C6 A8: Transfer-Encoding, Content-Encoding, and 1xx->200 path branches stop immediately and safely");
    }

    // B1: Stray </title> before opening <title>Real Title</title> across chunks.
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<!-- stray </title> before opening -->",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk,
             "<title>Real Title</title></html>", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::WaitTimeout, "", 0, 0, false},
        };
        HttpInfo info{};
        port_collect_http_main_response(stream, info);
        check(info.status_code == 200 && info.title == "Real Title" && stream.recv_calls == 2,
              "C6 B1: stray </title> before <title> does not stop read prematurely");
    }
    // B2: Case-insensitive stray </TITLE>, lookalike <titlebar>, and attributed mixed-case <TiTlE>.
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n</TITLE><titlebar>ignored</titlebar>",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk,
             "<TiTlE lang=\"en\" data-k=\"v\">  Mixed\tAttr Title \n</TiTlE >",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::WaitTimeout, "", 0, 0, false},
        };
        HttpInfo info{};
        port_collect_http_main_response(stream, info);
        check(info.status_code == 200 && info.title == "Mixed Attr Title" && stream.recv_calls == 2,
              "C6 B2: case-insensitive stray </TITLE> and <titlebar> do not preempt attributed <TiTlE>");
    }
    // B3: Stray </title> with no opening <title> continues reading until EOF without premature stop.
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nServer: StrayOnly/1.0\r\nContent-Type: text/html\r\n\r\n<p></title></p>",
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk,
             "<p>still no opening title</p>", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::CleanEof, "", 0, POLLIN, false},
        };
        HttpInfo info{};
        port_collect_http_main_response(stream, info);
        check(info.status_code == 200 && info.server == "StrayOnly/1.0" &&
                  info.title.empty() && stream.recv_calls == 3,
              "C6 B3: stray </title> without opening <title> reads to EOF and yields empty title");
    }
    // B4: Chunk fragmentation across tag boundaries (<title, attributes, </title, whitespace, >).
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n</tit", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk, "le><tit", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk, "le", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk, " lang=\"en\"", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk, ">Split ", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk, "Title</tit", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk, "le", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk, " \t", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk, ">after", 0, POLLIN, false},
            {ScriptedHttpStream::StepKind::WaitTimeout, "", 0, 0, false},
        };
        HttpInfo info{};
        port_collect_http_main_response(stream, info);
        check(info.status_code == 200 && info.title == "Split Title" && stream.recv_calls == 9,
              "C6 B4: chunk-split stray </title>, opening <title ...>, and closing </title > stay in bounds");
    }
    // B5: Stray </title> without <title> still stops at kMaxHttpTitleBodyBytes cap.
    {
        CancellationToken token;
        ScopedCancelToken scope(token);
        ScriptedHttpStream stream;
        stream.steps = {
            {ScriptedHttpStream::StepKind::DataChunk,
             "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n</title>" +
                 std::string(16500U, 'a'),
             0, POLLIN, false},
            {ScriptedHttpStream::StepKind::DataChunk,
             "<title>PastCap</title>", 0, POLLIN, false},
        };
        HttpInfo info{};
        port_collect_http_main_response(stream, info);
        check(info.status_code == 200 && info.title.empty() && stream.idx <= 1U,
              "C6 B5: stray </title> without opening tag still honors title body byte cap");
    }

    // C6 P2 (DV-16): RFC 9110 Section 7.2 outgoing HTTP Host formatting and TLS SNI contract.
    check(port_format_http_host("example.com", 80, false) == "example.com" &&
              port_format_http_host("Example.Test.", 80, false) == "Example.Test" &&
              port_format_http_host("127.0.0.1", 80, false) == "127.0.0.1" &&
              port_format_http_host("192.0.2.1", 80, false) == "192.0.2.1" &&
              port_format_http_host("::1", 80, false) == "[::1]" &&
              port_format_http_host("[::1]", 80, false) == "[::1]" &&
              port_format_http_host("2001:db8::1", 80, false) == "[2001:db8::1]" &&
              port_format_http_host("[2001:db8::1]", 80, false) == "[2001:db8::1]",
          "C6 H1: HTTP default port 80 omits :80 for DNS, IPv4, and IPv6");
    check(port_format_http_host("example.com", 8080, false) == "example.com:8080" &&
              port_format_http_host("Example.Test.", 8080, false) == "Example.Test:8080" &&
              port_format_http_host("127.0.0.1", 8080, false) == "127.0.0.1:8080" &&
              port_format_http_host("192.0.2.1", 8080, false) == "192.0.2.1:8080",
          "C6 H2: HTTP non-standard port 8080 appends :8080 for DNS and IPv4");
    check(port_format_http_host("::1", 8080, false) == "[::1]:8080" &&
              port_format_http_host("[::1]", 8080, false) == "[::1]:8080" &&
              port_format_http_host("2001:db8::1", 8080, false) == "[2001:db8::1]:8080" &&
              port_format_http_host("[2001:db8::1]", 8080, false) == "[2001:db8::1]:8080" &&
              port_format_http_host("fe80::1%lo", 8080, false) == "[fe80::1]:8080" &&
              port_format_http_host("[fe80::1%lo]", 8080, false) == "[fe80::1]:8080",
          "C6 H3: HTTP non-standard port 8080 brackets IPv6 without double brackets and appends :8080");
    check(port_format_http_host("example.com", 443, false) == "example.com:443" &&
              port_format_http_host("127.0.0.1", 443, false) == "127.0.0.1:443" &&
              port_format_http_host("::1", 443, false) == "[::1]:443" &&
              port_format_http_host("[::1]", 443, false) == "[::1]:443" &&
              port_format_http_host("2001:db8::1", 443, false) == "[2001:db8::1]:443",
          "C6 H4: plain HTTP on port 443 appends :443 for DNS, IPv4, and IPv6");
    check(port_format_http_host("example.com", 443, true) == "example.com" &&
              port_format_http_host("Example.Test.", 443, true) == "Example.Test" &&
              port_format_http_host("127.0.0.1", 443, true) == "127.0.0.1" &&
              port_format_http_host("192.0.2.1", 443, true) == "192.0.2.1" &&
              port_format_http_host("::1", 443, true) == "[::1]" &&
              port_format_http_host("[::1]", 443, true) == "[::1]" &&
              port_format_http_host("2001:db8::1", 443, true) == "[2001:db8::1]" &&
              port_format_http_host("[2001:db8::1]", 443, true) == "[2001:db8::1]",
          "C6 H5: HTTPS default port 443 omits :443 for DNS, IPv4, and IPv6");
    check(port_format_http_host("example.com", 8443, true) == "example.com:8443" &&
              port_format_http_host("127.0.0.1", 8443, true) == "127.0.0.1:8443" &&
              port_format_http_host("::1", 8443, true) == "[::1]:8443" &&
              port_format_http_host("[::1]", 8443, true) == "[::1]:8443" &&
              port_format_http_host("2001:db8::1", 8443, true) == "[2001:db8::1]:8443" &&
              port_format_http_host("[2001:db8::1]", 8443, true) == "[2001:db8::1]:8443",
          "C6 H6: HTTPS non-standard port 8443 appends :8443 for DNS, IPv4, and IPv6");
    check(port_format_http_host("example.com", 80, true) == "example.com:80" &&
              port_format_http_host("127.0.0.1", 80, true) == "127.0.0.1:80" &&
              port_format_http_host("::1", 80, true) == "[::1]:80" &&
              port_format_http_host("[::1]", 80, true) == "[::1]:80" &&
              port_format_http_host("2001:db8::1", 80, true) == "[2001:db8::1]:80",
          "C6 H7: HTTPS over port 80 appends :80 for DNS, IPv4, and IPv6");
    check(port_format_http_host("example.com:8080", 8080, false) == "example.com:8080" &&
              port_format_http_host("[::1]:8443", 8443, true) == "[::1]:8443" &&
              port_format_http_host("example.com:80", 80, false) == "example.com" &&
              port_format_http_host("[::1]:443", 443, true) == "[::1]" &&
              port_format_http_host("example.com:9090", 8080, false) == "example.com:8080" &&
              port_format_http_host("example.com", 1, false) == "example.com:1" &&
              port_format_http_host("[2001:db8::1]", 65535, true) == "[2001:db8::1]:65535",
          "C6 H8: already-ported inputs normalize cleanly and boundary ports 1/65535 work");
    check(port_format_http_host("example.com", 0, false).empty() &&
              port_format_http_host("example.com", -1, true).empty() &&
              port_format_http_host("example.com", 65536, false).empty() &&
              port_format_http_host("", 8080, false).empty() &&
              port_format_http_host("[[::1]]", 8080, false).empty() &&
              port_format_http_host("[::1", 8080, false).empty() &&
              port_format_http_host(":::", 8443, true).empty() &&
              port_format_http_host("evil.test\r\nX-Injected: 1", 8080, false).empty() &&
              port_format_http_host("example.com:99999", 8080, false).empty() &&
              port_format_http_host("127.0.0.1.", 8080, false).empty(),
          "C6 H9: invalid ports and malformed or CRLF hosts fail closed");
    check(port_format_http_host("::1") == "[::1]" &&
              port_format_http_host("[::1]") == "[::1]" &&
              port_format_http_host("2001:db8::1") == "[2001:db8::1]" &&
              port_format_http_host("[::1]:8443") == "[::1]:8443" &&
              port_format_http_host("127.0.0.1") == "127.0.0.1" &&
              port_format_http_host("Example.Test.") == "Example.Test" &&
              port_format_http_host("evil.test\r\nX-Injected: 1").empty(),
          "C6 H10: legacy 1-arg port_format_http_host preserves backward compatibility");
    check(port_normalize_sni_host("Example.Com.") == "example.com" &&
              port_normalize_sni_host("example.com") == "example.com" &&
              port_normalize_sni_host("example.com:8443").empty() &&
              port_normalize_sni_host("example.com:443").empty() &&
              port_normalize_sni_host("127.0.0.1").empty() &&
              port_normalize_sni_host("192.0.2.1").empty() &&
              port_normalize_sni_host("127.0.0.1:8443").empty() &&
              port_normalize_sni_host("::1").empty() &&
              port_normalize_sni_host("[::1]").empty() &&
              port_normalize_sni_host("[::1]:8443").empty() &&
              port_normalize_sni_host("2001:db8::1").empty() &&
              port_normalize_sni_host("[2001:db8::1]:8443").empty(),
          "C6 H11: TLS SNI contract stays DNS-only without port or brackets and empty for IPs");
}

void protocol_and_http_probe_checks() {
    // 1. HTTP parser: spaceless OWS headers, uppercase/attributed/multiline <title>, body-only title.
    {
        HttpInfo info{};
        const std::string raw =
            "HTTP/1.1 200 OK\r\n"
            "Server:nginx/1.26.0\r\n"
            "X-Powered-By:\tPHP/8.3.1\t\r\n"
            "Strict-Transport-Security:max-age=31536000; includeSubDomains\r\n"
            "Content-Security-Policy:default-src 'self'\r\n"
            "X-Frame-Options:DENY\r\n"
            "Location:/dashboard\r\n"
            "X-Header-Title: <title>FakeHeaderTitle</title>\r\n"
            "\r\n"
            "<html><head><TITLE lang=\"en\">\n  Real   Page\tTitle \n</TITLE></head></html>";
        port_parse_http_response(raw, info);
        check(info.status_code == 200 && info.server == "nginx/1.26.0" &&
                  info.powered_by == "PHP/8.3.1" && info.redirect_location == "/dashboard",
              "HTTP parser accepts spaceless OWS headers and trims tabs/spaces");
        check(info.hsts && info.csp && info.x_frame,
              "HTTP parser recognizes spaceless HSTS/CSP/X-Frame-Options headers");
        check(info.title == "Real Page Title",
              "HTTP parser extracts case-insensitive attributed multiline <TITLE> from body only");

        HttpInfo hdr_only{};
        port_parse_http_response("HTTP/1.1 200 OK\r\nX-Note: <title>NotBody</title>\r\n\r\n<p>no title</p>",
                                 hdr_only);
        check(hdr_only.title.empty(), "HTTP parser never extracts <title> from headers");
    }

    // 2. Plaintext port_probe_http: delayed multi-segment <TITLE> + aggressive /.env & /.git/HEAD + timeout cap.
    {
        std::atomic<bool> stall_git{false};
        std::atomic<bool> fake_env{true};
        std::atomic<bool> truncate_env{false};
        std::vector<FdGuard> stalled_fds;
        std::mutex stalled_mu;
        LoopbackTcpFixture srv;
        check(srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  char req_buf[1024];
                  pollfd rpfd{cfd, POLLIN, 0};
                  if (poll(&rpfd, 1, 500) <= 0) return;
                  const ssize_t n = recv(cfd, req_buf, sizeof(req_buf) - 1, 0);
                  if (n <= 0) return;
                  const std::string req(req_buf, static_cast<size_t>(n));
                  std::string path = "/";
                  if (req.rfind("GET ", 0) == 0) {
                      const size_t sp = req.find(' ', 4);
                      if (sp != std::string::npos) path = req.substr(4, sp - 4);
                  }
                  if (path == "/") {
                      const std::string h =
                          "HTTP/1.1 200 OK\r\nServer:ChunkedHttp/1.0\r\nX-Frame-Options:DENY\r\n"
                          "Content-Type: text/html; charset=utf-8\r\n\r\n";
                      (void)send(cfd, h.data(), h.size(), MSG_NOSIGNAL);
                      std::this_thread::sleep_for(std::chrono::milliseconds(15));
                      const std::string b = "<html><head><TITLE>DelayedChunk</TITLE></head></html>";
                      (void)send(cfd, b.data(), b.size(), MSG_NOSIGNAL);
                  } else if (path == "/.git/HEAD") {
                      if (stall_git.load()) {
                          std::lock_guard<std::mutex> lk(stalled_mu);
                          stalled_fds.push_back(std::move(client));
                          return;
                      }
                      const std::string r =
                          "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 21\r\n\r\n"
                          "ref: refs/heads/main\n";
                      (void)send(cfd, r.data(), r.size(), MSG_NOSIGNAL);
                  } else if (path == "/.env") {
                      if (fake_env.load()) {
                          const std::string r =
                              "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                              "Set-Cookie: sid=abc\r\n\r\n"
                              "<!DOCTYPE html><html><meta charset=\"utf-8\"></html>";
                          (void)send(cfd, r.data(), r.size(), MSG_NOSIGNAL);
                      } else {
                          std::string r =
                              "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n";
                          if (truncate_env.load()) r += "Content-Length: 200\r\n";
                          r += "\r\n# config\nDB_PASSWORD=fixture-value\n";
                          (void)send(cfd, r.data(), r.size(), MSG_NOSIGNAL);
                      }
                  } else {
                      const std::string r = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
                      (void)send(cfd, r.data(), r.size(), MSG_NOSIGNAL);
                  }
              }),
              "start loopback HTTP multi-chunk/aggressive fixture");

        const HttpInfo basic = port_probe_http("127.0.0.1", srv.port, 1000, false, "127.0.0.1");
        check(basic.status_code == 200 && basic.server == "ChunkedHttp/1.0" &&
                  basic.x_frame && basic.title == "DelayedChunk",
              "port_probe_http reads delayed multi-segment <TITLE> after \\r\\n\\r\\n");

        const HttpInfo agg_fp = port_probe_http("127.0.0.1", srv.port, 1000, true, "127.0.0.1");
        bool saw_git_exposed = false;
        bool saw_env_plain = false;
        bool saw_env_exposed = false;
        for (const auto& p : agg_fp.interesting_paths) {
            if (p == "/.git/HEAD (git repo exposed)") saw_git_exposed = true;
            if (p == "/.env") saw_env_plain = true;
            if (p == "/.env (env file exposed)") saw_env_exposed = true;
        }
        check(saw_git_exposed && saw_env_plain && !saw_env_exposed,
              "aggressive HTTP flags real /.git/HEAD and avoids false /.env exposed on charset=utf-8 HTML");

        fake_env.store(false);
        stall_git.store(true);
        const auto t0 = std::chrono::steady_clock::now();
        const HttpInfo agg_real = port_probe_http("127.0.0.1", srv.port, 300, true, "127.0.0.1");
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        bool saw_real_env = false;
        for (const auto& p : agg_real.interesting_paths) {
            if (p == "/.env (env file exposed)") saw_real_env = true;
        }
        check(elapsed_ms < 600 && saw_real_env,
              "aggressive HTTP honors --banner-timeout on stalling path and still detects real /.env body");

        stall_git.store(false);
        truncate_env.store(true);
        const auto incomplete = port_probe_http("127.0.0.1", srv.port, 1000, true, "127.0.0.1");
        check(std::find(incomplete.interesting_paths.begin(), incomplete.interesting_paths.end(), "/.env") !=
                  incomplete.interesting_paths.end() &&
              std::find(incomplete.interesting_paths.begin(), incomplete.interesting_paths.end(),
                        "/.env (env file exposed)") == incomplete.interesting_paths.end(),
              "C6: a truncated body does not support a content-based conclusion");
    }

    // 3. TLS HTTP: ssl_read_http_response waits for </title> past 512 body bytes across TLS records.
    {
        LocalTlsServer tls_srv;
        check(tls_srv.start(false, "split-title.loopback.test"), "start loopback TLS split-title fixture");
        const std::string pad(900U, ' ');
        tls_srv.set_split_route(
            "/",
            "HTTP/1.1 200 OK\r\nStrict-Transport-Security:max-age=63072000\r\n"
            "Content-Type: text/html\r\n\r\n<html><head>" + pad + "<title>FirstHalf",
            "SecondHalf</title></head></html>");
        const TlsHttpResult res = port_probe_tls_http("127.0.0.1", tls_srv.port, 2000, "127.0.0.1", 0);
        check(res.http_ok && res.http.hsts && res.http.title == "FirstHalfSecondHalf",
              "port_probe_tls_http reads past 512 bytes and waits for </title> across TLS records");

        tls_srv.set_split_route(
            "/",
            "HTTP/1.1 103 Early Hints\r\nServer: Interim\r\n\r\n",
            "HTTP/1.1 200 OK\r\nServer: Final\r\nContent-Length: 0\r\n\r\n");
        const auto final = port_probe_tls_http("127.0.0.1", tls_srv.port, 2000, "127.0.0.1", 0);
        check(final.http_ok && final.http.status_code == 200 && final.http.server == "Final",
              "C6: TLS continues the already-open read through an interim response");
    }

    // 4. MySQL 8+ (caching_sha2_password, >128-byte payload, segmented TCP) + MariaDB + ERR_Packet.
    {
        const std::string v8_long =
            "8.0.36-0ubuntu0.24.04.1-extra-long-banner-padding-to-exceed-128-bytes-length";
        const auto pkt_v8 = build_mysql_v10_packet(v8_long, "caching_sha2_password", true);
        check(pkt_v8.size() >= 132U && pkt_v8[0] >= 128U,
              "synthetic MySQL 8+ packet payload length is >= 128 bytes");
        const std::string parsed_v8 = port_parse_mysql_handshake(pkt_v8.data(), pkt_v8.size());
        check(parsed_v8 == "MySQL/" + v8_long + " (caching_sha2_password)" &&
                  port_banner_usable(parsed_v8) &&
                  port_extract_version(parsed_v8, 3306) == "MySQL/8.0.36",
              "MySQL 8+ parser handles >=128-byte packet without mysql/mariadb keyword and keeps auth plugin");

        const auto pkt_maria = build_mysql_v10_packet("5.5.5-10.11.6-MariaDB", "mysql_native_password", true);
        check(port_parse_mysql_handshake(pkt_maria.data(), pkt_maria.size()) ==
                  "MariaDB/5.5.5-10.11.6-MariaDB (mysql_native_password)",
              "MariaDB HandshakeV10 parser preserves MariaDB prefix and auth plugin");

        // ERR_Packet (0xff, code 1130).
        const std::string err_msg = "Host '127.0.0.1' is not allowed to connect to this MySQL server";
        std::vector<uint8_t> err_pkt;
        const size_t ep_len = 3U + err_msg.size();
        err_pkt.push_back(static_cast<uint8_t>(ep_len & 0xffU));
        err_pkt.push_back(static_cast<uint8_t>((ep_len >> 8U) & 0xffU));
        err_pkt.push_back(0x00U);
        err_pkt.push_back(0x00U);
        err_pkt.push_back(0xffU);
        err_pkt.push_back(static_cast<uint8_t>(1130U & 0xffU));
        err_pkt.push_back(static_cast<uint8_t>((1130U >> 8U) & 0xffU));
        err_pkt.insert(err_pkt.end(), err_msg.begin(), err_msg.end());
        check(port_parse_mysql_handshake(err_pkt.data(), err_pkt.size()).find("MySQL ERROR 1130:") == 0U,
              "MySQL ERR_Packet 0xff is recognized cleanly");

        // Bad/truncated packets must be rejected.
        auto bad_seq = pkt_v8;
        bad_seq[3] = 0x01U;
        check(port_parse_mysql_handshake(bad_seq.data(), bad_seq.size()).empty(),
              "MySQL parser rejects non-zero sequence id");
        check(port_parse_mysql_handshake(pkt_v8.data(), 4U).empty(),
              "MySQL parser rejects truncated packet");

        LoopbackTcpFixture mysql_srv;
        check(mysql_srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  (void)send(cfd, pkt_v8.data(), 4U, MSG_NOSIGNAL);
                  std::this_thread::sleep_for(std::chrono::milliseconds(10));
                  (void)send(cfd, pkt_v8.data() + 4U, 40U, MSG_NOSIGNAL);
                  std::this_thread::sleep_for(std::chrono::milliseconds(10));
                  (void)send(cfd, pkt_v8.data() + 44U, pkt_v8.size() - 44U, MSG_NOSIGNAL);
              }),
              "start loopback segmented MySQL 8+ fixture");
        const std::string live_mysql = port_probe_mysql_banner("127.0.0.1", mysql_srv.port, 1000);
        check(live_mysql == "MySQL/" + v8_long + " (caching_sha2_password)",
              "port_probe_mysql_banner reassembles segmented >=128-byte MySQL 8+ handshake");

        // C7-1: truncated MySQL HandshakeV10 over loopback must return empty.
        {
            const std::vector<uint8_t> trunc_v10 = {
                80U, 0x00U, 0x00U, 0x00U, 0x0aU, '8', '.', '0', '.', '3', '6', 0x00U
            };
            LoopbackTcpFixture mysql_trunc_srv;
            check(mysql_trunc_srv.start([&](FdGuard client) {
                      (void)send(client.get(), trunc_v10.data(), trunc_v10.size(), MSG_NOSIGNAL);
                  }),
                  "C7-1: start loopback truncated MySQL HandshakeV10 fixture");
            check(port_probe_mysql_banner("127.0.0.1", mysql_trunc_srv.port, 500).empty(),
                  "C7-1: port_probe_mysql_banner rejects truncated HandshakeV10 declaring payload_len=80");
        }

        // C7-1: valid MySQL HandshakeV10 and ERR_Packet with payload_len=1200 (>1024).
        {
            std::vector<uint8_t> big_v10 = build_mysql_v10_packet("8.0.36", "caching_sha2_password", true);
            const size_t target_body = 1200U;
            while (big_v10.size() - 4U < target_body) big_v10.push_back(0x00U);
            big_v10[0] = static_cast<uint8_t>(target_body & 0xffU);
            big_v10[1] = static_cast<uint8_t>((target_body >> 8U) & 0xffU);
            big_v10[2] = static_cast<uint8_t>((target_body >> 16U) & 0xffU);
            LoopbackTcpFixture mysql_big_srv;
            check(mysql_big_srv.start([&](FdGuard client) {
                      const int cfd = client.get();
                      (void)send(cfd, big_v10.data(), 600U, MSG_NOSIGNAL);
                      std::this_thread::sleep_for(std::chrono::milliseconds(10));
                      (void)send(cfd, big_v10.data() + 600U, big_v10.size() - 600U, MSG_NOSIGNAL);
                  }),
                  "C7-1: start loopback large MySQL HandshakeV10 (payload_len=1200) fixture");
            check(port_probe_mysql_banner("127.0.0.1", mysql_big_srv.port, 1000) ==
                      "MySQL/8.0.36 (caching_sha2_password)",
                  "C7-1: port_probe_mysql_banner handles segmented HandshakeV10 with payload_len=1200");

            const std::string big_err_body =
                "#HY000" + std::string(1100U, 'x') + " MySQL server rejected connection";
            // Ensure payload_len == 1200 (3 + body.size())
            const std::string pad_err_body =
                big_err_body + std::string(1197U - big_err_body.size(), 'z');
            const auto big_err = build_mysql_err_packet(1130U, pad_err_body);
            check(big_err.size() == 1204U, "C7-1: large MySQL ERR_Packet fixture is 1204 bytes");
            LoopbackTcpFixture mysql_big_err_srv;
            check(mysql_big_err_srv.start([&](FdGuard client) {
                      (void)send(client.get(), big_err.data(), big_err.size(), MSG_NOSIGNAL);
                  }),
                  "C7-1: start loopback large MySQL ERR_Packet (payload_len=1200) fixture");
            const std::string got_big_err =
                port_probe_mysql_banner("127.0.0.1", mysql_big_err_srv.port, 1000);
            check(got_big_err.rfind("MySQL ERROR 1130:", 0U) == 0U,
                  "C7-1: port_probe_mysql_banner parses ERR_Packet with payload_len=1200 (>1024)");
        }
    }

    // 5. PostgreSQL: big-endian v3 StartupMessage ('E', 'R' SASL/MD5/Ok+server_version) + SSLRequest fallback.
    {
        // Unit checks on parser.
        std::vector<uint8_t> err_payload = {
            'S', 'F', 'A', 'T', 'A', 'L', 0x00,
            'C', '2', '8', '0', '0', '0', 0x00,
            'M', 'n', 'o', ' ', 'p', 'g', '_', 'h', 'b', 'a', 0x00,
            0x00
        };
        const auto err_frame = build_pg_frame('E', err_payload);
        check(port_parse_postgres_response(err_frame.data(), err_frame.size()) ==
                  "PostgreSQL FATAL (28000): no pg_hba",
              "PostgreSQL parser decodes ErrorResponse FATAL + SQLSTATE + message");

        std::vector<uint8_t> sasl_payload = {0x00, 0x00, 0x00, 0x0a};
        const std::string mech = "SCRAM-SHA-256";
        sasl_payload.insert(sasl_payload.end(), mech.begin(), mech.end());
        sasl_payload.push_back(0x00U);
        sasl_payload.push_back(0x00U);
        const auto sasl_frame = build_pg_frame('R', sasl_payload);
        check(port_parse_postgres_response(sasl_frame.data(), sasl_frame.size()) ==
                  "PostgreSQL (SASL SCRAM-SHA-256 auth)",
              "PostgreSQL parser decodes AuthenticationSASL SCRAM-SHA-256");

        std::vector<uint8_t> md5_payload = {0x00, 0x00, 0x00, 0x05, 0x11, 0x22, 0x33, 0x44};
        const auto md5_frame = build_pg_frame('R', md5_payload);
        check(port_parse_postgres_response(md5_frame.data(), md5_frame.size()) ==
                  "PostgreSQL (MD5 password auth)",
              "PostgreSQL parser decodes AuthenticationMD5Password");

        // Live loopback check: verify exact big-endian StartupMessage header + split AuthOk + server_version.
        std::atomic<bool> valid_be_startup{false};
        LoopbackTcpFixture pg_ok_srv;
        check(pg_ok_srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  uint8_t buf[128];
                  pollfd rpfd{cfd, POLLIN, 0};
                  if (poll(&rpfd, 1, 500) <= 0) return;
                  const ssize_t n = recv(cfd, buf, sizeof(buf), 0);
                  if (n >= 8 && buf[0] == 0x00 && buf[1] == 0x00 && buf[2] == 0x00 &&
                      buf[3] == 0x29 && buf[4] == 0x00 && buf[5] == 0x03 &&
                      buf[6] == 0x00 && buf[7] == 0x00) {
                      valid_be_startup.store(true);
                  }
                  const auto auth_ok = build_pg_frame('R', {0x00, 0x00, 0x00, 0x00});
                  std::vector<uint8_t> ps_payload;
                  const std::string k = "server_version";
                  const std::string v = "16.4";
                  ps_payload.insert(ps_payload.end(), k.begin(), k.end());
                  ps_payload.push_back(0x00U);
                  ps_payload.insert(ps_payload.end(), v.begin(), v.end());
                  ps_payload.push_back(0x00U);
                  const auto ps_frame = build_pg_frame('S', ps_payload);
                  const auto ready = build_pg_frame('Z', {'I'});
                  (void)send(cfd, auth_ok.data(), auth_ok.size(), MSG_NOSIGNAL);
                  std::this_thread::sleep_for(std::chrono::milliseconds(10));
                  (void)send(cfd, ps_frame.data(), ps_frame.size(), MSG_NOSIGNAL);
                  (void)send(cfd, ready.data(), ready.size(), MSG_NOSIGNAL);
              }),
              "start loopback PostgreSQL AuthenticationOk fixture");
        const std::string pg_ok_banner = port_probe_postgres_banner("127.0.0.1", pg_ok_srv.port, 1000);
        check(valid_be_startup.load() && pg_ok_banner == "PostgreSQL/16.4 (AuthenticationOk)" &&
                  port_extract_version(pg_ok_banner, 5432) == "PostgreSQL/16.4",
              "port_probe_postgres_banner sends valid big-endian StartupMessage and parses server_version");

        // Live loopback check: strict SSLRequest-only proxy closes StartupMessage and replies 'S' to SSLRequest.
        std::atomic<bool> saw_ssl_req{false};
        LoopbackTcpFixture pg_ssl_srv;
        check(pg_ssl_srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  uint8_t buf[64];
                  pollfd rpfd{cfd, POLLIN, 0};
                  if (poll(&rpfd, 1, 500) <= 0) return;
                  const ssize_t n = recv(cfd, buf, sizeof(buf), 0);
                  if (n == 8 && buf[0] == 0x00 && buf[1] == 0x00 && buf[2] == 0x00 && buf[3] == 0x08 &&
                      buf[4] == 0x04 && buf[5] == 0xd2 && buf[6] == 0x16 && buf[7] == 0x2f) {
                      saw_ssl_req.store(true);
                      const char s = 'S';
                      (void)send(cfd, &s, 1, MSG_NOSIGNAL);
                  }
              }),
              "start loopback PostgreSQL SSLRequest-only fixture");
        const std::string pg_ssl_banner = port_probe_postgres_banner("127.0.0.1", pg_ssl_srv.port, 1000);
        check(saw_ssl_req.load() && pg_ssl_banner == "PostgreSQL (SSL supported)",
              "port_probe_postgres_banner falls back to valid big-endian SSLRequest");
    }

    // 6. SMTP pregreet compliance (220 before EHLO) and segmented SSH banner reassembly.
    {
        std::atomic<bool> pregreet_triggered{false};
        LoopbackTcpFixture smtp_srv;
        check(smtp_srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  pollfd rpfd{cfd, POLLIN, 0};
                  if (poll(&rpfd, 1, 25) > 0) {
                      pregreet_triggered.store(true);
                      const char* err = "554 pregreet rejected\r\n";
                      (void)send(cfd, err, std::strlen(err), MSG_NOSIGNAL);
                      return;
                  }
                  const char* greet = "220 mail.loopback.test ESMTP Postfix\r\n";
                  (void)send(cfd, greet, std::strlen(greet), MSG_NOSIGNAL);
              }),
              "start loopback SMTP pregreet fixture");
        const std::string smtp_b = port_probe_smtp_banner("127.0.0.1", smtp_srv.port, 1000);
        check(!pregreet_triggered.load() && smtp_b == "220 mail.loopback.test ESMTP Postfix",
              "port_probe_smtp_banner reads 220 without sending pregreet EHLO");

        LoopbackTcpFixture bare_smtp_srv;
        check(bare_smtp_srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  const char* g = "220\r\n";
                  (void)send(cfd, g, std::strlen(g), MSG_NOSIGNAL);
                  char buf[128];
                  pollfd rpfd{cfd, POLLIN, 0};
                  if (poll(&rpfd, 1, 500) > 0) {
                      const ssize_t n = recv(cfd, buf, sizeof(buf) - 1, 0);
                      if (n > 0 && std::string(buf, static_cast<size_t>(n)).rfind("EHLO ", 0) == 0) {
                          const char* r = "250-mail.example.test\r\n250 PIPELINING\r\n";
                          (void)send(cfd, r, std::strlen(r), MSG_NOSIGNAL);
                      }
                  }
              }),
              "start loopback bare-220 SMTP fixture");
        check(port_probe_smtp_banner("127.0.0.1", bare_smtp_srv.port, 1000) == "250-mail.example.test",
              "port_probe_smtp_banner sends EHLO only after bare 220 greeting");

        LoopbackTcpFixture ssh_srv;
        check(ssh_srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  const char* p1 = "SSH-2.0-";
                  const char* p2 = "OpenSSH_9.6p1\r\n";
                  (void)send(cfd, p1, std::strlen(p1), MSG_NOSIGNAL);
                  std::this_thread::sleep_for(std::chrono::milliseconds(10));
                  (void)send(cfd, p2, std::strlen(p2), MSG_NOSIGNAL);
              }),
              "start loopback segmented SSH fixture");
        check(port_probe_ssh_banner("127.0.0.1", ssh_srv.port, 1000) == "SSH-2.0-OpenSSH_9.6p1",
              "port_probe_ssh_banner reassembles multi-segment SSH banner");
    }

    // 7. Item 12: HTTP Host formatting, RFC 6066 SNI normalization, and IPv6 [::1] plaintext HTTP Host header.
    {
        check(port_format_http_host("::1") == "[::1]" &&
                  port_format_http_host("2001:db8::1") == "[2001:db8::1]" &&
                  port_format_http_host("::ffff:127.0.0.1") == "[::ffff:127.0.0.1]" &&
                  port_format_http_host("[::1]") == "[::1]" &&
                  port_format_http_host("[::1]:8443") == "[::1]:8443" &&
                  port_format_http_host("fe80::1%lo") == "[fe80::1]" &&
                  port_format_http_host("127.0.0.1") == "127.0.0.1" &&
                  port_format_http_host("127.0.0.1:8080") == "127.0.0.1:8080" &&
                  port_format_http_host("Example.Test.") == "Example.Test" &&
                  port_format_http_host("127.0.0.1.").empty() &&
                  port_format_http_host(":::").empty() &&
                  port_format_http_host("evil.test\r\nX-Injected: 1").empty(),
              "port_format_http_host brackets IPv6 literals, strips trailing dot, and rejects CRLF/malformed hosts");

        const std::string overlong_host(254U, 'a');
        const std::string overlong_label = std::string(64U, 'a') + ".test";
        check(port_normalize_sni_host("App.Example.Test.") == "app.example.test" &&
                  port_normalize_sni_host("localhost") == "localhost" &&
                  port_normalize_sni_host("127.0.0.1").empty() &&
                  port_normalize_sni_host("127.0.0.1.").empty() &&
                  port_normalize_sni_host("::1").empty() &&
                  port_normalize_sni_host("[::1]").empty() &&
                  port_normalize_sni_host("::ffff:127.0.0.1").empty() &&
                  port_normalize_sni_host("127.1").empty() &&
                  port_normalize_sni_host("2130706433").empty() &&
                  port_normalize_sni_host("example.test:443").empty() &&
                  port_normalize_sni_host("example.test..").empty() &&
                  port_normalize_sni_host(overlong_host).empty() &&
                  port_normalize_sni_host(overlong_label).empty(),
              "port_normalize_sni_host enforces RFC 6066 DNS HostName rules and rejects all IP literals");

        std::mutex req_mtx;
        std::vector<std::string> seen_requests;
        LoopbackTcpFixture v6_http;
        check(v6_http.start([&](FdGuard client) {
                  const int cfd = client.get();
                  char buf[2048];
                  pollfd rpfd{cfd, POLLIN, 0};
                  if (poll(&rpfd, 1, 500) <= 0) return;
                  const ssize_t n = recv(cfd, buf, sizeof(buf) - 1, 0);
                  if (n <= 0) return;
                  std::string req(buf, static_cast<size_t>(n));
                  {
                      std::lock_guard<std::mutex> lk(req_mtx);
                      seen_requests.push_back(req);
                  }
                  const char* resp =
                      "HTTP/1.1 200 OK\r\nServer: IPv6Http/1.0\r\nContent-Type: text/html\r\n\r\n"
                      "<html><title>V6Plain</title></html>";
                  (void)send(cfd, resp, std::strlen(resp), MSG_NOSIGNAL);
              }, true),
              "start IPv6 [::1] plaintext HTTP fixture");

        const HttpInfo v6_info = port_probe_http("::1", v6_http.port, 1000, true, "");
        check(v6_info.status_code == 200 && v6_info.server == "IPv6Http/1.0" && v6_info.title == "V6Plain",
              "port_probe_http succeeds over IPv6 [::1]");
        const HttpInfo tainted = port_probe_http("::1", v6_http.port, 1000, false, "bad\r\nX-Evil: 1");
        check(tainted.status_code == 200,
              "port_probe_http safely falls back to bracketed IPv6 when host_header contains CRLF");
        {
            const std::string expected_host_line =
                "\r\nHost: " +
                ((v6_http.port == 80) ? std::string("[::1]")
                                      : ("[::1]:" + std::to_string(v6_http.port))) +
                "\r\n";
            std::lock_guard<std::mutex> lk(req_mtx);
            bool all_bracketed = !seen_requests.empty();
            for (const auto& r : seen_requests) {
                if (r.find(expected_host_line) == std::string::npos ||
                    r.find("X-Evil:") != std::string::npos) {
                    all_bracketed = false;
                }
            }
            check(all_bracketed && seen_requests.size() >= 2U,
                  "port_probe_http sends bracketed IPv6 Host with non-default port on base, aggressive paths, and CRLF fallback");
        }
    }
}

void openssl_reliability_checks() {
    check(port_tls_support_compiled(),
          "port_tls_support_compiled returns true when compiled with HAVE_OPENSSL");

    // 1. Cryptographic X509_verify for tls.self_signed:
    //    - genuine self-signed -> true
    //    - leaf self-signed with keyUsage=digitalSignature,keyEncipherment (no keyCertSign) -> true
    //    - spoofed same-DN cert signed by a DIFFERENT key -> false (X509_check_issued alone would say true!)
    //    - CA-signed cert with distinct Issuer -> false
    {
        EvpPkeyPtr leaf_key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"));
        EvpPkeyPtr ca_key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"));
        check(leaf_key != nullptr && ca_key != nullptr, "generate distinct EC keys for X509_verify checks");

        const std::string same_cn = "SameDN.Example.Test";
        const std::string ca_cn = "RootCA.Example.Test";
        X509NamePtr same_name = make_cn_name(MBSTRING_ASC,
                                             reinterpret_cast<const unsigned char*>(same_cn.data()),
                                             same_cn.size());
        X509NamePtr ca_name = make_cn_name(MBSTRING_ASC,
                                           reinterpret_cast<const unsigned char*>(ca_cn.data()),
                                           ca_cn.size());
        check(same_name != nullptr && ca_name != nullptr, "build Subject/Issuer names for X509_verify checks");

        X509Ptr genuine = make_signed_cert(leaf_key.get(), same_name.get(), same_name.get(), nullptr);
        check(genuine != nullptr, "build genuine self-signed cert");
        TLSInfo genuine_tls{};
        port_populate_tls_cert_fields(genuine_tls, genuine.get());
        check(genuine_tls.self_signed && ERR_peek_error() == 0,
              "genuine self-signed cert passes cryptographic X509_verify");

        // Leaf self-signed cert with keyUsage lacking keyCertSign.
        X509Ptr leaf_ku(X509_new());
        check(leaf_ku != nullptr, "allocate leaf keyUsage self-signed cert");
        X509_set_version(leaf_ku.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(leaf_ku.get()), 42);
        X509_gmtime_adj(X509_getm_notBefore(leaf_ku.get()), -60);
        X509_gmtime_adj(X509_getm_notAfter(leaf_ku.get()), 3600);
        X509_set_pubkey(leaf_ku.get(), leaf_key.get());
        X509_set_subject_name(leaf_ku.get(), same_name.get());
        X509_set_issuer_name(leaf_ku.get(), same_name.get());
        X509V3_CTX v3ctx{};
        X509V3_set_ctx_nodb(&v3ctx);
        X509V3_set_ctx(&v3ctx, leaf_ku.get(), leaf_ku.get(), nullptr, nullptr, 0);
        X509_EXTENSION* ku_ext =
            X509V3_EXT_conf_nid(nullptr, &v3ctx, NID_key_usage, "critical,digitalSignature,keyEncipherment");
        check(ku_ext != nullptr && X509_add_ext(leaf_ku.get(), ku_ext, -1) == 1,
              "attach leaf keyUsage without keyCertSign");
        X509_EXTENSION_free(ku_ext);
        check(X509_sign(leaf_ku.get(), leaf_key.get(), EVP_sha256()) > 0,
              "sign leaf keyUsage self-signed cert with own key");
        TLSInfo leaf_ku_tls{};
        port_populate_tls_cert_fields(leaf_ku_tls, leaf_ku.get());
        check(leaf_ku_tls.self_signed && ERR_peek_error() == 0,
              "leaf self-signed cert without keyCertSign still detected as self_signed via X509_verify");

        // Same Subject & Issuer DN, public key = leaf_key, signed by DIFFERENT ca_key!
        X509Ptr spoofed(X509_new());
        check(spoofed != nullptr, "allocate same-DN foreign-signed cert");
        X509_set_version(spoofed.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(spoofed.get()), 43);
        X509_gmtime_adj(X509_getm_notBefore(spoofed.get()), -60);
        X509_gmtime_adj(X509_getm_notAfter(spoofed.get()), 3600);
        X509_set_pubkey(spoofed.get(), leaf_key.get());
        X509_set_subject_name(spoofed.get(), same_name.get());
        X509_set_issuer_name(spoofed.get(), same_name.get());
        check(X509_sign(spoofed.get(), ca_key.get(), EVP_sha256()) > 0,
              "sign same-DN cert with distinct CA key");
        TLSInfo spoofed_tls{};
        port_populate_tls_cert_fields(spoofed_tls, spoofed.get());
        check(!spoofed_tls.self_signed && ERR_peek_error() == 0,
              "same-DN cert signed by different key is NOT marked self_signed and leaves OpenSSL error queue clean");

        // Distinct Issuer CA-signed cert.
        X509Ptr ca_signed(X509_new());
        check(ca_signed != nullptr, "allocate CA-signed cert");
        X509_set_version(ca_signed.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(ca_signed.get()), 44);
        X509_gmtime_adj(X509_getm_notBefore(ca_signed.get()), -60);
        X509_gmtime_adj(X509_getm_notAfter(ca_signed.get()), 3600);
        X509_set_pubkey(ca_signed.get(), leaf_key.get());
        X509_set_subject_name(ca_signed.get(), same_name.get());
        X509_set_issuer_name(ca_signed.get(), ca_name.get());
        check(X509_sign(ca_signed.get(), ca_key.get(), EVP_sha256()) > 0,
              "sign CA-issued cert");
        TLSInfo ca_signed_tls{};
        port_populate_tls_cert_fields(ca_signed_tls, ca_signed.get());
        check(!ca_signed_tls.self_signed && ERR_peek_error() == 0,
              "CA-signed cert with distinct Issuer is not self_signed");
    }

    // 2. ERR_clear_error() before SSL_connect/SSL_write/SSL_read prevents pre-existing thread-local
    //    OpenSSL errors from aborting non-blocking handshakes or HTTP probes.
    {
        LocalTlsServer srv;
        check(srv.start(false, "dirty-queue.loopback.test"), "start TLS server for ERR_clear_error check");
        srv.reset_observations({
            {"/", "HTTP/1.1 200 OK\r\nServer: CleanQueue/1.0\r\nContent-Length: 0\r\n\r\n"},
        });

        auto seed_dirty_ssl_error = []() {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
            ERR_new();
            ERR_set_debug("port_enrich_tests.cpp", __LINE__, "seed_dirty_ssl_error");
            ERR_set_error(ERR_LIB_SSL, SSL_R_PROTOCOL_IS_SHUTDOWN, nullptr);
#else
            ERR_put_error(ERR_LIB_SSL, 0, SSL_R_PROTOCOL_IS_SHUTDOWN, "port_enrich_tests.cpp", __LINE__);
#endif
        };

        seed_dirty_ssl_error();
        check(ERR_peek_error() != 0, "seeded dirty OpenSSL error queue before port_inspect_tls");
        const TLSInfo insp = port_inspect_tls("127.0.0.1", srv.port, 2000, "");
        check(!insp.tls_version.empty() && insp.cn == "dirty-queue.loopback.test" && ERR_peek_error() == 0,
              "port_inspect_tls clears stale thread-local OpenSSL errors and completes handshake");

        seed_dirty_ssl_error();
        check(ERR_peek_error() != 0, "seeded dirty OpenSSL error queue before port_probe_tls_http");
        const TlsHttpResult res = port_probe_tls_http("127.0.0.1", srv.port, 2000, "", 0);
        check(res.tls_ok && res.http_ok && res.http.status_code == 200 &&
                  res.http.server == "CleanQueue/1.0" && ERR_peek_error() == 0,
              "port_probe_tls_http clears stale thread-local OpenSSL errors and completes TLS+HTTP");

        // 3. Unified monotonic deadline across TCP + TLS + HTTP + redirect hops (no 2x..3x budget inflation).
        srv.reset_observations({
            {"/", "HTTP/1.1 302 Found\r\nServer: Hop0Slow/1.0\r\nLocation: /slow\r\nContent-Length: 0\r\n\r\n"},
            {"/slow", "HTTP/1.1 200 OK\r\nServer: TooLate/2.0\r\nContent-Length: 0\r\n\r\n"},
        });
        srv.set_route_delay("/", 110);
        srv.set_route_delay("/slow", 500);
        const auto t0 = std::chrono::steady_clock::now();
        const TlsHttpResult bounded = port_probe_tls_http("127.0.0.1", srv.port, 220, "127.0.0.1", 3);
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        check(elapsed_ms < 420 && bounded.tls_ok && bounded.http_ok && bounded.http.status_code == 302 &&
                  bounded.http.server == "Hop0Slow/1.0" && ERR_peek_error() == 0,
              "port_probe_tls_http enforces single overall timeout_ms deadline across hops and preserves hop 0");
    }

    // 4. Unified deadline in port_inspect_tls against a silent TCP peer (never sends ServerHello).
    {
        std::vector<FdGuard> held_clients;
        std::mutex held_mtx;
        LoopbackTcpFixture silent_tcp;
        check(silent_tcp.start([&](FdGuard client) {
                  std::lock_guard<std::mutex> lk(held_mtx);
                  held_clients.push_back(std::move(client));
              }),
              "start silent TCP fixture for port_inspect_tls deadline check");
        const auto t0 = std::chrono::steady_clock::now();
        const TLSInfo timed_out = port_inspect_tls("127.0.0.1", silent_tcp.port, 180, "");
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        check(timed_out.tls_version.empty() && elapsed_ms >= 140 && elapsed_ms < 380 && ERR_peek_error() == 0,
              "port_inspect_tls respects single timeout_ms deadline on stalled TLS handshake with clean error queue");
    }
}

std::vector<uint8_t> build_mongo_op_reply(uint32_t response_to,
                                          const std::vector<uint8_t>& bson_body) {
    std::vector<uint8_t> doc;
    const uint32_t doc_len = static_cast<uint32_t>(5U + bson_body.size());
    doc.push_back(static_cast<uint8_t>(doc_len & 0xffU));
    doc.push_back(static_cast<uint8_t>((doc_len >> 8U) & 0xffU));
    doc.push_back(static_cast<uint8_t>((doc_len >> 16U) & 0xffU));
    doc.push_back(static_cast<uint8_t>((doc_len >> 24U) & 0xffU));
    doc.insert(doc.end(), bson_body.begin(), bson_body.end());
    doc.push_back(0x00U);

    const uint32_t msg_len = static_cast<uint32_t>(36U + doc.size());
    std::vector<uint8_t> pkt(36U, 0x00U);
    auto put_le32 = [&](size_t off, uint32_t v) {
        pkt[off] = static_cast<uint8_t>(v & 0xffU);
        pkt[off + 1U] = static_cast<uint8_t>((v >> 8U) & 0xffU);
        pkt[off + 2U] = static_cast<uint8_t>((v >> 16U) & 0xffU);
        pkt[off + 3U] = static_cast<uint8_t>((v >> 24U) & 0xffU);
    };
    put_le32(0U, msg_len);
    put_le32(4U, 99U);
    put_le32(8U, response_to);
    put_le32(12U, 1U); // OP_REPLY
    put_le32(32U, 1U); // numberReturned = 1
    pkt.insert(pkt.end(), doc.begin(), doc.end());
    return pkt;
}

std::vector<uint8_t> build_mongo_op_msg(uint32_t response_to,
                                        const std::vector<uint8_t>& bson_body) {
    std::vector<uint8_t> doc;
    const uint32_t doc_len = static_cast<uint32_t>(5U + bson_body.size());
    doc.push_back(static_cast<uint8_t>(doc_len & 0xffU));
    doc.push_back(static_cast<uint8_t>((doc_len >> 8U) & 0xffU));
    doc.push_back(static_cast<uint8_t>((doc_len >> 16U) & 0xffU));
    doc.push_back(static_cast<uint8_t>((doc_len >> 24U) & 0xffU));
    doc.insert(doc.end(), bson_body.begin(), bson_body.end());
    doc.push_back(0x00U);

    const uint32_t msg_len = static_cast<uint32_t>(21U + doc.size());
    std::vector<uint8_t> pkt(21U, 0x00U);
    auto put_le32 = [&](size_t off, uint32_t v) {
        pkt[off] = static_cast<uint8_t>(v & 0xffU);
        pkt[off + 1U] = static_cast<uint8_t>((v >> 8U) & 0xffU);
        pkt[off + 2U] = static_cast<uint8_t>((v >> 16U) & 0xffU);
        pkt[off + 3U] = static_cast<uint8_t>((v >> 24U) & 0xffU);
    };
    put_le32(0U, msg_len);
    put_le32(4U, 100U);
    put_le32(8U, response_to);
    put_le32(12U, 2013U); // OP_MSG
    put_le32(16U, 0U);    // flagBits
    pkt[20U] = 0x00U;     // payloadType = 0
    pkt.insert(pkt.end(), doc.begin(), doc.end());
    return pkt;
}

void version_mongo_redis_item14_checks() {
    // 1. Regex-free port_extract_version: rejects protocol tokens, extracts real products.
    {
        const char* rejected_inputs[] = {
            "HTTP/200",
            "HTTP/1.1 200 OK",
            "HTTP/2 200",
            "TLSv1.3",
            "PostgreSQL (SASL SCRAM-SHA-256 auth)",
            "MySQL ERROR 1130: Host '127.0.0.1' is not allowed",
            "2026-12-01",
            "https://example.test/app-1.2",
        };
        for (const char* raw : rejected_inputs) {
            check(port_extract_version(raw, 80).empty(),
                  std::string("port_extract_version returns empty for non-version string: ") + raw);
        }

        check(port_extract_version("HTTP/200 nginx/1.24.0", 80) == "nginx/1.24.0",
              "port_extract_version skips HTTP/200 and extracts nginx/1.24.0");
        check(port_extract_version("HTTP/1.1 200 OK (Apache/2.4.58)", 443) == "Apache/2.4.58",
              "port_extract_version extracts Apache/2.4.58 inside parentheses");
        check(port_extract_version("MariaDB/5.5.5-10.5.6-MariaDB (mysql_native_password)", 3306) ==
                  "MariaDB/10.5.6",
              "port_extract_version strips MariaDB 5.5.5- replication prefix");
        check(port_extract_version("VERSION 1.6.22\r\n", 11211) == "Memcached/1.6.22",
              "port_extract_version extracts Memcached/1.6.22 from VERSION response");
        check(port_extract_version("SSH-2.0-OpenSSH_9.6p1\r\n", 2222) == "SSH-2.0-OpenSSH_9.6p1",
              "port_extract_version extracts SSH banner on non-standard port 2222");
        check(port_extract_version("OpenSSH_8.9p1 Ubuntu-3", 22) == "OpenSSH_8.9p1",
              "port_extract_version handles OpenSSH_8.9p1 without SSH- prefix");

        // 16-thread TSan stress on regex-free port_extract_version.
        std::atomic<int> bad{0};
        std::vector<std::thread> threads;
        for (int t = 0; t < 16; ++t) {
            threads.emplace_back([&, t] {
                for (int i = 0; i < 200; ++i) {
                    if (!port_extract_version("HTTP/200", 80).empty()) ++bad;
                    if (port_extract_version("HTTP/200 nginx/1.24.0", 80) != "nginx/1.24.0") ++bad;
                    if (port_extract_version("MariaDB/5.5.5-10.5.6-MariaDB", 3306) != "MariaDB/10.5.6") ++bad;
                    if ((t + i) % 2 == 0 &&
                        port_extract_version("SSH-2.0-OpenSSH_9.6p1", 2222) != "SSH-2.0-OpenSSH_9.6p1") {
                        ++bad;
                    }
                }
            });
        }
        for (auto& th : threads) th.join();
        check(bad.load() == 0, "16-thread port_extract_version TSan stress completes cleanly");
    }

    // 2. MongoDB wire parser + loopback OP_REPLY / OP_MSG / hostile non-Mongo responses.
    {
        const uint8_t four_bytes[] = {0x20, 0x00, 0x00, 0x00};
        check(port_parse_mongo_response(four_bytes, sizeof(four_bytes), 1U).empty(),
              "Mongo parser rejects 4-byte length-only input");

        std::vector<uint8_t> garbage(40U, 0x41U);
        garbage[0] = 40U; garbage[1] = 0U; garbage[2] = 0U; garbage[3] = 0U;
        check(port_parse_mongo_response(garbage.data(), garbage.size(), 1U).empty(),
              "Mongo parser rejects arbitrary 40-byte garbage");

        // Valid OP_REPLY with { isMaster: true, maxWireVersion: 21, ok: 1.0 }
        std::vector<uint8_t> bson_ismaster = {
            0x08, 'i','s','M','a','s','t','e','r',0x00, 0x01,
            0x10, 'm','a','x','W','i','r','e','V','e','r','s','i','o','n',0x00, 21,0,0,0,
            0x01, 'o','k',0x00, 0,0,0,0,0,0,0xf0,0x3f
        };
        auto reply_ok = build_mongo_op_reply(1U, bson_ismaster);
        const std::string parsed_ok = port_parse_mongo_response(reply_ok.data(), reply_ok.size(), 1U);
        check(parsed_ok == "MongoDB (wire v21, handshake ok)" && port_banner_usable(parsed_ok),
              "Mongo parser decodes valid OP_REPLY isMaster + maxWireVersion into usable banner");

        // Wrong responseTo / wrong opCode / truncated / missing EOO / OOB string / non-Mongo BSON.
        auto wrong_resp_to = build_mongo_op_reply(99U, bson_ismaster);
        check(port_parse_mongo_response(wrong_resp_to.data(), wrong_resp_to.size(), 1U).empty(),
              "Mongo parser rejects mismatched responseTo");

        auto wrong_op = reply_ok;
        wrong_op[12] = 0x55U;
        check(port_parse_mongo_response(wrong_op.data(), wrong_op.size(), 1U).empty(),
              "Mongo parser rejects unknown opCode");

        check(port_parse_mongo_response(reply_ok.data(), reply_ok.size() - 1U, 1U).empty(),
              "Mongo parser rejects truncated packet");

        auto no_eoo = reply_ok;
        if (no_eoo.empty()) {
            check(false, "Mongo missing EOO fixture must be nonempty");
        } else {
            no_eoo.back() = 0x7fU;
            check(port_parse_mongo_response(no_eoo.data(), no_eoo.size(), 1U).empty(),
                  "Mongo parser rejects BSON missing trailing NUL EOO");
        }

        std::vector<uint8_t> oob_str_bson = {
            0x02, 'i','s','M','a','s','t','e','r',0x00, 0x50,0x00,0x00,0x00, 'x',0x00
        };
        auto oob_pkt = build_mongo_op_reply(1U, oob_str_bson);
        check(port_parse_mongo_response(oob_pkt.data(), oob_pkt.size(), 1U).empty(),
              "Mongo parser rejects out-of-bounds BSON UTF-8 length");

        std::vector<uint8_t> non_mongo_bson = {
            0x10, 'f','o','o',0x00, 0x01,0x00,0x00,0x00
        };
        auto non_mongo_pkt = build_mongo_op_reply(1U, non_mongo_bson);
        check(port_parse_mongo_response(non_mongo_pkt.data(), non_mongo_pkt.size(), 1U).empty(),
              "Mongo parser rejects non-Mongo BSON document { foo: 1 }");

        // Auth-required OP_MSG error (code 13 Unauthorized).
        std::vector<uint8_t> auth_err_bson = {
            0x02, 'e','r','r','m','s','g',0x00, 13,0,0,0, 'U','n','a','u','t','h','o','r','i','z','e','d',0x00,
            0x10, 'c','o','d','e',0x00, 13,0,0,0,
            0x10, 'o','k',0x00, 0,0,0,0
        };
        auto auth_msg = build_mongo_op_msg(2U, auth_err_bson);
        check(port_parse_mongo_response(auth_msg.data(), auth_msg.size(), 2U) == "MongoDB (auth required)",
              "Mongo parser recognizes Unauthorized OP_MSG error");

        // Live loopback: reject garbage-sending non-Mongo peer (never returns mongodb-open).
        LoopbackTcpFixture non_mongo_srv;
        check(non_mongo_srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  uint8_t buf[128];
                  pollfd rpfd{cfd, POLLIN, 0};
                  if (poll(&rpfd, 1, 300) <= 0) return;
                  (void)recv(cfd, buf, sizeof(buf), 0);
                  const uint8_t bogus[4] = {0x20, 0x00, 0x00, 0x00};
                  (void)send(cfd, bogus, sizeof(bogus), MSG_NOSIGNAL);
              }),
              "start loopback bogus 4-byte non-Mongo fixture");
        check(port_probe_mongo_ping("127.0.0.1", non_mongo_srv.port, 500).empty(),
              "port_probe_mongo_ping returns empty on 4-byte bogus reply (no mongodb-open)");

        // Live loopback: server closes legacy OP_QUERY and answers OP_MSG hello (requestID=2).
        std::atomic<bool> saw_op_query{false};
        std::atomic<bool> saw_op_msg{false};
        LoopbackTcpFixture opmsg_mongo_srv;
        check(opmsg_mongo_srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  uint8_t buf[128];
                  pollfd rpfd{cfd, POLLIN, 0};
                  if (poll(&rpfd, 1, 500) <= 0) return;
                  const ssize_t n = recv(cfd, buf, sizeof(buf), 0);
                  if (n < 16) return;
                  const uint32_t op = static_cast<uint32_t>(buf[12]) |
                                      (static_cast<uint32_t>(buf[13]) << 8U) |
                                      (static_cast<uint32_t>(buf[14]) << 16U) |
                                      (static_cast<uint32_t>(buf[15]) << 24U);
                  if (op == 2004U) {
                      saw_op_query.store(true);
                      return; // close cleanly without replying to OP_QUERY
                  }
                  if (op == 2013U) {
                      saw_op_msg.store(true);
                      std::vector<uint8_t> hello_bson = {
                          0x08, 'i','s','W','r','i','t','a','b','l','e','P','r','i','m','a','r','y',0x00, 0x01,
                          0x10, 'm','a','x','W','i','r','e','V','e','r','s','i','o','n',0x00, 21,0,0,0,
                          0x10, 'o','k',0x00, 1,0,0,0
                      };
                      const auto reply = build_mongo_op_msg(2U, hello_bson);
                      (void)send(cfd, reply.data(), reply.size(), MSG_NOSIGNAL);
                  }
              }),
              "start loopback OP_MSG-only MongoDB fixture");
        const std::string opmsg_res = port_probe_mongo_ping("127.0.0.1", opmsg_mongo_srv.port, 1000);
        check(saw_op_query.load() && saw_op_msg.load() && opmsg_res == "MongoDB (wire v21, handshake ok)",
              "port_probe_mongo_ping falls back from OP_QUERY to OP_MSG hello");

        // C7-2: Live loopback segmented OP_REPLY, truncated OP_REPLY, mid-frame cancel, and error codes.
        {
            LoopbackTcpFixture seg_srv;
            check(seg_srv.start([&](FdGuard client) {
                      const int cfd = client.get();
                      uint8_t buf[128];
                      pollfd rpfd{cfd, POLLIN, 0};
                      if (poll(&rpfd, 1, 500) <= 0) return;
                      (void)recv(cfd, buf, sizeof(buf), 0);
                      size_t off = 0U;
                      const size_t steps[] = {3U, 9U, 4U, 20U};
                      for (size_t chunk : steps) {
                          if (off >= reply_ok.size()) break;
                          const size_t n = std::min(chunk, reply_ok.size() - off);
                          (void)send(cfd, reply_ok.data() + off, n, MSG_NOSIGNAL);
                          off += n;
                          std::this_thread::sleep_for(std::chrono::milliseconds(5));
                      }
                      if (off < reply_ok.size()) {
                          (void)send(cfd, reply_ok.data() + off, reply_ok.size() - off, MSG_NOSIGNAL);
                      }
                  }),
                  "C7-2: start loopback segmented OP_REPLY fixture");
            check(port_probe_mongo_ping("127.0.0.1", seg_srv.port, 1000) ==
                      "MongoDB (wire v21, handshake ok)",
                  "C7-2: port_probe_mongo_ping reassembles segmented OP_REPLY");
        }
        {
            LoopbackTcpFixture trunc_srv;
            check(trunc_srv.start([&](FdGuard client) {
                      const int cfd = client.get();
                      uint8_t buf[128];
                      pollfd rpfd{cfd, POLLIN, 0};
                      if (poll(&rpfd, 1, 500) <= 0) return;
                      (void)recv(cfd, buf, sizeof(buf), 0);
                      const size_t half = reply_ok.size() / 2U;
                      (void)send(cfd, reply_ok.data(), half, MSG_NOSIGNAL);
                  }),
                  "C7-2: start loopback truncated OP_REPLY fixture");
            check(port_probe_mongo_ping("127.0.0.1", trunc_srv.port, 500).empty(),
                  "C7-2: port_probe_mongo_ping returns empty on truncated OP_REPLY EOF");
        }
        {
            CancellationToken token_mongo;
            std::vector<FdGuard> held_clients;
            std::mutex held_mtx;
            LoopbackTcpFixture cancel_srv;
            check(cancel_srv.start([&](FdGuard client) {
                      const int cfd = client.get();
                      uint8_t buf[128];
                      pollfd rpfd{cfd, POLLIN, 0};
                      if (poll(&rpfd, 1, 500) <= 0) return;
                      (void)recv(cfd, buf, sizeof(buf), 0);
                      (void)send(cfd, reply_ok.data(), 24U, MSG_NOSIGNAL);
                      {
                          std::lock_guard<std::mutex> lk(held_mtx);
                          held_clients.push_back(std::move(client));
                      }
                      std::this_thread::sleep_for(std::chrono::milliseconds(25));
                      token_mongo.cancelled.store(true, std::memory_order_relaxed);
                  }),
                  "C7-2: start loopback mid-frame cancel MongoDB fixture");
            ScopedCancelToken scope_mongo(token_mongo);
            const auto t0 = std::chrono::steady_clock::now();
            const std::string cancel_res = port_probe_mongo_ping("127.0.0.1", cancel_srv.port, 3000);
            const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();
            check(cancel_res.empty() && elapsed_ms < 1000,
                  "C7-2: port_probe_mongo_ping discards partial OP_REPLY on mid-frame cancel");
        }
        auto run_mongo_op_query_reply = [&](const std::vector<uint8_t>& reply_pkt) -> std::string {
            LoopbackTcpFixture srv;
            if (!srv.start([&](FdGuard client) {
                    const int cfd = client.get();
                    uint8_t buf[128];
                    pollfd rpfd{cfd, POLLIN, 0};
                    if (poll(&rpfd, 1, 500) <= 0) return;
                    (void)recv(cfd, buf, sizeof(buf), 0);
                    (void)send(cfd, reply_pkt.data(), reply_pkt.size(), MSG_NOSIGNAL);
                })) {
                return "<fixture-start-failed>";
            }
            return port_probe_mongo_ping("127.0.0.1", srv.port, 1000);
        };
        {
            const std::vector<uint8_t> bson_352 = {
                0x01, 'o','k',0x00, 0,0,0,0,0,0,0,0,
                0x02, 'e','r','r','m','s','g',0x00, 26,0,0,0,
                'O','P','_','Q','U','E','R','Y',' ','n','o',' ','l','o','n','g','e','r',' ','s','p','o','r','t','d',0x00,
                0x10, 'c','o','d','e',0x00, 0x60,0x01,0x00,0x00
            };
            const auto pkt_352 = build_mongo_op_reply(1U, bson_352);
            const std::string res_352 = run_mongo_op_query_reply(pkt_352);
            check(res_352.rfind("MongoDB ERROR 352:", 0U) == 0U &&
                      res_352.find("handshake ok") == std::string::npos,
                  "C7-2: port_probe_mongo_ping returns MongoDB ERROR 352 without handshake ok");
        }
        {
            const std::vector<uint8_t> bson_59 = {
                0x01, 'o','k',0x00, 0,0,0,0,0,0,0,0,
                0x02, 'e','r','r','m','s','g',0x00, 16,0,0,0,
                'n','o',' ','s','u','c','h',' ','c','o','m','m','a','n','d',0x00,
                0x10, 'c','o','d','e',0x00, 59,0,0,0
            };
            const auto pkt_59 = build_mongo_op_reply(1U, bson_59);
            const std::string res_59 = run_mongo_op_query_reply(pkt_59);
            check(res_59.rfind("MongoDB ERROR 59:", 0U) == 0U &&
                      res_59.find("handshake ok") == std::string::npos,
                  "C7-2: port_probe_mongo_ping returns MongoDB ERROR 59 without handshake ok");
        }
        {
            const std::vector<uint8_t> bson_qf = {
                0x02, '$','e','r','r',0x00, 14,0,0,0,
                'q','u','e','r','y',' ','f','a','i','l','u','r','e',0x00,
                0x10, 'c','o','d','e',0x00, 2,0,0,0
            };
            auto pkt_qf = build_mongo_op_reply(1U, bson_qf);
            pkt_qf[16U] = 0x02U; // responseFlags QueryFailure
            const std::string res_qf = run_mongo_op_query_reply(pkt_qf);
            check(res_qf.rfind("MongoDB ERROR 2:", 0U) == 0U &&
                      res_qf.find("handshake ok") == std::string::npos,
                  "C7-2: port_probe_mongo_ping returns MongoDB ERROR 2 on OP_REPLY QueryFailure");
        }
    }

    // 3. Redis probe hardening over loopback sockets.
    {
        LoopbackTcpFixture pop3_srv;
        check(pop3_srv.start([&](FdGuard client) {
                  const char* ok = "+OK Dovecot ready.\r\n";
                  (void)send(client.get(), ok, std::strlen(ok), MSG_NOSIGNAL);
              }),
              "start loopback +OK non-Redis fixture");
        check(port_probe_redis_ping("127.0.0.1", pop3_srv.port, 500).empty(),
              "port_probe_redis_ping rejects +OK non-Redis banner");

        LoopbackTcpFixture imap_srv;
        check(imap_srv.start([&](FdGuard client) {
                  const char* ok = "* OK IMAP4rev1 ready\r\n";
                  (void)send(client.get(), ok, std::strlen(ok), MSG_NOSIGNAL);
              }),
              "start loopback * OK IMAP non-Redis fixture");
        check(port_probe_redis_ping("127.0.0.1", imap_srv.port, 500).empty(),
              "port_probe_redis_ping rejects * OK IMAP banner");

        LoopbackTcpFixture noperm_srv;
        check(noperm_srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  char buf[128];
                  pollfd rpfd{cfd, POLLIN, 0};
                  if (poll(&rpfd, 1, 500) > 0) (void)recv(cfd, buf, sizeof(buf), 0);
                  const char* err = "-NOPERM this user has no permissions to run 'ping'\r\n";
                  (void)send(cfd, err, std::strlen(err), MSG_NOSIGNAL);
              }),
              "start loopback Redis -NOPERM fixture");
        check(port_probe_redis_ping("127.0.0.1", noperm_srv.port, 500) ==
                  "-NOPERM this user has no permissions to run 'ping'",
              "port_probe_redis_ping preserves -NOPERM RESP error");

        std::atomic<bool> allow_info{true};
        LoopbackTcpFixture redis_srv;
        check(redis_srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  char buf[256];
                  for (int step = 0; step < 2; ++step) {
                      pollfd rpfd{cfd, POLLIN, 0};
                      if (poll(&rpfd, 1, 500) <= 0) break;
                      const ssize_t n = recv(cfd, buf, sizeof(buf) - 1, 0);
                      if (n <= 0) break;
                      const std::string cmd(buf, static_cast<size_t>(n));
                      if (cmd.rfind("PING", 0U) == 0U) {
                          const char* pong = "+PONG\r\n";
                          (void)send(cfd, pong, std::strlen(pong), MSG_NOSIGNAL);
                      } else if (cmd.rfind("INFO", 0U) == 0U) {
                          if (allow_info.load()) {
                              const char* info = "$31\r\n# Server\r\nredis_version:7.2.4\r\n\r\n";
                              (void)send(cfd, info, std::strlen(info), MSG_NOSIGNAL);
                          } else {
                              const char* err = "-NOPERM no info\r\n";
                              (void)send(cfd, err, std::strlen(err), MSG_NOSIGNAL);
                          }
                          break;
                      }
                  }
              }),
              "start loopback Redis PING+INFO fixture");

        const std::string full_redis = port_probe_redis_ping("127.0.0.1", redis_srv.port, 1000);
        check(full_redis == "Redis/7.2.4 (PONG, INFO unauthenticated)" &&
                  port_extract_version(full_redis, 6379) == "Redis/7.2.4",
              "port_probe_redis_ping extracts Redis/7.2.4 when INFO server succeeds");

        allow_info.store(false);
        check(port_probe_redis_ping("127.0.0.1", redis_srv.port, 1000) == "+PONG",
              "port_probe_redis_ping returns +PONG when PING succeeds and INFO is restricted");

        // C7-1: Redis strict RESP framing checks over loopback.
        auto run_redis_ping_reply = [&](const char* ping_reply,
                                        const std::string& info_reply,
                                        bool segmented_ping) -> std::string {
            LoopbackTcpFixture srv;
            if (!srv.start([&](FdGuard client) {
                    const int cfd = client.get();
                    char buf[256];
                    pollfd rpfd{cfd, POLLIN, 0};
                    if (poll(&rpfd, 1, 500) <= 0) return;
                    const ssize_t n1 = recv(cfd, buf, sizeof(buf) - 1, 0);
                    if (n1 <= 0) return;
                    if (segmented_ping) {
                        const std::string p(ping_reply);
                        if (p.size() >= 6U) {
                            (void)send(cfd, p.data(), 4U, MSG_NOSIGNAL);
                            std::this_thread::sleep_for(std::chrono::milliseconds(5));
                            (void)send(cfd, p.data() + 4U, 2U, MSG_NOSIGNAL);
                            std::this_thread::sleep_for(std::chrono::milliseconds(5));
                            (void)send(cfd, p.data() + 6U, p.size() - 6U, MSG_NOSIGNAL);
                        } else {
                            (void)send(cfd, p.data(), p.size(), MSG_NOSIGNAL);
                        }
                    } else {
                        (void)send(cfd, ping_reply, std::strlen(ping_reply), MSG_NOSIGNAL);
                    }
                    if (!info_reply.empty()) {
                        pollfd ipfd{cfd, POLLIN, 0};
                        if (poll(&ipfd, 1, 500) <= 0) return;
                        const ssize_t n2 = recv(cfd, buf, sizeof(buf) - 1, 0);
                        if (n2 <= 0) return;
                        (void)send(cfd, info_reply.data(), info_reply.size(), MSG_NOSIGNAL);
                    }
                })) {
                return "<fixture-start-failed>";
            }
            return port_probe_redis_ping("127.0.0.1", srv.port, 1000);
        };

        check(run_redis_ping_reply("$4\r\nPONG", "", false).empty(),
              "C7-1: Redis probe rejects truncated 8-byte bulk $4\\r\\nPONG without trailing CRLF");
        check(run_redis_ping_reply("+PONG extra\r\n", "", false).empty(),
              "C7-1: Redis probe rejects +PONG extra\\r\\n");
        check(run_redis_ping_reply("$4\r\nPONG\r\n", "-NOPERM no info\r\n", true) == "+PONG",
              "C7-1: Redis probe reassembles segmented 10-byte bulk $4\\r\\nPONG\\r\\n");
        check(run_redis_ping_reply("+PONG\r\n", "# Server\r\nredis_version:7.2.4\r\n", false) == "+PONG",
              "C7-1: Redis probe falls back to +PONG on unframed INFO server");
        check(run_redis_ping_reply("+PONG\r\n", "$500\r\n# Server\r\nredis_version:7.2.4\r\n", false) == "+PONG",
              "C7-1: Redis probe falls back to +PONG on truncated INFO bulk frame");
        check(run_redis_ping_reply("+PONG\r\n", "$32\r\n# Server\r\nredis_version:7.2.4\r\n\r\n", false) == "+PONG",
              "C7-1: Redis probe falls back to +PONG on mismatched INFO bulk length ($32 vs 31)");

        const std::string big_info_payload =
            "# Server\r\n" + std::string(1100U, '#') + "\r\nredis_version:7.2.4\r\n";
        const std::string big_info_frame =
            "$" + std::to_string(big_info_payload.size()) + "\r\n" + big_info_payload + "\r\n";
        check(big_info_frame.size() > 1024U,
              "C7-1: large Redis INFO bulk fixture exceeds 1024 bytes");
        check(run_redis_ping_reply("+PONG\r\n", big_info_frame, false) ==
                  "Redis/7.2.4 (PONG, INFO unauthenticated)",
              "C7-1: Redis probe parses valid >1024-byte RESP bulk INFO server");
    }
}

void c5_cancellation_partial_checks() {
    // C5.1: port_probe_http cancelled mid-header (without \r\n\r\n) returns status_code == 0, empty server.
    {
        CancellationToken token;
        std::vector<FdGuard> held_clients;
        std::mutex held_mtx;
        LoopbackTcpFixture srv;
        check(srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  char req_buf[1024];
                  pollfd rpfd{cfd, POLLIN, 0};
                  if (poll(&rpfd, 1, 500) <= 0) return;
                  (void)recv(cfd, req_buf, sizeof(req_buf), 0);
                  const char* partial = "HTTP/1.1 200 OK\r\nServer: nginx/1.1";
                  (void)send(cfd, partial, std::strlen(partial), MSG_NOSIGNAL);
                  {
                      std::lock_guard<std::mutex> lk(held_mtx);
                      held_clients.push_back(std::move(client));
                  }
                  std::this_thread::sleep_for(std::chrono::milliseconds(25));
                  token.cancelled.store(true, std::memory_order_relaxed);
              }),
              "C5.1: start loopback mid-header HTTP fixture");
        ScopedCancelToken scope(token);
        const auto t0 = std::chrono::steady_clock::now();
        const HttpInfo info = port_probe_http("127.0.0.1", srv.port, 3000, false, "");
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        check(info.status_code == 0 && info.server.empty() && elapsed_ms < 1000,
              "C5.1: port_probe_http cancelled mid-header discards truncated status/server");
    }

    // C5.2: port_probe_http (aggressive=true) cancelled when /admin is accepted after / and /.git/HEAD complete.
    {
        CancellationToken token;
        std::vector<FdGuard> held_clients;
        std::vector<std::string> seen_paths;
        std::mutex srv_mtx;
        LoopbackTcpFixture srv;
        check(srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  char req_buf[2048];
                  pollfd rpfd{cfd, POLLIN, 0};
                  if (poll(&rpfd, 1, 500) <= 0) return;
                  const ssize_t n = recv(cfd, req_buf, sizeof(req_buf) - 1U, 0);
                  if (n <= 0) return;
                  const std::string req(req_buf, static_cast<size_t>(n));
                  std::string path = "/";
                  if (req.rfind("GET ", 0U) == 0U) {
                      const size_t sp = req.find(' ', 4U);
                      if (sp != std::string::npos) path = req.substr(4U, sp - 4U);
                  }
                  {
                      std::lock_guard<std::mutex> lk(srv_mtx);
                      seen_paths.push_back(path);
                  }
                  if (path == "/") {
                      const char* resp =
                          "HTTP/1.1 200 OK\r\n"
                          "Server: nginx/1.24.0\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 24\r\n\r\n"
                          "<title>Confirmed</title>";
                      (void)send(cfd, resp, std::strlen(resp), MSG_NOSIGNAL);
                  } else if (path == "/.git/HEAD") {
                      const char* resp =
                          "HTTP/1.1 200 OK\r\n"
                          "Content-Type: text/plain\r\n"
                          "Content-Length: 21\r\n\r\n"
                          "ref: refs/heads/main\n";
                      (void)send(cfd, resp, std::strlen(resp), MSG_NOSIGNAL);
                  } else if (path == "/admin") {
                      const char* partial = "HTTP/1.1 200 OK\r\nServer: Truncated/1.";
                      (void)send(cfd, partial, std::strlen(partial), MSG_NOSIGNAL);
                      {
                          std::lock_guard<std::mutex> lk(srv_mtx);
                          held_clients.push_back(std::move(client));
                      }
                      std::this_thread::sleep_for(std::chrono::milliseconds(25));
                      token.cancelled.store(true, std::memory_order_relaxed);
                  } else {
                      const char* resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
                      (void)send(cfd, resp, std::strlen(resp), MSG_NOSIGNAL);
                  }
              }),
              "C5.2: start loopback aggressive HTTP partial-cancel fixture");
        ScopedCancelToken scope(token);
        const HttpInfo info = port_probe_http("127.0.0.1", srv.port, 3000, true, "");
        bool has_git_head = false;
        bool has_admin = false;
        for (const auto& p : info.interesting_paths) {
            if (p.rfind("/.git/HEAD", 0U) == 0U) has_git_head = true;
            if (p.rfind("/admin", 0U) == 0U) has_admin = true;
        }
        bool requested_post_cancel = false;
        {
            std::lock_guard<std::mutex> lk(srv_mtx);
            for (const auto& p : seen_paths) {
                if (p == "/.env" || p == "/api/v1" || p == "/swagger-ui.html") {
                    requested_post_cancel = true;
                }
            }
        }
        check(info.status_code == 200 && info.server == "nginx/1.24.0" &&
                  info.title == "Confirmed" && has_git_head && !has_admin &&
                  !requested_post_cancel,
              "C5.2: aggressive port_probe_http preserves confirmed / and /.git/HEAD and skips post-cancel paths");
    }

    // C5.3: port_probe_tls_http cancelled after TLS handshake when HTTPS sends truncated headers.
    {
        CancellationToken token;
        LocalTlsServer srv;
        check(srv.start(false, "c5-tls.loopback.test"), "C5.3: start loopback TLS fixture");
        srv.reset_observations({
            {"/", "HTTP/1.1 200 OK\r\nServer: Apache/2.4"},
        });
        srv.set_cancel_after_write(&token);
        ScopedCancelToken scope(token);
        const auto t0 = std::chrono::steady_clock::now();
        const TlsHttpResult res = port_probe_tls_http("127.0.0.1", srv.port, 3000, "", 1);
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        srv.stop = true;
        check(res.tls_ok && res.tls.cn == "c5-tls.loopback.test" &&
                  !res.http_ok && res.http.status_code == 0 && elapsed_ms < 1000,
              "C5.3: port_probe_tls_http preserves confirmed TLS handshake and discards truncated HTTPS headers");
    }

    // C5.4: port_probe_ssh_banner discards incomplete banner on cancel, preserves complete line before cancel.
    {
        CancellationToken token_partial;
        std::vector<FdGuard> held_clients;
        std::mutex held_mtx;
        LoopbackTcpFixture partial_ssh;
        check(partial_ssh.start([&](FdGuard client) {
                  const int cfd = client.get();
                  const char* trunc = "SSH-2.0-OpenSSH_9.";
                  (void)send(cfd, trunc, std::strlen(trunc), MSG_NOSIGNAL);
                  {
                      std::lock_guard<std::mutex> lk(held_mtx);
                      held_clients.push_back(std::move(client));
                  }
                  std::this_thread::sleep_for(std::chrono::milliseconds(25));
                  token_partial.cancelled.store(true, std::memory_order_relaxed);
              }),
              "C5.4a: start loopback partial SSH fixture");
        ScopedCancelToken scope_partial(token_partial);
        const std::string trunc_banner = port_probe_ssh_banner("127.0.0.1", partial_ssh.port, 3000);
        check(trunc_banner.empty(),
              "C5.4a: port_probe_ssh_banner cancelled mid-line without LF returns empty string");
    }
    {
        CancellationToken token_complete;
        LoopbackTcpFixture complete_ssh;
        check(complete_ssh.start([](FdGuard client) {
                  const char* line = "SSH-2.0-OpenSSH_9.3p1\r\n";
                  (void)send(client.get(), line, std::strlen(line), MSG_NOSIGNAL);
              }),
              "C5.4b: start loopback complete SSH fixture");
        ScopedCancelToken scope_complete(token_complete);
        const std::string ok_banner = port_probe_ssh_banner("127.0.0.1", complete_ssh.port, 3000);
        token_complete.cancelled.store(true, std::memory_order_relaxed);
        check(ok_banner == "SSH-2.0-OpenSSH_9.3p1",
              "C5.4b: port_probe_ssh_banner preserves complete SSH banner cleanly");
    }

    // C5.5: port_probe_redis_ping falls back to confirmed "+PONG" if INFO server is cancelled mid-version.
    {
        CancellationToken token_redis;
        std::vector<FdGuard> held_clients;
        std::mutex held_mtx;
        LoopbackTcpFixture redis_srv;
        check(redis_srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  char buf[256];
                  (void)recv(cfd, buf, sizeof(buf), 0); // "PING\r\n"
                  const char* pong = "+PONG\r\n";
                  (void)send(cfd, pong, std::strlen(pong), MSG_NOSIGNAL);
                  (void)recv(cfd, buf, sizeof(buf), 0); // "INFO server\r\n"
                  const char* trunc_info = "$31\r\n# Server\r\nredis_version:7.2";
                  (void)send(cfd, trunc_info, std::strlen(trunc_info), MSG_NOSIGNAL);
                  {
                      std::lock_guard<std::mutex> lk(held_mtx);
                      held_clients.push_back(std::move(client));
                  }
                  std::this_thread::sleep_for(std::chrono::milliseconds(20));
                  token_redis.cancelled.store(true, std::memory_order_relaxed);
              }),
              "C5.5: start loopback Redis mid-INFO cancellation fixture");
        ScopedCancelToken scope_redis(token_redis);
        const std::string rbanner = port_probe_redis_ping("127.0.0.1", redis_srv.port, 3000);
        check(rbanner == "+PONG" && token_redis.cancelled.load(std::memory_order_relaxed),
              "C5.5: port_probe_redis_ping preserves confirmed +PONG and discards truncated INFO version on cancel");
    }

    // C5.6: port_probe_postgres_banner discards truncated ErrorResponse frame on mid-read cancellation.
    {
        CancellationToken token_pg;
        std::vector<FdGuard> held_clients;
        std::mutex held_mtx;
        LoopbackTcpFixture pg_srv;
        check(pg_srv.start([&](FdGuard client) {
                  const int cfd = client.get();
                  char buf[256];
                  (void)recv(cfd, buf, sizeof(buf), 0); // StartupMessage
                  // 'E' + be32(80) + truncated fields (far shorter than 81 bytes).
                  const char trunc_err[] = {'E', 0x00, 0x00, 0x00, 0x50,
                                            'S', 'F', 'A', 'T', 'A', 'L', '\0',
                                            'C', '2', '8', '0', '0', '0', '\0',
                                            'M', 't', 'r', 'u', 'n'};
                  (void)send(cfd, trunc_err, sizeof(trunc_err), MSG_NOSIGNAL);
                  {
                      std::lock_guard<std::mutex> lk(held_mtx);
                      held_clients.push_back(std::move(client));
                  }
                  std::this_thread::sleep_for(std::chrono::milliseconds(20));
                  token_pg.cancelled.store(true, std::memory_order_relaxed);
              }),
              "C5.6: start loopback PostgreSQL truncated frame cancellation fixture");
        ScopedCancelToken scope_pg(token_pg);
        const std::string pg_banner = port_probe_postgres_banner("127.0.0.1", pg_srv.port, 3000);
        check(pg_banner.empty(),
              "C5.6: port_probe_postgres_banner discards truncated ErrorResponse on cancel");
    }
}

void c7_mysql_redis_parser_unit_checks() {
    // Offline (0 sockets) Red->Green checks for MySQL and port_extract_version.
    {
        const auto pkt_v8 = build_mysql_v10_packet("8.0.36", "caching_sha2_password", true);
        check(port_parse_mysql_handshake(pkt_v8.data(), pkt_v8.size()) ==
                  "MySQL/8.0.36 (caching_sha2_password)",
              "C7-1 MySQL: valid MySQL 8+ HandshakeV10 parses");

        const auto pkt_maria = build_mysql_v10_packet("5.5.5-10.11.6-MariaDB", "mysql_native_password", true);
        check(port_parse_mysql_handshake(pkt_maria.data(), pkt_maria.size()) ==
                  "MariaDB/5.5.5-10.11.6-MariaDB (mysql_native_password)",
              "C7-1 MySQL: valid MariaDB HandshakeV10 parses");

        const auto pkt_min15 = build_mysql_minimal_v10("8.0.36", 0x00U, 15U);
        check(port_parse_mysql_handshake(pkt_min15.data(), pkt_min15.size()) == "MySQL/8.0.36",
              "C7-1 MySQL: minimal valid HandshakeV10 (15B block, filler=0) parses");

        const auto err_1130 = build_mysql_err_packet(
            1130U, "Host '127.0.0.1' is not allowed to connect to this MySQL server");
        check(port_parse_mysql_handshake(err_1130.data(), err_1130.size()).rfind("MySQL ERROR 1130:", 0U) == 0U,
              "C7-1 MySQL: valid ERR_Packet 1130 without SQLSTATE parses");

        const auto err_1045 = build_mysql_err_packet(
            1045U, "#28000Access denied for user 'test' to MySQL");
        check(port_parse_mysql_handshake(err_1045.data(), err_1045.size()) ==
                  "MySQL ERROR 1045: Access denied for user 'test' to MySQL",
              "C7-1 MySQL: valid ERR_Packet 1045 with #28000 SQLSTATE parses");

        // Negative / RED cases for MySQL on d3ac3c5.
        const std::vector<uint8_t> trunc_v10 = {
            80U, 0x00U, 0x00U, 0x00U, 0x0aU, '8', '.', '0', '.', '3', '6', 0x00U
        };
        check(port_parse_mysql_handshake(trunc_v10.data(), trunc_v10.size()).empty(),
              "C7-1 RED MySQL: rejects truncated HandshakeV10 (declared 80, got 12 bytes)");

        check(port_parse_mysql_handshake(pkt_v8.data(), pkt_v8.size() - 1U).empty(),
              "C7-1 RED MySQL: rejects HandshakeV10 truncated 1 byte before end of auth_plugin");

        const std::vector<uint8_t> trunc_err = {
            70U, 0x00U, 0x00U, 0x00U, 0xffU, 0x6aU, 0x04U,
            'H', 'o', 's', 't', ' ', 'M', 'y', 'S', 'Q', 'L', ' ', 't', 'r', 'u', 'n', 'c',
            'a', 't', 'e', 'd', ' ', 'm', 's'
        };
        check(trunc_err.size() == 30U, "C7-1 MySQL: truncated ERR_Packet fixture is 30 bytes");
        check(port_parse_mysql_handshake(trunc_err.data(), trunc_err.size()).empty(),
              "C7-1 RED MySQL: rejects truncated ERR_Packet (declared 70, got 30 bytes)");

        const auto short_v10 = build_mysql_minimal_v10("8.0", 0x00U, 3U);
        check(short_v10.size() == 12U, "C7-1 MySQL: short HandshakeV10 payload_len=8");
        check(port_parse_mysql_handshake(short_v10.data(), short_v10.size()).empty(),
              "C7-1 RED MySQL: rejects complete short HandshakeV10 with <15 bytes after version NUL");

        const auto bad_filler = build_mysql_minimal_v10("8.0.36", 0x41U, 15U);
        check(port_parse_mysql_handshake(bad_filler.data(), bad_filler.size()).empty(),
              "C7-1 RED MySQL: rejects HandshakeV10 with non-zero filler byte");

        // CLIENT_SECURE_CONNECTION set (cap_lo & 0x8000), auth_data_len=21 -> needs 13 salt2 bytes, provide only 6.
        std::vector<uint8_t> short_salt2_body;
        short_salt2_body.push_back(0x0aU);
        const std::string sver = "8.0.36";
        short_salt2_body.insert(short_salt2_body.end(), sver.begin(), sver.end());
        short_salt2_body.push_back(0x00U);
        for (int i = 0; i < 4; ++i) short_salt2_body.push_back(0x01U);
        for (int i = 0; i < 8; ++i) short_salt2_body.push_back(0x41U);
        short_salt2_body.push_back(0x00U); // filler
        short_salt2_body.push_back(0xffU);
        short_salt2_body.push_back(0xf7U); // cap_lo with CLIENT_SECURE_CONNECTION
        short_salt2_body.push_back(0x21U); // charset
        short_salt2_body.push_back(0x02U);
        short_salt2_body.push_back(0x00U); // status
        short_salt2_body.push_back(0x00U);
        short_salt2_body.push_back(0x00U); // cap_hi
        short_salt2_body.push_back(0x15U); // auth_data_len = 21 -> salt2_len = 13
        for (int i = 0; i < 10; ++i) short_salt2_body.push_back(0x00U); // reserved
        for (int i = 0; i < 6; ++i) short_salt2_body.push_back(0x42U);  // only 6 bytes (< 13)
        std::vector<uint8_t> short_salt2_pkt = {
            static_cast<uint8_t>(short_salt2_body.size() & 0xffU),
            static_cast<uint8_t>((short_salt2_body.size() >> 8U) & 0xffU),
            static_cast<uint8_t>((short_salt2_body.size() >> 16U) & 0xffU),
            0x00U
        };
        short_salt2_pkt.insert(short_salt2_pkt.end(), short_salt2_body.begin(), short_salt2_body.end());
        check(port_parse_mysql_handshake(short_salt2_pkt.data(), short_salt2_pkt.size()).empty(),
              "C7-1 RED MySQL: rejects CLIENT_SECURE_CONNECTION with insufficient salt2_len bytes");

        const auto bad_plugin = build_mysql_v10_packet("8.0.36", "bad!plugin", true);
        check(port_parse_mysql_handshake(bad_plugin.data(), bad_plugin.size()).empty(),
              "C7-1 RED MySQL: rejects CLIENT_PLUGIN_AUTH with invalid character in plugin name");

        const auto trunc_sqlstate = build_mysql_err_packet(1045U, "#28");
        check(port_parse_mysql_handshake(trunc_sqlstate.data(), trunc_sqlstate.size()).empty(),
              "C7-1 MySQL: rejects ERR_Packet with truncated SQLSTATE");

        const auto bad_sqlstate = build_mysql_err_packet(1045U, "#28!00Access denied to MySQL");
        check(port_parse_mysql_handshake(bad_sqlstate.data(), bad_sqlstate.size()).empty(),
              "C7-1 RED MySQL: rejects ERR_Packet with non-alnum SQLSTATE");

        const std::string ctrl_past_100 =
            "Access denied to MySQL server: " + std::string(90U, 'x') + std::string(1U, '\x01');
        const auto err_ctrl = build_mysql_err_packet(1045U, ctrl_past_100);
        check(port_parse_mysql_handshake(err_ctrl.data(), err_ctrl.size()).empty(),
              "C7-1 RED MySQL: rejects ERR_Packet with control byte past byte 100");

        const std::string nul_tail = std::string("MySQL denied") + std::string("\x00\x01\x02", 3U);
        const auto err_nul = build_mysql_err_packet(1045U, nul_tail);
        check(port_parse_mysql_handshake(err_nul.data(), err_nul.size()).empty(),
              "C7-1 RED MySQL: rejects ERR_Packet with embedded NUL and binary tail");

        // Full 4-state checks for port_parse_mysql_handshake_status.
        {
            const auto s_v8 = port_parse_mysql_handshake_status(pkt_v8.data(), pkt_v8.size());
            check(s_v8.status == PortProtoReplyStatus::Confirmed &&
                      s_v8.banner == "MySQL/8.0.36 (caching_sha2_password)",
                  "C7-1 status MySQL: HandshakeV10 -> Confirmed");

            const auto s_maria = port_parse_mysql_handshake_status(pkt_maria.data(), pkt_maria.size());
            check(s_maria.status == PortProtoReplyStatus::Confirmed &&
                      s_maria.banner == "MariaDB/5.5.5-10.11.6-MariaDB (mysql_native_password)",
                  "C7-1 status MySQL: MariaDB HandshakeV10 -> Confirmed");

            const auto pkt_min18 = build_mysql_minimal_v10("8.0.36", 0x00U, 18U);
            const auto s_min18 = port_parse_mysql_handshake_status(pkt_min18.data(), pkt_min18.size());
            check(s_min18.status == PortProtoReplyStatus::Confirmed && s_min18.banner == "MySQL/8.0.36",
                  "C7-1 status MySQL: minimal HandshakeV10 (15B+3B) -> Confirmed");

            std::vector<uint8_t> big_v10 = build_mysql_v10_packet("8.0.36", "caching_sha2_password", true);
            while (big_v10.size() - 4U < 1200U) big_v10.push_back(0x00U);
            big_v10[0] = static_cast<uint8_t>(1200U & 0xffU);
            big_v10[1] = static_cast<uint8_t>((1200U >> 8U) & 0xffU);
            big_v10[2] = static_cast<uint8_t>((1200U >> 16U) & 0xffU);
            const auto s_big_v10 = port_parse_mysql_handshake_status(big_v10.data(), big_v10.size());
            check(s_big_v10.status == PortProtoReplyStatus::Confirmed &&
                      s_big_v10.banner == "MySQL/8.0.36 (caching_sha2_password)",
                  "C7-1 status MySQL: large HandshakeV10 (payload_len=1200) -> Confirmed");

            const auto s_err1130 = port_parse_mysql_handshake_status(err_1130.data(), err_1130.size());
            check(s_err1130.status == PortProtoReplyStatus::Refused &&
                      s_err1130.banner.rfind("MySQL ERROR 1130:", 0U) == 0U,
                  "C7-1 status MySQL: ERR_Packet 1130 -> Refused");

            const auto s_err1045 = port_parse_mysql_handshake_status(err_1045.data(), err_1045.size());
            check(s_err1045.status == PortProtoReplyStatus::Refused &&
                      s_err1045.banner == "MySQL ERROR 1045: Access denied for user 'test' to MySQL",
                  "C7-1 status MySQL: ERR_Packet 1045 (#28000) -> Refused");

            const std::string big_err_base = "#HY000" + std::string(1100U, 'x') + " MySQL rejected";
            const auto big_err = build_mysql_err_packet(
                1130U, big_err_base + std::string(1197U - big_err_base.size(), 'z'));
            const auto s_big_err = port_parse_mysql_handshake_status(big_err.data(), big_err.size());
            check(s_big_err.status == PortProtoReplyStatus::Refused &&
                      s_big_err.banner.rfind("MySQL ERROR 1130:", 0U) == 0U,
                  "C7-1 status MySQL: large ERR_Packet (payload_len=1200) -> Refused");

            // Partial states.
            for (size_t n : {size_t{1}, size_t{2}, size_t{3}, size_t{4}, size_t{5}}) {
                const auto s_p = port_parse_mysql_handshake_status(pkt_v8.data(), n);
                check(s_p.status == PortProtoReplyStatus::Partial && s_p.banner.empty(),
                      "C7-1 status MySQL: " + std::to_string(n) + "-byte prefix -> Partial");
            }
            const auto s_tv10 = port_parse_mysql_handshake_status(trunc_v10.data(), trunc_v10.size());
            check(s_tv10.status == PortProtoReplyStatus::Partial && s_tv10.banner.empty(),
                  "C7-1 status MySQL: truncated HandshakeV10 (12/84) -> Partial");
            const auto s_cut1 = port_parse_mysql_handshake_status(pkt_v8.data(), pkt_v8.size() - 1U);
            check(s_cut1.status == PortProtoReplyStatus::Partial && s_cut1.banner.empty(),
                  "C7-1 status MySQL: HandshakeV10 cut 1B before end -> Partial");
            const auto s_terr = port_parse_mysql_handshake_status(trunc_err.data(), trunc_err.size());
            check(s_terr.status == PortProtoReplyStatus::Partial && s_terr.banner.empty(),
                  "C7-1 status MySQL: truncated ERR_Packet (30/74) -> Partial");

            // Invalid states.
            check(port_parse_mysql_handshake_status(nullptr, 0U).status == PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: nullptr/0 -> Invalid");
            check(port_parse_mysql_handshake_status(pkt_v8.data(), 0U).status == PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: empty buffer -> Invalid");
            auto bad_seq = pkt_v8;
            bad_seq[3] = 0x01U;
            check(port_parse_mysql_handshake_status(bad_seq.data(), bad_seq.size()).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: seq_id != 0 -> Invalid");
            const uint8_t plen_1[] = {0x01U, 0x00U, 0x00U, 0x00U, 0x0aU};
            check(port_parse_mysql_handshake_status(plen_1, sizeof(plen_1)).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: payload_len < 2 -> Invalid");
            const uint8_t plen_big[] = {0x01U, 0x10U, 0x00U, 0x00U, 0x0aU};
            check(port_parse_mysql_handshake_status(plen_big, sizeof(plen_big)).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: payload_len > 4096 -> Invalid");
            auto bad_proto = pkt_v8;
            bad_proto[4] = 0x09U;
            check(port_parse_mysql_handshake_status(bad_proto.data(), bad_proto.size()).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: proto != 0x0a/0xff -> Invalid");
            check(port_parse_mysql_handshake_status(short_v10.data(), short_v10.size()).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: <15B after version NUL -> Invalid");
            check(port_parse_mysql_handshake_status(bad_filler.data(), bad_filler.size()).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: filler != 0 -> Invalid");
            for (size_t bad_tail : {size_t{16}, size_t{17}, size_t{19}, size_t{30}}) {
                const auto bt = build_mysql_minimal_v10("8.0.36", 0x00U, bad_tail);
                check(port_parse_mysql_handshake_status(bt.data(), bt.size()).status ==
                          PortProtoReplyStatus::Invalid,
                      "C7-1 status MySQL: invalid tail length (after ver NUL " +
                          std::to_string(bad_tail) + ") -> Invalid");
            }
            check(port_parse_mysql_handshake_status(short_salt2_pkt.data(), short_salt2_pkt.size()).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: insufficient salt2_len -> Invalid");
            const auto empty_plugin = build_mysql_v10_packet("8.0.36", "", true);
            check(port_parse_mysql_handshake_status(empty_plugin.data(), empty_plugin.size()).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: CLIENT_PLUGIN_AUTH with missing plugin -> Invalid");
            const auto nul_plugin = build_mysql_v10_packet("8.0.36", std::string(1U, '\0'), true);
            check(port_parse_mysql_handshake_status(nul_plugin.data(), nul_plugin.size()).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: CLIENT_PLUGIN_AUTH with empty NUL plugin -> Invalid");
            const auto long_plugin = build_mysql_v10_packet("8.0.36", std::string(65U, 'a'), true);
            check(port_parse_mysql_handshake_status(long_plugin.data(), long_plugin.size()).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: CLIENT_PLUGIN_AUTH plugin >64B -> Invalid");
            check(port_parse_mysql_handshake_status(bad_plugin.data(), bad_plugin.size()).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: CLIENT_PLUGIN_AUTH bad char -> Invalid");
            const auto err_999 = build_mysql_err_packet(999U, "MySQL low code");
            const auto err_6000 = build_mysql_err_packet(6000U, "MySQL high code");
            const auto err_no_kw = build_mysql_err_packet(1130U, "Host denied by generic server");
            check(port_parse_mysql_handshake_status(err_999.data(), err_999.size()).status ==
                      PortProtoReplyStatus::Invalid &&
                  port_parse_mysql_handshake_status(err_6000.data(), err_6000.size()).status ==
                      PortProtoReplyStatus::Invalid &&
                  port_parse_mysql_handshake_status(bad_sqlstate.data(), bad_sqlstate.size()).status ==
                      PortProtoReplyStatus::Invalid &&
                  port_parse_mysql_handshake_status(err_ctrl.data(), err_ctrl.size()).status ==
                      PortProtoReplyStatus::Invalid &&
                  port_parse_mysql_handshake_status(err_nul.data(), err_nul.size()).status ==
                      PortProtoReplyStatus::Invalid &&
                  port_parse_mysql_handshake_status(err_no_kw.data(), err_no_kw.size()).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: invalid ERR_Packet variants -> Invalid");
            const std::string garbage = "HTTP/1.1 200 OK\r\n\r\n";
            check(port_parse_mysql_handshake_status(
                      reinterpret_cast<const uint8_t*>(garbage.data()), garbage.size()).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-1 status MySQL: HTTP garbage -> Invalid");
        }
    }

    // Full 4-state offline checks for port_parse_redis_ping_status.
    {
        for (std::string_view ok : {"+PONG\r\n", "+pong\r\n", "$4\r\nPONG\r\n", "$4\r\npong\r\n"}) {
            const auto r = port_parse_redis_ping_status(ok);
            check(r.status == PortProtoReplyStatus::Confirmed && r.banner == "+PONG",
                  "C7-1 status Redis PING Confirmed: " + std::string(ok.substr(0U, ok.size() - 2U)));
        }
        for (std::string_view err : {"-NOAUTH Authentication required.\r\n",
                                     "-NOPERM no permissions\r\n",
                                     "-DENIED protected mode\r\n",
                                     "-ERR unknown command\r\n",
                                     "-WRONGPASS invalid password\r\n",
                                     "-NOAUTH\r\n"}) {
            const auto r = port_parse_redis_ping_status(err);
            check(r.status == PortProtoReplyStatus::Refused &&
                      r.banner == err.substr(0U, err.size() - 2U),
                  "C7-1 status Redis PING Refused: " + std::string(err.substr(0U, err.size() - 2U)));
        }
        for (std::string_view part : {"+", "+PO", "+PONG", "+PONG\r", "$", "$4", "$4\r\nPO",
                                      "$4\r\nPONG", "$4\r\nPONG\r", "-", "-NOAUTH",
                                      "-NOAUTH msg", "-NOAUTH msg\r"}) {
            const auto r = port_parse_redis_ping_status(part);
            check(r.status == PortProtoReplyStatus::Partial && r.banner.empty(),
                  "C7-1 status Redis PING Partial len=" + std::to_string(part.size()));
        }
        for (std::string_view inv : {std::string_view(""),
                                     std::string_view("+PONG\n"),
                                     std::string_view("+PONG\rX"),
                                     std::string_view("+PONG extra\r\n"),
                                     std::string_view("+PONG\r\nEXTRA"),
                                     std::string_view("+OK Dovecot ready.\r\n"),
                                     std::string_view("$4\r\nXXXXpong\r\n"),
                                     std::string_view("$4\r\nPONGEXTRA\r\n"),
                                     std::string_view("$4\r\nPONG\r\nEXTRA"),
                                     std::string_view("$4\nPONG\n"),
                                     std::string_view("$4\r\nPONG\n"),
                                     std::string_view("$-1\r\n"),
                                     std::string_view("* OK IMAP\r\n"),
                                     std::string_view("-123 bad\r\n"),
                                     std::string_view("-A bad\r\n"),
                                     std::string_view("-TOOLONGERRORPREFIX bad\r\n"),
                                     std::string_view("-ERR bad\x01\r\n", 11U),
                                     std::string_view("-ERR bad\n"),
                                     std::string_view("-ERR ok\r\nTAIL"),
                                     std::string_view("HTTP/1.1 400 Bad Request\r\n")}) {
            const auto r = port_parse_redis_ping_status(inv);
            check(r.status == PortProtoReplyStatus::Invalid && r.banner.empty(),
                  "C7-1 status Redis PING Invalid len=" + std::to_string(inv.size()));
        }
    }

    // Full 4-state offline checks for port_parse_redis_info_status.
    {
        const auto r_redis = port_parse_redis_info_status("$31\r\n# Server\r\nredis_version:7.2.4\r\n\r\n");
        check(r_redis.status == PortProtoReplyStatus::Confirmed &&
                  r_redis.banner == "Redis/7.2.4 (PONG, INFO unauthenticated)",
              "C7-1 status Redis INFO: valid $31 bulk -> Confirmed");

        const auto r_valkey = port_parse_redis_info_status("$32\r\n# Server\r\nvalkey_version:8.0.1\r\n\r\n");
        check(r_valkey.status == PortProtoReplyStatus::Confirmed &&
                  r_valkey.banner == "Valkey/8.0.1 (PONG, INFO unauthenticated)",
              "C7-1 status Redis INFO: valid Valkey $32 bulk -> Confirmed");

        const std::string dual_payload = "# Server\r\nredis_version:7.2.4\r\nvalkey_version:8.0.1\r\n";
        const std::string dual_frame = "$" + std::to_string(dual_payload.size()) + "\r\n" + dual_payload + "\r\n";
        const auto r_dual = port_parse_redis_info_status(dual_frame);
        check(r_dual.status == PortProtoReplyStatus::Confirmed &&
                  r_dual.banner == "Valkey/8.0.1 (PONG, INFO unauthenticated)",
              "C7-1 status Redis INFO: prefers valkey_version when both present");

        const std::string big_payload = "# Server\r\n" + std::string(1269U, '#') + "\r\nredis_version:7.2.4\r\n";
        const std::string big_frame = "$" + std::to_string(big_payload.size()) + "\r\n" + big_payload + "\r\n";
        check(big_payload.size() == 1302U, "C7-1 status Redis INFO: big payload >1024 bytes");
        const auto r_big = port_parse_redis_info_status(big_frame);
        check(r_big.status == PortProtoReplyStatus::Confirmed &&
                  r_big.banner == "Redis/7.2.4 (PONG, INFO unauthenticated)",
              "C7-1 status Redis INFO: valid >1024B bulk -> Confirmed");

        for (std::string_view err : {"-NOAUTH Authentication required.\r\n",
                                     "-NOPERM no info\r\n",
                                     "-DENIED protected mode\r\n",
                                     "-ERR unknown command\r\n"}) {
            const auto r = port_parse_redis_info_status(err);
            check(r.status == PortProtoReplyStatus::Refused &&
                      r.banner == err.substr(0U, err.size() - 2U),
                  "C7-1 status Redis INFO Refused");
        }

        for (std::string_view part : {"$", "$31", "$31\r", "$31\r\n",
                                      "$100\r\n# Server\r\nredis_version:7.2.4\r\n",
                                      "$31\r\n# Server\r\nredis_version:7.2.4\r\n",
                                      "$31\r\n# Server\r\nredis_version:7.2.4\r\n\r",
                                      "$31\r\n# Server\r\nredis_version:7.2",
                                      "-NOAUTH"}) {
            const auto r = port_parse_redis_info_status(part);
            check(r.status == PortProtoReplyStatus::Partial && r.banner.empty(),
                  "C7-1 status Redis INFO Partial len=" + std::to_string(part.size()));
        }

        for (std::string_view inv : {std::string_view(""),
                                     std::string_view("# Server\r\nredis_version:7.2.4\r\n"),
                                     std::string_view("$32\r\n# Server\r\nredis_version:7.2.4\r\n\r\n"),
                                     std::string_view("$10\r\n# Server\r\nredis_version:7.2.4\r\n\r\n"),
                                     std::string_view("$31\r\n# Server\r\nredis_version:7.2.4\r\n\r\nEXTRA"),
                                     std::string_view("$27\r\n# Server\r\nredis_version:7.2\r\n"),
                                     std::string_view("$31\n# Server\r\nredis_version:7.2.4\r\n\r\n"),
                                     std::string_view("$31\r\n# Server\r\nredis_version:7.2.4\r\n\n\n"),
                                     std::string_view("$-1\r\n"),
                                     std::string_view("$0\r\n\r\n"),
                                     std::string_view("$031\r\n# Server\r\nredis_version:7.2.4\r\n\r\n"),
                                     std::string_view("$99999999999999999999\r\n"),
                                     std::string_view("$16385\r\n"),
                                     std::string_view("-ERR bad\x01\r\n", 11U),
                                     std::string_view("-ERR ok\r\nTAIL"),
                                     std::string_view("+PONG\r\n")}) {
            const auto r = port_parse_redis_info_status(inv);
            check(r.status == PortProtoReplyStatus::Invalid && r.banner.empty(),
                  "C7-1 status Redis INFO Invalid len=" + std::to_string(inv.size()));
        }
    }

    // Positive + negative / RED checks for port_extract_version on protocol error banners.
    {
        check(port_extract_version("MySQL/8.0.36 (caching_sha2_password)", 3306) == "MySQL/8.0.36",
              "C7-1 port_extract_version keeps valid MySQL/8.0.36");
        check(port_extract_version("Redis/7.2.4 (PONG, INFO unauthenticated)", 6379) == "Redis/7.2.4",
              "C7-1 port_extract_version keeps valid Redis/7.2.4");
        const char* error_banners[] = {
            "MySQL ERROR 1130: Host client/2.0 is not allowed",
            "MongoDB ERROR 59: driver/1.2 unsupported",
            "PostgreSQL FATAL (28000): client/1.0 rejected",
            "PostgreSQL ERROR (42000): app/3.4 denied",
            "-ERR unknown command client/1.0",
        };
        for (const char* b : error_banners) {
            check(port_extract_version(b, 0).empty(),
                  std::string("C7-1 RED port_extract_version rejects error banner: ") + b);
        }
    }
}

void c7_mongodb_parser_unit_checks() {
    auto put_le32 = [](std::vector<uint8_t>& buf, size_t off, uint32_t v) {
        buf[off] = static_cast<uint8_t>(v & 0xffU);
        buf[off + 1U] = static_cast<uint8_t>((v >> 8U) & 0xffU);
        buf[off + 2U] = static_cast<uint8_t>((v >> 16U) & 0xffU);
        buf[off + 3U] = static_cast<uint8_t>((v >> 24U) & 0xffU);
    };
    auto append_le32 = [](std::vector<uint8_t>& buf, uint32_t v) {
        buf.push_back(static_cast<uint8_t>(v & 0xffU));
        buf.push_back(static_cast<uint8_t>((v >> 8U) & 0xffU));
        buf.push_back(static_cast<uint8_t>((v >> 16U) & 0xffU));
        buf.push_back(static_cast<uint8_t>((v >> 24U) & 0xffU));
    };
    auto append_le64 = [](std::vector<uint8_t>& buf, uint64_t v) {
        for (unsigned shift = 0U; shift < 64U; shift += 8U) {
            buf.push_back(static_cast<uint8_t>((v >> shift) & 0xffU));
        }
    };
    auto append_key = [](std::vector<uint8_t>& buf, uint8_t etype, std::string_view key) {
        buf.push_back(etype);
        buf.insert(buf.end(), key.begin(), key.end());
        buf.push_back(0x00U);
    };
    auto append_bson_double = [&](std::vector<uint8_t>& buf, std::string_view key, double val) {
        static_assert(sizeof(double) == sizeof(uint64_t), "double must be 64-bit IEEE-754");
        uint64_t bits = 0U;
        std::memcpy(&bits, &val, sizeof(bits));
        append_key(buf, 0x01U, key);
        append_le64(buf, bits);
    };
    auto append_bson_i32 = [&](std::vector<uint8_t>& buf, std::string_view key, int32_t val) {
        uint32_t bits = 0U;
        std::memcpy(&bits, &val, sizeof(bits));
        append_key(buf, 0x10U, key);
        append_le32(buf, bits);
    };
    auto append_bson_i64 = [&](std::vector<uint8_t>& buf, std::string_view key, int64_t val) {
        uint64_t bits = 0U;
        std::memcpy(&bits, &val, sizeof(bits));
        append_key(buf, 0x12U, key);
        append_le64(buf, bits);
    };
    auto append_bson_bool = [&](std::vector<uint8_t>& buf, std::string_view key, bool val) {
        append_key(buf, 0x08U, key);
        buf.push_back(val ? 0x01U : 0x00U);
    };
    auto append_bson_utf8 = [&](std::vector<uint8_t>& buf, std::string_view key, std::string_view val) {
        append_key(buf, 0x02U, key);
        append_le32(buf, static_cast<uint32_t>(val.size() + 1U));
        buf.insert(buf.end(), val.begin(), val.end());
        buf.push_back(0x00U);
    };
    auto make_bson_doc = [&](const std::vector<uint8_t>& body) {
        std::vector<uint8_t> doc;
        append_le32(doc, static_cast<uint32_t>(5U + body.size()));
        doc.insert(doc.end(), body.begin(), body.end());
        doc.push_back(0x00U);
        return doc;
    };
    auto build_op_reply_ex = [&](uint32_t response_to,
                                 uint32_t response_flags,
                                 const std::vector<uint8_t>& bson_body,
                                 uint32_t number_returned = 1U,
                                 const std::vector<uint8_t>& trailing_bytes = {}) {
        const auto doc = make_bson_doc(bson_body);
        const uint32_t msg_len = static_cast<uint32_t>(36U + doc.size() + trailing_bytes.size());
        std::vector<uint8_t> pkt(36U, 0x00U);
        put_le32(pkt, 0U, msg_len);
        put_le32(pkt, 4U, 99U);
        put_le32(pkt, 8U, response_to);
        put_le32(pkt, 12U, 1U); // OP_REPLY
        put_le32(pkt, 16U, response_flags);
        put_le32(pkt, 32U, number_returned);
        pkt.insert(pkt.end(), doc.begin(), doc.end());
        pkt.insert(pkt.end(), trailing_bytes.begin(), trailing_bytes.end());
        return pkt;
    };
    auto build_op_msg_ex = [&](uint32_t response_to,
                               uint32_t flag_bits,
                               const std::vector<uint8_t>& bson_body,
                               bool append_checksum = false) {
        const auto doc = make_bson_doc(bson_body);
        const size_t checksum_len = append_checksum ? 4U : 0U;
        const uint32_t msg_len = static_cast<uint32_t>(21U + doc.size() + checksum_len);
        std::vector<uint8_t> pkt(21U, 0x00U);
        put_le32(pkt, 0U, msg_len);
        put_le32(pkt, 4U, 100U);
        put_le32(pkt, 8U, response_to);
        put_le32(pkt, 12U, 2013U); // OP_MSG
        put_le32(pkt, 16U, flag_bits);
        pkt[20U] = 0x00U;
        pkt.insert(pkt.end(), doc.begin(), doc.end());
        if (append_checksum) {
            append_le32(pkt, 0x12345678U);
        }
        return pkt;
    };

    // Baseline checks that already pass before C7-2 fix.
    {
        std::vector<uint8_t> ok_body;
        append_bson_bool(ok_body, "isMaster", true);
        append_bson_i32(ok_body, "maxWireVersion", 21);
        append_bson_double(ok_body, "ok", 1.0);
        const auto reply_ok = build_op_reply_ex(1U, 0U, ok_body);
        check(port_parse_mongo_response(reply_ok.data(), reply_ok.size(), 1U) ==
                  "MongoDB (wire v21, handshake ok)",
              "C7-2 baseline MongoDB: valid OP_REPLY isMaster ok=1.0 passes");
        check(port_parse_mongo_response(reply_ok.data(), reply_ok.size() - 1U, 1U).empty(),
              "C7-2 baseline MongoDB: truncated OP_REPLY returns empty via wrapper");

        std::vector<uint8_t> auth_body;
        append_bson_utf8(auth_body, "errmsg", "Unauthorized");
        append_bson_i32(auth_body, "code", 13);
        append_bson_i32(auth_body, "ok", 0);
        const auto auth_msg = build_op_msg_ex(2U, 0U, auth_body);
        check(port_parse_mongo_response(auth_msg.data(), auth_msg.size(), 2U) ==
                  "MongoDB (auth required)",
              "C7-2 baseline MongoDB: OP_MSG code 13 Unauthorized returns auth required");
    }

    // RED checks reproducing C7 MongoDB defects against pre-C7-2 parser.
    {
        // ok: 0.0, code: 59
        std::vector<uint8_t> err59;
        append_bson_double(err59, "ok", 0.0);
        append_bson_utf8(err59, "errmsg", "no such command: 'isMaster'");
        append_bson_i32(err59, "code", 59);
        const auto pkt59 = build_op_reply_ex(1U, 0U, err59);
        const std::string res59 = port_parse_mongo_response(pkt59.data(), pkt59.size(), 1U);
        check(res59.rfind("MongoDB ERROR 59:", 0U) == 0U &&
                  res59.find("handshake ok") == std::string::npos &&
                  port_extract_version(res59, 27017).empty(),
              "C7-2 RED MongoDB: ok=0.0 code=59 returns MongoDB ERROR 59 without handshake ok");

        // ok: 0.0, code: 352 UnsupportedOpQueryCommand with version-like substring
        std::vector<uint8_t> err352;
        append_bson_double(err352, "ok", 0.0);
        append_bson_utf8(err352, "errmsg",
                         "OP_QUERY is no longer supported. The client driver may require an upgrade. server/7.0.1");
        append_bson_i32(err352, "code", 352);
        append_bson_utf8(err352, "codeName", "UnsupportedOpQueryCommand");
        const auto pkt352 = build_op_reply_ex(1U, 0U, err352);
        const std::string res352 = port_parse_mongo_response(pkt352.data(), pkt352.size(), 1U);
        check(res352.rfind("MongoDB ERROR 352:", 0U) == 0U &&
                  res352.find("handshake ok") == std::string::npos &&
                  port_extract_version(res352, 27017).empty(),
              "C7-2 RED MongoDB: ok=0.0 code=352 returns MongoDB ERROR 352 without version leak");

        // isMaster: false, maxWireVersion: 21, ok: 0.0, code: 10107
        std::vector<uint8_t> err10107;
        append_bson_bool(err10107, "isMaster", false);
        append_bson_i32(err10107, "maxWireVersion", 21);
        append_bson_double(err10107, "ok", 0.0);
        append_bson_utf8(err10107, "errmsg", "not primary");
        append_bson_i32(err10107, "code", 10107);
        const auto pkt10107 = build_op_reply_ex(1U, 0U, err10107);
        const std::string res10107 = port_parse_mongo_response(pkt10107.data(), pkt10107.size(), 1U);
        check(res10107.rfind("MongoDB ERROR 10107:", 0U) == 0U &&
                  res10107.find("handshake ok") == std::string::npos,
              "C7-2 RED MongoDB: ok=0.0 code=10107 returns MongoDB ERROR 10107 without handshake ok");

        // Contradictory { isMaster: true, ok: 1.0, errmsg: "failed", code: 59 }
        std::vector<uint8_t> contra;
        append_bson_bool(contra, "isMaster", true);
        append_bson_double(contra, "ok", 1.0);
        append_bson_utf8(contra, "errmsg", "failed");
        append_bson_i32(contra, "code", 59);
        const auto pkt_contra = build_op_reply_ex(1U, 0U, contra);
        const std::string res_contra = port_parse_mongo_response(pkt_contra.data(), pkt_contra.size(), 1U);
        check(res_contra.rfind("MongoDB ERROR 59:", 0U) == 0U &&
                  res_contra.find("handshake ok") == std::string::npos,
              "C7-2 RED MongoDB: contradictory ok=1.0 with errmsg/code=59 returns MongoDB ERROR 59");

        // OP_REPLY QueryFailure (0x02) + $err + code=2
        std::vector<uint8_t> qf2;
        append_bson_utf8(qf2, "$err", "query failure on admin.$cmd");
        append_bson_i32(qf2, "code", 2);
        const auto pkt_qf2 = build_op_reply_ex(1U, 0x02U, qf2);
        const std::string res_qf2 = port_parse_mongo_response(pkt_qf2.data(), pkt_qf2.size(), 1U);
        check(res_qf2.rfind("MongoDB ERROR 2:", 0U) == 0U &&
                  res_qf2.find("handshake ok") == std::string::npos,
              "C7-2 RED MongoDB: OP_REPLY QueryFailure $err code=2 returns MongoDB ERROR 2");

        // OP_REPLY QueryFailure (0x02) + $err auth + code=13
        std::vector<uint8_t> qf_auth;
        append_bson_utf8(qf_auth, "$err", "not authorized for query");
        append_bson_i32(qf_auth, "code", 13);
        const auto pkt_qf_auth = build_op_reply_ex(1U, 0x02U, qf_auth);
        check(port_parse_mongo_response(pkt_qf_auth.data(), pkt_qf_auth.size(), 1U) ==
                  "MongoDB (auth required)",
              "C7-2 RED MongoDB: OP_REPLY QueryFailure $err code=13 returns auth required");

        // OP_REPLY numberReturned=1 with extra trailing bytes inside msg_len
        std::vector<uint8_t> ok_body;
        append_bson_bool(ok_body, "isMaster", true);
        append_bson_double(ok_body, "ok", 1.0);
        const auto pkt_trail = build_op_reply_ex(1U, 0U, ok_body, 1U, {0xdeU, 0xadU, 0xbeU, 0xefU});
        check(port_parse_mongo_response(pkt_trail.data(), pkt_trail.size(), 1U).empty(),
              "C7-2 RED MongoDB: OP_REPLY numberReturned=1 with trailing bytes rejected");

        // OP_REPLY { isMaster: true, ok: 0.0 }
        std::vector<uint8_t> ok_zero;
        append_bson_bool(ok_zero, "isMaster", true);
        append_bson_double(ok_zero, "ok", 0.0);
        const auto pkt_ok0 = build_op_reply_ex(1U, 0U, ok_zero);
        const std::string res_ok0 = port_parse_mongo_response(pkt_ok0.data(), pkt_ok0.size(), 1U);
        check(res_ok0.rfind("MongoDB ERROR", 0U) == 0U &&
                  res_ok0.find("handshake ok") == std::string::npos,
              "C7-2 RED MongoDB: { isMaster: true, ok: 0.0 } returns MongoDB ERROR without handshake ok");

        // Invalid ok / missing ok / wrong-typed isMaster -> empty via wrapper.
        {
            std::vector<uint8_t> b;
            append_bson_bool(b, "isMaster", true);
            append_bson_utf8(b, "ok", "yes");
            const auto p = build_op_reply_ex(1U, 0U, b);
            check(port_parse_mongo_response(p.data(), p.size(), 1U).empty(),
                  "C7-2 RED MongoDB: string ok=\"yes\" rejected");
        }
        {
            std::vector<uint8_t> b;
            append_bson_bool(b, "isMaster", true);
            append_bson_double(b, "ok", 2.0);
            const auto p = build_op_reply_ex(1U, 0U, b);
            check(port_parse_mongo_response(p.data(), p.size(), 1U).empty(),
                  "C7-2 RED MongoDB: double ok=2.0 rejected");
        }
        {
            std::vector<uint8_t> b;
            append_bson_bool(b, "isMaster", true);
            append_bson_double(b, "ok", std::numeric_limits<double>::quiet_NaN());
            const auto p = build_op_reply_ex(1U, 0U, b);
            check(port_parse_mongo_response(p.data(), p.size(), 1U).empty(),
                  "C7-2 RED MongoDB: double ok=NaN rejected");
        }
        {
            std::vector<uint8_t> b;
            append_bson_bool(b, "isMaster", true);
            append_bson_double(b, "ok", std::numeric_limits<double>::infinity());
            const auto p = build_op_reply_ex(1U, 0U, b);
            check(port_parse_mongo_response(p.data(), p.size(), 1U).empty(),
                  "C7-2 RED MongoDB: double ok=+Inf rejected");
        }
        {
            std::vector<uint8_t> b;
            append_bson_bool(b, "isMaster", true);
            append_bson_double(b, "ok", 1.0);
            append_bson_double(b, "ok", 0.0);
            const auto p = build_op_reply_ex(1U, 0U, b);
            check(port_parse_mongo_response(p.data(), p.size(), 1U).empty(),
                  "C7-2 RED MongoDB: conflicting duplicate ok rejected");
        }
        {
            std::vector<uint8_t> b;
            append_bson_bool(b, "isMaster", true);
            append_bson_i32(b, "maxWireVersion", 21);
            const auto p = build_op_reply_ex(1U, 0U, b);
            check(port_parse_mongo_response(p.data(), p.size(), 1U).empty(),
                  "C7-2 RED MongoDB: missing ok rejected");
        }
        {
            std::vector<uint8_t> b;
            append_bson_utf8(b, "isMaster", "true");
            append_bson_double(b, "ok", 1.0);
            const auto p = build_op_reply_ex(1U, 0U, b);
            check(port_parse_mongo_response(p.data(), p.size(), 1U).empty(),
                  "C7-2 RED MongoDB: wrong-typed isMaster=\"true\" rejected");
        }
    }

    // Full 4-state checks for port_parse_mongo_response_status.
    {
        // Confirmed cases.
        std::vector<uint8_t> b_reply_ok;
        append_bson_bool(b_reply_ok, "isMaster", true);
        append_bson_i32(b_reply_ok, "maxWireVersion", 21);
        append_bson_double(b_reply_ok, "ok", 1.0);
        const auto s_reply_ok_pkt = build_op_reply_ex(1U, 0U, b_reply_ok);
        {
            const auto r = port_parse_mongo_response_status(s_reply_ok_pkt.data(), s_reply_ok_pkt.size(), 1U);
            check(r.status == PortProtoReplyStatus::Confirmed &&
                      r.banner == "MongoDB (wire v21, handshake ok)",
                  "C7-2 status MongoDB Confirmed: OP_REPLY ok=1.0 double + isMaster + maxWireVersion");
        }

        std::vector<uint8_t> b_msg_i32;
        append_bson_bool(b_msg_i32, "isWritablePrimary", true);
        append_bson_i32(b_msg_i32, "ok", 1);
        const auto s_msg_i32_pkt = build_op_msg_ex(2U, 0U, b_msg_i32);
        {
            const auto r = port_parse_mongo_response_status(s_msg_i32_pkt.data(), s_msg_i32_pkt.size(), 2U);
            check(r.status == PortProtoReplyStatus::Confirmed &&
                      r.banner == "MongoDB (handshake ok)",
                  "C7-2 status MongoDB Confirmed: OP_MSG ok=int32(1) + isWritablePrimary");
        }

        std::vector<uint8_t> b_msg_ver;
        append_bson_bool(b_msg_ver, "helloOk", true);
        append_bson_utf8(b_msg_ver, "version", "7.0.12");
        append_bson_i64(b_msg_ver, "ok", 1);
        const auto s_msg_ver_pkt = build_op_msg_ex(2U, 0U, b_msg_ver);
        {
            const auto r = port_parse_mongo_response_status(s_msg_ver_pkt.data(), s_msg_ver_pkt.size(), 2U);
            check(r.status == PortProtoReplyStatus::Confirmed &&
                      r.banner == "MongoDB/7.0.12 (handshake ok)",
                  "C7-2 status MongoDB Confirmed: OP_MSG ok=int64(1) + helloOk + version");
        }

        std::vector<uint8_t> b_bool_ok;
        append_bson_i32(b_bool_ok, "minWireVersion", 0);
        append_bson_bool(b_bool_ok, "ok", true);
        const auto s_bool_ok_pkt = build_op_reply_ex(1U, 0U, b_bool_ok);
        {
            const auto r = port_parse_mongo_response_status(s_bool_ok_pkt.data(), s_bool_ok_pkt.size(), 1U);
            check(r.status == PortProtoReplyStatus::Confirmed &&
                      r.banner == "MongoDB (handshake ok)",
                  "C7-2 status MongoDB Confirmed: OP_REPLY ok=bool(true) + minWireVersion=0");
        }

        std::vector<uint8_t> b_csum;
        append_bson_bool(b_csum, "isWritablePrimary", true);
        append_bson_i32(b_csum, "maxWireVersion", 17);
        append_bson_double(b_csum, "ok", 1.0);
        const auto s_csum_pkt = build_op_msg_ex(2U, 0x01U, b_csum, true);
        {
            const auto r = port_parse_mongo_response_status(s_csum_pkt.data(), s_csum_pkt.size(), 2U);
            check(r.status == PortProtoReplyStatus::Confirmed &&
                      r.banner == "MongoDB (wire v17, handshake ok)",
                  "C7-2 status MongoDB Confirmed: OP_MSG checksumPresent + 4B tail");
        }

        // Refused cases.
        for (int32_t auth_code : {int32_t{13}, int32_t{18}}) {
            std::vector<uint8_t> b;
            append_bson_double(b, "ok", 0.0);
            append_bson_i32(b, "code", auth_code);
            const auto p = build_op_msg_ex(2U, 0U, b);
            const auto r = port_parse_mongo_response_status(p.data(), p.size(), 2U);
            check(r.status == PortProtoReplyStatus::Refused &&
                      r.banner == "MongoDB (auth required)",
                  "C7-2 status MongoDB Refused: code=" + std::to_string(auth_code) + " -> auth required");
        }
        {
            std::vector<uint8_t> b;
            append_bson_double(b, "ok", 0.0);
            append_bson_utf8(b, "codeName", "Unauthorized");
            const auto p = build_op_msg_ex(2U, 0U, b);
            const auto r = port_parse_mongo_response_status(p.data(), p.size(), 2U);
            check(r.status == PortProtoReplyStatus::Refused &&
                      r.banner == "MongoDB (auth required)",
                  "C7-2 status MongoDB Refused: codeName=Unauthorized -> auth required");
        }
        {
            std::vector<uint8_t> b;
            append_bson_bool(b, "ok", false);
            append_bson_utf8(b, "errmsg", "command disabled");
            const auto p = build_op_msg_ex(2U, 0U, b);
            const auto r = port_parse_mongo_response_status(p.data(), p.size(), 2U);
            check(r.status == PortProtoReplyStatus::Refused &&
                      r.banner == "MongoDB ERROR: command disabled",
                  "C7-2 status MongoDB Refused: ok=bool(false) + errmsg");
        }
        {
            std::vector<uint8_t> b;
            append_bson_i64(b, "ok", 0);
            append_bson_i64(b, "code", 59);
            const auto p = build_op_reply_ex(1U, 0U, b);
            const auto r = port_parse_mongo_response_status(p.data(), p.size(), 1U);
            check(r.status == PortProtoReplyStatus::Refused &&
                      r.banner == "MongoDB ERROR 59",
                  "C7-2 status MongoDB Refused: ok=int64(0) + code=int64(59)");
        }
        {
            std::vector<uint8_t> b;
            append_bson_bool(b, "isMaster", true);
            append_bson_double(b, "ok", 1.0);
            append_bson_utf8(b, "errmsg", "failed");
            append_bson_i32(b, "code", 59);
            const auto p = build_op_reply_ex(1U, 0U, b);
            const auto r = port_parse_mongo_response_status(p.data(), p.size(), 1U);
            check(r.status == PortProtoReplyStatus::Refused &&
                      r.banner == "MongoDB ERROR 59: failed",
                  "C7-2 status MongoDB Refused: contradictory ok=1.0 + errmsg + code=59");
        }
        {
            std::vector<uint8_t> b;
            append_bson_utf8(b, "$err", "query failure on admin.$cmd");
            append_bson_i32(b, "code", 2);
            const auto p = build_op_reply_ex(1U, 0x02U, b);
            const auto r = port_parse_mongo_response_status(p.data(), p.size(), 1U);
            check(r.status == PortProtoReplyStatus::Refused &&
                      r.banner == "MongoDB ERROR 2: query failure on admin.$cmd",
                  "C7-2 status MongoDB Refused: OP_REPLY QueryFailure + $err");
        }
        {
            std::vector<uint8_t> b;
            append_bson_bool(b, "isMaster", false);
            const auto p = build_op_reply_ex(1U, 0x02U, b);
            const auto r = port_parse_mongo_response_status(p.data(), p.size(), 1U);
            check(r.status == PortProtoReplyStatus::Refused &&
                      r.banner == "MongoDB ERROR: query failure",
                  "C7-2 status MongoDB Refused: OP_REPLY QueryFailure with handshake field only");
        }

        // Partial cases.
        for (size_t n : {size_t{1}, size_t{2}, size_t{3}, size_t{4}, size_t{11}, size_t{12},
                         size_t{15}, size_t{16}, size_t{20}, size_t{35}, size_t{36},
                         s_reply_ok_pkt.size() - 1U}) {
            const auto r = port_parse_mongo_response_status(s_reply_ok_pkt.data(), n, 1U);
            check(r.status == PortProtoReplyStatus::Partial && r.banner.empty(),
                  "C7-2 status MongoDB Partial OP_REPLY len=" + std::to_string(n));
        }
        for (size_t n : {size_t{1}, size_t{2}, size_t{3}, size_t{4}, size_t{12}, size_t{16},
                         size_t{19}, size_t{20}, size_t{21}, s_msg_i32_pkt.size() - 1U}) {
            const auto r = port_parse_mongo_response_status(s_msg_i32_pkt.data(), n, 2U);
            check(r.status == PortProtoReplyStatus::Partial && r.banner.empty(),
                  "C7-2 status MongoDB Partial OP_MSG len=" + std::to_string(n));
        }

        // Invalid cases.
        check(port_parse_mongo_response_status(nullptr, 0U, 1U).status == PortProtoReplyStatus::Invalid,
              "C7-2 status MongoDB Invalid: nullptr/0");
        check(port_parse_mongo_response_status(s_reply_ok_pkt.data(), s_reply_ok_pkt.size(), 0U).status ==
                  PortProtoReplyStatus::Invalid,
              "C7-2 status MongoDB Invalid: expected_response_to=0");
        {
            const uint8_t short_len[] = {20U, 0U, 0U, 0U};
            const uint8_t huge_len[] = {0x01U, 0x20U, 0x00U, 0x00U};
            check(port_parse_mongo_response_status(short_len, sizeof(short_len), 1U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: msg_len < 21");
            check(port_parse_mongo_response_status(huge_len, sizeof(huge_len), 1U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: msg_len > 8192");
        }
        {
            auto bad = s_reply_ok_pkt;
            put_le32(bad, 8U, 77U);
            check(port_parse_mongo_response_status(bad.data(), bad.size(), 1U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: wrong responseTo");
            bad = s_reply_ok_pkt;
            put_le32(bad, 12U, 2004U);
            check(port_parse_mongo_response_status(bad.data(), bad.size(), 1U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: unknown opCode");
            bad = s_reply_ok_pkt;
            put_le32(bad, 0U, 40U);
            check(port_parse_mongo_response_status(bad.data(), 16U, 1U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: OP_REPLY msg_len < 41");
            bad = s_reply_ok_pkt;
            put_le32(bad, 32U, 0U);
            check(port_parse_mongo_response_status(bad.data(), bad.size(), 1U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: OP_REPLY numberReturned=0");
            bad = s_reply_ok_pkt;
            put_le32(bad, 32U, 17U);
            check(port_parse_mongo_response_status(bad.data(), bad.size(), 1U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: OP_REPLY numberReturned=17");
        }
        {
            auto bad = s_msg_i32_pkt;
            put_le32(bad, 0U, 25U);
            check(port_parse_mongo_response_status(bad.data(), 16U, 2U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: OP_MSG msg_len < 26");
            bad = s_msg_i32_pkt;
            put_le32(bad, 16U, 0x00000004U);
            check(port_parse_mongo_response_status(bad.data(), 20U, 2U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: OP_MSG invalid flagBits");
            bad = s_msg_i32_pkt;
            put_le32(bad, 0U, 29U);
            put_le32(bad, 16U, 0x01U);
            check(port_parse_mongo_response_status(bad.data(), 20U, 2U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: OP_MSG checksumPresent msg_len < 30");
            bad = s_msg_i32_pkt;
            bad[20U] = 0x01U;
            check(port_parse_mongo_response_status(bad.data(), 21U, 2U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: OP_MSG payloadType != 0x00");
        }
        {
            std::vector<uint8_t> b_only_ok0;
            append_bson_double(b_only_ok0, "ok", 0.0);
            const auto p_only_ok0 = build_op_reply_ex(1U, 0U, b_only_ok0);
            check(port_parse_mongo_response_status(p_only_ok0.data(), p_only_ok0.size(), 1U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: { ok: 0.0 } alone");

            std::vector<uint8_t> b_foo;
            append_bson_i32(b_foo, "foo", 1);
            const auto p_foo = build_op_reply_ex(1U, 0U, b_foo);
            check(port_parse_mongo_response_status(p_foo.data(), p_foo.size(), 1U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: { foo: 1 }");

            std::vector<uint8_t> b_bad_wire;
            append_bson_utf8(b_bad_wire, "maxWireVersion", "21");
            append_bson_double(b_bad_wire, "ok", 1.0);
            const auto p_bad_wire = build_op_reply_ex(1U, 0U, b_bad_wire);
            check(port_parse_mongo_response_status(p_bad_wire.data(), p_bad_wire.size(), 1U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: wrong-typed maxWireVersion=\"21\"");

            auto p_no_eoo = s_reply_ok_pkt;
            if (p_no_eoo.empty()) {
                check(false, "C7-2 status MongoDB Invalid: missing BSON EOO fixture must be nonempty");
            } else {
                p_no_eoo.back() = 0x7fU;
                check(port_parse_mongo_response_status(p_no_eoo.data(), p_no_eoo.size(), 1U).status ==
                          PortProtoReplyStatus::Invalid,
                      "C7-2 status MongoDB Invalid: missing BSON EOO");
            }

            const std::vector<uint8_t> oob_utf8 = {
                0x02U, 'i','s','M','a','s','t','e','r',0x00U, 0x50U,0x00U,0x00U,0x00U, 'x',0x00U
            };
            const auto p_oob = build_op_reply_ex(1U, 0U, oob_utf8);
            check(port_parse_mongo_response_status(p_oob.data(), p_oob.size(), 1U).status ==
                      PortProtoReplyStatus::Invalid,
                  "C7-2 status MongoDB Invalid: OOB UTF-8 length");
        }
    }
}

} // namespace

int main(int argc, char** argv) {
    const std::string_view mode = argc == 2 ? argv[1] : "";
    if (mode == "--unicode-display" || mode == "--unicode-display-only") {
        unicode_display_checks(mode == "--unicode-display" ? DisplayMode::Combined
                                                          : DisplayMode::TerminalOnly);
        std::cout << checks << " port display checks, " << failures << " failures\n";
        return failures == 0 ? 0 : 1;
    }
    if (mode == "--redirect-policy-only") {
        redirect_parser_unit_checks();
        redirect_scope_unit_checks();
        std::cout << checks << " redirect policy checks, " << failures << " failures\n";
        return failures == 0 ? 0 : 1;
    }
    if (mode == "--c7-parser-only") {
        c7_mysql_redis_parser_unit_checks();
        c7_mongodb_parser_unit_checks();
        std::cout << checks << " C7 parser checks, " << failures << " failures\n";
        return failures == 0 ? 0 : 1;
    }

    http_response_validation_checks();
    if (mode == "--http-parser-only") {
        std::cout << checks << " HTTP parser checks, " << failures << " failures\n";
        return failures == 0 ? 0 : 1;
    }

    std::signal(SIGPIPE, SIG_IGN);
    c7_mysql_redis_parser_unit_checks();
    c7_mongodb_parser_unit_checks();
    redirect_parser_unit_checks();
    redirect_scope_unit_checks();
    tls_http_redirect_server_checks();
    x509_parsing_hardening_checks();
    protocol_and_http_probe_checks();
    openssl_reliability_checks();
    version_mongo_redis_item14_checks();
    {
        g_result = ScanResult{};
        g_result.target = "::ffff:127.0.0.1";
        fake_ptr_reply = "PTR.Example.Test.";
        check(port_resolve_sni_host("127.0.0.1") == "ptr.example.test",
              "port_resolve_sni_host treats ::ffff:127.0.0.1 target as IPv6 literal and normalizes PTR");
        fake_ptr_reply = "localhost";
        check(port_resolve_sni_host("::1").empty(),
              "port_resolve_sni_host ignores generic loopback PTR localhost for IP-literal scans");
        fake_ptr_reply.clear();
        check(port_resolve_sni_host("::1").empty() && port_resolve_sni_host("127.0.0.1").empty(),
              "port_resolve_sni_host returns empty instead of IP literal when no DNS hostname exists");
        g_result.target = "localhost";
        check(port_resolve_sni_host("127.0.0.1") == "localhost",
              "port_resolve_sni_host preserves explicit localhost target");
        g_result.target = "Target.Example.Test.";
        check(port_resolve_sni_host("127.0.0.1", "", "") == "target.example.test",
              "port_resolve_sni_host strips trailing dot from explicit FQDN target");
        g_result = ScanResult{};
    }
    {
        // Item 23: UTF-8-safe 80-byte HTML title clipping, HTTP/TLS print sanitization,
        // IPv6 openssl s_client argv builder, and live IPv6 [::1] TLS summary formatting.
        std::string utf8_title;
        for (int k = 0; k < 39; ++k) utf8_title += "\xC3\xA9"; // 78 bytes
        utf8_title += "\xE2\x82\xAC";                         // 3 bytes -> 81 bytes total (> 80)
        HttpInfo tinfo{};
        port_parse_http_response("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>" +
                                     utf8_title + "</title>",
                                 tinfo);
        check(tinfo.title.size() == 81U && tinfo.title.substr(78U) == "...",
              "Item 23: extract_html_title clips multi-byte UTF-8 on codepoint boundary before ellipsis");

        HttpInfo hostile_http{};
        hostile_http.status_code = 302;
        hostile_http.redirect_location = "/next\x1b[31m\r\nForged";
        hostile_http.server = "Srv\x1b]0;pwn\x07\nLine2";
        hostile_http.title = "Title\xE2\x80\xA8Москва";
        hostile_http.interesting_paths = {"/.env\x1b[?25l\nfake"};
        TLSInfo hostile_tls{};
        hostile_tls.tls_version = "TLSv1.3\x1b[31m";
        hostile_tls.cipher = "CIPHER\r\nX";
        hostile_tls.cn = "cn\x1b]0;x\x07\nforged";
        hostile_tls.issuer = "CA\nforged";
        hostile_tls.expiry = "2030\x1b[31m";
        hostile_tls.sans = {"san1\x1b[31m\nforged"};
        std::ostringstream cap;
        auto* prev = std::cout.rdbuf(cap.rdbuf());
        print_port_http_enrichment(hostile_http);
        print_port_tls_enrichment(hostile_tls);
        std::cout.rdbuf(prev);
        const std::string printed = cap.str();
        check(printed.find('\x1b') == std::string::npos &&
                  printed.find("-> /next Forged | Server: Srv Line2 | Title: Title Москва\n") != std::string::npos &&
                  printed.find("/.env fake\n") != std::string::npos &&
                  printed.find("TLSv1.3 / CIPHER X\n") != std::string::npos &&
                  printed.find("CN=cn forged | Issuer: CA forged | exp: 2030\n") != std::string::npos &&
                  printed.find("san1 forged\n") != std::string::npos,
              "Item 23: print_port_http_enrichment and print_port_tls_enrichment sanitize all fields");

        const auto v6_no_sni = port_build_openssl_sclient_args("::1", 443, "::1");
        check(v6_no_sni == std::vector<std::string>{"openssl", "s_client", "-connect", "[::1]:443"},
              "Item 23: port_build_openssl_sclient_args brackets IPv6 and omits IP-literal SNI");
        const auto v4_no_sni = port_build_openssl_sclient_args("127.0.0.1", 443, "127.0.0.1");
        check(v4_no_sni == std::vector<std::string>{"openssl", "s_client", "-connect", "127.0.0.1:443"},
              "Item 23: port_build_openssl_sclient_args omits IPv4-literal SNI");
        const auto v6_dns_sni = port_build_openssl_sclient_args("::1", 443, "Example.Test.");
        check(v6_dns_sni == std::vector<std::string>{"openssl", "s_client", "-connect", "[::1]:443",
                                                     "-servername", "example.test"},
              "Item 23: port_build_openssl_sclient_args adds normalized DNS SNI when valid");

        LocalTlsServer v6_srv;
        if (v6_srv.start(true, "v6-intel.loopback.test")) {
            const TLSInfo live_v6 = port_inspect_tls("::1", v6_srv.port, 2000, "");
            const auto lines = port_format_tls_summary_lines(live_v6);
            bool has_proto = false, has_cn = false;
            for (const auto& l : lines) {
                if (l.rfind("protocol: ", 0U) == 0U) has_proto = true;
                if (l == "subject: CN=v6-intel.loopback.test") has_cn = true;
            }
            bool no_sni = false;
            {
                std::lock_guard<std::mutex> lk(v6_srv.mu);
                no_sni = (v6_srv.seen_snis == std::vector<std::string>{""});
            }
            check(has_proto && has_cn && no_sni,
                  "Item 23: live IPv6 [::1] TLS cert summary succeeds without IP-literal SNI");
        }
    }
    // Item 24: Unified HTTP/TLS candidate port tables include 8000 and deduplicate 8888.
    check(port_is_http_candidate(8000) && port_is_http_candidate(8888) &&
              port_is_tls_http_port(443) && port_is_tls_http_port(8443) &&
              !port_is_tls_http_port(8000) && !port_is_tls_candidate(8000),
          "Item 24: port_is_http_candidate / port_is_tls_candidate use shared canonical tables");
    c5_cancellation_partial_checks();
    std::cout << checks << " port enrich checks, " << failures << " failures\n";
    return failures == 0 ? 0 : 1;
}

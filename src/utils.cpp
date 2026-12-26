#include "../include/dark_nexus.hpp"
#include "../include/dns_engine.hpp"
#include "../include/port_probe.hpp"
#include "../include/security.hpp"
#include "../include/user_agents.hpp"
#include <cctype>
#include <string_view>

bool valid_target(const std::string& s) {
    return InputGuard::is_valid_host(s);
}

bool valid_port(int p) {
    return InputGuard::is_valid_port(p);
}

static void utils_enable_v6_dualstack_client(int fd) {
    int v6only = 0;
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
}

// RFC 9110 7.2: the Host authority carries the port unless it is the scheme
// default. These generic probes speak plain HTTP, so only port 80 is implied.
static std::string utils_http_host_header(const std::string& ip, int port) {
    std::string formatted = InputGuard::format_http_host(ip);
    if (formatted.empty()) formatted = "localhost";
    if (port > 0 && port <= 65535 && port != 80) formatted += ":" + std::to_string(port);
    return formatted;
}

static std::string resolve_for_scan_impl(const std::string& host,
                                         ScanAddrFamily family,
                                         bool report_multiple) {
    if (InputGuard::is_valid_ipv4(host)) {
        return family == ScanAddrFamily::IPv6 ? "" : host;
    }
    if (InputGuard::is_valid_ipv6(host)) {
        return family == ScanAddrFamily::IPv4 ? "" : host;
    }

    if (host.empty() || host.find('\0') != std::string::npos ||
        host.find(':') != std::string::npos) {
        return "";
    }

    std::string query_host = host;
    if (!query_host.empty() && query_host.back() == '.') query_host.pop_back();
    if (query_host.empty() || query_host.back() == '.' ||
        InputGuard::is_valid_ipv4(query_host) || InputGuard::is_valid_ipv6(query_host) ||
        !InputGuard::is_valid_host(query_host)) {
        return "";
    }

    // A cancelled run (SIGINT/SIGTERM or the calling thread's ScopedCancelToken) sends no
    // new DNS query and starts no system NSS lookup; IP literals above still pass through.
    if (port_is_cancelled()) return "";

    auto select_ip = [&](const std::vector<std::string>& candidates, bool want_v6) -> std::string {
        std::vector<std::string> valid;
        std::unordered_set<std::string> seen;
        valid.reserve(candidates.size());
        for (const auto& ip : candidates) {
            const bool ok = want_v6 ? InputGuard::is_valid_ipv6(ip) : InputGuard::is_valid_ipv4(ip);
            if (ok && seen.insert(ip).second) valid.push_back(ip);
        }
        if (valid.empty()) return "";

        const std::string chosen = valid.front();
        if (report_multiple && valid.size() > 1U) {
            std::string ignored;
            const size_t limit = std::min<size_t>(valid.size(), 6U);
            for (size_t i = 1; i < limit; ++i) {
                if (i > 1U) ignored += ", ";
                ignored += valid[i];
            }
            if (valid.size() > 6U) ignored += ", ...";

            const std::string clean_host = sanitize(query_host);
            const std::string msg = "target " + clean_host + " resolved to " +
                                    std::to_string(valid.size()) + " addresses; using " +
                                    chosen + " (ignored: " + ignored + ")";
            {
                std::lock_guard<std::mutex> lk(g_print_mtx);
                std::cout << BLOOD_RED << "  [*] " << WHITE << clean_host
                          << BLOOD_RED << " resolved to " << WHITE << valid.size()
                          << BLOOD_RED << " addresses; using " << WHITE << chosen
                          << BLOOD_RED << " (ignored: " << WHITE << ignored
                          << BLOOD_RED << ")\n" << RESET;
            }
            {
                std::lock_guard<std::mutex> lk(g_result_mtx);
                if (std::find(g_result.warnings.begin(), g_result.warnings.end(), msg) ==
                    g_result.warnings.end()) {
                    g_result.warnings.push_back(msg);
                }
            }
            LOG_INFO("dns", msg);
        }
        return chosen;
    };

    if (family == ScanAddrFamily::IPv4 || family == ScanAddrFamily::Auto) {
        const std::string chosen = select_ip(DnsEngine::get().resolve(query_host), false);
        if (!chosen.empty()) return chosen;
        if (family == ScanAddrFamily::IPv4) return "";
    }

    // Cancellation during the A lookup must not start the AAAA/NSS fallback chain.
    if (port_is_cancelled()) return "";

    if (family == ScanAddrFamily::IPv6 || family == ScanAddrFamily::Auto) {
        const std::string chosen = select_ip(DnsEngine::get().resolve_aaaa(query_host), true);
        if (!chosen.empty()) return chosen;
    }

    return "";
}

std::string resolve(const std::string& host) {
    return resolve_for_scan_impl(host, ScanAddrFamily::Auto, false);
}

std::string resolve_for_scan(const std::string& host, ScanAddrFamily family) {
    return resolve_for_scan_impl(host, family, true);
}

// 0: connected; an errno value: refused, unreachable or a local failure; -1: no answer in time.
static int tcp_connect_error(const std::string& ip, int port, int ms) {
    if (port_is_cancelled()) return -1;
    int af = InputGuard::is_valid_ipv6(ip) ? AF_INET6 : AF_INET;
    FdGuard fd(socket(af, SOCK_STREAM, 0));
    if (fd.get() < 0) return errno;
    if (af == AF_INET6) utils_enable_v6_dualstack_client(fd.get());

    sockaddr_storage ss{};
    socklen_t slen = 0;
    if (af == AF_INET6) {
        auto* sa = reinterpret_cast<sockaddr_in6*>(&ss);
        sa->sin6_family = AF_INET6;
        sa->sin6_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET6, ip.c_str(), &sa->sin6_addr) != 1) return EINVAL;
        slen = sizeof(sockaddr_in6);
    } else {
        auto* sa = reinterpret_cast<sockaddr_in*>(&ss);
        sa->sin_family = AF_INET;
        sa->sin_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET, ip.c_str(), &sa->sin_addr) != 1) return EINVAL;
        slen = sizeof(sockaddr_in);
    }
    const int flags = fcntl(fd.get(), F_GETFL, 0);
    if (flags < 0 || fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK) < 0) return errno;
    if (connect(fd.get(), reinterpret_cast<sockaddr*>(&ss), slen) != 0) {
        if (errno != EINPROGRESS && errno != EINTR) return errno;
        // A refused connection is Ready with POLLERR; SO_ERROR below names the reason.
        short revents = 0;
        if (port_poll_for(fd.get(), POLLOUT, ms, &revents) != PortWaitStatus::Ready ||
            (revents & POLLNVAL) != 0 || (revents & (POLLOUT | POLLERR)) == 0) {
            return -1;
        }
    }
    int error = -1;
    socklen_t error_size = sizeof(error);
    if (getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &error, &error_size) != 0 || error_size != sizeof(error))
        return -1;
    return error;
}

bool tcp_probe(const std::string& ip, int port, int ms) {
    return tcp_connect_error(ip, port, ms) == 0;
}

bool tcp_host_answers(const std::string& ip, int port, int ms) {
    const int error = tcp_connect_error(ip, port, ms);
    return error == 0 || error == ECONNREFUSED;
}

static FdGuard tcp_socket_for(const std::string& ip) {
    const int af = InputGuard::is_valid_ipv6(ip) ? AF_INET6 : AF_INET;
    FdGuard fd(socket(af, SOCK_STREAM, 0));
    if (fd.get() >= 0 && af == AF_INET6) utils_enable_v6_dualstack_client(fd.get());
    return fd;
}

static bool tcp_connect_endpoint(int fd, const std::string& ip, int port) {
    if (fd < 0 || port < 1 || port > 65535) return false;
    sockaddr_storage ss{};
    socklen_t slen = 0;
    if (InputGuard::is_valid_ipv6(ip)) {
        auto* sa = reinterpret_cast<sockaddr_in6*>(&ss);
        sa->sin6_family = AF_INET6;
        sa->sin6_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET6, ip.c_str(), &sa->sin6_addr) != 1) return false;
        slen = sizeof(sockaddr_in6);
    } else {
        auto* sa = reinterpret_cast<sockaddr_in*>(&ss);
        sa->sin_family = AF_INET;
        sa->sin_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET, ip.c_str(), &sa->sin_addr) != 1) return false;
        slen = sizeof(sockaddr_in);
    }
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return false;
    const int rc = connect(fd, reinterpret_cast<sockaddr*>(&ss), slen);
    return rc == 0 || errno == EINPROGRESS || errno == EINTR;
}

std::pair<bool,int> tcp_probe_ms(const std::string& ip, int port, int ms) {
    auto t0 = std::chrono::high_resolution_clock::now();
    bool ok  = tcp_probe(ip, port, ms);
    int  el  = (int)std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::high_resolution_clock::now() - t0).count();
    return {ok, el};
}

std::string ptr_lookup(const std::string& ip) {
    return DnsEngine::get().resolve_ptr(ip);
}

[[maybe_unused]] static uint16_t icmp_cksum(const void* data, int len) {
    const uint16_t* buf = reinterpret_cast<const uint16_t*>(data);
    uint32_t sum = 0;
    while (len > 1) { sum += *buf++; len -= 2; }
    if (len == 1) { sum += *reinterpret_cast<const uint8_t*>(buf); }
    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    return (uint16_t)~sum;
}

std::string svc(int port) {
    static const std::map<int,std::string> db = {
        {21,"FTP"},{22,"SSH"},{23,"Telnet"},{25,"SMTP"},{53,"DNS"},
        {80,"HTTP"},{110,"POP3"},{111,"RPC"},{135,"MSRPC"},{139,"NetBIOS"},
        {143,"IMAP"},{179,"BGP"},{389,"LDAP"},{443,"HTTPS"},{445,"SMB"},
        {465,"SMTPS"},{512,"rexec"},{513,"rlogin"},{514,"rsh"},
        {548,"AFP"},{587,"Submission"},{636,"LDAPS"},{993,"IMAPS"},
        {995,"POP3S"},{1080,"SOCKS"},{1433,"MSSQL"},{1521,"Oracle"},
        {2049,"NFS"},{2375,"Docker"},{2376,"Docker-TLS"},
        {3000,"Grafana"},{3306,"MySQL"},{3389,"RDP"},{4444,"Metasploit"},
        {5432,"Postgres"},{5900,"VNC"},{5985,"WinRM"},{5986,"WinRM-S"},
        {6379,"Redis"},{6443,"K8s"},{7001,"WebLogic"},{8080,"HTTP-Alt"},
        {8443,"HTTPS-Alt"},{8888,"Jupyter"},{9000,"SonarQube"},
        {9090,"Prometheus"},{9200,"Elastic"},{9300,"ES-Cluster"},
        {10000,"Webmin"},{11211,"Memcached"},{27017,"MongoDB"},{50070,"Hadoop"},
    };
    auto it = db.find(port);
    return it != db.end() ? it->second : "unknown";
}

std::string risk_label(int port) {
    static const std::vector<int> hi = {21,23,512,513,514,3389,5900,445,2375,111,4444,7001,50070};
    static const std::vector<int> md = {22,3306,5432,27017,6379,1433,9200,1521,8888,10000};
    if (std::find(hi.begin(), hi.end(), port) != hi.end()) { return "HIGH"; }
    if (std::find(md.begin(), md.end(), port) != md.end()) { return "MED"; }
    return "LOW";
}

static bool utils_wait_connected_until(int fd,
                                       std::chrono::steady_clock::time_point deadline) {
    short revents = 0;
    if (port_poll_until(fd, POLLOUT, deadline, &revents) != PortWaitStatus::Ready ||
        (revents & (POLLERR | POLLNVAL)) != 0 ||
        (revents & POLLOUT) == 0) {
        return false;
    }
    int sockerr = -1;
    socklen_t errlen = sizeof(sockerr);
    return getsockopt(fd, SOL_SOCKET, SO_ERROR, &sockerr, &errlen) == 0 &&
           errlen == sizeof(sockerr) && sockerr == 0;
}

static bool utils_send_all_until(int fd,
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

std::string banner(const std::string& ip, int port, int ms) {
    if (port_is_cancelled()) return "";
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, ms));
    FdGuard fd = tcp_socket_for(ip);
    if (fd.get() < 0) return "";

    if (!tcp_connect_endpoint(fd.get(), ip, port)) return "";
    if (!utils_wait_connected_until(fd.get(), deadline)) return "";

    if (port == 80 || port == 8080 || port == 8888) {
        const std::string req = "HEAD / HTTP/1.0\r\nHost: " + utils_http_host_header(ip, port) + "\r\n\r\n";
        if (!utils_send_all_until(fd.get(), req.data(), req.size(), deadline)) return "";
    }

    std::vector<char> buf(512U, 0);
    std::string result;
    bool complete_read = false;
    while (result.size() < 511U && !port_is_cancelled()) {
        short rrevents = 0;
        const PortWaitStatus status = port_poll_until(fd.get(), POLLIN, deadline, &rrevents);
        if (status != PortWaitStatus::Ready || (rrevents & POLLNVAL) != 0) break;
        if ((rrevents & (POLLIN | POLLHUP | POLLERR)) == 0) continue;

        bool done = false;
        while (result.size() < 511U && !port_is_cancelled()) {
            const size_t want = std::min<size_t>(buf.size() - 1U, 511U - result.size());
            ssize_t n = 0;
            do {
                n = recv(fd.get(), buf.data(), want, 0);
            } while (n < 0 && errno == EINTR);
            if (n > 0) {
                result.append(buf.data(), static_cast<size_t>(n));
                if (result.find('\n') != std::string::npos) {
                    complete_read = true;
                    done = true;
                    break;
                }
                continue;
            }
            if (n == 0) {
                complete_read = true;
                done = true;
                break;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if ((rrevents & POLLHUP) != 0 && (rrevents & POLLERR) == 0) {
                    complete_read = true;
                }
                if ((rrevents & (POLLHUP | POLLERR)) != 0) done = true;
                break;
            }
            done = true;
            break;
        }
        if (done) break;
    }
    if (port_is_cancelled() && !complete_read) return "";
    if (result.empty()) return "";
    result.erase(std::remove(result.begin(), result.end(), '\r'), result.end());
    const auto nl = result.find('\n');
    if (nl != std::string::npos) result = result.substr(0U, nl);
    std::string clean = InputGuard::sanitize_output(result, 74U);
    if (clean.size() > 70U) {
        clean = clean.substr(0U, InputGuard::utf8_prefix_len(clean, 70U)) + "...";
    }
    return clean;
}

static bool utils_is_ascii_alnum(unsigned char ch) {
    return (ch >= '0' && ch <= '9') ||
           (ch >= 'A' && ch <= 'Z') ||
           (ch >= 'a' && ch <= 'z');
}

static std::string utils_parse_mysql_handshake_v10(const std::string& raw) {
    if (raw.size() < 6U) return {};
    const auto* data = reinterpret_cast<const uint8_t*>(raw.data());
    const uint32_t payload_len = static_cast<uint32_t>(data[0]) |
                                 (static_cast<uint32_t>(data[1]) << 8U) |
                                 (static_cast<uint32_t>(data[2]) << 16U);
    if (payload_len < 2U || payload_len > 4096U || data[3] != 0x00U || data[4] != 0x0aU) return {};

    const size_t pkt_end = 4U + static_cast<size_t>(payload_len);
    if (raw.size() < pkt_end) return {};

    size_t ver_end = 5U;
    while (ver_end < pkt_end && data[ver_end] != 0x00U) ++ver_end;
    if (ver_end >= pkt_end || ver_end == 5U || (ver_end - 5U) > 128U) return {};
    if (!utils_is_ascii_alnum(data[5])) return {};

    std::string version;
    version.reserve(ver_end - 5U);
    for (size_t i = 5U; i < ver_end; ++i) {
        if (data[i] < 0x20U || data[i] >= 0x7fU) return {};
        version.push_back(static_cast<char>(data[i]));
    }

    size_t pos = ver_end + 1U;
    // Mandatory 15-byte block: conn_id[4] + auth_part1[8] + filler[1] + cap_lo[2].
    if ((pkt_end - pos) < 15U) return {};
    if (data[pos + 12U] != 0x00U) return {};
    const uint16_t cap_lo = static_cast<uint16_t>(
        static_cast<uint16_t>(data[pos + 13U]) |
        static_cast<uint16_t>(static_cast<uint16_t>(data[pos + 14U]) << 8U));
    pos += 15U;

    std::string auth_plugin;
    const size_t rem = pkt_end - pos;
    if (rem == 0U || rem == 3U) {
        // Minimal valid HandshakeV10 (optionally with charset + status).
    } else if (rem < 16U) {
        return {};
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
            if ((pkt_end - pos) < salt2_len) return {};
            pos += salt2_len;
        }
        if ((cap_hi & 0x0008U) != 0U) {
            if (pos >= pkt_end) return {};
            size_t pend = pos;
            while (pend < pkt_end && data[pend] != 0x00U) {
                if ((pend - pos) >= 64U) return {};
                ++pend;
            }
            if (pend == pos) return {};
            for (size_t i = pos; i < pend; ++i) {
                const unsigned char ch = data[i];
                if (!(utils_is_ascii_alnum(ch) || ch == '_' || ch == '-' || ch == '.')) {
                    return {};
                }
            }
            auth_plugin.assign(reinterpret_cast<const char*>(data + pos), pend - pos);
        }
    }

    std::string low_ver = version;
    std::transform(low_ver.begin(), low_ver.end(), low_ver.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    std::string out = (low_ver.find("mariadb") != std::string::npos ? "MariaDB/" : "MySQL/") + version;
    if (!auth_plugin.empty()) out += " (" + auth_plugin + ")";
    return InputGuard::sanitize_output(out, 160U);
}

static std::string utils_parse_redis_smart_banner(std::string_view raw) {
    const size_t lf = raw.find('\n');
    if (lf == std::string_view::npos || lf == 0U || raw[lf - 1U] != '\r') return {};
    const std::string_view line = raw.substr(0U, lf - 1U);
    if (line.empty()) return {};

    if (line[0] == '$') {
        if (line.size() < 2U || line.size() > 8U) return {};
        if (line.size() > 2U && line[1] == '0') return {};
        for (size_t i = 1U; i < line.size(); ++i) {
            const unsigned char uc = static_cast<unsigned char>(line[i]);
            if (uc < '0' || uc > '9') return {};
        }
        return std::string(line);
    }

    if (line[0] == '-') {
        if (lf + 1U != raw.size()) return {};
        size_t i = 1U;
        size_t code_len = 0U;
        while (i < line.size()) {
            const unsigned char uc = static_cast<unsigned char>(line[i]);
            if (uc >= 'A' && uc <= 'Z') {
                ++code_len;
                ++i;
                if (code_len > 16U) return {};
                continue;
            }
            break;
        }
        if (code_len < 2U) return {};
        if (i < line.size()) {
            if (line[i] != ' ') return {};
            for (size_t j = i + 1U; j < line.size(); ++j) {
                const unsigned char uc = static_cast<unsigned char>(line[j]);
                if (uc < 0x20U || uc >= 0x7fU) return {};
            }
        }
        return InputGuard::sanitize_output(std::string(line), 120U);
    }

    return {};
}

std::string smart_banner(const std::string& ip, int port, int ms, bool skip_http_on_tls) {
    if (port_is_cancelled()) return "";
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, ms));
    FdGuard fd = tcp_socket_for(ip);
    if (fd.get() < 0) { return ""; }

    if (!tcp_connect_endpoint(fd.get(), ip, port)) return "";

    short revents = 0;
    if (port_poll_until(fd.get(), POLLOUT, deadline, &revents) != PortWaitStatus::Ready ||
        (revents & (POLLERR | POLLNVAL)) != 0 ||
        (revents & POLLOUT) == 0) {
        return "";
    }

    int sockerr = -1;
    socklen_t errlen = sizeof(sockerr);
    if (getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &sockerr, &errlen) != 0 ||
        errlen != sizeof(sockerr) || sockerr != 0) {
        return "";
    }

    const bool is_http_like =
        (port == 80 || port == 8080 || port == 8888 || port == 8000 || port == 3000 || port == 9090);

    std::string probe;
    switch (port) {
        case 80: case 8080: case 8888: case 8000: case 3000: case 9090:
            probe = "GET / HTTP/1.1\r\nHost: " + utils_http_host_header(ip, port) +
            "\r\nUser-Agent: " + random_ua() + "\r\nAccept: */*\r\nConnection: close\r\n\r\n";
            break;
        case 6379:
            probe = "INFO\r\n";
            break;
        case 11211:
            probe = "version\r\n";
            break;
        default:
            break;
    }

    if (!skip_http_on_tls && !probe.empty()) {
        if (!utils_send_all_until(fd.get(), probe.data(), probe.size(), deadline)) return "";
    }

    std::string result;
    std::vector<char> buf(2048, 0);
    bool complete_read = false;

    while (result.size() < 4100U && !port_is_cancelled()) {
        short rrevents = 0;
        const PortWaitStatus status = port_poll_until(fd.get(), POLLIN, deadline, &rrevents);
        if (status != PortWaitStatus::Ready || (rrevents & POLLNVAL) != 0) break;
        if ((rrevents & (POLLIN | POLLHUP | POLLERR)) == 0) continue;

        bool done = false;
        while (result.size() < 4100U && !port_is_cancelled()) {
            const size_t want = std::min<size_t>(buf.size() - 1U, 4100U - result.size());
            ssize_t n = 0;
            do {
                n = recv(fd.get(), buf.data(), want, 0);
            } while (n < 0 && errno == EINTR);
            if (n > 0) {
                result.append(buf.data(), static_cast<size_t>(n));
                if (is_http_like) {
                    if (result.find("\r\n\r\n") != std::string::npos ||
                        result.find("\n\n") != std::string::npos) {
                        complete_read = true;
                        done = true;
                        break;
                    }
                } else if (port == 3306) {
                    if (result.size() >= 4U) {
                        const uint32_t plen = static_cast<uint32_t>(static_cast<unsigned char>(result[0])) |
                                              (static_cast<uint32_t>(static_cast<unsigned char>(result[1])) << 8U) |
                                              (static_cast<uint32_t>(static_cast<unsigned char>(result[2])) << 16U);
                        const unsigned char seq = static_cast<unsigned char>(result[3]);
                        if (seq != 0x00U || plen < 2U || plen > 4096U ||
                            (result.size() >= 5U &&
                             static_cast<unsigned char>(result[4]) != 0x0aU &&
                             static_cast<unsigned char>(result[4]) != 0xffU)) {
                            done = true;
                            break;
                        }
                        if (result.size() >= 4U + static_cast<size_t>(plen)) {
                            complete_read = true;
                            done = true;
                            break;
                        }
                    }
                } else if (result.size() >= 5U &&
                           static_cast<unsigned char>(result[3]) == 0x00U &&
                           (static_cast<unsigned char>(result[4]) == 0x0aU ||
                            static_cast<unsigned char>(result[4]) == 0xffU)) {
                    const uint32_t plen = static_cast<uint32_t>(static_cast<unsigned char>(result[0])) |
                                          (static_cast<uint32_t>(static_cast<unsigned char>(result[1])) << 8U) |
                                          (static_cast<uint32_t>(static_cast<unsigned char>(result[2])) << 16U);
                    if (plen < 2U || plen > 4096U || result.size() >= 4U + static_cast<size_t>(plen)) {
                        if (plen >= 2U && plen <= 4096U && result.size() >= 4U + static_cast<size_t>(plen)) {
                            complete_read = true;
                        }
                        done = true;
                        break;
                    }
                } else if (result.find('\n') != std::string::npos) {
                    complete_read = true;
                    done = true;
                    break;
                }
                continue;
            }
            if (n == 0) {
                complete_read = true;
                done = true;
                break;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if ((rrevents & POLLHUP) != 0 && (rrevents & POLLERR) == 0) {
                    complete_read = true;
                }
                if ((rrevents & (POLLHUP | POLLERR)) != 0) done = true;
                break;
            }
            done = true;
            break;
        }
        if (done) break;
    }
    if (port_is_cancelled() && !complete_read) return "";

    if (port == 6379) {
        return utils_parse_redis_smart_banner(result);
    }
    if (port == 3306) {
        return utils_parse_mysql_handshake_v10(result);
    }
    if (!is_http_like && result.size() >= 5U &&
        static_cast<unsigned char>(result[3]) == 0x00U &&
        (static_cast<unsigned char>(result[4]) == 0x0aU ||
         static_cast<unsigned char>(result[4]) == 0xffU)) {
        return utils_parse_mysql_handshake_v10(result);
    }

    result.erase(std::remove(result.begin(), result.end(), '\r'), result.end());
    if (is_http_like) {
        auto end = result.find("\n\n");
        if (end != std::string::npos) { result = result.substr(0, end); }
    }
    auto nl = result.find('\n');
    std::string first = (nl != std::string::npos) ? result.substr(0, nl) : result;

    if ((port == 25 || port == 587) && !skip_http_on_tls &&
        first.compare(0U, 3U, "220") == 0 && first.size() < 5U &&
        !port_is_cancelled() && std::chrono::steady_clock::now() < deadline) {
        static const char kEhlo[] = "EHLO probe.local\r\n";
        if (utils_send_all_until(fd.get(), kEhlo, sizeof(kEhlo) - 1U, deadline)) {
            std::string ehlo_res;
            while (ehlo_res.size() < 512U && !port_is_cancelled()) {
                short erevents = 0;
                if (port_poll_until(fd.get(), POLLIN, deadline, &erevents) != PortWaitStatus::Ready ||
                    (erevents & POLLNVAL) != 0) {
                    break;
                }
                ssize_t n = 0;
                do {
                    n = recv(fd.get(), buf.data(), std::min<size_t>(buf.size() - 1U, 512U - ehlo_res.size()), 0);
                } while (n < 0 && errno == EINTR);
                if (n > 0) {
                    ehlo_res.append(buf.data(), static_cast<size_t>(n));
                    if (ehlo_res.find('\n') != std::string::npos) break;
                } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
                    break;
                }
            }
            ehlo_res.erase(std::remove(ehlo_res.begin(), ehlo_res.end(), '\r'), ehlo_res.end());
            const auto enl = ehlo_res.find('\n');
            const std::string efirst = (enl != std::string::npos) ? ehlo_res.substr(0, enl) : ehlo_res;
            if (efirst.size() >= 5U && (enl != std::string::npos || !port_is_cancelled())) {
                first = efirst;
            }
        }
    }

    if (first.size() > 80U) { first = first.substr(0U, 80U) + "..."; }

    return sanitize(first);
}

bool udp_probe(const std::string& ip, int port, int ms) {
    if (port_is_cancelled() || port < 1 || port > 65535) return false;
    sockaddr_storage ss{};
    socklen_t slen = 0;
    if (auto* v6 = reinterpret_cast<sockaddr_in6*>(&ss);
        inet_pton(AF_INET6, ip.c_str(), &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(static_cast<uint16_t>(port));
        slen = sizeof(sockaddr_in6);
    } else {
        std::memset(&ss, 0, sizeof(ss));
        auto* v4 = reinterpret_cast<sockaddr_in*>(&ss);
        if (inet_pton(AF_INET, ip.c_str(), &v4->sin_addr) != 1) return false;
        v4->sin_family = AF_INET;
        v4->sin_port = htons(static_cast<uint16_t>(port));
        slen = sizeof(sockaddr_in);
    }

    FdGuard fd(socket(ss.ss_family, SOCK_DGRAM, 0));
    if (fd.get() < 0) return false;
    if (ss.ss_family == AF_INET6) utils_enable_v6_dualstack_client(fd.get());
    const int flags = fcntl(fd.get(), F_GETFL, 0);
    if (flags < 0 || fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK) < 0) return false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, ms));
    if (connect(fd.get(), reinterpret_cast<sockaddr*>(&ss), slen) != 0) return false;

    static const char payload[] = {0, 0, 0, 0};
    if (port_udp_send_until(fd.get(), payload, sizeof(payload), deadline) !=
        PortWaitStatus::Ready) {
        return false;
    }

    for (;;) {
        short revents = 0;
        if (port_poll_until(fd.get(), POLLIN, deadline, &revents) != PortWaitStatus::Ready) {
            return false;
        }
        if ((revents & POLLNVAL) != 0) return false;
        if ((revents & POLLHUP) != 0 && (revents & (POLLIN | POLLERR)) == 0) return false;
        char buf[128];
        ssize_t n = -1;
        int recv_err = 0;
        for (;;) {
            n = recv(fd.get(), buf, sizeof(buf), MSG_DONTWAIT);
            if (n >= 0) break;
            recv_err = errno;
            if (recv_err != EINTR || port_is_cancelled() ||
                std::chrono::steady_clock::now() >= deadline) {
                break;
            }
        }
        if (n >= 0) return true;
        if (port_is_cancelled()) return false;
        if (recv_err == EAGAIN || recv_err == EWOULDBLOCK) {
            if ((revents & POLLERR) != 0) {
                int sockerr = 0;
                socklen_t errlen = sizeof(sockerr);
                (void)getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &sockerr, &errlen);
                return false;
            }
            if ((revents & POLLHUP) != 0) return false;
            continue;
        }
        return false;
    }
}


std::string smb_os_probe(const std::string& ip, int ms) {
    if (port_is_cancelled()) return "";
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, ms));
    FdGuard fd = tcp_socket_for(ip);
    if (fd.get() < 0) return "";
    if (!tcp_connect_endpoint(fd.get(), ip, 445)) return "";
    if (!utils_wait_connected_until(fd.get(), deadline)) return "";

    const uint8_t smb_nego[] = {
        0x00, 0x00, 0x00, 0x54, 0xff, 0x53, 0x4d, 0x42,
        0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x31, 0x00, 0x00, 0x02, 0x4c, 0x41, 0x4e,
        0x4d, 0x41, 0x4e, 0x31, 0x2e, 0x30, 0x00, 0x02,
        0x4c, 0x4d, 0x31, 0x2e, 0x32, 0x58, 0x30, 0x30,
        0x32, 0x00, 0x02, 0x4e, 0x54, 0x20, 0x4c, 0x41,
        0x4e, 0x4d, 0x41, 0x4e, 0x20, 0x31, 0x2e, 0x30,
        0x00, 0x02, 0x4e, 0x54, 0x20, 0x4c, 0x4d, 0x20,
        0x30, 0x2e, 0x31, 0x32, 0x00
    };

    if (!utils_send_all_until(fd.get(), smb_nego, sizeof(smb_nego), deadline)) return "";

    std::string raw;
    std::vector<char> buf(4096U, 0);
    while (raw.size() < 4096U && !port_is_cancelled()) {
        short rrevents = 0;
        const PortWaitStatus status = port_poll_until(fd.get(), POLLIN, deadline, &rrevents);
        if (status != PortWaitStatus::Ready || (rrevents & POLLNVAL) != 0) break;
        if ((rrevents & (POLLIN | POLLHUP | POLLERR)) == 0) continue;

        bool done = false;
        while (raw.size() < 4096U && !port_is_cancelled()) {
            const size_t want = std::min<size_t>(buf.size(), 4096U - raw.size());
            ssize_t n = 0;
            do {
                n = recv(fd.get(), buf.data(), want, 0);
            } while (n < 0 && errno == EINTR);
            if (n > 0) {
                raw.append(buf.data(), static_cast<size_t>(n));
                if (raw.size() >= 4U && static_cast<unsigned char>(raw[0]) == 0x00U) {
                    const size_t nb_len =
                        (static_cast<size_t>(static_cast<unsigned char>(raw[1])) << 16U) |
                        (static_cast<size_t>(static_cast<unsigned char>(raw[2])) << 8U) |
                        static_cast<size_t>(static_cast<unsigned char>(raw[3]));
                    if (nb_len > 4092U || raw.size() >= 4U + nb_len) {
                        done = true;
                        break;
                    }
                }
                continue;
            }
            if (n == 0) {
                done = true;
                break;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if ((rrevents & (POLLHUP | POLLERR)) != 0) done = true;
                break;
            }
            done = true;
            break;
        }
        if (done) break;
    }

    std::string res;
    if (raw.size() > 47U) {
        std::string extracted;
        for (size_t i = 47U; i < raw.size(); ++i) {
            const unsigned char ch = static_cast<unsigned char>(raw[i]);
            if (ch >= 32U && ch <= 126U) extracted += static_cast<char>(ch);
            else if (!extracted.empty() && extracted.back() != ' ') extracted += ' ';
        }
        if (extracted.find("Windows") != std::string::npos) res = extracted;
        else if (extracted.find("Samba") != std::string::npos) res = extracted;
    }

    std::string clean;
    bool in_space = false;
    for (char c : res) {
        if (c == ' ') {
            if (!in_space) clean += c;
            in_space = true;
        } else {
            clean += c;
            in_space = false;
        }
    }
    return sanitize(clean);
}


std::string analyze_http_headers(const std::string& ip, int port, int ms) {
    if (port_is_cancelled()) return "";
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, ms));
    FdGuard fd = tcp_socket_for(ip);
    if (fd.get() < 0) return "";
    if (!tcp_connect_endpoint(fd.get(), ip, port)) return "";
    if (!utils_wait_connected_until(fd.get(), deadline)) return "";

    const std::string req = "HEAD / HTTP/1.1\r\nHost: " + utils_http_host_header(ip, port) + "\r\nUser-Agent: " + random_ua() + "\r\nAccept: */*\r\nConnection: close\r\n\r\n";
    if (!utils_send_all_until(fd.get(), req.data(), req.size(), deadline)) return "";

    std::string res;
    std::vector<char> buf(4096U, 0);
    while (res.size() < 4096U && !port_is_cancelled()) {
        short rrevents = 0;
        const PortWaitStatus status = port_poll_until(fd.get(), POLLIN, deadline, &rrevents);
        if (status != PortWaitStatus::Ready || (rrevents & POLLNVAL) != 0) break;
        if ((rrevents & (POLLIN | POLLHUP | POLLERR)) == 0) continue;

        bool done = false;
        while (res.size() < 4096U && !port_is_cancelled()) {
            const size_t want = std::min<size_t>(buf.size(), 4096U - res.size());
            ssize_t n = 0;
            do {
                n = recv(fd.get(), buf.data(), want, 0);
            } while (n < 0 && errno == EINTR);
            if (n > 0) {
                res.append(buf.data(), static_cast<size_t>(n));
                if (res.find("\r\n\r\n") != std::string::npos ||
                    res.find("\n\n") != std::string::npos) {
                    done = true;
                    break;
                }
                continue;
            }
            if (n == 0) {
                done = true;
                break;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if ((rrevents & (POLLHUP | POLLERR)) != 0) done = true;
                break;
            }
            done = true;
            break;
        }
        if (done) break;
    }

    if (res.empty()) return "";

    std::string server, xpb, waf;
    std::istringstream stream(res);
    std::string line;
    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::string l = line;
        std::transform(l.begin(), l.end(), l.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

        if (l.find("server: ") == 0) server = line.substr(8);
        else if (l.find("x-powered-by: ") == 0) xpb = line.substr(14);
        else if (l.find("cf-ray: ") == 0) waf = "Cloudflare";
        else if (l.find("x-sucuri") != std::string::npos) waf = "Sucuri";
        else if (l.find("akamai") != std::string::npos) waf = "Akamai";
    }

    std::string final_sig;
    if (!server.empty()) final_sig += "Server=" + server + " ";
    if (!xpb.empty()) final_sig += "XPB=" + xpb + " ";
    if (!waf.empty()) final_sig += "WAF=" + waf + " ";

    if (!final_sig.empty() && final_sig.back() == ' ') final_sig.pop_back();
    return sanitize(final_sig);
}


std::string tcp_syn_fingerprint(const std::string& ip, int port, int ms) {
    return port_tcp_syn_fingerprint(ip, port, ms);
}

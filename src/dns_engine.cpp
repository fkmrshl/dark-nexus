#include "../include/dns_engine.hpp"
#include "../include/dark_nexus.hpp"
#include "../include/security.hpp"
#include "../include/port_probe.hpp"
#include <ares.h>
#include <curl/curl.h>
#include <poll.h>
#include <netdb.h>
#include <net/if.h>
#include <arpa/nameser.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <cstring>
#include <algorithm>
#include <cctype>
#include <charconv>
#include <limits>
#include <random>
#include <new>
#include <map>
#include <set>
#include <stdexcept>
#include <filesystem>
#include <fcntl.h>
#include <sys/stat.h>
#include <cerrno>
#include <array>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <system_error>
#include <thread>
#include <utility>

#include "dns_response.hpp"

#if __has_include(<liburing.h>)
#include <liburing.h>
#define DNS_HAS_URING 1
#else
#define DNS_HAS_URING 0
#endif

static const std::vector<std::string> ALL_RESOLVERS = {
    "8.8.8.8","8.8.4.4",
    "1.1.1.1","1.0.0.1",
    "9.9.9.9","149.112.112.112",
    "208.67.222.222","208.67.220.220",
    "8.26.56.26","8.20.247.20",
    "4.2.2.1","4.2.2.2","4.2.2.3","4.2.2.4",
    "64.6.64.6","64.6.65.6",
};

static constexpr int N_SHARDS    = 64;
static constexpr int N_CHANNELS  = 16;   
static constexpr int RESOLVERS_PER_CHANNEL = 4;
static constexpr int MAX_TOTAL_CONCURRENCY = 32000;
static constexpr int MAX_PER_CHANNEL_CONCURRENCY = 1000;
static constexpr size_t CUSTOM_HEALTHCHECK_MAX_TESTED = 4096;
static constexpr size_t CUSTOM_HEALTHCHECK_TARGET_HEALTHY = 256;
static constexpr int CUSTOM_HEALTHCHECK_CONCURRENCY = 128;
static constexpr int RESOLVER_HEALTH_TIMEOUT_MS = 1000;

static int clamp_total_concurrency(int c) {
    return std::clamp(c, 1, MAX_TOTAL_CONCURRENCY);
}

namespace {
class AresLibrary {
public:
    AresLibrary() {
        const int status = ares_library_init(ARES_LIB_INIT_ALL);
        if (status != ARES_SUCCESS)
            throw std::runtime_error(std::string("Failed to initialize c-ares: ") + ares_strerror(status));
    }
    ~AresLibrary() { ares_library_cleanup(); }
};

class AresChannelGuard {
public:
    ares_channel channel = nullptr;
    ~AresChannelGuard() { if (channel) ares_destroy(channel); }
};

std::string dns_name_key(std::string name) {
    if (!name.empty() && name.back() == '.') name.pop_back();
    std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return name;
}

struct CheckedFamily {
    std::vector<std::string> addresses;
    bool completed = false, failed = false, retryable = false;
    DnsFailureKind failure_kind = DnsFailureKind::None;
    std::string error;
};

bool negative_status(int status) { return status == ARES_ENODATA || status == ARES_ENOTFOUND; }

CheckedFamily parse_checked_address_reply(int status, const unsigned char* packet,
                                         int length, const std::string& name, int type) {
    CheckedFamily result;
    result.completed = status != ARES_EDESTRUCTION && status != ARES_ECANCELLED;
    if (status != ARES_SUCCESS && !negative_status(status)) {
        result.failed = true;
        result.retryable = status == ARES_ETIMEOUT || status == ARES_ESERVFAIL ||
                           status == ARES_ECONNREFUSED;
        result.failure_kind = status == ARES_ETIMEOUT ? DnsFailureKind::Timeout :
                              status == ARES_ESERVFAIL ? DnsFailureKind::Servfail :
                              status == ARES_ECONNREFUSED ? DnsFailureKind::ConnRefused :
                              DnsFailureKind::Other;
        result.error = ares_strerror(status);
        return result;
    }
    if ((!packet || length <= 0) && negative_status(status)) return result;
    ares_dns_record_t* raw = nullptr;
    const int parsed = packet && length > 0 ?
        ares_dns_parse(packet, static_cast<std::size_t>(length), 0, &raw) : ARES_EBADRESP;
    std::unique_ptr<ares_dns_record_t, decltype(&ares_dns_record_destroy)> message(raw, ares_dns_record_destroy);
    auto fail = [&](const char* error) {
        result.addresses.clear(); result.failed = true; result.failure_kind = DnsFailureKind::Other; result.error = error;
        return result;
    };
    if (parsed != ARES_SUCCESS || !message) return fail("Malformed DNS response");
    const auto flags = ares_dns_record_get_flags(message.get());
    if (!(flags & ARES_FLAG_QR) || (flags & ARES_FLAG_TC) ||
        ares_dns_record_get_opcode(message.get()) != ARES_OPCODE_QUERY)
        return fail("Invalid or truncated DNS response header");
    const auto rcode = ares_dns_record_get_rcode(message.get());
    if (rcode != ARES_RCODE_NOERROR && rcode != ARES_RCODE_NXDOMAIN)
        return fail("DNS server returned an unsuccessful response");
    const char* question = nullptr;
    ares_dns_rec_type_t question_type{};
    ares_dns_class_t question_class{};
    if (ares_dns_record_query_cnt(message.get()) != 1 ||
        ares_dns_record_query_get(message.get(), 0, &question, &question_type, &question_class) != ARES_SUCCESS ||
        !question || dns_name_key(question) != dns_name_key(name) ||
        static_cast<int>(question_type) != type || question_class != ARES_CLASS_IN)
        return fail("DNS response question does not match the request");
    const auto count = ares_dns_record_rr_cnt(message.get(), ARES_SECTION_ANSWER);
    if (count > 4096) return fail("DNS answer record limit exceeded");
    std::map<std::string, std::string> aliases;
    for (std::size_t i = 0; i < count; ++i) {
        const auto* record = ares_dns_record_rr_get_const(message.get(), ARES_SECTION_ANSWER, i);
        if (!record || ares_dns_rr_get_type(record) != ARES_REC_TYPE_CNAME) continue;
        const auto* owner = ares_dns_rr_get_name(record);
        const auto* target = ares_dns_rr_get_str(record, ARES_RR_CNAME_CNAME);
        if (ares_dns_rr_get_class(record) != ARES_CLASS_IN || !owner || !target || !*target)
            return fail("Invalid DNS CNAME record");
        const auto key = dns_name_key(owner), value = dns_name_key(target);
        const auto previous = aliases.find(key);
        if (previous != aliases.end() && previous->second != value) return fail("Conflicting DNS CNAME records");
        aliases[key] = value;
    }
    std::set<std::string> reachable;
    auto cursor = dns_name_key(name);
    for (std::size_t hops = 0;; ++hops) {
        if (!reachable.insert(cursor).second) return fail("DNS CNAME loop");
        const auto alias = aliases.find(cursor);
        if (alias == aliases.end()) break;
        if (hops >= 16) return fail("DNS CNAME chain limit exceeded");
        cursor = alias->second;
    }
    for (std::size_t i = 0; i < count; ++i) {
        const auto* record = ares_dns_record_rr_get_const(message.get(), ARES_SECTION_ANSWER, i);
        if (!record) return fail("Invalid DNS answer record");
        const auto record_type = ares_dns_rr_get_type(record);
        if (static_cast<int>(record_type) != type && record_type != ARES_REC_TYPE_CNAME) continue;
        const char* owner = ares_dns_rr_get_name(record);
        if (!owner || !reachable.count(dns_name_key(owner)) || ares_dns_rr_get_class(record) != ARES_CLASS_IN)
            return fail("DNS answer owner does not match the request");
        if (record_type == ARES_REC_TYPE_CNAME) continue;
        if (rcode == ARES_RCODE_NXDOMAIN || aliases.count(dns_name_key(owner)))
            return fail("DNS answer contradicts its negative response or CNAME");
        char address[INET6_ADDRSTRLEN]{};
        const void* bytes = type == ns_t_a ? static_cast<const void*>(ares_dns_rr_get_addr(record, ARES_RR_A_ADDR)) :
                                           static_cast<const void*>(ares_dns_rr_get_addr6(record, ARES_RR_AAAA_ADDR));
        if (!bytes || !inet_ntop(type == ns_t_a ? AF_INET : AF_INET6, bytes, address, sizeof(address)))
            return fail("Invalid DNS address record");
        result.addresses.emplace_back(address);
    }
    std::sort(result.addresses.begin(), result.addresses.end());
    result.addresses.erase(std::unique(result.addresses.begin(), result.addresses.end()), result.addresses.end());
    return result;
}

struct CheckedContext {
    CheckedFamily* family;
    std::atomic<int>* pending;
    const std::string* name;
    int type;
};

void checked_address_callback(void* argument, int status, int, unsigned char* packet, int length) noexcept {
    std::unique_ptr<CheckedContext> context(static_cast<CheckedContext*>(argument));
    try {
        *context->family = parse_checked_address_reply(status, packet, length, *context->name, context->type);
    } catch (...) {
        // Do not unwind through c-ares' C callback frame.
        context->family->completed = true;
        context->family->failed = true;
    }
    context->pending->fetch_sub(1, std::memory_order_release);
}
} // namespace

struct CnameCtx {
    std::string*      out;
    std::atomic<int>* pending;
    const std::string* name;
};

static std::string parse_first_cname_reply(unsigned char* abuf, int alen, const std::string& name) {
    if (!abuf || alen <= 0) { return ""; }

    ares_dns_record_t* raw_record = nullptr;
    if (ares_dns_parse(abuf, (size_t)alen, 0, &raw_record) != ARES_SUCCESS || !raw_record) {
        if (raw_record) { ares_dns_record_destroy(raw_record); }
        return "";
    }
    std::unique_ptr<ares_dns_record_t, decltype(&ares_dns_record_destroy)>
        record(raw_record, ares_dns_record_destroy);
    const char* question = nullptr;
    ares_dns_rec_type_t question_type{};
    ares_dns_class_t question_class{};
    const auto flags = ares_dns_record_get_flags(record.get());
    if (!(flags & ARES_FLAG_QR) || flags & ARES_FLAG_TC ||
        ares_dns_record_get_opcode(record.get()) != ARES_OPCODE_QUERY ||
        ares_dns_record_get_rcode(record.get()) != ARES_RCODE_NOERROR ||
        ares_dns_record_query_cnt(record.get()) != 1 ||
        ares_dns_record_query_get(record.get(), 0, &question, &question_type, &question_class) != ARES_SUCCESS ||
        !question || dns_name_key(question) != dns_name_key(name) ||
        question_type != ARES_REC_TYPE_CNAME || question_class != ARES_CLASS_IN) return "";
    std::map<std::string, std::string> aliases;
    size_t answer_count = ares_dns_record_rr_cnt(record.get(), ARES_SECTION_ANSWER);
    if (answer_count > 4096) return "";
    for (size_t i = 0; i < answer_count; i++) {
        const ares_dns_rr_t* rr =
            ares_dns_record_rr_get_const(record.get(), ARES_SECTION_ANSWER, i);
        if (!rr) { continue; }
        if (ares_dns_rr_get_type(rr) != ARES_REC_TYPE_CNAME) { continue; }
        if (ares_dns_rr_get_class(rr) != ARES_CLASS_IN) return "";
        const char* owner = ares_dns_rr_get_name(rr);
        const char* cname = ares_dns_rr_get_str(rr, ARES_RR_CNAME_CNAME);
        if (!owner || !cname || !dns_response::valid_name(owner) || !dns_response::valid_name(cname)) return "";
        const auto key = dns_name_key(owner), target = dns_name_key(cname);
        if (aliases.count(key) && aliases[key] != target) return "";
        aliases[key] = target;
    }
    std::set<std::string> reachable;
    auto cursor = dns_name_key(name);
    for (std::size_t hops = 0;; ++hops) {
        if (!reachable.insert(cursor).second) return "";
        const auto alias = aliases.find(cursor);
        if (alias == aliases.end()) break;
        if (hops >= 16) return "";
        cursor = alias->second;
    }
    for (const auto& alias : aliases) if (!reachable.count(alias.first)) return "";
    const auto first = aliases.find(dns_name_key(name));
    return first == aliases.end() ? "" : first->second;
}

static void ares_cname_cb(void* arg, int status, int, unsigned char* abuf, int alen) noexcept {
    std::unique_ptr<CnameCtx> ctx(static_cast<CnameCtx*>(arg));
    try { if (status == ARES_SUCCESS && abuf && alen > 0) {
        std::string cname = parse_first_cname_reply(abuf, alen, *ctx->name);
        if (!cname.empty()) { *ctx->out = std::move(cname); }
    } } catch (...) {}
    ctx->pending->fetch_sub(1, std::memory_order_release);
}

static std::string normalize_valid_ptr_target(const std::string& raw) {
    if (raw.empty() || raw.find('\0') != std::string::npos) return {};
    const std::string key = dns_name_key(raw);
    if (!InputGuard::is_valid_dns_hostname(key, false) || !dns_response::valid_name(key)) {
        return {};
    }
    return key;
}

static bool is_ipv4_mapped_v6(const in6_addr& v6, in_addr& mapped_v4_out) {
    uint8_t bytes[16]{};
    std::memcpy(bytes, &v6, sizeof(bytes));
    for (size_t i = 0U; i < 10U; ++i) {
        if (bytes[i] != 0U) return false;
    }
    if (bytes[10U] != 0xffU || bytes[11U] != 0xffU) return false;
    std::memcpy(&mapped_v4_out, bytes + 12U, sizeof(in_addr));
    return true;
}

static std::string build_ipv4_ptr_qname(const in_addr& v4) {
    uint8_t b[4]{};
    std::memcpy(b, &v4, sizeof(b));
    return std::to_string(b[3]) + "." + std::to_string(b[2]) + "." +
           std::to_string(b[1]) + "." + std::to_string(b[0]) + ".in-addr.arpa";
}

static std::string build_ipv6_ptr_qname(const in6_addr& v6) {
    static constexpr char kHex[] = "0123456789abcdef";
    uint8_t bytes[16]{};
    std::memcpy(bytes, &v6, sizeof(bytes));
    std::string out;
    out.reserve(72U);
    for (size_t idx = 16U; idx > 0U; --idx) {
        const uint8_t byte = bytes[idx - 1U];
        out.push_back(kHex[byte & 0x0fU]);
        out.push_back('.');
        out.push_back(kHex[(byte >> 4U) & 0x0fU]);
        out.push_back('.');
    }
    out.append("ip6.arpa");
    return out;
}

struct PtrCtx {
    std::string*      out;
    int*              status_out;
    std::atomic<int>* pending;
    const std::string* qname;
};

static std::string parse_first_ptr_reply(const unsigned char* abuf, int alen, const std::string& qname) {
    if (!abuf || alen <= 0) return {};

    ares_dns_record_t* raw_record = nullptr;
    if (ares_dns_parse(abuf, static_cast<std::size_t>(alen), 0, &raw_record) != ARES_SUCCESS || !raw_record) {
        if (raw_record) ares_dns_record_destroy(raw_record);
        return {};
    }
    std::unique_ptr<ares_dns_record_t, decltype(&ares_dns_record_destroy)>
        record(raw_record, ares_dns_record_destroy);

    const auto flags = ares_dns_record_get_flags(record.get());
    const char* question = nullptr;
    ares_dns_rec_type_t question_type{};
    ares_dns_class_t question_class{};
    if (!(flags & ARES_FLAG_QR) || (flags & ARES_FLAG_TC) ||
        ares_dns_record_get_opcode(record.get()) != ARES_OPCODE_QUERY ||
        ares_dns_record_get_rcode(record.get()) != ARES_RCODE_NOERROR ||
        ares_dns_record_query_cnt(record.get()) != 1 ||
        ares_dns_record_query_get(record.get(), 0, &question, &question_type, &question_class) != ARES_SUCCESS ||
        !question || dns_name_key(question) != dns_name_key(qname) ||
        question_type != ARES_REC_TYPE_PTR || question_class != ARES_CLASS_IN) {
        return {};
    }

    const std::size_t answer_count = ares_dns_record_rr_cnt(record.get(), ARES_SECTION_ANSWER);
    if (answer_count > 4096U) return {};

    std::map<std::string, std::string> aliases;
    for (std::size_t i = 0U; i < answer_count; ++i) {
        const ares_dns_rr_t* rr = ares_dns_record_rr_get_const(record.get(), ARES_SECTION_ANSWER, i);
        if (!rr || ares_dns_rr_get_type(rr) != ARES_REC_TYPE_CNAME) continue;
        const char* owner = ares_dns_rr_get_name(rr);
        const char* target = ares_dns_rr_get_str(rr, ARES_RR_CNAME_CNAME);
        if (ares_dns_rr_get_class(rr) != ARES_CLASS_IN || !owner || !target || !*owner || !*target) {
            return {};
        }
        const std::string key = dns_name_key(owner);
        const std::string value = dns_name_key(target);
        const auto prev = aliases.find(key);
        if (prev != aliases.end() && prev->second != value) return {};
        aliases[key] = value;
    }

    std::set<std::string> reachable;
    std::string cursor = dns_name_key(qname);
    for (std::size_t hops = 0U;; ++hops) {
        if (!reachable.insert(cursor).second) return {};
        const auto alias = aliases.find(cursor);
        if (alias == aliases.end()) break;
        if (hops >= 16U) return {};
        cursor = alias->second;
    }

    std::string first_ptr;
    for (std::size_t i = 0U; i < answer_count; ++i) {
        const ares_dns_rr_t* rr = ares_dns_record_rr_get_const(record.get(), ARES_SECTION_ANSWER, i);
        if (!rr) return {};
        const auto rtype = ares_dns_rr_get_type(rr);
        if (rtype != ARES_REC_TYPE_PTR && rtype != ARES_REC_TYPE_CNAME) continue;
        const char* owner = ares_dns_rr_get_name(rr);
        if (!owner || ares_dns_rr_get_class(rr) != ARES_CLASS_IN) return {};
        const std::string owner_key = dns_name_key(owner);
        if (!reachable.count(owner_key)) return {};
        if (rtype == ARES_REC_TYPE_CNAME) continue;
        if (aliases.count(owner_key)) return {};

        const char* dname = ares_dns_rr_get_str(rr, ARES_RR_PTR_DNAME);
        if (!dname) return {};
        std::string normalized = normalize_valid_ptr_target(dname);
        if (normalized.empty()) return {};
        if (first_ptr.empty()) first_ptr = std::move(normalized);
    }
    return first_ptr;
}

static void ares_ptr_cb(void* arg, int status, int, unsigned char* abuf, int alen) noexcept {
    std::unique_ptr<PtrCtx> ctx(static_cast<PtrCtx*>(arg));
    try {
        *ctx->status_out = status;
        if (status == ARES_SUCCESS && abuf && alen > 0) {
            std::string ptr = parse_first_ptr_reply(abuf, alen, *ctx->qname);
            if (!ptr.empty()) *ctx->out = std::move(ptr);
        }
    } catch (...) {}
    ctx->pending->fetch_sub(1, std::memory_order_release);
}

static void poll_loop_step(ares_channel ch) {
    ares_socket_t socks[ARES_GETSOCK_MAXNUM]{};
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    int bitmask = ares_getsock(ch, socks, ARES_GETSOCK_MAXNUM);
#pragma GCC diagnostic pop

    if (bitmask == 0) {
        ares_process_fd(ch, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
        std::this_thread::sleep_for(std::chrono::microseconds(100));
        return;
    }

    struct timeval tvbuf{};
    struct timeval* tvp = ares_timeout(ch, nullptr, &tvbuf);
    int tms = 5;
    if (tvp) {
        const long raw_ms = tvp->tv_sec * 1000L + tvp->tv_usec / 1000L;
        tms = static_cast<int>(std::clamp(raw_ms, 1L, 10L));
    }

    int nfds = 0;
    struct pollfd pfds[ARES_GETSOCK_MAXNUM]{};
    for (int i = 0; i < ARES_GETSOCK_MAXNUM; i++) {
        bool rd = ARES_GETSOCK_READABLE(bitmask, i);
        bool wr = ARES_GETSOCK_WRITABLE(bitmask, i);
        if (!rd && !wr) { continue; }
        pfds[nfds].fd     = socks[i];
        pfds[nfds].events = (rd ? POLLIN : 0) | (wr ? POLLOUT : 0);
        nfds++;
    }

    if (nfds == 0) {
        ares_process_fd(ch, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
        return;
    }
    int poll_res = poll(pfds, static_cast<nfds_t>(nfds), tms);
    if (poll_res == 0) {
        ares_process_fd(ch, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
        return;
    }
    if (poll_res < 0) { return; }

    bool processed = false;
    for (int i = 0; i < nfds; i++) {
        short err = POLLERR | POLLHUP | POLLNVAL;
        ares_socket_t rfd = (pfds[i].revents & (POLLIN | err))  ? pfds[i].fd : ARES_SOCKET_BAD;
        ares_socket_t wfd = (pfds[i].revents & POLLOUT) ? pfds[i].fd : ARES_SOCKET_BAD;
        if (rfd != ARES_SOCKET_BAD || wfd != ARES_SOCKET_BAD) {
            ares_process_fd(ch, rfd, wfd);
            processed = true;
        }
    }
    if (!processed) {
        ares_process_fd(ch, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
    }
}

static void health_poll_loop_step(ares_channel ch,
                                  std::chrono::steady_clock::time_point deadline) {
    auto now = std::chrono::steady_clock::now();
    if (now >= deadline) { return; }

    ares_socket_t socks[ARES_GETSOCK_MAXNUM]{};
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    int bitmask = ares_getsock(ch, socks, ARES_GETSOCK_MAXNUM);
#pragma GCC diagnostic pop

    if (bitmask == 0) {
        ares_process_fd(ch, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
        auto wake = now + std::chrono::microseconds(100);
        std::this_thread::sleep_until(wake < deadline ? wake : deadline);
        return;
    }

    struct timeval tvbuf{};
    struct timeval* tvp = ares_timeout(ch, nullptr, &tvbuf);
    int tms = 5;
    if (tvp) {
        long long suggested = (long long)tvp->tv_sec * 1000LL + tvp->tv_usec / 1000;
        if (suggested < 0) { suggested = 0; }
        if (suggested > 10) { suggested = 10; }
        tms = (int)suggested;
    }

    auto remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    if (remaining_ms <= 0) { return; }
    if ((long long)tms > remaining_ms) { tms = (int)remaining_ms; }
    if (tms < 0) { tms = 0; }

    int nfds = 0;
    struct pollfd pfds[ARES_GETSOCK_MAXNUM]{};
    for (int i = 0; i < ARES_GETSOCK_MAXNUM; i++) {
        bool rd = ARES_GETSOCK_READABLE(bitmask, i);
        bool wr = ARES_GETSOCK_WRITABLE(bitmask, i);
        if (!rd && !wr) { continue; }
        pfds[nfds].fd     = socks[i];
        pfds[nfds].events = (rd ? POLLIN : 0) | (wr ? POLLOUT : 0);
        nfds++;
    }

    if (nfds == 0) {
        ares_process_fd(ch, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
        return;
    }
    int poll_res = poll(pfds, static_cast<nfds_t>(nfds), tms);
    if (poll_res == 0) {
        ares_process_fd(ch, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
        return;
    }
    if (poll_res < 0) { return; }

    bool processed = false;
    for (int i = 0; i < nfds; i++) {
        short err = POLLERR | POLLHUP | POLLNVAL;
        ares_socket_t rfd = (pfds[i].revents & (POLLIN | err))  ? pfds[i].fd : ARES_SOCKET_BAD;
        ares_socket_t wfd = (pfds[i].revents & POLLOUT) ? pfds[i].fd : ARES_SOCKET_BAD;
        if (rfd != ARES_SOCKET_BAD || wfd != ARES_SOCKET_BAD) {
            ares_process_fd(ch, rfd, wfd);
            processed = true;
        }
    }
    if (!processed) {
        ares_process_fd(ch, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
    }
}

static CheckedFamily query_resolver_a(const std::string& resolver_ip,
                                                 const std::string& hostname,
                                                 int timeout_ms) {
    CheckedFamily result;
    result.failed = true;
    if (timeout_ms <= 0 || g_cancel_token.cancelled) return result;
    std::atomic<int> pending{0};
    AresChannelGuard guard;
    struct ares_options opts{};
    opts.timeout = timeout_ms;
    opts.tries   = 1;
    if (ares_init_options(&guard.channel, &opts, ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES) != ARES_SUCCESS) {
        return result;
    }
    if (ares_set_servers_ports_csv(guard.channel, resolver_ip.c_str()) != ARES_SUCCESS) {
        return result;
    }
    auto* context = new CheckedContext{&result, &pending, &hostname, ns_t_a};
    pending = 1;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    ares_query(guard.channel, hostname.c_str(), ns_c_in, ns_t_a, checked_address_callback, context);
#pragma GCC diagnostic pop
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (pending.load(std::memory_order_acquire) && !g_cancel_token.cancelled &&
           std::chrono::steady_clock::now() < deadline) {
        health_poll_loop_step(guard.channel, deadline);
    }
    const bool completed = pending.load(std::memory_order_acquire) == 0;
    ares_destroy(guard.channel);
    guard.channel = nullptr;
    if (!completed || g_cancel_token.cancelled) {
        result.addresses.clear(); result.failed = true;
    }
    return result;
}

static bool is_resolver_healthy(const std::string& resolver_ip,
                                const std::string& positive_host,
                                const std::string& negative_host,
                                int timeout_ms,
                                long long* elapsed_ms_out) {
    auto start = std::chrono::steady_clock::now();
    auto positive = query_resolver_a(resolver_ip, positive_host, timeout_ms);
    bool healthy = false;
    if (!positive.failed && !positive.addresses.empty() && !g_cancel_token.cancelled) {
        auto negative = query_resolver_a(resolver_ip, negative_host, timeout_ms);
        healthy = !negative.failed && negative.addresses.empty();
    }
    if (elapsed_ms_out) {
        auto elapsed = std::chrono::steady_clock::now() - start;
        *elapsed_ms_out = std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
    }
    return healthy;
}

struct HealthyResolver {
    std::string resolver;
    long long elapsed_ms;
    size_t input_index;
};

static std::string make_health_negative_host() {
    unsigned long long value =
        (unsigned long long)std::chrono::steady_clock::now().time_since_epoch().count();
    try {
        std::random_device rd;
        value ^= ((unsigned long long)rd() << 32);
        value ^= (unsigned long long)rd();
    } catch (...) {
    }
    return "dnx-health-" + std::to_string(value) + ".invalid";
}

static std::vector<std::string>
filter_healthy_resolvers(const std::vector<std::string>& input_resolvers,
                         size_t max_tested,
                         size_t target_healthy,
                         int concurrency,
                         int timeout_ms,
                         size_t* tested_count_out,
                         size_t* passed_count_out) {
    if (tested_count_out) { *tested_count_out = 0; }
    if (passed_count_out) { *passed_count_out = 0; }
    if (input_resolvers.empty() || max_tested == 0) { return {}; }

    size_t test_count = std::min(max_tested, input_resolvers.size());
    size_t worker_count = std::min(test_count, (size_t)std::max(1, concurrency));
    std::vector<unsigned char> passed(test_count, 0);
    std::vector<long long> elapsed_ms(test_count, 0);
    std::atomic<size_t> next{0};
    std::atomic<size_t> tested{0};
    std::atomic<bool> failed{false};
    std::string negative_host = make_health_negative_host();
    const auto health_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);

    auto worker = [&]() {
        try {
        while (!g_cancel_token.cancelled && !failed && std::chrono::steady_clock::now() < health_deadline) {
            size_t idx = next.fetch_add(1, std::memory_order_relaxed);
            if (idx >= test_count) { break; }
            tested.fetch_add(1, std::memory_order_relaxed);
            long long resolver_elapsed_ms = 0;
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                health_deadline - std::chrono::steady_clock::now()).count();
            const int probe_timeout = static_cast<int>(std::min<long long>(timeout_ms, std::max<long long>(1, remaining / 2)));
            if (is_resolver_healthy(input_resolvers[idx], "example.com",
                                    negative_host, probe_timeout, &resolver_elapsed_ms)) {
                passed[idx] = 1;
                elapsed_ms[idx] = resolver_elapsed_ms;
            }
        }
        } catch (...) { failed = true; }
    };

    std::vector<std::thread> threads;
    threads.reserve(worker_count);
    try {
        for (size_t i = 0; i < worker_count; i++) { threads.emplace_back(worker); }
    } catch (...) { failed = true; }
    for (auto& t : threads) { t.join(); }
    if (failed) throw std::runtime_error("DNS resolver health workers could not complete");

    if (tested_count_out) { *tested_count_out = tested.load(std::memory_order_relaxed); }

    std::vector<HealthyResolver> passing;
    passing.reserve(test_count);
    for (size_t i = 0; i < test_count; i++) {
        if (passed[i]) { passing.push_back({input_resolvers[i], elapsed_ms[i], i}); }
    }
    std::sort(passing.begin(), passing.end(),
              [](const HealthyResolver& a, const HealthyResolver& b) {
                  if (a.elapsed_ms != b.elapsed_ms) { return a.elapsed_ms < b.elapsed_ms; }
                  return a.input_index < b.input_index;
              });
    if (passed_count_out) { *passed_count_out = passing.size(); }

    size_t result_count = passing.size();
    if (target_healthy > 0) { result_count = std::min(target_healthy, result_count); }
    std::vector<std::string> healthy;
    healthy.reserve(result_count);
    for (size_t i = 0; i < result_count; i++) {
        healthy.push_back(std::move(passing[i].resolver));
    }
    return healthy;
}

static unsigned int resolver_interface_index(const std::string& zone) {
    if (zone.empty() || zone.size() >= IF_NAMESIZE || zone.find('%') != std::string::npos) return 0;
    if (!std::all_of(zone.begin(), zone.end(), [](char ch) { return ch >= '0' && ch <= '9'; }))
        return if_nametoindex(zone.c_str());
    int index = 0;
    const auto end = zone.data() + zone.size();
    const auto parsed = std::from_chars(zone.data(), end, index);
    char interface_name[IF_NAMESIZE]{};
    if (parsed.ec != std::errc{} || parsed.ptr != end || index <= 0 ||
        !if_indextoname(static_cast<unsigned int>(index), interface_name)) return 0;
    return static_cast<unsigned int>(index);
}

static std::vector<std::string> read_system_resolvers(const std::string& path = "/etc/resolv.conf") {
    FdGuard file(open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    if (file.get() < 0) return {};
    constexpr std::size_t maximum_bytes = 65536;
    struct stat metadata{};
    if (fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_size < 0 || static_cast<std::uintmax_t>(metadata.st_size) > maximum_bytes) {
        return {};
    }
    std::string content;
    char buffer[4096];
    while (!g_cancel_token.cancelled) {
        const auto count = read(file.get(), buffer, sizeof(buffer));
        if (count == 0) break;
        if (count < 0) {
            if (errno == EINTR) continue;
            return {};
        }
        if (content.size() + static_cast<std::size_t>(count) > maximum_bytes) return {};
        content.append(buffer, static_cast<std::size_t>(count));
    }
    if (g_cancel_token.cancelled) return {};
    std::istringstream lines(content);
    std::string line;
    std::vector<std::string> resolvers;
    std::unordered_set<std::string> seen;
    std::size_t line_number = 0;
    while (std::getline(lines, line)) {
        if (++line_number > 1024) break;
        const auto comment = line.find_first_of("#;");
        if (comment != std::string::npos) line.resize(comment);
        std::istringstream tokens(line);
        std::string keyword, token;
        if (!(tokens >> keyword >> token) || keyword != "nameserver") continue;
        if (token.find('\0') != std::string::npos) continue;
        const auto zone_pos = token.find('%');
        const auto address = token.substr(0, zone_pos);
        in_addr ipv4{};
        in6_addr ipv6{};
        char formatted[INET6_ADDRSTRLEN]{};
        std::string normalized;
        if (zone_pos == std::string::npos && inet_pton(AF_INET, address.c_str(), &ipv4) == 1 &&
            inet_ntop(AF_INET, &ipv4, formatted, sizeof(formatted))) {
            normalized = formatted;
        } else if (inet_pton(AF_INET6, address.c_str(), &ipv6) == 1 &&
                   inet_ntop(AF_INET6, &ipv6, formatted, sizeof(formatted))) {
            normalized = '[' + std::string(formatted) + ']';
            const bool link_local = IN6_IS_ADDR_LINKLOCAL(&ipv6);
            if (link_local != (zone_pos != std::string::npos)) continue;
            if (link_local) {
                const auto index = resolver_interface_index(token.substr(zone_pos + 1));
                if (index == 0 || index > static_cast<unsigned int>(std::numeric_limits<int>::max())) continue;
                // c-ares takes the IPv6 zone outside the brackets.
                normalized += '%' + std::to_string(index);
            }
        }
        if (!normalized.empty() && seen.insert(normalized).second)
            resolvers.push_back(std::move(normalized));
    }
    return resolvers;
}

static std::vector<std::string> select_default_resolvers(const std::vector<std::string>& builtin,
                                                         const std::vector<std::string>& system_resolvers,
                                                         bool& used_system_out,
                                                         int timeout_ms = RESOLVER_HEALTH_TIMEOUT_MS) {
    used_system_out = false;
    size_t tested = 0;
    size_t passed = 0;
    auto healthy = filter_healthy_resolvers(builtin,
                                            builtin.size(),
                                            builtin.size(),
                                            static_cast<int>(std::clamp<size_t>(builtin.size(), 1, 128)),
                                            timeout_ms,
                                            &tested,
                                            &passed);
    {
        std::lock_guard<std::mutex> lk(g_print_mtx);
        std::cout << BLOOD_RED << "  [*] DNS resolver health: " << WHITE
                  << passed << "/" << tested
                  << BLOOD_RED << " default resolvers passed\n" << RESET;
    }
    if (g_cancel_token.cancelled) throw std::runtime_error("DNS resolver health check cancelled");
    if (healthy.empty() && !system_resolvers.empty()) {
        size_t sys_tested = 0;
        size_t sys_passed = 0;
        auto sys_healthy = filter_healthy_resolvers(system_resolvers,
                                                    system_resolvers.size(),
                                                    system_resolvers.size(),
                                                    static_cast<int>(std::clamp<size_t>(system_resolvers.size(), 1, 128)),
                                                    timeout_ms,
                                                    &sys_tested,
                                                    &sys_passed);
        {
            std::lock_guard<std::mutex> lk(g_print_mtx);
            std::cout << BLOOD_RED << "  [*] DNS resolver health: " << WHITE
                      << sys_passed << "/" << sys_tested
                      << BLOOD_RED << " system resolvers passed (fallback from /etc/resolv.conf)\n" << RESET;
        }
        if (g_cancel_token.cancelled) throw std::runtime_error("DNS resolver health check cancelled");
        if (!sys_healthy.empty()) {
            used_system_out = true;
            return sys_healthy;
        }
    }
    return healthy;
}

const std::vector<std::string>& DnsEngine::default_resolver_pool() const {
    std::call_once(default_resolvers_once_, [this]() {
        bool used_system = false;
        auto healthy = select_default_resolvers(ALL_RESOLVERS, read_system_resolvers(), used_system);
        default_resolvers_used_system_.store(used_system, std::memory_order_relaxed);
        // Cache a failed health pass too: concurrent lookups must not repeat
        // the same network probes once for every waiting worker.
        default_resolvers_checked_ = std::move(healthy);
    });
    return default_resolvers_checked_;
}

#if DNS_HAS_URING
[[maybe_unused]] static void uring_loop_step(ares_channel ch, struct io_uring* ring) {
    ares_socket_t socks[ARES_GETSOCK_MAXNUM]{};
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    int bitmask = ares_getsock(ch, socks, ARES_GETSOCK_MAXNUM);
#pragma GCC diagnostic pop

    if (bitmask == 0) {
        std::this_thread::sleep_for(std::chrono::microseconds(100));
        return;
    }

    int nfds = 0;
    int poll_fds[ARES_GETSOCK_MAXNUM];
    unsigned poll_masks[ARES_GETSOCK_MAXNUM];
    for (int i = 0; i < ARES_GETSOCK_MAXNUM; i++) {
        bool rd = ARES_GETSOCK_READABLE(bitmask, i);
        bool wr = ARES_GETSOCK_WRITABLE(bitmask, i);
        if (!rd && !wr) { continue; }
        poll_fds[nfds]   = socks[i];
        poll_masks[nfds] = (rd ? POLLIN : 0) | (wr ? POLLOUT : 0);
        nfds++;
    }
    if (nfds == 0) { return; }

    for (int i = 0; i < nfds; i++) {
        struct io_uring_sqe* sqe = io_uring_get_sqe(ring);
        if (!sqe) { break; }
        io_uring_prep_poll_add(sqe, poll_fds[i], poll_masks[i]);
        io_uring_sqe_set_data64(sqe, static_cast<__u64>(i));
    }
    io_uring_submit(ring);

    struct timeval tvbuf{};
    struct timeval* tvp = ares_timeout(ch, nullptr, &tvbuf);
    int tms = 5;
    if (tvp) {
        const long raw_ms = tvp->tv_sec * 1000L + tvp->tv_usec / 1000L;
        tms = static_cast<int>(std::clamp(raw_ms, 1L, 10L));
    }

    struct io_uring_cqe* cqe = nullptr;
    struct __kernel_timespec ts{ tms / 1000, (long)(tms % 1000) * 1000000L };
    if (io_uring_wait_cqe_timeout(ring, &cqe, &ts) == 0 && cqe) {
        unsigned head = 0;
        io_uring_for_each_cqe(ring, head, cqe) {
            int i2 = (int)io_uring_cqe_get_data64(cqe);
            if (i2 >= 0 && i2 < nfds) {
                ares_socket_t rfd = (cqe->res & POLLIN)  ? poll_fds[i2] : ARES_SOCKET_BAD;
                ares_socket_t wfd = (cqe->res & POLLOUT) ? poll_fds[i2] : ARES_SOCKET_BAD;
                if (rfd != ARES_SOCKET_BAD || wfd != ARES_SOCKET_BAD) {
                    ares_process_fd(ch, rfd, wfd);
                }
            }
        }
        io_uring_cq_advance(ring, head);
    }
}
#endif

DnsEngine& DnsEngine::get() {
    static DnsEngine inst;
    return inst;
}

DnsEngine::DnsEngine() {
    static const AresLibrary library;
    io_uring_ok_ = detect_io_uring();
    for (size_t i = 0; i < static_cast<size_t>(N_SHARDS); i++) {
        shards_[i] = std::make_unique<CacheShard>();
    }
}

DnsEngine::~DnsEngine() = default;

bool DnsEngine::detect_io_uring() {
#if DNS_HAS_URING
    struct utsname u{};
    uname(&u);
    int major = 0, minor = 0;
    sscanf(u.release, "%d.%d", &major, &minor);
    if (major > 5 || (major == 5 && minor >= 1)) {
        struct io_uring ring{};
        if (io_uring_queue_init(8, &ring, 0) == 0) {
            io_uring_queue_exit(&ring);
            return true;
        }
    }
#endif
    return false;
}

static size_t shard_idx(const std::string& key) {
    size_t h = std::hash<std::string>{}(key);
    return h & (N_SHARDS - 1);
}

std::vector<std::string> DnsEngine::cache_get(const std::string& host) {
    auto& shard = *shards_[shard_idx(host)];
    std::lock_guard<std::mutex> lk(shard.mtx);
    auto it = shard.map.find(host);
    if (it == shard.map.end()) { return {}; }
    if (std::chrono::steady_clock::now() > it->second.expires) {
        shard.map.erase(it);
        return {};
    }
    return it->second.ips;
}

void DnsEngine::cache_put(const std::string& host, const std::vector<std::string>& ips) {
    static_assert(MAX_CACHE_ENTRIES == static_cast<size_t>(N_SHARDS) * MAX_CACHE_ENTRIES_PER_SHARD);
    const auto now = std::chrono::steady_clock::now();
    const auto expires = now + std::chrono::seconds(CACHE_TTL_S);
    auto& shard = *shards_[shard_idx(host)];
    std::lock_guard<std::mutex> lk(shard.mtx);
    const auto existing = shard.map.find(host);
    if (existing != shard.map.end()) {
        existing->second = { ips, expires };
        return;
    }
    if (shard.map.size() >= MAX_CACHE_ENTRIES_PER_SHARD) {
        for (auto it = shard.map.begin(); it != shard.map.end();) {
            if (now > it->second.expires) it = shard.map.erase(it);
            else ++it;
        }
    }
    if (shard.map.size() >= MAX_CACHE_ENTRIES_PER_SHARD && !shard.map.empty()) {
        auto oldest = shard.map.begin();
        for (auto it = std::next(oldest); it != shard.map.end(); ++it) {
            if (it->second.expires < oldest->second.expires) oldest = it;
        }
        shard.map.erase(oldest);
    }
    shard.map.emplace(host, CacheEntry{ ips, expires });
}

size_t DnsEngine::cache_size() const {
    size_t total = 0;
    for (size_t i = 0; i < static_cast<size_t>(N_SHARDS); ++i) {
        std::lock_guard<std::mutex> lk(shards_[i]->mtx);
        total += shards_[i]->map.size();
    }
    return total;
}

void DnsEngine::set_concurrency(int c) { concurrency_ = clamp_total_concurrency(c); }

int DnsEngine::channel_count() const { return N_CHANNELS; }

int DnsEngine::max_per_channel_concurrency() const { return MAX_PER_CHANNEL_CONCURRENCY; }

size_t DnsEngine::resolver_count() const {
    return active_resolvers().size();
}

std::vector<std::string> DnsEngine::active_resolvers() const {
    {
        std::lock_guard<std::mutex> lk(custom_resolvers_mtx_);
        if (!custom_resolvers_.empty()) return custom_resolvers_;
    }
    return default_resolver_pool();
}

bool DnsEngine::has_custom_resolvers() const {
    std::lock_guard<std::mutex> lk(custom_resolvers_mtx_);
    return !custom_resolvers_.empty();
}

bool DnsEngine::using_system_resolvers() const {
    {
        std::lock_guard<std::mutex> lk(custom_resolvers_mtx_);
        if (!custom_resolvers_.empty()) return false;
    }
    return default_resolvers_used_system_.load(std::memory_order_relaxed);
}

void DnsEngine::clear_cache() {
    for (size_t i = 0; i < static_cast<size_t>(N_SHARDS); i++) {
        std::lock_guard<std::mutex> lk(shards_[i]->mtx);
        shards_[i]->map.clear();
    }
}

static std::string make_shard_csv(const std::vector<std::string>& resolvers,
                                  size_t base_offset,
                                  int channel_idx,
                                  int resolvers_per_channel) {
    size_t rpc = std::min((size_t)resolvers_per_channel, resolvers.size());
    size_t start = (base_offset + (size_t)channel_idx * (size_t)resolvers_per_channel) % resolvers.size();
    std::string csv;
    for (size_t i = 0; i < rpc; i++) {
        if (i) csv += ",";
        csv += resolvers[(start + i) % resolvers.size()];
    }
    return csv;
}

void DnsEngine::load_resolvers(const std::string& path) {
    if (path.empty()) throw std::runtime_error("DNS resolver path is empty");
    struct FileGuard { int fd = -1; ~FileGuard() { if (fd >= 0) close(fd); } } file;
    file.fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (file.fd < 0) throw std::runtime_error("Cannot open DNS resolver file: " + path);
    constexpr std::size_t maximum_bytes = 2 * 1024 * 1024;
    struct stat metadata{};
    if (fstat(file.fd, &metadata) != 0 || !S_ISREG(metadata.st_mode) || metadata.st_size < 0 ||
        static_cast<std::uintmax_t>(metadata.st_size) > maximum_bytes)
        throw std::runtime_error("DNS resolver file must be a readable regular file of at most 2 MiB: " + path);
    std::string content;
    char buffer[4096];
    while (!g_cancel_token.cancelled) {
        const auto count = read(file.fd, buffer, sizeof(buffer));
        if (count == 0) break;
        if (count < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error("Cannot read DNS resolver file: " + path);
        }
        if (content.size() + static_cast<std::size_t>(count) > maximum_bytes)
            throw std::runtime_error("DNS resolver file exceeded its 2 MiB limit: " + path);
        content.append(buffer, static_cast<std::size_t>(count));
    }
    if (g_cancel_token.cancelled) throw std::runtime_error("DNS resolver loading cancelled");
    auto endpoint = [](const std::string& value) -> std::string {
        std::string address = value, port;
        if (value.empty() || value.find_first_of(" \t\r\n\0", 0, 5) != std::string::npos) return "";
        if (value.front() == '[') {
            const auto end = value.find(']');
            if (end == std::string::npos) return "";
            address = value.substr(1, end - 1);
            if (end + 1 < value.size()) {
                if (value[end + 1] != ':') return "";
                port = value.substr(end + 2);
                if (port.empty()) return "";
            }
        } else if (std::count(value.begin(), value.end(), ':') == 1) {
            const auto colon = value.find(':');
            address = value.substr(0, colon); port = value.substr(colon + 1);
            if (port.empty()) return "";
        }
        if (!port.empty()) {
            if (port.size() > 5 || !std::all_of(port.begin(), port.end(), [](unsigned char c) { return c >= '0' && c <= '9'; })) return "";
            const int number = std::stoi(port);
            if (number < 1 || number > 65535) return "";
            port = ':' + std::to_string(number);
        }
        unsigned char bytes[sizeof(in6_addr)]{};
        char formatted[INET6_ADDRSTRLEN]{};
        if (inet_pton(AF_INET, address.c_str(), bytes) == 1 && inet_ntop(AF_INET, bytes, formatted, sizeof(formatted)))
            return std::string(formatted) + port;
        if (inet_pton(AF_INET6, address.c_str(), bytes) == 1 && inet_ntop(AF_INET6, bytes, formatted, sizeof(formatted)))
            return '[' + std::string(formatted) + ']' + port;
        return "";
    };
    std::istringstream f(content);
    std::vector<std::string> loaded;
    std::unordered_set<std::string> seen;
    std::string line;
    std::size_t line_number = 0;
    while (std::getline(f, line)) {
        if (++line_number > 100000) throw std::runtime_error("DNS resolver file exceeds 100000 lines");
        while (!line.empty() && std::isspace(static_cast<unsigned char>(line.back())))
            line.pop_back();
        size_t start = 0;
        while (start < line.size() && std::isspace(static_cast<unsigned char>(line[start]))) start++;
        if (start > 0) line.erase(0, start);
        if (line.empty() || line[0]=='#') continue;
        const auto normalized = endpoint(line);
        if (normalized.empty()) throw std::runtime_error("Invalid DNS resolver on line " + std::to_string(line_number));
        if (seen.insert(normalized).second) loaded.push_back(normalized);
    }
    if (loaded.empty()) throw std::runtime_error("DNS resolver file contains no addresses: " + path);
    {
        size_t tested = 0;
        size_t passed = 0;
        auto healthy = filter_healthy_resolvers(loaded,
                                                CUSTOM_HEALTHCHECK_MAX_TESTED,
                                                CUSTOM_HEALTHCHECK_TARGET_HEALTHY,
                                                CUSTOM_HEALTHCHECK_CONCURRENCY,
                                                RESOLVER_HEALTH_TIMEOUT_MS,
                                                &tested,
                                                &passed);
        if (g_cancel_token.cancelled) throw std::runtime_error("DNS resolver health check cancelled");
        if (healthy.empty()) {
            {
                std::lock_guard<std::mutex> lk(g_print_mtx);
                std::cout << BLOOD_RED << "  [*] DNS resolver health: " << WHITE
                          << passed << "/" << tested
                          << BLOOD_RED << " custom resolvers passed\n" << RESET;
            }
            throw NoHealthyResolversError("No custom DNS resolver passed positive and negative health checks");
        }
        const auto final_count = healthy.size();
        {
            std::lock_guard<std::mutex> lk(custom_resolvers_mtx_);
            custom_resolvers_ = std::move(healthy);
        }
        {
            std::lock_guard<std::mutex> lk(g_print_mtx);
                std::cout << BLOOD_RED << "  [*] DNS resolver health: " << WHITE
                          << passed << "/" << tested
                          << BLOOD_RED << " custom resolvers passed, using ";
                if (final_count < passed) {
                    std::cout << WHITE << "fastest " << final_count
                              << BLOOD_RED << " healthy subset\n" << RESET;
                } else {
                    std::cout << WHITE << "all " << final_count
                              << BLOOD_RED << " passing resolvers\n" << RESET;
                }
            std::cout << BLOOD_RED << "  [+] " << WHITE << final_count
                      << BLOOD_RED << " custom resolvers loaded\n" << RESET;
        }
    }
}

std::unordered_map<std::string, DnsLookupResult>
DnsEngine::resolve_batch_checked(const std::vector<std::string>& hosts, int concurrency,
                                 int timeout_ms, int query_timeout_ms,
                                 const std::unordered_map<std::string, DnsLookupResult>* retry_previous) {
    return resolve_batch_checked_impl(hosts, concurrency, timeout_ms, query_timeout_ms, retry_previous, 1);
}

std::unordered_map<std::string, DnsLookupResult>
DnsEngine::resolve_batch_checked_impl(const std::vector<std::string>& hosts, int concurrency,
                                      int timeout_ms, int query_timeout_ms,
                                      const std::unordered_map<std::string, DnsLookupResult>* retry_previous,
                                      int resolvers_per_channel) {
    std::unordered_map<std::string, DnsLookupResult> output;
    std::vector<std::string> names;
    names.reserve(hosts.size());
    for (const auto& host : hosts) {
        DnsLookupResult initial;
        if (retry_previous) {
            const auto previous = retry_previous->find(host);
            if (previous != retry_previous->end()) initial = previous->second;
            else {
                initial.failed = initial.ipv4_failed = initial.ipv6_failed = true;
                initial.ipv4_error = initial.ipv6_error = "Missing previous DNS result for retry";
                initial.error = "A: " + initial.ipv4_error + "; AAAA: " + initial.ipv6_error;
            }
        }
        initial.ipv4_attempted = initial.ipv6_attempted = false;
        if (output.emplace(host, std::move(initial)).second) names.push_back(host);
    }
    struct HostState { CheckedFamily ipv4, ipv6; bool selected4 = false, selected6 = false;
                       bool attempted4 = false, attempted6 = false; };
    struct Query { std::size_t index; int type; };
    std::vector<HostState> states(names.size());
    std::vector<Query> queries;
    for (std::size_t i = 0; i < names.size(); ++i) {
        const auto previous = retry_previous ? retry_previous->find(names[i]) : output.end();
        const bool has_previous = retry_previous && previous != retry_previous->end();
        states[i].selected4 = !retry_previous || (has_previous && previous->second.ipv4_retryable);
        states[i].selected6 = !retry_previous || (has_previous && previous->second.ipv6_retryable);
        if (states[i].selected4) queries.push_back({i, ns_t_a});
        if (states[i].selected6) queries.push_back({i, ns_t_aaaa});
    }
    if (queries.empty()) return output;
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(std::clamp(timeout_ms, 1, 30000));
    std::vector<std::string> resolvers;
    std::string setup_error;
    if (!g_cancel_token.cancelled) {
        try { resolvers = active_resolvers(); }
        catch (const std::exception& error) { setup_error = error.what(); }
        if (resolvers.empty() && setup_error.empty()) setup_error = "No healthy DNS resolvers available";
    }
    const int total_slots = clamp_total_concurrency(concurrency);
    const int channels = std::min<int>({N_CHANNELS, total_slots, static_cast<int>(std::min<std::size_t>(queries.size(), N_CHANNELS))});
    const auto rotation = resolver_rotation_.fetch_add(1);
    std::atomic<std::size_t> next{0};
    std::atomic<bool> worker_failure{!setup_error.empty()};
    auto worker = [&](int channel_index) noexcept {
        try {
            const int slots = std::min(MAX_PER_CHANNEL_CONCURRENCY,
                total_slots / channels + (channel_index < total_slots % channels ? 1 : 0));
            std::atomic<int> pending{0};
            AresChannelGuard guard;
            ares_options options{};
            options.timeout = std::clamp(query_timeout_ms, 100, 5000);
            options.tries = 1;
            const int initialized = ares_init_options(&guard.channel, &options, ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES);
            if (initialized != ARES_SUCCESS ||
                ares_set_servers_ports_csv(guard.channel,
                    make_shard_csv(resolvers, rotation, channel_index, resolvers_per_channel).c_str()) != ARES_SUCCESS) {
                worker_failure = true;
                return;
            }
            while (!g_cancel_token.cancelled && !worker_failure && std::chrono::steady_clock::now() < deadline) {
                while (pending.load(std::memory_order_acquire) < slots && !g_cancel_token.cancelled &&
                       !worker_failure && std::chrono::steady_clock::now() < deadline) {
                    const auto query_index = next.fetch_add(1);
                    if (query_index >= queries.size()) break;
                    const auto query = queries[query_index];
                    auto& state = states[query.index];
                    auto* family = query.type == ns_t_a ? &state.ipv4 : &state.ipv6;
                    const auto key = dns_name_key(names[query.index]);
                    if (!InputGuard::is_valid_host(key) || key.find(':') != std::string::npos) {
                        family->completed = true; family->failed = true; family->error = "Invalid DNS hostname";
                        continue;
                    }
                    auto* context = new CheckedContext{family, &pending, &names[query.index], query.type};
                    if (query.type == ns_t_a) state.attempted4 = true; else state.attempted6 = true;
                    pending.fetch_add(1, std::memory_order_release);
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
                    ares_query(guard.channel, names[query.index].c_str(), ns_c_in, query.type, checked_address_callback, context);
#pragma GCC diagnostic pop
                }
                if (pending.load(std::memory_order_acquire) == 0 && next.load() >= queries.size()) break;
                poll_loop_step(guard.channel);
            }
        } catch (...) { worker_failure = true; }
    };
    std::vector<std::thread> threads;
    if (channels > 0) threads.reserve(static_cast<size_t>(channels));
    if (!g_cancel_token.cancelled && !worker_failure) {
        try {
            for (int i = 0; i < channels; ++i) threads.emplace_back(worker, i);
        } catch (...) { worker_failure = true; }
    }
    for (auto& thread : threads) if (thread.joinable()) thread.join();
    for (std::size_t i = 0; i < names.size(); ++i) {
        auto& result = output.at(names[i]);
        auto apply = [&](CheckedFamily& family, bool selected, bool attempted, bool is_v4) {
            if (!selected) return;
            auto& addresses = is_v4 ? result.ipv4 : result.ipv6;
            auto& failed = is_v4 ? result.ipv4_failed : result.ipv6_failed;
            auto& retryable = is_v4 ? result.ipv4_retryable : result.ipv6_retryable;
            auto& error = is_v4 ? result.ipv4_error : result.ipv6_error;
            auto& failure_kind = is_v4 ? result.ipv4_failure_kind : result.ipv6_failure_kind;
            (is_v4 ? result.ipv4_attempted : result.ipv6_attempted) = attempted;
            const bool expired = !family.completed && !g_cancel_token.cancelled && !worker_failure &&
                                 std::chrono::steady_clock::now() >= deadline;
            (is_v4 ? result.ipv4_deadline_exceeded : result.ipv6_deadline_exceeded) = expired;
            addresses = std::move(family.addresses);
            failed = !family.completed || family.failed;
            retryable = !g_cancel_token.cancelled && !worker_failure && (family.retryable || expired);
            error.clear();
            if (!failed) { failure_kind = DnsFailureKind::None; return; }
            if (g_cancel_token.cancelled) {
                error = "DNS lookup cancelled";
                failure_kind = DnsFailureKind::Other;
            } else if (family.completed && !family.error.empty()) {
                error = family.error;
                failure_kind = family.failure_kind != DnsFailureKind::None ? family.failure_kind : DnsFailureKind::Other;
            } else if (worker_failure) {
                error = setup_error.empty() ? "DNS worker or channel initialization failed" : setup_error;
                failure_kind = DnsFailureKind::Other;
            } else if (expired) {
                error = "DNS deadline exceeded or query was not completed";
                failure_kind = DnsFailureKind::Deadline;
            } else {
                error = family.error.empty() ? "DNS response processing failed" : family.error;
                failure_kind = DnsFailureKind::Other;
            }
        };
        apply(states[i].ipv4, states[i].selected4, states[i].attempted4, true);
        apply(states[i].ipv6, states[i].selected6, states[i].attempted6, false);
        result.failed = result.ipv4_failed || result.ipv6_failed;
        result.error.clear();
        if (result.ipv4_failed) result.error = "A: " + result.ipv4_error;
        if (result.ipv6_failed) {
            if (!result.error.empty()) result.error += "; ";
            result.error += "AAAA: " + result.ipv6_error;
        }
    }
    return output;
}

std::unordered_map<std::string, std::vector<std::string>>
DnsEngine::run_ares_batch(const std::vector<std::string>& hosts,
                           int concurrency,
                           int deadline_s)
{
    auto checked = resolve_batch_checked_impl(hosts, concurrency, std::clamp(deadline_s, 1, 30) * 1000,
                                              500, nullptr, RESOLVERS_PER_CHANNEL);
    std::unordered_map<std::string, std::vector<std::string>> output;
    for (auto& entry : checked) output.emplace(entry.first, std::move(entry.second.ipv4));
    return output;
}

static std::string doh_http_get(const std::string& url) {
    if (g_cancel_token.cancelled) return "";
    std::string body;
    CURL* c = curl_easy_init();
    if (!c) return "";
    struct curl_slist* hdrs = curl_slist_append(nullptr, "Accept: application/dns-json");
    hdrs = curl_slist_append(hdrs, "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36");
    auto cb = +[](char* p, size_t s, size_t n, void* u) -> size_t {
        auto* b = static_cast<std::string*>(u);
        const auto bytes = s * n;
        if (bytes > 256 * 1024 - std::min<std::size_t>(b->size(), 256 * 1024)) return 0;
        try { b->append(p, bytes); } catch (...) { return 0; }
        return bytes;
    };
    curl_easy_setopt(c, CURLOPT_URL,           url.c_str());
    curl_easy_setopt(c, CURLOPT_HTTPHEADER,    hdrs);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA,     &body);
    curl_easy_setopt(c, CURLOPT_TIMEOUT,       4L);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 2L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER,1L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST,2L);
    curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, +[](void*, curl_off_t, curl_off_t, curl_off_t, curl_off_t) -> int {
        return g_cancel_token.cancelled ? 1 : 0;
    });
    curl_easy_setopt(c, CURLOPT_NOSIGNAL,      1L);
    const auto code = curl_easy_perform(c);
    long http_status = 0;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &http_status);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(c);
    return code == CURLE_OK && http_status == 200 && !g_cancel_token.cancelled ? body : "";
}

static std::vector<std::string> doh_resolve_single(const std::string& host) {
    if (!InputGuard::is_valid_host(host)) return {};
    const std::vector<std::pair<std::string,std::string>> providers = {
        {"https://cloudflare-dns.com/dns-query?name="+host+"&type=A", "cloudflare"},
        {"https://dns.google/resolve?name="+host+"&type=A",           "google"},
    };
    for (auto& [url, name] : providers) {
        if (g_cancel_token.cancelled) return {};
        const auto response = doh_http_get(url);
        if (response.empty()) continue;
        auto parsed = dns_response::parse_doh_response(response, host, 1);
        if (parsed.valid && !parsed.addresses.empty()) return parsed.addresses;
    }
    return {};
}

static std::unordered_map<std::string, std::vector<std::string>>
doh_batch(const std::vector<std::string>& hosts, int max_slots)
{
    std::unordered_map<std::string, std::vector<std::string>> out;
    if (hosts.empty()) { return out; }

    std::atomic<int> next{0};
    int total = (int)hosts.size();
    std::mutex out_mtx;
    std::atomic<bool> failed{false};

    auto worker = [&]() {
        try {
        while (!failed) {
            if (g_cancel_token.cancelled) { break; }
            int idx = next.fetch_add(1, std::memory_order_relaxed);
            if (idx < 0 || idx >= total) { break; }
            const size_t uidx = static_cast<size_t>(idx);
            auto ips = doh_resolve_single(hosts[uidx]);
            if (!ips.empty()) {
                std::lock_guard<std::mutex> lk(out_mtx);
                out[hosts[uidx]] = std::move(ips);
            }
        }
        } catch (...) { failed = true; }
    };

    int nw = std::min(max_slots, std::min(total, 64));
    std::vector<std::thread> threads;
    if (nw > 0) threads.reserve(static_cast<size_t>(nw));
    try {
        for (int i = 0; i < nw; i++) { threads.emplace_back(worker); }
    } catch (...) { failed = true; }
    for (auto& t : threads) { t.join(); }

    return out;
}

static std::vector<std::string> filter_family_ips(const std::vector<std::string>& raw, bool want_v6) {
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    out.reserve(raw.size());
    for (const auto& ip : raw) {
        const bool ok = want_v6 ? InputGuard::is_valid_ipv6(ip) : InputGuard::is_valid_ipv4(ip);
        if (ok && seen.insert(ip).second) {
            out.push_back(ip);
        }
    }
    return out;
}

static bool is_localhost_domain(const std::string& host) {
    const std::string key = dns_name_key(host);
    if (key == "localhost") return true;
    constexpr const char* kSuffix = ".localhost";
    constexpr size_t kSuffixLen = 10;
    return key.size() > kSuffixLen &&
           key.compare(key.size() - kSuffixLen, kSuffixLen, kSuffix) == 0;
}

static std::vector<std::string> lookup_hosts_file(const std::string& host,
                                                  int af,
                                                  const std::string& path = "/etc/hosts") {
    if (host.empty() || host.find('\0') != std::string::npos) return {};
    if (af != AF_INET && af != AF_INET6) return {};
    const std::string target_key = dns_name_key(host);
    if (target_key.empty()) return {};

    FdGuard file(open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    if (file.get() < 0) return {};
    constexpr std::size_t maximum_bytes = 2 * 1024 * 1024;
    struct stat metadata{};
    if (fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_size < 0 || static_cast<std::uintmax_t>(metadata.st_size) > maximum_bytes) {
        return {};
    }
    std::string content;
    char buffer[4096];
    while (!g_cancel_token.cancelled) {
        const auto count = read(file.get(), buffer, sizeof(buffer));
        if (count == 0) break;
        if (count < 0) {
            if (errno == EINTR) continue;
            return {};
        }
        if (content.size() + static_cast<std::size_t>(count) > maximum_bytes) return {};
        content.append(buffer, static_cast<std::size_t>(count));
    }
    if (g_cancel_token.cancelled) return {};

    std::istringstream lines(content);
    std::string line;
    std::vector<std::string> results;
    std::unordered_set<std::string> seen;
    std::size_t line_number = 0;
    while (std::getline(lines, line)) {
        if (++line_number > 4096) break;
        const auto comment = line.find('#');
        if (comment != std::string::npos) line.resize(comment);
        std::istringstream tokens(line);
        std::string ip_token;
        if (!(tokens >> ip_token)) continue;

        bool matched = false;
        std::string alias;
        while (tokens >> alias) {
            if (dns_name_key(alias) == target_key) {
                matched = true;
                break;
            }
        }
        if (!matched) continue;

        char formatted[INET6_ADDRSTRLEN]{};
        if (af == AF_INET) {
            in_addr v4{};
            if (inet_pton(AF_INET, ip_token.c_str(), &v4) != 1 ||
                !inet_ntop(AF_INET, &v4, formatted, sizeof(formatted))) {
                continue;
            }
        } else {
            in6_addr v6{};
            if (inet_pton(AF_INET6, ip_token.c_str(), &v6) != 1 ||
                IN6_IS_ADDR_LINKLOCAL(&v6) ||
                !inet_ntop(AF_INET6, &v6, formatted, sizeof(formatted))) {
                continue;
            }
        }
        std::string normalized(formatted);
        if (seen.insert(normalized).second) {
            results.push_back(std::move(normalized));
        }
    }
    return results;
}

static std::vector<std::string> lookup_local_hosts(const std::string& host,
                                                   int af,
                                                   const std::string& path = "/etc/hosts") {
    auto found = lookup_hosts_file(host, af, path);
    if (!found.empty()) return found;
    if (is_localhost_domain(host)) {
        if (af == AF_INET) return {"127.0.0.1"};
        if (af == AF_INET6) return {"::1"};
    }
    return {};
}

static std::string lookup_reverse_hosts_file(int af,
                                             const void* addr_bytes,
                                             const std::string& path = "/etc/hosts") {
    if (!addr_bytes || (af != AF_INET && af != AF_INET6)) return {};
    FdGuard file(open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    if (file.get() < 0) return {};
    constexpr std::size_t maximum_bytes = 2U * 1024U * 1024U;
    struct stat metadata{};
    if (fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_size < 0 || static_cast<std::uintmax_t>(metadata.st_size) > maximum_bytes) {
        return {};
    }
    std::string content;
    char buffer[4096];
    while (!g_cancel_token.cancelled) {
        const auto count = read(file.get(), buffer, sizeof(buffer));
        if (count == 0) break;
        if (count < 0) {
            if (errno == EINTR) continue;
            return {};
        }
        if (content.size() + static_cast<std::size_t>(count) > maximum_bytes) return {};
        content.append(buffer, static_cast<std::size_t>(count));
    }
    if (g_cancel_token.cancelled) return {};

    std::istringstream lines(content);
    std::string line;
    std::size_t line_number = 0U;
    while (std::getline(lines, line)) {
        if (++line_number > 4096U) break;
        const auto comment = line.find('#');
        if (comment != std::string::npos) line.resize(comment);
        std::istringstream tokens(line);
        std::string ip_token;
        if (!(tokens >> ip_token)) continue;

        bool matched = false;
        if (af == AF_INET) {
            in_addr parsed{};
            if (inet_pton(AF_INET, ip_token.c_str(), &parsed) == 1 &&
                std::memcmp(&parsed, addr_bytes, sizeof(in_addr)) == 0) {
                matched = true;
            }
        } else {
            in6_addr parsed{};
            if (inet_pton(AF_INET6, ip_token.c_str(), &parsed) == 1 &&
                std::memcmp(&parsed, addr_bytes, sizeof(in6_addr)) == 0) {
                matched = true;
            }
        }
        if (!matched) continue;

        std::string alias;
        while (tokens >> alias) {
            std::string normalized = normalize_valid_ptr_target(alias);
            if (!normalized.empty()) return normalized;
        }
    }
    return {};
}

static std::string lookup_reverse_local_hosts(int af,
                                              const void* addr_bytes,
                                              const std::string& path = "/etc/hosts") {
    if (!addr_bytes || (af != AF_INET && af != AF_INET6)) return {};
    std::string found = lookup_reverse_hosts_file(af, addr_bytes, path);
    if (!found.empty()) return found;

    if (af == AF_INET) {
        uint8_t b[4]{};
        std::memcpy(b, addr_bytes, sizeof(b));
        if (b[0] == 127U) return "localhost";
        return {};
    }

    in6_addr v6{};
    std::memcpy(&v6, addr_bytes, sizeof(v6));
    in_addr mapped_v4{};
    if (is_ipv4_mapped_v6(v6, mapped_v4)) {
        found = lookup_reverse_hosts_file(AF_INET, &mapped_v4, path);
        if (!found.empty()) return found;
        uint8_t b4[4]{};
        std::memcpy(b4, &mapped_v4, sizeof(b4));
        if (b4[0] == 127U) return "localhost";
        return {};
    }
    if (IN6_IS_ADDR_LOOPBACK(&v6)) return "localhost";
    return {};
}

// ---------------------------------------------------------------------------
// Bounded system resolver (NSS) fallback.
//
// getaddrinfo() cannot be interrupted safely once it blocks in the kernel or in a
// third-party NSS module (mDNS, systemd-resolved, LDAP, NIS). Each lookup therefore
// runs on a worker thread taken from a fixed table of NssLimiter::kMaxSlots slots,
// while the caller waits in <= 25 ms slices for completion, the 2000 ms budget or
// cancellation (g_cancel_token or the calling thread's ScopedCancelToken):
//  * completed: the caller joins the worker, so no thread outlives the call;
//  * timeout or cancellation: the slot is marked abandoned and the caller returns {}
//    at once; the worker frees its addrinfo list, drops its job and marks the slot
//    finished; the next lookup joins that worker and recycles the slot;
//  * every slot held by a stuck lookup: the lookup fails at once, no new thread.
// The limiter is never destroyed, so exit() cannot run ~thread() on a joinable worker
// (std::terminate) and a late worker never touches destroyed state. NssLimiter::mtx_
// and NssLookupJob::mtx are never held together; getaddrinfo(), freeaddrinfo() and
// join() run without either of them.
// ---------------------------------------------------------------------------
namespace {

constexpr std::chrono::milliseconds kNssLookupBudget{2000};
constexpr std::chrono::milliseconds kNssWaitSlice{25};

// Test seam for the system resolver: empty functions select ::getaddrinfo and
// ::freeaddrinfo. Production code never installs hooks.
struct SystemResolveHooks {
    std::function<int(const char*, const char*, const addrinfo*, addrinfo**)> getaddrinfo_fn;
    std::function<void(addrinfo*)> freeaddrinfo_fn;
    int timeout_ms_override = 0;                // > 0 replaces kNssLookupBudget
    bool simulate_thread_start_failure = false; // worker start throws std::system_error
};

struct SystemResolveHookRegistry {
    std::mutex mtx;
    SystemResolveHooks hooks;
};

SystemResolveHookRegistry& system_resolve_hook_registry() {
    static SystemResolveHookRegistry* const registry = new SystemResolveHookRegistry(); // never destroyed
    return *registry;
}

SystemResolveHooks current_system_resolve_hooks() {
    auto& registry = system_resolve_hook_registry();
    std::lock_guard<std::mutex> lock(registry.mtx);
    return registry.hooks;
}

class ScopedSystemResolveHooks {
public:
    explicit ScopedSystemResolveHooks(SystemResolveHooks hooks) {
        auto& registry = system_resolve_hook_registry();
        std::lock_guard<std::mutex> lock(registry.mtx);
        previous_ = std::exchange(registry.hooks, std::move(hooks));
    }
    ~ScopedSystemResolveHooks() {
        auto& registry = system_resolve_hook_registry();
        std::lock_guard<std::mutex> lock(registry.mtx);
        registry.hooks = std::move(previous_);
    }
    ScopedSystemResolveHooks(const ScopedSystemResolveHooks&) = delete;
    ScopedSystemResolveHooks& operator=(const ScopedSystemResolveHooks&) = delete;

private:
    SystemResolveHooks previous_;
};

// Owns a getaddrinfo() result and releases it with the matching free function on
// every path, including exceptions thrown while the addresses are copied.
class AddrInfoList {
public:
    AddrInfoList(addrinfo* list, const SystemResolveHooks& ops) noexcept : list_(list), ops_(ops) {}
    ~AddrInfoList() {
        if (!list_) return;
        if (ops_.freeaddrinfo_fn) ops_.freeaddrinfo_fn(list_);
        else ::freeaddrinfo(list_);
    }
    AddrInfoList(const AddrInfoList&) = delete;
    AddrInfoList& operator=(const AddrInfoList&) = delete;
    const addrinfo* get() const noexcept { return list_; }

private:
    addrinfo* list_;
    const SystemResolveHooks& ops_;
};

// Runs getaddrinfo() and keeps the unique addresses of family `af` (IPv6 link-local
// excluded). Executes on an NSS worker thread without any lock held.
std::vector<std::string> nss_lookup_addresses(const std::string& host, int af,
                                              const SystemResolveHooks& ops) {
    addrinfo hints{};
    hints.ai_family = af;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = 0; // Deliberately omit AI_ADDRCONFIG so loopback/offline resolution works.
    addrinfo* raw = nullptr;
    const int rc = ops.getaddrinfo_fn ? ops.getaddrinfo_fn(host.c_str(), nullptr, &hints, &raw)
                                      : ::getaddrinfo(host.c_str(), nullptr, &hints, &raw);
    const AddrInfoList guard(raw, ops);
    if (rc != 0 || !raw) return {};

    std::vector<std::string> results;
    std::unordered_set<std::string> seen;
    for (const addrinfo* cur = guard.get(); cur != nullptr; cur = cur->ai_next) {
        if (!cur->ai_addr || cur->ai_family != af) continue;
        char formatted[INET6_ADDRSTRLEN]{};
        if (af == AF_INET) {
            if (cur->ai_addrlen < static_cast<socklen_t>(sizeof(sockaddr_in))) continue;
            const auto* sa4 = reinterpret_cast<const sockaddr_in*>(cur->ai_addr);
            if (!inet_ntop(AF_INET, &sa4->sin_addr, formatted, sizeof(formatted))) continue;
        } else {
            if (cur->ai_addrlen < static_cast<socklen_t>(sizeof(sockaddr_in6))) continue;
            const auto* sa6 = reinterpret_cast<const sockaddr_in6*>(cur->ai_addr);
            if (IN6_IS_ADDR_LINKLOCAL(&sa6->sin6_addr)) continue;
            if (!inet_ntop(AF_INET6, &sa6->sin6_addr, formatted, sizeof(formatted))) continue;
        }
        std::string normalized(formatted);
        if (seen.insert(normalized).second) {
            results.push_back(std::move(normalized));
        }
    }
    return results;
}

// One lookup shared by the waiting caller and its worker; whichever drops the last
// reference frees it. Only `done` and `results` change after construction.
struct NssLookupJob {
    NssLookupJob(std::string host_in, int af_in, SystemResolveHooks ops_in)
        : host(std::move(host_in)), af(af_in), ops(std::move(ops_in)) {}

    const std::string host;
    const int af;
    const SystemResolveHooks ops;
    std::mutex mtx;
    std::condition_variable cv;
    bool done = false;                // guarded by mtx
    std::vector<std::string> results; // guarded by mtx
};

class NssLimiter {
public:
    static constexpr std::size_t kMaxSlots = 4;

    static NssLimiter& get() {
        static NssLimiter* const instance = new NssLimiter(); // immortal: never destroyed
        return *instance;
    }

    std::vector<std::string> resolve(const std::string& host, int af, SystemResolveHooks ops);
    bool wait_for_workers(std::chrono::milliseconds max_wait);
    std::size_t count_slots(bool parked_only) const;

    NssLimiter(const NssLimiter&) = delete;
    NssLimiter& operator=(const NssLimiter&) = delete;

private:
    struct Slot {
        std::thread worker;
        bool in_use = false;    // owns a worker that is running or not yet joined
        bool abandoned = false; // the caller gave up (timeout or cancellation)
        bool finished = false;  // the worker published its result and dropped its job
    };

    NssLimiter() = default;

    static void release(Slot& slot) noexcept {
        slot.in_use = false;
        slot.abandoned = false;
        slot.finished = false;
    }

    void reap_finished();
    void run_worker(std::shared_ptr<NssLookupJob> job, std::size_t index) noexcept;

    mutable std::mutex mtx_; // guards slots_; never held together with NssLookupJob::mtx
    std::condition_variable finished_cv_;
    std::array<Slot, kMaxSlots> slots_{};
};

// Joins the workers of abandoned lookups that have finished and recycles their slots.
// A worker taken out of its slot leaves the slot in use until it is joined, so no
// other caller can reuse the slot or reap the same worker twice.
void NssLimiter::reap_finished() {
    std::array<std::thread, kMaxSlots> workers;
    std::array<bool, kMaxSlots> reaped{};
    bool any = false;
    {
        std::lock_guard<std::mutex> lock(mtx_);
        for (std::size_t i = 0; i < kMaxSlots; ++i) {
            Slot& slot = slots_[i];
            if (slot.in_use && slot.abandoned && slot.finished && slot.worker.joinable()) {
                workers[i] = std::move(slot.worker);
                reaped[i] = true;
                any = true;
            }
        }
    }
    if (!any) return;
    for (std::size_t i = 0; i < kMaxSlots; ++i) {
        if (reaped[i]) workers[i].join(); // outside mtx_: the worker has already left it
    }
    {
        std::lock_guard<std::mutex> lock(mtx_);
        for (std::size_t i = 0; i < kMaxSlots; ++i) {
            if (reaped[i]) release(slots_[i]);
        }
    }
    finished_cv_.notify_all();
}

void NssLimiter::run_worker(std::shared_ptr<NssLookupJob> job, std::size_t index) noexcept {
    std::vector<std::string> results;
    try {
        results = nss_lookup_addresses(job->host, job->af, job->ops);
    } catch (...) {
        results.clear(); // a failed copy still released the addrinfo list (AddrInfoList)
    }
    {
        std::lock_guard<std::mutex> lock(job->mtx);
        job->results = std::move(results);
        job->done = true;
    }
    job->cv.notify_all();
    job.reset(); // frees the job (hooks included) if the caller has already gone
    {
        std::lock_guard<std::mutex> lock(mtx_);
        slots_[index].finished = true;
    }
    finished_cv_.notify_all();
}

std::vector<std::string> NssLimiter::resolve(const std::string& host, int af, SystemResolveHooks ops) {
    reap_finished();
    const std::chrono::milliseconds budget = ops.timeout_ms_override > 0
        ? std::chrono::milliseconds(ops.timeout_ms_override)
        : kNssLookupBudget;
    const bool fail_thread_start = ops.simulate_thread_start_failure;
    auto job = std::make_shared<NssLookupJob>(host, af, std::move(ops));

    std::size_t index = kMaxSlots;
    {
        std::lock_guard<std::mutex> lock(mtx_);
        for (std::size_t i = 0; i < kMaxSlots; ++i) {
            if (!slots_[i].in_use) {
                index = i;
                break;
            }
        }
        // Every slot belongs to a lookup that is still stuck: refuse without a new thread.
        if (index == kMaxSlots) return {};
        Slot& slot = slots_[index];
        slot.in_use = true;
        try {
            if (fail_thread_start) {
                throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again),
                                        "simulated NSS worker start failure");
            }
            slot.worker = std::thread(&NssLimiter::run_worker, this, job, index);
        } catch (const std::system_error&) {
            release(slot); // no worker exists, so the slot is free again at once
            return {};
        } catch (const std::bad_alloc&) {
            release(slot);
            return {};
        }
    }

    const auto deadline = std::chrono::steady_clock::now() + budget;
    bool completed = false;
    std::vector<std::string> results;
    {
        std::unique_lock<std::mutex> lock(job->mtx);
        for (;;) {
            if (job->done) {
                results = std::move(job->results);
                completed = true;
                break;
            }
            if (port_is_cancelled()) break; // g_cancel_token or this thread's ScopedCancelToken
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) break;
            const std::chrono::steady_clock::duration remaining = deadline - now;
            job->cv.wait_for(lock, std::min<std::chrono::steady_clock::duration>(remaining, kNssWaitSlice));
        }
    }

    std::thread worker;
    {
        std::lock_guard<std::mutex> lock(mtx_);
        Slot& slot = slots_[index];
        if (completed || slot.finished) {
            worker = std::move(slot.worker);
        } else {
            slot.abandoned = true; // the worker is reaped by a later call once it finishes
        }
    }
    job.reset();
    if (worker.joinable()) {
        worker.join(); // outside mtx_; the worker only has to mark its slot finished
        {
            std::lock_guard<std::mutex> lock(mtx_);
            release(slots_[index]);
        }
        finished_cv_.notify_all();
    }
    if (!completed) return {};
    return results;
}

// Waits until every slot is free, reaping workers as they finish. Test-only callers.
bool NssLimiter::wait_for_workers(std::chrono::milliseconds max_wait) {
    const auto deadline = std::chrono::steady_clock::now() + max_wait;
    for (;;) {
        reap_finished();
        std::unique_lock<std::mutex> lock(mtx_);
        bool busy = false;
        for (const Slot& slot : slots_) busy = busy || slot.in_use;
        if (!busy) return true;
        if (std::chrono::steady_clock::now() >= deadline) return false;
        finished_cv_.wait_for(lock, kNssWaitSlice);
    }
}

std::size_t NssLimiter::count_slots(bool parked_only) const {
    std::lock_guard<std::mutex> lock(mtx_);
    std::size_t count = 0;
    for (const Slot& slot : slots_) {
        if (slot.in_use && (!parked_only || (slot.abandoned && slot.finished))) ++count;
    }
    return count;
}

} // namespace

// Test-only views of the NSS limiter (tests include this translation unit).
[[maybe_unused]] static bool wait_for_nss_workers_for_testing(
        std::chrono::milliseconds max_wait = std::chrono::milliseconds(5000)) {
    return NssLimiter::get().wait_for_workers(max_wait);
}
[[maybe_unused]] static std::size_t nss_inflight_count_for_testing() {
    return NssLimiter::get().count_slots(false);
}
[[maybe_unused]] static std::size_t nss_parked_count_for_testing() {
    return NssLimiter::get().count_slots(true);
}

static std::vector<std::string> system_resolve_addresses(const std::string& host, int af) {
    if (port_is_cancelled() || host.empty() || host.find('\0') != std::string::npos) return {};
    if (af != AF_INET && af != AF_INET6) return {};
    return NssLimiter::get().resolve(host, af, current_system_resolve_hooks());
}

std::vector<std::string> DnsEngine::resolve(const std::string& host) {
    if (g_cancel_token.cancelled || host.empty() || host.find('\0') != std::string::npos) return {};
    auto cached = cache_get(host);
    if (!cached.empty()) { return cached; }

    std::string query_host = host;
    if (!query_host.empty() && query_host.back() == '.') query_host.pop_back();
    if (query_host.empty() || query_host.back() == '.') return {};

    const bool custom_pool = has_custom_resolvers();
    if (!custom_pool) {
        auto local = lookup_local_hosts(query_host, AF_INET);
        if (!local.empty()) {
            cache_put(host, local);
            return local;
        }
    }

    auto res = run_ares_batch({query_host}, 4, 8);
    auto v4 = filter_family_ips(res[query_host], false);
    if (!v4.empty()) {
        cache_put(host, v4);
        return v4;
    }

    if (g_cancel_token.cancelled || custom_pool) return {};

    auto doh = filter_family_ips(doh_resolve_single(query_host), false);
    if (!doh.empty()) {
        cache_put(host, doh);
        return doh;
    }

    if (g_cancel_token.cancelled) return {};

    auto sys = system_resolve_addresses(query_host, AF_INET);
    if (!sys.empty()) {
        cache_put(host, sys);
        return sys;
    }

    return {};
}

std::vector<std::string> DnsEngine::resolve_aaaa(const std::string& host) {
    if (g_cancel_token.cancelled || host.empty() || host.find('\0') != std::string::npos) return {};
    const auto key = host + ":AAAA";
    const auto cached = cache_get(key);
    if (!cached.empty()) return cached;

    std::string query_host = host;
    if (!query_host.empty() && query_host.back() == '.') query_host.pop_back();
    if (query_host.empty() || query_host.back() == '.') return {};

    const bool custom_pool = has_custom_resolvers();
    if (!custom_pool) {
        auto local = lookup_local_hosts(query_host, AF_INET6);
        if (!local.empty()) {
            cache_put(key, local);
            return local;
        }
    }

    auto result = resolve_batch_checked_impl({query_host}, 2, 5000, 500, nullptr, RESOLVERS_PER_CHANNEL);
    auto addresses = filter_family_ips(result.at(query_host).ipv6, true);
    if (!addresses.empty()) {
        cache_put(key, addresses);
        return addresses;
    }

    if (g_cancel_token.cancelled || custom_pool) return {};

    auto sys = system_resolve_addresses(query_host, AF_INET6);
    if (!sys.empty()) {
        cache_put(key, sys);
        return sys;
    }
    return {};
}

std::string DnsEngine::resolve_cname(const std::string& host) {
    if (g_cancel_token.cancelled || !dns_response::valid_name(host)) return "";
    const auto key = host + ":CNAME";
    const auto cached = cache_get(key);
    if (!cached.empty()) return cached.front();
    const auto resolvers = active_resolvers();
    if (resolvers.empty()) return "";
    std::string cname;
    std::atomic<int> pending{0};
    AresChannelGuard guard;
    ares_options options{};
    options.timeout = 500; options.tries = 1;
    if (ares_init_options(&guard.channel, &options, ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES) != ARES_SUCCESS) return "";
    // c-ares deduplicates by IP and port, which can collapse distinct IPv6 scopes.
    const bool has_scoped_resolver = std::any_of(resolvers.begin(), resolvers.end(),
        [](const auto& resolver) { return resolver.find('%') != std::string::npos; });
    const int resolvers_per_request = has_scoped_resolver ? 1 : RESOLVERS_PER_CHANNEL;
    const auto offset = resolver_rotation_.fetch_add(static_cast<size_t>(resolvers_per_request));
    const auto servers = make_shard_csv(resolvers, offset, 0, resolvers_per_request);
    if (ares_set_servers_ports_csv(guard.channel, servers.c_str()) != ARES_SUCCESS) return "";
    auto* context = new CnameCtx{&cname, &pending, &host};
    pending = 1;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    ares_query(guard.channel, host.c_str(), ns_c_in, ns_t_cname, ares_cname_cb, context);
#pragma GCC diagnostic pop
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (pending.load(std::memory_order_acquire) && !g_cancel_token.cancelled &&
           std::chrono::steady_clock::now() < deadline) poll_loop_step(guard.channel);
    const bool completed = pending.load(std::memory_order_acquire) == 0;
    ares_destroy(guard.channel); guard.channel = nullptr;
    if (!completed || g_cancel_token.cancelled || cname.empty()) return "";
    cache_put(key, {cname});
    return cname;
}

static std::string query_ares_ptr_once(const std::vector<std::string>& resolvers,
                                       std::atomic<uint64_t>& rotation,
                                       const std::string& qname,
                                       std::chrono::steady_clock::time_point deadline,
                                       bool& negative_completed_out) {
    negative_completed_out = false;
    if (resolvers.empty() || g_cancel_token.cancelled || std::chrono::steady_clock::now() >= deadline) {
        return {};
    }
    std::string ptr_out;
    int status = ARES_ETIMEOUT;
    std::atomic<int> pending{0};
    AresChannelGuard guard;
    ares_options options{};
    options.timeout = 500;
    options.tries = 1;
    if (ares_init_options(&guard.channel, &options, ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES) != ARES_SUCCESS) {
        return {};
    }
    const bool has_scoped_resolver = std::any_of(resolvers.begin(), resolvers.end(),
        [](const auto& resolver) { return resolver.find('%') != std::string::npos; });
    const int resolvers_per_request = has_scoped_resolver ? 1 : RESOLVERS_PER_CHANNEL;
    const auto offset = rotation.fetch_add(static_cast<uint64_t>(resolvers_per_request));
    const auto servers = make_shard_csv(resolvers, offset, 0, resolvers_per_request);
    if (ares_set_servers_ports_csv(guard.channel, servers.c_str()) != ARES_SUCCESS) return {};

    auto* context = new PtrCtx{&ptr_out, &status, &pending, &qname};
    pending.store(1, std::memory_order_release);
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    ares_query(guard.channel, qname.c_str(), ns_c_in, ns_t_ptr, ares_ptr_cb, context);
#pragma GCC diagnostic pop
    while (pending.load(std::memory_order_acquire) && !g_cancel_token.cancelled &&
           std::chrono::steady_clock::now() < deadline) {
        poll_loop_step(guard.channel);
    }
    const bool completed = pending.load(std::memory_order_acquire) == 0;
    ares_destroy(guard.channel);
    guard.channel = nullptr;
    if (!completed || g_cancel_token.cancelled) return {};
    if (ptr_out.empty() && (status == ARES_SUCCESS || status == ARES_ENODATA || status == ARES_ENOTFOUND)) {
        negative_completed_out = true;
    }
    return ptr_out;
}

std::string DnsEngine::resolve_ptr(const std::string& ip) {
    if (g_cancel_token.cancelled || ip.empty() || ip.find('\0') != std::string::npos) return "";

    int af = 0;
    in_addr v4{};
    in6_addr v6{};
    char formatted[INET6_ADDRSTRLEN]{};
    if (inet_pton(AF_INET, ip.c_str(), &v4) == 1 &&
        inet_ntop(AF_INET, &v4, formatted, sizeof(formatted))) {
        af = AF_INET;
    } else if (inet_pton(AF_INET6, ip.c_str(), &v6) == 1 &&
               inet_ntop(AF_INET6, &v6, formatted, sizeof(formatted))) {
        af = AF_INET6;
    } else {
        return "";
    }

    const std::string key = std::string(formatted) + ":PTR";
    auto cached = cache_get(key);
    if (!cached.empty()) return cached.front();

    const void* addr_bytes = (af == AF_INET)
                                 ? static_cast<const void*>(&v4)
                                 : static_cast<const void*>(&v6);
    if (!has_custom_resolvers()) {
        std::string local = lookup_reverse_local_hosts(af, addr_bytes);
        if (!local.empty()) {
            cache_put(key, {local});
            return local;
        }
    }

    std::vector<std::string> resolvers;
    try {
        resolvers = active_resolvers();
    } catch (...) {
        return "";
    }
    if (resolvers.empty() || g_cancel_token.cancelled) return "";

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    const std::string qname = (af == AF_INET) ? build_ipv4_ptr_qname(v4) : build_ipv6_ptr_qname(v6);
    bool negative_completed = false;
    std::string result = query_ares_ptr_once(resolvers, resolver_rotation_, qname, deadline, negative_completed);

    if (result.empty() && af == AF_INET6 && negative_completed && !g_cancel_token.cancelled) {
        in_addr mapped_v4{};
        if (is_ipv4_mapped_v6(v6, mapped_v4)) {
            bool ignored_neg = false;
            const std::string mapped_qname = build_ipv4_ptr_qname(mapped_v4);
            result = query_ares_ptr_once(resolvers, resolver_rotation_, mapped_qname, deadline, ignored_neg);
        }
    }

    if (result.empty() || g_cancel_token.cancelled) return "";
    cache_put(key, {result});
    return result;
}

std::unordered_map<std::string, std::vector<std::string>>
DnsEngine::resolve_batch(const std::vector<std::string>& hosts, int concurrency, const std::unordered_set<std::string>* doh_allow)
{
    std::vector<std::string> uncached;
    std::unordered_map<std::string, std::vector<std::string>> out;
    out.reserve(hosts.size() * 2);

    for (auto& h : hosts) {
        auto cached = cache_get(h);
        if (!cached.empty()) {
            out[h] = std::move(cached);
        } else {
            uncached.push_back(h);
            out[h];
        }
    }

    if (uncached.empty()) { return out; }

    int n = (int)uncached.size();
    int deadline_s = (n <= 100)    ? 8 :
                     (n <= 10000)  ? 30 :
                     std::min(120, std::max(45, n / 1000 + 30));

    int effective_concurrency = clamp_total_concurrency(concurrency > 0 ? concurrency : concurrency_);
    auto fresh = run_ares_batch(uncached, effective_concurrency, deadline_s);

    std::vector<std::string> doh_queue;
    for (auto& [h, ips] : fresh) {
        if (!ips.empty()) {
            cache_put(h, ips);
            out[h] = std::move(ips);
        } else {
            if (doh_allow && doh_allow->count(h) == 0) continue;
            doh_queue.push_back(h);
        }
    }

    if (!doh_queue.empty()) {
        constexpr int DOH_CAP = 500;
        if ((int)doh_queue.size() > DOH_CAP) {
            std::lock_guard<std::mutex> lk(g_print_mtx);
            std::cout << BLOOD_RED << "  [*] DoH cascade: " << doh_queue.size()
                      << " hosts unresolved via c-ares (capped at " << DOH_CAP << ")...\n" << RESET;
            doh_queue.resize(DOH_CAP);
        } else {
            std::lock_guard<std::mutex> lk(g_print_mtx);
            std::cout << BLOOD_RED << "  [*] DoH cascade: " << doh_queue.size()
                      << " hosts unresolved via c-ares, trying DoH...\n" << RESET;
        }

        auto doh_res = doh_batch(doh_queue, 64);
        int doh_ok = 0;
        for (auto& [h, ips] : doh_res) {
            if (!ips.empty()) {
                cache_put(h, ips);
                out[h] = std::move(ips);
                doh_ok++;
            }
        }

        if (doh_ok > 0) {
            std::lock_guard<std::mutex> lk(g_print_mtx);
            std::cout << BLOOD_RED << "  [+] DoH resolved: " << doh_ok << "/"
                      << doh_queue.size() << "\n" << RESET;
        }
    }

    return out;
}

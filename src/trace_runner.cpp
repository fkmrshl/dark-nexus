#include "../include/trace_runner.hpp"
#include "../include/trace_unpriv.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>  // before linux/icmp.h, which brings in linux/if.h
#include <linux/filter.h>
#include <linux/errqueue.h>
#include <linux/icmp.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <ctime>
#include <algorithm>
#include <deque>
#include <memory>
#include <random>
#include <stdexcept>

namespace trace {
namespace {

// Owning file descriptor.
class Fd {
public:
    explicit Fd(int fd = -1) : fd_(fd) {}
    ~Fd() {
        if (fd_ >= 0) ::close(fd_);
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
    Fd& operator=(Fd&& other) noexcept {
        if (this != &other) {
            if (fd_ >= 0) ::close(fd_);
            fd_ = other.fd_;
            other.fd_ = -1;
        }
        return *this;
    }
    int get() const { return fd_; }

private:
    int fd_;
};

[[noreturn]] void throw_errno(const std::string& what, int err) {
    throw std::runtime_error(what + ": " + std::strerror(err));
}

Fd open_socket(int domain, int type, int protocol, const char* what) {
    Fd fd(::socket(domain, type | SOCK_CLOEXEC, protocol));
    if (fd.get() < 0) {
        const int err = errno;
        if (err == EPERM || err == EACCES)
            throw_errno("traceroute requires raw socket access (CAP_NET_RAW)", err);
        throw_errno(what, err);
    }
    return fd;
}

// A socket address of either family, sized for its system calls.
struct Endpoint {
    sockaddr_storage storage{};
    socklen_t length = sizeof(sockaddr_storage);
    const sockaddr* get() const { return reinterpret_cast<const sockaddr*>(&storage); }
    sockaddr* get() { return reinterpret_cast<sockaddr*>(&storage); }
};

int socket_domain(const Address& address) { return address.is_v6() ? AF_INET6 : AF_INET; }

// `addr` must not be empty: run_trace rejects such a target up front.
Endpoint endpoint(const Address& addr, std::uint16_t port) {
    Endpoint e;
    if (addr.is_v6()) {
        sockaddr_in6 sa{};
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(port);
        std::memcpy(&sa.sin6_addr, addr.bytes().data(), sizeof(sa.sin6_addr));
        std::memcpy(&e.storage, &sa, sizeof(sa));
        e.length = sizeof(sa);
    } else {
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        sa.sin_addr.s_addr = htonl(addr.v4_host());
        std::memcpy(&e.storage, &sa, sizeof(sa));
        e.length = sizeof(sa);
    }
    return e;
}

// Address and port the kernel filled in; empty for anything but IPv4 / IPv6.
Address endpoint_address(const Endpoint& e, std::uint16_t& port) {
    port = 0;
    if (e.storage.ss_family == AF_INET6 && e.length >= sizeof(sockaddr_in6)) {
        sockaddr_in6 sa{};
        std::memcpy(&sa, &e.storage, sizeof(sa));
        port = ntohs(sa.sin6_port);
        Address::Bytes bytes{};
        std::memcpy(bytes.data(), &sa.sin6_addr, bytes.size());
        return Address::v6(bytes);
    }
    if (e.storage.ss_family == AF_INET && e.length >= sizeof(sockaddr_in)) {
        sockaddr_in sa{};
        std::memcpy(&sa, &e.storage, sizeof(sa));
        port = ntohs(sa.sin_port);
        return Address::v4(ntohl(sa.sin_addr.s_addr));
    }
    return {};
}

// UDP or TCP socket of the address's family. IPv6 only: an IPv4-mapped target
// must fail as unroutable instead of silently turning into an IPv4 flow.
Fd open_port_socket(const Address& address, int type, const char* what) {
    Fd fd = open_socket(socket_domain(address), type, 0, what);
    const int on = 1;
    if (address.is_v6() && ::setsockopt(fd.get(), IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on)) != 0)
        throw_errno(what, errno);
    return fd;
}

// Source address the kernel would use for the target (no packet is sent).
Address route_source(const Address& target, std::uint16_t port) {
    Fd fd = open_port_socket(target, SOCK_DGRAM, "cannot open a UDP socket");
    const Endpoint dst = endpoint(target, port);
    if (::connect(fd.get(), dst.get(), dst.length) != 0)
        throw_errno("no route to the traceroute target", errno);
    Endpoint local;
    if (::getsockname(fd.get(), local.get(), &local.length) != 0)
        throw_errno("cannot determine the source address", errno);
    std::uint16_t ignored = 0;
    return endpoint_address(local, ignored);
}

// Binds a socket to source:0 for the whole run; its port is the probe source
// port, so no other local socket receives (or sends from) the same port.
Fd reserve_port(int type, const Address& source, std::uint16_t& port) {
    Fd fd = open_port_socket(source, type | SOCK_NONBLOCK, "cannot reserve a source port");
    const Endpoint local = endpoint(source, 0);
    if (::bind(fd.get(), local.get(), local.length) != 0) throw_errno("cannot reserve a source port", errno);
    Endpoint bound;
    if (::getsockname(fd.get(), bound.get(), &bound.length) != 0)
        throw_errno("cannot read the reserved source port", errno);
    (void)endpoint_address(bound, port);
    return fd;
}

void enable_timestamps(int fd) {
    const int on = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &on, sizeof(on));
}

void enlarge_receive_buffer(int fd) {
    const int size = 256 * 1024;  // capped by net.core.rmem_max without CAP_NET_ADMIN
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
}

// ICMP_FILTER takes the set of types to DROP.
void set_icmp_filter(int fd, std::uint8_t protocol) {
    std::uint32_t pass = (1U << kIcmpDestUnreachable) | (1U << kIcmpTimeExceeded);
    if (protocol == kProtoIcmp) pass |= 1U << kIcmpEchoReply;
    icmp_filter filter{};
    filter.data = ~pass;
    (void)::setsockopt(fd, SOL_RAW, ICMP_FILTER, &filter, sizeof(filter));
}

// ICMP6_FILTER takes the set of types to PASS.
void set_icmp6_filter(int fd, std::uint8_t protocol) {
    icmp6_filter filter{};
    ICMP6_FILTER_SETBLOCKALL(&filter);
    ICMP6_FILTER_SETPASS(kIcmp6DestUnreachable, &filter);
    ICMP6_FILTER_SETPASS(kIcmp6PacketTooBig, &filter);
    ICMP6_FILTER_SETPASS(kIcmp6TimeExceeded, &filter);
    if (protocol == kProtoIcmp) ICMP6_FILTER_SETPASS(kIcmp6EchoReply, &filter);
    (void)::setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &filter, sizeof(filter));
}

void attach_filter(int fd, sock_filter* code, std::size_t count) {
    sock_fprog program{};
    program.len = static_cast<unsigned short>(count);
    program.filter = code;
    // Without the filter the socket still works; user space filters too.
    (void)::setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program));
}

// Accepts (falls through) when the loaded port is `port`, or always for port 0.
sock_filter local_port_match(std::uint16_t port) {
    if (port == 0U) return BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0, 0, 1);
    return BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, port, 0, 1);
}

// Classic BPF over the IPv4 datagram seen by a raw TCP socket: keep only
// segments from target:remote_port to our local_port (0: to any port).
void attach_tcp_filter(int fd, const Address& target, std::uint16_t remote_port, std::uint16_t local_port) {
    sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 12),             // source address
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, target.v4_host(), 0, 6),
        BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 0),             // X = IPv4 header length
        BPF_STMT(BPF_LD | BPF_H | BPF_IND, 0),              // TCP source port
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, remote_port, 0, 3),
        BPF_STMT(BPF_LD | BPF_H | BPF_IND, 2),              // TCP destination port
        local_port_match(local_port),
        BPF_STMT(BPF_RET | BPF_K, 0xFFFF),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    attach_filter(fd, code, sizeof(code) / sizeof(code[0]));
}

// A raw IPv6 TCP socket sees the segment without the IPv6 header, so only the
// ports can be filtered here; the core checks the sender.
void attach_tcp6_filter(int fd, std::uint16_t remote_port, std::uint16_t local_port) {
    sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 0),              // TCP source port
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, remote_port, 0, 3),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2),              // TCP destination port
        local_port_match(local_port),
        BPF_STMT(BPF_RET | BPF_K, 0xFFFF),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    attach_filter(fd, code, sizeof(code) / sizeof(code[0]));
}

struct Datagram {
    enum class Status { Data, Empty, Skip };  // Empty: nothing more to read now
    Status status = Status::Empty;
    std::size_t length = 0;  // may be 0 for Data (an empty UDP reply)
    std::optional<timespec> stamp;
    Address from;            // sender
    std::uint16_t port = 0;  // its UDP port
};

// allow_truncated: a datagram larger than the buffer still counts (the UDP
// socket needs only the sender and the time, never the payload).
Datagram receive(int fd, std::uint8_t* buffer, std::size_t capacity, bool allow_truncated) {
    Datagram d;
    iovec iov{};
    iov.iov_base = buffer;
    iov.iov_len = capacity;
    alignas(cmsghdr) unsigned char control[CMSG_SPACE(sizeof(timespec)) + 64];
    msghdr msg{};
    Endpoint from;
    msg.msg_name = &from.storage;
    msg.msg_namelen = from.length;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    ssize_t n = 0;
    do {
        n = ::recvmsg(fd, &msg, MSG_DONTWAIT);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        d.status = (errno == EAGAIN || errno == EWOULDBLOCK) ? Datagram::Status::Empty : Datagram::Status::Skip;
        return d;
    }
    if ((msg.msg_flags & MSG_TRUNC) != 0 && !allow_truncated) {
        d.status = Datagram::Status::Skip;  // larger than any reply we care about
        return d;
    }
    for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c != nullptr; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMPNS &&
            c->cmsg_len >= CMSG_LEN(sizeof(timespec))) {
            timespec ts{};
            std::memcpy(&ts, CMSG_DATA(c), sizeof(ts));
            d.stamp = ts;
        }
    }
    from.length = msg.msg_namelen;
    d.from = endpoint_address(from, d.port);
    d.status = Datagram::Status::Data;
    d.length = std::min(static_cast<std::size_t>(n), capacity);  // n is the full size under MSG_TRUNC
    return d;
}

void clear_socket_error(int fd) {
    int err = 0;
    socklen_t length = sizeof(err);
    (void)::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &length);
}

std::string send_error_text(int err) {
    switch (err) {
        case EPERM:
        case EACCES:
            return std::string("probe rejected by the local firewall: ") + std::strerror(err);
        case ENETUNREACH:
        case EHOSTUNREACH:
            return std::string("no route to the target: ") + std::strerror(err);
        default:
            return std::string("cannot send probe: ") + std::strerror(err);
    }
}

// Unprivileged sockets: router errors come on the error queue, with receive
// times; the Don't Fragment rule follows the probes (path MTU needs it).
void enable_error_queue(int fd, bool v6, bool dont_fragment) {
    const int on = 1;
    if (v6) {
        if (::setsockopt(fd, IPPROTO_IPV6, IPV6_RECVERR, &on, sizeof(on)) != 0) throw_errno("cannot enable the error queue", errno);
        const int mode = dont_fragment ? IPV6_PMTUDISC_PROBE : IPV6_PMTUDISC_DONT;
        (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &mode, sizeof(mode));
        const int dont = dont_fragment ? 1 : 0;
        (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &dont, sizeof(dont));
    } else {
        if (::setsockopt(fd, IPPROTO_IP, IP_RECVERR, &on, sizeof(on)) != 0) throw_errno("cannot enable the error queue", errno);
        const int mode = dont_fragment ? IP_PMTUDISC_PROBE : IP_PMTUDISC_DONT;
        (void)::setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &mode, sizeof(mode));
    }
    enable_timestamps(fd);
    enlarge_receive_buffer(fd);
}

// An ICMP ping socket bound to the source and to `ident`, which the kernel
// puts in every echo request; another identifier is drawn while one is taken.
template <typename Draw>
Fd open_ping_socket(const Address& source, std::uint16_t& ident, Draw draw) {
    const bool v6 = source.is_v6();
    Fd fd(::socket(socket_domain(source), SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, v6 ? int{IPPROTO_ICMPV6} : int{IPPROTO_ICMP}));
    if (fd.get() < 0) {
        const int err = errno;
        if (err == EACCES || err == EPERM)
            throw_errno("ICMP without CAP_NET_RAW needs ping sockets (net.ipv4.ping_group_range must include your group); "
                        "--protocol udp needs neither",
                        err);
        throw_errno("cannot open the ICMP ping socket", err);
    }
    for (int attempt = 0; attempt < 32; ++attempt) {
        const Endpoint local = endpoint(source, ident);
        if (::bind(fd.get(), local.get(), local.length) == 0) return fd;
        if (errno != EADDRINUSE) throw_errno("cannot bind the ICMP ping socket", errno);
        ident = static_cast<std::uint16_t>(draw(1U, 0xFFFEU));
    }
    throw_errno("cannot bind the ICMP ping socket", EADDRINUSE);
}

// One probe through an unprivileged socket: only the part after the headers
// the kernel writes, with the probe's TTL / hop limit.
int send_unprivileged(int fd, const Endpoint& to, bool v6, std::uint8_t ttl, const std::uint8_t* data, std::size_t size) {
    iovec iov{};
    iov.iov_base = const_cast<std::uint8_t*>(data);
    iov.iov_len = size;
    alignas(cmsghdr) unsigned char control[CMSG_SPACE(sizeof(int))] = {};
    msghdr msg{};
    msg.msg_name = const_cast<sockaddr*>(to.get());
    msg.msg_namelen = to.length;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    cmsghdr* c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = v6 ? IPPROTO_IPV6 : IPPROTO_IP;
    c->cmsg_type = v6 ? IPV6_HOPLIMIT : IP_TTL;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    const int hops = ttl;
    std::memcpy(CMSG_DATA(c), &hops, sizeof(hops));
    // An ICMP error that is not read yet stays pending on the socket and
    // fails the next send once (and is cleared by that): the error queue keeps
    // the report itself, so send again; a real failure fails every time.
    clear_socket_error(fd);
    int err = 0;
    for (int attempt = 0; attempt < 3; ++attempt) {
        ssize_t sent = 0;
        do {
            sent = ::sendmsg(fd, &msg, 0);
        } while (sent < 0 && errno == EINTR);
        if (sent == static_cast<ssize_t>(size)) return 0;
        err = sent < 0 ? errno : EIO;
        if (err == EAGAIN || err == EWOULDBLOCK || err == ENOBUFS) break;
    }
    return err;
}

// Unprivileged UDP: every probe has a socket (and so a source port) of its
// own. Most routers quote only the UDP header, which the error queue does not
// hand out, so the socket is the only thing that names the probe.
struct ProbeSocket {
    Fd fd;
    std::vector<std::uint8_t> bytes;  // the probe as the phase built it
    TimePoint sent{};
};

// 0 and the socket, or the error.
int open_probe_socket(const Address& source, bool dont_fragment, Fd& out) {
    Fd fd(::socket(socket_domain(source), SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (fd.get() < 0) return errno;
    const int on = 1;
    if (source.is_v6() && ::setsockopt(fd.get(), IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on)) != 0) return errno;
    const Endpoint local = endpoint(source, 0);
    if (::bind(fd.get(), local.get(), local.length) != 0) return errno;
    try {
        enable_error_queue(fd.get(), source.is_v6(), dont_fragment);
    } catch (const std::runtime_error&) {
        return EINVAL;
    }
    out = std::move(fd);
    return 0;
}

// One message from a socket's error queue.
struct QueuedError {
    Datagram::Status status = Datagram::Status::Empty;
    bool icmp = false;          // reported by an ICMP / ICMPv6 message (not a local error)
    std::uint8_t type = 0;
    std::uint8_t code = 0;
    std::uint32_t info = 0;     // MTU of "fragmentation needed" / Packet Too Big
    Address offender;           // the sender of that message
    Address original;           // the destination of the datagram it reports
    std::uint16_t original_port = 0;
    std::size_t length = 0;     // quoted bytes in the buffer
    std::optional<timespec> stamp;
};

QueuedError receive_error(int fd, std::uint8_t* buffer, std::size_t capacity) {
    QueuedError e;
    iovec iov{};
    iov.iov_base = buffer;
    iov.iov_len = capacity;
    alignas(cmsghdr) unsigned char control[CMSG_SPACE(sizeof(sock_extended_err) + sizeof(sockaddr_in6)) +
                                           CMSG_SPACE(sizeof(timespec)) + 64];
    sockaddr_storage original{};  // the probe's destination
    msghdr msg{};
    msg.msg_name = &original;
    msg.msg_namelen = sizeof(original);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    ssize_t n = 0;
    do {
        n = ::recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        e.status = (errno == EAGAIN || errno == EWOULDBLOCK) ? Datagram::Status::Empty : Datagram::Status::Skip;
        return e;
    }
    // A cut control buffer may have lost the offender: not worth guessing.
    if ((msg.msg_flags & MSG_CTRUNC) != 0) {
        e.status = Datagram::Status::Skip;
        return e;
    }
    e.status = Datagram::Status::Data;
    e.length = std::min(static_cast<std::size_t>(n), capacity);
    Endpoint destination;
    destination.length = std::min(msg.msg_namelen, static_cast<socklen_t>(sizeof(destination.storage)));
    std::memcpy(&destination.storage, &original, destination.length);
    e.original = endpoint_address(destination, e.original_port);  // only the start of the quote matters
    for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c != nullptr; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMPNS && c->cmsg_len >= CMSG_LEN(sizeof(timespec))) {
            timespec ts{};
            std::memcpy(&ts, CMSG_DATA(c), sizeof(ts));
            e.stamp = ts;
            continue;
        }
        const bool v4_err = c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVERR;
        const bool v6_err = c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_RECVERR;
        if ((!v4_err && !v6_err) || c->cmsg_len < CMSG_LEN(sizeof(sock_extended_err))) continue;
        sock_extended_err ee{};
        std::memcpy(&ee, CMSG_DATA(c), sizeof(ee));
        e.icmp = ee.ee_origin == SO_EE_ORIGIN_ICMP || ee.ee_origin == SO_EE_ORIGIN_ICMP6;
        e.type = ee.ee_type;
        e.code = ee.ee_code;
        e.info = ee.ee_info;
        // SO_EE_OFFENDER: the address right after the structure.
        const std::size_t room = c->cmsg_len - CMSG_LEN(sizeof(sock_extended_err));
        Endpoint offender;
        offender.length = static_cast<socklen_t>(std::min(room, sizeof(offender.storage)));
        std::memcpy(&offender.storage, CMSG_DATA(c) + sizeof(sock_extended_err), offender.length);
        std::uint16_t ignored = 0;
        e.offender = endpoint_address(offender, ignored);
    }
    return e;
}

// Does an error on a UDP probe socket report this probe? Its destination port,
// and the payload as far as the router quoted it (most quote none), must match.
bool quotes_probe(const QueuedError& e, const std::uint8_t* quoted, const std::vector<std::uint8_t>& probe) {
    ProbeView view;
    if (!view_probe(probe.data(), probe.size(), view) || e.original_port != view.dport) return false;
    const std::size_t payload = probe.size() - view.payload;
    const std::size_t compared = std::min(e.length, payload);
    return std::equal(quoted, quoted + compared, probe.begin() + static_cast<std::ptrdiff_t>(view.payload));
}

RowReport decorate(const HopRow& row, const Enricher& enricher) {
    RowReport report;
    report.row = row;
    for (const auto& responder : row.responders) {
        ResponderInfo info;
        info.hostname = enricher.hostname(responder.addr);
        info.asn = enricher.asn_label(responder.addr);
        report.info.push_back(std::move(info));
    }
    return report;
}

bool enrichment_ready(const HopRow& row, const Enricher& enricher, TimePoint now) {
    for (const auto& responder : row.responders)
        if (!enricher.ready(responder.addr, now)) return false;
    return true;
}

// MTU of the interface that owns the source address; 0 when it is unknown. Not
// IP_MTU: that one is the kernel's cached path MTU, the thing to be measured.
std::uint32_t interface_mtu(const Address& source) {
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0) return 0;
    const std::unique_ptr<ifaddrs, decltype(&::freeifaddrs)> guard(list, &::freeifaddrs);
    for (const ifaddrs* it = list; it != nullptr; it = it->ifa_next) {
        if (it->ifa_addr == nullptr || it->ifa_name == nullptr || it->ifa_addr->sa_family != socket_domain(source) ||
            (it->ifa_flags & IFF_UP) == 0U)
            continue;
        Endpoint e;
        e.length = source.is_v6() ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
        std::memcpy(&e.storage, it->ifa_addr, e.length);
        std::uint16_t ignored = 0;
        if (endpoint_address(e, ignored) != source) continue;
        ifreq request{};
        std::strncpy(request.ifr_name, it->ifa_name, sizeof(request.ifr_name) - 1U);
        const Fd fd(::socket(socket_domain(source), SOCK_DGRAM | SOCK_CLOEXEC, 0));
        if (fd.get() < 0 || ::ioctl(fd.get(), SIOCGIFMTU, &request) != 0 || request.ifr_mtu <= 0) continue;
        return static_cast<std::uint32_t>(request.ifr_mtu);
    }
    return 0;
}

// Sends are limited by the interface MTU only: the kernel must neither refuse
// nor fragment a probe because of a path MTU it has cached for the target.
void ignore_cached_path_mtu(int fd, bool v6) {
    const int probe = v6 ? IPV6_PMTUDISC_PROBE : IP_PMTUDISC_PROBE;
    if (v6) (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &probe, sizeof(probe));
    else (void)::setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &probe, sizeof(probe));
}

// The hop that bounds the search: the destination or the last one that answered.
int last_answering_ttl(const TraceCore& core) {
    if (core.reached()) return core.dest_ttl();
    int ttl = 0;
    for (const HopRow& row : core.final_rows())
        if (!row.responders.empty()) ttl = row.ttl;
    return ttl;
}

// How long an answer to one more probe may take, judged by the finished trace.
Millis answer_wait(const TraceCore& core, Millis timeout) {
    double slowest_ms = 0;
    for (const HopRow& row : core.final_rows())
        for (const Responder& responder : row.responders) slowest_ms = std::max(slowest_ms, responder.max_ms);
    const double wait_ms = std::min(std::max(1000.0, 10.0 * slowest_ms), static_cast<double>(timeout.count()));
    return Millis(std::max<Millis::rep>(1, static_cast<Millis::rep>(wait_ms)));
}

// The phase after the hop table: which hop answers it, how long to wait. Empty
// when nothing answered the trace or the interface MTU is unknown.
std::optional<PathMtuConfig> path_mtu_config(const TraceCore& core, const CoreConfig& flow, bool udp_answered,
                                             TimePoint now) {
    PathMtuConfig config;
    config.flow = flow;
    config.ttl = last_answering_ttl(core);
    config.first_size = interface_mtu(flow.source);
    if (config.ttl == 0 || config.first_size == 0U) return std::nullopt;
    for (const HopRow& row : core.final_rows())
        if (row.ttl == config.ttl)
            for (const Responder& responder : row.responders) config.responders.push_back(responder.addr);
    config.wait = answer_wait(core, flow.timeout);
    config.spacing = Millis(static_cast<Millis::rep>(1000.0 / flow.rate));
    config.start = now;
    // Data from an open UDP port names no probe: let the trace's own come in.
    if (udp_answered) config.start += flow.timeout;
    // The target limits its port-unreachable errors (Linux: one per second after
    // a burst); without a pause this probe takes the one the next trace needs.
    else if (flow.protocol == kProtoUdp && core.reached()) config.start += std::min(Millis(1000), flow.timeout);
    return config;
}

// A source port of its own for one flow of the path search.
struct FlowPort {
    Fd fd;
    std::uint16_t port = 0;
};

// The continuous mode starts when no late answer to the phases before it can
// be mistaken for one of its own.
std::optional<MonitorConfig> monitor_config(const TraceCore& core, const TraceRequest& request, const CoreConfig& flow,
                                            bool udp_answered, TimePoint now) {
    MonitorConfig config;
    config.flow = flow;
    config.last_ttl = last_answering_ttl(core);
    config.reached = core.reached();
    config.cycles = request.cycles;
    config.start = now;
    if (config.last_ttl == 0) return std::nullopt;
    for (const HopRow& row : core.final_rows())
        if (row.ttl == config.last_ttl)
            for (const Responder& responder : row.responders) config.target_rtt_ms = responder.min_ms;
    if (udp_answered) config.start += flow.timeout;
    else if (flow.protocol == kProtoUdp && core.reached()) config.start += std::min(Millis(1000), flow.timeout);
    return config;
}

// The network is gone for now (interface down, route lost). A monitor counts
// the probe as lost and goes on: the outage is what it is there to show.
// EADDRNOTAVAIL: an IPv6 address is not usable yet right after the link is back.
bool network_down(int err) {
    return err == ENETUNREACH || err == EHOSTUNREACH || err == ENETDOWN || err == EADDRNOTAVAIL;
}

MonitorReport monitor_report(const TraceMonitor& monitor, const Enricher& enricher, TimePoint started, TimePoint now) {
    MonitorReport report;
    report.cycles = monitor.cycle();
    report.seconds = std::max(0.0, std::chrono::duration<double>(now - started).count());
    report.last_ttl = monitor.last_ttl();
    report.reached = monitor.reached();
    report.measured = monitor.measured();
    for (MonitorHop& hop : monitor.hops()) {
        if (!hop.active) continue;
        std::vector<ResponderInfo> names;
        for (const MonitorAddress& address : hop.addresses)
            names.push_back(ResponderInfo{enricher.hostname(address.addr), enricher.asn_label(address.addr)});
        report.info.push_back(std::move(names));
        report.hops.push_back(std::move(hop));
    }
    report.changes = monitor.changes();
    report.change_count = monitor.change_count();
    return report;
}

constexpr Millis kMonitorRefresh{500};
// Unprivileged UDP: probe sockets open at once, within the descriptor limit
// (64 left for the rest). The oldest gives up its late answers beyond it.
std::size_t probe_socket_cap() {
    rlimit limit{};
    if (::getrlimit(RLIMIT_NOFILE, &limit) != 0 || limit.rlim_cur == RLIM_INFINITY) return 1024;
    const rlim_t usable = limit.rlim_cur > 128U ? limit.rlim_cur - 64U : 64U;
    return static_cast<std::size_t>(std::min<rlim_t>(usable, 4096U));
}
constexpr std::size_t kDrainLimit = 256;
constexpr std::size_t kBufferSize = 65536;  // the largest datagram: answers to full-size probes

}  // namespace

void check_route(const Address& target, std::uint16_t port) { static_cast<void>(route_source(target, port)); }

// Only a refusal means no permission; another error (no descriptors left, no
// IPv6) is reported by the run itself.
bool raw_sockets_allowed(const Address& target) {
    const Fd fd(::socket(socket_domain(target), SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW));
    return fd.get() >= 0 || (errno != EPERM && errno != EACCES);
}

bool ping_sockets_allowed(const Address& target) {
    const Fd fd(::socket(socket_domain(target), SOCK_DGRAM | SOCK_CLOEXEC, target.is_v6() ? int{IPPROTO_ICMPV6} : int{IPPROTO_ICMP}));
    return fd.get() >= 0 || (errno != EPERM && errno != EACCES);
}

TraceOutcome run_trace(const TraceRequest& request, const RowSink& sink, const std::atomic<bool>& cancelled,
                       const MonitorSink& monitor_sink) {
    if (request.target.empty()) throw std::runtime_error("traceroute needs a target address");
    const bool unprivileged = request.unprivileged;
    if (unprivileged && request.protocol == kProtoTcp)
        throw std::runtime_error("TCP traceroute needs raw sockets (CAP_NET_RAW); without them use --protocol icmp or udp");
    const bool v6 = request.target.is_v6();
    const int domain = socket_domain(request.target);

    TraceOutcome outcome;
    const TimePoint started = Clock::now();

    CoreConfig cfg;
    cfg.protocol = request.protocol;
    cfg.target = request.target;
    cfg.dport = request.dport;
    cfg.max_hops = request.max_hops;
    cfg.probes = request.probes;
    cfg.window = request.window;
    cfg.probe_interval = request.probe_interval;
    cfg.rate = request.rate;
    cfg.timeout = request.timeout;
    cfg.gap_limit = request.gap_limit;
    cfg.dont_fragment = request.dont_fragment;
    cfg.real_quotes = !unprivileged;
    cfg.source = route_source(request.target, request.dport != 0U ? request.dport : 33434U);

    // Receive sockets first, so no reply can arrive before we listen.
    // Unprivileged: the ping socket needs the echo identifier, drawn below.
    Fd send_fd;
    Fd icmp_fd;
    if (!unprivileged) {
        send_fd = open_socket(domain, SOCK_RAW | SOCK_NONBLOCK, IPPROTO_RAW, "cannot open the probe socket");
        icmp_fd = open_socket(domain, SOCK_RAW | SOCK_NONBLOCK, v6 ? int{IPPROTO_ICMPV6} : int{IPPROTO_ICMP},
                              "cannot open the ICMP socket");
        if (v6) set_icmp6_filter(icmp_fd.get(), request.protocol);
        else set_icmp_filter(icmp_fd.get(), request.protocol);
        enable_timestamps(icmp_fd.get());
        enlarge_receive_buffer(icmp_fd.get());
        if (request.path_mtu) ignore_cached_path_mtu(send_fd.get(), v6);
    }

    Fd port_fd;
    Fd tcp_fd;
    if (request.protocol == kProtoUdp) {
        // Unprivileged, the probes have sockets of their own; this one only
        // gives the run its flow's source port.
        port_fd = reserve_port(SOCK_DGRAM, cfg.source, cfg.sport);
        enable_timestamps(port_fd.get());
    } else if (request.protocol == kProtoTcp) {
        port_fd = reserve_port(SOCK_STREAM, cfg.source, cfg.sport);
        tcp_fd = open_socket(domain, SOCK_RAW | SOCK_NONBLOCK, IPPROTO_TCP, "cannot open the TCP socket");
        const std::uint16_t local_port = request.find_paths ? std::uint16_t{0} : cfg.sport;
        if (v6) attach_tcp6_filter(tcp_fd.get(), request.dport, local_port);
        else attach_tcp_filter(tcp_fd.get(), request.target, request.dport, local_port);
        enable_timestamps(tcp_fd.get());
        enlarge_receive_buffer(tcp_fd.get());
    }

    // Unpredictable flow identifiers (getrandom via random_device), so an
    // off-path sender cannot forge replies that match our probes.
    std::random_device device;
    auto draw = [&device](std::uint32_t low, std::uint32_t high) {
        return std::uniform_int_distribution<std::uint32_t>(low, high)(device);
    };
    cfg.ident = static_cast<std::uint16_t>(draw(1U, 0xFFFEU));
    cfg.key_base = static_cast<std::uint16_t>(draw(1U, static_cast<std::uint32_t>(0xFFFFU - kRunKeys)));
    cfg.tcp_base = draw(0U, 0xFFFFFFFFU);
    cfg.icmp_checksum = static_cast<std::uint16_t>(draw(1U, 0xFFFEU));
    cfg.flow_label = draw(1U, kMaxFlowLabel);
    cfg.seed = (static_cast<std::uint64_t>(draw(0U, 0xFFFFFFFFU)) << 32U) | draw(0U, 0xFFFFFFFFU);
    if (unprivileged && request.protocol == kProtoIcmp) {
        icmp_fd = open_ping_socket(cfg.source, cfg.ident, draw);
        enable_error_queue(icmp_fd.get(), v6, request.dont_fragment);
    }
    const std::size_t max_probe_sockets = probe_socket_cap();
    SentProbes sent_probes;  // unprivileged ICMP: what the error queue quotes
    std::deque<ProbeSocket> probe_sockets;  // unprivileged UDP, oldest first
    // Kept for late answers as long as the core still counts them.
    const Millis probe_socket_life = request.timeout + Millis(1000);

    TraceCore core(cfg);
    Enricher enricher(request.enrich);
    outcome.enrich_error = enricher.init_error();

    const Endpoint destination = endpoint(request.target, 0);
    std::deque<HopRow> waiting;  // final rows waiting for their enrichment
    std::vector<pollfd> fds;
    std::vector<std::uint8_t> buffer(kBufferSize);
    std::optional<PathMtu> path_mtu;  // set once the trace itself is over
    bool path_mtu_decided = !request.path_mtu;
    bool udp_answered = false;
    std::optional<PathFinder> finder;  // set after the path MTU
    bool finder_decided = !request.find_paths;
    std::vector<FlowPort> flow_ports;
    std::vector<Address> path_addresses;  // waiting for their names
    std::optional<TraceMonitor> monitor;  // the last phase
    bool monitor_decided = !request.continuous;
    TimePoint monitor_started{};
    TimePoint next_refresh{};
    std::string monitor_error;

    auto start_finder = [&](TimePoint now) {
        PathFinderConfig config;
        config.flow = cfg;
        config.last_ttl = last_answering_ttl(core);
        config.reached = core.reached();
        config.wait = answer_wait(core, cfg.timeout);
        config.start = now;
        // Data from an open UDP port names no probe: let that of the phases before come in.
        if (udp_answered) config.start += config.wait;
        config.udp_data = udp_answered;
        if (config.last_ttl == 0) return;  // nothing answered the trace
        // Probe sockets change the source port with every probe: no flows to vary.
        if (unprivileged && request.protocol == kProtoUdp)
            throw std::runtime_error("the path search with UDP needs raw sockets (CAP_NET_RAW); --protocol icmp works without");
        std::vector<FlowPort> ports;
        if (request.protocol != kProtoIcmp) {
            while (ports.size() + 1U < PathFinder::kMaxFlows) {
                FlowPort flow;
                flow.fd = reserve_port(request.protocol == kProtoUdp ? SOCK_DGRAM : SOCK_STREAM, cfg.source, flow.port);
                config.sports.push_back(flow.port);
                ports.push_back(std::move(flow));
            }
        }
        finder.emplace(config);
        flow_ports = std::move(ports);
    };

    // 0 when the whole datagram was sent, otherwise the error.
    auto transmit = [&](const std::uint8_t* data, std::size_t size) {
        if (unprivileged) {
            ProbeView view;
            if (!view_probe(data, size, view) || view.dst != request.target) return EINVAL;
            const int fd = view.protocol == kProtoIcmp ? icmp_fd.get() : -1;
            if (view.protocol == kProtoUdp) {
                ProbeSocket probe;
                int err = open_probe_socket(cfg.source, request.dont_fragment, probe.fd);
                if ((err == EMFILE || err == ENFILE) && !probe_sockets.empty()) {
                    probe_sockets.pop_front();  // its late answers are given up
                    err = open_probe_socket(cfg.source, request.dont_fragment, probe.fd);
                }
                if (err != 0) return err;
                err = send_unprivileged(probe.fd.get(), endpoint(request.target, view.dport), v6, view.ttl, data + view.payload,
                                        size - view.payload);
                if (err != 0) return err;
                probe.bytes.assign(data, data + size);
                probe.sent = Clock::now();
                probe_sockets.push_back(std::move(probe));
                while (probe_sockets.size() > max_probe_sockets) probe_sockets.pop_front();
                return 0;
            }
            if (fd < 0) return EINVAL;
            (void)sent_probes.record(data, size);
            return send_unprivileged(fd, endpoint(request.target, 0), v6, view.ttl, data + view.payload, size - view.payload);
        }
        ssize_t sent = 0;
        do {
            sent = ::sendto(send_fd.get(), data, size, 0, destination.get(), destination.length);
        } while (sent < 0 && errno == EINTR);
        if (sent == static_cast<ssize_t>(size)) return 0;
        return sent < 0 ? errno : EIO;
    };
    auto transient = [](int err) { return err == EAGAIN || err == EWOULDBLOCK || err == ENOBUFS; };

    // An ICMP message as a raw socket reads it (IPv4: the whole datagram;
    // IPv6: the message, `from` its sender). Answers to the later phases go to them.
    auto handle_icmp = [&](const std::uint8_t* data, std::size_t length, const Address& from, TimePoint rx,
                           const std::optional<timespec>& stamp) {
        IcmpMessage message;
        // Without either phase the core parses alone.
        const bool parsed = (path_mtu || finder || monitor) && (v6 ? parse_icmp6_message(data, length, from, message)
                                                                   : parse_icmp_datagram(data, length, message));
        if (parsed && path_mtu && path_mtu->on_icmp(message, rx)) return;
        if (parsed && finder && finder->on_icmp(message, rx)) return;
        if (parsed && monitor && monitor->on_icmp(message, rx)) return;
        if (v6) core.on_icmp6(data, length, from, rx, stamp);
        else core.on_icmp(data, length, rx, stamp);
    };
    std::vector<std::uint8_t> rebuilt;
    // Unprivileged: the router errors a socket's error queue holds. `probe`:
    // the probe of a UDP probe socket; the ping socket's are found by their quote.
    auto drain_error_queue = [&](int fd, const std::vector<std::uint8_t>* probe) {
        for (std::size_t n = 0; n < kDrainLimit; ++n) {
            const QueuedError e = receive_error(fd, buffer.data(), buffer.size());
            if (e.status == Datagram::Status::Empty) break;
            if (e.status == Datagram::Status::Skip || !e.icmp || e.offender.family() != request.target.family()) continue;
            // An error for some other datagram of this socket or port: not a probe's.
            if (e.original != request.target || (probe != nullptr && !quotes_probe(e, buffer.data(), *probe))) {
                ++outcome.unprivileged_unmatched;
                continue;
            }
            const TimePoint rx = Clock::now();
            const auto* original =
                probe != nullptr ? probe : sent_probes.find(request.target.family(), kProtoIcmp, 0, buffer.data(), e.length);
            const bool ok = original != nullptr &&
                            (v6 ? rebuild_icmp6_error(e.type, e.code, e.info, *original, rebuilt)
                                : rebuild_icmp_error(e.offender, cfg.source, e.type, e.code, e.info, *original, rebuilt));
            if (!ok) {
                ++outcome.unprivileged_unmatched;
                continue;
            }
            handle_icmp(rebuilt.data(), rebuilt.size(), e.offender, rx, e.stamp);
        }
    };

    auto deliver_ready = [&](TimePoint now, bool force) {
        while (!waiting.empty() && (force || enrichment_ready(waiting.front(), enricher, now))) {
            if (sink) sink(decorate(waiting.front(), enricher));
            waiting.pop_front();
        }
    };

    bool interrupted = false;
    while (true) {
        TimePoint now = Clock::now();
        if (cancelled.load(std::memory_order_relaxed)) {
            interrupted = true;
            if (!monitor) core.cancel();  // Ctrl-C is the normal end of the continuous mode
            break;
        }
        core.on_timer(now);
        while (!probe_sockets.empty() && now - probe_sockets.front().sent > probe_socket_life) probe_sockets.pop_front();

        while (auto probe = core.next_probe(now)) {
            timespec tx_real{};
            const bool have_real = ::clock_gettime(CLOCK_REALTIME, &tx_real) == 0;
            const TimePoint tx = Clock::now();
            const int err = transmit(probe->packet.bytes.data(), probe->packet.length);
            if (err == 0) {
                core.on_sent(probe->index, tx, have_real ? std::optional<timespec>(tx_real) : std::nullopt);
            } else if (transient(err)) {
                core.on_send_failed(probe->index, Clock::now(), true);
            } else {
                core.fail(send_error_text(err));
                core.on_send_failed(probe->index, Clock::now(), false);
            }
            now = Clock::now();
        }

        for (const Address& addr : core.take_new_responders()) enricher.add(addr, now);
        enricher.pump(now);
        for (auto& row : core.take_completed_rows()) waiting.push_back(std::move(row));
        deliver_ready(now, false);
        if (core.finished()) {
            if (core.stop_reason() == StopReason::Error) break;
            if (!path_mtu_decided) {
                path_mtu_decided = true;
                if (const auto config = path_mtu_config(core, cfg, udp_answered, now)) path_mtu.emplace(*config);
            }
            if (path_mtu) {
                path_mtu->on_timer(now);
                while (auto probe = path_mtu->next_probe(now)) {
                    const int err = transmit(probe->packet.data(), probe->packet.size());
                    now = Clock::now();
                    if (err == 0) path_mtu->on_sent(probe->index, now);
                    else if (err == EMSGSIZE) path_mtu->on_send_too_big(probe->index, now);
                    else path_mtu->on_send_failed(probe->index, now, transient(err));
                }
            }
            const bool mtu_done = !path_mtu || path_mtu->finished();
            if (mtu_done && !finder_decided) {
                finder_decided = true;
                try {
                    start_finder(now);
                } catch (const std::runtime_error& error) {
                    outcome.paths_error = error.what();  // out of sockets or ports: the trace itself is fine
                }
            }
            if (finder) {
                finder->on_timer(now);
                while (auto probe = finder->next_probe(now)) {
                    const int err = transmit(probe->packet.bytes.data(), probe->packet.length);
                    now = Clock::now();
                    if (err == 0) finder->on_sent(probe->index, now);
                    else finder->on_send_failed(probe->index, now, transient(err));
                }
                if (finder->finished()) flow_ports.clear();  // the descriptors are free for name lookups
                for (const Address& addr : finder->take_new_addresses()) {
                    enricher.add(addr, now);
                    path_addresses.push_back(addr);
                }
            }
            const bool finder_done = !finder || finder->finished();
            if (mtu_done && finder_done && waiting.empty() && !monitor_decided) {
                monitor_decided = true;
                if (const auto config = monitor_config(core, request, cfg, udp_answered, now)) {
                    monitor.emplace(*config);
                    monitor_started = next_refresh = config->start;
                }
            }
            if (monitor) {
                monitor->on_timer(now);
                while (auto probe = monitor->next_probe(now)) {
                    const int err = transmit(probe->packet.bytes.data(), probe->packet.length);
                    now = Clock::now();
                    if (err == 0 || network_down(err)) monitor->on_sent(probe->index, now);
                    else monitor->on_send_failed(probe->index, now, transient(err));
                    if (monitor->failed()) monitor_error = send_error_text(err);
                }
                for (const Address& addr : monitor->take_new_addresses()) {
                    enricher.add(addr, now);
                    path_addresses.push_back(addr);
                }
                if (monitor_sink && now >= next_refresh) {
                    const MonitorAction action = monitor_sink(monitor_report(*monitor, enricher, monitor_started, now));
                    if (action == MonitorAction::Stop) monitor->stop();
                    if (action == MonitorAction::Reset) monitor->reset_stats();
                    next_refresh = now + kMonitorRefresh;
                }
            }
            const bool named = std::all_of(path_addresses.begin(), path_addresses.end(),
                                           [&](const Address& addr) { return enricher.ready(addr, now); });
            if (waiting.empty() && mtu_done && finder_done && (!monitor || monitor->finished()) && named) break;
        }

        TimePoint wake = now + Millis(100);
        if (!core.finished()) wake = std::min(wake, core.next_wakeup(now));
        if (path_mtu && !path_mtu->finished()) wake = std::min(wake, path_mtu->next_wakeup(now));
        if (finder && !finder->finished()) wake = std::min(wake, finder->next_wakeup(now));
        if (monitor && !monitor->finished()) wake = std::min(wake, monitor->next_wakeup(now));
        wake = std::min(wake, enricher.next_deadline(now));
        int timeout_ms = 0;
        if (wake > now) {
            const auto delta = std::chrono::ceil<Millis>(wake - now).count();
            timeout_ms = static_cast<int>(std::min<long long>(delta, 100));
        }

        fds.clear();
        if (icmp_fd.get() >= 0) fds.push_back(pollfd{icmp_fd.get(), POLLIN, 0});
        if (tcp_fd.get() >= 0) fds.push_back(pollfd{tcp_fd.get(), POLLIN, 0});
        if (port_fd.get() >= 0 && request.protocol == kProtoUdp && !unprivileged) fds.push_back(pollfd{port_fd.get(), POLLIN, 0});
        const std::size_t probe_fds = fds.size();  // unprivileged UDP probe sockets from here
        for (const ProbeSocket& probe : probe_sockets) fds.push_back(pollfd{probe.fd.get(), POLLIN, 0});
        const std::size_t trace_fds = fds.size();
        if (finder && !finder->finished() && request.protocol == kProtoUdp)
            for (const FlowPort& flow : flow_ports) fds.push_back(pollfd{flow.fd.get(), POLLIN, 0});
        const std::size_t own = fds.size();
        enricher.append_pollfds(fds);

        const int ready = ::poll(fds.data(), static_cast<nfds_t>(fds.size()), timeout_ms);
        if (ready < 0) {
            if (errno == EINTR) continue;
            core.fail(std::string("poll failed: ") + std::strerror(errno));
            break;
        }

        for (std::size_t i = 0; i < own; ++i) {
            const pollfd& p = fds[i];
            const bool probe_socket = i >= probe_fds && i < trace_fds;
            if (unprivileged && (p.revents & POLLERR) != 0 && (probe_socket || p.fd == icmp_fd.get()))
                drain_error_queue(p.fd, probe_socket ? &probe_sockets[i - probe_fds].bytes : nullptr);
            if ((p.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) clear_socket_error(p.fd);
            if ((p.revents & POLLIN) == 0) continue;
            for (std::size_t n = 0; n < kDrainLimit; ++n) {
                const bool flow_socket = i >= trace_fds;
                const bool udp_socket = flow_socket || probe_socket || (p.fd == port_fd.get() && request.protocol == kProtoUdp);
                const Datagram d = receive(p.fd, buffer.data(), buffer.size(), udp_socket);
                if (d.status == Datagram::Status::Empty) break;
                if (d.status == Datagram::Status::Skip) continue;
                const TimePoint rx = Clock::now();
                const std::size_t length = d.length;  // 0 only on the UDP socket: still a reply
                const std::uint8_t* data = buffer.data();
                // Answers to the path MTU probes are not the trace's.
                if (p.fd == icmp_fd.get()) {
                    // A ping socket reads an IPv4 Echo Reply without its IP header.
                    if (unprivileged && !v6) {
                        if (!rebuild_echo_reply(d.from, cfg.source, data, length, rebuilt)) continue;
                        handle_icmp(rebuilt.data(), rebuilt.size(), d.from, rx, d.stamp);
                    } else {
                        handle_icmp(data, length, d.from, rx, d.stamp);
                    }
                } else if (p.fd == tcp_fd.get()) {
                    TcpSegment segment;
                    const bool parsed = (path_mtu || finder || monitor) && (v6 ? parse_tcp6_segment(data, length, d.from, segment)
                                                                               : parse_tcp_datagram(data, length, segment));
                    if (parsed && path_mtu && path_mtu->on_tcp(segment, rx)) continue;
                    if (parsed && finder && finder->on_tcp(segment, rx)) continue;
                    if (parsed && monitor && monitor->on_tcp(segment, rx)) continue;
                    if (v6) core.on_tcp6(data, length, d.from, rx, d.stamp);
                    else core.on_tcp(data, length, rx, d.stamp);
                } else {
                    if (d.from == request.target && d.port == request.dport) udp_answered = true;
                    const std::uint16_t local = flow_socket ? flow_ports[i - trace_fds].port : cfg.sport;
                    // The latest phase that used the port comes first.
                    if (monitor && !flow_socket && monitor->on_udp_reply(d.from, d.port, rx)) continue;
                    if (finder && finder->on_udp_reply(d.from, d.port, local, rx)) continue;
                    if (flow_socket) continue;  // late: its flow is not the trace's
                    if (path_mtu && path_mtu->on_udp_reply(d.from, d.port, rx)) continue;
                    core.on_udp_reply(d.from, d.port, rx, d.stamp);
                }
            }
        }
        enricher.process(fds.data() + own, fds.size() - own);
    }

    // Interrupted or failed: print what exists now, without waiting for names.
    if (interrupted || core.stop_reason() == StopReason::Error) {
        for (auto& row : core.take_remaining_rows()) waiting.push_back(std::move(row));
        deliver_ready(Clock::now(), true);
    }

    outcome.reason = core.stop_reason();
    outcome.error = core.error();
    outcome.reached = core.reached();
    outcome.dest_ttl = core.dest_ttl();
    outcome.counters = core.counters();
    outcome.serial_mode = core.serial_mode();
    for (const auto& row : core.final_rows()) outcome.rows.push_back(decorate(row, enricher));
    if (finder) {
        finder->stop();  // no effect unless the run was interrupted
        outcome.paths = finder->result();
        for (const PathHop& hop : outcome.paths.hops) {
            std::vector<ResponderInfo> names;
            for (const PathNode& node : hop.nodes)
                names.push_back(ResponderInfo{enricher.hostname(node.addr), enricher.asn_label(node.addr)});
            outcome.path_info.push_back(std::move(names));
        }
    }
    if (monitor) {
        outcome.monitor = monitor_report(*monitor, enricher, monitor_started, Clock::now());
        outcome.monitor->error = monitor_error;
    }
    if (path_mtu) {
        path_mtu->stop();  // no effect unless the run was interrupted
        outcome.path_mtu = path_mtu->result();
        for (const MtuLimit& limit : outcome.path_mtu.limits) {
            for (RowReport& report : outcome.rows) {
                const auto& responders = report.row.responders;
                if (std::none_of(responders.begin(), responders.end(), [&](const Responder& r) { return r.addr == limit.from; }))
                    continue;
                const int mtu = static_cast<int>(limit.mtu);
                if (mtu != 0 && (report.row.mtu == 0 || mtu < report.row.mtu)) report.row.mtu = mtu;
                break;
            }
        }
    }
    outcome.duration_ms = std::chrono::duration<double, std::milli>(Clock::now() - started).count();
    return outcome;
}

}  // namespace trace

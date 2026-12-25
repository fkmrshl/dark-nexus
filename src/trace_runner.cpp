#include "../include/trace_runner.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>  // before linux/icmp.h, which brings in linux/if.h
#include <linux/filter.h>
#include <linux/icmp.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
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
constexpr std::size_t kDrainLimit = 256;
constexpr std::size_t kBufferSize = 65536;  // the largest datagram: answers to full-size probes

}  // namespace

void check_route(const Address& target, std::uint16_t port) { static_cast<void>(route_source(target, port)); }

TraceOutcome run_trace(const TraceRequest& request, const RowSink& sink, const std::atomic<bool>& cancelled,
                       const MonitorSink& monitor_sink) {
    if (request.target.empty()) throw std::runtime_error("traceroute needs a target address");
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
    cfg.source = route_source(request.target, request.dport != 0U ? request.dport : 33434U);

    // Receive sockets first, so no reply can arrive before we listen.
    Fd send_fd = open_socket(domain, SOCK_RAW | SOCK_NONBLOCK, IPPROTO_RAW, "cannot open the probe socket");
    Fd icmp_fd = open_socket(domain, SOCK_RAW | SOCK_NONBLOCK, v6 ? int{IPPROTO_ICMPV6} : int{IPPROTO_ICMP},
                             "cannot open the ICMP socket");
    if (v6) set_icmp6_filter(icmp_fd.get(), request.protocol);
    else set_icmp_filter(icmp_fd.get(), request.protocol);
    enable_timestamps(icmp_fd.get());
    enlarge_receive_buffer(icmp_fd.get());
    if (request.path_mtu) ignore_cached_path_mtu(send_fd.get(), v6);

    Fd port_fd;
    Fd tcp_fd;
    if (request.protocol == kProtoUdp) {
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
        ssize_t sent = 0;
        do {
            sent = ::sendto(send_fd.get(), data, size, 0, destination.get(), destination.length);
        } while (sent < 0 && errno == EINTR);
        if (sent == static_cast<ssize_t>(size)) return 0;
        return sent < 0 ? errno : EIO;
    };
    auto transient = [](int err) { return err == EAGAIN || err == EWOULDBLOCK || err == ENOBUFS; };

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
                    monitor_sink(monitor_report(*monitor, enricher, monitor_started, now));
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
        fds.push_back(pollfd{icmp_fd.get(), POLLIN, 0});
        if (tcp_fd.get() >= 0) fds.push_back(pollfd{tcp_fd.get(), POLLIN, 0});
        if (port_fd.get() >= 0 && request.protocol == kProtoUdp) fds.push_back(pollfd{port_fd.get(), POLLIN, 0});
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
            if ((p.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) clear_socket_error(p.fd);
            if ((p.revents & POLLIN) == 0) continue;
            for (std::size_t n = 0; n < kDrainLimit; ++n) {
                const bool flow_socket = i >= trace_fds;
                const bool udp_socket = flow_socket || (p.fd == port_fd.get() && request.protocol == kProtoUdp);
                const Datagram d = receive(p.fd, buffer.data(), buffer.size(), udp_socket);
                if (d.status == Datagram::Status::Empty) break;
                if (d.status == Datagram::Status::Skip) continue;
                const TimePoint rx = Clock::now();
                const std::size_t length = d.length;  // 0 only on the UDP socket: still a reply
                const std::uint8_t* data = buffer.data();
                // Answers to the path MTU probes are not the trace's.
                if (p.fd == icmp_fd.get()) {
                    IcmpMessage message;
                    // Without either phase the core parses alone.
                    const bool parsed = (path_mtu || finder || monitor) && (v6 ? parse_icmp6_message(data, length, d.from, message)
                                                                               : parse_icmp_datagram(data, length, message));
                    if (parsed && path_mtu && path_mtu->on_icmp(message, rx)) continue;
                    if (parsed && finder && finder->on_icmp(message, rx)) continue;
                    if (parsed && monitor && monitor->on_icmp(message, rx)) continue;
                    if (v6) core.on_icmp6(data, length, d.from, rx, d.stamp);
                    else core.on_icmp(data, length, rx, d.stamp);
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

#pragma once

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <functional>
#include <limits>
#include <string>
#include <thread>
#include <utility>
#include "dark_nexus.hpp"

enum class PortWaitStatus {
    Ready,
    Timeout,
    Cancelled,
    Error
};

inline thread_local const CancellationToken* g_thread_cancel_token = nullptr;

inline bool port_is_cancelled(const CancellationToken* token = nullptr) {
    if (token && token->cancelled.load(std::memory_order_relaxed)) return true;
    if (g_thread_cancel_token &&
        g_thread_cancel_token->cancelled.load(std::memory_order_relaxed)) {
        return true;
    }
    return g_cancel_token.cancelled.load(std::memory_order_relaxed);
}

struct ScopedCancelToken {
    const CancellationToken* previous;
    explicit ScopedCancelToken(const CancellationToken& token)
        : previous(g_thread_cancel_token) {
        g_thread_cancel_token = &token;
    }
    ~ScopedCancelToken() { g_thread_cancel_token = previous; }
    ScopedCancelToken(const ScopedCancelToken&) = delete;
    ScopedCancelToken& operator=(const ScopedCancelToken&) = delete;
};

// Polls `fd` in <= 25 ms slices so cancellation is observed promptly even when
// a signal lands on another thread, while retrying EINTR until `deadline`.
inline PortWaitStatus port_poll_until(int fd, short events,
                                      std::chrono::steady_clock::time_point deadline,
                                      short* revents_out = nullptr,
                                      const CancellationToken* token = nullptr) {
    if (revents_out) *revents_out = 0;
    constexpr long long kMaxSliceMs = 25;
    for (;;) {
        if (port_is_cancelled(token)) return PortWaitStatus::Cancelled;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) return PortWaitStatus::Timeout;

        const int slice_ms = static_cast<int>(std::min<long long>(remaining, kMaxSliceMs));
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = events;
        const int rc = poll(&pfd, 1, slice_ms);
        if (rc > 0) {
            if (revents_out) *revents_out = pfd.revents;
            return PortWaitStatus::Ready;
        }
        if (rc < 0) {
            if (errno == EINTR) continue;
            return PortWaitStatus::Error;
        }
    }
}

inline PortWaitStatus port_poll_for(int fd, short events, int timeout_ms,
                                    short* revents_out = nullptr,
                                    const CancellationToken* token = nullptr) {
    if (revents_out) *revents_out = 0;
    if (port_is_cancelled(token)) return PortWaitStatus::Cancelled;
    if (timeout_ms <= 0) return PortWaitStatus::Timeout;
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    return port_poll_until(fd, events, deadline, revents_out, token);
}

inline bool port_sleep_for_ms(int duration_ms,
                              const CancellationToken* token = nullptr) {
    if (port_is_cancelled(token)) return false;
    if (duration_ms <= 0) return true;
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(duration_ms);
    for (;;) {
        if (port_is_cancelled(token)) return false;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) return true;
        const auto slice = std::min<long long>(remaining, 10);
        std::this_thread::sleep_for(std::chrono::milliseconds(slice));
    }
}

struct AdaptiveConfig {
    int connect_ms;
    int banner_ms;
    int retry_count;
    int pool_size;
    int median_rtt;
};

enum class PortProbeState {
    Open,
    Closed,
    Filtered,
    OpenFiltered,
    Error,
    Cancelled
};

struct PortProbeOutcome {
    PortProbeState state = PortProbeState::Error;
    int latency_ms = -1;
    int err_code = 0;
};

inline std::pair<int, bool> port_probe_to_legacy_pair(const PortProbeOutcome& outcome) {
    if (outcome.state == PortProbeState::Open) {
        return {outcome.latency_ms, false};
    }
    if (outcome.state == PortProbeState::Filtered ||
        outcome.state == PortProbeState::OpenFiltered) {
        return {-1, true};
    }
    return {-1, false};
}

std::string port_errno_message(int err_code);
bool port_scan_is_v6(const std::string& ip);
FdGuard port_tcp_socket(const std::string& ip);
bool port_tcp_connect_to(const std::string& ip, int port, int timeout_ms, int fd);
// Sample at most the first five allowed TCP ports within a shared 1500 ms budget.
// timeout_ms is a per-probe ceiling.
AdaptiveConfig calibrate_port_target(const std::string& ip,
                                    const std::vector<int>& allowed_ports,
                                    int timeout_ms = 800);
PortProbeOutcome port_probe_connect_ex(const std::string& ip, int port, int timeout_ms, int retries);
PortProbeOutcome port_probe_syn_ex(const std::string& ip, int port, int timeout_ms, int retries);
PortProbeOutcome port_probe_udp_smart_ex(const std::string& ip, int port, int timeout_ms,
                                         std::string* response = nullptr);
std::pair<int,bool> port_probe_connect(const std::string& ip, int port, int timeout_ms, int retries);
std::pair<int,bool> port_probe_syn(const std::string& ip, int port, int timeout_ms, int retries);
std::pair<int,bool> port_probe_udp_smart(const std::string& ip, int port, int timeout_ms,
                                         std::string* response = nullptr);

struct PortConnectOps {
    virtual ~PortConnectOps() = default;
    virtual FdGuard open_nonblocking_socket(int af, int& err_out) = 0;
    virtual int start_connect(int fd, const sockaddr* addr, socklen_t len, int& err_out) = 0;
    virtual PortWaitStatus wait_connect(int fd, int timeout_ms, short& revents_out, int& err_out) = 0;
    virtual PortWaitStatus wait_connect_until(int fd, std::chrono::steady_clock::time_point deadline,
                                              short& revents_out, int& err_out) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) {
            revents_out = 0;
            err_out = 0;
            return PortWaitStatus::Timeout;
        }
        return wait_connect(fd, static_cast<int>(std::min<long long>(
            remaining, std::numeric_limits<int>::max())), revents_out, err_out);
    }
    virtual bool read_so_error(int fd, int& sockerr_out, int& err_out) = 0;
};

void port_set_connect_ops_for_testing(PortConnectOps* ops);

struct ScopedPortConnectOps {
    explicit ScopedPortConnectOps(PortConnectOps* ops) {
        port_set_connect_ops_for_testing(ops);
    }
    ~ScopedPortConnectOps() {
        port_set_connect_ops_for_testing(nullptr);
    }
    ScopedPortConnectOps(const ScopedPortConnectOps&) = delete;
    ScopedPortConnectOps& operator=(const ScopedPortConnectOps&) = delete;
};

PortWaitStatus port_udp_send_until(int fd,
                                   const void* data,
                                   size_t len,
                                   std::chrono::steady_clock::time_point deadline,
                                   int* err_out = nullptr,
                                   const CancellationToken* token = nullptr);

struct PortUdpSendOps {
    virtual ~PortUdpSendOps() = default;
    virtual ssize_t send_datagram(int fd, const void* data, size_t len, int flags, int& err_out) = 0;
    virtual PortWaitStatus wait_writable(int fd,
                                         std::chrono::steady_clock::time_point deadline,
                                         short& revents_out,
                                         int& err_out,
                                         const CancellationToken* token) = 0;
    virtual bool read_so_error(int fd, int& sockerr_out, int& err_out) = 0;
};

void port_set_udp_send_ops_for_testing(PortUdpSendOps* ops);

struct ScopedPortUdpSendOps {
    explicit ScopedPortUdpSendOps(PortUdpSendOps* ops) {
        port_set_udp_send_ops_for_testing(ops);
    }
    ~ScopedPortUdpSendOps() {
        port_set_udp_send_ops_for_testing(nullptr);
    }
    ScopedPortUdpSendOps(const ScopedPortUdpSendOps&) = delete;
    ScopedPortUdpSendOps& operator=(const ScopedPortUdpSendOps&) = delete;
};

enum class PortSynReplyKind {
    Ignore,
    OpenSynAck,
    ClosedRst
};

struct PortSynProbeSpec {
    std::array<uint8_t, 4> local_ip{};
    std::array<uint8_t, 4> remote_ip{};
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint32_t seq = 0;
};

struct PortParsedIpv4Tcp {
    std::array<uint8_t, 4> src_ip{};
    std::array<uint8_t, 4> dst_ip{};
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint32_t seq = 0;
    uint32_t ack_seq = 0;
    uint16_t window = 0;
    uint8_t flags = 0;
    uint8_t ttl = 0;
};

uint16_t port_tcp_ipv4_checksum(const std::array<uint8_t, 4>& src_ip,
                                const std::array<uint8_t, 4>& dst_ip,
                                const uint8_t* tcp_segment,
                                size_t tcp_len);
std::array<uint8_t, 20> port_build_tcp_syn_segment(const PortSynProbeSpec& spec);
std::array<uint8_t, 20> port_build_tcp_rst_segment(const PortSynProbeSpec& spec, uint32_t rst_seq);
bool port_parse_ipv4_tcp_packet(const uint8_t* frame, size_t frame_len, PortParsedIpv4Tcp& out);
PortSynReplyKind port_classify_tcp_syn_reply(const PortParsedIpv4Tcp& pkt,
                                             const PortSynProbeSpec& expected);
PortSynReplyKind port_match_tcp_syn_reply(const uint8_t* frame, size_t frame_len,
                                          const PortSynProbeSpec& expected);

void port_syn_session_acquire();
void port_syn_session_release();

struct PortSynSessionOpenResult {
    int err_code = 0;
    bool fallback_to_connect = false;
};

struct PortSynSessionGuard {
    bool active = false;
    explicit PortSynSessionGuard(bool enable = true) : active(enable) {
        if (active) port_syn_session_acquire();
    }
    ~PortSynSessionGuard() {
        if (active) port_syn_session_release();
    }
    // Keep the opened socket on this lease for the discovery workers.
    PortSynSessionOpenResult open_socket() const;
    PortSynSessionGuard(const PortSynSessionGuard&) = delete;
    PortSynSessionGuard& operator=(const PortSynSessionGuard&) = delete;
};

struct PortSynTransport {
    virtual ~PortSynTransport() = default;
    virtual FdGuard open_socket(int& err_out) = 0;
    virtual bool resolve_local_ipv4(const std::array<uint8_t, 4>& remote_ip,
                                    uint16_t dst_port,
                                    std::array<uint8_t, 4>& local_ip_out,
                                    int& err_out) = 0;
    virtual bool send_segment(int fd,
                              const std::array<uint8_t, 4>& remote_ip,
                              uint16_t dst_port,
                              const uint8_t* segment,
                              size_t segment_len,
                              int& err_out) = 0;
    virtual int poll_readable(int fd, int timeout_ms, short& revents_out);
    virtual ssize_t receive(int fd, uint8_t* buffer, size_t buffer_size);
};

void port_set_syn_transport_for_testing(PortSynTransport* transport);

struct ScopedPortSynTransport {
    explicit ScopedPortSynTransport(PortSynTransport* transport) {
        port_set_syn_transport_for_testing(transport);
    }
    ~ScopedPortSynTransport() {
        port_set_syn_transport_for_testing(nullptr);
    }
    ScopedPortSynTransport(const ScopedPortSynTransport&) = delete;
    ScopedPortSynTransport& operator=(const ScopedPortSynTransport&) = delete;
};

enum class PortSynFpPacketAction {
    Ignore,
    MatchedSynAck,
    PeerReset
};

std::string port_format_tcp_syn_os_signature(uint8_t ttl, uint16_t window);
PortSynFpPacketAction port_inspect_tcp_syn_fp_packet(
    const uint8_t* frame,
    size_t frame_len,
    const std::array<uint8_t, 4>& expected_remote_ip,
    uint16_t expected_remote_port,
    const std::array<uint8_t, 4>* expected_local_ip,
    uint16_t expected_local_port,
    std::string& signature_out);
std::string port_tcp_syn_fingerprint(const std::string& ip, int port, int timeout_ms);

void port_set_syn_sniff_factory_for_testing(std::function<FdGuard()> factory);

struct ScopedPortSynSniffFactory {
    explicit ScopedPortSynSniffFactory(std::function<FdGuard()> factory) {
        port_set_syn_sniff_factory_for_testing(std::move(factory));
    }
    ~ScopedPortSynSniffFactory() {
        port_set_syn_sniff_factory_for_testing(nullptr);
    }
    ScopedPortSynSniffFactory(const ScopedPortSynSniffFactory&) = delete;
    ScopedPortSynSniffFactory& operator=(const ScopedPortSynSniffFactory&) = delete;
};

using PortSynLocalEndpointQuery =
    std::function<int(int fd, sockaddr* addr, socklen_t* addrlen)>;

void port_set_syn_local_endpoint_query_for_testing(PortSynLocalEndpointQuery query);

struct ScopedPortSynLocalEndpointQuery {
    explicit ScopedPortSynLocalEndpointQuery(PortSynLocalEndpointQuery query) {
        port_set_syn_local_endpoint_query_for_testing(std::move(query));
    }
    ~ScopedPortSynLocalEndpointQuery() {
        port_set_syn_local_endpoint_query_for_testing(nullptr);
    }
    ScopedPortSynLocalEndpointQuery(const ScopedPortSynLocalEndpointQuery&) = delete;
    ScopedPortSynLocalEndpointQuery& operator=(const ScopedPortSynLocalEndpointQuery&) = delete;
};

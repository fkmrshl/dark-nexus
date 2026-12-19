#include "port_probe.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <csignal>
#include <cstring>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <new>
#include <pthread.h>
#include <string>
#include <sys/resource.h>
#include <unordered_map>
#include <vector>

// Loopback-only checks of the real UDP probe and the IP-family helpers.
CancellationToken g_cancel_token;

namespace {
int checks = 0, failures = 0;

void check(bool condition, const std::string& name) {
    ++checks;
    if (!condition) {
        ++failures;
        std::cerr << "FAIL: " << name << '\n';
    }
}

// Bound UDP socket on loopback. The destructor closes it.
struct UdpSocket {
    FdGuard fd{-1};
    int port = 0;
    bool open(bool v6) {
        fd = FdGuard(socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0));
        if (fd.get() < 0) return false;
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
        if (bind(fd.get(), reinterpret_cast<sockaddr*>(&ss), len) != 0) return false;
        socklen_t got = len;
        if (getsockname(fd.get(), reinterpret_cast<sockaddr*>(&ss), &got) != 0) return false;
        port = ntohs(v6 ? reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port
                        : reinterpret_cast<sockaddr_in*>(&ss)->sin_port);
        return true;
    }
    // Number of datagrams waiting right now.
    int pending() {
        int count = 0;
        char buf[2048];
        while (recv(fd.get(), buf, sizeof(buf), MSG_DONTWAIT) >= 0) ++count;
        return count;
    }
};

// Serves one UDP socket from a helper thread, replying with `reply_size` bytes or `reply_payload`.
struct Responder {
    UdpSocket socket_;
    std::atomic<bool> stop{false};
    std::atomic<int> received{0};
    std::thread worker;
    size_t reply_size = 0;
    std::string reply_payload;
    bool use_payload = false;
    bool start(bool v6, size_t reply) {
        reply_size = reply;
        use_payload = false;
        return launch(v6);
    }
    bool start_payload(bool v6, std::string payload) {
        reply_payload = std::move(payload);
        use_payload = true;
        return launch(v6);
    }
    bool launch(bool v6) {
        if (!socket_.open(v6)) return false;
        worker = std::thread([this] {
            while (!stop) {
                pollfd pfd{socket_.fd.get(), POLLIN, 0};
                if (poll(&pfd, 1, 20) <= 0) continue;
                char buf[2048];
                sockaddr_storage from{};
                socklen_t from_len = sizeof(from);
                const ssize_t n = recvfrom(socket_.fd.get(), buf, sizeof(buf), 0,
                                           reinterpret_cast<sockaddr*>(&from), &from_len);
                if (n < 0) continue;
                ++received;
                const void* data = use_payload ? static_cast<const void*>(reply_payload.data())
                                               : static_cast<const void*>(buf);
                const size_t len = use_payload ? reply_payload.size() : reply_size;
                sendto(socket_.fd.get(), data, len, 0,
                       reinterpret_cast<sockaddr*>(&from), from_len);
            }
        });
        return true;
    }
    ~Responder() {
        stop = true;
        if (worker.joinable()) worker.join();
    }
};

// A port that nothing listens on: bind, remember, close.
int closed_udp_port(bool v6) {
    UdpSocket sock;
    return sock.open(v6) ? sock.port : 0;
}

void family_helpers() {
    for (const char* ip : {"::1", "2001:db8::1", "::ffff:127.0.0.1"})
        check(port_scan_is_v6(ip), std::string("IPv6 literal: ") + ip);
    for (const char* ip : {"127.0.0.1", ":::", "", "localhost", "1::2::3"})
        check(!port_scan_is_v6(ip), std::string("not IPv6: '") + ip + "'");
}

void invalid_inputs() {
    Responder v4;
    check(v4.start(false, 4), "IPv4 fixture for invalid-input check");
    const std::pair<std::string, int> cases[] = {
        {"", v4.socket_.port}, {"not-an-ip", v4.socket_.port}, {":::", v4.socket_.port},
        {"127.0.0.1", 0}, {"127.0.0.1", 65536}, {"127.0.0.1", -1}};
    for (const auto& item : cases) {
        const auto result = port_probe_udp_smart(item.first, item.second, 100);
        check(result == std::make_pair(-1, false),
              "invalid target rejected: '" + item.first + "':" + std::to_string(item.second));
    }
    check(v4.received == 0, "invalid targets send no datagrams");
}

void family_matrix(bool v6, const char* ip) {
    const std::string label = v6 ? "IPv6 " : "IPv4 ";
    Responder reply;
    check(reply.start(v6, 4), label + "reply fixture");
    auto result = port_probe_udp_smart(ip, reply.socket_.port, 500);
    check(result.first > 0 && !result.second, label + "UDP reply is open");

    Responder empty;
    check(empty.start(v6, 0), label + "empty-reply fixture");
    result = port_probe_udp_smart(ip, empty.socket_.port, 500);
    check(result.first > 0 && !result.second, label + "0-byte UDP reply is open");

    UdpSocket silent;
    check(silent.open(v6), label + "silent fixture");
    result = port_probe_udp_smart(ip, silent.port, 150);
    check(result == std::make_pair(-1, true), label + "silent UDP port is open|filtered");
    check(silent.pending() == 1, label + "silent port received the probe");

    const int closed = closed_udp_port(v6);
    result = port_probe_udp_smart(ip, closed, 500);
    check(result == std::make_pair(-1, false), label + "ICMP port unreachable is closed");
}

// The original defect: an IPv6 target was probed through an AF_INET socket at 0.0.0.0.
void ipv4_isolation() {
    Responder v4;
    check(v4.start(false, 4), "IPv4-only fixture");
    const auto result = port_probe_udp_smart("::1", v4.socket_.port, 200);
    check(result.first <= 0, "IPv6 probe is not answered by an IPv4-only listener");
    check(v4.received == 0, "IPv6 probe sends nothing to IPv4 loopback");
}

void udp_payload_capture() {
    const std::string expected("UDP\0\x80\xffOK", 8);
    Responder binary;
    check(binary.start_payload(false, expected), "UDP payload fixture");
    std::string captured = "stale";
    auto result = port_probe_udp_smart("127.0.0.1", binary.socket_.port, 500, &captured);
    check(result.first > 0 && !result.second && captured == expected,
          "UDP probe captures exact reply payload including NUL and high bytes");

    Responder empty;
    check(empty.start(false, 0), "UDP empty-payload fixture");
    captured = "stale";
    result = port_probe_udp_smart("127.0.0.1", empty.socket_.port, 500, &captured);
    check(result.first > 0 && !result.second && captured.empty(),
          "0-byte UDP reply clears response buffer");

    UdpSocket silent;
    check(silent.open(false), "UDP silent-capture fixture");
    captured = "stale";
    result = port_probe_udp_smart("127.0.0.1", silent.port, 120, &captured);
    check(result == std::make_pair(-1, true) && captured.empty(),
          "silent UDP probe clears response buffer");

    captured = "stale";
    result = port_probe_udp_smart("127.0.0.1", closed_udp_port(false), 500, &captured);
    check(result == std::make_pair(-1, false) && captured.empty(),
          "closed UDP probe clears response buffer");

    captured = "stale";
    result = port_probe_udp_smart("not-an-ip", 53, 100, &captured);
    check(result == std::make_pair(-1, false) && captured.empty(),
          "invalid UDP target clears response buffer");
}

volatile std::sig_atomic_t usr1_seen = 0;
void handle_usr1(int) { usr1_seen = 1; }

void cancellation_checks() {
    // 1. port_poll_for cancels promptly on a blocked pipe fd via a local CancellationToken.
    {
        int pipe_fds[2] = {-1, -1};
        check(pipe(pipe_fds) == 0, "pipe created for poll cancellation test");
        FdGuard rfd(pipe_fds[0]);
        FdGuard wfd(pipe_fds[1]);
        CancellationToken local_token;
        std::thread trigger([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            local_token.cancelled.store(true, std::memory_order_relaxed);
        });
        const auto t0 = std::chrono::steady_clock::now();
        const PortWaitStatus st = port_poll_for(rfd.get(), POLLIN, 10000, nullptr, &local_token);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        trigger.join();
        check(st == PortWaitStatus::Cancelled && ms < 400,
              "port_poll_for aborts promptly on local CancellationToken");
    }

    // 2. port_poll_for retries EINTR when not cancelled and waits until deadline.
    {
        int pipe_fds[2] = {-1, -1};
        check(pipe(pipe_fds) == 0, "pipe created for EINTR test");
        FdGuard rfd(pipe_fds[0]);
        FdGuard wfd(pipe_fds[1]);
        struct sigaction act{};
        struct sigaction prev{};
        act.sa_handler = handle_usr1;
        sigemptyset(&act.sa_mask);
        act.sa_flags = 0; // Deliberately no SA_RESTART so poll() receives EINTR.
        usr1_seen = 0;
        check(sigaction(SIGUSR1, &act, &prev) == 0, "install SIGUSR1 handler");
        const pthread_t target_tid = pthread_self();
        std::thread killer([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            pthread_kill(target_tid, SIGUSR1);
        });
        CancellationToken local_token;
        const auto t0 = std::chrono::steady_clock::now();
        const PortWaitStatus st = port_poll_for(rfd.get(), POLLIN, 120, nullptr, &local_token);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        killer.join();
        sigaction(SIGUSR1, &prev, nullptr);
        check(usr1_seen == 1 && st == PortWaitStatus::Timeout && ms >= 100,
              "port_poll_for retries EINTR and completes full timeout");
    }

    // 3. port_sleep_for_ms aborts promptly when cancelled.
    {
        CancellationToken local_token;
        std::thread trigger([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            local_token.cancelled.store(true, std::memory_order_relaxed);
        });
        const auto t0 = std::chrono::steady_clock::now();
        const bool completed = port_sleep_for_ms(10000, &local_token);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        trigger.join();
        check(!completed && ms < 400, "port_sleep_for_ms aborts promptly on cancellation");
    }

    // 4. port_probe_udp_smart aborts promptly on a silent port and does not mark it filtered.
    {
        UdpSocket silent;
        check(silent.open(false), "silent UDP socket for cancellation test");
        CancellationToken local_token;
        std::thread trigger([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            local_token.cancelled.store(true, std::memory_order_relaxed);
        });
        const auto t0 = std::chrono::steady_clock::now();
        std::pair<int, bool> res;
        {
            ScopedCancelToken scope(local_token);
            res = port_probe_udp_smart("127.0.0.1", silent.port, 10000);
        }
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        trigger.join();
        check(res == std::make_pair(-1, false) && ms < 400,
              "cancelled UDP probe returns promptly without misclassifying as filtered");
    }
    g_cancel_token.cancelled.store(false, std::memory_order_relaxed);
}

uint16_t test_read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) |
                                 static_cast<uint16_t>(p[1]));
}

uint32_t test_read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

void test_write_be16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xffU);
    p[1] = static_cast<uint8_t>(v & 0xffU);
}

void test_write_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xffU);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xffU);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xffU);
    p[3] = static_cast<uint8_t>(v & 0xffU);
}

std::vector<uint8_t> build_ipv4_tcp_frame(const std::array<uint8_t, 4>& saddr,
                                          const std::array<uint8_t, 4>& daddr,
                                          uint16_t src_port,
                                          uint16_t dst_port,
                                          uint32_t seq,
                                          uint32_t ack_seq,
                                          uint8_t flags,
                                          uint8_t ihl = 5,
                                          uint8_t doff = 5,
                                          uint16_t override_tot_len = 0,
                                          uint16_t frag_field = 0,
                                          uint8_t proto = IPPROTO_TCP,
                                          uint8_t version = 4,
                                          size_t extra_padding = 0,
                                          uint8_t ttl = 64,
                                          uint16_t window = 65535) {
    const size_t ip_len = static_cast<size_t>(std::max<uint8_t>(ihl, 5)) * 4U;
    const size_t tcp_len = static_cast<size_t>(std::max<uint8_t>(doff, 5)) * 4U;
    const size_t base_total = ip_len + tcp_len;
    std::vector<uint8_t> frame(base_total + extra_padding, 0U);
    frame[0] = static_cast<uint8_t>((static_cast<unsigned int>(version) << 4U) | (ihl & 0x0fU));
    const uint16_t tot_len = override_tot_len != 0U
                                 ? override_tot_len
                                 : static_cast<uint16_t>(base_total);
    test_write_be16(&frame[2], tot_len);
    test_write_be16(&frame[6], frag_field);
    frame[8] = ttl;
    frame[9] = proto;
    std::memcpy(&frame[12], saddr.data(), 4);
    std::memcpy(&frame[16], daddr.data(), 4);

    uint8_t* tcp = &frame[ip_len];
    test_write_be16(&tcp[0], src_port);
    test_write_be16(&tcp[2], dst_port);
    test_write_be32(&tcp[4], seq);
    test_write_be32(&tcp[8], ack_seq);
    tcp[12] = static_cast<uint8_t>((doff & 0x0fU) << 4);
    tcp[13] = flags;
    test_write_be16(&tcp[14], window);
    return frame;
}

struct TcpListener {
    FdGuard fd{-1};
    int port = 0;

    bool open(bool v6, bool listen_on_socket = true) {
        fd = FdGuard(socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0));
        if (fd.get() < 0) return false;
        int one = 1;
        setsockopt(fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        const int fl = fcntl(fd.get(), F_GETFL, 0);
        if (fl >= 0) fcntl(fd.get(), F_SETFL, fl | O_NONBLOCK);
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
        if (bind(fd.get(), reinterpret_cast<sockaddr*>(&ss), len) != 0) return false;
        if (listen_on_socket && listen(fd.get(), 16) != 0) return false;
        socklen_t got = len;
        if (getsockname(fd.get(), reinterpret_cast<sockaddr*>(&ss), &got) != 0) return false;
        port = ntohs(v6 ? reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port
                        : reinterpret_cast<sockaddr_in*>(&ss)->sin_port);
        return true;
    }

    int drain_accepted() {
        int count = 0;
        for (;;) {
            const int cfd = accept(fd.get(), nullptr, nullptr);
            if (cfd < 0) break;
            ++count;
            close(cfd);
        }
        return count;
    }
};

int closed_tcp_port(bool v6) {
    TcpListener listener;
    return listener.open(v6) ? listener.port : 0;
}

void syn_wire_and_parser_checks() {
    const std::array<uint8_t, 4> local_ip{192, 0, 2, 10};
    const std::array<uint8_t, 4> remote_ip{192, 0, 2, 20};
    const PortSynProbeSpec spec{local_ip, remote_ip, 45678, 443, 0x12345678U};

    // 1. SYN segment layout and RFC 1071 checksum verification.
    auto syn_seg = port_build_tcp_syn_segment(spec);
    check(test_read_be16(&syn_seg[0]) == spec.src_port &&
          test_read_be16(&syn_seg[2]) == spec.dst_port &&
          test_read_be32(&syn_seg[4]) == spec.seq &&
          test_read_be32(&syn_seg[8]) == 0U &&
          syn_seg[12] == 0x50U && syn_seg[13] == 0x02U &&
          test_read_be16(&syn_seg[14]) == 5840U,
          "SYN segment header fields encoded in big-endian");
    check(port_tcp_ipv4_checksum(local_ip, remote_ip, syn_seg.data(), syn_seg.size()) == 0U,
          "SYN segment verifies to zero under RFC 1071 checksum");
    auto corrupted = syn_seg;
    corrupted[5] ^= 0x01U;
    check(port_tcp_ipv4_checksum(local_ip, remote_ip, corrupted.data(), corrupted.size()) != 0U,
          "bit flip in TCP segment invalidates checksum");
    const std::array<uint8_t, 4> wrong_ip{192, 0, 2, 99};
    check(port_tcp_ipv4_checksum(wrong_ip, remote_ip, syn_seg.data(), syn_seg.size()) != 0U,
          "pseudo-header IP change invalidates checksum");

    // Odd-length TCP segment checksum check (21 bytes).
    std::array<uint8_t, 21> odd_seg{};
    std::memcpy(odd_seg.data(), syn_seg.data(), 20);
    test_write_be16(&odd_seg[16], 0U);
    odd_seg[20] = 0xABU;
    const uint16_t odd_csum = port_tcp_ipv4_checksum(local_ip, remote_ip, odd_seg.data(), odd_seg.size());
    test_write_be16(&odd_seg[16], odd_csum);
    check(port_tcp_ipv4_checksum(local_ip, remote_ip, odd_seg.data(), odd_seg.size()) == 0U,
          "odd-length TCP segment checksum verifies to zero");

    // 2. RST segment layout and RFC 1071 checksum verification.
    auto rst_seg = port_build_tcp_rst_segment(spec, spec.seq + 1U);
    check(test_read_be16(&rst_seg[0]) == spec.src_port &&
          test_read_be16(&rst_seg[2]) == spec.dst_port &&
          test_read_be32(&rst_seg[4]) == spec.seq + 1U &&
          test_read_be32(&rst_seg[8]) == 0U &&
          rst_seg[12] == 0x50U && rst_seg[13] == 0x04U,
          "RST segment carries seq+1 and RST flag");
    check(port_tcp_ipv4_checksum(local_ip, remote_ip, rst_seg.data(), rst_seg.size()) == 0U,
          "RST segment verifies to zero under RFC 1071 checksum");

    // 3. ASan-tight truncated frame checks (0..39 bytes).
    const auto valid_syn_ack = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port,
        0xCAFEBABEU, spec.seq + 1U, 0x12U);
    bool all_truncated_ignored = true;
    for (size_t len = 0; len < 40U; ++len) {
        std::unique_ptr<uint8_t[]> tight(new uint8_t[std::max<size_t>(len, 1U)]);
        if (len > 0U) std::memcpy(tight.get(), valid_syn_ack.data(), len);
        if (port_match_tcp_syn_reply(tight.get(), len, spec) != PortSynReplyKind::Ignore) {
            all_truncated_ignored = false;
        }
    }
    check(all_truncated_ignored, "all truncated frames <40 bytes are ignored without OOB reads");
    check(port_match_tcp_syn_reply(valid_syn_ack.data(), valid_syn_ack.size(), spec) ==
              PortSynReplyKind::OpenSynAck,
          "valid SYN+ACK frame matches OpenSynAck");

    // 4. IPv4 options (IHL=15), TCP options (doff=6), Ethernet trailer padding.
    const auto ihl15 = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port,
        1U, spec.seq + 1U, 0x12U, 15U, 5U);
    check(ihl15.size() == 80U, "IHL=15 frame fixture is 80 bytes");
    {
        std::unique_ptr<uint8_t[]> short_ihl(new uint8_t[79]);
        std::memcpy(short_ihl.get(), ihl15.data(), 79);
        check(port_match_tcp_syn_reply(short_ihl.get(), 79, spec) == PortSynReplyKind::Ignore,
              "truncated IHL=15 frame rejected without OOB read");
    }
    check(port_match_tcp_syn_reply(ihl15.data(), ihl15.size(), spec) == PortSynReplyKind::OpenSynAck,
          "valid IHL=15 frame matches OpenSynAck");

    const auto doff6_short = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port,
        1U, spec.seq + 1U, 0x12U, 5U, 6U, 40U);
    check(port_match_tcp_syn_reply(doff6_short.data(), doff6_short.size(), spec) ==
              PortSynReplyKind::Ignore,
          "TCP doff exceeding ip_total_len rejected");
    const auto doff6_ok = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port,
        1U, spec.seq + 1U, 0x12U, 5U, 6U);
    check(port_match_tcp_syn_reply(doff6_ok.data(), doff6_ok.size(), spec) ==
              PortSynReplyKind::OpenSynAck,
          "valid TCP options (doff=6) frame matches OpenSynAck");

    const auto padded = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port,
        1U, spec.seq + 1U, 0x12U, 5U, 5U, 40U, 0U, IPPROTO_TCP, 4U, 20U);
    check(padded.size() == 60U &&
          port_match_tcp_syn_reply(padded.data(), padded.size(), spec) ==
              PortSynReplyKind::OpenSynAck,
          "Ethernet-padded 60-byte frame with tot_len=40 matches");

    // 5. Invalid IPv4/TCP header fields rejected.
    const auto bad_ver = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x12U,
        5U, 5U, 40U, 0U, IPPROTO_TCP, 6U);
    const auto bad_ihl0 = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x12U, 0U, 5U);
    const auto bad_ihl4 = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x12U, 4U, 5U);
    const auto bad_tot_small = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x12U, 5U, 5U, 39U);
    const auto bad_tot_big = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x12U, 5U, 5U, 44U);
    const auto bad_mf = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x12U, 5U, 5U, 40U, 0x2000U);
    const auto bad_frag = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x12U, 5U, 5U, 40U, 0x0001U);
    const auto bad_proto = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x12U,
        5U, 5U, 40U, 0U, IPPROTO_UDP);
    const auto bad_doff = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x12U, 5U, 4U);
    check(port_match_tcp_syn_reply(bad_ver.data(), bad_ver.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(bad_ihl0.data(), bad_ihl0.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(bad_ihl4.data(), bad_ihl4.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(bad_tot_small.data(), bad_tot_small.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(bad_tot_big.data(), bad_tot_big.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(bad_mf.data(), bad_mf.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(bad_frag.data(), bad_frag.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(bad_proto.data(), bad_proto.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(bad_doff.data(), bad_doff.size(), spec) == PortSynReplyKind::Ignore,
          "malformed IPv4 version/IHL/tot_len/fragments/protocol/doff all rejected");

    // 6. Spoofing and sequence/flag correlation checks.
    const auto wrong_saddr = build_ipv4_tcp_frame(
        wrong_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x12U);
    const auto wrong_daddr = build_ipv4_tcp_frame(
        remote_ip, wrong_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x12U);
    const auto wrong_sport = build_ipv4_tcp_frame(
        remote_ip, local_ip, 80, spec.src_port, 1U, spec.seq + 1U, 0x12U);
    const auto wrong_dport = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, 45679, 1U, spec.seq + 1U, 0x12U);
    const auto wrong_ack0 = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq, 0x12U);
    const auto wrong_ack2 = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 2U, 0x12U);
    const auto syn_ack_rst = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x16U);
    const auto syn_ack_fin = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x13U);
    const auto bare_syn = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x02U);
    const auto bare_ack = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0x10U);
    const auto bad_rst_ack = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 0U, spec.seq + 2U, 0x14U);
    check(port_match_tcp_syn_reply(wrong_saddr.data(), wrong_saddr.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(wrong_daddr.data(), wrong_daddr.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(wrong_sport.data(), wrong_sport.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(wrong_dport.data(), wrong_dport.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(wrong_ack0.data(), wrong_ack0.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(wrong_ack2.data(), wrong_ack2.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(syn_ack_rst.data(), syn_ack_rst.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(syn_ack_fin.data(), syn_ack_fin.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(bare_syn.data(), bare_syn.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(bare_ack.data(), bare_ack.size(), spec) == PortSynReplyKind::Ignore &&
          port_match_tcp_syn_reply(bad_rst_ack.data(), bad_rst_ack.size(), spec) == PortSynReplyKind::Ignore,
          "spoofed IPs, mismatched ports, wrong ack_seq, and invalid flag mixes ignored");

    const auto valid_rst = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 0U, spec.seq + 1U, 0x14U);
    check(port_match_tcp_syn_reply(valid_rst.data(), valid_rst.size(), spec) == PortSynReplyKind::ClosedRst,
          "valid RST+ACK with matching ack_seq returns ClosedRst");

    const auto ecn_syn_ack = build_ipv4_tcp_frame(
        remote_ip, local_ip, spec.dst_port, spec.src_port, 1U, spec.seq + 1U, 0xD2U);
    check(port_match_tcp_syn_reply(ecn_syn_ack.data(), ecn_syn_ack.size(), spec) ==
              PortSynReplyKind::OpenSynAck,
          "ECN SYN+ACK (ECE+CWR) matches OpenSynAck");

    PortSynProbeSpec wrap_spec = spec;
    wrap_spec.seq = 0xffffffffU;
    const auto wrap_syn_ack = build_ipv4_tcp_frame(
        remote_ip, local_ip, wrap_spec.dst_port, wrap_spec.src_port, 1U, 0U, 0x12U);
    check(port_match_tcp_syn_reply(wrap_syn_ack.data(), wrap_syn_ack.size(), wrap_spec) ==
              PortSynReplyKind::OpenSynAck,
          "32-bit sequence wraparound (0xffffffff + 1 == 0) matches OpenSynAck");
}

struct SocketpairSynTransport : PortSynTransport {
    FdGuard scanner_fd{-1};
    FdGuard peer_fd{-1};
    std::array<uint8_t, 4> local_ip{127, 0, 0, 1};
    std::atomic<int> open_socket_calls{0};
    std::atomic<int> resolve_route_calls{0};
    std::atomic<int> send_calls{0};
    int inject_open_errno = 0;
    bool fail_route = false;

    bool init() {
        int fds[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) != 0) return false;
        scanner_fd = FdGuard(fds[0]);
        peer_fd = FdGuard(fds[1]);
        const int fl0 = fcntl(scanner_fd.get(), F_GETFL, 0);
        if (fl0 >= 0) fcntl(scanner_fd.get(), F_SETFL, fl0 | O_NONBLOCK);
        const int fl1 = fcntl(peer_fd.get(), F_GETFL, 0);
        if (fl1 >= 0) fcntl(peer_fd.get(), F_SETFL, fl1 | O_NONBLOCK);
        return true;
    }

    void drain_all() {
        uint8_t buf[2048];
        while (recv(scanner_fd.get(), buf, sizeof(buf), MSG_DONTWAIT) > 0) {}
        while (recv(peer_fd.get(), buf, sizeof(buf), MSG_DONTWAIT) > 0) {}
    }

    FdGuard open_socket(int& err_out) override {
        ++open_socket_calls;
        if (inject_open_errno != 0) {
            err_out = inject_open_errno;
            return FdGuard(-1);
        }
        err_out = 0;
        const int dup_fd = dup(scanner_fd.get());
        if (dup_fd < 0) {
            err_out = errno;
            return FdGuard(-1);
        }
        const int fl = fcntl(dup_fd, F_GETFL, 0);
        if (fl >= 0) fcntl(dup_fd, F_SETFL, fl | O_NONBLOCK);
        return FdGuard(dup_fd);
    }

    bool resolve_local_ipv4(const std::array<uint8_t, 4>&,
                            uint16_t,
                            std::array<uint8_t, 4>& local_ip_out,
                            int& err_out) override {
        ++resolve_route_calls;
        if (fail_route) {
            err_out = ENETUNREACH;
            return false;
        }
        err_out = 0;
        local_ip_out = local_ip;
        return true;
    }

    bool send_segment(int fd,
                      const std::array<uint8_t, 4>&,
                      uint16_t,
                      const uint8_t* segment,
                      size_t segment_len,
                      int& err_out) override {
        ++send_calls;
        ssize_t n = -1;
        do {
            n = send(fd, segment, segment_len, MSG_NOSIGNAL);
        } while (n < 0 && errno == EINTR);
        if (n < 0 || static_cast<size_t>(n) != segment_len) {
            err_out = errno;
            return false;
        }
        err_out = 0;
        return true;
    }

    void inject_frame(const std::vector<uint8_t>& frame) {
        (void)send(peer_fd.get(), frame.data(), frame.size(), MSG_NOSIGNAL);
    }
};

struct FaultingSynTransport final : SocketpairSynTransport {
    int leased_fd = -1;
    int poll_error = 0;
    short poll_events = 0;
    int receive_error_after = 0;
    int receive_error = 0;
    bool throw_on_receive = false;
    bool reply_to_syn = false;
    std::function<void()> before_poll;
    std::function<void(uint16_t)> on_syn;

    FdGuard open_socket(int& err_out) override {
        FdGuard fd = SocketpairSynTransport::open_socket(err_out);
        leased_fd = fd.get();
        return fd;
    }

    int poll_readable(int fd, int timeout_ms, short& events) override {
        if (before_poll) before_poll();
        if (poll_error != 0) {
            errno = std::exchange(poll_error, 0);
            return -1;
        }
        if (poll_events != 0) {
            events = std::exchange(poll_events, 0);
            return 1;
        }
        return PortSynTransport::poll_readable(fd, timeout_ms, events);
    }

    ssize_t receive(int fd, uint8_t* buffer, size_t buffer_size) override {
        if (receive_error_after > 0) {
            --receive_error_after;
        } else {
            if (std::exchange(throw_on_receive, false)) throw std::bad_alloc();
            if (receive_error != 0) {
                errno = std::exchange(receive_error, 0);
                return -1;
            }
        }
        return PortSynTransport::receive(fd, buffer, buffer_size);
    }

    bool send_segment(int, const std::array<uint8_t, 4>& remote_ip, uint16_t dst_port,
                      const uint8_t* segment, size_t segment_len, int& err_out) override {
        err_out = 0;
        if (segment_len == 20 && segment[13] == 0x02U) {
            ++send_calls;
            if (on_syn) on_syn(dst_port);
            if (reply_to_syn) {
                inject_frame(build_ipv4_tcp_frame(remote_ip, local_ip, dst_port,
                                                  test_read_be16(segment), 1U,
                                                  test_read_be32(segment + 4) + 1U, 0x12U));
            }
        }
        return true;
    }
};

void syn_receive_failure_checks() {
    FaultingSynTransport transport;
    if (!transport.init()) {
        check(false, "socketpair init for SYN receiver faults");
        return;
    }
    ScopedPortSynTransport scope(&transport);
    const auto probe = [&] { return port_probe_syn_ex("127.0.0.1", 8080, 100, 0); };
    const auto expect_error = [&](int error, const char* description) {
        try {
            const auto outcome = probe();
            check(outcome.state == PortProbeState::Error && outcome.err_code == error, description);
        } catch (const std::bad_alloc&) {
            check(false, description);
        }
    };
    const auto expect_recovery = [&] {
        transport.reply_to_syn = true;
        check(probe().state == PortProbeState::Open, "next SYN probe matches a reply on the same socket");
        transport.reply_to_syn = false;
    };

    {
        PortSynSessionGuard session;
        check(session.open_socket().err_code == 0, "SYN receiver fault tests hold one shared socket");

        transport.poll_error = ENOMEM;
        expect_error(ENOMEM, "raw poll failure returns Error(ENOMEM)");
        expect_recovery();

        transport.poll_events = POLLNVAL;
        expect_error(EBADF, "raw POLLNVAL returns Error(EBADF)");
        expect_recovery();

        transport.poll_events = POLLHUP;
        expect_error(ENOTCONN, "raw POLLHUP returns Error(ENOTCONN)");
        expect_recovery();

        transport.poll_events = POLLERR;
        expect_error(EIO, "raw POLLERR without SO_ERROR returns Error(EIO)");
        expect_recovery();

        transport.poll_events = POLLIN;
        transport.receive_error = EIO;
        expect_error(EIO, "raw recv failure returns Error(EIO)");
        expect_recovery();

        transport.reply_to_syn = true;
        transport.receive_error_after = 1;
        transport.receive_error = EIO;
        check(probe().state == PortProbeState::Open, "reply matched before a recv fault remains open");
        transport.reply_to_syn = false;
        transport.poll_events = POLLIN;
        transport.receive_error = EAGAIN;
        check(probe().state == PortProbeState::Filtered, "EAGAIN followed by silence remains a timeout");

        transport.poll_error = EINTR;
        transport.receive_error = EINTR;
        expect_recovery();

        transport.poll_events = POLLIN;
        transport.throw_on_receive = true;
        expect_error(ENOMEM, "bad_alloc in the raw receive path returns Error(ENOMEM)");
        expect_recovery();
        check(transport.open_socket_calls == 1, "raw receive faults and recovery used one socket");
    }
    check(transport.leased_fd >= 0 && fcntl(transport.leased_fd, F_GETFD) == -1 && errno == EBADF,
          "ending the SYN session after a receiver fault releases its descriptor");

    PortSynSessionGuard next_session;
    expect_recovery();
    check(transport.open_socket_calls == 2, "new SYN session opens a socket after receive faults");
}

void syn_shared_receive_failure_check() {
    FaultingSynTransport transport;
    if (!transport.init()) {
        check(false, "socketpair init for shared SYN receiver fault");
        return;
    }
    ScopedPortSynTransport scope(&transport);
    PortSynSessionGuard session;
    std::promise<void> reader_active;
    std::promise<void> waiter_registered;
    auto active = reader_active.get_future();
    auto registered = waiter_registered.get_future();
    constexpr uint16_t waiter_port = 8081;
    transport.on_syn = [&](uint16_t port) {
        if (port == waiter_port && transport.send_calls == 2) waiter_registered.set_value();
    };
    bool first_poll = true; // Accessed only by the reader holding the demuxer lock.
    bool waiter_seen = false;
    transport.before_poll = [&] {
        if (!std::exchange(first_poll, false)) return;
        reader_active.set_value();
        waiter_seen = registered.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
    };
    transport.poll_error = EIO;
    auto reader = std::async(std::launch::async, [] {
        return port_probe_syn_ex("127.0.0.1", 8080, 500, 2);
    });
    const auto reader_ready = active.wait_for(std::chrono::seconds(2));
    const auto waiter = port_probe_syn_ex("127.0.0.1", waiter_port, 500, 2);
    const auto leader = reader.get();
    check(reader_ready == std::future_status::ready && waiter_seen,
          "shared raw read fails while a second SYN probe is registered");
    check(leader.state == PortProbeState::Error && leader.err_code == EIO &&
          waiter.state == PortProbeState::Error && waiter.err_code == EIO,
          "both probes receive the same raw socket error");
    check(transport.send_calls == 2, "shared raw read failure stops retries");
}

void syn_engine_socketpair_checks() {
    const std::array<uint8_t, 4> loopback{127, 0, 0, 1};
    const std::array<uint8_t, 4> spoof_ip{127, 0, 0, 2};

    // 1. Open port with spoofed noise + checksum check + RST teardown verification.
    {
        SocketpairSynTransport transport;
        check(transport.init(), "socketpair init for open/RST check");
        ScopedPortSynTransport scope(&transport);
        std::atomic<bool> stop{false};
        std::atomic<bool> syn_csum_ok{false};
        std::atomic<bool> rst_seen{false};
        std::atomic<bool> rst_valid{false};
        uint32_t captured_syn_seq = 0;
        uint16_t captured_src_port = 0;

        std::thread responder([&] {
            while (!stop.load()) {
                pollfd pfd{transport.peer_fd.get(), POLLIN, 0};
                if (poll(&pfd, 1, 10) <= 0) continue;
                uint8_t seg[64];
                const ssize_t n = recv(transport.peer_fd.get(), seg, sizeof(seg), MSG_DONTWAIT);
                if (n != 20) continue;
                const uint16_t sp = test_read_be16(&seg[0]);
                const uint16_t dp = test_read_be16(&seg[2]);
                const uint32_t seq = test_read_be32(&seg[4]);
                const uint8_t flags = seg[13];
                if (flags == 0x02U && dp == 4444) {
                    captured_syn_seq = seq;
                    captured_src_port = sp;
                    syn_csum_ok = (port_tcp_ipv4_checksum(loopback, loopback, seg, 20U) == 0U);
                    // Inject 3 bogus packets first: wrong saddr, wrong daddr, wrong ack_seq.
                    transport.inject_frame(build_ipv4_tcp_frame(spoof_ip, loopback, dp, sp, 10U, seq + 1U, 0x12U));
                    transport.inject_frame(build_ipv4_tcp_frame(loopback, spoof_ip, dp, sp, 10U, seq + 1U, 0x12U));
                    transport.inject_frame(build_ipv4_tcp_frame(loopback, loopback, dp, sp, 10U, seq + 99U, 0x12U));
                    // Then send valid SYN+ACK.
                    transport.inject_frame(build_ipv4_tcp_frame(loopback, loopback, dp, sp, 10U, seq + 1U, 0x12U));
                } else if (flags == 0x04U && dp == 4444) {
                    rst_seen = true;
                    rst_valid = (sp == captured_src_port &&
                                 seq == captured_syn_seq + 1U &&
                                 port_tcp_ipv4_checksum(loopback, loopback, seg, 20U) == 0U);
                }
            }
        });

        const auto res = port_probe_syn("127.0.0.1", 4444, 500, 0);
        // Wait briefly for responder thread to read the already-sent RST datagram from peer_fd.
        for (int i = 0; i < 40 && !rst_seen.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        stop = true;
        responder.join();
        check(res.first > 0 && !res.second, "SYN open port returns positive latency and not filtered");
        check(syn_csum_ok.load(), "outgoing SYN segment has valid RFC 1071 TCP checksum");
        check(rst_seen.load() && rst_valid.load(),
              "SYN open port emits valid RST teardown segment with seq+1 and valid checksum");
    }

    // 2. Closed port ignores spoofed RST and classifies valid RST+ACK as closed.
    {
        SocketpairSynTransport transport;
        check(transport.init(), "socketpair init for closed RST check");
        ScopedPortSynTransport scope(&transport);
        std::atomic<bool> stop{false};

        std::thread responder([&] {
            while (!stop.load()) {
                pollfd pfd{transport.peer_fd.get(), POLLIN, 0};
                if (poll(&pfd, 1, 10) <= 0) continue;
                uint8_t seg[64];
                const ssize_t n = recv(transport.peer_fd.get(), seg, sizeof(seg), MSG_DONTWAIT);
                if (n != 20 || seg[13] != 0x02U) continue;
                const uint16_t sp = test_read_be16(&seg[0]);
                const uint16_t dp = test_read_be16(&seg[2]);
                const uint32_t seq = test_read_be32(&seg[4]);
                transport.inject_frame(build_ipv4_tcp_frame(loopback, loopback, dp, sp, 0U, seq + 7U, 0x14U));
                transport.inject_frame(build_ipv4_tcp_frame(loopback, loopback, dp, sp, 0U, seq + 1U, 0x14U));
            }
        });

        const auto res = port_probe_syn("127.0.0.1", 4445, 500, 0);
        stop = true;
        responder.join();
        check(res == std::make_pair(-1, false), "valid RST+ACK classifies port as closed");
    }

    // 3. Silent/filtered SYN port retries cleanly and NEVER falls back to TCP connect().
    {
        TcpListener real_tcp;
        check(real_tcp.open(false), "real TCP listener for no-connect-fallback proof");
        SocketpairSynTransport transport;
        check(transport.init(), "socketpair init for filtered SYN check");
        ScopedPortSynTransport scope(&transport);
        std::atomic<bool> stop{false};
        std::atomic<int> syn_count{0};

        std::thread responder([&] {
            while (!stop.load()) {
                pollfd pfd{transport.peer_fd.get(), POLLIN, 0};
                if (poll(&pfd, 1, 10) <= 0) continue;
                uint8_t seg[64];
                const ssize_t n = recv(transport.peer_fd.get(), seg, sizeof(seg), MSG_DONTWAIT);
                if (n == 20 && seg[13] == 0x02U) ++syn_count;
            }
        });

        const auto t0 = std::chrono::steady_clock::now();
        const auto res = port_probe_syn("127.0.0.1", real_tcp.port, 50, 1);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        stop = true;
        responder.join();
        check(res == std::make_pair(-1, true) && syn_count.load() == 2 &&
              ms < 350 && real_tcp.drain_accepted() == 0,
              "SYN timeout returns filtered without hidden 400ms TCP connect fallback");
    }

    // 4. Delayed reply to attempt 0 arriving during attempt 1 still matches open.
    {
        SocketpairSynTransport transport;
        check(transport.init(), "socketpair init for delayed attempt-0 check");
        ScopedPortSynTransport scope(&transport);
        std::atomic<bool> stop{false};

        std::thread responder([&] {
            bool have_first = false;
            uint16_t first_sp = 0, first_dp = 0;
            uint32_t first_seq = 0;
            while (!stop.load()) {
                pollfd pfd{transport.peer_fd.get(), POLLIN, 0};
                if (poll(&pfd, 1, 10) <= 0) continue;
                uint8_t seg[64];
                const ssize_t n = recv(transport.peer_fd.get(), seg, sizeof(seg), MSG_DONTWAIT);
                if (n != 20 || seg[13] != 0x02U) continue;
                if (!have_first) {
                    first_sp = test_read_be16(&seg[0]);
                    first_dp = test_read_be16(&seg[2]);
                    first_seq = test_read_be32(&seg[4]);
                    have_first = true;
                } else {
                    // Reply to attempt 0's (src_port, seq) after attempt 1 arrived.
                    transport.inject_frame(build_ipv4_tcp_frame(
                        loopback, loopback, first_dp, first_sp, 55U, first_seq + 1U, 0x12U));
                }
            }
        });

        const auto res = port_probe_syn("127.0.0.1", 4446, 50, 1);
        stop = true;
        responder.join();
        check(res.first > 0 && !res.second, "delayed reply to attempt 0 matches during attempt 1");
    }

    // 5. Route resolution failure aborts before transmitting any packet.
    {
        SocketpairSynTransport transport;
        check(transport.init(), "socketpair init for route failure check");
        transport.fail_route = true;
        ScopedPortSynTransport scope(&transport);
        const auto res = port_probe_syn("127.0.0.1", 4447, 100, 0);
        check(res == std::make_pair(-1, false) && transport.send_calls.load() == 0,
              "failed local IPv4 route resolution sends zero packets");
    }

    // 6. EPERM falls back to connect; EMFILE does NOT fall back to connect.
    {
        TcpListener real_tcp;
        check(real_tcp.open(false), "real TCP listener for EPERM/EMFILE check");
        SocketpairSynTransport transport;
        check(transport.init(), "socketpair init for EPERM/EMFILE check");
        transport.inject_open_errno = EPERM;
        {
            ScopedPortSynTransport scope(&transport);
            const auto res = port_probe_syn("127.0.0.1", real_tcp.port, 300, 0);
            check(res.first > 0 && !res.second, "EPERM on raw socket cleanly falls back to connect");
            (void)real_tcp.drain_accepted();
        }
        transport.inject_open_errno = EMFILE;
        {
            ScopedPortSynTransport scope(&transport);
            const auto res = port_probe_syn("127.0.0.1", real_tcp.port, 300, 0);
            check(res == std::make_pair(-1, false) && real_tcp.drain_accepted() == 0,
                  "EMFILE on raw socket does not cascade into connect fallback");
        }
    }

    // Preflight preserves the socket-open errno and distinguishes fallback from errors.
    {
        SocketpairSynTransport transport;
        ScopedPortSynTransport scope(&transport);
        bool fallback_errors = true;
        for (int err : {EPERM, EACCES, EPROTONOSUPPORT, EAFNOSUPPORT}) {
            transport.inject_open_errno = err;
            PortSynSessionGuard session;
            const auto result = session.open_socket();
            fallback_errors = fallback_errors && result.err_code == err && result.fallback_to_connect;
        }
        check(fallback_errors, "SYN preflight reports permission and unsupported raw protocol errors for fallback");
        transport.inject_open_errno = EMFILE;
        PortSynSessionGuard session;
        const auto result = session.open_socket();
        check(result.err_code == EMFILE && !result.fallback_to_connect,
              "SYN preflight propagates raw socket resource errors without fallback");
    }

    // 7. Prompt cancellation on silent SYN probe via ScopedCancelToken.
    {
        SocketpairSynTransport transport;
        check(transport.init(), "socketpair init for SYN cancellation check");
        ScopedPortSynTransport scope(&transport);
        CancellationToken local_token;
        std::thread trigger([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            local_token.cancelled.store(true, std::memory_order_relaxed);
        });
        const auto t0 = std::chrono::steady_clock::now();
        std::pair<int, bool> res;
        {
            ScopedCancelToken cancel_scope(local_token);
            res = port_probe_syn("127.0.0.1", 4448, 10000, 2);
        }
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        trigger.join();
        check(res == std::make_pair(-1, false) && ms < 400,
              "cancelled SYN probe aborts promptly without misclassifying as filtered");
    }

    // 8. 24-thread concurrent shared-socket demuxing with out-of-order + spoofed replies.
    {
        SocketpairSynTransport transport;
        check(transport.init(), "socketpair init for 24-thread concurrent demux check");
        ScopedPortSynTransport scope(&transport);
        constexpr int kBasePort = 41000;
        constexpr int kCount = 24;
        std::atomic<bool> stop{false};

        std::thread responder([&] {
            struct Pending { uint16_t sp; uint16_t dp; uint32_t seq; };
            std::vector<Pending> batch;
            while (!stop.load()) {
                pollfd pfd{transport.peer_fd.get(), POLLIN, 0};
                if (poll(&pfd, 1, 10) > 0) {
                    for (;;) {
                        uint8_t seg[64];
                        const ssize_t n = recv(transport.peer_fd.get(), seg, sizeof(seg), MSG_DONTWAIT);
                        if (n != 20) break;
                        if (seg[13] != 0x02U) continue;
                        batch.push_back({test_read_be16(&seg[0]),
                                         test_read_be16(&seg[2]),
                                         test_read_be32(&seg[4])});
                    }
                }
                if (!batch.empty()) {
                    // Reply in reverse order with interleaved spoofed noise.
                    for (auto it = batch.rbegin(); it != batch.rend(); ++it) {
                        const int idx = static_cast<int>(it->dp) - kBasePort;
                        if (idx < 0 || idx >= kCount) continue;
                        // Inject wrong-ack noise for every port.
                        transport.inject_frame(build_ipv4_tcp_frame(
                            loopback, loopback, it->dp, it->sp, 1U, it->seq + 5U, 0x12U));
                        if (idx % 3 == 0) {
                            transport.inject_frame(build_ipv4_tcp_frame(
                                loopback, loopback, it->dp, it->sp, 100U, it->seq + 1U, 0x12U));
                        } else if (idx % 3 == 1) {
                            transport.inject_frame(build_ipv4_tcp_frame(
                                loopback, loopback, it->dp, it->sp, 0U, it->seq + 1U, 0x14U));
                        }
                        // idx % 3 == 2: silent/filtered
                    }
                    batch.clear();
                }
            }
        });

        std::array<std::pair<int, bool>, kCount> results{};
        {
            PortSynSessionGuard session(true);
            const auto opened = session.open_socket();
            check(opened.err_code == 0 && !opened.fallback_to_connect &&
                  transport.open_socket_calls.load() == 1,
                  "SYN preflight opens the shared socket before discovery workers");
            std::vector<std::thread> workers;
            workers.reserve(kCount);
            for (int i = 0; i < kCount; ++i) {
                workers.emplace_back([&, i] {
                    results[static_cast<size_t>(i)] =
                        port_probe_syn("127.0.0.1", kBasePort + i, 120, 0);
                });
            }
            for (auto& t : workers) t.join();
        }
        stop = true;
        responder.join();

        bool all_ok = true;
        for (int i = 0; i < kCount; ++i) {
            const auto& r = results[static_cast<size_t>(i)];
            if (i % 3 == 0) {
                if (!(r.first > 0 && !r.second)) all_ok = false;
            } else if (i % 3 == 1) {
                if (r != std::make_pair(-1, false)) all_ok = false;
            } else {
                if (r != std::make_pair(-1, true)) all_ok = false;
            }
        }
        check(all_ok, "24 concurrent SYN probes classify open/closed/filtered accurately out-of-order");
        check(transport.open_socket_calls.load() == 1,
              "24 concurrent SYN probes share a single raw socket FD");
        check(transport.resolve_route_calls.load() == 1,
              "24 concurrent SYN probes cache local IPv4 route once per session");
    }
}

void syn_unprivileged_and_invalid_input_checks(bool ipv6_ok) {
    const std::pair<std::string, int> bad_cases[] = {
        {"", 80}, {"not-an-ip", 80}, {":::", 80},
        {"127.0.0.1", 0}, {"127.0.0.1", -1}, {"127.0.0.1", 65536}};
    for (const auto& item : bad_cases) {
        check(port_probe_syn(item.first, item.second, 100, 0) == std::make_pair(-1, false),
              "port_probe_syn rejects invalid target: '" + item.first + "':" +
                  std::to_string(item.second));
    }

    TcpListener v4_open;
    check(v4_open.open(false), "IPv4 TCP listener for unprivileged SYN fallback check");
    const auto open_res = port_probe_syn("127.0.0.1", v4_open.port, 300, 0);
    check(open_res.first > 0 && !open_res.second,
          "port_probe_syn detects open IPv4 loopback port via unprivileged fallback");

    const int closed_v4 = closed_tcp_port(false);
    check(port_probe_syn("127.0.0.1", closed_v4, 300, 0) == std::make_pair(-1, false),
          "port_probe_syn detects closed IPv4 loopback port");

    if (ipv6_ok) {
        TcpListener v6_open;
        check(v6_open.open(true), "IPv6 TCP listener for SYN IPv6 connect fallback check");
        const auto v6_res = port_probe_syn("::1", v6_open.port, 300, 0);
        check(v6_res.first > 0 && !v6_res.second,
              "port_probe_syn falls back to TCP connect for IPv6 loopback");
    }
}

void syn_fp_packet_bounds_and_signature_checks() {
    const std::array<uint8_t, 4> remote_ip{192, 0, 2, 50};
    const std::array<uint8_t, 4> local_ip{192, 0, 2, 10};
    const std::array<uint8_t, 4> other_ip{192, 0, 2, 99};
    constexpr uint16_t kRemotePort = 443U;
    constexpr uint16_t kLocalPort = 54321U;

    const auto valid_linux = build_ipv4_tcp_frame(
        remote_ip, local_ip, kRemotePort, kLocalPort, 100U, 200U, 0x12U,
        5U, 5U, 0U, 0U, IPPROTO_TCP, 4U, 0U, 64U, 29200U);

    // 1. ASan-tight truncated and poisoned buffers (0..39 bytes).
    bool truncated_ok = true;
    for (size_t len = 0; len < 40U; ++len) {
        std::unique_ptr<uint8_t[]> tight(new uint8_t[std::max<size_t>(len, 1U)]);
        if (len > 0U) std::memcpy(tight.get(), valid_linux.data(), len);
        std::string sig = "stale";
        if (port_inspect_tcp_syn_fp_packet(tight.get(), len, remote_ip, kRemotePort,
                                           &local_ip, kLocalPort, sig) !=
                PortSynFpPacketAction::Ignore ||
            !sig.empty()) {
            truncated_ok = false;
        }

        std::unique_ptr<uint8_t[]> poison(new uint8_t[std::max<size_t>(len, 1U)]);
        std::memset(poison.get(), 0xAA, std::max<size_t>(len, 1U));
        if (port_inspect_tcp_syn_fp_packet(poison.get(), len, remote_ip, kRemotePort,
                                           &local_ip, kLocalPort, sig) !=
                PortSynFpPacketAction::Ignore ||
            !sig.empty()) {
            truncated_ok = false;
        }
    }
    check(truncated_ok, "tcp_syn_fingerprint rejects all truncated/poisoned frames <40 bytes");

    // 2. Reproducer for uninitialized stack tail behind short recvfrom() length.
    {
        std::array<uint8_t, 64> stack_like{};
        stack_like.fill(0xAAU);
        std::memcpy(stack_like.data(), valid_linux.data(), valid_linux.size());
        bool short_ignored = true;
        for (size_t claimed : {size_t{1}, size_t{19}, size_t{20}, size_t{39}}) {
            std::string sig;
            if (port_inspect_tcp_syn_fp_packet(stack_like.data(), claimed, remote_ip, kRemotePort,
                                               &local_ip, kLocalPort, sig) !=
                PortSynFpPacketAction::Ignore) {
                short_ignored = false;
            }
        }
        check(short_ignored, "short claimed lengths never read trailing stack bytes");
    }

    // 3. IHL=15 (60B IPv4 + 20B TCP), TCP options, invalid headers, TTL=0.
    const auto ihl15 = build_ipv4_tcp_frame(
        remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0x12U,
        15U, 5U, 0U, 0U, IPPROTO_TCP, 4U, 0U, 64U, 29200U);
    {
        std::unique_ptr<uint8_t[]> short79(new uint8_t[79]);
        std::memcpy(short79.get(), ihl15.data(), 79);
        std::string sig;
        check(port_inspect_tcp_syn_fp_packet(short79.get(), 79U, remote_ip, kRemotePort,
                                             &local_ip, kLocalPort, sig) ==
                  PortSynFpPacketAction::Ignore,
              "IHL=15 frame truncated at 79 bytes rejected without OOB read");
        check(port_inspect_tcp_syn_fp_packet(ihl15.data(), ihl15.size(), remote_ip, kRemotePort,
                                             &local_ip, kLocalPort, sig) ==
                      PortSynFpPacketAction::MatchedSynAck &&
                  sig == "Linux (Kernel 2.6 - 5.x) (TTL=64 IWS=29200)",
              "full IHL=15 frame extracts TTL and TCP window accurately");
    }

    const auto bad_ihl4 = build_ipv4_tcp_frame(
        remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0x12U, 4U, 5U);
    const auto bad_doff4 = build_ipv4_tcp_frame(
        remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0x12U, 5U, 4U);
    const auto bad_doff8 = build_ipv4_tcp_frame(
        remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0x12U, 5U, 8U, 40U);
    const auto bad_tot39 = build_ipv4_tcp_frame(
        remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0x12U, 5U, 5U, 39U);
    const auto bad_tot48 = build_ipv4_tcp_frame(
        remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0x12U, 5U, 5U, 48U);
    const auto bad_frag = build_ipv4_tcp_frame(
        remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0x12U, 5U, 5U, 40U, 0x2000U);
    const auto bad_proto = build_ipv4_tcp_frame(
        remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0x12U,
        5U, 5U, 40U, 0U, IPPROTO_UDP);
    const auto bad_ttl0 = build_ipv4_tcp_frame(
        remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0x12U,
        5U, 5U, 0U, 0U, IPPROTO_TCP, 4U, 0U, 0U, 29200U);
    {
        std::string sig;
        check(port_inspect_tcp_syn_fp_packet(bad_ihl4.data(), bad_ihl4.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(bad_doff4.data(), bad_doff4.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(bad_doff8.data(), bad_doff8.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(bad_tot39.data(), bad_tot39.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(bad_tot48.data(), bad_tot48.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(bad_frag.data(), bad_frag.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(bad_proto.data(), bad_proto.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(bad_ttl0.data(), bad_ttl0.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore,
              "malformed IHL/doff/tot_len/fragments/UDP/TTL=0 rejected by SYN fingerprint parser");
    }

    // 4. 4-tuple correlation, invalid flag mixes, and PeerReset detection.
    const auto wrong_saddr = build_ipv4_tcp_frame(other_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0x12U);
    const auto wrong_daddr = build_ipv4_tcp_frame(remote_ip, other_ip, kRemotePort, kLocalPort, 1U, 2U, 0x12U);
    const auto wrong_sport = build_ipv4_tcp_frame(remote_ip, local_ip, 80U, kLocalPort, 1U, 2U, 0x12U);
    const auto wrong_dport = build_ipv4_tcp_frame(remote_ip, local_ip, kRemotePort, 54322U, 1U, 2U, 0x12U);
    const auto bare_syn = build_ipv4_tcp_frame(remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 0U, 0x02U);
    const auto bare_ack = build_ipv4_tcp_frame(remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0x10U);
    const auto syn_ack_rst = build_ipv4_tcp_frame(remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0x16U);
    const auto syn_ack_fin = build_ipv4_tcp_frame(remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0x13U);
    const auto rst_wrong_port = build_ipv4_tcp_frame(remote_ip, local_ip, kRemotePort, 54322U, 0U, 2U, 0x14U);
    const auto rst_match = build_ipv4_tcp_frame(remote_ip, local_ip, kRemotePort, kLocalPort, 0U, 2U, 0x14U);
    const auto ecn_syn_ack = build_ipv4_tcp_frame(
        remote_ip, local_ip, kRemotePort, kLocalPort, 1U, 2U, 0xD2U,
        5U, 5U, 0U, 0U, IPPROTO_TCP, 4U, 0U, 64U, 65535U);
    {
        std::string sig;
        check(port_inspect_tcp_syn_fp_packet(wrong_saddr.data(), wrong_saddr.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(wrong_daddr.data(), wrong_daddr.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(wrong_sport.data(), wrong_sport.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(wrong_dport.data(), wrong_dport.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(bare_syn.data(), bare_syn.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(bare_ack.data(), bare_ack.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(syn_ack_rst.data(), syn_ack_rst.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(syn_ack_fin.data(), syn_ack_fin.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore &&
              port_inspect_tcp_syn_fp_packet(rst_wrong_port.data(), rst_wrong_port.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::Ignore,
              "4-tuple mismatches and invalid flag mixes ignored by SYN fingerprint parser");
        check(port_inspect_tcp_syn_fp_packet(rst_match.data(), rst_match.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::PeerReset,
              "matching 4-tuple RST+ACK returns PeerReset");
        check(port_inspect_tcp_syn_fp_packet(ecn_syn_ack.data(), ecn_syn_ack.size(), remote_ip, kRemotePort, &local_ip, kLocalPort, sig) == PortSynFpPacketAction::MatchedSynAck &&
                  sig == "macOS/FreeBSD (TTL=64 IWS=65535)",
              "ECN SYN+ACK extracts macOS/FreeBSD signature");

        // C9: Incomplete 4-tuple inputs must be rejected (never weaken correlation).
        const std::array<uint8_t, 4> zero_ip{0, 0, 0, 0};
        auto rejects_incomplete = [&](const std::vector<uint8_t>& pkt,
                                      const std::array<uint8_t, 4>& rem_ip,
                                      uint16_t rem_port,
                                      const std::array<uint8_t, 4>* loc_ip,
                                      uint16_t loc_port) {
            std::string local_sig = "stale";
            return port_inspect_tcp_syn_fp_packet(
                       pkt.data(), pkt.size(), rem_ip, rem_port, loc_ip, loc_port, local_sig) ==
                       PortSynFpPacketAction::Ignore &&
                   local_sig.empty();
        };
        check(rejects_incomplete(valid_linux, remote_ip, kRemotePort, nullptr, kLocalPort) &&
              rejects_incomplete(valid_linux, remote_ip, kRemotePort, &zero_ip, kLocalPort) &&
              rejects_incomplete(valid_linux, remote_ip, kRemotePort, &local_ip, 0U) &&
              rejects_incomplete(valid_linux, zero_ip, kRemotePort, &local_ip, kLocalPort) &&
              rejects_incomplete(valid_linux, remote_ip, 0U, &local_ip, kLocalPort) &&
              rejects_incomplete(rst_match, remote_ip, kRemotePort, nullptr, kLocalPort) &&
              rejects_incomplete(rst_match, remote_ip, kRemotePort, &zero_ip, kLocalPort) &&
              rejects_incomplete(rst_match, remote_ip, kRemotePort, &local_ip, 0U),
              "C9: port_inspect_tcp_syn_fp_packet rejects incomplete 4-tuple on SYN+ACK and RST+ACK");
    }

    // 5. All 7 OS signature formatting branches.
    check(port_format_tcp_syn_os_signature(64U, 29200U) == "Linux (Kernel 2.6 - 5.x) (TTL=64 IWS=29200)",
          "OS signature: Linux 2.6-5.x");
    check(port_format_tcp_syn_os_signature(64U, 65535U) == "macOS/FreeBSD (TTL=64 IWS=65535)",
          "OS signature: macOS/FreeBSD");
    check(port_format_tcp_syn_os_signature(52U, 12345U) == "Linux/Unix (TTL=52 IWS=12345)",
          "OS signature: Linux/Unix");
    check(port_format_tcp_syn_os_signature(128U, 64240U) == "Windows (TTL=128 IWS=64240)",
          "OS signature: Windows");
    check(port_format_tcp_syn_os_signature(120U, 9999U) == "Windows/Unknown (TTL=120 IWS=9999)",
          "OS signature: Windows/Unknown");
    check(port_format_tcp_syn_os_signature(255U, 4128U) == "Network Device (Cisco/Juniper) (TTL=255 IWS=4128)",
          "OS signature: Network Device");
    check(port_format_tcp_syn_os_signature(200U, 1024U) == "Embedded System (TTL=200 IWS=1024)",
          "OS signature: Embedded System");
}

void syn_fp_runtime_checks() {
    const int fd_before = dup(0);
    if (fd_before >= 0) close(fd_before);

    {
        const std::array<uint8_t, 4> loopback{127, 0, 0, 1};
        const std::array<uint8_t, 4> spoof{127, 0, 0, 2};

        // 1. Invalid targets and IPv6 are rejected BEFORE opening any raw or stream socket.
        std::atomic<int> factory_calls{0};
        {
            ScopedPortSynSniffFactory guard([&]() -> FdGuard {
                ++factory_calls;
                return FdGuard(-1);
            });
            const std::pair<std::string, int> bad_inputs[] = {
                {"", 80}, {"not-an-ip", 80}, {"0.0.0.0", 80}, {"::1", 80}, {"2001:db8::1", 80},
                {"127.0.0.1", 0}, {"127.0.0.1", -1}, {"127.0.0.1", 65536}};
            for (const auto& item : bad_inputs) {
                check(port_tcp_syn_fingerprint(item.first, item.second, 200).empty(),
                      "port_tcp_syn_fingerprint rejects invalid input: '" + item.first +
                          "':" + std::to_string(item.second));
            }
            check(factory_calls.load() == 0,
                  "invalid/IPv6 inputs never open raw sockets or connect to 0.0.0.0");
        }

        // 2. End-to-end loopback TcpListener + socketpair with truncated/spoofed noise before valid SYN+ACK.
        {
            TcpListener listener;
            check(listener.open(false), "loopback TCP listener for tcp_syn_fingerprint test");
            int pair_fds[2] = {-1, -1};
            check(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair_fds) == 0, "socketpair for tcp_syn_fingerprint");
            FdGuard sniff_end(pair_fds[0]);
            FdGuard inject_end(pair_fds[1]);
            const uint16_t target_port = static_cast<uint16_t>(listener.port);

            std::atomic<bool> stop{false};
            std::thread accepter([&] {
                while (!stop.load()) {
                    pollfd pfd{listener.fd.get(), POLLIN, 0};
                    if (poll(&pfd, 1, 10) <= 0) continue;
                    sockaddr_in peer{};
                    socklen_t plen = sizeof(peer);
                    FdGuard conn(accept(listener.fd.get(), reinterpret_cast<sockaddr*>(&peer), &plen));
                    if (conn.get() < 0) continue;
                    const uint16_t client_port = ntohs(peer.sin_port);
                    // Inject 0-byte, 1-byte, 25-byte, spoofed saddr, and wrong dst_port frames first.
                    const uint8_t one_byte[1] = {0x45U};
                    const std::array<uint8_t, 25> short25{};
                    (void)send(inject_end.get(), one_byte, 0U, MSG_NOSIGNAL);
                    (void)send(inject_end.get(), one_byte, sizeof(one_byte), MSG_NOSIGNAL);
                    (void)send(inject_end.get(), short25.data(), short25.size(), MSG_NOSIGNAL);
                    const auto bad_src = build_ipv4_tcp_frame(
                        spoof, loopback, target_port, client_port, 1U, 2U, 0x12U,
                        5U, 5U, 0U, 0U, IPPROTO_TCP, 4U, 0U, 64U, 29200U);
                    const auto bad_dstp = build_ipv4_tcp_frame(
                        loopback, loopback, target_port, static_cast<uint16_t>(client_port ^ 1U),
                        1U, 2U, 0x12U, 5U, 5U, 0U, 0U, IPPROTO_TCP, 4U, 0U, 64U, 29200U);
                    const auto good = build_ipv4_tcp_frame(
                        loopback, loopback, target_port, client_port, 10U, 20U, 0x12U,
                        5U, 5U, 0U, 0U, IPPROTO_TCP, 4U, 0U, 128U, 64240U);
                    (void)send(inject_end.get(), bad_src.data(), bad_src.size(), MSG_NOSIGNAL);
                    (void)send(inject_end.get(), bad_dstp.data(), bad_dstp.size(), MSG_NOSIGNAL);
                    (void)send(inject_end.get(), good.data(), good.size(), MSG_NOSIGNAL);
                    break;
                }
            });

            std::string got;
            {
                ScopedPortSynSniffFactory guard([&]() -> FdGuard {
                    return FdGuard(dup(sniff_end.get()));
                });
                got = port_tcp_syn_fingerprint("127.0.0.1", listener.port, 1000);
            }
            stop = true;
            accepter.join();
            check(got == "Windows (TTL=128 IWS=64240)",
                  "port_tcp_syn_fingerprint ignores truncated/spoofed noise and matches real 4-tuple SYN+ACK");
        }

        // 3. Peer RST+ACK matching 4-tuple exits early instead of waiting for full timeout.
        {
            TcpListener listener;
            check(listener.open(false), "loopback TCP listener for PeerReset early-exit test");
            int pair_fds[2] = {-1, -1};
            check(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair_fds) == 0, "socketpair for PeerReset test");
            FdGuard sniff_end(pair_fds[0]);
            FdGuard inject_end(pair_fds[1]);
            const uint16_t target_port = static_cast<uint16_t>(listener.port);

            std::atomic<bool> stop{false};
            std::thread accepter([&] {
                while (!stop.load()) {
                    pollfd pfd{listener.fd.get(), POLLIN, 0};
                    if (poll(&pfd, 1, 10) <= 0) continue;
                    sockaddr_in peer{};
                    socklen_t plen = sizeof(peer);
                    FdGuard conn(accept(listener.fd.get(), reinterpret_cast<sockaddr*>(&peer), &plen));
                    if (conn.get() < 0) continue;
                    const uint16_t client_port = ntohs(peer.sin_port);
                    const auto rst = build_ipv4_tcp_frame(
                        loopback, loopback, target_port, client_port, 0U, 2U, 0x14U);
                    (void)send(inject_end.get(), rst.data(), rst.size(), MSG_NOSIGNAL);
                    break;
                }
            });

            const auto t0 = std::chrono::steady_clock::now();
            std::string got;
            {
                ScopedPortSynSniffFactory guard([&]() -> FdGuard {
                    return FdGuard(dup(sniff_end.get()));
                });
                got = port_tcp_syn_fingerprint("127.0.0.1", listener.port, 5000);
            }
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();
            stop = true;
            accepter.join();
            check(got.empty() && ms < 400,
                  "port_tcp_syn_fingerprint exits promptly on matching 4-tuple RST+ACK");
        }

        // 4. Cancellation via ScopedCancelToken aborts promptly.
        {
            TcpListener listener;
            check(listener.open(false), "loopback TCP listener for fingerprint cancel test");
            int pair_fds[2] = {-1, -1};
            check(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair_fds) == 0, "socketpair for cancel test");
            FdGuard sniff_end(pair_fds[0]);
            FdGuard inject_end(pair_fds[1]);
            CancellationToken local_token;
            std::thread trigger([&] {
                std::this_thread::sleep_for(std::chrono::milliseconds(30));
                local_token.cancelled.store(true, std::memory_order_relaxed);
            });
            const auto t0 = std::chrono::steady_clock::now();
            std::string got;
            {
                ScopedCancelToken cscope(local_token);
                ScopedPortSynSniffFactory guard([&]() -> FdGuard {
                    return FdGuard(dup(sniff_end.get()));
                });
                got = port_tcp_syn_fingerprint("127.0.0.1", listener.port, 10000);
            }
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();
            trigger.join();
            check(got.empty() && ms < 400,
                  "port_tcp_syn_fingerprint aborts promptly on cancellation");
        }

        // 5. C9: getsockname failure or incomplete local endpoint returns undetermined
        //    even when a valid SYN+ACK for another connection on the same host is queued.
        {
            TcpListener listener;
            check(listener.open(false), "C9: loopback TCP listener for incomplete local tuple tests");
            const uint16_t target_port = static_cast<uint16_t>(listener.port);
            constexpr uint16_t kOtherLocalPort = 54321U;
            const auto foreign_syn_ack = build_ipv4_tcp_frame(
                loopback, loopback, target_port, kOtherLocalPort, 10U, 20U, 0x12U,
                5U, 5U, 0U, 0U, IPPROTO_TCP, 4U, 0U, 128U, 64240U);

            auto run_incomplete_case = [&](const char* label, PortSynLocalEndpointQuery query) {
                int pair_fds[2] = {-1, -1};
                check(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair_fds) == 0,
                      std::string("C9: socketpair for ") + label);
                FdGuard sniff_end(pair_fds[0]);
                FdGuard inject_end(pair_fds[1]);
                (void)send(inject_end.get(), foreign_syn_ack.data(), foreign_syn_ack.size(), MSG_NOSIGNAL);

                std::string got;
                {
                    ScopedPortSynSniffFactory sniff_guard([&]() -> FdGuard {
                        return FdGuard(dup(sniff_end.get()));
                    });
                    ScopedPortSynLocalEndpointQuery query_guard(std::move(query));
                    got = port_tcp_syn_fingerprint("127.0.0.1", listener.port, 500);
                }
                pollfd pfd{sniff_end.get(), POLLIN, 0};
                const bool untouched = poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN) != 0;
                check(got.empty() && untouched,
                      std::string("C9: port_tcp_syn_fingerprint returns undetermined without matching foreign SYN+ACK on ") + label);
            };

            run_incomplete_case("getsockname failure", [](int, sockaddr*, socklen_t*) -> int {
                errno = EINVAL;
                return -1;
            });
            run_incomplete_case("zero local IPv4", [](int, sockaddr* addr, socklen_t* len) -> int {
                sockaddr_in sin{};
                sin.sin_family = AF_INET;
                sin.sin_addr.s_addr = htonl(INADDR_ANY);
                sin.sin_port = htons(54321U);
                std::memcpy(addr, &sin, sizeof(sin));
                *len = static_cast<socklen_t>(sizeof(sin));
                return 0;
            });
            run_incomplete_case("zero local port", [](int, sockaddr* addr, socklen_t* len) -> int {
                sockaddr_in sin{};
                sin.sin_family = AF_INET;
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sin.sin_port = 0U;
                std::memcpy(addr, &sin, sizeof(sin));
                *len = static_cast<socklen_t>(sizeof(sin));
                return 0;
            });
            run_incomplete_case("truncated socklen", [](int, sockaddr* addr, socklen_t* len) -> int {
                sockaddr_in sin{};
                sin.sin_family = AF_INET;
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sin.sin_port = htons(54321U);
                std::memcpy(addr, &sin, sizeof(sin));
                *len = static_cast<socklen_t>(sizeof(sin) - 1U);
                return 0;
            });
            run_incomplete_case("wrong address family", [](int, sockaddr* addr, socklen_t* len) -> int {
                sockaddr_in sin{};
                sin.sin_family = AF_INET6;
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sin.sin_port = htons(54321U);
                std::memcpy(addr, &sin, sizeof(sin));
                *len = static_cast<socklen_t>(sizeof(sin));
                return 0;
            });
        }

        // 6. Real unprivileged path (no factory) returns empty cleanly.
        {
            TcpListener listener;
            check(listener.open(false), "loopback TCP listener for default unprivileged fingerprint check");
            const std::string got = port_tcp_syn_fingerprint("127.0.0.1", listener.port, 200);
            check(got.empty() || got.find("TTL=") != std::string::npos,
                  "default port_tcp_syn_fingerprint runs safely without crashing");
        }
    }

    const int fd_after = dup(0);
    if (fd_after >= 0) close(fd_after);
    check(fd_before >= 0 && fd_before == fd_after,
          "zero file descriptors leaked across all port_tcp_syn_fingerprint paths");
}

struct FakeConnectOps final : PortConnectOps {
    int open_errno = 0;
    int connect_rc = -1;
    int connect_errno = EINPROGRESS;
    PortWaitStatus wait_status = PortWaitStatus::Ready;
    short wait_revents = POLLOUT;
    int wait_errno = 0;
    bool wait_to_timeout = false;
    bool cancel_during_wait = false;
    bool so_error_ok = true;
    int so_error_val = 0;
    int so_error_errno = 0;

    int open_calls = 0;
    int connect_calls = 0;
    int wait_calls = 0;
    int so_error_calls = 0;
    std::vector<int> wait_timeouts;

    FdGuard open_nonblocking_socket(int, int& err_out) override {
        ++open_calls;
        if (open_errno != 0) {
            err_out = open_errno;
            return FdGuard(-1);
        }
        err_out = 0;
        const int fd = dup(0);
        if (fd < 0) {
            err_out = errno;
            return FdGuard(-1);
        }
        return FdGuard(fd);
    }

    int start_connect(int, const sockaddr*, socklen_t, int& err_out) override {
        ++connect_calls;
        err_out = connect_rc == 0 ? 0 : connect_errno;
        return connect_rc;
    }

    PortWaitStatus wait_connect(int, int timeout_ms, short& revents_out, int& err_out) override {
        ++wait_calls;
        wait_timeouts.push_back(timeout_ms);
        revents_out = wait_revents;
        err_out = wait_errno;
        if (cancel_during_wait) {
            g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
            return PortWaitStatus::Cancelled;
        }
        if (wait_to_timeout) std::this_thread::sleep_for(std::chrono::milliseconds(timeout_ms));
        return wait_status;
    }

    bool read_so_error(int, int& sockerr_out, int& err_out) override {
        ++so_error_calls;
        if (!so_error_ok) {
            sockerr_out = -1;
            err_out = so_error_errno;
            return false;
        }
        sockerr_out = so_error_val;
        err_out = 0;
        return true;
    }
};

void calibration_checks() {
    using namespace std::chrono;
    TcpListener closed;
    check(closed.open(false, false) &&
          calibrate_port_target("127.0.0.1", {closed.port}, 500).median_rtt > 0,
          "Phase 0 measures real IPv4 loopback refusal");

    {
        FakeConnectOps ops;
        ScopedPortConnectOps scope(&ops);
        ops.connect_errno = ECONNREFUSED;
        const auto cfg = calibrate_port_target("127.0.0.1", {22, 80, 443, 8000, 8080, 8443});
        check(cfg.median_rtt > 0 && ops.connect_calls == 5 && ops.wait_calls == 0,
              "Phase 0 samples at most five synchronous refusals");
        const auto discovery = port_probe_connect_ex("127.0.0.1", 22, 100, 0);
        check(discovery.state == PortProbeState::Closed && discovery.latency_ms == -1,
              "ordinary closed probe keeps legacy latency");

        ops.connect_errno = EINPROGRESS;
        ops.wait_revents = POLLERR;
        ops.so_error_val = ECONNREFUSED;
        check(calibrate_port_target("127.0.0.1", {22}, 100).median_rtt > 0,
              "Phase 0 samples asynchronous refusal reported by SO_ERROR");
        ops.so_error_val = ECONNRESET;
        check(calibrate_port_target("127.0.0.1", {22}, 100).median_rtt == -1,
              "Phase 0 ignores resets");
        ops.so_error_val = EHOSTUNREACH;
        check(calibrate_port_target("127.0.0.1", {22}, 100).median_rtt == -1,
              "Phase 0 ignores operational errors");
        ops.so_error_val = 0;
        ops.wait_revents = POLLOUT;
        check(calibrate_port_target("127.0.0.1", {22}, 100).median_rtt > 0,
              "Phase 0 still samples successful connects");

        const int open_calls = ops.open_calls;
        check(calibrate_port_target("127.0.0.1", {}).median_rtt == -1 &&
              ops.open_calls == open_calls, "Phase 0 opens no sockets for an empty selection");

        const int connect_calls = ops.connect_calls;
        ops.cancel_during_wait = true;
        const auto cancelled = calibrate_port_target("127.0.0.1", {22, 80});
        g_cancel_token.cancelled.store(false, std::memory_order_relaxed);
        check(cancelled.median_rtt == -1 && ops.connect_calls == connect_calls + 1,
              "Phase 0 cancellation stops before the next probe");
    }

    {
        FakeConnectOps ops;
        ScopedPortConnectOps scope(&ops);
        ops.wait_status = PortWaitStatus::Timeout;
        ops.wait_to_timeout = true;
        const auto start = steady_clock::now();
        const auto cfg = calibrate_port_target("127.0.0.1", {22, 80, 443, 8000, 8080}, 1000);
        const auto elapsed = steady_clock::now() - start;
        check(cfg.median_rtt == -1 && ops.wait_timeouts.size() == 2 &&
              ops.wait_timeouts[0] > 800 && ops.wait_timeouts[0] <= 1000 &&
              ops.wait_timeouts[0] + ops.wait_timeouts[1] <= 1500 &&
              ops.connect_calls == 2 && elapsed < milliseconds(1900),
              "Phase 0 respects the per-probe timeout and the shared budget without retries");
    }
}

void probe_error_classification_checks(bool ipv6_ok) {
    check(!port_errno_message(ENETUNREACH).empty() && port_errno_message(0) == "unknown error",
          "port_errno_message returns readable strings and handles non-positive err_code");

    // 1. Real loopback TCP connect_ex checks (IPv4 + IPv6 + invalid + EMFILE).
    {
        TcpListener v4_open;
        check(v4_open.open(false), "open IPv4 TCP listener for connect_ex test");
        const auto open_res = port_probe_connect_ex("127.0.0.1", v4_open.port, 500, 0);
        check(open_res.state == PortProbeState::Open && open_res.latency_ms >= 1 && open_res.err_code == 0,
              "connect_ex reports Open on listening IPv4 loopback port");

        const int v4_closed_port = closed_tcp_port(false);
        check(v4_closed_port > 0, "reserve closed IPv4 TCP port");
        const auto closed_res = port_probe_connect_ex("127.0.0.1", v4_closed_port, 500, 0);
        check(closed_res.state == PortProbeState::Closed && closed_res.err_code == ECONNREFUSED,
              "connect_ex reports Closed(ECONNREFUSED) on closed IPv4 loopback port");

        if (ipv6_ok) {
            TcpListener v6_open;
            check(v6_open.open(true), "open IPv6 TCP listener for connect_ex test");
            const auto v6_open_res = port_probe_connect_ex("::1", v6_open.port, 500, 0);
            check(v6_open_res.state == PortProbeState::Open && v6_open_res.latency_ms >= 1 &&
                  v6_open_res.err_code == 0,
                  "connect_ex reports Open on listening IPv6 loopback port");

            const int v6_closed_port = closed_tcp_port(true);
            check(v6_closed_port > 0, "reserve closed IPv6 TCP port");
            const auto v6_closed_res = port_probe_connect_ex("::1", v6_closed_port, 500, 0);
            check(v6_closed_res.state == PortProbeState::Closed && v6_closed_res.err_code == ECONNREFUSED,
                  "connect_ex reports Closed(ECONNREFUSED) on closed IPv6 loopback port");

            const auto ll_res = port_probe_connect_ex("fe80::1", 80, 200, 0);
            check(ll_res.state == PortProbeState::Error && ll_res.err_code == EINVAL,
                  "connect_ex reports Error(EINVAL) for unscoped link-local IPv6 fe80::1");
        }

        const auto bad_ip = port_probe_connect_ex("not-an-ip", 80, 200, 0);
        const auto bad_port0 = port_probe_connect_ex("127.0.0.1", 0, 200, 0);
        const auto bad_port_hi = port_probe_connect_ex("127.0.0.1", 65536, 200, 0);
        check(bad_ip.state == PortProbeState::Error && bad_ip.err_code == EINVAL &&
              bad_port0.state == PortProbeState::Error && bad_port0.err_code == EINVAL &&
              bad_port_hi.state == PortProbeState::Error && bad_port_hi.err_code == EINVAL,
              "connect_ex rejects invalid IP and out-of-range ports with Error(EINVAL)");

        // Real RLIMIT_NOFILE exhaustion -> EMFILE for both TCP connect_ex and UDP smart_ex.
        struct rlimit orig_rl{};
        check(getrlimit(RLIMIT_NOFILE, &orig_rl) == 0, "getrlimit(RLIMIT_NOFILE) succeeds");
        const int probe_fd = dup(0);
        check(probe_fd >= 0, "dup(0) finds lowest available fd for RLIMIT_NOFILE test");
        if (probe_fd >= 0) close(probe_fd);

        if (probe_fd >= 0 && orig_rl.rlim_cur > static_cast<rlim_t>(probe_fd + 4)) {
            struct RlimitRestoreGuard {
                struct rlimit saved;
                bool active = false;
                ~RlimitRestoreGuard() {
                    if (active) (void)setrlimit(RLIMIT_NOFILE, &saved);
                }
            } rl_guard{orig_rl, false};

            struct rlimit tight = orig_rl;
            tight.rlim_cur = static_cast<rlim_t>(probe_fd + 4);
            if (setrlimit(RLIMIT_NOFILE, &tight) == 0) {
                rl_guard.active = true;
                std::vector<FdGuard> fillers;
                bool hit_emfile = false;
                for (int i = 0; i < 64; ++i) {
                    const int f = dup(0);
                    if (f < 0) {
                        hit_emfile = (errno == EMFILE);
                        break;
                    }
                    fillers.emplace_back(f);
                }
                const auto tcp_emfile = port_probe_connect_ex("127.0.0.1", v4_open.port, 200, 0);
                const auto udp_emfile = port_probe_udp_smart_ex("127.0.0.1", 53, 200);
                fillers.clear();
                check(hit_emfile &&
                      tcp_emfile.state == PortProbeState::Error && tcp_emfile.err_code == EMFILE &&
                      udp_emfile.state == PortProbeState::Error && udp_emfile.err_code == EMFILE,
                      "real RLIMIT_NOFILE exhaustion yields Error(EMFILE) for TCP and UDP probes");
            } else {
                check(false, "setrlimit(RLIMIT_NOFILE) lowered soft limit for EMFILE test");
            }
        }
    }

    // 2. Real loopback UDP smart_ex checks (Open, 0-byte Open, OpenFiltered, Closed, fe80::1).
    {
        UdpSocket responder;
        check(responder.open(false), "open IPv4 UDP responder for udp_smart_ex test");
        std::atomic<bool> stop{false};
        std::atomic<bool> send_empty{false};
        std::thread srv([&] {
            while (!stop.load()) {
                pollfd pfd{responder.fd.get(), POLLIN, 0};
                if (poll(&pfd, 1, 10) <= 0) continue;
                char buf[256];
                sockaddr_storage peer{};
                socklen_t plen = sizeof(peer);
                const ssize_t n = recvfrom(responder.fd.get(), buf, sizeof(buf), 0,
                                           reinterpret_cast<sockaddr*>(&peer), &plen);
                if (n < 0) continue;
                if (send_empty.load()) {
                    (void)sendto(responder.fd.get(), "", 0, 0,
                                 reinterpret_cast<sockaddr*>(&peer), plen);
                } else {
                    const char* reply = "HELLO";
                    (void)sendto(responder.fd.get(), reply, 5, 0,
                                 reinterpret_cast<sockaddr*>(&peer), plen);
                }
            }
        });

        std::string payload;
        const auto udp_open = port_probe_udp_smart_ex("127.0.0.1", responder.port, 400, &payload);
        check(udp_open.state == PortProbeState::Open && udp_open.latency_ms >= 1 &&
              udp_open.err_code == 0 && payload == "HELLO",
              "udp_smart_ex reports Open and captures reply payload");

        send_empty = true;
        payload = "stale";
        const auto udp_zero = port_probe_udp_smart_ex("127.0.0.1", responder.port, 400, &payload);
        check(udp_zero.state == PortProbeState::Open && udp_zero.latency_ms >= 1 &&
              udp_zero.err_code == 0 && payload.empty(),
              "udp_smart_ex treats 0-byte UDP reply as Open and clears response buffer");

        stop = true;
        srv.join();

        UdpSocket silent;
        check(silent.open(false), "open silent IPv4 UDP socket for OpenFiltered test");
        const auto udp_silent = port_probe_udp_smart_ex("127.0.0.1", silent.port, 60);
        check(udp_silent.state == PortProbeState::OpenFiltered && udp_silent.err_code == 0,
              "udp_smart_ex reports OpenFiltered when bound UDP socket stays silent");

        int closed_udp_port = 0;
        {
            UdpSocket ephemeral;
            check(ephemeral.open(false), "reserve closed IPv4 UDP port");
            closed_udp_port = ephemeral.port;
        }
        const auto udp_closed = port_probe_udp_smart_ex("127.0.0.1", closed_udp_port, 200);
        check(udp_closed.state == PortProbeState::Closed && udp_closed.err_code == ECONNREFUSED,
              "udp_smart_ex reports Closed(ECONNREFUSED) on ICMP port unreachable");

        if (ipv6_ok) {
            const auto udp_ll = port_probe_udp_smart_ex("fe80::1", 53, 200);
            check(udp_ll.state == PortProbeState::Error && udp_ll.err_code == EINVAL,
                  "udp_smart_ex reports Error(EINVAL) for unscoped link-local IPv6 fe80::1");
        }
        const auto udp_bad = port_probe_udp_smart_ex("bad-ip", 53, 200);
        check(udp_bad.state == PortProbeState::Error && udp_bad.err_code == EINVAL,
              "udp_smart_ex rejects invalid endpoint with Error(EINVAL)");
    }

    // 3. ScopedPortConnectOps fault injection (SO_ERROR failure, POLLERR/POLLHUP/POLLNVAL, immediate errnos).
    {
        // Endpoint validated BEFORE opening any socket.
        {
            FakeConnectOps ops;
            ScopedPortConnectOps scope(&ops);
            const auto r = port_probe_connect_ex("not-an-ip", 80, 100, 0);
            check(r.state == PortProbeState::Error && r.err_code == EINVAL && ops.open_calls == 0,
                  "connect_ex validates endpoint before calling open_nonblocking_socket");
        }
        // getsockopt(SO_ERROR) fails on immediate cr == 0.
        {
            FakeConnectOps ops;
            ops.connect_rc = 0;
            ops.so_error_ok = false;
            ops.so_error_errno = ENOPROTOOPT;
            ScopedPortConnectOps scope(&ops);
            const auto r = port_probe_connect_ex("127.0.0.1", 80, 100, 0);
            check(r.state == PortProbeState::Error && r.err_code == ENOPROTOOPT,
                  "connect_ex reports Error(ENOPROTOOPT) when read_so_error fails after cr==0");
        }
        // getsockopt(SO_ERROR) fails after async POLLOUT.
        {
            FakeConnectOps ops;
            ops.connect_rc = -1;
            ops.connect_errno = EINPROGRESS;
            ops.wait_status = PortWaitStatus::Ready;
            ops.wait_revents = POLLOUT;
            ops.so_error_ok = false;
            ops.so_error_errno = ENOPROTOOPT;
            ScopedPortConnectOps scope(&ops);
            const auto r = port_probe_connect_ex("127.0.0.1", 80, 100, 0);
            check(r.state == PortProbeState::Error && r.err_code == ENOPROTOOPT,
                  "connect_ex reports Error(ENOPROTOOPT) when read_so_error fails after async POLLOUT");
        }
        // POLLERR without POLLOUT: ECONNREFUSED, ETIMEDOUT (+retry), EHOSTUNREACH, EACCES, SO_ERROR==0.
        {
            FakeConnectOps ops;
            ops.wait_revents = POLLERR;
            ops.so_error_val = ECONNREFUSED;
            ScopedPortConnectOps scope(&ops);
            const auto r = port_probe_connect_ex("127.0.0.1", 80, 100, 0);
            check(r.state == PortProbeState::Closed && r.err_code == ECONNREFUSED && ops.so_error_calls == 1,
                  "POLLERR without POLLOUT queries SO_ERROR and maps ECONNREFUSED to Closed");
        }
        {
            FakeConnectOps ops;
            ops.wait_revents = POLLERR;
            ops.so_error_val = ETIMEDOUT;
            ScopedPortConnectOps scope(&ops);
            const auto r = port_probe_connect_ex("127.0.0.1", 80, 100, 1);
            check(r.state == PortProbeState::Filtered && r.err_code == ETIMEDOUT && ops.connect_calls == 2,
                  "POLLERR with SO_ERROR==ETIMEDOUT retries and finishes as Filtered(ETIMEDOUT)");
        }
        {
            FakeConnectOps ops;
            ops.wait_revents = POLLERR;
            ops.so_error_val = EHOSTUNREACH;
            ScopedPortConnectOps scope(&ops);
            const auto r = port_probe_connect_ex("127.0.0.1", 80, 100, 1);
            check(r.state == PortProbeState::Error && r.err_code == EHOSTUNREACH && ops.connect_calls == 1,
                  "POLLERR with SO_ERROR==EHOSTUNREACH returns Error(EHOSTUNREACH) without retry");
        }
        {
            FakeConnectOps ops;
            ops.wait_revents = POLLERR;
            ops.so_error_val = EACCES;
            ScopedPortConnectOps scope(&ops);
            const auto r = port_probe_connect_ex("127.0.0.1", 80, 100, 0);
            check(r.state == PortProbeState::Error && r.err_code == EACCES,
                  "POLLERR with SO_ERROR==EACCES returns Error(EACCES)");
        }
        {
            FakeConnectOps ops;
            ops.wait_revents = POLLERR;
            ops.so_error_val = 0;
            ScopedPortConnectOps scope(&ops);
            const auto r = port_probe_connect_ex("127.0.0.1", 80, 100, 0);
            check(r.state == PortProbeState::Closed && r.err_code == ECONNRESET,
                  "POLLERR without POLLOUT and SO_ERROR==0 returns Closed(ECONNRESET), never Open");
        }
        // POLLHUP without POLLOUT and SO_ERROR==0 -> Closed(ECONNRESET).
        {
            FakeConnectOps ops;
            ops.wait_revents = POLLHUP;
            ops.so_error_val = 0;
            ScopedPortConnectOps scope(&ops);
            const auto r = port_probe_connect_ex("127.0.0.1", 80, 100, 0);
            check(r.state == PortProbeState::Closed && r.err_code == ECONNRESET,
                  "POLLHUP without POLLOUT and SO_ERROR==0 returns Closed(ECONNRESET), never Open");
        }
        // POLLNVAL -> Error(EBADF) without calling read_so_error.
        {
            FakeConnectOps ops;
            ops.wait_revents = POLLNVAL;
            ScopedPortConnectOps scope(&ops);
            const auto r = port_probe_connect_ex("127.0.0.1", 80, 100, 0);
            check(r.state == PortProbeState::Error && r.err_code == EBADF && ops.so_error_calls == 0,
                  "POLLNVAL maps directly to Error(EBADF)");
        }
        // Immediate connect() operational errors.
        const int immediate_errs[] = {EACCES, EPERM, ENETUNREACH, EHOSTUNREACH, EADDRNOTAVAIL};
        bool all_immediate_ok = true;
        for (int expected_err : immediate_errs) {
            FakeConnectOps ops;
            ops.connect_rc = -1;
            ops.connect_errno = expected_err;
            ScopedPortConnectOps scope(&ops);
            const auto r = port_probe_connect_ex("127.0.0.1", 80, 100, 1);
            if (r.state != PortProbeState::Error || r.err_code != expected_err || ops.connect_calls != 1) {
                all_immediate_ok = false;
            }
        }
        check(all_immediate_ok,
              "immediate connect errors EACCES/EPERM/ENETUNREACH/EHOSTUNREACH/EADDRNOTAVAIL return Error without retry");

        // Transient EAGAIN retries then surfaces Error(EAGAIN).
        {
            FakeConnectOps ops;
            ops.connect_rc = -1;
            ops.connect_errno = EAGAIN;
            ScopedPortConnectOps scope(&ops);
            const auto r = port_probe_connect_ex("127.0.0.1", 80, 100, 1);
            check(r.state == PortProbeState::Error && r.err_code == EAGAIN && ops.connect_calls == 2,
                  "immediate EAGAIN retries then returns Error(EAGAIN)");
        }
    }

    // 4. port_probe_syn_ex error propagation (EMFILE, ENETUNREACH, EINVAL).
    {
        SocketpairSynTransport transport;
        check(transport.init(), "socketpair init for syn_ex error checks");
        ScopedPortSynTransport scope(&transport);

        transport.inject_open_errno = EMFILE;
        const auto syn_emfile = port_probe_syn_ex("127.0.0.1", 80, 200, 0);
        check(syn_emfile.state == PortProbeState::Error && syn_emfile.err_code == EMFILE,
              "syn_ex propagates EMFILE as Error(EMFILE) without connect fallback");

        transport.inject_open_errno = 0;
        transport.fail_route = true;
        const auto syn_route = port_probe_syn_ex("127.0.0.1", 80, 200, 0);
        check(syn_route.state == PortProbeState::Error && syn_route.err_code == ENETUNREACH,
              "syn_ex propagates route resolution failure as Error(ENETUNREACH)");

        const auto syn_bad_ip = port_probe_syn_ex("not-an-ip", 80, 200, 0);
        const auto syn_bad_port = port_probe_syn_ex("127.0.0.1", 0, 200, 0);
        check(syn_bad_ip.state == PortProbeState::Error && syn_bad_ip.err_code == EINVAL &&
              syn_bad_port.state == PortProbeState::Error && syn_bad_port.err_code == EINVAL,
          "syn_ex rejects invalid IP and port with Error(EINVAL)");
    }
}

struct ScopedSigAction {
    int signum = 0;
    struct sigaction prev{};
    bool active = false;

    ScopedSigAction(int sig, void (*handler)(int), int flags) : signum(sig) {
        struct sigaction act{};
        act.sa_handler = handler;
        sigemptyset(&act.sa_mask);
        act.sa_flags = flags;
        if (sigaction(signum, &act, &prev) == 0) {
            active = true;
        }
    }

    ~ScopedSigAction() {
        if (active) {
            (void)sigaction(signum, &prev, nullptr);
        }
    }

    ScopedSigAction(const ScopedSigAction&) = delete;
    ScopedSigAction& operator=(const ScopedSigAction&) = delete;
};

struct ThreadJoinGuard {
    std::thread& thread;
    explicit ThreadJoinGuard(std::thread& t) : thread(t) {}
    ~ThreadJoinGuard() {
        if (thread.joinable()) thread.join();
    }
    ThreadJoinGuard(const ThreadJoinGuard&) = delete;
    ThreadJoinGuard& operator=(const ThreadJoinGuard&) = delete;
};

bool make_dgram_pair(FdGuard& tx_fd, FdGuard& rx_fd, bool tx_nonblock) {
    int fds[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) != 0) return false;
    tx_fd = FdGuard(fds[0]);
    rx_fd = FdGuard(fds[1]);
    int buf_sz = 16384;
    (void)setsockopt(tx_fd.get(), SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    (void)setsockopt(rx_fd.get(), SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    if (tx_nonblock) {
        const int flags = fcntl(tx_fd.get(), F_GETFL, 0);
        if (flags < 0 || fcntl(tx_fd.get(), F_SETFL, flags | O_NONBLOCK) < 0) return false;
    }
    return true;
}

bool fill_dgram_send_queue(int tx_fd) {
    std::array<char, 1024> filler{};
    filler.fill('F');
    for (int i = 0; i < 4096; ++i) {
        const ssize_t n = ::send(tx_fd, filler.data(), filler.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0) {
            return errno == EAGAIN || errno == EWOULDBLOCK;
        }
    }
    return false;
}

void drain_dgram_for_marker(int rx_fd,
                            const std::string& marker,
                            std::atomic<bool>& marker_received) {
    char buf[2048];
    for (;;) {
        const ssize_t n = ::recv(rx_fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (static_cast<size_t>(n) == marker.size() &&
            std::memcmp(buf, marker.data(), marker.size()) == 0) {
            marker_received.store(true, std::memory_order_relaxed);
        }
    }
}

struct FakeUdpSendOps final : PortUdpSendOps {
    std::function<ssize_t(int, const void*, size_t, int, int&)> on_send;
    std::function<PortWaitStatus(int, std::chrono::steady_clock::time_point, short&, int&, const CancellationToken*)> on_wait;
    std::function<bool(int, int&, int&)> on_so_error;

    std::atomic<int> send_calls{0};
    std::atomic<int> wait_calls{0};
    std::atomic<int> so_error_calls{0};
    std::atomic<bool> saw_nonblock{false};
    std::atomic<bool> saw_dontwait_nosignal{false};
    std::atomic<bool> saw_v6only_zero{false};

    ssize_t send_datagram(int fd, const void* data, size_t len, int flags, int& err_out) override {
        ++send_calls;
        err_out = 0;
        const int fd_flags = fcntl(fd, F_GETFL, 0);
        if (fd_flags >= 0 && (fd_flags & O_NONBLOCK) != 0) {
            saw_nonblock.store(true, std::memory_order_relaxed);
        }
        if ((flags & (MSG_NOSIGNAL | MSG_DONTWAIT)) == (MSG_NOSIGNAL | MSG_DONTWAIT)) {
            saw_dontwait_nosignal.store(true, std::memory_order_relaxed);
        }
        int v6only = -1;
        socklen_t v6len = sizeof(v6only);
        if (getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &v6len) == 0 &&
            v6len == sizeof(v6only) && v6only == 0) {
            saw_v6only_zero.store(true, std::memory_order_relaxed);
        }
        if (on_send) return on_send(fd, data, len, flags, err_out);
        const ssize_t rc = ::send(fd, data, len, flags);
        if (rc < 0) err_out = errno;
        return rc;
    }

    PortWaitStatus wait_writable(int fd,
                                 std::chrono::steady_clock::time_point deadline,
                                 short& revents_out,
                                 int& err_out,
                                 const CancellationToken* token) override {
        ++wait_calls;
        revents_out = 0;
        err_out = 0;
        if (on_wait) return on_wait(fd, deadline, revents_out, err_out, token);
        const PortWaitStatus st = port_poll_until(fd, POLLOUT, deadline, &revents_out, token);
        if (st == PortWaitStatus::Error) err_out = errno != 0 ? errno : EIO;
        return st;
    }

    bool read_so_error(int fd, int& sockerr_out, int& err_out) override {
        ++so_error_calls;
        sockerr_out = 0;
        err_out = 0;
        if (on_so_error) return on_so_error(fd, sockerr_out, err_out);
        socklen_t len = sizeof(sockerr_out);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &sockerr_out, &len) != 0) {
            err_out = errno != 0 ? errno : EIO;
            return false;
        }
        if (len != sizeof(sockerr_out)) {
            err_out = EIO;
            return false;
        }
        return true;
    }
};

void udp_send_nonblocking_checks(bool ipv6_ok) {
    const int fd_before = dup(0);
    if (fd_before >= 0) close(fd_before);

    // A1: AF_UNIX SOCK_DGRAM real backpressure timeout (tx_fd kept blocking to verify MSG_DONTWAIT).
    {
        FdGuard tx_fd(-1), rx_fd(-1);
        check(make_dgram_pair(tx_fd, rx_fd, false), "C8-1 A1: create AF_UNIX SOCK_DGRAM socketpair");
        check(fill_dgram_send_queue(tx_fd.get()), "C8-1 A1: fill AF_UNIX SOCK_DGRAM send queue to EAGAIN");

        std::mutex wd_mtx;
        std::condition_variable wd_cv;
        bool done = false;
        std::atomic<bool> watchdog_fired{false};
        std::thread watchdog([&] {
            std::unique_lock<std::mutex> lk(wd_mtx);
            if (!wd_cv.wait_for(lk, std::chrono::milliseconds(450), [&] { return done; })) {
                watchdog_fired.store(true, std::memory_order_relaxed);
                std::atomic<bool> dummy{false};
                drain_dgram_for_marker(rx_fd.get(), "", dummy);
            }
        });
        ThreadJoinGuard wd_guard(watchdog);

        std::array<char, 1024> payload{};
        payload.fill('A');
        int err = 0;
        const auto t0 = std::chrono::steady_clock::now();
        const PortWaitStatus st = port_udp_send_until(
            tx_fd.get(), payload.data(), payload.size(),
            t0 + std::chrono::milliseconds(80), &err);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        {
            std::lock_guard<std::mutex> lk(wd_mtx);
            done = true;
        }
        wd_cv.notify_one();

        check(!watchdog_fired.load(std::memory_order_relaxed) &&
              st == PortWaitStatus::Timeout && err == ETIMEDOUT &&
              ms >= 60 && ms < 400,
              "C8-1 A1: port_udp_send_until times out with ETIMEDOUT under real backpressure");
    }

    // A2: AF_UNIX SOCK_DGRAM real backpressure cancellation.
    {
        FdGuard tx_fd(-1), rx_fd(-1);
        check(make_dgram_pair(tx_fd, rx_fd, false), "C8-1 A2: create AF_UNIX SOCK_DGRAM socketpair");
        check(fill_dgram_send_queue(tx_fd.get()), "C8-1 A2: fill AF_UNIX SOCK_DGRAM send queue to EAGAIN");

        std::mutex wd_mtx;
        std::condition_variable wd_cv;
        bool done = false;
        std::atomic<bool> watchdog_fired{false};
        std::thread watchdog([&] {
            std::unique_lock<std::mutex> lk(wd_mtx);
            if (!wd_cv.wait_for(lk, std::chrono::milliseconds(600), [&] { return done; })) {
                watchdog_fired.store(true, std::memory_order_relaxed);
                std::atomic<bool> dummy{false};
                drain_dgram_for_marker(rx_fd.get(), "", dummy);
            }
        });
        ThreadJoinGuard wd_guard(watchdog);

        CancellationToken local_token;
        std::thread canceller([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            local_token.cancelled.store(true, std::memory_order_relaxed);
        });
        ThreadJoinGuard cancel_guard(canceller);

        std::array<char, 1024> payload{};
        payload.fill('B');
        int err = -1;
        const auto t0 = std::chrono::steady_clock::now();
        const PortWaitStatus st = port_udp_send_until(
            tx_fd.get(), payload.data(), payload.size(),
            t0 + std::chrono::milliseconds(10000), &err, &local_token);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        {
            std::lock_guard<std::mutex> lk(wd_mtx);
            done = true;
        }
        wd_cv.notify_one();

        check(!watchdog_fired.load(std::memory_order_relaxed) &&
              st == PortWaitStatus::Cancelled && err == 0 && ms < 300,
              "C8-1 A2: port_udp_send_until cancels promptly under real backpressure");
    }

    // A3: AF_UNIX SOCK_DGRAM recovery once peer drains queue.
    {
        FdGuard tx_fd(-1), rx_fd(-1);
        check(make_dgram_pair(tx_fd, rx_fd, true), "C8-1 A3: create non-blocking AF_UNIX SOCK_DGRAM pair");
        check(fill_dgram_send_queue(tx_fd.get()), "C8-1 A3: fill AF_UNIX SOCK_DGRAM send queue to EAGAIN");

        const std::string marker = "C8-1-A3-RECOVERY";
        std::atomic<bool> stop{false};
        std::atomic<bool> marker_received{false};
        std::thread drainer([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(40));
            while (!stop.load(std::memory_order_relaxed) &&
                   !marker_received.load(std::memory_order_relaxed)) {
                drain_dgram_for_marker(rx_fd.get(), marker, marker_received);
                if (!marker_received.load(std::memory_order_relaxed)) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                }
            }
        });

        int err = -1;
        const PortWaitStatus st = port_udp_send_until(
            tx_fd.get(), marker.data(), marker.size(),
            std::chrono::steady_clock::now() + std::chrono::milliseconds(1000), &err);
        stop.store(true, std::memory_order_relaxed);
        drainer.join();
        if (!marker_received.load(std::memory_order_relaxed)) {
            drain_dgram_for_marker(rx_fd.get(), marker, marker_received);
        }

        check(st == PortWaitStatus::Ready && err == 0 &&
              marker_received.load(std::memory_order_relaxed),
              "C8-1 A3: port_udp_send_until recovers on POLLOUT and delivers full datagram");
    }

    // A4a: Real SIGUSR1 without SA_RESTART during POLLOUT wait on full socketpair.
    {
        FdGuard tx_fd(-1), rx_fd(-1);
        check(make_dgram_pair(tx_fd, rx_fd, true), "C8-1 A4a: create non-blocking AF_UNIX SOCK_DGRAM pair");
        check(fill_dgram_send_queue(tx_fd.get()), "C8-1 A4a: fill AF_UNIX SOCK_DGRAM send queue to EAGAIN");

        const std::string marker = "C8-1-A4-EINTR";
        std::atomic<bool> stop{false};
        std::atomic<bool> marker_received{false};
        usr1_seen = 0;

        // sig_guard is declared BEFORE helper_guard so helper joins BEFORE sigaction restores.
        ScopedSigAction sig_guard(SIGUSR1, handle_usr1, 0);
        const pthread_t target_tid = pthread_self();
        std::thread helper([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            (void)pthread_kill(target_tid, SIGUSR1);
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            (void)pthread_kill(target_tid, SIGUSR1);
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            while (!stop.load(std::memory_order_relaxed) &&
                   !marker_received.load(std::memory_order_relaxed)) {
                drain_dgram_for_marker(rx_fd.get(), marker, marker_received);
                if (!marker_received.load(std::memory_order_relaxed)) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                }
            }
        });
        {
            ThreadJoinGuard helper_guard(helper);
            CancellationToken local_token;
            int err = -1;
            const PortWaitStatus st = port_udp_send_until(
                tx_fd.get(), marker.data(), marker.size(),
                std::chrono::steady_clock::now() + std::chrono::milliseconds(1000),
                &err, &local_token);
            stop.store(true, std::memory_order_relaxed);
            check(sig_guard.active && usr1_seen == 1 &&
                  st == PortWaitStatus::Ready && err == 0,
                  "C8-1 A4a: port_udp_send_until retries EINTR during POLLOUT wait");
        }
        if (!marker_received.load(std::memory_order_relaxed)) {
            drain_dgram_for_marker(rx_fd.get(), marker, marker_received);
        }
        check(marker_received.load(std::memory_order_relaxed),
              "C8-1 A4a: datagram delivered intact after SIGUSR1 EINTR retry");
    }

    // A4b: Deterministic send() EINTR retry, deadline exhaustion, and cancellation via hook.
    {
        FdGuard dummy(socket(AF_INET, SOCK_DGRAM, 0));
        check(dummy.get() >= 0, "C8-1 A4b: create dummy UDP socket");
        const char msg[4] = {'T', 'E', 'S', 'T'};

        {
            FakeUdpSendOps ops;
            int calls = 0;
            ops.on_send = [&](int, const void*, size_t len, int, int& err_out) -> ssize_t {
                ++calls;
                if (calls <= 2) {
                    err_out = EINTR;
                    return -1;
                }
                return static_cast<ssize_t>(len);
            };
            ScopedPortUdpSendOps scope(&ops);
            int err = -1;
            const PortWaitStatus st = port_udp_send_until(
                dummy.get(), msg, sizeof(msg),
                std::chrono::steady_clock::now() + std::chrono::milliseconds(500), &err);
            check(st == PortWaitStatus::Ready && err == 0 && ops.send_calls.load() == 3,
                  "C8-1 A4b: port_udp_send_until retries send() EINTR and succeeds");
        }
        {
            FakeUdpSendOps ops;
            int calls = 0;
            ops.on_send = [&](int, const void*, size_t, int, int& err_out) -> ssize_t {
                ++calls;
                err_out = (calls == 1) ? EINTR : EIO;
                return -1;
            };
            ScopedPortUdpSendOps scope(&ops);
            int err = 0;
            const PortWaitStatus st = port_udp_send_until(
                dummy.get(), msg, sizeof(msg),
                std::chrono::steady_clock::now() - std::chrono::milliseconds(1), &err);
            check(st == PortWaitStatus::Timeout && err == ETIMEDOUT && ops.send_calls.load() == 1,
                  "C8-1 A4b: send() EINTR stops with Timeout(ETIMEDOUT) once deadline expired");
        }
        {
            FakeUdpSendOps ops;
            CancellationToken local_token;
            int calls = 0;
            ops.on_send = [&](int, const void*, size_t, int, int& err_out) -> ssize_t {
                ++calls;
                if (calls == 1) {
                    local_token.cancelled.store(true, std::memory_order_relaxed);
                    err_out = EINTR;
                } else {
                    err_out = EIO;
                }
                return -1;
            };
            ScopedPortUdpSendOps scope(&ops);
            int err = -1;
            const PortWaitStatus st = port_udp_send_until(
                dummy.get(), msg, sizeof(msg),
                std::chrono::steady_clock::now() + std::chrono::milliseconds(5000),
                &err, &local_token);
            check(st == PortWaitStatus::Cancelled && err == 0 && ops.send_calls.load() == 1,
                  "C8-1 A4b: send() EINTR stops with Cancelled once token is set");
        }
    }

    // A5: End-to-end port_probe_udp_smart_ex via ScopedPortUdpSendOps.
    {
        Responder v4_resp;
        check(v4_resp.start_payload(false, "PONG"), "C8-1 A5: start IPv4 loopback UDP responder");

        // A5.1: EAGAIN -> real POLLOUT -> real send -> Open (plus IPv6 / v4-mapped dual-stack).
        {
            FakeUdpSendOps ops;
            ops.on_send = [&](int fd, const void* data, size_t len, int flags, int& err_out) -> ssize_t {
                if (ops.send_calls.load() == 1) {
                    err_out = EAGAIN;
                    return -1;
                }
                const ssize_t rc = ::send(fd, data, len, flags);
                if (rc < 0) err_out = errno;
                return rc;
            };
            ScopedPortUdpSendOps scope(&ops);
            std::string reply;
            const auto out = port_probe_udp_smart_ex("127.0.0.1", v4_resp.socket_.port, 500, &reply);
            check(out.state == PortProbeState::Open && reply == "PONG" &&
                  ops.send_calls.load() == 2 && ops.wait_calls.load() == 1 &&
                  ops.saw_nonblock.load() && ops.saw_dontwait_nosignal.load(),
                  "C8-1 A5.1: IPv4 udp_smart_ex sets O_NONBLOCK, retries after POLLOUT, returns Open");
        }
        if (ipv6_ok) {
            Responder v6_resp;
            check(v6_resp.start_payload(true, "PONG6"), "C8-1 A5.1: start IPv6 loopback UDP responder");
            for (const char* target : {"::1", "::ffff:127.0.0.1"}) {
                const int target_port = (std::strcmp(target, "::1") == 0)
                                            ? v6_resp.socket_.port
                                            : v4_resp.socket_.port;
                const std::string expected_reply =
                    (std::strcmp(target, "::1") == 0) ? "PONG6" : "PONG";
                FakeUdpSendOps ops;
                ScopedPortUdpSendOps scope(&ops);
                std::string reply;
                const auto out = port_probe_udp_smart_ex(target, target_port, 500, &reply);
                check(out.state == PortProbeState::Open && reply == expected_reply &&
                      ops.saw_nonblock.load() && ops.saw_dontwait_nosignal.load() &&
                      ops.saw_v6only_zero.load(),
                      std::string("C8-1 A5.1: dual-stack O_NONBLOCK + IPV6_V6ONLY=0 for ") + target);
            }
        }

        // A5.2 & A5.3: empty pipe blocks wait_writable to verify cancel and timeout mapping.
        int pipe_fds[2] = {-1, -1};
        check(pipe(pipe_fds) == 0, "C8-1 A5: create idle pipe for POLLOUT wait tests");
        FdGuard idle_rfd(pipe_fds[0]);
        FdGuard idle_wfd(pipe_fds[1]);

        {
            FakeUdpSendOps ops;
            ops.on_send = [](int, const void*, size_t, int, int& err_out) -> ssize_t {
                err_out = EAGAIN;
                return -1;
            };
            ops.on_wait = [&](int, std::chrono::steady_clock::time_point deadline,
                              short& revents_out, int& err_out,
                              const CancellationToken* token) -> PortWaitStatus {
                const PortWaitStatus st = port_poll_until(idle_rfd.get(), POLLIN, deadline, &revents_out, token);
                if (st == PortWaitStatus::Error) err_out = errno != 0 ? errno : EIO;
                return st;
            };
            ScopedPortUdpSendOps scope(&ops);

            // A5.2: EAGAIN + cancel -> Cancelled.
            {
                CancellationToken local_token;
                std::thread canceller([&] {
                    std::this_thread::sleep_for(std::chrono::milliseconds(30));
                    local_token.cancelled.store(true, std::memory_order_relaxed);
                });
                ThreadJoinGuard cancel_guard(canceller);
                const auto t0 = std::chrono::steady_clock::now();
                PortProbeOutcome out;
                {
                    ScopedCancelToken cscope(local_token);
                    out = port_probe_udp_smart_ex("127.0.0.1", v4_resp.socket_.port, 10000);
                }
                const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - t0).count();
                check(out.state == PortProbeState::Cancelled && out.err_code == 0 &&
                      ms < 300 && ops.saw_nonblock.load(),
                      "C8-1 A5.2: udp_smart_ex cancels promptly on send EAGAIN");
            }

            // A5.3: EAGAIN + timeout -> Error(ETIMEDOUT), NOT OpenFiltered.
            {
                const auto t0 = std::chrono::steady_clock::now();
                const auto out = port_probe_udp_smart_ex("127.0.0.1", v4_resp.socket_.port, 80);
                const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - t0).count();
                check(out.state == PortProbeState::Error && out.err_code == ETIMEDOUT &&
                      ms >= 60 && ms < 400,
                      "C8-1 A5.3: udp_smart_ex maps send timeout to Error(ETIMEDOUT), not OpenFiltered");
            }
        }

        // A5.4: Short writes (1 byte and 0 bytes) return Error(EIO) without retry.
        for (ssize_t written : {ssize_t{1}, ssize_t{0}}) {
            FakeUdpSendOps ops;
            ops.on_send = [written](int, const void*, size_t, int, int&) -> ssize_t {
                return written;
            };
            ScopedPortUdpSendOps scope(&ops);
            const auto out = port_probe_udp_smart_ex("127.0.0.1", v4_resp.socket_.port, 200);
            check(out.state == PortProbeState::Error && out.err_code == EIO &&
                  ops.send_calls.load() == 1 && ops.wait_calls.load() == 0,
                  "C8-1 A5.4: short UDP send (" + std::to_string(written) +
                      ") returns Error(EIO) atomically without retry");
        }

        // A5.5: Direct ECONNREFUSED -> Closed(ECONNREFUSED).
        {
            FakeUdpSendOps ops;
            ops.on_send = [](int, const void*, size_t, int, int& err_out) -> ssize_t {
                err_out = ECONNREFUSED;
                return -1;
            };
            ScopedPortUdpSendOps scope(&ops);
            const auto out = port_probe_udp_smart_ex("127.0.0.1", v4_resp.socket_.port, 200);
            check(out.state == PortProbeState::Closed && out.err_code == ECONNREFUSED &&
                  ops.send_calls.load() == 1 && ops.wait_calls.load() == 0,
                  "C8-1 A5.5: direct send ECONNREFUSED maps to Closed(ECONNREFUSED)");
        }

        // A5.6: EAGAIN -> POLLERR + SO_ERROR(ECONNREFUSED) -> Closed(ECONNREFUSED).
        {
            FakeUdpSendOps ops;
            ops.on_send = [](int, const void*, size_t, int, int& err_out) -> ssize_t {
                err_out = EAGAIN;
                return -1;
            };
            ops.on_wait = [](int, std::chrono::steady_clock::time_point, short& revents_out,
                             int&, const CancellationToken*) -> PortWaitStatus {
                revents_out = POLLERR;
                return PortWaitStatus::Ready;
            };
            ops.on_so_error = [](int, int& sockerr_out, int&) -> bool {
                sockerr_out = ECONNREFUSED;
                return true;
            };
            ScopedPortUdpSendOps scope(&ops);
            const auto out = port_probe_udp_smart_ex("127.0.0.1", v4_resp.socket_.port, 200);
            check(out.state == PortProbeState::Closed && out.err_code == ECONNREFUSED &&
                  ops.wait_calls.load() == 1 && ops.so_error_calls.load() == 1,
                  "C8-1 A5.6: POLLERR + SO_ERROR(ECONNREFUSED) maps to Closed(ECONNREFUSED)");
        }

        // A5.7: ENOBUFS, POLLNVAL, POLLHUP, POLLERR+ENETUNREACH, POLLERR+0.
        {
            FakeUdpSendOps ops;
            ops.on_send = [](int, const void*, size_t, int, int& err_out) -> ssize_t {
                err_out = ENOBUFS;
                return -1;
            };
            ScopedPortUdpSendOps scope(&ops);
            const auto out = port_probe_udp_smart_ex("127.0.0.1", v4_resp.socket_.port, 200);
            check(out.state == PortProbeState::Error && out.err_code == ENOBUFS &&
                  ops.send_calls.load() == 1 && ops.wait_calls.load() == 0,
                  "C8-1 A5.7: ENOBUFS returns Error(ENOBUFS) immediately");
        }
        {
            FakeUdpSendOps ops;
            ops.on_send = [](int, const void*, size_t, int, int& err_out) -> ssize_t {
                err_out = EAGAIN;
                return -1;
            };
            ops.on_wait = [](int, std::chrono::steady_clock::time_point, short& revents_out,
                             int&, const CancellationToken*) -> PortWaitStatus {
                revents_out = POLLNVAL;
                return PortWaitStatus::Ready;
            };
            ScopedPortUdpSendOps scope(&ops);
            const auto out = port_probe_udp_smart_ex("127.0.0.1", v4_resp.socket_.port, 200);
            check(out.state == PortProbeState::Error && out.err_code == EBADF &&
                  ops.so_error_calls.load() == 0,
                  "C8-1 A5.7: POLLNVAL returns Error(EBADF) without SO_ERROR");
        }
        {
            FakeUdpSendOps ops;
            ops.on_send = [](int, const void*, size_t, int, int& err_out) -> ssize_t {
                err_out = EAGAIN;
                return -1;
            };
            ops.on_wait = [](int, std::chrono::steady_clock::time_point, short& revents_out,
                             int&, const CancellationToken*) -> PortWaitStatus {
                revents_out = POLLHUP;
                return PortWaitStatus::Ready;
            };
            ScopedPortUdpSendOps scope(&ops);
            const auto out = port_probe_udp_smart_ex("127.0.0.1", v4_resp.socket_.port, 200);
            check(out.state == PortProbeState::Error && out.err_code == EPIPE,
                  "C8-1 A5.7: POLLHUP without POLLOUT returns Error(EPIPE)");
        }
        {
            FakeUdpSendOps ops;
            ops.on_send = [](int, const void*, size_t, int, int& err_out) -> ssize_t {
                err_out = EAGAIN;
                return -1;
            };
            ops.on_wait = [](int, std::chrono::steady_clock::time_point, short& revents_out,
                             int&, const CancellationToken*) -> PortWaitStatus {
                revents_out = POLLERR;
                return PortWaitStatus::Ready;
            };
            ops.on_so_error = [](int, int& sockerr_out, int&) -> bool {
                sockerr_out = ENETUNREACH;
                return true;
            };
            ScopedPortUdpSendOps scope(&ops);
            const auto out = port_probe_udp_smart_ex("127.0.0.1", v4_resp.socket_.port, 200);
            check(out.state == PortProbeState::Error && out.err_code == ENETUNREACH,
                  "C8-1 A5.7: POLLERR + SO_ERROR(ENETUNREACH) returns Error(ENETUNREACH)");
        }
        {
            FakeUdpSendOps ops;
            ops.on_send = [](int, const void*, size_t, int, int& err_out) -> ssize_t {
                err_out = EAGAIN;
                return -1;
            };
            ops.on_wait = [](int, std::chrono::steady_clock::time_point, short& revents_out,
                             int&, const CancellationToken*) -> PortWaitStatus {
                revents_out = POLLERR;
                return PortWaitStatus::Ready;
            };
            ops.on_so_error = [](int, int& sockerr_out, int&) -> bool {
                sockerr_out = 0;
                return true;
            };
            ScopedPortUdpSendOps scope(&ops);
            const auto out = port_probe_udp_smart_ex("127.0.0.1", v4_resp.socket_.port, 200);
            check(out.state == PortProbeState::Error && out.err_code == EIO,
                  "C8-1 A5.7: POLLERR + SO_ERROR(0) returns Error(EIO)");
        }
    }

    const int fd_after = dup(0);
    if (fd_after >= 0) close(fd_after);
    check(fd_before >= 0 && fd_before == fd_after,
          "C8-1: zero file descriptors leaked across UDP send checks");
}
} // namespace

int main() {
    family_helpers();
    invalid_inputs();
    family_matrix(false, "127.0.0.1");
    udp_payload_capture();
    cancellation_checks();
    syn_wire_and_parser_checks();
    syn_engine_socketpair_checks();
    syn_fp_packet_bounds_and_signature_checks();
    syn_fp_runtime_checks();
    UdpSocket ipv6_available;
    const bool ipv6_ok = ipv6_available.open(true);
    if (ipv6_ok) {
        ipv6_available.fd = FdGuard(-1);
        family_matrix(true, "::1");
        ipv4_isolation();
    } else {
        std::cout << "IPv6 loopback unavailable; IPv6 UDP checks skipped\n";
    }
    syn_unprivileged_and_invalid_input_checks(ipv6_ok);
    calibration_checks();
    probe_error_classification_checks(ipv6_ok);
    syn_shared_receive_failure_check();
    syn_receive_failure_checks();
    udp_send_nonblocking_checks(ipv6_ok);
    std::cout << checks << " port probe checks, " << failures << " failures\n";
    return failures == 0 ? 0 : 1;
}

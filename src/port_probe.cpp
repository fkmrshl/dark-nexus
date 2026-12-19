#include "../include/port_probe.hpp"
#include "../include/security.hpp"
#include <algorithm>
#include <array>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <new>
#include <optional>
#include <random>
#include <system_error>
#include <unordered_map>
#include <vector>

namespace {

int port_scan_sock_af(const std::string& ip) {
    return port_scan_is_v6(ip) ? AF_INET6 : AF_INET;
}

void enable_v6_dualstack_client(int fd) {
    int v6only = 0;
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
}

bool port_scan_fill_endpoint(const std::string& ip, int port, sockaddr_storage& ss, socklen_t& slen) {
    memset(&ss, 0, sizeof(ss));
    if (port < 1 || port > 65535) return false;
    if (port_scan_is_v6(ip)) {
        auto* sa = reinterpret_cast<sockaddr_in6*>(&ss);
        sa->sin6_family = AF_INET6;
        sa->sin6_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET6, ip.c_str(), &sa->sin6_addr) != 1) return false;
        slen = sizeof(sockaddr_in6);
        return true;
    }

    auto* sa = reinterpret_cast<sockaddr_in*>(&ss);
    sa->sin_family = AF_INET;
    sa->sin_port = htons(static_cast<uint16_t>(port));
    if (inet_pton(AF_INET, ip.c_str(), &sa->sin_addr) != 1) return false;
    slen = sizeof(sockaddr_in);
    return true;
}

bool port_tcp_connect_wait(int fd, int timeout_ms) {
    short revents = 0;
    if (port_poll_for(fd, POLLOUT, timeout_ms, &revents) != PortWaitStatus::Ready) {
        return false;
    }
    if ((revents & (POLLERR | POLLNVAL)) != 0 || (revents & POLLOUT) == 0) return false;
    int sockerr = -1;
    socklen_t errlen = sizeof(sockerr);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &sockerr, &errlen) != 0 ||
        errlen != sizeof(sockerr)) {
        return false;
    }
    return sockerr == 0;
}

uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) |
                                 static_cast<uint16_t>(p[1]));
}

uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

void write_be16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xffU);
    p[1] = static_cast<uint8_t>(v & 0xffU);
}

void write_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xffU);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xffU);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xffU);
    p[3] = static_cast<uint8_t>(v & 0xffU);
}

constexpr uint8_t kTcpFlagFin = 0x01U;
constexpr uint8_t kTcpFlagSyn = 0x02U;
constexpr uint8_t kTcpFlagRst = 0x04U;
constexpr uint8_t kTcpFlagAck = 0x10U;
constexpr uint16_t kIpv4FragMask = 0x3fffU; // MF bit (0x2000) + 13-bit fragment offset
constexpr uint16_t kSynMinSrcPort = 32768U;
constexpr uint16_t kSynSrcPortSpan = 28232U;

uint32_t make_syn_inflight_key(uint16_t dst_port, uint16_t src_port) {
    return (static_cast<uint32_t>(dst_port) << 16) | static_cast<uint32_t>(src_port);
}

bool is_raw_permission_or_unsupported(int err) {
    return err == EPERM || err == EACCES || err == EPROTONOSUPPORT || err == EAFNOSUPPORT;
}

class RawIpv4SynTransport final : public PortSynTransport {
public:
    FdGuard open_socket(int& err_out) override {
        err_out = 0;
        FdGuard fd(socket(AF_INET, SOCK_RAW, IPPROTO_TCP));
        if (fd.get() < 0) {
            err_out = errno;
            return FdGuard(-1);
        }
        const int flags = fcntl(fd.get(), F_GETFL, 0);
        if (flags < 0 || fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK) < 0) {
            err_out = errno;
            return FdGuard(-1);
        }
        int rcvbuf = 1024 * 1024;
        (void)setsockopt(fd.get(), SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
        return fd;
    }

    bool resolve_local_ipv4(const std::array<uint8_t, 4>& remote_ip,
                            uint16_t dst_port,
                            std::array<uint8_t, 4>& local_ip_out,
                            int& err_out) override {
        err_out = 0;
        FdGuard dgram(socket(AF_INET, SOCK_DGRAM, 0));
        if (dgram.get() < 0) {
            err_out = errno;
            return false;
        }

        sockaddr_in dest{};
        dest.sin_family = AF_INET;
        dest.sin_port = htons(dst_port != 0U ? dst_port : static_cast<uint16_t>(80U));
        std::memcpy(&dest.sin_addr.s_addr, remote_ip.data(), remote_ip.size());

        if (connect(dgram.get(), reinterpret_cast<const sockaddr*>(&dest), sizeof(dest)) != 0) {
            err_out = errno;
            return false;
        }

        sockaddr_in local{};
        socklen_t local_len = sizeof(local);
        if (getsockname(dgram.get(), reinterpret_cast<sockaddr*>(&local), &local_len) != 0) {
            err_out = errno;
            return false;
        }
        if (local.sin_family != AF_INET || local_len < static_cast<socklen_t>(sizeof(sockaddr_in))) {
            err_out = EAFNOSUPPORT;
            return false;
        }
        std::memcpy(local_ip_out.data(), &local.sin_addr.s_addr, local_ip_out.size());
        if (local_ip_out == std::array<uint8_t, 4>{0, 0, 0, 0}) {
            err_out = EADDRNOTAVAIL;
            return false;
        }
        return true;
    }

    bool send_segment(int fd,
                      const std::array<uint8_t, 4>& remote_ip,
                      uint16_t dst_port,
                      const uint8_t* segment,
                      size_t segment_len,
                      int& err_out) override {
        sockaddr_in dest{};
        dest.sin_family = AF_INET;
        dest.sin_port = htons(dst_port);
        std::memcpy(&dest.sin_addr.s_addr, remote_ip.data(), remote_ip.size());

        for (int tries = 0; tries < 2; ++tries) {
            ssize_t sent = -1;
            do {
                sent = sendto(fd, segment, segment_len, MSG_NOSIGNAL,
                              reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
            } while (sent < 0 && errno == EINTR && !port_is_cancelled());

            if (sent >= 0) {
                if (static_cast<size_t>(sent) == segment_len) {
                    err_out = 0;
                    return true;
                }
                err_out = EIO;
                return false;
            }
            err_out = errno;
            if ((err_out == EAGAIN || err_out == EWOULDBLOCK) && tries == 0) {
                if (port_poll_for(fd, POLLOUT, 25) == PortWaitStatus::Ready) continue;
            }
            return false;
        }
        return false;
    }
};

class SynDemuxer {
public:
    enum class Outcome {
        Open,
        Closed,
        Filtered,
        Cancelled,
        FallbackConnect,
        Error
    };

    struct Result {
        Outcome outcome = Outcome::Error;
        int latency_ms = -1;
        int err_code = 0;
    };

    static SynDemuxer& instance() {
        static SynDemuxer demuxer;
        return demuxer;
    }

    void acquire_session() {
        std::lock_guard<std::mutex> lk(mtx_);
        ++lease_refs_;
    }

    void release_session() {
        std::lock_guard<std::mutex> lk(mtx_);
        if (lease_refs_ > 0) --lease_refs_;
        if (lease_refs_ == 0) {
            sock_ = FdGuard(-1);
            active_transport_ = nullptr;
            has_cached_route_ = false;
        }
    }

    void set_transport_for_testing(PortSynTransport* transport) {
        std::lock_guard<std::mutex> lk(mtx_);
        test_transport_ = transport;
        sock_ = FdGuard(-1);
        active_transport_ = nullptr;
        has_cached_route_ = false;
    }

    PortSynSessionOpenResult open_session_socket() {
        std::lock_guard<std::mutex> lk(mtx_);
        auto* transport = test_transport_ ? test_transport_ : &raw_transport_;
        int err = 0;
        if (ensure_socket_locked(transport, err)) return {};
        return {err != 0 ? err : EIO, is_raw_permission_or_unsupported(err)};
    }

    Result probe(const std::array<uint8_t, 4>& remote_ip,
                 uint16_t dst_port,
                 int timeout_ms,
                 int retries) {
        if (port_is_cancelled()) return {Outcome::Cancelled, -1, 0};

        // Declared FIRST so it is destroyed LAST, keeping sock_ alive while
        // any thread holds its fd or cleans up inflight_ entries.
        struct LeaseGuard {
            SynDemuxer& owner;
            explicit LeaseGuard(SynDemuxer& d) : owner(d) { owner.acquire_session(); }
            ~LeaseGuard() { owner.release_session(); }
            LeaseGuard(const LeaseGuard&) = delete;
            LeaseGuard& operator=(const LeaseGuard&) = delete;
        } lease(*this);

        PortSynTransport* transport = nullptr;
        std::array<uint8_t, 4> local_ip{};
        int fd = -1;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            transport = test_transport_ ? test_transport_ : &raw_transport_;
            int open_err = 0;
            if (!ensure_socket_locked(transport, open_err)) {
                return {is_raw_permission_or_unsupported(open_err)
                            ? Outcome::FallbackConnect
                            : Outcome::Error,
                        -1,
                        open_err != 0 ? open_err : EIO};
            }
            int route_err = 0;
            if (!resolve_route_locked(transport, remote_ip, dst_port, local_ip, route_err)) {
                return {Outcome::Error, -1, route_err != 0 ? route_err : EHOSTUNREACH};
            }
            fd = sock_.get();
        }

        ProbeRegistration reg;

        // Declared AFTER `reg` so its destructor removes all `&reg` pointers
        // from `inflight_` under `mtx_` BEFORE `reg` is destroyed.
        struct InflightCleanupGuard {
            SynDemuxer& owner;
            ProbeRegistration& reg_ref;
            InflightCleanupGuard(SynDemuxer& d, ProbeRegistration& r) : owner(d), reg_ref(r) {}
            ~InflightCleanupGuard() {
                std::lock_guard<std::mutex> lk(owner.mtx_);
                for (const auto& entry : reg_ref.attempts) {
                    const uint32_t key = make_syn_inflight_key(entry.spec.dst_port, entry.spec.src_port);
                    const auto it = owner.inflight_.find(key);
                    if (it != owner.inflight_.end() && it->second == &reg_ref) {
                        owner.inflight_.erase(it);
                    }
                }
            }
            InflightCleanupGuard(const InflightCleanupGuard&) = delete;
            InflightCleanupGuard& operator=(const InflightCleanupGuard&) = delete;
        } cleanup(*this, reg);

        const int max_retries = std::max(0, retries);
        const int wait_ms = std::max(1, timeout_ms);

        for (int attempt = 0; attempt <= max_retries; ++attempt) {
            if (port_is_cancelled()) return {Outcome::Cancelled, -1, 0};

            PortSynProbeSpec spec{};
            std::chrono::steady_clock::time_point sent_at{};
            {
                std::lock_guard<std::mutex> lk(mtx_);
                if (reg.completed) break;
                if (reg.receive_error != 0) return {Outcome::Error, -1, reg.receive_error};
                uint16_t src_port = 0;
                if (!pick_src_port_locked(dst_port, src_port)) {
                    return {Outcome::Error, -1, EADDRINUSE};
                }
                uint32_t seq = static_cast<uint32_t>(rng_());
                if (seq == 0xffffffffU) seq = 0x7fffffffU;
                spec.local_ip = local_ip;
                spec.remote_ip = remote_ip;
                spec.src_port = src_port;
                spec.dst_port = dst_port;
                spec.seq = seq;
                sent_at = std::chrono::steady_clock::now();
                reg.attempts.push_back(AttemptEntry{spec, sent_at});
                inflight_[make_syn_inflight_key(dst_port, src_port)] = &reg;
            }

            const auto syn_seg = port_build_tcp_syn_segment(spec);
            int send_err = 0;
            if (!transport->send_segment(fd, remote_ip, dst_port,
                                         syn_seg.data(), syn_seg.size(), send_err)) {
                bool already_completed = false;
                int receive_error = 0;
                {
                    std::lock_guard<std::mutex> lk(mtx_);
                    const uint32_t key = make_syn_inflight_key(spec.dst_port, spec.src_port);
                    const auto it = inflight_.find(key);
                    if (it != inflight_.end() && it->second == &reg) {
                        inflight_.erase(it);
                    }
                    already_completed = reg.completed;
                    receive_error = reg.receive_error;
                    if (!already_completed && !reg.attempts.empty() &&
                        reg.attempts.back().spec.src_port == spec.src_port) {
                        reg.attempts.pop_back();
                    }
                }
                if (already_completed) break;
                if (port_is_cancelled()) return {Outcome::Cancelled, -1, 0};
                if (receive_error != 0) return {Outcome::Error, -1, receive_error};
                if (attempt == 0) return {Outcome::Error, -1, send_err != 0 ? send_err : EIO};
                continue;
            }

            const auto attempt_deadline = sent_at + std::chrono::milliseconds(wait_ms);
            {
                std::unique_lock<std::mutex> lk(mtx_);
                for (;;) {
                    if (reg.completed) break;
                    if (port_is_cancelled()) return {Outcome::Cancelled, -1, 0};
                    if (reg.receive_error != 0) return {Outcome::Error, -1, reg.receive_error};
                    const auto remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        attempt_deadline - std::chrono::steady_clock::now()).count();
                    if (remaining_ms <= 0) break;

                    // Reader ownership outlives the unlocked receive and packet dispatch.
                    std::unique_lock<std::mutex> reader(reader_mtx_, std::try_to_lock);
                    if (reader.owns_lock()) {
                        const int slice_ms = static_cast<int>(std::min<long long>(remaining_ms, 10));
                        lk.unlock();

                        ReceiveBatch batch;
                        const int receive_error = receive_batch(*transport, fd, slice_ms, batch);

                        lk.lock();
                        for (size_t i = 0; i < batch.size; ++i) {
                            const auto& item = batch.packets[i];
                            const uint32_t key = make_syn_inflight_key(item.pkt.src_port,
                                                                       item.pkt.dst_port);
                            const auto it = inflight_.find(key);
                            if (it == inflight_.end()) continue;
                            ProbeRegistration* target = it->second;
                            if (target->completed || target->receive_error != 0) continue;
                            for (const auto& entry : target->attempts) {
                                if (entry.spec.src_port != item.pkt.dst_port) continue;
                                const PortSynReplyKind kind =
                                    port_classify_tcp_syn_reply(item.pkt, entry.spec);
                                if (kind != PortSynReplyKind::Ignore) {
                                    target->completed = true;
                                    target->reply_kind = kind;
                                    target->matched_spec = entry.spec;
                                    if (kind == PortSynReplyKind::OpenSynAck) {
                                        const auto elapsed =
                                            std::chrono::duration_cast<std::chrono::milliseconds>(
                                                item.received_at - entry.sent_at).count();
                                        target->latency_ms = static_cast<int>(std::clamp<long long>(
                                            elapsed, 1, std::numeric_limits<int>::max()));
                                    }
                                    break;
                                }
                            }
                        }
                        if (receive_error != 0) {
                            // A read failure affects every outstanding probe on this socket.
                            for (const auto& entry : inflight_) {
                                ProbeRegistration& pending = *entry.second;
                                if (!pending.completed && pending.receive_error == 0) {
                                    pending.receive_error = receive_error;
                                }
                            }
                        }
                        reader.unlock();
                        cv_.notify_all();
                    } else {
                        const auto wait_slice = std::min<long long>(remaining_ms, 10);
                        cv_.wait_for(lk, std::chrono::milliseconds(wait_slice));
                    }
                }
            }

            {
                std::lock_guard<std::mutex> lk(mtx_);
                if (reg.completed) break;
            }
            if (port_is_cancelled()) return {Outcome::Cancelled, -1, 0};
            if (attempt < max_retries) {
                if (!port_sleep_for_ms(50)) return {Outcome::Cancelled, -1, 0};
            }
        }

        bool completed = false;
        PortSynReplyKind reply_kind = PortSynReplyKind::Ignore;
        PortSynProbeSpec matched_spec{};
        int latency_ms = -1;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            completed = reg.completed;
            if (!completed && reg.receive_error != 0) return {Outcome::Error, -1, reg.receive_error};
            reply_kind = reg.reply_kind;
            matched_spec = reg.matched_spec;
            latency_ms = reg.latency_ms;
        }

        if (completed) {
            if (reply_kind == PortSynReplyKind::OpenSynAck) {
                const auto rst_seg = port_build_tcp_rst_segment(matched_spec,
                                                                matched_spec.seq + 1U);
                int rst_err = 0;
                (void)transport->send_segment(fd, matched_spec.remote_ip,
                                              matched_spec.dst_port,
                                              rst_seg.data(), rst_seg.size(), rst_err);
                return {Outcome::Open, latency_ms, 0};
            }
            return {Outcome::Closed, -1, 0};
        }

        if (port_is_cancelled()) return {Outcome::Cancelled, -1, 0};
        return {Outcome::Filtered, -1, 0};
    }

private:
    struct ReceivedPacket {
        PortParsedIpv4Tcp pkt;
        std::chrono::steady_clock::time_point received_at;
    };

    struct ReceiveBatch {
        std::array<ReceivedPacket, 256> packets;
        size_t size = 0;
    };

    static int receive_batch(PortSynTransport& transport, int fd, int timeout_ms,
                             ReceiveBatch& batch) {
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(timeout_ms);
        short revents = 0;
        try {
            for (;;) {
                if (port_is_cancelled()) return 0;
                const auto remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - std::chrono::steady_clock::now()).count();
                if (remaining_ms < 0) return 0;
                const int rc = transport.poll_readable(fd, static_cast<int>(remaining_ms), revents);
                if (rc == 0) return 0;
                if (rc > 0) break;
                const int error = errno;
                if (error != EINTR) return error != 0 ? error : EIO;
                if (remaining_ms == 0) return 0;
            }

            if ((revents & POLLNVAL) != 0) return EBADF;
            if ((revents & POLLIN) != 0) {
                uint8_t buf[2048];
                for (size_t drained = 0; drained < batch.packets.size(); ++drained) {
                    if (port_is_cancelled()) break;
                    const ssize_t n = transport.receive(fd, buf, sizeof(buf));
                    if (n < 0) {
                        const int error = errno;
                        if (error == EINTR) {
                            if (std::chrono::steady_clock::now() >= deadline) break;
                            continue;
                        }
                        if (error == EAGAIN || error == EWOULDBLOCK) break;
                        return error != 0 ? error : EIO;
                    }
                    if (n == 0 && (revents & POLLHUP) != 0) break;
                    PortParsedIpv4Tcp parsed{};
                    if (port_parse_ipv4_tcp_packet(buf, static_cast<size_t>(n), parsed)) {
                        batch.packets[batch.size++] = {parsed, std::chrono::steady_clock::now()};
                    }
                }
            }
        } catch (const std::bad_alloc&) {
            return ENOMEM;
        } catch (const std::system_error& error) {
            const auto code = error.code();
            if ((code.category() == std::system_category() ||
                 code.category() == std::generic_category()) && code.value() > 0) {
                return code.value();
            }
            return EIO;
        } catch (...) {
            return EIO;
        }

        if ((revents & POLLERR) != 0) {
            int error = 0;
            socklen_t len = sizeof(error);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) < 0) return errno;
            return len == sizeof(error) && error != 0 ? error : EIO;
        }
        if ((revents & POLLHUP) != 0) return ENOTCONN;
        return 0;
    }

    SynDemuxer() {
        std::random_device rd;
        const uint64_t now_ns = static_cast<uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        const uint32_t seed = rd() ^ static_cast<uint32_t>(now_ns) ^
                              static_cast<uint32_t>(now_ns >> 32);
        rng_.seed(seed);
    }

    bool ensure_socket_locked(PortSynTransport* transport, int& err_out) {
        if (sock_.get() >= 0 && active_transport_ == transport) return true;
        sock_ = FdGuard(-1);
        active_transport_ = nullptr;
        has_cached_route_ = false;
        FdGuard opened = transport->open_socket(err_out);
        if (opened.get() < 0) return false;
        sock_ = std::move(opened);
        active_transport_ = transport;
        return true;
    }

    bool resolve_route_locked(PortSynTransport* transport,
                              const std::array<uint8_t, 4>& remote_ip,
                              uint16_t dst_port,
                              std::array<uint8_t, 4>& local_ip_out,
                              int& err_out) {
        err_out = 0;
        if (has_cached_route_ && active_transport_ == transport &&
            cached_remote_ip_ == remote_ip) {
            local_ip_out = cached_local_ip_;
            return true;
        }
        std::array<uint8_t, 4> local{};
        if (!transport->resolve_local_ipv4(remote_ip, dst_port, local, err_out)) {
            if (err_out == 0) err_out = EHOSTUNREACH;
            return false;
        }
        if (local == std::array<uint8_t, 4>{0, 0, 0, 0}) {
            err_out = EADDRNOTAVAIL;
            return false;
        }
        cached_remote_ip_ = remote_ip;
        cached_local_ip_ = local;
        has_cached_route_ = true;
        local_ip_out = local;
        return true;
    }

    bool pick_src_port_locked(uint16_t dst_port, uint16_t& out_port) {
        const uint32_t start = static_cast<uint32_t>(rng_() % kSynSrcPortSpan);
        for (uint32_t offset = 0; offset < kSynSrcPortSpan; ++offset) {
            const uint16_t candidate = static_cast<uint16_t>(
                kSynMinSrcPort + ((start + offset) % kSynSrcPortSpan));
            const uint32_t key = make_syn_inflight_key(dst_port, candidate);
            if (inflight_.find(key) == inflight_.end()) {
                out_port = candidate;
                return true;
            }
        }
        return false;
    }

    struct AttemptEntry {
        PortSynProbeSpec spec;
        std::chrono::steady_clock::time_point sent_at;
    };

    struct ProbeRegistration {
        std::vector<AttemptEntry> attempts;
        bool completed = false;
        int receive_error = 0;
        PortSynReplyKind reply_kind = PortSynReplyKind::Ignore;
        PortSynProbeSpec matched_spec{};
        int latency_ms = -1;
    };

    std::mutex mtx_;
    std::mutex reader_mtx_;
    std::condition_variable cv_;
    size_t lease_refs_ = 0;
    FdGuard sock_{-1};
    RawIpv4SynTransport raw_transport_;
    PortSynTransport* test_transport_ = nullptr;
    PortSynTransport* active_transport_ = nullptr;
    bool has_cached_route_ = false;
    std::array<uint8_t, 4> cached_remote_ip_{};
    std::array<uint8_t, 4> cached_local_ip_{};
    std::mt19937 rng_;
    std::unordered_map<uint32_t, ProbeRegistration*> inflight_;
};

struct UdpProbe {
    int port;
    std::vector<uint8_t> payload;
};

const std::vector<UdpProbe> UDP_PROBES = {
    {53,   {0xAB,0xCD,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,
            0x07,'v','e','r','s','i','o','n',0x04,'b','i','n','d',0x00,
            0x00,0x10,0x00,0x03}},
    {161,  {0x30,0x26,0x02,0x01,0x01,0x04,0x06,'p','u','b','l','i','c',
            0xa0,0x19,0x02,0x04,0x00,0x00,0x00,0x01,0x02,0x01,0x00,0x02,
            0x01,0x00,0x30,0x0b,0x30,0x09,0x06,0x05,0x2b,0x06,0x01,
            0x02,0x01,0x05,0x00}},
    {123,  {0x1b,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}},
    {5353, {0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,
            0x05,'_','h','t','t','p',0x04,'_','t','c','p',0x05,'l','o',
            'c','a','l',0x00,0x00,0x0c,0x00,0x01}},
};

class DefaultPortConnectOps final : public PortConnectOps {
public:
    FdGuard open_nonblocking_socket(int af, int& err_out) override {
        err_out = 0;
        FdGuard sock(socket(af, SOCK_STREAM, 0));
        if (sock.get() < 0) {
            err_out = errno;
            return FdGuard(-1);
        }
        if (af == AF_INET6) enable_v6_dualstack_client(sock.get());
        const int flags = fcntl(sock.get(), F_GETFL, 0);
        if (flags < 0 || fcntl(sock.get(), F_SETFL, flags | O_NONBLOCK) < 0) {
            err_out = errno;
            return FdGuard(-1);
        }
        return sock;
    }

    int start_connect(int fd, const sockaddr* addr, socklen_t len, int& err_out) override {
        err_out = 0;
        const int rc = connect(fd, addr, len);
        if (rc != 0) err_out = errno;
        return rc;
    }

    PortWaitStatus wait_connect(int fd, int timeout_ms, short& revents_out, int& err_out) override {
        return wait_connect_until(fd, std::chrono::steady_clock::now() +
            std::chrono::milliseconds(timeout_ms), revents_out, err_out);
    }

    PortWaitStatus wait_connect_until(int fd, std::chrono::steady_clock::time_point deadline,
                                      short& revents_out, int& err_out) override {
        err_out = 0;
        const PortWaitStatus st = port_poll_until(fd, POLLOUT, deadline, &revents_out);
        if (st == PortWaitStatus::Error) {
            err_out = errno != 0 ? errno : EIO;
        }
        return st;
    }

    bool read_so_error(int fd, int& sockerr_out, int& err_out) override {
        err_out = 0;
        sockerr_out = -1;
        socklen_t errlen = sizeof(sockerr_out);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &sockerr_out, &errlen) != 0) {
            err_out = errno != 0 ? errno : EIO;
            return false;
        }
        if (errlen != sizeof(sockerr_out)) {
            err_out = EIO;
            return false;
        }
        return true;
    }
};

DefaultPortConnectOps g_default_connect_ops;
std::mutex g_connect_ops_mtx;
PortConnectOps* g_test_connect_ops = nullptr;

PortConnectOps* current_connect_ops() {
    std::lock_guard<std::mutex> lk(g_connect_ops_mtx);
    return g_test_connect_ops ? g_test_connect_ops : &g_default_connect_ops;
}

class DefaultPortUdpSendOps final : public PortUdpSendOps {
public:
    ssize_t send_datagram(int fd, const void* data, size_t len, int flags, int& err_out) override {
        err_out = 0;
        const ssize_t sent = ::send(fd, data, len, flags);
        if (sent < 0) err_out = errno;
        return sent;
    }

    PortWaitStatus wait_writable(int fd,
                                 std::chrono::steady_clock::time_point deadline,
                                 short& revents_out,
                                 int& err_out,
                                 const CancellationToken* token) override {
        err_out = 0;
        const PortWaitStatus st = port_poll_until(fd, POLLOUT, deadline, &revents_out, token);
        if (st == PortWaitStatus::Error) {
            err_out = errno != 0 ? errno : EIO;
        }
        return st;
    }

    bool read_so_error(int fd, int& sockerr_out, int& err_out) override {
        err_out = 0;
        sockerr_out = -1;
        socklen_t errlen = sizeof(sockerr_out);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &sockerr_out, &errlen) != 0) {
            err_out = errno != 0 ? errno : EIO;
            return false;
        }
        if (errlen != sizeof(sockerr_out)) {
            err_out = EIO;
            return false;
        }
        return true;
    }
};

DefaultPortUdpSendOps g_default_udp_send_ops;
std::mutex g_udp_send_ops_mtx;
PortUdpSendOps* g_test_udp_send_ops = nullptr;

PortUdpSendOps* current_udp_send_ops() {
    std::lock_guard<std::mutex> lk(g_udp_send_ops_mtx);
    return g_test_udp_send_ops ? g_test_udp_send_ops : &g_default_udp_send_ops;
}

}

std::string port_errno_message(int err_code) {
    if (err_code <= 0) return "unknown error";
    return std::generic_category().message(err_code);
}

void port_set_connect_ops_for_testing(PortConnectOps* ops) {
    std::lock_guard<std::mutex> lk(g_connect_ops_mtx);
    g_test_connect_ops = ops;
}

void port_set_udp_send_ops_for_testing(PortUdpSendOps* ops) {
    std::lock_guard<std::mutex> lk(g_udp_send_ops_mtx);
    g_test_udp_send_ops = ops;
}

PortWaitStatus port_udp_send_until(int fd,
                                   const void* data,
                                   size_t len,
                                   std::chrono::steady_clock::time_point deadline,
                                   int* err_out,
                                   const CancellationToken* token) {
    if (err_out) *err_out = 0;
    if (port_is_cancelled(token)) return PortWaitStatus::Cancelled;
    if (fd < 0 || (len > 0U && data == nullptr)) {
        if (err_out) *err_out = EINVAL;
        return PortWaitStatus::Error;
    }

    static constexpr char kEmpty = 0;
    const void* send_buf = data ? data : &kEmpty;
    PortUdpSendOps* ops = current_udp_send_ops();

    for (;;) {
        if (port_is_cancelled(token)) {
            if (err_out) *err_out = 0;
            return PortWaitStatus::Cancelled;
        }

        int send_err = 0;
        const ssize_t sent = ops->send_datagram(
            fd, send_buf, len, MSG_NOSIGNAL | MSG_DONTWAIT, send_err);
        if (sent >= 0) {
            if (static_cast<size_t>(sent) == len) {
                if (err_out) *err_out = 0;
                return PortWaitStatus::Ready;
            }
            // UDP datagrams are atomic: never resend a partial remainder.
            if (err_out) *err_out = EIO;
            return PortWaitStatus::Error;
        }

        if (send_err == EINTR) {
            if (port_is_cancelled(token)) {
                if (err_out) *err_out = 0;
                return PortWaitStatus::Cancelled;
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                if (err_out) *err_out = ETIMEDOUT;
                return PortWaitStatus::Timeout;
            }
            continue;
        }

        if (send_err == EAGAIN || send_err == EWOULDBLOCK) {
            short revents = 0;
            int wait_err = 0;
            const PortWaitStatus wait_status =
                ops->wait_writable(fd, deadline, revents, wait_err, token);
            if (wait_status == PortWaitStatus::Cancelled) {
                if (err_out) *err_out = 0;
                return PortWaitStatus::Cancelled;
            }
            if (wait_status == PortWaitStatus::Timeout) {
                if (err_out) *err_out = ETIMEDOUT;
                return PortWaitStatus::Timeout;
            }
            if (wait_status == PortWaitStatus::Error) {
                if (err_out) *err_out = wait_err != 0 ? wait_err : EIO;
                return PortWaitStatus::Error;
            }
            if ((revents & POLLNVAL) != 0) {
                if (err_out) *err_out = EBADF;
                return PortWaitStatus::Error;
            }
            if ((revents & POLLERR) != 0) {
                int sockerr = -1;
                int opt_err = 0;
                if (!ops->read_so_error(fd, sockerr, opt_err)) {
                    if (err_out) *err_out = opt_err != 0 ? opt_err : EIO;
                    return PortWaitStatus::Error;
                }
                if (err_out) *err_out = sockerr != 0 ? sockerr : EIO;
                return PortWaitStatus::Error;
            }
            if ((revents & POLLHUP) != 0 && (revents & POLLOUT) == 0) {
                if (err_out) *err_out = EPIPE;
                return PortWaitStatus::Error;
            }
            if ((revents & POLLOUT) == 0) {
                if (err_out) *err_out = EIO;
                return PortWaitStatus::Error;
            }
            continue;
        }

        if (port_is_cancelled(token)) {
            if (err_out) *err_out = 0;
            return PortWaitStatus::Cancelled;
        }
        if (err_out) *err_out = send_err != 0 ? send_err : EIO;
        return PortWaitStatus::Error;
    }
}

bool port_scan_is_v6(const std::string& ip) {
    in6_addr address{};
    return inet_pton(AF_INET6, ip.c_str(), &address) == 1;
}

FdGuard port_tcp_socket(const std::string& ip) {
    const int af = port_scan_sock_af(ip);
    FdGuard fd(socket(af, SOCK_STREAM, 0));
    if (fd.get() >= 0 && af == AF_INET6) enable_v6_dualstack_client(fd.get());
    return fd;
}

bool port_tcp_connect_to(const std::string& ip, int port, int timeout_ms, int fd) {
    if (port_is_cancelled()) return false;
    sockaddr_storage ss{};
    socklen_t slen = 0;
    if (!port_scan_fill_endpoint(ip, port, ss, slen)) return false;

    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return false;

    const int cr = connect(fd, reinterpret_cast<sockaddr*>(&ss), slen);
    if (cr == 0) {
        int sockerr = -1;
        socklen_t errlen = sizeof(sockerr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &sockerr, &errlen) != 0 ||
            errlen != sizeof(sockerr)) {
            return false;
        }
        return sockerr == 0;
    }
    if (errno != EINPROGRESS && errno != EINTR) return false;
    return port_tcp_connect_wait(fd, timeout_ms);
}

namespace {

using ConnectClock = std::chrono::steady_clock;

PortProbeOutcome probe_connect(const std::string& ip, int port, int timeout_ms, int retries,
                               std::optional<ConnectClock::time_point> calibration_deadline) {
    if (port_is_cancelled()) return {PortProbeState::Cancelled, -1, 0};

    // Validate target endpoint BEFORE opening any socket.
    sockaddr_storage ss{};
    socklen_t slen = 0;
    if (!port_scan_fill_endpoint(ip, port, ss, slen)) {
        return {PortProbeState::Error, -1, EINVAL};
    }

    PortConnectOps* ops = current_connect_ops();
    const int max_retries = std::max(0, retries);
    const int wait_ms = std::max(1, timeout_ms);

    for (int attempt = 0; attempt <= max_retries; ++attempt) {
        if (port_is_cancelled()) return {PortProbeState::Cancelled, -1, 0};

        int open_err = 0;
        FdGuard sock = ops->open_nonblocking_socket(ss.ss_family, open_err);
        if (sock.get() < 0) {
            return {PortProbeState::Error, -1, open_err != 0 ? open_err : EIO};
        }

        const auto t0 = ConnectClock::now();
        if (calibration_deadline && t0 >= *calibration_deadline) {
            return {PortProbeState::Filtered, -1, ETIMEDOUT};
        }
        const auto elapsed_ms = [t0] {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                ConnectClock::now() - t0).count();
            return static_cast<int>(std::clamp<long long>(
                elapsed, 1, std::numeric_limits<int>::max()));
        };
        const auto classify_connect_error = [&](int err, bool& should_retry) -> PortProbeOutcome {
            should_retry = false;
            if (err == ECONNREFUSED || err == ECONNRESET) {
                // Phase 0 can use a refusal as a latency sample without
                // changing the latency reported by ordinary closed probes.
                const int latency = calibration_deadline && err == ECONNREFUSED ? elapsed_ms() : -1;
                return {PortProbeState::Closed, latency, err};
            }
            if (err == ETIMEDOUT || err == EAGAIN || err == EADDRINUSE) {
                should_retry = attempt < max_retries;
            }
            if (err == ETIMEDOUT) return {PortProbeState::Filtered, -1, err};
            return {PortProbeState::Error, -1, err != 0 ? err : EIO};
        };
        int conn_err = 0;
        const int cr = ops->start_connect(sock.get(), reinterpret_cast<const sockaddr*>(&ss), slen, conn_err);

        if (cr == 0) {
            int sockerr = -1;
            int opt_err = 0;
            if (!ops->read_so_error(sock.get(), sockerr, opt_err)) {
                return {PortProbeState::Error, -1, opt_err != 0 ? opt_err : EIO};
            }
            if (sockerr == 0) {
                return {PortProbeState::Open, elapsed_ms(), 0};
            }
            bool should_retry = false;
            const PortProbeOutcome out = classify_connect_error(sockerr, should_retry);
            if (!should_retry) return out;
            if (!port_sleep_for_ms(50)) return {PortProbeState::Cancelled, -1, 0};
            continue;
        }

        if (conn_err != EINPROGRESS && conn_err != EINTR) {
            bool should_retry = false;
            const PortProbeOutcome out = classify_connect_error(conn_err, should_retry);
            if (!should_retry) return out;
            if (!port_sleep_for_ms(50)) return {PortProbeState::Cancelled, -1, 0};
            continue;
        }

        short revents = 0;
        int poll_err = 0;
        const PortWaitStatus wait_status = calibration_deadline
            ? ops->wait_connect_until(sock.get(),
                  std::min(*calibration_deadline, t0 + std::chrono::milliseconds(wait_ms)),
                  revents, poll_err)
            : ops->wait_connect(sock.get(), wait_ms, revents, poll_err);
        if (wait_status == PortWaitStatus::Cancelled) {
            return {PortProbeState::Cancelled, -1, 0};
        }
        if (wait_status == PortWaitStatus::Error) {
            return {PortProbeState::Error, -1, poll_err != 0 ? poll_err : EIO};
        }

        if (wait_status == PortWaitStatus::Ready) {
            if ((revents & POLLNVAL) != 0) {
                return {PortProbeState::Error, -1, EBADF};
            }
            if ((revents & (POLLOUT | POLLERR | POLLHUP)) == 0) {
                return {PortProbeState::Error, -1, EIO};
            }

            int sockerr = -1;
            int opt_err = 0;
            if (!ops->read_so_error(sock.get(), sockerr, opt_err)) {
                return {PortProbeState::Error, -1, opt_err != 0 ? opt_err : EIO};
            }

            if (sockerr == 0) {
                if ((revents & POLLOUT) != 0 && (revents & POLLERR) == 0) {
                    return {PortProbeState::Open, elapsed_ms(), 0};
                }
                return {PortProbeState::Closed, -1, ECONNRESET};
            }

            bool should_retry = false;
            const PortProbeOutcome out = classify_connect_error(sockerr, should_retry);
            if (!should_retry) return out;
            if (!port_sleep_for_ms(50)) return {PortProbeState::Cancelled, -1, 0};
            continue;
        }

        if (attempt == max_retries) {
            return {PortProbeState::Filtered, -1, ETIMEDOUT};
        }
        if (!port_sleep_for_ms(50)) return {PortProbeState::Cancelled, -1, 0};
    }

    return {PortProbeState::Filtered, -1, ETIMEDOUT};
}

} // namespace

AdaptiveConfig calibrate_port_target(const std::string& ip,
                                    const std::vector<int>& allowed_ports, int timeout_ms) {
    using namespace std::chrono;
    AdaptiveConfig cfg{1500, 3000, 2, 50, -1};
    std::vector<int> rtts;
    const auto deadline = ConnectClock::now() + milliseconds(1500);

    // Sample only the first five selected ports and never retry a sample.
    const auto count = std::min<std::size_t>(5, allowed_ports.size());
    for (std::size_t index = 0; index < count; ++index) {
        if (port_is_cancelled() || deadline - ConnectClock::now() < milliseconds(1)) break;
        const auto sample = probe_connect(ip, allowed_ports[index], timeout_ms, 0, deadline);
        if (port_is_cancelled() || ConnectClock::now() >= deadline) break;
        if (sample.latency_ms > 0) rtts.push_back(sample.latency_ms);
    }

    if (rtts.empty()) return cfg;

    std::sort(rtts.begin(), rtts.end());
    cfg.median_rtt = rtts[rtts.size() / 2];
    cfg.connect_ms = static_cast<int>(std::clamp(cfg.median_rtt * 3LL, 200LL, 3000LL));
    cfg.banner_ms = static_cast<int>(std::clamp(cfg.median_rtt * 5LL, 500LL, 5000LL));
    cfg.retry_count = (cfg.median_rtt < 50) ? 1 : 2;

    if (cfg.median_rtt < 20) cfg.pool_size = 300;
    else if (cfg.median_rtt < 100) cfg.pool_size = 150;
    else cfg.pool_size = 60;

    return cfg;
}

PortProbeOutcome port_probe_connect_ex(const std::string& ip, int port, int timeout_ms, int retries) {
    return probe_connect(ip, port, timeout_ms, retries, std::nullopt);
}

std::pair<int,bool> port_probe_connect(const std::string& ip, int port, int timeout_ms, int retries) {
    return port_probe_to_legacy_pair(port_probe_connect_ex(ip, port, timeout_ms, retries));
}

uint16_t port_tcp_ipv4_checksum(const std::array<uint8_t, 4>& src_ip,
                                const std::array<uint8_t, 4>& dst_ip,
                                const uint8_t* tcp_segment,
                                size_t tcp_len) {
    if (!tcp_segment || tcp_len > 65535U) return 0;

    uint32_t sum = 0;
    sum += (static_cast<uint32_t>(src_ip[0]) << 8) | static_cast<uint32_t>(src_ip[1]);
    sum += (static_cast<uint32_t>(src_ip[2]) << 8) | static_cast<uint32_t>(src_ip[3]);
    sum += (static_cast<uint32_t>(dst_ip[0]) << 8) | static_cast<uint32_t>(dst_ip[1]);
    sum += (static_cast<uint32_t>(dst_ip[2]) << 8) | static_cast<uint32_t>(dst_ip[3]);
    sum += static_cast<uint32_t>(IPPROTO_TCP);
    sum += static_cast<uint32_t>(tcp_len);

    size_t i = 0;
    for (; i + 1U < tcp_len; i += 2U) {
        sum += (static_cast<uint32_t>(tcp_segment[i]) << 8) |
               static_cast<uint32_t>(tcp_segment[i + 1U]);
    }
    if (i < tcp_len) {
        sum += static_cast<uint32_t>(tcp_segment[i]) << 8;
    }

    while ((sum >> 16) != 0U) {
        sum = (sum & 0xffffU) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xffffU);
}

std::array<uint8_t, 20> port_build_tcp_syn_segment(const PortSynProbeSpec& spec) {
    std::array<uint8_t, 20> seg{};
    write_be16(&seg[0], spec.src_port);
    write_be16(&seg[2], spec.dst_port);
    write_be32(&seg[4], spec.seq);
    write_be32(&seg[8], 0U);
    seg[12] = 0x50U; // data offset = 5 words (20 bytes)
    seg[13] = kTcpFlagSyn;
    write_be16(&seg[14], static_cast<uint16_t>(5840U));
    write_be16(&seg[16], 0U);
    write_be16(&seg[18], 0U);
    const uint16_t csum = port_tcp_ipv4_checksum(spec.local_ip, spec.remote_ip,
                                                 seg.data(), seg.size());
    write_be16(&seg[16], csum);
    return seg;
}

std::array<uint8_t, 20> port_build_tcp_rst_segment(const PortSynProbeSpec& spec, uint32_t rst_seq) {
    std::array<uint8_t, 20> seg{};
    write_be16(&seg[0], spec.src_port);
    write_be16(&seg[2], spec.dst_port);
    write_be32(&seg[4], rst_seq);
    write_be32(&seg[8], 0U);
    seg[12] = 0x50U; // data offset = 5 words (20 bytes)
    seg[13] = kTcpFlagRst;
    write_be16(&seg[14], 0U);
    write_be16(&seg[16], 0U);
    write_be16(&seg[18], 0U);
    const uint16_t csum = port_tcp_ipv4_checksum(spec.local_ip, spec.remote_ip,
                                                 seg.data(), seg.size());
    write_be16(&seg[16], csum);
    return seg;
}

bool port_parse_ipv4_tcp_packet(const uint8_t* frame, size_t frame_len, PortParsedIpv4Tcp& out) {
    if (!frame || frame_len < 40U) return false;

    const uint8_t version = static_cast<uint8_t>(frame[0] >> 4);
    const size_t ihl_bytes = static_cast<size_t>(frame[0] & 0x0fU) * 4U;
    if (version != 4U || ihl_bytes < 20U || frame_len < ihl_bytes) return false;

    const size_t ip_total_len = static_cast<size_t>(read_be16(frame + 2));
    if (ip_total_len < ihl_bytes + 20U || ip_total_len > frame_len) return false;

    const uint16_t frag_field = read_be16(frame + 6);
    if ((frag_field & kIpv4FragMask) != 0U) return false;

    if (frame[9] != static_cast<uint8_t>(IPPROTO_TCP)) return false;

    const size_t tcp_avail = ip_total_len - ihl_bytes;
    if (tcp_avail < 20U) return false;
    const uint8_t* tcp = frame + ihl_bytes;

    const size_t tcp_hdr_len = static_cast<size_t>((tcp[12] >> 4) & 0x0fU) * 4U;
    if (tcp_hdr_len < 20U || tcp_avail < tcp_hdr_len) return false;

    std::memcpy(out.src_ip.data(), frame + 12, out.src_ip.size());
    std::memcpy(out.dst_ip.data(), frame + 16, out.dst_ip.size());
    out.src_port = read_be16(tcp + 0);
    out.dst_port = read_be16(tcp + 2);
    out.seq = read_be32(tcp + 4);
    out.ack_seq = read_be32(tcp + 8);
    out.window = read_be16(tcp + 14);
    out.flags = tcp[13];
    out.ttl = frame[8];
    return true;
}

PortSynReplyKind port_classify_tcp_syn_reply(const PortParsedIpv4Tcp& pkt,
                                             const PortSynProbeSpec& expected) {
    if (pkt.src_ip != expected.remote_ip) return PortSynReplyKind::Ignore;
    if (pkt.dst_ip != expected.local_ip) return PortSynReplyKind::Ignore;
    if (pkt.src_port != expected.dst_port) return PortSynReplyKind::Ignore;
    if (pkt.dst_port != expected.src_port) return PortSynReplyKind::Ignore;

    const uint32_t expected_ack = expected.seq + 1U;
    if ((pkt.flags & kTcpFlagRst) != 0U) {
        if ((pkt.flags & kTcpFlagSyn) != 0U) return PortSynReplyKind::Ignore;
        return pkt.ack_seq == expected_ack ? PortSynReplyKind::ClosedRst
                                           : PortSynReplyKind::Ignore;
    }

    if ((pkt.flags & (kTcpFlagSyn | kTcpFlagAck)) == (kTcpFlagSyn | kTcpFlagAck) &&
        (pkt.flags & kTcpFlagFin) == 0U) {
        return pkt.ack_seq == expected_ack ? PortSynReplyKind::OpenSynAck
                                           : PortSynReplyKind::Ignore;
    }

    return PortSynReplyKind::Ignore;
}

PortSynReplyKind port_match_tcp_syn_reply(const uint8_t* frame, size_t frame_len,
                                          const PortSynProbeSpec& expected) {
    PortParsedIpv4Tcp parsed{};
    if (!port_parse_ipv4_tcp_packet(frame, frame_len, parsed)) {
        return PortSynReplyKind::Ignore;
    }
    return port_classify_tcp_syn_reply(parsed, expected);
}

void port_syn_session_acquire() {
    SynDemuxer::instance().acquire_session();
}

void port_syn_session_release() {
    SynDemuxer::instance().release_session();
}

PortSynSessionOpenResult PortSynSessionGuard::open_socket() const {
    if (!active) return {};
    return SynDemuxer::instance().open_session_socket();
}

void port_set_syn_transport_for_testing(PortSynTransport* transport) {
    SynDemuxer::instance().set_transport_for_testing(transport);
}

int PortSynTransport::poll_readable(int fd, int timeout_ms, short& revents_out) {
    pollfd pfd{fd, POLLIN, 0};
    const int rc = poll(&pfd, 1, timeout_ms);
    revents_out = pfd.revents;
    return rc;
}

ssize_t PortSynTransport::receive(int fd, uint8_t* buffer, size_t buffer_size) {
    return recv(fd, buffer, buffer_size, MSG_DONTWAIT);
}

namespace {
std::mutex g_syn_sniff_factory_mtx;
std::function<FdGuard()> g_syn_sniff_factory;
PortSynLocalEndpointQuery g_syn_local_endpoint_query;
} // namespace

void port_set_syn_sniff_factory_for_testing(std::function<FdGuard()> factory) {
    std::lock_guard<std::mutex> lk(g_syn_sniff_factory_mtx);
    g_syn_sniff_factory = std::move(factory);
}

void port_set_syn_local_endpoint_query_for_testing(PortSynLocalEndpointQuery query) {
    std::lock_guard<std::mutex> lk(g_syn_sniff_factory_mtx);
    g_syn_local_endpoint_query = std::move(query);
}

std::string port_format_tcp_syn_os_signature(uint8_t ttl, uint16_t window) {
    std::string sig;
    if (ttl > 64U && ttl <= 128U) {
        if (window == 8192U || window == 64240U || window == 65535U || window == 16384U) {
            sig = "Windows";
        } else {
            sig = "Windows/Unknown";
        }
    } else if (ttl <= 64U) {
        if (window == 29200U || window == 5840U || window == 14600U) {
            sig = "Linux (Kernel 2.6 - 5.x)";
        } else if (window == 65535U) {
            sig = "macOS/FreeBSD";
        } else {
            sig = "Linux/Unix";
        }
    } else {
        if (window == 4128U || window == 16384U) {
            sig = "Network Device (Cisco/Juniper)";
        } else {
            sig = "Embedded System";
        }
    }
    sig += " (TTL=" + std::to_string(static_cast<unsigned int>(ttl)) +
           " IWS=" + std::to_string(static_cast<unsigned int>(window)) + ")";
    return sig;
}

PortSynFpPacketAction port_inspect_tcp_syn_fp_packet(
    const uint8_t* frame,
    size_t frame_len,
    const std::array<uint8_t, 4>& expected_remote_ip,
    uint16_t expected_remote_port,
    const std::array<uint8_t, 4>* expected_local_ip,
    uint16_t expected_local_port,
    std::string& signature_out) {
    signature_out.clear();

    constexpr std::array<uint8_t, 4> kZeroIpv4{0, 0, 0, 0};
    if (expected_remote_ip == kZeroIpv4 || expected_remote_port == 0U ||
        expected_local_ip == nullptr || *expected_local_ip == kZeroIpv4 ||
        expected_local_port == 0U) {
        return PortSynFpPacketAction::Ignore;
    }

    PortParsedIpv4Tcp pkt{};
    if (!port_parse_ipv4_tcp_packet(frame, frame_len, pkt)) {
        return PortSynFpPacketAction::Ignore;
    }

    if (pkt.src_ip != expected_remote_ip) return PortSynFpPacketAction::Ignore;
    if (pkt.src_port != expected_remote_port) return PortSynFpPacketAction::Ignore;
    if (pkt.dst_ip != *expected_local_ip) return PortSynFpPacketAction::Ignore;
    if (pkt.dst_port != expected_local_port) return PortSynFpPacketAction::Ignore;

    if ((pkt.flags & kTcpFlagRst) != 0U) {
        if ((pkt.flags & kTcpFlagSyn) != 0U) return PortSynFpPacketAction::Ignore;
        return PortSynFpPacketAction::PeerReset;
    }

    if ((pkt.flags & (kTcpFlagSyn | kTcpFlagAck)) == (kTcpFlagSyn | kTcpFlagAck) &&
        (pkt.flags & kTcpFlagFin) == 0U) {
        if (pkt.ttl == 0U) return PortSynFpPacketAction::Ignore;
        signature_out = port_format_tcp_syn_os_signature(pkt.ttl, pkt.window);
        return PortSynFpPacketAction::MatchedSynAck;
    }

    return PortSynFpPacketAction::Ignore;
}

std::string port_tcp_syn_fingerprint(const std::string& ip, int port, int timeout_ms) {
    if (port_is_cancelled() || port < 1 || port > 65535) return {};

    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_port = htons(static_cast<uint16_t>(port));
    if (inet_pton(AF_INET, ip.c_str(), &dest.sin_addr) != 1) return {};

    std::array<uint8_t, 4> expected_remote_ip{};
    std::memcpy(expected_remote_ip.data(), &dest.sin_addr.s_addr, expected_remote_ip.size());
    constexpr std::array<uint8_t, 4> kZeroIpv4{0, 0, 0, 0};
    if (expected_remote_ip == kZeroIpv4) return {};

    std::function<FdGuard()> factory;
    PortSynLocalEndpointQuery local_endpoint_query;
    {
        std::lock_guard<std::mutex> lk(g_syn_sniff_factory_mtx);
        factory = g_syn_sniff_factory;
        local_endpoint_query = g_syn_local_endpoint_query;
    }

    FdGuard sniff_sock(-1);
    if (factory) {
        sniff_sock = factory();
    } else {
        if (!has_cap_net_raw()) return {};
        sniff_sock = FdGuard(socket(AF_INET, SOCK_RAW, IPPROTO_TCP));
    }
    if (sniff_sock.get() < 0) return {};

    const int sflags = fcntl(sniff_sock.get(), F_GETFL, 0);
    if (sflags < 0 || fcntl(sniff_sock.get(), F_SETFL, sflags | O_NONBLOCK) < 0) {
        return {};
    }

    FdGuard conn_sock(socket(AF_INET, SOCK_STREAM, 0));
    if (conn_sock.get() < 0) return {};

    const int cflags = fcntl(conn_sock.get(), F_GETFL, 0);
    if (cflags < 0 || fcntl(conn_sock.get(), F_SETFL, cflags | O_NONBLOCK) < 0) {
        return {};
    }

    const int cr = connect(conn_sock.get(), reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
    if (cr != 0 && errno != EINPROGRESS) return {};

    sockaddr_in local_sin{};
    socklen_t local_len = sizeof(local_sin);
    const int gsn_rc = local_endpoint_query
        ? local_endpoint_query(conn_sock.get(), reinterpret_cast<sockaddr*>(&local_sin), &local_len)
        : getsockname(conn_sock.get(), reinterpret_cast<sockaddr*>(&local_sin), &local_len);
    if (gsn_rc != 0 ||
        local_len != static_cast<socklen_t>(sizeof(sockaddr_in)) ||
        local_sin.sin_family != AF_INET) {
        return {};
    }
    std::array<uint8_t, 4> expected_local_ip{};
    std::memcpy(expected_local_ip.data(), &local_sin.sin_addr.s_addr, expected_local_ip.size());
    const uint16_t expected_local_port = ntohs(local_sin.sin_port);
    if (expected_local_ip == kZeroIpv4 || expected_local_port == 0U) {
        return {};
    }

    const int wait_ms = std::max(1, timeout_ms);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);
    std::array<uint8_t, 2048> buffer{};
    std::string sig;

    for (;;) {
        short revents = 0;
        const PortWaitStatus st = port_poll_until(sniff_sock.get(), POLLIN, deadline, &revents);
        if (st != PortWaitStatus::Ready) break;
        if ((revents & POLLHUP) && !(revents & POLLIN)) break;
        if (!(revents & (POLLIN | POLLERR | POLLHUP))) continue;

        for (int drained = 0; drained < 256; ++drained) {
            ssize_t n = -1;
            do {
                n = recv(sniff_sock.get(), buffer.data(), buffer.size(), MSG_DONTWAIT);
            } while (n < 0 && errno == EINTR && !port_is_cancelled());

            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                return {};
            }

            const PortSynFpPacketAction action = port_inspect_tcp_syn_fp_packet(
                buffer.data(), static_cast<size_t>(n),
                expected_remote_ip, static_cast<uint16_t>(port),
                &expected_local_ip, expected_local_port, sig);
            if (action == PortSynFpPacketAction::MatchedSynAck) return sig;
            if (action == PortSynFpPacketAction::PeerReset) return {};
        }
    }

    return {};
}

PortProbeOutcome port_probe_syn_ex(const std::string& ip, int port, int timeout_ms, int retries) {
    if (port_is_cancelled()) return {PortProbeState::Cancelled, -1, 0};
    if (port < 1 || port > 65535) return {PortProbeState::Error, -1, EINVAL};
    if (port_scan_is_v6(ip)) return port_probe_connect_ex(ip, port, timeout_ms, retries);

    in_addr remote_addr{};
    if (inet_pton(AF_INET, ip.c_str(), &remote_addr) != 1) {
        return {PortProbeState::Error, -1, EINVAL};
    }

    std::array<uint8_t, 4> remote_ip{};
    std::memcpy(remote_ip.data(), &remote_addr.s_addr, remote_ip.size());

    const auto res = SynDemuxer::instance().probe(remote_ip, static_cast<uint16_t>(port), timeout_ms, retries);
    switch (res.outcome) {
        case SynDemuxer::Outcome::Open:
            return {PortProbeState::Open, res.latency_ms, 0};
        case SynDemuxer::Outcome::Closed:
            return {PortProbeState::Closed, -1, 0};
        case SynDemuxer::Outcome::Cancelled:
            return {PortProbeState::Cancelled, -1, 0};
        case SynDemuxer::Outcome::Filtered:
            return {PortProbeState::Filtered, -1, 0};
        case SynDemuxer::Outcome::FallbackConnect:
            return port_probe_connect_ex(ip, port, timeout_ms, retries);
        case SynDemuxer::Outcome::Error:
            return {PortProbeState::Error, -1, res.err_code != 0 ? res.err_code : EIO};
    }
    return {PortProbeState::Error, -1, EIO};
}

std::pair<int,bool> port_probe_syn(const std::string& ip, int port, int timeout_ms, int retries) {
    return port_probe_to_legacy_pair(port_probe_syn_ex(ip, port, timeout_ms, retries));
}

PortProbeOutcome port_probe_udp_smart_ex(const std::string& ip, int port, int timeout_ms,
                                         std::string* response) {
    if (response) response->clear();
    if (port_is_cancelled()) return {PortProbeState::Cancelled, -1, 0};
    // Resolve the endpoint first so an invalid target never reaches the network.
    sockaddr_storage ss{};
    socklen_t slen = 0;
    if (!port_scan_fill_endpoint(ip, port, ss, slen)) {
        return {PortProbeState::Error, -1, EINVAL};
    }

    FdGuard sock(socket(ss.ss_family, SOCK_DGRAM, 0));
    if (sock.get() < 0) {
        return {PortProbeState::Error, -1, errno != 0 ? errno : EIO};
    }
    if (ss.ss_family == AF_INET6) enable_v6_dualstack_client(sock.get());
    const int flags = fcntl(sock.get(), F_GETFL, 0);
    if (flags < 0 || fcntl(sock.get(), F_SETFL, flags | O_NONBLOCK) < 0) {
        return {PortProbeState::Error, -1, errno != 0 ? errno : EIO};
    }

    std::vector<uint8_t> payload = {0x00, 0x00, 0x00, 0x00};
    for (const auto& probe : UDP_PROBES) {
        if (probe.port == port) {
            payload = probe.payload;
            break;
        }
    }

    const auto t0 = std::chrono::steady_clock::now();
    const auto deadline = t0 + std::chrono::milliseconds(std::max(1, timeout_ms));
    if (connect(sock.get(), reinterpret_cast<sockaddr*>(&ss), slen) != 0) {
        const int err = errno;
        if (err == ECONNREFUSED) return {PortProbeState::Closed, -1, err};
        return {PortProbeState::Error, -1, err != 0 ? err : EIO};
    }

    int send_err = 0;
    const PortWaitStatus send_status =
        port_udp_send_until(sock.get(), payload.data(), payload.size(), deadline, &send_err);
    if (send_status == PortWaitStatus::Cancelled) {
        return {PortProbeState::Cancelled, -1, 0};
    }
    if (send_status == PortWaitStatus::Timeout) {
        return {PortProbeState::Error, -1, send_err != 0 ? send_err : ETIMEDOUT};
    }
    if (send_status != PortWaitStatus::Ready) {
        if (send_err == ECONNREFUSED) return {PortProbeState::Closed, -1, send_err};
        return {PortProbeState::Error, -1, send_err != 0 ? send_err : EIO};
    }

    char buf[1024];
    for (;;) {
        short revents = 0;
        const PortWaitStatus wait_status = port_poll_until(sock.get(), POLLIN, deadline, &revents);
        if (wait_status == PortWaitStatus::Cancelled) {
            return {PortProbeState::Cancelled, -1, 0};
        }
        if (wait_status == PortWaitStatus::Error) {
            return {PortProbeState::Error, -1, errno != 0 ? errno : EIO};
        }
        if (wait_status == PortWaitStatus::Timeout) break;
        if ((revents & POLLNVAL) != 0) {
            return {PortProbeState::Error, -1, EBADF};
        }

        // POLLERR carries an ICMP port-unreachable; recv() reports it as ECONNREFUSED.
        ssize_t n = -1;
        do {
            n = recv(sock.get(), buf, sizeof(buf), MSG_DONTWAIT);
        } while (n < 0 && errno == EINTR && !port_is_cancelled());

        if (n >= 0) {
            if (response && n > 0) {
                response->assign(buf, static_cast<size_t>(n));
            }
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();
            const int ms = static_cast<int>(std::clamp<long long>(
                elapsed, 1, std::numeric_limits<int>::max()));
            return {PortProbeState::Open, ms, 0};
        }
        const int recv_err = errno;
        if (port_is_cancelled()) return {PortProbeState::Cancelled, -1, 0};
        if (recv_err == ECONNREFUSED) return {PortProbeState::Closed, -1, recv_err};
        if (recv_err == EAGAIN || recv_err == EWOULDBLOCK) {
            if ((revents & POLLERR) != 0) {
                int sockerr = 0;
                socklen_t errlen = sizeof(sockerr);
                if (getsockopt(sock.get(), SOL_SOCKET, SO_ERROR, &sockerr, &errlen) == 0 &&
                    errlen == sizeof(sockerr) && sockerr != 0) {
                    if (sockerr == ECONNREFUSED) {
                        return {PortProbeState::Closed, -1, sockerr};
                    }
                    return {PortProbeState::Error, -1, sockerr};
                }
            }
            continue;
        }
        return {PortProbeState::Error, -1, recv_err != 0 ? recv_err : EIO};
    }

    return {PortProbeState::OpenFiltered, -1, 0};
}

std::pair<int,bool> port_probe_udp_smart(const std::string& ip, int port, int timeout_ms,
                                         std::string* response) {
    return port_probe_to_legacy_pair(port_probe_udp_smart_ex(ip, port, timeout_ms, response));
}

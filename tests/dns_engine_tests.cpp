// Exercise the real c-ares engine against a loopback UDP fixture. Including the
// implementation also permits malformed wire replies without external traffic.
#include "../src/dns_engine.cpp"
#include "port_probe.hpp"

#include <array>
#include <condition_variable>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <sys/time.h>

ScanResult g_result;
CancellationToken g_cancel_token;
std::mutex g_print_mtx, g_result_mtx;
std::string safe_exec(const std::vector<std::string>&, int) {
    throw std::logic_error("DNS engine tests must never execute helpers");
}

struct DnsEngineTestAccess {
    static void set_resolvers(DnsEngine& engine, std::vector<std::string> endpoints) {
        std::lock_guard<std::mutex> lock(engine.custom_resolvers_mtx_);
        engine.custom_resolvers_ = std::move(endpoints);
    }
    // C8-2: freeze the default pool as empty so lookups fall through to the system NSS
    // fallback without resolver health probes (no network).
    static void pin_empty_default_pool(DnsEngine& engine) {
        std::call_once(engine.default_resolvers_once_, [] {});
    }
};

namespace {
using Bytes = std::vector<unsigned char>;
int checks = 0;
void check(bool value, const char* label) {
    ++checks;
    if (!value) throw std::runtime_error(label);
}
void integer(Bytes& bytes, unsigned value) {
    bytes.push_back(static_cast<unsigned char>(value >> 8));
    bytes.push_back(static_cast<unsigned char>(value));
}
void name(Bytes& bytes, const std::string& host) {
    std::size_t begin = 0;
    while (begin < host.size()) {
        const auto dot = host.find('.', begin);
        const auto end = dot == std::string::npos ? host.size() : dot;
        bytes.push_back(static_cast<unsigned char>(end - begin));
        bytes.insert(bytes.end(),
                     host.begin() + static_cast<std::ptrdiff_t>(begin),
                     host.begin() + static_cast<std::ptrdiff_t>(end));
        if (dot == std::string::npos) break;
        begin = dot + 1;
    }
    bytes.push_back(0);
}
struct RR { std::string owner; int type; Bytes value; };
RR address(const std::string& host, int type, const char* ip = nullptr) {
    const char* addr = ip ? ip : (type == ns_t_a ? "192.0.2.10" : "2001:db8::10");
    RR rr{host, type, Bytes(type == ns_t_a ? 4 : 16)};
    inet_pton(type == ns_t_a ? AF_INET : AF_INET6, addr, rr.value.data());
    return rr;
}
RR alias(const std::string& host, const std::string& target) {
    RR rr{host, ns_t_cname, {}}; name(rr.value, target); return rr;
}
RR ptr_record(const std::string& owner, const std::string& target) {
    RR rr{owner, ns_t_ptr, {}}; name(rr.value, target); return rr;
}
Bytes reply(const std::string& host, int type, int status, const std::vector<RR>& records,
            unsigned flags = 0x8180) {
    Bytes bytes;
    integer(bytes, 123); integer(bytes, flags | static_cast<unsigned>(status));
    integer(bytes, 1); integer(bytes, static_cast<unsigned>(records.size())); integer(bytes, 0); integer(bytes, 0);
    name(bytes, host); integer(bytes, static_cast<unsigned>(type)); integer(bytes, 1);
    for (const auto& rr : records) {
        name(bytes, rr.owner); integer(bytes, static_cast<unsigned>(rr.type)); integer(bytes, 1);
        integer(bytes, 0); integer(bytes, 60); integer(bytes, static_cast<unsigned>(rr.value.size()));
        bytes.insert(bytes.end(), rr.value.begin(), rr.value.end());
    }
    return bytes;
}

class LocalDns {
    int fd_ = -1;
    std::atomic<bool> stop_{false};
    std::thread worker_;
public:
    std::atomic<bool> refuse_negative{false};
    std::atomic<bool> silent{false};
    std::atomic<int> requests{0};
    std::string endpoint;
    explicit LocalDns(std::string ipv4 = "192.0.2.10") {
        fd_ = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd_ < 0) throw std::runtime_error("socket fixture failed");
        sockaddr_in local{}; local.sin_family = AF_INET; local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(fd_, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0) {
            close(fd_); throw std::runtime_error("loopback bind fixture failed");
        }
        socklen_t length = sizeof(local);
        getsockname(fd_, reinterpret_cast<sockaddr*>(&local), &length);
        endpoint = "127.0.0.1:" + std::to_string(ntohs(local.sin_port));
        timeval timeout{0, 50000};
        setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        worker_ = std::thread([this, ipv4 = std::move(ipv4)] {
            while (!stop_) {
                unsigned char packet[4096]{};
                sockaddr_in peer{}; socklen_t length = sizeof(peer);
                const auto count = recvfrom(fd_, packet, sizeof(packet), 0, reinterpret_cast<sockaddr*>(&peer), &length);
                if (count < 17) continue;
                ++requests;
                if (silent) continue;
                std::string host;
                std::size_t offset = 12;
                while (offset < static_cast<std::size_t>(count) && packet[offset]) {
                    const auto size = packet[offset++];
                    if (size > 63 || offset + size >= static_cast<std::size_t>(count)) break;
                    if (!host.empty()) host += '.';
                    host.append(reinterpret_cast<char*>(packet + offset), size); offset += size;
                }
                if (++offset + 4 > static_cast<std::size_t>(count)) continue;
                const int type = packet[offset] * 256 + packet[offset + 1];
                if (host.rfind("timeout.", 0) == 0) continue;
                int status = 0;
                std::vector<RR> records;
                if (host.size() >= 8 && host.compare(host.size() - 8, 8, ".invalid") == 0)
                    status = refuse_negative ? 2 : 3;
                else if (host == "negative.test") status = 3;
                else if (host == "error.test" || (host == "partial.test" && type == ns_t_aaaa)) status = 2;
                else if (host == "nodata.test" || (host == "v6.test" && type == ns_t_a)) {}
                else if (host == "bad-cname.test") records.push_back(alias("foreign.test", "edge.test"));
                else if (host == "multi.test") {
                    if (type == ns_t_a) {
                        records.push_back(address(host, ns_t_a, "192.0.2.10"));
                        records.push_back(address(host, ns_t_a, "192.0.2.20"));
                    } else if (type == ns_t_aaaa) {
                        records.push_back(address(host, ns_t_aaaa, "2001:db8::10"));
                        records.push_back(address(host, ns_t_aaaa, "2001:db8::20"));
                    }
                } else if (host == "alias.test") {
                    records.push_back(alias(host, "edge.test"));
                    if (type == ns_t_a || type == ns_t_aaaa) records.push_back(address("edge.test", type));
                } else if (type == ns_t_ptr) {
                    if (host == "99.2.0.192.in-addr.arpa") continue; // silent timeout/cancel test
                    if (host == "10.2.0.192.in-addr.arpa") {
                        records.push_back(ptr_record(host, "PTR4.Example.Test"));
                    } else if (host == "11.2.0.192.in-addr.arpa") {
                        records.push_back(alias(host, "11.0/26.2.0.192.in-addr.arpa"));
                        records.push_back(ptr_record("11.0/26.2.0.192.in-addr.arpa", "cname-ptr.example.test"));
                    } else if (host == "12.2.0.192.in-addr.arpa") {
                        records.push_back(ptr_record(host, "127.0.0.1"));
                    } else if (host == "13.2.0.192.in-addr.arpa") {
                        records.push_back(ptr_record("99.2.0.192.in-addr.arpa", "unrelated.example.test"));
                    } else if (host == "0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa") {
                        records.push_back(ptr_record(host, "PTR6.Example.Test"));
                    } else {
                        status = 3; // NXDOMAIN
                    }
                } else if (type == ns_t_a || type == ns_t_aaaa)
                    records.push_back(address(host == "foreign.test" ? "unrelated.test" : host, type,
                                              type == ns_t_a ? ipv4.c_str() : nullptr));
                auto output = reply(host, type, status, records);
                output[0] = packet[0]; output[1] = packet[1];
                sendto(fd_, output.data(), output.size(), 0, reinterpret_cast<sockaddr*>(&peer), length);
            }
        });
    }
    ~LocalDns() { stop_ = true; if (worker_.joinable()) worker_.join(); if (fd_ >= 0) close(fd_); }
};

template<class Function> bool throws(Function fn) {
    try { fn(); } catch (const std::exception&) { return true; } return false;
}

// C8-2: in-process getaddrinfo/freeaddrinfo fakes for the system NSS fallback (no real NSS).
struct FakeAnswer { int family; const char* ip; }; // ip == nullptr: entry without ai_addr
struct FakeAddrNode { addrinfo info; sockaddr_storage storage; };

void free_fake_addrinfo(addrinfo* list) {
    while (list) {
        addrinfo* next = list->ai_next;
        delete reinterpret_cast<FakeAddrNode*>(list); // info is the first member
        list = next;
    }
}

addrinfo* make_fake_addrinfo(const std::vector<FakeAnswer>& answers) {
    struct ListGuard {
        addrinfo* head = nullptr;
        ~ListGuard() { free_fake_addrinfo(head); }
    } list;
    addrinfo** tail = &list.head;
    for (const auto& answer : answers) {
        auto node = std::make_unique<FakeAddrNode>();
        node->info.ai_family = answer.family;
        node->info.ai_socktype = SOCK_STREAM;
        if (answer.ip) {
            node->info.ai_addr = reinterpret_cast<sockaddr*>(&node->storage);
            if (answer.family == AF_INET6) {
                auto* sa6 = reinterpret_cast<sockaddr_in6*>(&node->storage);
                sa6->sin6_family = AF_INET6;
                inet_pton(AF_INET6, answer.ip, &sa6->sin6_addr);
                node->info.ai_addrlen = static_cast<socklen_t>(sizeof(sockaddr_in6));
            } else {
                auto* sa4 = reinterpret_cast<sockaddr_in*>(&node->storage);
                sa4->sin_family = AF_INET;
                inet_pton(AF_INET, answer.ip, &sa4->sin_addr);
                node->info.ai_addrlen = static_cast<socklen_t>(sizeof(sockaddr_in));
            }
        }
        *tail = &node.release()->info;
        tail = &(*tail)->ai_next;
    }
    addrinfo* head = list.head;
    list.head = nullptr;
    return head;
}

// Shared by the fake hooks and the test: counts calls/frees, tracks concurrent
// getaddrinfo calls and blocks "hung" lookups until release().
struct NssGate {
    std::mutex mtx;
    std::condition_variable cv;
    bool open = false;
    std::atomic<int> calls{0};
    std::atomic<int> frees{0};
    std::atomic<int> active{0};
    std::atomic<int> peak{0};
    void enter() {
        calls.fetch_add(1);
        const int now = active.fetch_add(1) + 1;
        int seen = peak.load();
        while (seen < now && !peak.compare_exchange_weak(seen, now)) {}
    }
    void leave() { active.fetch_sub(1); }
    // The watchdog bounds the hang when a synchronous (pre-fix) fallback runs the
    // hook on the caller's own thread, which could otherwise never release it.
    void wait_open(std::chrono::milliseconds watchdog) {
        std::unique_lock<std::mutex> lock(mtx);
        cv.wait_for(lock, watchdog, [this] { return open; });
    }
    void release() {
        {
            std::lock_guard<std::mutex> lock(mtx);
            open = true;
        }
        cv.notify_all();
    }
};

SystemResolveHooks fake_nss_hooks(const std::shared_ptr<NssGate>& gate, std::vector<FakeAnswer> answers,
                                  bool block, int timeout_ms_override,
                                  std::chrono::milliseconds watchdog = std::chrono::milliseconds(1200)) {
    SystemResolveHooks hooks;
    hooks.getaddrinfo_fn = [gate, answers = std::move(answers), block, watchdog](
                               const char*, const char*, const addrinfo*, addrinfo** res) -> int {
        gate->enter();
        if (block) gate->wait_open(watchdog);
        gate->leave();
        *res = make_fake_addrinfo(answers);
        return *res ? 0 : EAI_NONAME;
    };
    hooks.freeaddrinfo_fn = [gate](addrinfo* list) {
        gate->frees.fetch_add(1);
        free_fake_addrinfo(list);
    };
    hooks.timeout_ms_override = timeout_ms_override;
    return hooks;
}

struct JoinOnExit {
    std::thread& thread;
    explicit JoinOnExit(std::thread& t) : thread(t) {}
    ~JoinOnExit() {
        if (thread.joinable()) thread.join();
    }
    JoinOnExit(const JoinOnExit&) = delete;
    JoinOnExit& operator=(const JoinOnExit&) = delete;
};

// Raises `flag` 20 ms after the gate has seen `calls` getaddrinfo entries, so the
// cancellation lands while the lookup is blocked inside the fake NSS call.
std::thread cancel_after_calls(const std::shared_ptr<NssGate>& gate, int calls, std::atomic<bool>& flag) {
    return std::thread([gate, calls, &flag] {
        const auto give_up = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (gate->calls.load() < calls && std::chrono::steady_clock::now() < give_up)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        flag.store(true, std::memory_order_relaxed);
    });
}
} // namespace

int main() {
    char pattern[] = "/tmp/dark-nexus-dns-engine-XXXXXX";
    const char* temporary = mkdtemp(pattern);
    if (!temporary) return 1;
    const std::filesystem::path root(temporary);
    try {
        LocalDns server, unhealthy;
        unhealthy.refuse_negative = true;
        auto& engine = DnsEngine::get();
        const auto file = root / "resolvers.txt";
        auto write = [&](const std::string& data) { std::ofstream(file) << data; };
        write(server.endpoint + '\n');
        engine.load_resolvers(file.string());
        check(engine.resolver_count() == 1, "loopback resolver passed positive and negative health checks");
        auto data = engine.resolve_batch_checked({"dual.test", "v6.test", "negative.test", "nodata.test",
            "partial.test", "error.test", "alias.test", "foreign.test"}, 8, 1500);
        check(!data.at("dual.test").failed && data.at("dual.test").ipv4.size() == 1 && data.at("dual.test").ipv6.size() == 1,
              "A and AAAA returned together");
        check(!data.at("v6.test").failed && data.at("v6.test").ipv4.empty() && !data.at("v6.test").ipv6.empty(), "AAAA-only host is discovered");
        check(!data.at("negative.test").failed && data.at("negative.test").ipv4.empty(), "NXDOMAIN is a successful negative");
        check(!data.at("nodata.test").failed && data.at("nodata.test").ipv6.empty(), "NODATA is a successful negative");
        check(data.at("partial.test").failed && !data.at("partial.test").ipv4.empty() && data.at("partial.test").ipv6.empty(), "one-family failure preserves the other family");
        check(!data.at("partial.test").ipv4_failed && data.at("partial.test").ipv6_failed &&
              !data.at("partial.test").ipv4_retryable && data.at("partial.test").ipv6_retryable,
              "temporary failure is recorded only for the failing family");
        const auto partial_before = server.requests.load();
        auto retried = engine.resolve_batch_checked({"partial.test"}, 2, 1000, 500, &data);
        check(server.requests.load() - partial_before == 1 &&
              !retried.at("partial.test").ipv4_attempted && retried.at("partial.test").ipv6_attempted &&
              retried.at("partial.test").ipv4 == data.at("partial.test").ipv4,
              "selective retry submits only AAAA and retains successful A");
        const auto missing_before = server.requests.load();
        const auto missing = engine.resolve_batch_checked({"missing.test"}, 2, 1000, 500, &data);
        check(missing.at("missing.test").failed && missing.at("missing.test").ipv4_failed &&
              missing.at("missing.test").ipv6_failed && !missing.at("missing.test").ipv4_retryable &&
              !missing.at("missing.test").ipv6_retryable && !missing.at("missing.test").ipv4_attempted &&
              !missing.at("missing.test").ipv6_attempted &&
              missing.at("missing.test").ipv4_error == "Missing previous DNS result for retry" &&
              missing.at("missing.test").ipv6_error == "Missing previous DNS result for retry" &&
              server.requests.load() == missing_before,
              "missing previous result fails explicitly without queries");
        check(data.at("error.test").failed && !data.at("error.test").error.empty(), "SERVFAIL is an operational failure");
        check(data.at("error.test").ipv4_retryable && data.at("error.test").ipv6_retryable,
              "SERVFAIL is retryable for both families");
        check(!data.at("negative.test").ipv4_retryable && !data.at("negative.test").ipv6_retryable,
              "NXDOMAIN is not retryable");
        check(!data.at("alias.test").failed && !data.at("alias.test").ipv4.empty(), "correlated CNAME chain accepted");
        check(data.at("foreign.test").failed && data.at("foreign.test").ipv4.empty(), "unrelated address owner rejected");
        check(!data.at("foreign.test").ipv4_retryable && !data.at("foreign.test").ipv6_retryable,
              "invalid address ownership is not a temporary failure");
        check(engine.resolve_cname("alias.test") == "edge.test", "CNAME enrichment validates the question and owner");
        check(engine.resolve_cname("bad-cname.test").empty(), "unrelated CNAME enrichment rejected");
        std::vector<std::string> slow;
        for (int i = 0; i < 20; ++i) slow.push_back("timeout." + std::to_string(i) + ".test");
        const auto start = std::chrono::steady_clock::now();
        data = engine.resolve_batch_checked(slow, 1, 80);
        check(std::chrono::steady_clock::now() - start < std::chrono::seconds(1), "whole-batch deadline is bounded");
        check(data.size() == slow.size() && std::all_of(data.begin(), data.end(), [](const auto& entry) { return entry.second.failed; }), "submitted and unsubmitted queries both report failure");
        check(std::all_of(data.begin(), data.end(), [](const auto& entry) {
            return entry.second.ipv4_retryable && entry.second.ipv6_retryable;
        }), "deadline-expired and unsubmitted queries can be retried");
        check(data.at(slow.front()).ipv4_attempted && data.at(slow.front()).ipv4_deadline_exceeded &&
              !data.at(slow.back()).ipv4_attempted && data.at(slow.back()).ipv4_deadline_exceeded,
              "deadline marks submitted and queued families separately");
        for (const int limit : {1, 3, 17}) {
            const int before = server.requests.load();
            engine.resolve_batch_checked(slow, limit, 80);
            const int sent = server.requests.load() - before;
            check(sent > 0 && sent <= limit, "A and AAAA together respect the concurrency cap");
        }
        data = engine.resolve_batch_checked({"error.test", "timeout.mixed.test"}, 4, 80);
        check(data.at("error.test").error.find(ares_strerror(ARES_ESERVFAIL)) != std::string::npos,
              "completed SERVFAIL diagnosis survives another host reaching the batch deadline");
        std::thread cancel([] { usleep(50000); g_cancel_token.cancelled = true; });
        const auto cancelled_at = std::chrono::steady_clock::now();
        const auto addresses = engine.resolve_aaaa("timeout.cancel.test");
        cancel.join();
        check(addresses.empty() && std::chrono::steady_clock::now() - cancelled_at < std::chrono::milliseconds(500), "AAAA lookup cancels promptly");
        const auto count = server.requests.load();
        data = engine.resolve_batch_checked({"dual.test"}, 1, 1000);
        check(data.at("dual.test").failed && server.requests == count, "pre-cancelled lookup makes no requests");
        check(!data.at("dual.test").ipv4_retryable && !data.at("dual.test").ipv6_retryable,
              "cancelled lookups are not retryable");
        check(!data.at("dual.test").ipv4_attempted && !data.at("dual.test").ipv4_deadline_exceeded,
              "pre-cancellation is neither an attempt nor a deadline");
        g_cancel_token.cancelled = false;
        {
            LocalDns second, third, fourth;
            write(server.endpoint + '\n' + second.endpoint + '\n' + third.endpoint + '\n' + fourth.endpoint + '\n');
            engine.load_resolvers(file.string());
            server.silent = second.silent = third.silent = fourth.silent = true;
            const int before = server.requests + second.requests + third.requests + fourth.requests;
            const auto timed = engine.resolve_batch_checked({"timeout.one.test"}, 1, 2000, 100);
            const int sent = server.requests + second.requests + third.requests + fourth.requests - before;
            check(sent == 2 && timed.at("timeout.one.test").ipv4_attempted &&
                  timed.at("timeout.one.test").ipv6_attempted &&
                  !timed.at("timeout.one.test").ipv4_deadline_exceeded &&
                  timed.at("timeout.one.test").ipv4_retryable,
                  "one resolver attempt per family and query timeout is distinct from batch deadline");
            server.silent = false;
            const int silent_before = second.requests + third.requests + fourth.requests;
            bool fallback_ok = true;
            for (int i = 0; i < 4; ++i) {
                fallback_ok = fallback_ok && !engine.resolve_aaaa("fallback" + std::to_string(i) + ".test").empty();
            }
            check(fallback_ok && second.requests + third.requests + fourth.requests > silent_before,
                  "legacy AAAA lookup falls back from silent resolvers");
            write(server.endpoint + '\n');
            engine.load_resolvers(file.string());
        }
        for (const auto& content : {std::string(""), std::string("# empty\n"), std::string("999.1.1.1\n"), std::string("127.0.0.1:0\n")}) {
            write(content);
            check(throws([&] { engine.load_resolvers(file.string()); }), "empty or invalid resolver file fails explicitly");
        }
        const auto fifo = root / "resolvers.fifo"; mkfifo(fifo.c_str(), 0600);
        check(throws([&] { engine.load_resolvers(fifo.string()); }), "FIFO resolver input does not block");
        check(throws([&] { engine.load_resolvers(root.string()); }), "directory resolver input rejected");
        write(std::string(2 * 1024 * 1024 + 1, 'x'));
        check(throws([&] { engine.load_resolvers(file.string()); }), "oversized resolver file rejected");
        write(unhealthy.endpoint + '\n');
        check(throws([&] { engine.load_resolvers(file.string()); }), "SERVFAIL on negative health probe is not healthy");
        write(server.endpoint + '\n' + unhealthy.endpoint + '\n');
        engine.load_resolvers(file.string());
        check(engine.resolver_count() == 1, "failed health resolvers never reenter the selected pool");
        unhealthy.silent = true;
        write(unhealthy.endpoint + '\n');
        std::thread cancel_health([] { usleep(50000); g_cancel_token.cancelled = true; });
        const auto health_at = std::chrono::steady_clock::now();
        const bool health_cancelled = throws([&] { engine.load_resolvers(file.string()); });
        cancel_health.join();
        check(health_cancelled && std::chrono::steady_clock::now() - health_at < std::chrono::milliseconds(500),
              "resolver health checks cancel promptly");
        g_cancel_token.cancelled = false;

        auto bytes = reply("wire.test", ns_t_a, 0, {address("wire.test", ns_t_a)});
        check(!parse_checked_address_reply(ARES_SUCCESS, bytes.data(), static_cast<int>(bytes.size()), "wire.test", ns_t_a).failed, "valid wire record parsed");
        bytes = reply("wire.test", ns_t_a, 0, {address("wire.test", ns_t_a)}, 0x8380);
        check(parse_checked_address_reply(ARES_SUCCESS, bytes.data(), static_cast<int>(bytes.size()), "wire.test", ns_t_a).failed, "TC reply rejected");
        bytes = reply("different.test", ns_t_a, 0, {address("different.test", ns_t_a)});
        check(parse_checked_address_reply(ARES_SUCCESS, bytes.data(), static_cast<int>(bytes.size()), "wire.test", ns_t_a).failed, "question mismatch rejected");
        bytes = reply("wire.test", ns_t_a, 3, {address("wire.test", ns_t_a)});
        check(parse_checked_address_reply(ARES_ENOTFOUND, bytes.data(), static_cast<int>(bytes.size()), "wire.test", ns_t_a).failed, "NXDOMAIN with positive data rejected");
        bytes.resize(5);
        check(parse_checked_address_reply(ARES_SUCCESS, bytes.data(), static_cast<int>(bytes.size()), "wire.test", ns_t_a).failed, "malformed wire packet rejected");

        write(server.endpoint + '\n');
        engine.load_resolvers(file.string());
        std::vector<std::string> same_shard_hosts;
        same_shard_hosts.reserve(DnsEngine::MAX_CACHE_ENTRIES_PER_SHARD + 32);
        std::string extra_shard0;
        for (std::size_t idx = 0; extra_shard0.empty(); ++idx) {
            std::string candidate = "cache" + std::to_string(idx) + ".test";
            if (shard_idx(candidate) != 0) continue;
            if (same_shard_hosts.size() < DnsEngine::MAX_CACHE_ENTRIES_PER_SHARD + 32) {
                same_shard_hosts.push_back(std::move(candidate));
            } else {
                extra_shard0 = std::move(candidate);
            }
        }
        engine.clear_cache();
        check(engine.cache_size() == 0, "cleared DNS cache starts empty");
        const std::unordered_set<std::string> no_doh;
        const auto cached_batch = engine.resolve_batch(same_shard_hosts, 32, &no_doh);
        check(cached_batch.size() == same_shard_hosts.size() &&
              std::all_of(cached_batch.begin(), cached_batch.end(), [](const auto& entry) { return !entry.second.empty(); }),
              "all shard-0 hosts resolved on loopback fixture");
        check(engine.cache_size() == DnsEngine::MAX_CACHE_ENTRIES_PER_SHARD,
              "DNS cache enforces per-shard entry capacity");
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        check(!engine.resolve(extra_shard0).empty() &&
              engine.cache_size() == DnsEngine::MAX_CACHE_ENTRIES_PER_SHARD,
              "inserting past shard limit evicts oldest entry without exceeding cap");
        const int before_hit = server.requests.load();
        check(!engine.resolve(extra_shard0).empty() &&
              server.requests.load() == before_hit &&
              engine.cache_size() == DnsEngine::MAX_CACHE_ENTRIES_PER_SHARD,
              "newly inserted shard entry hits cache without exceeding shard cap");
        engine.clear_cache();
        check(engine.cache_size() == 0, "clear_cache resets bounded cache size");

        {
            const std::string host = "engine-isolation.test";
            check(engine.resolve(host) == std::vector<std::string>{"192.0.2.10"},
                  "first engine caches the original resolver's answer");
            {
                LocalDns alternate("192.0.2.20");
                DnsEngine second;
                write(alternate.endpoint + '\n');
                second.load_resolvers(file.string());
                check(second.active_resolvers() == std::vector<std::string>{alternate.endpoint} &&
                      engine.active_resolvers() == std::vector<std::string>{server.endpoint},
                      "loading a second engine leaves the original resolver pool intact");
                check(second.resolve(host) == std::vector<std::string>{"192.0.2.20"} &&
                      engine.resolve(host) == std::vector<std::string>{"192.0.2.10"},
                      "same hostname is cached independently per engine");
            }
            check(engine.resolve("engine-after-destruction.test") == std::vector<std::string>{"192.0.2.10"},
                  "original engine can still query after the second engine is destroyed");
        }

        const auto loopback_index = if_nametoindex("lo");
        check(loopback_index != 0, "loopback interface has a scope index");
        const auto resolv_file = root / "resolv.conf";
        {
            std::ofstream out(resolv_file);
            out << "# generated resolv.conf\n"
                << "search hgw.local\n"
                << "nameserver 10.64.0.1 # inline comment\n"
                << "nameserver 10.64.0.1\n"
                << "nameserver 2001:0db8:0:0::1 ; semicolon comment\n"
                << "nameserver FE80:0:0:0::1%lo\n"
                << "nameserver fe80::1%" << loopback_index << " # same interface\n"
                << "nameserver fe80::2%dnx-bad-if\n"
                << "nameserver fe80::3%0\n"
                << "nameserver fe80::4%4294967296\n"
                << "nameserver fe80::5%\n"
                << "nameserver fe80::6%lo%lo\n"
                << "nameserver fe80::7\n"
                << "nameserver 2001:db8::2%lo\n"
                << "nameserver 192.0.2.1%lo\n"
                << "nameserver 999.1.1.1\n"
                << "nameserver\n"
                << "options edns0\n";
        }
        const auto system_resolvers = read_system_resolvers(resolv_file.string());
        check(system_resolvers ==
              std::vector<std::string>({"10.64.0.1", "[2001:db8::1]", "[fe80::1]%" + std::to_string(loopback_index)}),
              "system resolvers preserve and deduplicate valid zones and reject invalid ones");
        {
            AresChannelGuard channel;
            check(ares_init_options(&channel.channel, nullptr, 0) == ARES_SUCCESS,
                  "initialize c-ares for scoped resolver");
            check(ares_set_servers_ports_csv(channel.channel, system_resolvers.back().c_str()) == ARES_SUCCESS,
                  "c-ares accepts the normalized scoped resolver");
            std::unique_ptr<char, decltype(&ares_free_string)> selected(ares_get_servers_csv(channel.channel),
                                                                       &ares_free_string);
            check(selected && std::string(selected.get()) == "[fe80::1]:53%lo", "c-ares retains the IPv6 zone");
        }
        check(read_system_resolvers((root / "missing-resolv.conf").string()).empty(),
              "missing system resolv.conf returns empty");
        check(read_system_resolvers(root.string()).empty(),
              "directory system resolv.conf returns empty");
        check(read_system_resolvers(fifo.string()).empty(),
              "FIFO system resolv.conf returns empty without blocking");
        {
            LocalDns sys_srv;
            bool used_system = true;
            const auto kept_builtin = select_default_resolvers({server.endpoint}, {sys_srv.endpoint}, used_system, 150);
            check(!used_system && kept_builtin == std::vector<std::string>({server.endpoint}),
                  "healthy built-in resolvers skip system fallback");
            const auto fb_selected = select_default_resolvers({unhealthy.endpoint}, {sys_srv.endpoint}, used_system, 150);
            check(used_system && fb_selected == std::vector<std::string>({sys_srv.endpoint}),
                  "unhealthy built-in resolvers fall back to healthy system resolver");
            const auto none_selected = select_default_resolvers({unhealthy.endpoint}, {unhealthy.endpoint}, used_system, 150);
            check(!used_system && none_selected.empty(),
                  "unhealthy built-in and system resolvers yield empty pool");
        }
        check(!engine.using_system_resolvers(),
              "custom loaded resolvers do not report system fallback");

        {
            LocalDns first, second;
            const auto zone = '%' + std::to_string(loopback_index);
            DnsEngineTestAccess::set_resolvers(engine, {first.endpoint, "[fe80::1]:5353" + zone,
                                                       second.endpoint, "[fe80::2]:5353" + zone});
            for (int attempt = 0; attempt < 4; ++attempt)
                engine.resolve_cname("scoped-rotation-" + std::to_string(attempt) + ".test");
            check(first.requests == 1 && second.requests == 1,
                  "CNAME queries rotate one endpoint at a time when the pool contains scoped addresses");
        }

        // Item 9: Strict IPv4/IPv6 literal validation (inet_pton + NUL checks).
        {
            check(InputGuard::is_valid_ipv4("127.0.0.1") && !InputGuard::is_valid_ipv4("999.1.1.1") &&
                  !InputGuard::is_valid_ipv4("127.0.0.1.") &&
                  !InputGuard::is_valid_ipv4(std::string("127.0.0.1\0x", 11)),
                  "InputGuard::is_valid_ipv4 validates strictly via inet_pton and rejects NUL");
            check(InputGuard::is_valid_ipv6("::1") && InputGuard::is_valid_ipv6("::ffff:127.0.0.1") &&
                  InputGuard::is_valid_ipv6("2001:db8::1") &&
                  !InputGuard::is_valid_ipv6(":::") && !InputGuard::is_valid_ipv6("1::2::3") &&
                  !InputGuard::is_valid_ipv6(std::string("::1\0x", 5)),
                  "InputGuard::is_valid_ipv6 accepts ::ffff:127.0.0.1 and rejects ::: / 1::2::3 / NUL");
        }

        // Item 9: Bounded /etc/hosts parsing & RFC 6761 localhost fallback.
        {
            const auto hosts_file = root / "hosts";
            {
                std::ofstream out(hosts_file);
                out << "# synthetic hosts file\n"
                    << "127.0.0.1\tlocalhost local.alias # inline comment\n"
                    << "127.0.0.2   multi-hosts.local\n"
                    << "127.0.0.3   MULTI-HOSTS.LOCAL alias-v4\n"
                    << "0:0:0:0:0:0:0:1  localhost ip6-localhost\n"
                    << "2001:db8::10  multi-hosts.local\n"
                    << "2001:db8::20  multi-hosts.local\n"
                    << "fe80::1       linklocal.local\n"
                    << "not-an-ip     broken.local\n";
            }
            check(lookup_hosts_file("LOCALHOST.", AF_INET, hosts_file.string()) ==
                      std::vector<std::string>({"127.0.0.1"}),
                  "hosts file matches case-insensitively with trailing dot for IPv4");
            check(lookup_hosts_file("localhost", AF_INET6, hosts_file.string()) ==
                      std::vector<std::string>({"::1"}),
                  "hosts file normalizes IPv6 addresses via inet_ntop");
            check(lookup_hosts_file("multi-hosts.local", AF_INET, hosts_file.string()) ==
                      std::vector<std::string>({"127.0.0.2", "127.0.0.3"}),
                  "hosts file collects multiple IPv4 lines preserving order");
            check(lookup_hosts_file("multi-hosts.local", AF_INET6, hosts_file.string()) ==
                      std::vector<std::string>({"2001:db8::10", "2001:db8::20"}),
                  "hosts file collects multiple IPv6 lines preserving order");
            check(lookup_hosts_file("linklocal.local", AF_INET6, hosts_file.string()).empty(),
                  "hosts file skips unscoped IPv6 link-local entries");
            check(lookup_hosts_file("localhost", AF_INET, fifo.string()).empty() &&
                  lookup_hosts_file("localhost", AF_INET, root.string()).empty(),
                  "hosts file parser rejects FIFO and directory without blocking");
            const auto missing_hosts = (root / "no-such-hosts").string();
            check(lookup_local_hosts("localhost", AF_INET, missing_hosts) ==
                      std::vector<std::string>({"127.0.0.1"}) &&
                  lookup_local_hosts("api.localhost.", AF_INET6, missing_hosts) ==
                      std::vector<std::string>({"::1"}),
                  "RFC 6761 localhost and *.localhost resolve locally even without /etc/hosts");

            // Default DnsEngine without custom resolvers resolves localhost without network probes.
            DnsEngine local_only;
            check(local_only.resolve("localhost") == std::vector<std::string>({"127.0.0.1"}) &&
                  local_only.resolve_aaaa("localhost") == std::vector<std::string>({"::1"}) &&
                  local_only.resolve("sub.localhost") == std::vector<std::string>({"127.0.0.1"}) &&
                  local_only.resolve_aaaa("sub.localhost") == std::vector<std::string>({"::1"}),
                  "default DnsEngine resolves localhost and *.localhost in IPv4 and IPv6 locally");
        }

        // Item 9: resolve_for_scan single-pass behavior, multi-IP warning, and IP literal short-circuit.
        {
            write(server.endpoint + '\n');
            engine.load_resolvers(file.string());
            engine.clear_cache();
            g_result = ScanResult{};

            const int before_literals = server.requests.load();
            check(resolve_for_scan("127.0.0.1", ScanAddrFamily::Auto) == "127.0.0.1" &&
                  resolve_for_scan("127.0.0.1", ScanAddrFamily::IPv4) == "127.0.0.1" &&
                  resolve_for_scan("127.0.0.1", ScanAddrFamily::IPv6).empty() &&
                  resolve_for_scan("::1", ScanAddrFamily::Auto) == "::1" &&
                  resolve_for_scan("::1", ScanAddrFamily::IPv6) == "::1" &&
                  resolve_for_scan("::1", ScanAddrFamily::IPv4).empty() &&
                  resolve_for_scan("::ffff:127.0.0.1", ScanAddrFamily::Auto) == "::ffff:127.0.0.1" &&
                  resolve_for_scan("::ffff:127.0.0.1", ScanAddrFamily::IPv6) == "::ffff:127.0.0.1" &&
                  resolve_for_scan("::ffff:127.0.0.1", ScanAddrFamily::IPv4).empty() &&
                  resolve_for_scan("127.0.0.1.", ScanAddrFamily::Auto).empty() &&
                  resolve_for_scan(":::", ScanAddrFamily::Auto).empty(),
                  "resolve_for_scan handles IPv4, IPv6, ::ffff:127.0.0.1, mismatches, and rejects invalid literals");
            check(server.requests.load() == before_literals,
                  "resolve_for_scan makes zero DNS queries for IP literals and invalid targets");

            const int before_neg = server.requests.load();
            check(resolve_for_scan("negative.test", ScanAddrFamily::Auto).empty(),
                  "resolve_for_scan returns empty on NXDOMAIN");
            const int neg_queries = server.requests.load() - before_neg;
            check(neg_queries == 4,
                  "resolve_for_scan Auto queries resolve() once and resolve_aaaa() once (no duplicate resolve)");

            std::ostringstream captured;
            auto* old_buf = std::cout.rdbuf(captured.rdbuf());
            const std::string chosen_v4 = resolve_for_scan("multi.test", ScanAddrFamily::IPv4);
            const std::string chosen_v4_again = resolve_for_scan("multi.test", ScanAddrFamily::Auto);
            const std::string chosen_v6 = resolve_for_scan("multi.test", ScanAddrFamily::IPv6);
            const size_t warnings_after_scan = g_result.warnings.size();
            g_result.warnings.clear();
            const std::string internal_v4 = resolve("multi.test");
            std::cout.rdbuf(old_buf);

            check(chosen_v4 == "192.0.2.10" && chosen_v4_again == "192.0.2.10" && chosen_v6 == "2001:db8::10",
                  "resolve_for_scan selects first deterministic IP for multi-A and multi-AAAA hosts");
            check(warnings_after_scan == 2 &&
                  captured.str().find("using 192.0.2.10 (ignored: 192.0.2.20)") != std::string::npos &&
                  captured.str().find("using 2001:db8::10 (ignored: 2001:db8::20)") != std::string::npos,
                  "resolve_for_scan reports chosen and ignored addresses once per unique diagnostic");
            check(internal_v4 == "192.0.2.10" && g_result.warnings.empty(),
                  "internal resolve() helper does not pollute g_result.warnings");
        }

        // Verify analyze_http_headers handles all signed-negative bytes 0x80..0xFF without UB.
        {
            FdGuard listen_fd(socket(AF_INET, SOCK_STREAM, 0));
            check(listen_fd.get() >= 0, "create loopback TCP fixture for analyze_http_headers");
            int one = 1;
            setsockopt(listen_fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            check(bind(listen_fd.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
                      listen(listen_fd.get(), 4) == 0,
                  "bind and listen loopback TCP fixture for analyze_http_headers");
            socklen_t alen = sizeof(addr);
            check(getsockname(listen_fd.get(), reinterpret_cast<sockaddr*>(&addr), &alen) == 0,
                  "getsockname loopback TCP fixture for analyze_http_headers");
            const int port = ntohs(addr.sin_port);

            std::string high_bytes;
            high_bytes.reserve(128U);
            for (unsigned int b = 0x80U; b <= 0xFFU; ++b) {
                high_bytes.push_back(static_cast<char>(static_cast<unsigned char>(b)));
            }
            const std::string http_reply =
                "HTTP/1.1 200 OK\r\n"
                "X-Binary: " + high_bytes + "\r\n"
                "SeRvEr: TestHttp/1.0\r\n"
                "X-PoWeReD-By: PHP/8.3\r\n"
                "CF-RAY: 12345-TST\r\n\r\n";

            std::thread server_thread([fd = listen_fd.get(), &http_reply]() {
                pollfd pfd{fd, POLLIN, 0};
                if (poll(&pfd, 1, 2000) <= 0) return;
                FdGuard client(accept(fd, nullptr, nullptr));
                if (client.get() < 0) return;
                char req[512];
                pollfd rpfd{client.get(), POLLIN, 0};
                if (poll(&rpfd, 1, 1000) > 0) {
                    (void)recv(client.get(), req, sizeof(req), 0);
                }
                (void)send(client.get(), http_reply.data(), http_reply.size(), MSG_NOSIGNAL);
            });

            const std::string sig = analyze_http_headers("127.0.0.1", port, 1000);
            server_thread.join();
            check(sig == "Server=TestHttp/1.0 XPB=PHP/8.3 WAF=Cloudflare",
                  "analyze_http_headers lowers mixed-case headers safely with 0x80..0xFF bytes");
        }

        // Verify smart_banner parses MySQL 8+ HandshakeV10 (0x0a protocol byte, >128-byte payload)
        // and does not send EHLO before SMTP 220 greeting.
        {
            FdGuard mysql_fd(socket(AF_INET, SOCK_STREAM, 0));
            check(mysql_fd.get() >= 0, "create loopback TCP fixture for smart_banner MySQL");
            int one = 1;
            setsockopt(mysql_fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            check(bind(mysql_fd.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
                      listen(mysql_fd.get(), 4) == 0,
                  "bind/listen loopback TCP fixture for smart_banner MySQL");
            socklen_t alen = sizeof(addr);
            check(getsockname(mysql_fd.get(), reinterpret_cast<sockaddr*>(&addr), &alen) == 0,
                  "getsockname loopback TCP fixture for smart_banner MySQL");
            const int mysql_port = ntohs(addr.sin_port);

            std::vector<uint8_t> body;
            body.push_back(0x0aU); // protocol v10 (LF byte!)
            const std::string ver = "8.0.36-0ubuntu0.24.04.1-extra-long-padding-for-140-bytes-packet-test";
            body.insert(body.end(), ver.begin(), ver.end());
            body.push_back(0x00U);
            for (int i = 0; i < 4 + 8 + 1; ++i) body.push_back(i == 12 ? 0x00U : 0x41U);
            body.push_back(0xffU); body.push_back(0xf7U); // cap_lo with CLIENT_SECURE_CONNECTION (0x8000)
            body.push_back(0x21U); // charset
            body.push_back(0x02U); body.push_back(0x00U); // status
            body.push_back(0x0fU); body.push_back(0x00U); // cap_hi with CLIENT_PLUGIN_AUTH (0x0008)
            body.push_back(0x15U); // auth_plugin_data_len = 21
            for (int i = 0; i < 10; ++i) body.push_back(0x00U);
            for (int i = 0; i < 12; ++i) body.push_back(0x42U);
            body.push_back(0x00U);
            const std::string plugin = "caching_sha2_password";
            body.insert(body.end(), plugin.begin(), plugin.end());
            body.push_back(0x00U);
            check(body.size() >= 128U, "synthetic MySQL smart_banner payload is >= 128 bytes");

            std::vector<uint8_t> pkt;
            pkt.push_back(static_cast<uint8_t>(body.size() & 0xffU));
            pkt.push_back(static_cast<uint8_t>((body.size() >> 8U) & 0xffU));
            pkt.push_back(static_cast<uint8_t>((body.size() >> 16U) & 0xffU));
            pkt.push_back(0x00U);
            pkt.insert(pkt.end(), body.begin(), body.end());

            std::thread mysql_srv([fd = mysql_fd.get(), &pkt]() {
                pollfd pfd{fd, POLLIN, 0};
                if (poll(&pfd, 1, 2000) <= 0) return;
                FdGuard client(accept(fd, nullptr, nullptr));
                if (client.get() < 0) return;
                (void)send(client.get(), pkt.data(), 10U, MSG_NOSIGNAL);
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
                (void)send(client.get(), pkt.data() + 10U, pkt.size() - 10U, MSG_NOSIGNAL);
            });

            const std::string got_mysql = smart_banner("127.0.0.1", mysql_port, 1000, false);
            mysql_srv.join();
            check(got_mysql == "MySQL/" + ver + " (caching_sha2_password)",
                  "smart_banner parses MySQL 8+ HandshakeV10 across 0x0a byte and >128-byte packet");
        }
        {
            FdGuard smtp_fd(socket(AF_INET, SOCK_STREAM, 0));
            check(smtp_fd.get() >= 0, "create loopback TCP fixture for smart_banner SMTP");
            int one = 1;
            setsockopt(smtp_fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            check(bind(smtp_fd.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
                      listen(smtp_fd.get(), 4) == 0,
                  "bind/listen loopback TCP fixture for smart_banner SMTP");
            socklen_t alen = sizeof(addr);
            check(getsockname(smtp_fd.get(), reinterpret_cast<sockaddr*>(&addr), &alen) == 0,
                  "getsockname loopback TCP fixture for smart_banner SMTP");
            const int smtp_port = ntohs(addr.sin_port);

            std::atomic<bool> saw_pregreet{false};
            std::thread smtp_srv([fd = smtp_fd.get(), &saw_pregreet]() {
                pollfd pfd{fd, POLLIN, 0};
                if (poll(&pfd, 1, 2000) <= 0) return;
                FdGuard client(accept(fd, nullptr, nullptr));
                if (client.get() < 0) return;
                pollfd rpfd{client.get(), POLLIN, 0};
                if (poll(&rpfd, 1, 30) > 0) {
                    saw_pregreet.store(true);
                    const char* err = "554 5.5.1 Protocol error (pregreet)\r\n";
                    (void)send(client.get(), err, std::strlen(err), MSG_NOSIGNAL);
                    return;
                }
                const char* greet = "220 mail.loopback.test ESMTP Postfix\r\n";
                (void)send(client.get(), greet, std::strlen(greet), MSG_NOSIGNAL);
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            });

            const auto t0 = std::chrono::steady_clock::now();
            const std::string got_smtp = smart_banner("127.0.0.1", smtp_port, 1500, false);
            const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();
            smtp_srv.join();
            check(!saw_pregreet.load() && got_smtp == "220 mail.loopback.test ESMTP Postfix" &&
                      elapsed_ms < 800,
                  "smart_banner reads SMTP 220 without pregreet EHLO and returns promptly on newline");
        }

        // Item 12: IPv4/IPv6 DnsEngine::resolve_ptr via c-ares, local reverse hosts, validation, and cancellation.
        {
            write(server.endpoint + '\n');
            engine.load_resolvers(file.string());
            engine.clear_cache();

            const int before_v4 = server.requests.load();
            check(engine.resolve_ptr("192.0.2.10") == "ptr4.example.test",
                  "resolve_ptr resolves IPv4 in-addr.arpa via c-ares and normalizes case");
            const int after_v4_first = server.requests.load();
            check(after_v4_first > before_v4 && engine.resolve_ptr("192.0.2.10") == "ptr4.example.test" &&
                      server.requests.load() == after_v4_first,
                  "resolve_ptr caches valid IPv4 PTR result");

            const int before_v6 = server.requests.load();
            check(engine.resolve_ptr("2001:0DB8:0:0::10") == "ptr6.example.test",
                  "resolve_ptr resolves IPv6 ip6.arpa via c-ares");
            const int after_v6_first = server.requests.load();
            check(after_v6_first > before_v6 && engine.resolve_ptr("2001:db8::10") == "ptr6.example.test" &&
                      server.requests.load() == after_v6_first,
                  "resolve_ptr caches IPv6 PTR under canonical address key");

            check(engine.resolve_ptr("192.0.2.11") == "cname-ptr.example.test",
                  "resolve_ptr follows RFC 2317 classless CNAME delegation to PTR");
            check(engine.resolve_ptr("::ffff:192.0.2.10") == "ptr4.example.test",
                  "resolve_ptr falls back to in-addr.arpa for IPv4-mapped IPv6 addresses");

            const int before_neg = server.requests.load();
            check(engine.resolve_ptr("192.0.2.44").empty() &&
                      engine.resolve_ptr("2001:db8::44").empty(),
                  "resolve_ptr returns empty on NXDOMAIN and never returns the input IP");
            const int after_neg1 = server.requests.load();
            check(after_neg1 > before_neg && engine.resolve_ptr("192.0.2.44").empty() &&
                      server.requests.load() > after_neg1,
                  "resolve_ptr does not cache missing PTR or input IP");

            check(engine.resolve_ptr("192.0.2.12").empty(),
                  "resolve_ptr rejects PTR records whose target is an IP literal");
            check(engine.resolve_ptr("192.0.2.13").empty(),
                  "resolve_ptr rejects PTR records with an unrelated answer owner");
            check(engine.resolve_ptr("127.0.0.1").empty(),
                  "custom resolver pool isolates resolve_ptr from local /etc/hosts");

            const int before_invalid = server.requests.load();
            std::string with_nul("192.0.2.10", 10);
            with_nul.push_back('\0');
            with_nul.append("x");
            check(engine.resolve_ptr("").empty() &&
                      engine.resolve_ptr("not-an-ip").empty() &&
                      engine.resolve_ptr("127.0.0.1.").empty() &&
                      engine.resolve_ptr(":::").empty() &&
                      engine.resolve_ptr(with_nul).empty() &&
                      server.requests.load() == before_invalid,
                  "resolve_ptr rejects invalid IP inputs with zero DNS requests");

            std::thread cancel_ptr([] { usleep(50000); g_cancel_token.cancelled = true; });
            const auto ptr_cancel_t0 = std::chrono::steady_clock::now();
            const std::string cancelled_ptr = engine.resolve_ptr("192.0.2.99");
            cancel_ptr.join();
            g_cancel_token.cancelled = false;
            check(cancelled_ptr.empty() &&
                      std::chrono::steady_clock::now() - ptr_cancel_t0 < std::chrono::milliseconds(500),
                  "resolve_ptr cancels promptly on g_cancel_token");

            const auto rev_hosts = root / "reverse_hosts";
            std::ofstream(rev_hosts)
                << "# reverse hosts fixture\n"
                << "192.0.2.55   App4.Local.Test. alias4.test\n"
                << "2001:0db8::55  App6.Local.Test.\n"
                << "192.0.2.56   192.0.2.56 valid56.test\n";
            in_addr a55{}, a56{}, a99{};
            in6_addr a6_55{}, a6_mapped{};
            inet_pton(AF_INET, "192.0.2.55", &a55);
            inet_pton(AF_INET, "192.0.2.56", &a56);
            inet_pton(AF_INET, "192.0.2.99", &a99);
            inet_pton(AF_INET6, "2001:db8::55", &a6_55);
            inet_pton(AF_INET6, "::ffff:192.0.2.55", &a6_mapped);
            check(lookup_reverse_local_hosts(AF_INET, &a55, rev_hosts.string()) == "app4.local.test" &&
                      lookup_reverse_local_hosts(AF_INET6, &a6_55, rev_hosts.string()) == "app6.local.test" &&
                      lookup_reverse_local_hosts(AF_INET6, &a6_mapped, rev_hosts.string()) == "app4.local.test" &&
                      lookup_reverse_local_hosts(AF_INET, &a56, rev_hosts.string()) == "valid56.test" &&
                      lookup_reverse_local_hosts(AF_INET, &a99, rev_hosts.string()).empty(),
                  "lookup_reverse_local_hosts matches IPv4, canonical IPv6, IPv4-mapped IPv6, and skips IP aliases");

            DnsEngine local_ptr_engine;
            check(local_ptr_engine.resolve_ptr("127.0.0.1") == "localhost" &&
                      local_ptr_engine.resolve_ptr("::1") == "localhost" &&
                      local_ptr_engine.resolve_ptr("::ffff:127.0.0.1") == "localhost",
                  "default DnsEngine resolves loopback IPv4/IPv6/mapped PTR locally without external DNS");
        }

        // Item 12: banner, smart_banner, and analyze_http_headers send bracketed Host: [::1] on IPv6.
        {
            FdGuard v6_fd(-1);
            int v6_port = 0;
            for (int cand : {8080, 8888}) {
                FdGuard fd(socket(AF_INET6, SOCK_STREAM, 0));
                if (fd.get() < 0) continue;
                int one = 1;
                setsockopt(fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
                setsockopt(fd.get(), IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
                sockaddr_in6 addr6{};
                addr6.sin6_family = AF_INET6;
                addr6.sin6_addr = in6addr_loopback;
                addr6.sin6_port = htons(static_cast<uint16_t>(cand));
                if (bind(fd.get(), reinterpret_cast<sockaddr*>(&addr6), sizeof(addr6)) == 0 &&
                    listen(fd.get(), 8) == 0) {
                    v6_fd = std::move(fd);
                    v6_port = cand;
                    break;
                }
            }
            check(v6_fd.get() >= 0 && v6_port > 0, "bind IPv6 [::1] HTTP fixture for utils.cpp helpers");

            std::vector<std::string> v6_requests;
            std::mutex v6_mtx;
            std::atomic<bool> v6_stop{false};
            std::thread v6_srv([fd = v6_fd.get(), &v6_requests, &v6_mtx, &v6_stop]() {
                while (!v6_stop.load()) {
                    pollfd pfd{fd, POLLIN, 0};
                    if (poll(&pfd, 1, 20) <= 0) continue;
                    FdGuard client(accept(fd, nullptr, nullptr));
                    if (client.get() < 0) continue;
                    char req_buf[2048];
                    pollfd rpfd{client.get(), POLLIN, 0};
                    if (poll(&rpfd, 1, 500) > 0) {
                        const ssize_t n = recv(client.get(), req_buf, sizeof(req_buf) - 1, 0);
                        if (n > 0) {
                            std::lock_guard<std::mutex> lk(v6_mtx);
                            v6_requests.emplace_back(req_buf, static_cast<size_t>(n));
                        }
                    }
                    const char* reply =
                        "HTTP/1.1 200 OK\r\n"
                        "Server: UtilsV6/1.0\r\n\r\n";
                    (void)send(client.get(), reply, std::strlen(reply), MSG_NOSIGNAL);
                }
            });

            const std::string b1 = banner("::1", v6_port, 1000);
            const std::string b2 = smart_banner("::1", v6_port, 1000, false);
            const std::string b3 = analyze_http_headers("::1", v6_port, 1000);
            v6_stop.store(true);
            v6_srv.join();

            check(!b1.empty() && !b2.empty() && b3 == "Server=UtilsV6/1.0",
                  "banner, smart_banner, and analyze_http_headers complete over IPv6 [::1]");
            // RFC 9110 7.2: a non-default port stays in the Host authority.
            const std::string want_host = "\r\nHost: [::1]:" + std::to_string(v6_port) + "\r\n";
            bool all_v6_hosts_bracketed = (v6_requests.size() == 3U);
            for (const auto& r : v6_requests) {
                if (r.find(want_host) == std::string::npos) {
                    all_v6_hosts_bracketed = false;
                }
            }
            check(all_v6_hosts_bracketed,
                  "banner, smart_banner, and analyze_http_headers send Host: [::1]:<port> on IPv6");
        }

        // Item 15: banner, analyze_http_headers, and smb_os_probe observe cross-thread cancellation promptly.
        {
            FdGuard silent_fd(socket(AF_INET, SOCK_STREAM, 0));
            check(silent_fd.get() >= 0, "create silent loopback listener for Item 15 cancellation test");
            int one = 1;
            setsockopt(silent_fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            sockaddr_in saddr{};
            saddr.sin_family = AF_INET;
            saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            saddr.sin_port = 0;
            check(bind(silent_fd.get(), reinterpret_cast<sockaddr*>(&saddr), sizeof(saddr)) == 0 &&
                      listen(silent_fd.get(), 8) == 0,
                  "bind and listen silent loopback fixture for Item 15 cancellation test");
            socklen_t slen = sizeof(saddr);
            check(getsockname(silent_fd.get(), reinterpret_cast<sockaddr*>(&saddr), &slen) == 0,
                  "getsockname silent loopback fixture");
            const int silent_port = ntohs(saddr.sin_port);

            std::atomic<bool> silent_stop{false};
            std::thread silent_srv([fd = silent_fd.get(), &silent_stop]() {
                std::vector<FdGuard> held;
                while (!silent_stop.load()) {
                    pollfd pfd{fd, POLLIN, 0};
                    if (poll(&pfd, 1, 20) <= 0) continue;
                    int c = accept(fd, nullptr, nullptr);
                    if (c >= 0) held.emplace_back(c);
                }
            });

            auto measure_cancelled = [&](const std::function<std::string()>& fn) {
                g_cancel_token.cancelled.store(false, std::memory_order_relaxed);
                std::thread canceller([]() {
                    std::this_thread::sleep_for(std::chrono::milliseconds(25));
                    g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
                });
                const auto t0 = std::chrono::steady_clock::now();
                const std::string out = fn();
                const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - t0)
                                    .count();
                canceller.join();
                g_cancel_token.cancelled.store(false, std::memory_order_relaxed);
                return std::pair<std::string, long long>{out, ms};
            };

            const auto [b_out, b_ms] = measure_cancelled([&]() {
                return banner("127.0.0.1", silent_port, 3000);
            });
            const auto [h_out, h_ms] = measure_cancelled([&]() {
                return analyze_http_headers("127.0.0.1", silent_port, 3000);
            });

            g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
            const auto smb_t0 = std::chrono::steady_clock::now();
            const std::string smb_out = smb_os_probe("127.0.0.1", 3000);
            const auto smb_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - smb_t0)
                                    .count();
            g_cancel_token.cancelled.store(false, std::memory_order_relaxed);

            silent_stop.store(true);
            silent_srv.join();

            check(b_out.empty() && b_ms < 500,
                  "Item 15: banner aborts promptly on cross-thread cancellation");
            check(h_out.empty() && h_ms < 500,
                  "Item 15: analyze_http_headers aborts promptly on cross-thread cancellation");
            check(smb_out.empty() && smb_ms < 200,
                  "Item 15: smb_os_probe returns immediately when already cancelled");
        }

        // C8-1 A6: udp_probe non-blocking send, unified deadline, and cancellation checks.
        {
            struct ThreadJoinGuard {
                std::thread& thread;
                explicit ThreadJoinGuard(std::thread& t) : thread(t) {}
                ~ThreadJoinGuard() {
                    if (thread.joinable()) thread.join();
                }
                ThreadJoinGuard(const ThreadJoinGuard&) = delete;
                ThreadJoinGuard& operator=(const ThreadJoinGuard&) = delete;
            };
            struct UdpFixture {
                FdGuard fd{-1};
                int port = 0;
                std::atomic<bool> stop{false};
                std::thread worker;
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
                void start_echo() {
                    worker = std::thread([this] {
                        while (!stop.load(std::memory_order_relaxed)) {
                            pollfd pfd{fd.get(), POLLIN, 0};
                            if (poll(&pfd, 1, 15) <= 0) continue;
                            char buf[256];
                            sockaddr_storage from{};
                            socklen_t flen = sizeof(from);
                            const ssize_t n = recvfrom(fd.get(), buf, sizeof(buf), 0,
                                                       reinterpret_cast<sockaddr*>(&from), &flen);
                            if (n < 0) continue;
                            (void)sendto(fd.get(), "OK", 2, 0,
                                         reinterpret_cast<sockaddr*>(&from), flen);
                        }
                    });
                }
                ~UdpFixture() {
                    stop.store(true, std::memory_order_relaxed);
                    if (worker.joinable()) worker.join();
                }
            };
            struct FakeUdpSendOps final : PortUdpSendOps {
                std::function<ssize_t(int, const void*, size_t, int, int&)> on_send;
                std::function<PortWaitStatus(int, std::chrono::steady_clock::time_point, short&, int&, const CancellationToken*)> on_wait;
                std::atomic<int> send_calls{0};
                std::atomic<int> wait_calls{0};
                std::atomic<bool> saw_nonblock{false};
                std::atomic<bool> saw_dontwait_nosignal{false};
                ssize_t send_datagram(int fd, const void* data, size_t len, int flags, int& err_out) override {
                    ++send_calls;
                    err_out = 0;
                    const int fl = fcntl(fd, F_GETFL, 0);
                    if (fl >= 0 && (fl & O_NONBLOCK) != 0) {
                        saw_nonblock.store(true, std::memory_order_relaxed);
                    }
                    if ((flags & (MSG_NOSIGNAL | MSG_DONTWAIT)) == (MSG_NOSIGNAL | MSG_DONTWAIT)) {
                        saw_dontwait_nosignal.store(true, std::memory_order_relaxed);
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
                    err_out = 0;
                    sockerr_out = -1;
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

            // A6.1: Basic loopback open/silent/closed/invalid (plus IPv6 and ::ffff:127.0.0.1 if available).
            UdpFixture v4_open;
            check(v4_open.open(false), "C8-1 A6.1: open IPv4 UDP responder for udp_probe");
            v4_open.start_echo();
            UdpFixture v4_silent;
            check(v4_silent.open(false), "C8-1 A6.1: open silent IPv4 UDP socket for udp_probe");
            int v4_closed_port = 0;
            {
                UdpFixture tmp;
                check(tmp.open(false), "C8-1 A6.1: reserve closed IPv4 UDP port");
                v4_closed_port = tmp.port;
            }
            check(udp_probe("127.0.0.1", v4_open.port, 400),
                  "C8-1 A6.1: udp_probe returns true for open IPv4 loopback UDP port");
            check(!udp_probe("127.0.0.1", v4_silent.port, 80),
                  "C8-1 A6.1: udp_probe returns false for silent IPv4 loopback UDP port");
            check(!udp_probe("127.0.0.1", v4_closed_port, 300),
                  "C8-1 A6.1: udp_probe returns false for closed IPv4 loopback UDP port");
            check(!udp_probe("not-an-ip", 53, 100) && !udp_probe("127.0.0.1", 0, 100) &&
                      !udp_probe("127.0.0.1", 65536, 100),
                  "C8-1 A6.1: udp_probe rejects invalid targets");
            UdpFixture v6_open;
            if (v6_open.open(true)) {
                v6_open.start_echo();
                check(udp_probe("::1", v6_open.port, 400),
                      "C8-1 A6.1: udp_probe returns true for open IPv6 loopback UDP port");
                check(udp_probe("::ffff:127.0.0.1", v4_open.port, 400),
                      "C8-1 A6.1: udp_probe returns true for IPv4-mapped ::ffff:127.0.0.1");
            }

            // A6.2: ScopedPortUdpSendOps EAGAIN -> real POLLOUT -> real send -> true.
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
                const bool ok = udp_probe("127.0.0.1", v4_open.port, 500);
                check(ok && ops.saw_nonblock.load() && ops.saw_dontwait_nosignal.load() &&
                          ops.send_calls.load() == 2 && ops.wait_calls.load() == 1,
                      "C8-1 A6.2: udp_probe uses O_NONBLOCK + MSG_DONTWAIT and retries after POLLOUT");
            }

            // A6.3 & A6.4: Cancellation on EAGAIN and unified send+recv deadline.
            int pipe_fds[2] = {-1, -1};
            check(pipe(pipe_fds) == 0, "C8-1 A6: create idle pipe for udp_probe wait tests");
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

                // A6.3: cancel during EAGAIN wait.
                {
                    CancellationToken local_token;
                    std::thread canceller([&] {
                        std::this_thread::sleep_for(std::chrono::milliseconds(30));
                        local_token.cancelled.store(true, std::memory_order_relaxed);
                    });
                    ThreadJoinGuard cancel_guard(canceller);
                    const auto t0 = std::chrono::steady_clock::now();
                    bool ok = true;
                    {
                        ScopedCancelToken cscope(local_token);
                        ok = udp_probe("127.0.0.1", v4_silent.port, 10000);
                    }
                    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0).count();
                    check(!ok && ms < 300 && ops.saw_nonblock.load(),
                          "C8-1 A6.3: udp_probe cancels promptly on send EAGAIN");
                }

                // A6.4a: send timeout within ms.
                {
                    const auto t0 = std::chrono::steady_clock::now();
                    const bool ok = udp_probe("127.0.0.1", v4_silent.port, 80);
                    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0).count();
                    check(!ok && ms >= 60 && ms < 350,
                          "C8-1 A6.4a: udp_probe respects send timeout");
                }
            }

            // A6.4b: Shared send+recv budget (140 ms spent in send wait out of 200 ms total).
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
                ops.on_wait = [&](int, std::chrono::steady_clock::time_point deadline,
                                  short& revents_out, int& err_out,
                                  const CancellationToken* token) -> PortWaitStatus {
                    const auto cap = std::min(deadline,
                        std::chrono::steady_clock::now() + std::chrono::milliseconds(140));
                    const PortWaitStatus st = port_poll_until(idle_rfd.get(), POLLIN, cap, &revents_out, token);
                    if (st == PortWaitStatus::Cancelled) return st;
                    if (st == PortWaitStatus::Error) {
                        err_out = errno != 0 ? errno : EIO;
                        return st;
                    }
                    revents_out = POLLOUT;
                    return PortWaitStatus::Ready;
                };
                ScopedPortUdpSendOps scope(&ops);
                const auto t0 = std::chrono::steady_clock::now();
                const bool ok = udp_probe("127.0.0.1", v4_silent.port, 200);
                const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - t0).count();
                check(!ok && ops.send_calls.load() == 2 && ops.wait_calls.load() == 1 &&
                          ms >= 180 && ms < 300,
                      "C8-1 A6.4b: udp_probe shares one deadline across send and receive");
            }

            // A6.5: Cancellation during receive loop on silent UDP socket.
            {
                CancellationToken local_token;
                std::thread canceller([&] {
                    std::this_thread::sleep_for(std::chrono::milliseconds(30));
                    local_token.cancelled.store(true, std::memory_order_relaxed);
                });
                ThreadJoinGuard cancel_guard(canceller);
                const auto t0 = std::chrono::steady_clock::now();
                bool ok = true;
                {
                    ScopedCancelToken cscope(local_token);
                    ok = udp_probe("127.0.0.1", v4_silent.port, 5000);
                }
                const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - t0).count();
                check(!ok && ms < 300,
                      "C8-1 A6.5: udp_probe cancels promptly during receive wait");
            }
        }

        // C8-2 B1-B5: bounded, cancellable system NSS fallback (NssLimiter, kMaxSlots = 4).
        // getaddrinfo/freeaddrinfo go to the in-process fakes above: no real NSS, DNS or DoH
        // traffic. Soft checks keep going after a failure, so every gate is released and every
        // NSS worker drained before the block ends.
        {
            std::cout << checks << " DNS engine checks passed before C8-2 B1-B5\n";
            int nss_failures = 0;
            auto expect = [&](bool ok, const char* label) {
                ++checks;
                if (!ok) {
                    ++nss_failures;
                    std::cerr << "FAIL: " << label << '\n';
                }
            };
            auto elapsed_ms = [](std::chrono::steady_clock::time_point since) -> long long {
                return std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - since).count();
            };
            const auto drain_timeout = std::chrono::milliseconds(3000);

            // B1: fast success keeps the synchronous contract: filtered and de-duplicated
            // addresses, each list freed once, worker joined before returning.
            {
                auto gate = std::make_shared<NssGate>();
                std::vector<std::string> v4, v6;
                std::size_t inflight_v4 = 99, inflight_v6 = 99;
                {
                    ScopedSystemResolveHooks hooks(fake_nss_hooks(gate, {
                        {AF_INET, "192.0.2.10"}, {AF_INET, nullptr}, {AF_INET6, "2001:db8::10"},
                        {AF_INET, "192.0.2.10"}, {AF_INET, "192.0.2.20"}}, false, 0));
                    v4 = system_resolve_addresses("nss-fast.invalid", AF_INET);
                    inflight_v4 = nss_inflight_count_for_testing();
                }
                {
                    ScopedSystemResolveHooks hooks(fake_nss_hooks(gate, {
                        {AF_INET6, "fe80::1"}, {AF_INET6, "2001:db8::10"}, {AF_INET6, "2001:DB8:0::10"},
                        {AF_INET, "192.0.2.10"}, {AF_INET6, "2001:db8::20"}}, false, 0));
                    v6 = system_resolve_addresses("nss-fast.invalid", AF_INET6);
                    inflight_v6 = nss_inflight_count_for_testing();
                }
                expect(v4 == std::vector<std::string>({"192.0.2.10", "192.0.2.20"}),
                       "C8-2 B1: IPv4 fallback keeps unique AF_INET addresses in answer order");
                expect(v6 == std::vector<std::string>({"2001:db8::10", "2001:db8::20"}),
                       "C8-2 B1: IPv6 fallback normalizes, de-duplicates and drops link-local addresses");
                expect(gate->calls.load() == 2 && gate->frees.load() == 2,
                       "C8-2 B1: every getaddrinfo result list is released exactly once");
                expect(inflight_v4 == 0 && inflight_v6 == 0,
                       "C8-2 B1: completed lookups join their worker before returning (no slot in use)");
            }

            // B2: a hung getaddrinfo is bounded by the lookup budget (override: 100 ms), directly
            // and end-to-end through DnsEngine::resolve_aaaa with an empty resolver pool.
            {
                auto gate = std::make_shared<NssGate>();
                ScopedSystemResolveHooks hooks(fake_nss_hooks(gate, {
                    {AF_INET, "192.0.2.30"}, {AF_INET6, "2001:db8::30"}}, true, 100));
                const auto direct_t0 = std::chrono::steady_clock::now();
                const auto direct = system_resolve_addresses("nss-hang.invalid", AF_INET);
                const auto direct_ms = elapsed_ms(direct_t0);
                const auto inflight_direct = nss_inflight_count_for_testing();
                DnsEngine isolated;
                DnsEngineTestAccess::pin_empty_default_pool(isolated);
                const auto aaaa_t0 = std::chrono::steady_clock::now();
                const auto aaaa = isolated.resolve_aaaa("nss-hang-aaaa.invalid");
                const auto aaaa_ms = elapsed_ms(aaaa_t0);
                const int calls_hung = gate->calls.load();
                const auto inflight_hung = nss_inflight_count_for_testing();
                gate->release();
                const bool drained = wait_for_nss_workers_for_testing(drain_timeout);
                expect(direct.empty() && direct_ms >= 80 && direct_ms < 400,
                       "C8-2 B2: a hung getaddrinfo returns {} within the lookup budget");
                expect(inflight_direct == 1,
                       "C8-2 B2: the abandoned NSS worker keeps its slot while getaddrinfo is blocked");
                expect(aaaa.empty() && aaaa_ms < 400 && calls_hung == 2 && inflight_hung == 2,
                       "C8-2 B2: DnsEngine::resolve_aaaa reaches the bounded NSS fallback and returns on timeout");
                expect(drained && nss_inflight_count_for_testing() == 0 && gate->frees.load() == 2,
                       "C8-2 B2: released workers free their addrinfo lists and are reaped");
            }

            // B3: cancellation through g_cancel_token or a thread-local ScopedCancelToken aborts the
            // wait within one 25 ms slice despite a 10 s budget; workers are reaped after release.
            {
                auto gate = std::make_shared<NssGate>();
                ScopedSystemResolveHooks hooks(fake_nss_hooks(gate, {
                    {AF_INET, "192.0.2.40"}, {AF_INET6, "2001:db8::40"}}, true, 10000));
                std::vector<std::string> global_result{"sentinel"}, scoped_result{"sentinel"},
                    scoped_aaaa{"sentinel"};
                long long global_ms = -1, scoped_ms = -1, scoped_aaaa_ms = -1;
                {
                    std::thread canceller = cancel_after_calls(gate, 1, g_cancel_token.cancelled);
                    JoinOnExit join_canceller(canceller);
                    const auto t0 = std::chrono::steady_clock::now();
                    global_result = system_resolve_addresses("nss-cancel.invalid", AF_INET);
                    global_ms = elapsed_ms(t0);
                }
                g_cancel_token.cancelled.store(false, std::memory_order_relaxed);
                {
                    CancellationToken local;
                    std::thread canceller = cancel_after_calls(gate, 2, local.cancelled);
                    JoinOnExit join_canceller(canceller);
                    ScopedCancelToken scope(local);
                    const auto t0 = std::chrono::steady_clock::now();
                    scoped_result = system_resolve_addresses("nss-cancel-scoped.invalid", AF_INET6);
                    scoped_ms = elapsed_ms(t0);
                }
                {
                    DnsEngine isolated;
                    DnsEngineTestAccess::pin_empty_default_pool(isolated);
                    CancellationToken local;
                    std::thread canceller = cancel_after_calls(gate, 3, local.cancelled);
                    JoinOnExit join_canceller(canceller);
                    ScopedCancelToken scope(local);
                    const auto t0 = std::chrono::steady_clock::now();
                    scoped_aaaa = isolated.resolve_aaaa("nss-cancel-aaaa.invalid");
                    scoped_aaaa_ms = elapsed_ms(t0);
                }
                const int calls_cancelled = gate->calls.load();
                gate->release();
                const bool drained = wait_for_nss_workers_for_testing(drain_timeout);
                expect(global_result.empty() && global_ms >= 0 && global_ms < 300,
                       "C8-2 B3: g_cancel_token aborts a hung NSS lookup promptly");
                expect(scoped_result.empty() && scoped_ms >= 0 && scoped_ms < 300,
                       "C8-2 B3: a cancelled ScopedCancelToken aborts a hung NSS lookup promptly");
                expect(scoped_aaaa.empty() && scoped_aaaa_ms >= 0 && scoped_aaaa_ms < 300,
                       "C8-2 B3: DnsEngine::resolve_aaaa honours ScopedCancelToken during the NSS fallback");
                expect(calls_cancelled == 3 && !g_cancel_token.cancelled.load(),
                       "C8-2 B3: each cancelled lookup reached getaddrinfo once; thread tokens stay local");
                expect(drained && nss_inflight_count_for_testing() == 0 && gate->frees.load() == 3,
                       "C8-2 B3: cancelled lookups are reaped and free their addrinfo lists");
            }

            // B3c: utils resolve()/resolve_for_scan() stop before any DNS work once the calling
            // thread's ScopedCancelToken is cancelled (the loopback fixture counts queries).
            {
                CancellationToken local;
                local.cancelled.store(true, std::memory_order_relaxed);
                const int before = server.requests.load();
                std::string scoped_scan{"sentinel"}, scoped_resolve{"sentinel"}, literal;
                {
                    ScopedCancelToken scope(local);
                    scoped_scan = resolve_for_scan("cancel-scope.test", ScanAddrFamily::Auto);
                    scoped_resolve = resolve("cancel-scope-internal.test");
                    literal = resolve_for_scan("127.0.0.1", ScanAddrFamily::Auto);
                }
                const int after = server.requests.load();
                expect(scoped_scan.empty() && scoped_resolve.empty() && after == before,
                       "C8-2 B3: resolve_for_scan/resolve make no DNS queries once ScopedCancelToken is cancelled");
                expect(literal == "127.0.0.1",
                       "C8-2 B3: IP literals still short-circuit without DNS work under cancellation");
                expect(resolve_for_scan("cancel-scope.test", ScanAddrFamily::Auto) == "192.0.2.10",
                       "C8-2 B3: without cancellation the same name resolves through the loopback fixture");
            }

            // B4: kMaxSlots = 4 bounds hung workers; a saturated limiter fails fast without a new
            // thread; finished workers stay parked until the next lookup reaps them; a failed
            // std::thread start releases its reservation.
            {
                auto gate = std::make_shared<NssGate>();
                bool four_empty = true;
                {
                    ScopedSystemResolveHooks hooks(fake_nss_hooks(gate, {{AF_INET, "192.0.2.50"}}, true, 40,
                                                                  std::chrono::milliseconds(1000)));
                    for (int i = 0; i < 4; ++i) {
                        const auto got = system_resolve_addresses("nss-slot-" + std::to_string(i) + ".invalid",
                                                                  AF_INET);
                        four_empty = four_empty && got.empty();
                    }
                }
                const int calls_saturated = gate->calls.load();
                const auto inflight_saturated = nss_inflight_count_for_testing();
                std::vector<std::string> refused{"sentinel"};
                long long refused_ms = -1;
                {
                    ScopedSystemResolveHooks hooks(fake_nss_hooks(gate, {{AF_INET, "192.0.2.50"}}, true, 5000,
                                                                  std::chrono::milliseconds(1000)));
                    const auto t0 = std::chrono::steady_clock::now();
                    refused = system_resolve_addresses("nss-slot-4.invalid", AF_INET);
                    refused_ms = elapsed_ms(t0);
                }
                const int calls_refused = gate->calls.load();
                const auto inflight_refused = nss_inflight_count_for_testing();
                gate->release();
                const auto park_deadline = std::chrono::steady_clock::now() + drain_timeout;
                while (nss_parked_count_for_testing() < 4 && std::chrono::steady_clock::now() < park_deadline)
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                const auto parked = nss_parked_count_for_testing();
                const auto inflight_parked = nss_inflight_count_for_testing();
                const int frees_parked = gate->frees.load();

                auto fast_gate = std::make_shared<NssGate>();
                std::vector<std::string> reaped;
                std::size_t inflight_reaped = 99;
                {
                    ScopedSystemResolveHooks hooks(fake_nss_hooks(fast_gate, {{AF_INET, "192.0.2.60"}}, false, 0));
                    reaped = system_resolve_addresses("nss-after-reap.invalid", AF_INET);
                    inflight_reaped = nss_inflight_count_for_testing();
                }

                auto spawn_gate = std::make_shared<NssGate>();
                std::vector<std::string> spawn_failed{"sentinel"}, after_spawn_failure;
                std::size_t inflight_spawn_failed = 99;
                int calls_spawn_failed = -1;
                {
                    auto failing = fake_nss_hooks(spawn_gate, {{AF_INET, "192.0.2.70"}}, false, 0);
                    failing.simulate_thread_start_failure = true;
                    ScopedSystemResolveHooks hooks(std::move(failing));
                    spawn_failed = system_resolve_addresses("nss-spawn-failure.invalid", AF_INET);
                    inflight_spawn_failed = nss_inflight_count_for_testing();
                    calls_spawn_failed = spawn_gate->calls.load();
                }
                {
                    ScopedSystemResolveHooks hooks(fake_nss_hooks(spawn_gate, {{AF_INET, "192.0.2.71"}}, false, 0));
                    after_spawn_failure = system_resolve_addresses("nss-after-spawn-failure.invalid", AF_INET);
                }
                const bool drained = wait_for_nss_workers_for_testing(drain_timeout);
                expect(four_empty && calls_saturated == 4 && inflight_saturated == 4,
                       "C8-2 B4: four hung lookups time out and occupy all kMaxSlots = 4 NSS slots");
                expect(refused.empty() && refused_ms >= 0 && refused_ms < 50 && calls_refused == 4 &&
                           inflight_refused == 4,
                       "C8-2 B4: a fifth lookup fails fast without starting another NSS thread");
                expect(parked == 4 && inflight_parked == 4 && frees_parked == 4,
                       "C8-2 B4: finished abandoned workers free their lists and stay parked until reaped");
                expect(reaped == std::vector<std::string>({"192.0.2.60"}) && inflight_reaped == 0 &&
                           fast_gate->frees.load() == 1,
                       "C8-2 B4: the next lookup reaps the parked slots and resolves normally");
                expect(spawn_failed.empty() && calls_spawn_failed == 0 && inflight_spawn_failed == 0,
                       "C8-2 B4: a failed std::thread start releases its slot without calling getaddrinfo");
                expect(after_spawn_failure == std::vector<std::string>({"192.0.2.71"}),
                       "C8-2 B4: the limiter keeps working after a failed thread start");
                expect(drained && nss_inflight_count_for_testing() == 0,
                       "C8-2 B4: all NSS workers drained");
            }

            // B5: 8 threads mix fast, timed-out and cancelled lookups (TSan/ASan stress): at most
            // kMaxSlots getaddrinfo calls run at once, results never cross callers, every call is
            // bounded and every list is freed exactly once after the workers drain.
            {
                constexpr int kThreads = 8;
                constexpr int kIterations = 4;
                auto gate = std::make_shared<NssGate>();
                auto table = std::make_shared<std::map<std::string, std::string>>();
                for (int t = 0; t < kThreads; ++t) {
                    for (int i = 0; i < kIterations; ++i) {
                        const std::string suffix = std::to_string(t) + "-" + std::to_string(i) + ".invalid";
                        const std::string octet = std::to_string(1 + t * kIterations + i);
                        (*table)["fast-" + suffix] = "192.0.2." + octet;
                        (*table)["late-" + suffix] = "198.51.100." + octet;
                    }
                }
                const std::shared_ptr<const std::map<std::string, std::string>> answers = table;
                SystemResolveHooks stress;
                stress.getaddrinfo_fn = [gate, answers](const char* node, const char*, const addrinfo*,
                                                        addrinfo** res) -> int {
                    gate->enter();
                    const std::string host = node ? node : "";
                    if (host.rfind("hang-", 0) == 0) gate->wait_open(std::chrono::milliseconds(1000));
                    gate->leave();
                    const auto found = answers->find(host);
                    const std::string ip = found != answers->end() ? found->second : "203.0.113.1";
                    *res = make_fake_addrinfo({{AF_INET, ip.c_str()}});
                    return *res ? 0 : EAI_NONAME;
                };
                stress.freeaddrinfo_fn = [gate](addrinfo* list) {
                    gate->frees.fetch_add(1);
                    free_fake_addrinfo(list);
                };
                stress.timeout_ms_override = 50;
                ScopedSystemResolveHooks hooks(std::move(stress));

                struct Outcome { int mismatched = 0; int late_results = 0; int slow = 0; int successes = 0; };
                CancellationToken stress_cancel;
                auto run_phase = [&](bool late) {
                    std::array<Outcome, kThreads> outcomes{};
                    std::vector<std::thread> workers;
                    struct JoinAll {
                        std::vector<std::thread>& threads;
                        ~JoinAll() {
                            for (auto& thread : threads)
                                if (thread.joinable()) thread.join();
                        }
                    } join_all{workers};
                    workers.reserve(static_cast<std::size_t>(kThreads));
                    for (int t = 0; t < kThreads; ++t) {
                        workers.emplace_back([&, t] {
                            Outcome& outcome = outcomes[static_cast<std::size_t>(t)];
                            for (int i = 0; i < kIterations; ++i) {
                                const int kind = late ? 0 : (t + i) % 3; // 0 fast, 1 timeout, 2 cancel
                                const std::string host =
                                    std::string(late ? "late-" : (kind == 0 ? "fast-" : "hang-")) +
                                    std::to_string(t) + "-" + std::to_string(i) + ".invalid";
                                const auto t0 = std::chrono::steady_clock::now();
                                std::vector<std::string> got;
                                if (kind == 2) {
                                    ScopedCancelToken scope(stress_cancel);
                                    got = system_resolve_addresses(host, AF_INET);
                                } else {
                                    got = system_resolve_addresses(host, AF_INET);
                                }
                                if (elapsed_ms(t0) >= 400) ++outcome.slow;
                                if (got.empty()) continue; // timed out, cancelled or refused while saturated
                                if (kind != 0) {
                                    ++outcome.late_results; // a hung lookup must never deliver a result
                                    continue;
                                }
                                const auto found = answers->find(host);
                                if (found == answers->end() || got != std::vector<std::string>{found->second}) {
                                    ++outcome.mismatched;
                                } else {
                                    ++outcome.successes;
                                }
                            }
                        });
                    }
                    for (auto& worker : workers) worker.join();
                    return outcomes;
                };

                std::array<Outcome, kThreads> phase_a{};
                {
                    std::thread canceller([&stress_cancel] {
                        std::this_thread::sleep_for(std::chrono::milliseconds(20));
                        stress_cancel.cancelled.store(true, std::memory_order_relaxed);
                    });
                    JoinOnExit join_canceller(canceller);
                    phase_a = run_phase(false);
                }
                const int peak = gate->peak.load();
                gate->release();
                const auto settle_deadline = std::chrono::steady_clock::now() + drain_timeout;
                while (nss_parked_count_for_testing() != nss_inflight_count_for_testing() &&
                       std::chrono::steady_clock::now() < settle_deadline)
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                const auto phase_b = run_phase(true);
                const bool drained = wait_for_nss_workers_for_testing(drain_timeout);
                int mismatched = 0, late_results = 0, slow = 0, late_successes = 0;
                for (const auto& outcome : phase_a) {
                    mismatched += outcome.mismatched;
                    late_results += outcome.late_results;
                    slow += outcome.slow;
                }
                for (const auto& outcome : phase_b) {
                    mismatched += outcome.mismatched;
                    late_results += outcome.late_results;
                    slow += outcome.slow;
                    late_successes += outcome.successes;
                }
                expect(mismatched == 0, "C8-2 B5: concurrent lookups never receive another caller's addresses");
                expect(late_results == 0,
                       "C8-2 B5: timed-out and cancelled lookups never deliver a late result");
                expect(slow == 0,
                       "C8-2 B5: every concurrent lookup returns within 400 ms (timeout, cancellation or refusal)");
                expect(peak >= 1 && peak <= 4,
                       "C8-2 B5: at most kMaxSlots = 4 getaddrinfo calls run concurrently");
                expect(late_successes > 0,
                       "C8-2 B5: lookups succeed again once hung workers are released and reaped");
                expect(drained && nss_inflight_count_for_testing() == 0 &&
                           gate->frees.load() == gate->calls.load(),
                       "C8-2 B5: all workers drain and every addrinfo list is freed exactly once");
            }

            std::cout << "C8-2 B1-B5: " << nss_failures << " NSS fallback failures\n";
            check(nss_failures == 0, "C8-2 B1-B5: bounded and cancellable system NSS fallback");
        }

        {
            // netscan discovery: an accepted and a refused connection both prove a live host.
            g_cancel_token.cancelled = false;
            const auto loopback_port = [](int fd) {
                sockaddr_in address{};
                address.sin_family = AF_INET;
                address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                socklen_t size = sizeof(address);
                check(fd >= 0 && bind(fd, reinterpret_cast<sockaddr*>(&address), size) == 0 &&
                          getsockname(fd, reinterpret_cast<sockaddr*>(&address), &size) == 0,
                      "bind loopback TCP fixture for tcp_host_answers");
                return static_cast<int>(ntohs(address.sin_port));
            };
            FdGuard open_fd(socket(AF_INET, SOCK_STREAM, 0)), closed_fd(socket(AF_INET, SOCK_STREAM, 0));
            const int open_port = loopback_port(open_fd.get());
            const int closed_port = loopback_port(closed_fd.get());  // reserved, never listening
            check(listen(open_fd.get(), 4) == 0, "listen on loopback TCP fixture for tcp_host_answers");
            check(tcp_probe("127.0.0.1", open_port, 500) && tcp_host_answers("127.0.0.1", open_port, 500),
                  "an open port answers");
            check(!tcp_probe("127.0.0.1", closed_port, 500) && tcp_host_answers("127.0.0.1", closed_port, 500),
                  "a refused connection is not open, but the host answers");
            g_cancel_token.cancelled = true;
            check(!tcp_host_answers("127.0.0.1", closed_port, 500), "a cancelled probe proves nothing");
            g_cancel_token.cancelled = false;
        }

        std::filesystem::remove_all(root);
        std::cout << checks << " DNS engine checks passed (loopback fixtures only)\n";
        return 0;
    } catch (const std::exception& error) {
        g_cancel_token.cancelled = false;
        std::filesystem::remove_all(root);
        std::cerr << "FAIL: " << error.what() << '\n'; return 1;
    }
}

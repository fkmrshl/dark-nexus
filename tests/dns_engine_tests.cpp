// Exercise the real c-ares engine against a loopback UDP fixture. Including the
// implementation also permits malformed wire replies without external traffic.
#include "../src/dns_engine.cpp"

#include <fstream>
#include <iostream>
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
        bytes.insert(bytes.end(), host.begin() + begin, host.begin() + end);
        if (dot == std::string::npos) break;
        begin = dot + 1;
    }
    bytes.push_back(0);
}
struct RR { std::string owner; int type; Bytes value; };
RR address(const std::string& host, int type, const char* ipv4 = "192.0.2.10") {
    RR rr{host, type, Bytes(type == ns_t_a ? 4 : 16)};
    inet_pton(type == ns_t_a ? AF_INET : AF_INET6,
              type == ns_t_a ? ipv4 : "2001:db8::10", rr.value.data());
    return rr;
}
RR alias(const std::string& host, const std::string& target) {
    RR rr{host, ns_t_cname, {}}; name(rr.value, target); return rr;
}
Bytes reply(const std::string& host, int type, int status, const std::vector<RR>& records,
            unsigned flags = 0x8180) {
    Bytes bytes;
    integer(bytes, 123); integer(bytes, flags | status);
    integer(bytes, 1); integer(bytes, records.size()); integer(bytes, 0); integer(bytes, 0);
    name(bytes, host); integer(bytes, type); integer(bytes, 1);
    for (const auto& rr : records) {
        name(bytes, rr.owner); integer(bytes, rr.type); integer(bytes, 1);
        integer(bytes, 0); integer(bytes, 60); integer(bytes, rr.value.size());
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
                else if (host == "alias.test") {
                    records.push_back(alias(host, "edge.test"));
                    if (type == ns_t_a || type == ns_t_aaaa) records.push_back(address("edge.test", type));
                } else if (type == ns_t_a || type == ns_t_aaaa)
                    records.push_back(address(host == "foreign.test" ? "unrelated.test" : host, type, ipv4.c_str()));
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
        check(!parse_checked_address_reply(ARES_SUCCESS, bytes.data(), bytes.size(), "wire.test", ns_t_a).failed, "valid wire record parsed");
        bytes = reply("wire.test", ns_t_a, 0, {address("wire.test", ns_t_a)}, 0x8380);
        check(parse_checked_address_reply(ARES_SUCCESS, bytes.data(), bytes.size(), "wire.test", ns_t_a).failed, "TC reply rejected");
        bytes = reply("different.test", ns_t_a, 0, {address("different.test", ns_t_a)});
        check(parse_checked_address_reply(ARES_SUCCESS, bytes.data(), bytes.size(), "wire.test", ns_t_a).failed, "question mismatch rejected");
        bytes = reply("wire.test", ns_t_a, 3, {address("wire.test", ns_t_a)});
        check(parse_checked_address_reply(ARES_ENOTFOUND, bytes.data(), bytes.size(), "wire.test", ns_t_a).failed, "NXDOMAIN with positive data rejected");
        bytes.resize(5);
        check(parse_checked_address_reply(ARES_SUCCESS, bytes.data(), bytes.size(), "wire.test", ns_t_a).failed, "malformed wire packet rejected");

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

        std::filesystem::remove_all(root);
        std::cout << checks << " DNS engine checks passed (loopback fixtures only)\n";
        return 0;
    } catch (const std::exception& error) {
        g_cancel_token.cancelled = false;
        std::filesystem::remove_all(root);
        std::cerr << "FAIL: " << error.what() << '\n'; return 1;
    }
}

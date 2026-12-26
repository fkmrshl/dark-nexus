#include <array>

#include "../include/dark_nexus.hpp"
#include "../include/net_scan.hpp"
#include "../include/security.hpp"
#include "../include/os_fingerprint.hpp"
#include "process.hpp"

void net_scan_run(const std::string& subnet, const NetScanDeps& deps) {
    print_header("NETWORK SCAN // " + subnet + ".0/24");

    static constexpr std::array<int, 10> PROBE_PORTS = {
        21, 22, 23, 25, 80, 443, 445, 3389, 8080, 5985
    };

    std::cout << BLOOD_RED << "  phase 1: host discovery...\n" << RESET;

    struct HostInfo : NetworkHost {
        bool alive = false;
    };
    // Called after each phase, so that a failure in phase 2 keeps the hosts of phase 1.
    const auto publish = [&subnet](const std::vector<HostInfo*>& found) {
        NetworkScanReport report;
        report.subnet = subnet + ".0/24";
        report.probed_ports.assign(PROBE_PORTS.begin(), PROBE_PORTS.end());
        report.hosts.reserve(found.size());
        for (const HostInfo* h : found) report.hosts.push_back(*h);
        std::lock_guard<std::mutex> lk(g_result_mtx);
        g_result.network_scan = std::move(report);
    };

    const int first_host = std::clamp(deps.first_host, 1, 254);
    const int last_host = std::clamp(deps.last_host, 0, 254);
    const std::size_t host_slots = (last_host >= first_host)
        ? static_cast<std::size_t>(last_host - first_host + 1)
        : 0U;

    std::vector<HostInfo> hosts(host_slots);
    std::atomic<int> alive_c{0};
    std::vector<HostInfo*> alive_hosts;
    std::mutex hosts_mtx;
    std::size_t ping_failures = 0U;   // guarded by hosts_mtx, like ping_error
    std::string ping_error;
    const std::size_t pool_size = deps.pool_threads > 0U ? deps.pool_threads : 1U;
    ThreadPool pool(pool_size);

    struct PoolDrainGuard {
        ThreadPool& p;
        ~PoolDrainGuard() noexcept {
            try {
                p.wait();
            } catch (...) {
            }
        }
    };

    if (host_slots > 0U) {
        PoolDrainGuard phase1_drain{pool};
        std::vector<std::future<void>> futs;
        futs.reserve(host_slots);

        for (int i = first_host; i <= last_host; ++i) {
            const std::size_t slot = static_cast<std::size_t>(i - first_host);
            if (deps.before_submit) deps.before_submit(1, slot);
            futs.push_back(pool.submit([&subnet, &deps, &hosts, &alive_c, &hosts_mtx, &ping_failures, &ping_error, i, slot] {
                if (g_cancel_token.cancelled.load(std::memory_order_relaxed)) return;
                const std::string ip = subnet + "." + std::to_string(i);
                HostInfo& h = hosts[slot];
                h.ip = ip;

                PingResult ping = deps.ping_probe ? deps.ping_probe(ip) : PingResult{};
                const bool by_ping = ping.alive;
                if (!by_ping && !ping.error.empty()) {
                    std::lock_guard<std::mutex> lk(hosts_mtx);
                    ++ping_failures;
                    if (ping_error.empty()) ping_error = std::move(ping.error);
                }
                bool alive = by_ping;
                if (!alive && deps.tcp_discover_probe) {
                    for (int p : PROBE_PORTS) {
                        if (g_cancel_token.cancelled.load(std::memory_order_relaxed)) return;
                        if (deps.tcp_discover_probe(ip, p, 300)) {
                            alive = true;
                            break;
                        }
                    }
                }
                if (!alive) return;

                h.found_by = by_ping ? "ping" : "tcp";
                h.alive = true;
                alive_c.fetch_add(1, std::memory_order_relaxed);

                if (deps.reverse_dns_lookup) {
                    h.hostname = deps.reverse_dns_lookup(ip);
                }

                std::lock_guard<std::mutex> lk(g_print_mtx);
                std::cout << "\x1B[2K\r" << BLOOD_RED << "  [+] " << WHITE
                          << std::left << std::setw(16) << ip;
                if (!h.hostname.empty()) {
                    std::cout << BLOOD_RED << " (" << WHITE << h.hostname << BLOOD_RED << ")";
                }
                std::cout << RESET << "\n";
            }));
        }
        pool.wait();
        for (auto& f : futs) {
            try {
                f.get();
            } catch (const std::exception& ex) {
                try {
                    LOG_WARN("net_scan", sanitize(ex.what()));
                } catch (...) {
                }
            } catch (...) {
                try {
                    LOG_WARN("net_scan", "phase 1 worker task failed: unknown exception");
                } catch (...) {
                }
            }
        }
    }

    if (ping_failures > 0U) {
        const std::string text = "ping did not work for " + std::to_string(ping_failures) + " of " +
            std::to_string(host_slots) + " addresses (" + sanitize(ping_error) +
            "); they were checked by TCP only, so hosts may be missing";
        std::cout << YELLOW << "\n  [!] " << text << "\n" << RESET;
        {
            std::lock_guard<std::mutex> lk(g_result_mtx);
            g_result.warnings.push_back(text);
        }
        LOG_WARN("net_scan", text);
    }

    const int alive_count = alive_c.load(std::memory_order_relaxed);
    std::cout << BLOOD_RED << "\n  found " << WHITE << alive_count << BLOOD_RED
              << " hosts -- phase 2: port scan...\n\n" << RESET;

    alive_hosts.reserve(hosts.size());
    for (auto& h : hosts) {
        if (h.alive) alive_hosts.push_back(&h);
    }
    publish(alive_hosts);

    const std::size_t ntasks = alive_hosts.size() * PROBE_PORTS.size();
    if (ntasks > 0U) {
        PoolDrainGuard phase2_drain{pool};
        std::vector<std::future<void>> futs2;
        futs2.reserve(ntasks);

        std::size_t submit_idx = 0U;
        for (std::size_t i = 0U; i < alive_hosts.size(); ++i) {
            for (int p : PROBE_PORTS) {
                if (deps.before_submit) deps.before_submit(2, submit_idx);
                ++submit_idx;
                futs2.push_back(pool.submit([&deps, &alive_hosts, &hosts_mtx, i, p] {
                    if (g_cancel_token.cancelled.load(std::memory_order_relaxed)) return;
                    if (!deps.tcp_port_probe_ms) return;
                    // 0 ms is a valid latency: LAN and loopback connects take microseconds.
                    HostInfo& h = *alive_hosts[i];
                    const bool open = deps.tcp_port_probe_ms(h.ip, p, 400).first;
                    // A probe cut short by Ctrl+C also returns "not open": it is not a checked port.
                    if (!open && g_cancel_token.cancelled.load(std::memory_order_relaxed)) return;
                    NetworkPort found{p, svc(p), {}};
                    if (open && deps.banner_probe) found.banner = sanitize(deps.banner_probe(h.ip, p, 1000));
                    std::lock_guard<std::mutex> lk(hosts_mtx);
                    ++h.ports_checked;
                    if (open) h.ports.push_back(std::move(found));
                }));
            }
        }
        pool.wait();
        for (auto& f : futs2) {
            try {
                f.get();
            } catch (const std::exception& ex) {
                try {
                    LOG_WARN("net_scan", sanitize(ex.what()));
                } catch (...) {
                }
            } catch (...) {
                try {
                    LOG_WARN("net_scan", "phase 2 worker task failed: unknown exception");
                } catch (...) {
                }
            }
        }
    }

    if (g_cancel_token.cancelled.load(std::memory_order_relaxed)) {
        std::cout << BLOOD_RED << "  [!] scan interrupted - partial results\n\n" << RESET;
    }
    std::cout << BLOOD_RED << "  results:\n\n" << RESET;
    int total_open = 0;
    for (auto* h : alive_hosts) {
        std::sort(h->ports.begin(), h->ports.end(),
                  [](const NetworkPort& a, const NetworkPort& b) { return a.port < b.port; });
        std::vector<int> op;
        op.reserve(h->ports.size());
        for (const auto& entry : h->ports) op.push_back(entry.port);
        h->os_guess = guess_os_from_ports(op);

        std::cout << BLOOD_RED << "  ┌─ " << WHITE << std::left << std::setw(16) << h->ip;
        if (!h->hostname.empty()) {
            std::cout << BLOOD_RED << " [" << WHITE << h->hostname << BLOOD_RED << "]";
        }
        std::cout << BLOOD_RED << "  os: " << WHITE << h->os_guess << RESET << "\n";

        const bool all_checked = h->ports_checked == static_cast<int>(PROBE_PORTS.size());
        if (h->ports.empty() && all_checked) {
            std::cout << BLOOD_RED << "  │  " << WHITE << "no open ports\n" << RESET;
        }
        for (const auto& entry : h->ports) {
            std::cout << BLOOD_RED << "  │  " << WHITE << std::setw(6) << entry.port << " "
                      << std::setw(18) << entry.service;
            if (!entry.banner.empty()) std::cout << "  " << entry.banner;
            std::cout << RESET << "\n";
            ++total_open;
        }
        if (!all_checked) {
            std::cout << BLOOD_RED << "  │  " << WHITE << "checked " << h->ports_checked << " of "
                      << PROBE_PORTS.size() << " ports\n" << RESET;
        }
        std::cout << BLOOD_RED << "  └" << std::string(36, '-') << RESET << "\n";
    }

    publish(alive_hosts);

    std::cout << "\n" << BLOOD_RED << "  hosts alive: " << WHITE << alive_count << BLOOD_RED
              << "  open ports: " << WHITE << total_open << "\n" << RESET;
    LOG_INFO("net_scan", "done subnet=" + subnet + " alive=" + std::to_string(alive_count));
}

void net_scan(const std::string& subnet) {
    NetScanDeps deps;
    deps.ping_probe = [](const std::string& ip) {
        // Exit status of ping: 0 a reply, 1 no reply, anything else a failure of ping itself.
        const ProcessResult run = run_process({"ping", "-c1", "-W1", "-q", ip}, 2000, &g_cancel_token.cancelled);
        PingResult result;
        result.alive = run.code == 0;
        if (run.cancelled || run.code == 0 || run.code == 1) return result;
        result.error = run.timed_out ? "no result within 2 s" : run.err.substr(0, run.err.find('\n'));
        if (result.error.empty()) result.error = "exit status " + std::to_string(run.code);
        return result;
    };
    deps.tcp_discover_probe = [](const std::string& ip, int port, int timeout_ms) {
        return tcp_host_answers(ip, port, timeout_ms);
    };
    deps.reverse_dns_lookup = [](const std::string& ip) -> std::string {
        char hbuf[NI_MAXHOST] = {};
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        if (inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) != 1) {
            return {};
        }
        if (getnameinfo(reinterpret_cast<const sockaddr*>(&sa),
                        static_cast<socklen_t>(sizeof(sa)),
                        hbuf,
                        static_cast<socklen_t>(sizeof(hbuf)),
                        nullptr,
                        0,
                        NI_NAMEREQD) != 0) {
            return {};
        }
        return std::strlen(hbuf) != 0U ? sanitize(hbuf) : std::string{};
    };
    deps.tcp_port_probe_ms = [](const std::string& ip, int port, int timeout_ms) {
        return tcp_probe_ms(ip, port, timeout_ms);
    };
    deps.banner_probe = [](const std::string& ip, int port, int timeout_ms) {
        return banner(ip, port, timeout_ms);
    };
    net_scan_run(subnet, deps);
}

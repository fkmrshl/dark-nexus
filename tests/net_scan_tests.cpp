#include "dark_nexus.hpp"
#include "net_scan.hpp"
#include "os_fingerprint.hpp"
#include "process.hpp"
#include "security.hpp"
#include "terminal.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <new>
#include <sstream>
#include <stdexcept>
#include <streambuf>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

ScanResult g_result;
std::mutex g_print_mtx, g_result_mtx;
CancellationToken g_cancel_token;

#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
#if defined(__has_feature)
#if !__has_feature(address_sanitizer) && !__has_feature(thread_sanitizer)
#define NET_SCAN_ENABLE_GLOBAL_NEW_INJECTION 1
#endif
#else
#define NET_SCAN_ENABLE_GLOBAL_NEW_INJECTION 1
#endif
#endif

#if defined(NET_SCAN_ENABLE_GLOBAL_NEW_INJECTION)
namespace {
thread_local bool g_track_allocs = false;
thread_local std::size_t g_alloc_counter = 0U;
thread_local std::size_t g_fail_at_alloc = 0U;

struct ScopedAllocTracker {
    explicit ScopedAllocTracker(std::size_t fail_at) noexcept {
        g_alloc_counter = 0U;
        g_fail_at_alloc = fail_at;
        g_track_allocs = true;
    }
    ~ScopedAllocTracker() noexcept {
        g_track_allocs = false;
        g_fail_at_alloc = 0U;
    }
    ScopedAllocTracker(const ScopedAllocTracker&) = delete;
    ScopedAllocTracker& operator=(const ScopedAllocTracker&) = delete;
};
} // namespace

__attribute__((noinline)) void* operator new(std::size_t size) {
    if (g_track_allocs) {
        const std::size_t idx = ++g_alloc_counter;
        if (g_fail_at_alloc != 0U && idx == g_fail_at_alloc) {
            throw std::bad_alloc();
        }
    }
    void* ptr = std::malloc(size == 0U ? 1U : size);
    if (!ptr) throw std::bad_alloc();
    return ptr;
}

__attribute__((noinline)) void operator delete(void* ptr) noexcept {
    std::free(ptr);
}

__attribute__((noinline)) void operator delete(void* ptr, std::size_t) noexcept {
    std::free(ptr);
}
#endif

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_failures{0};
std::atomic<int> g_unexpected_network_calls{0};
std::mutex g_err_mtx;

void check(bool cond, const char* msg) {
    g_checks.fetch_add(1, std::memory_order_relaxed);
    if (!cond) {
        g_failures.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lk(g_err_mtx);
        std::cerr << "FAIL: " << msg << '\n';
    }
}

int probe_lowest_fd() {
    const int fd = ::dup(0);
    if (fd >= 0) ::close(fd);
    return fd;
}

class NullStreambuf final : public std::streambuf {
protected:
    int overflow(int c) override { return c; }
    std::streamsize xsputn(const char*, std::streamsize n) override { return n; }
};

struct ScopedCoutRedirect {
    std::streambuf* prev = nullptr;
    explicit ScopedCoutRedirect(std::streambuf* target) : prev(std::cout.rdbuf(target)) {}
    ~ScopedCoutRedirect() {
        std::cout.rdbuf(prev);
        std::cout.clear();
    }
    ScopedCoutRedirect(const ScopedCoutRedirect&) = delete;
    ScopedCoutRedirect& operator=(const ScopedCoutRedirect&) = delete;
};

struct BlockingLatch {
    std::mutex mtx;
    std::condition_variable cv;
    int arrived = 0;
    bool released = false;

    bool arrive_and_wait() {
        std::unique_lock<std::mutex> lk(mtx);
        ++arrived;
        cv.notify_all();
        return cv.wait_for(lk, std::chrono::seconds(5), [this] { return released; });
    }

    bool wait_arrivals(int target) {
        std::unique_lock<std::mutex> lk(mtx);
        return cv.wait_for(lk, std::chrono::seconds(5), [this, target] {
            return arrived >= target;
        });
    }

    void release() {
        {
            std::lock_guard<std::mutex> lk(mtx);
            released = true;
        }
        cv.notify_all();
    }
};

struct ScopedReleaser {
    BlockingLatch& latch;
    std::mutex mtx;
    std::condition_variable cv;
    bool armed = false;
    bool abort = false;
    std::thread worker;

    explicit ScopedReleaser(BlockingLatch& l)
        : latch(l),
          worker([this] {
              std::unique_lock<std::mutex> lk(mtx);
              cv.wait(lk, [this] { return armed || abort; });
              if (armed) {
                  lk.unlock();
                  for (int k = 0; k < 16; ++k) {
                      std::this_thread::yield();
                  }
                  latch.release();
              }
          }) {}

    void arm() {
        {
            std::lock_guard<std::mutex> lk(mtx);
            armed = true;
        }
        cv.notify_one();
    }

    ~ScopedReleaser() {
        {
            std::lock_guard<std::mutex> lk(mtx);
            abort = true;
        }
        cv.notify_one();
        if (worker.joinable()) worker.join();
    }

    ScopedReleaser(const ScopedReleaser&) = delete;
    ScopedReleaser& operator=(const ScopedReleaser&) = delete;
};

struct ThrowingCallable {
    std::atomic<int>* copies = nullptr;
    int throw_at = 1;

    ThrowingCallable(std::atomic<int>* c, int at) : copies(c), throw_at(at) {}
    ThrowingCallable(const ThrowingCallable& other)
        : copies(other.copies), throw_at(other.throw_at) {
        if (copies && copies->fetch_add(1, std::memory_order_acq_rel) + 1 >= throw_at) {
            throw std::bad_alloc();
        }
    }
    ThrowingCallable& operator=(const ThrowingCallable&) = default;
    void operator()() const {}
};

void test_normal_multi_host_execution() {
    g_cancel_token.cancelled.store(false, std::memory_order_relaxed);

    NetScanDeps deps;
    deps.pool_threads = 4U;
    deps.first_host = 1;
    deps.last_host = 6;
    deps.ping_probe = [](const std::string& ip) -> PingResult {
        if (ip == "192.0.2.1" || ip == "192.0.2.3") {
            return {true, {}};
        }
        return {};
    };
    deps.tcp_discover_probe = [](const std::string& ip, int port, int) -> bool {
        return ip == "192.0.2.2" && port == 445;
    };
    deps.reverse_dns_lookup = [](const std::string& ip) -> std::string {
        if (ip == "192.0.2.1") return "linux-box.example";
        if (ip == "192.0.2.2") return "win-box.example";
        return {};
    };
    deps.tcp_port_probe_ms = [](const std::string& ip, int port, int) -> std::pair<bool, int> {
        if (ip == "192.0.2.1" && (port == 22 || port == 80 || port == 443)) {
            return {true, 4};
        }
        if (ip == "192.0.2.2" && (port == 445 || port == 3389 || port == 5985)) {
            return {true, 7};
        }
        return {false, 0};
    };
    deps.banner_probe = [](const std::string& ip, int port, int) -> std::string {
        if (ip == "192.0.2.1") {
            if (port == 22) return "SSH-2.0-OpenSSH_8.9";
            if (port == 80) return "nginx/1.24";
            if (port == 443) return "TLS-443";
        }
        if (ip == "192.0.2.2") {
            if (port == 445) return "SMB-Banner";
            if (port == 3389) return "RDP-Banner";
            if (port == 5985) return "WinRM-Banner";
        }
        return {};
    };

    std::ostringstream captured;
    {
        ScopedCoutRedirect redirect(captured.rdbuf());
        net_scan_run("192.0.2", deps);
    }

    const std::string out = captured.str();
    check(out.find("NETWORK SCAN // 192.0.2.0/24") != std::string::npos,
          "test1: header printed for RFC 5737 subnet");
    check(out.find("found 3 hosts") != std::string::npos,
          "test1: found 3 alive hosts (2 ping + 1 tcp fallback)");
    check(out.find("192.0.2.1") != std::string::npos &&
              out.find("[linux-box.example]") != std::string::npos,
          "test1: ping-alive host 192.0.2.1 and reverse DNS printed");
    check(out.find("192.0.2.2") != std::string::npos &&
              out.find("[win-box.example]") != std::string::npos,
          "test1: tcp-fallback-alive host 192.0.2.2 and reverse DNS printed");
    check(out.find("192.0.2.3") != std::string::npos &&
              out.find("no open ports") != std::string::npos,
          "test1: alive host 192.0.2.3 with zero open ports printed");
    check(out.find("192.0.2.4") == std::string::npos &&
              out.find("192.0.2.5") == std::string::npos &&
              out.find("192.0.2.6") == std::string::npos,
          "test1: dead hosts excluded from output");
    check(out.find("SSH-2.0-OpenSSH_8.9") != std::string::npos &&
              out.find("nginx/1.24") != std::string::npos &&
              out.find("TLS-443") != std::string::npos &&
              out.find("SMB-Banner") != std::string::npos &&
              out.find("RDP-Banner") != std::string::npos &&
              out.find("WinRM-Banner") != std::string::npos,
          "test1: all open port banners printed");

    const std::size_t results_pos = out.find("results:");
    check(results_pos != std::string::npos, "test1: results section present");
    if (results_pos != std::string::npos) {
        const std::size_t h1 = out.find("192.0.2.1", results_pos);
        const std::size_t h2 = out.find("192.0.2.2", results_pos);
        const std::size_t p22 = out.find("SSH-2.0-OpenSSH_8.9", h1);
        const std::size_t p80 = out.find("nginx/1.24", h1);
        const std::size_t p443 = out.find("TLS-443", h1);
        check(h1 != std::string::npos && p22 != std::string::npos &&
                  p80 != std::string::npos && p443 != std::string::npos &&
                  p22 < p80 && p80 < p443,
              "test1: host 192.0.2.1 ports sorted ascending (22 < 80 < 443)");

        const std::size_t p445 = out.find("SMB-Banner", h2);
        const std::size_t p3389 = out.find("RDP-Banner", h2);
        const std::size_t p5985 = out.find("WinRM-Banner", h2);
        check(h2 != std::string::npos && p445 != std::string::npos &&
                  p3389 != std::string::npos && p5985 != std::string::npos &&
                  p445 < p3389 && p3389 < p5985,
              "test1: host 192.0.2.2 ports sorted ascending (445 < 3389 < 5985)");
    }

    const std::string linux_os = guess_os_from_ports({22, 80, 443});
    const std::string win_os = guess_os_from_ports({445, 3389, 5985});
    check(g_result.network_scan.has_value(), "test1: the report has a network scan");
    if (g_result.network_scan) {
        const NetworkScanReport& scan = *g_result.network_scan;
        check(scan.subnet == "192.0.2.0/24" && scan.probed_ports.size() == 10U && scan.hosts.size() == 3U,
              "test1: report has the subnet, the probed ports and 3 hosts");
        if (scan.hosts.size() == 3U) {
            const NetworkHost& first = scan.hosts[0];
            check(first.ip == "192.0.2.1" && first.hostname == "linux-box.example" && first.found_by == "ping" &&
                      first.os_guess == linux_os && first.ports_checked == 10 && first.ports.size() == 3U &&
                      first.ports[0].port == 22 && first.ports[0].service == "ssh" &&
                      first.ports[0].banner == "SSH-2.0-OpenSSH_8.9",
                  "test1: report keeps host details and open ports");
            check(scan.hosts[1].found_by == "tcp" && scan.hosts[1].ports.size() == 3U,
                  "test1: report tells a host found by TCP");
            check(scan.hosts[2].ip == "192.0.2.3" && scan.hosts[2].ports.empty() && scan.hosts[2].ports_checked == 10,
                  "test1: report keeps a host without open ports");
        }
    }
    check(out.find("os: " + linux_os) != std::string::npos &&
              out.find("os: " + win_os) != std::string::npos,
          "test1: OS guesses for Linux and Windows hosts rendered");
    check(out.find("hosts alive: 3") != std::string::npos &&
              out.find("open ports: 6") != std::string::npos,
          "test1: summary counts match 3 alive hosts and 6 open ports");
    check(g_unexpected_network_calls.load(std::memory_order_relaxed) == 0,
          "test1: zero fallback network stub calls");
}

// A LAN or loopback connect finishes in under 1 ms, so the probe reports 0 ms.
void test_sub_millisecond_open_port_is_reported() {
    g_cancel_token.cancelled.store(false, std::memory_order_relaxed);

    NetScanDeps deps;
    deps.pool_threads = 2U;
    deps.first_host = 1;
    deps.last_host = 1;
    deps.ping_probe = [](const std::string&) -> PingResult {
        return {true, {}};
    };
    deps.tcp_port_probe_ms = [](const std::string&, int port, int) -> std::pair<bool, int> {
        return {port == 8080, 0};
    };
    deps.banner_probe = [](const std::string&, int, int) -> std::string { return "fast-banner"; };

    std::ostringstream captured;
    {
        ScopedCoutRedirect redirect(captured.rdbuf());
        net_scan_run("192.0.2", deps);
    }
    const std::string out = captured.str();
    check(out.find("fast-banner") != std::string::npos && out.find("open ports: 1") != std::string::npos,
          "fast port: an open port answering in 0 ms is reported");
}

// The warning names the reason once and says how many addresses it concerns.
void test_ping_failure_is_reported() {
    g_cancel_token.cancelled.store(false, std::memory_order_relaxed);
    g_result = ScanResult{};

    NetScanDeps deps;
    deps.pool_threads = 2U;
    deps.first_host = 1;
    deps.last_host = 3;
    deps.ping_probe = [](const std::string& ip) -> PingResult {
        if (ip == "192.0.2.3") return {};
        return {false, "Cannot execute ping: fixture"};
    };
    deps.tcp_discover_probe = [](const std::string& ip, int, int) { return ip == "192.0.2.1"; };

    std::ostringstream captured;
    {
        ScopedCoutRedirect redirect(captured.rdbuf());
        net_scan_run("192.0.2", deps);
    }
    const std::string expected = "ping did not work for 2 of 3 addresses (Cannot execute ping: fixture)";
    check(captured.str().find(expected) != std::string::npos, "ping failure: shown on screen");
    check(g_result.warnings.size() == 1U && g_result.warnings[0].find(expected) == 0U,
          "ping failure: one warning in the report");
}

// Ctrl+C in phase 2: the port in flight is not a checked port, found ports stay.
void test_cancel_during_port_scan_keeps_partial_results() {
    g_cancel_token.cancelled.store(false, std::memory_order_relaxed);
    g_result = ScanResult{};

    NetScanDeps deps;
    deps.pool_threads = 1U;
    deps.first_host = 1;
    deps.last_host = 1;
    deps.ping_probe = [](const std::string&) -> PingResult { return {true, {}}; };
    deps.tcp_port_probe_ms = [](const std::string&, int port, int) -> std::pair<bool, int> {
        if (port == 22) return {true, 1};
        if (port == 23) g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
        return {false, 0};
    };

    std::ostringstream captured;
    {
        ScopedCoutRedirect redirect(captured.rdbuf());
        net_scan_run("192.0.2", deps);
    }
    g_cancel_token.cancelled.store(false, std::memory_order_relaxed);
    const std::string out = captured.str();
    check(out.find("scan interrupted - partial results") != std::string::npos &&
              out.find("checked 2 of 10 ports") != std::string::npos &&
              out.find("no open ports") == std::string::npos,
          "cancel: the screen says that the results are partial");
    check(g_result.network_scan && g_result.network_scan->hosts.size() == 1U &&
              g_result.network_scan->hosts[0].ports_checked == 2 &&
              g_result.network_scan->hosts[0].ports.size() == 1U,
          "cancel: the report keeps the host, its port and the checked count");
}

void test_phase1_partial_submit_fault(bool throw_bad_alloc) {
    g_cancel_token.cancelled.store(false, std::memory_order_relaxed);

    BlockingLatch latch;
    ScopedReleaser releaser(latch);
    std::atomic<int> completed{0};
    std::atomic<int> latch_timeouts{0};

    NetScanDeps deps;
    deps.pool_threads = 6U;
    deps.first_host = 1;
    deps.last_host = 16;
    deps.ping_probe = [&](const std::string&) -> PingResult {
        if (!latch.arrive_and_wait()) {
            latch_timeouts.fetch_add(1, std::memory_order_relaxed);
        }
        return {true, {}};
    };
    deps.reverse_dns_lookup = [&](const std::string& ip) -> std::string {
        completed.fetch_add(1, std::memory_order_acq_rel);
        return "host-" + ip;
    };
    deps.before_submit = [&](int phase, std::size_t idx) {
        if (phase == 1 && idx == 8U) {
            check(latch.wait_arrivals(6),
                  throw_bad_alloc
                      ? "test2(bad_alloc): 6 workers blocked in phase 1 probes before throw"
                      : "test2(runtime_error): 6 workers blocked in phase 1 probes before throw");
            releaser.arm();
            if (throw_bad_alloc) {
                throw std::bad_alloc();
            }
            throw std::runtime_error("injected phase 1 submit fault");
        }
    };

    bool caught = false;
    int completed_at_exit = -1;
    NullStreambuf null_buf;
    {
        ScopedCoutRedirect redirect(&null_buf);
        try {
            net_scan_run("192.0.2", deps);
        } catch (const std::bad_alloc&) {
            caught = throw_bad_alloc;
            completed_at_exit = completed.load(std::memory_order_acquire);
        } catch (const std::runtime_error&) {
            caught = !throw_bad_alloc;
            completed_at_exit = completed.load(std::memory_order_acquire);
        }
    }

    check(caught,
          throw_bad_alloc
              ? "test2(bad_alloc): exception propagated cleanly from phase 1 submit"
              : "test2(runtime_error): exception propagated cleanly from phase 1 submit");
    check(completed_at_exit == 8,
          throw_bad_alloc
              ? "test2(bad_alloc): all 8 submitted phase 1 tasks drained before net_scan_run exit"
              : "test2(runtime_error): all 8 submitted phase 1 tasks drained before net_scan_run exit");
    check(latch_timeouts.load(std::memory_order_relaxed) == 0,
          throw_bad_alloc
              ? "test2(bad_alloc): zero latch timeouts"
              : "test2(runtime_error): zero latch timeouts");
}

void test_phase2_partial_submit_fault(bool throw_bad_alloc) {
    g_cancel_token.cancelled.store(false, std::memory_order_relaxed);

    BlockingLatch latch;
    ScopedReleaser releaser(latch);
    std::atomic<int> completed_phase2{0};
    std::atomic<int> latch_timeouts{0};

    NetScanDeps deps;
    deps.pool_threads = 8U;
    deps.first_host = 1;
    deps.last_host = 8;
    deps.ping_probe = [](const std::string&) -> PingResult {
        return {true, {}};
    };
    deps.reverse_dns_lookup = [](const std::string& ip) -> std::string {
        return "h-" + ip;
    };
    deps.tcp_port_probe_ms = [&](const std::string&, int, int) -> std::pair<bool, int> {
        if (!latch.arrive_and_wait()) {
            latch_timeouts.fetch_add(1, std::memory_order_relaxed);
        }
        return {true, 5};
    };
    deps.banner_probe = [&](const std::string&, int port, int) -> std::string {
        completed_phase2.fetch_add(1, std::memory_order_acq_rel);
        return "banner-" + std::to_string(port);
    };
    deps.before_submit = [&](int phase, std::size_t idx) {
        if (phase == 2 && idx == 14U) {
            check(latch.wait_arrivals(8),
                  throw_bad_alloc
                      ? "test3(bad_alloc): 8 workers blocked in phase 2 probes before throw"
                      : "test3(system_error): 8 workers blocked in phase 2 probes before throw");
            releaser.arm();
            if (throw_bad_alloc) {
                throw std::bad_alloc();
            }
            throw std::system_error(
                std::make_error_code(std::errc::resource_unavailable_try_again),
                "injected phase 2 submit fault");
        }
    };

    bool caught = false;
    int completed_at_exit = -1;
    NullStreambuf null_buf;
    {
        ScopedCoutRedirect redirect(&null_buf);
        try {
            net_scan_run("192.0.2", deps);
        } catch (const std::bad_alloc&) {
            caught = throw_bad_alloc;
            completed_at_exit = completed_phase2.load(std::memory_order_acquire);
        } catch (const std::system_error&) {
            caught = !throw_bad_alloc;
            completed_at_exit = completed_phase2.load(std::memory_order_acquire);
        }
    }

    check(caught,
          throw_bad_alloc
              ? "test3(bad_alloc): C4 regression exception propagated cleanly from phase 2 submit"
              : "test3(system_error): C4 regression exception propagated cleanly from phase 2 submit");
    check(completed_at_exit == 14,
          throw_bad_alloc
              ? "test3(bad_alloc): all 14 submitted phase 2 tasks drained before net_scan_run exit"
              : "test3(system_error): all 14 submitted phase 2 tasks drained before net_scan_run exit");
    check(latch_timeouts.load(std::memory_order_relaxed) == 0,
          throw_bad_alloc
              ? "test3(bad_alloc): zero latch timeouts"
              : "test3(system_error): zero latch timeouts");
}

void test_direct_thread_pool_submit_mid_call_exception() {
    BlockingLatch latch;
    ScopedReleaser releaser(latch);
    std::atomic<int> completed{0};
    std::atomic<int> latch_timeouts{0};
    std::atomic<int> copy_count{0};
    std::size_t vec_size_after_pool_destroy = 0U;
    bool caught = false;

    try {
        std::vector<int> shared_vec;
        std::mutex vec_mtx;
        struct VecObserver {
            const std::vector<int>& vec;
            std::size_t& out;
            ~VecObserver() noexcept { out = vec.size(); }
        } observer{shared_vec, vec_size_after_pool_destroy};

        ThreadPool pool(4U);
        for (int i = 0; i < 6; ++i) {
            (void)pool.submit([&shared_vec, &vec_mtx, &latch, &completed, &latch_timeouts, i] {
                if (!latch.arrive_and_wait()) {
                    latch_timeouts.fetch_add(1, std::memory_order_relaxed);
                }
                {
                    std::lock_guard<std::mutex> lk(vec_mtx);
                    shared_vec.push_back(i);
                }
                completed.fetch_add(1, std::memory_order_acq_rel);
            });
        }

        check(latch.wait_arrivals(4), "test4: 4 workers blocked on latch before submit throws");
        releaser.arm();

        ThrowingCallable bad_task(&copy_count, 1);
        (void)pool.submit(bad_task);
    } catch (const std::bad_alloc&) {
        caught = true;
    }

    check(caught, "test4: ThreadPool::submit mid-call copy-ctor bad_alloc caught");
    check(copy_count.load(std::memory_order_acquire) >= 1,
          "test4: ThrowingCallable copy constructor invoked inside pool.submit");
    check(completed.load(std::memory_order_acquire) == 6,
          "test4: all 6 active/queued tasks completed before pool destruction ended");
    check(vec_size_after_pool_destroy == 6U,
          "test4: shared_vec remained valid and received all 6 entries during unwind");
    check(latch_timeouts.load(std::memory_order_relaxed) == 0,
          "test4: zero latch timeouts");
}

void test_worker_exceptions_cancellation_and_fds() {
    char dir_tpl[] = "/tmp/dark-nexus-net-scan-XXXXXX";
    const char* tmp_dir_c = ::mkdtemp(dir_tpl);
    check(tmp_dir_c != nullptr, "test5: create temp dir for JSONL logger");
    if (!tmp_dir_c) return;

    const std::filesystem::path tmp_dir(tmp_dir_c);
    const std::filesystem::path log_path = tmp_dir / "net_scan.jsonl";
    struct Cleanup {
        std::filesystem::path dir;
        ~Cleanup() {
            Logger::get().close();
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    } cleanup{tmp_dir};

    const int fd_before = probe_lowest_fd();
    check(Logger::get().init(log_path.string()), "test5: initialize JSONL logger");

    // 5a: Worker std::runtime_error and non-std::exception (throw 7) in Phase 1 & Phase 2.
    {
        g_cancel_token.cancelled.store(false, std::memory_order_relaxed);
        NetScanDeps deps;
        deps.pool_threads = 4U;
        deps.first_host = 1;
        deps.last_host = 5;
        deps.ping_probe = [](const std::string& ip) -> PingResult {
            if (ip == "192.0.2.1") {
                throw std::runtime_error("phase1 \x1b[31mboom\nline2");
            }
            if (ip == "192.0.2.2") {
                throw 7;
            }
            if (ip == "192.0.2.3" || ip == "192.0.2.4") {
                return {true, {}};
            }
            return {};
        };
        deps.tcp_discover_probe = [](const std::string&, int, int) -> bool { return false; };
        deps.reverse_dns_lookup = [](const std::string& ip) -> std::string {
            return "ok-" + ip;
        };
        deps.tcp_port_probe_ms = [](const std::string& ip, int port, int) -> std::pair<bool, int> {
            if (ip == "192.0.2.3" && port == 80) {
                throw std::runtime_error("phase2 \x1b[31mportfail\nline2");
            }
            if (ip == "192.0.2.3" && (port == 22 || port == 443)) {
                return {true, 3};
            }
            if (ip == "192.0.2.4" && port == 80) {
                return {true, 2};
            }
            return {false, 0};
        };
        deps.banner_probe = [](const std::string& ip, int port, int) -> std::string {
            if (ip == "192.0.2.3" && port == 443) {
                throw 7;
            }
            if (ip == "192.0.2.3" && port == 22) return "SSH-2.0-OpenSSH_9.0";
            if (ip == "192.0.2.4" && port == 80) return "nginx/1.24";
            return {};
        };

        std::ostringstream captured;
        bool escaped = false;
        try {
            ScopedCoutRedirect redirect(captured.rdbuf());
            net_scan_run("192.0.2", deps);
        } catch (...) {
            escaped = true;
        }
        check(!escaped, "test5a: worker task exceptions do not escape net_scan_run");

        const std::string out = captured.str();
        check(out.find("192.0.2.3") != std::string::npos &&
                  out.find("SSH-2.0-OpenSSH_9.0") != std::string::npos &&
                  out.find("192.0.2.4") != std::string::npos &&
                  out.find("nginx/1.24") != std::string::npos &&
                  out.find("hosts alive: 2") != std::string::npos &&
                  out.find("open ports: 2") != std::string::npos,
              "test5a: healthy hosts and ports preserved despite throwing workers");

        std::ifstream in(log_path);
        const std::string log_all((std::istreambuf_iterator<char>(in)),
                                  std::istreambuf_iterator<char>());
        check(log_all.find("\"lv\":\"WRN\",\"mod\":\"net_scan\",\"msg\":\"phase1 boom line2\"") != std::string::npos,
              "test5a: phase 1 std::runtime_error logged and sanitized");
        check(log_all.find("\"lv\":\"WRN\",\"mod\":\"net_scan\",\"msg\":\"phase 1 worker task failed: unknown exception\"") != std::string::npos,
              "test5a: phase 1 non-std::exception logged");
        check(log_all.find("\"lv\":\"WRN\",\"mod\":\"net_scan\",\"msg\":\"phase2 portfail line2\"") != std::string::npos,
              "test5a: phase 2 std::runtime_error logged and sanitized");
        check(log_all.find("\"lv\":\"WRN\",\"mod\":\"net_scan\",\"msg\":\"phase 2 worker task failed: unknown exception\"") != std::string::npos,
              "test5a: phase 2 non-std::exception logged");
        check(log_all.find("\"lv\":\"INF\",\"mod\":\"net_scan\",\"msg\":\"done subnet=192.0.2 alive=2\"") != std::string::npos,
              "test5a: completion INFO record logged");
    }

    // 5b: Cooperative cancellation skips all discovery and port probes cleanly.
    {
        g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
        std::atomic<int> ping_calls{0};
        std::atomic<int> port_calls{0};

        NetScanDeps deps;
        deps.pool_threads = 4U;
        deps.first_host = 1;
        deps.last_host = 20;
        deps.ping_probe = [&](const std::string&) -> PingResult {
            ping_calls.fetch_add(1, std::memory_order_relaxed);
            return {true, {}};
        };
        deps.tcp_port_probe_ms = [&](const std::string&, int, int) -> std::pair<bool, int> {
            port_calls.fetch_add(1, std::memory_order_relaxed);
            return {true, 1};
        };

        std::ostringstream captured;
        {
            ScopedCoutRedirect redirect(captured.rdbuf());
            net_scan_run("192.0.2", deps);
        }
        g_cancel_token.cancelled.store(false, std::memory_order_relaxed);

        const std::string out = captured.str();
        check(ping_calls.load(std::memory_order_relaxed) == 0 &&
                  port_calls.load(std::memory_order_relaxed) == 0 &&
                  out.find("hosts alive: 0") != std::string::npos,
              "test5b: cooperative cancellation prevents discovery and port probes");
    }

    Logger::get().close();
    const int fd_after = probe_lowest_fd();
    check(fd_before >= 0 && fd_after == fd_before, "test5: zero file descriptors leaked");
}

#if defined(NET_SCAN_ENABLE_GLOBAL_NEW_INJECTION)
void test_exhaustive_oom_sweep() {
    g_cancel_token.cancelled.store(false, std::memory_order_relaxed);
    Logger::get().close();
    const int fd_before = probe_lowest_fd();

    NetScanDeps deps;
    deps.pool_threads = 4U;
    deps.first_host = 1;
    deps.last_host = 6;
    deps.ping_probe = [](const std::string& ip) -> PingResult {
        if (ip == "192.0.2.1" || ip == "192.0.2.2" ||
            ip == "192.0.2.3" || ip == "192.0.2.4") {
            return {true, {}};
        }
        return {};
    };
    deps.tcp_discover_probe = [](const std::string&, int, int) -> bool { return false; };
    deps.reverse_dns_lookup = [](const std::string& ip) -> std::string {
        return "oom-" + ip;
    };
    deps.tcp_port_probe_ms = [](const std::string&, int port, int) -> std::pair<bool, int> {
        if (port == 22 || port == 80) return {true, 3};
        return {false, 0};
    };
    deps.banner_probe = [](const std::string&, int port, int) -> std::string {
        return "svc-" + std::to_string(port);
    };

    NullStreambuf null_buf;
    ScopedCoutRedirect redirect(&null_buf);

    constexpr std::size_t kMaxSweep = 2000U;
    std::size_t completed_at = 0U;
    std::size_t bad_alloc_hits = 0U;
    bool unexpected_exception = false;

    for (std::size_t fail_at = 1U; fail_at <= kMaxSweep; ++fail_at) {
        bool threw_bad_alloc = false;
        try {
            ScopedAllocTracker inject(fail_at);
            net_scan_run("192.0.2", deps);
        } catch (const std::bad_alloc&) {
            threw_bad_alloc = true;
            ++bad_alloc_hits;
        } catch (...) {
            unexpected_exception = true;
            break;
        }
        if (!threw_bad_alloc) {
            completed_at = fail_at;
            break;
        }
    }

    check(!unexpected_exception, "test6: OOM sweep encountered zero unexpected exceptions");
    check(completed_at > 15U && bad_alloc_hits > 15U,
          "test6: OOM sweep exercised >15 allocation failure points and completed cleanly");

    const int fd_after = probe_lowest_fd();
    check(fd_before >= 0 && fd_after == fd_before,
          "test6: zero file descriptors leaked across exhaustive OOM sweep");
}
#endif

} // namespace

void print_header(const std::string& title) {
    std::cout << title << '\n';
}

std::string svc(int port) {
    switch (port) {
        case 21: return "ftp";
        case 22: return "ssh";
        case 23: return "telnet";
        case 25: return "smtp";
        case 80: return "http";
        case 443: return "https";
        case 445: return "smb";
        case 3389: return "rdp";
        case 8080: return "http-alt";
        case 5985: return "winrm";
        default: return "unknown";
    }
}

std::string safe_exec(const std::vector<std::string>&, int) {
    g_unexpected_network_calls.fetch_add(1, std::memory_order_relaxed);
    return {};
}

bool tcp_host_answers(const std::string&, int, int) {
    g_unexpected_network_calls.fetch_add(1, std::memory_order_relaxed);
    return false;
}

ProcessResult run_process(const std::vector<std::string>&, int, const std::atomic<bool>*, std::size_t) {
    g_unexpected_network_calls.fetch_add(1, std::memory_order_relaxed);
    return {};
}

std::pair<bool, int> tcp_probe_ms(const std::string&, int, int) {
    g_unexpected_network_calls.fetch_add(1, std::memory_order_relaxed);
    return {false, 0};
}

std::string banner(const std::string&, int, int) {
    g_unexpected_network_calls.fetch_add(1, std::memory_order_relaxed);
    return {};
}

int main() {
    terminal::configure(terminal::ColorMode::Never);

    test_normal_multi_host_execution();
    test_sub_millisecond_open_port_is_reported();
    test_ping_failure_is_reported();
    test_cancel_during_port_scan_keeps_partial_results();
    test_phase1_partial_submit_fault(true);
    test_phase1_partial_submit_fault(false);
    test_phase2_partial_submit_fault(true);
    test_phase2_partial_submit_fault(false);
    test_direct_thread_pool_submit_mid_call_exception();
    test_worker_exceptions_cancellation_and_fds();
#if defined(NET_SCAN_ENABLE_GLOBAL_NEW_INJECTION)
    test_exhaustive_oom_sweep();
#endif

    check(g_unexpected_network_calls.load(std::memory_order_relaxed) == 0,
          "global: zero fallback network stub calls across all net_scan tests");

    const int total = g_checks.load(std::memory_order_relaxed);
    const int failed = g_failures.load(std::memory_order_relaxed);
    std::cout << total << " net_scan checks, " << failed << " failures"
#if defined(NET_SCAN_ENABLE_GLOBAL_NEW_INJECTION)
              << " (OOM sweep: ENABLED)\n";
#else
              << " (OOM sweep: disabled under ASan/TSan)\n";
#endif
    return failed == 0 ? 0 : 1;
}

#include "dark_nexus.hpp"
#include "os_fingerprint.hpp"
#include "port_probe.hpp"
#include "security.hpp"
#include "terminal.hpp"

#include <atomic>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

ScanResult g_result;
std::mutex g_print_mtx, g_result_mtx;
CancellationToken g_cancel_token;

namespace {

int checks = 0;
int failures = 0;

void check(bool cond, const char* msg) {
    ++checks;
    if (!cond) {
        ++failures;
        std::cerr << "FAIL: " << msg << '\n';
    }
}

bool is_valid_utf8(const std::string& s) {
    size_t i = 0U;
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x80U) {
            ++i;
            continue;
        }
        if (c >= 0xC2U && c <= 0xDFU && i + 1U < s.size()) {
            if ((static_cast<unsigned char>(s[i + 1U]) & 0xC0U) != 0x80U) return false;
            i += 2U;
            continue;
        }
        if ((c & 0xF0U) == 0xE0U && i + 2U < s.size()) {
            const unsigned char c2 = static_cast<unsigned char>(s[i + 1U]);
            const unsigned char c3 = static_cast<unsigned char>(s[i + 2U]);
            if ((c2 & 0xC0U) != 0x80U || (c3 & 0xC0U) != 0x80U) return false;
            const uint32_t cp =
                ((static_cast<uint32_t>(c) & 0x0FU) << 12U) |
                ((static_cast<uint32_t>(c2) & 0x3FU) << 6U) |
                (static_cast<uint32_t>(c3) & 0x3FU);
            if (cp < 0x0800U || (cp >= 0xD800U && cp <= 0xDFFFU)) return false;
            i += 3U;
            continue;
        }
        if ((c & 0xF8U) == 0xF0U && i + 3U < s.size()) {
            const unsigned char c2 = static_cast<unsigned char>(s[i + 1U]);
            const unsigned char c3 = static_cast<unsigned char>(s[i + 2U]);
            const unsigned char c4 = static_cast<unsigned char>(s[i + 3U]);
            if ((c2 & 0xC0U) != 0x80U || (c3 & 0xC0U) != 0x80U || (c4 & 0xC0U) != 0x80U) return false;
            const uint32_t cp =
                ((static_cast<uint32_t>(c) & 0x07U) << 18U) |
                ((static_cast<uint32_t>(c2) & 0x3FU) << 12U) |
                ((static_cast<uint32_t>(c3) & 0x3FU) << 6U) |
                (static_cast<uint32_t>(c4) & 0x3FU);
            if (cp < 0x10000U || cp > 0x10FFFFU) return false;
            i += 4U;
            continue;
        }
        return false;
    }
    return true;
}

std::mutex stub_mtx;
std::set<int> open_ports_stub;
std::map<int, std::string> banners_stub;
std::string http_extra_stub;
std::string smb_extra_stub;
std::string tcp_fp_stub;
std::string ping_output_stub;
bool throw_std_on_http = false;
bool throw_unknown_on_smb = false;
bool cancel_before_http_throw = false;

void reset_stubs() {
    g_result = ScanResult{};
    g_cancel_token.cancelled.store(false, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(stub_mtx);
    open_ports_stub.clear();
    banners_stub.clear();
    http_extra_stub.clear();
    smb_extra_stub.clear();
    tcp_fp_stub.clear();
    ping_output_stub = "64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.05 ms\n"
                       "64 bytes from 127.0.0.1: icmp_seq=2 ttl=64 time=0.05 ms\n";
    throw_std_on_http = false;
    throw_unknown_on_smb = false;
    cancel_before_http_throw = false;
}

int probe_lowest_fd() {
    const int fd = ::dup(0);
    if (fd >= 0) ::close(fd);
    return fd;
}

} // namespace

void print_header(const std::string& title) {
    std::cout << title << '\n';
}

void print_section(const std::string& title) {
    std::cout << title << '\n';
}

std::string svc(int port) {
    switch (port) {
        case 22: return "ssh";
        case 80: return "http";
        case 445: return "smb";
        default: return "unknown";
    }
}

std::string safe_exec(const std::vector<std::string>&, int) {
    std::lock_guard<std::mutex> lk(stub_mtx);
    return ping_output_stub;
}

bool tcp_probe(const std::string&, int port, int) {
    std::lock_guard<std::mutex> lk(stub_mtx);
    return open_ports_stub.count(port) != 0U;
}

std::string smart_banner(const std::string&, int port, int, bool) {
    std::lock_guard<std::mutex> lk(stub_mtx);
    const auto it = banners_stub.find(port);
    return it == banners_stub.end() ? std::string{} : it->second;
}

std::string smb_os_probe(const std::string&, int) {
    bool should_throw = false;
    std::string val;
    {
        std::lock_guard<std::mutex> lk(stub_mtx);
        should_throw = throw_unknown_on_smb;
        val = smb_extra_stub;
    }
    if (should_throw) throw 42;
    return val;
}

std::string analyze_http_headers(const std::string&, int, int) {
    bool should_throw = false;
    bool should_cancel = false;
    std::string val;
    {
        std::lock_guard<std::mutex> lk(stub_mtx);
        should_throw = throw_std_on_http;
        should_cancel = cancel_before_http_throw;
        val = http_extra_stub;
    }
    if (should_cancel) {
        g_cancel_token.cancelled.store(true, std::memory_order_relaxed);
    }
    if (should_throw) {
        throw std::runtime_error("synthetic \x1b[31mhttp\x1b]0;pwn\x07\nfailure");
    }
    return val;
}

std::string tcp_syn_fingerprint(const std::string&, int, int) {
    std::lock_guard<std::mutex> lk(stub_mtx);
    return tcp_fp_stub;
}

int main() {
    terminal::configure(terminal::ColorMode::Never);

    char dir_tpl[] = "/tmp/dark-nexus-os-detect-XXXXXX";
    const char* tmp_dir_c = ::mkdtemp(dir_tpl);
    check(tmp_dir_c != nullptr, "create temp dir for os_detect_tests");
    if (!tmp_dir_c) return 1;
    const std::filesystem::path tmp_dir(tmp_dir_c);
    const std::filesystem::path log_path = tmp_dir / "os_detect.jsonl";

    struct Cleanup {
        std::filesystem::path dir;
        ~Cleanup() {
            Logger::get().close();
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    } cleanup{tmp_dir};

    const int fd_before = probe_lowest_fd();
    check(Logger::get().init(log_path.string()), "initialize JSONL logger for os_detect_tests");

    // 1. Worker std::exception and unknown exception are both harvested into g_result.warnings
    //    and JSONL LOG_WARN while preserving partial port/banner results and sanitizing output.
    {
        reset_stubs();
        {
            std::lock_guard<std::mutex> lk(stub_mtx);
            open_ports_stub = {22, 80, 445};
            banners_stub[22] = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3 \xD0\x9C\xD0\xBE\xD1\x81\xD0\xBA\xD0\xB2\xD0\xB0";
            banners_stub[80] = "Apache/2.4.57 (Ubuntu) \x1b[31m\x1b]0;title\x07\r\nforged";
            banners_stub[445] = "Samba-Partial-Banner";
            tcp_fp_stub = "Linux 5.x (TTL=64, Window=64240)\x1b[31m\nINJECTED";
            throw_std_on_http = true;
            throw_unknown_on_smb = true;
        }

        std::ostringstream captured;
        auto* prev = std::cout.rdbuf(captured.rdbuf());
        os_detect("127.0.0.1");
        std::cout.rdbuf(prev);

        const std::string out = captured.str();
        check(out.find('\x1b') == std::string::npos,
              "os_detect stdout contains zero raw ESC sequences");
        check(is_valid_utf8(out),
              "os_detect stdout remains valid UTF-8 after 40-byte banner truncation");
        check(out.find("INJECTED") != std::string::npos &&
                  out.find("Window=64240) INJECTED") != std::string::npos,
              "os_detect tcp_fp newline is collapsed to single line");
        check(out.find("Apache/2.4.57 (Ubuntu)") != std::string::npos,
              "os_detect preserves pre-throw smart_banner on port 80");
        check(out.find("Samba-Partial-Banner") != std::string::npos,
              "os_detect preserves pre-throw smart_banner on port 445");

        bool has_http_warn = false;
        bool has_smb_warn = false;
        {
            std::lock_guard<std::mutex> lk(g_result_mtx);
            check(!g_result.os_guess.empty() && g_result.os_guess != "unknown",
                  "os_detect computes non-unknown OS verdict despite worker exceptions");
            check(g_result.warnings.size() == 2U,
                  "os_detect records exactly 2 warnings for the 2 throwing workers");
            for (const auto& w : g_result.warnings) {
                check(w.find('\x1b') == std::string::npos && w.find('\n') == std::string::npos,
                      "os_detect warning is sanitized single-line");
                if (w.find("port 80 (HTTP) probe failed: synthetic http failure") != std::string::npos) {
                    has_http_warn = true;
                }
                if (w.find("port 445 (SMB) probe failed: unknown exception") != std::string::npos) {
                    has_smb_warn = true;
                }
            }
        }
        check(has_http_warn, "os_detect harvests std::exception with sanitized message into g_result.warnings");
        check(has_smb_warn, "os_detect harvests non-std::exception into g_result.warnings");

        std::ifstream in(log_path);
        std::string log_all((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        check(log_all.find("\"lv\":\"WRN\",\"mod\":\"os_detect\"") != std::string::npos &&
                  log_all.find("port 80 (HTTP) probe failed") != std::string::npos &&
                  log_all.find("port 445 (SMB) probe failed: unknown exception") != std::string::npos,
              "os_detect emits JSONL LOG_WARN records for both worker exceptions");
    }

    // 2. Cooperative cancellation suppresses spurious warnings from throwing workers
    //    while still retaining partial OS verdict from collected open ports.
    {
        reset_stubs();
        {
            std::lock_guard<std::mutex> lk(stub_mtx);
            open_ports_stub = {22, 80};
            banners_stub[22] = "SSH-2.0-OpenSSH_9.0 Ubuntu";
            throw_std_on_http = true;
            cancel_before_http_throw = true;
        }
        std::ostringstream captured;
        auto* prev = std::cout.rdbuf(captured.rdbuf());
        os_detect("127.0.0.1");
        std::cout.rdbuf(prev);

        std::lock_guard<std::mutex> lk(g_result_mtx);
        check(g_result.warnings.empty(),
              "os_detect suppresses worker exception warnings when scan is cancelled");
    }

    // 3. Sanitizes hostile extra field (HTTP headers) and repeated runs leak zero FDs.
    {
        for (int iter = 0; iter < 5; ++iter) {
            reset_stubs();
            {
                std::lock_guard<std::mutex> lk(stub_mtx);
                open_ports_stub = {22, 80};
                banners_stub[22] = "SSH-2.0-OpenSSH_9.3";
                http_extra_stub = "Server=Nginx\x1b[?25l\r\nFakeHeader=1";
            }
            std::ostringstream captured;
            auto* prev = std::cout.rdbuf(captured.rdbuf());
            os_detect("127.0.0.1");
            std::cout.rdbuf(prev);
            const std::string out = captured.str();
            check(out.find('\x1b') == std::string::npos &&
                      out.find("Server=Nginx FakeHeader=1") != std::string::npos,
                  "os_detect sanitizes extra probe metadata to single line");
        }
    }

    Logger::get().close();
    const int fd_after = probe_lowest_fd();
    check(fd_after == fd_before, "os_detect_tests leaks zero file descriptors");

    std::cout << checks << " os_detect checks, " << failures << " failures\n";
    return failures == 0 ? 0 : 1;
}

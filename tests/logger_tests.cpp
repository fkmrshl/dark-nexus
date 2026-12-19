#include "dark_nexus.hpp"
#include "bidi_cases.hpp"
#include "logger.hpp"
#include "output.hpp"
#include "security.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

using nlohmann::json;

// Stub required by src/ui.cpp (dig_short/dig_full are never invoked here).
std::string safe_exec(const std::vector<std::string>&, int) {
    return {};
}

namespace {

struct TempDir {
    std::filesystem::path path;
    TempDir() {
        char tmpl[] = "/tmp/dark-nexus-logger-XXXXXX";
        const char* created = ::mkdtemp(tmpl);
        if (!created) throw std::runtime_error("mkdtemp failed");
        path = created;
    }
    ~TempDir() {
        Logger::get().close();
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

std::string read_file_bytes(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::vector<std::string> split_lf_lines(const std::string& content) {
    std::vector<std::string> lines;
    size_t pos = 0U;
    while (pos < content.size()) {
        const size_t nl = content.find('\n', pos);
        if (nl == std::string::npos) {
            lines.push_back(content.substr(pos));
            break;
        }
        lines.push_back(content.substr(pos, nl - pos));
        pos = nl + 1U;
    }
    return lines;
}

bool valid_iso_ts(const std::string& ts) {
    if (ts.size() != 19U) return false;
    return ts[4] == '-' && ts[7] == '-' && ts[10] == 'T' && ts[13] == ':' && ts[16] == ':';
}

bool valid_now_ts(const std::string& ts) {
    if (ts.size() != 19U) return false;
    return ts[4] == '-' && ts[7] == '-' && ts[10] == ' ' && ts[13] == ':' && ts[16] == ':';
}

} // namespace

int main() {
    int checks = 0;
    int failures = 0;
    auto check = [&](bool cond, std::string_view name) {
        ++checks;
        if (!cond) {
            ++failures;
            std::cerr << "FAIL: " << name << '\n';
        }
    };

    TempDir tmp;

    {
        const auto path = tmp.path / "bidi.jsonl";
        const std::string ordinary = u8"café € 🚀 العربية עברית \u200c\u200d";
        check(Logger::get().init(path.string(), LogLevel::INFO), "C11 open bidi fixture");
        for (const auto& test : bidi_cases) {
            const std::string mod = std::string("A") + test.utf8 + "B";
            check(Logger::get().log(LogLevel::INFO, mod, mod + ordinary), "C11 write bidi record");
        }
        Logger::get().close();
        const std::string raw = read_file_bytes(path);
        const auto lines = split_lf_lines(raw);
        check(lines.size() == bidi_cases.size() && !raw.empty() && raw.back() == '\n',
              "C11 one physical line per JSONL record");
        if (lines.size() == bidi_cases.size()) {
            for (size_t i = 0U; i < bidi_cases.size(); ++i) {
                const auto& test = bidi_cases[i];
                const std::string label = std::string("C11 U+") + test.hex;
                const std::string escaped = std::string("A\\u") + test.hex + "B";
                const std::string mod = std::string("A") + test.utf8 + "B";
                const auto record = json::parse(lines[i], nullptr, false);
                check(lines[i].find("\"mod\":\"" + escaped + "\"") != std::string::npos &&
                          lines[i].find("\"msg\":\"" + escaped + ordinary + "\"") != std::string::npos &&
                          raw.find(test.utf8) == std::string::npos, label + " escaped in raw JSONL");
                check(record.is_object() && record.at("mod") == mod && record.at("msg") == mod + ordinary,
                      label + " original fields after JSON parse");
            }
        }
    }

    // 1. Control characters (0x00..0x1f, 0x7f), quotes, backslashes, Unicode line separators,
    //    valid UTF-8, and invalid UTF-8 bytes in BOTH mod and msg must produce valid single-line JSONL.
    {
        const auto log_path = tmp.path / "controls.jsonl";
        check(Logger::get().init(log_path.string(), LogLevel::DEBUG),
              "Logger::init opens a new regular file");

        std::string all_controls;
        for (unsigned int b = 0x00U; b <= 0x1FU; ++b) {
            all_controls.push_back(static_cast<char>(static_cast<unsigned char>(b)));
        }
        all_controls.push_back('"');
        all_controls.push_back('\\');
        all_controls.push_back(static_cast<char>(0x7F));
        all_controls += "\x1b[31mANSI\x1b[0m";

        const std::string utf8_valid =
            std::string("Привет café \xF0\x9F\x9A\x80"); // Cyrillic + Latin + 4-byte emoji
        const std::string unicode_seps =
            std::string("A\xC2\x85" "B\xE2\x80\xA8" "C\xE2\x80\xA9" "D"); // U+0085, U+2028, U+2029
        const std::string bad_utf8 =
            std::string("bad:") + '\x80' + '\xC0' + '\xAF' + '\xE0' + '\x80' + '\x80' +
            '\xED' + '\xA0' + '\x80' + '\xFF';
        const std::string special_mod = std::string("mod\"\t\n\r") + '\0' + "x";

        Logger::get().log(LogLevel::INFO, special_mod, all_controls);
        Logger::get().log(LogLevel::WARN, "utf8", utf8_valid);
        Logger::get().log(LogLevel::ERROR, "seps", unicode_seps);
        Logger::get().log(LogLevel::DEBUG, "bad_utf8", bad_utf8);
        Logger::get().close();

        const std::string raw = read_file_bytes(log_path);
        check(!raw.empty() && raw.back() == '\n',
              "JSONL file is non-empty and ends with LF");
        check(raw.find('\0') == std::string::npos && raw.find('\r') == std::string::npos,
              "raw JSONL file contains no literal NUL or CR bytes");
        check(raw.find("\xC2\x85") == std::string::npos &&
                  raw.find("\xE2\x80\xA8") == std::string::npos &&
                  raw.find("\xE2\x80\xA9") == std::string::npos,
              "raw JSONL escapes U+0085, U+2028, and U+2029 line separators");

        const auto lines = split_lf_lines(raw);
        check(lines.size() == 4U, "exactly 4 single-line JSONL entries written");
        if (lines.size() == 4U) {
            bool all_parsed = true;
            std::vector<json> docs;
            for (const auto& line : lines) {
                try {
                    docs.push_back(json::parse(line));
                } catch (...) {
                    all_parsed = false;
                }
            }
            check(all_parsed && docs.size() == 4U,
                  "all 4 JSONL lines with control/invalid-UTF8 bytes parse cleanly");
            if (docs.size() == 4U) {
                check(valid_iso_ts(docs[0].at("t").get<std::string>()) &&
                          docs[0].at("lv") == "INF" &&
                          docs[0].at("mod").get<std::string>() == special_mod &&
                          docs[0].at("msg").get<std::string>() == all_controls,
                      "control bytes (0x00..0x1f, 0x7f, quotes, slashes) round-trip losslessly in mod and msg");
                check(docs[1].at("lv") == "WRN" &&
                          docs[1].at("msg").get<std::string>() == utf8_valid,
                      "valid multi-byte UTF-8 (2/3/4-byte) is preserved intact");
                check(docs[2].at("lv") == "ERR" &&
                          docs[2].at("msg").get<std::string>() == unicode_seps,
                      "Unicode line separators U+0085/U+2028/U+2029 round-trip cleanly");
                check(docs[3].at("lv") == "DBG" &&
                          !docs[3].at("msg").get<std::string>().empty(),
                      "invalid UTF-8 bytes are escaped into valid parseable JSON");
                check(docs[3].at("msg") ==
                          u8"bad:\u0080\u00c0\u00af\u00e0\u0080\u0080\u00ed\u00a0\u0080\u00ff",
                      "C11 malformed JSONL bytes retain the existing per-byte escape policy");
            }
        }
    }

    // 2. Long messages (>= 2048 bytes and heavy escaping) must never be silently dropped or truncated.
    {
        const auto log_path = tmp.path / "long_messages.jsonl";
        check(Logger::get().init(log_path.string(), LogLevel::INFO),
              "Logger::init opens long_messages.jsonl");

        const std::vector<std::string> payloads = {
            std::string(2000U, 'a'),
            std::string(2047U, 'b'),
            std::string(2048U, 'c'),
            std::string(2049U, 'd'),
            std::string(8192U, 'e'),
            std::string(65536U, 'f'),
            std::string(10000U, '"'),
        };
        for (const auto& payload : payloads) {
            Logger::get().log(LogLevel::INFO, "long_test", payload);
        }
        Logger::get().close();

        const auto lines = split_lf_lines(read_file_bytes(log_path));
        check(lines.size() == payloads.size(),
              "zero long log messages (> 2048 bytes) are silently dropped");
        bool all_exact = (lines.size() == payloads.size());
        for (size_t i = 0U; i < std::min(lines.size(), payloads.size()); ++i) {
            try {
                const auto parsed = json::parse(lines[i]);
                if (parsed.at("msg").get<std::string>() != payloads[i]) {
                    all_exact = false;
                }
            } catch (...) {
                all_exact = false;
            }
        }
        check(all_exact,
              "every long message (2000..65536 bytes + 10000 quotes) round-trips without truncation");
    }

    // 3. write_all_with: zero-byte write never spins infinitely; handles partial writes, EINTR, EAGAIN, ENOSPC.
    {
        const std::string data(4096U, 'Z');

        int zero_calls = 0;
        int zero_err = 0;
        size_t zero_written = 99U;
        const bool zero_ok = Logger::write_all_with(
            data.data(), data.size(),
            [&](const char*, size_t) -> ssize_t {
                ++zero_calls;
                return 0;
            },
            -1, &zero_err, &zero_written);
        check(!zero_ok && zero_calls == 1 && zero_err == EIO && zero_written == 0U,
              "write() returning 0 aborts immediately in 1 call and reports EIO with 0 bytes written");

        int partial_then_zero_calls = 0;
        int ptz_err = 0;
        size_t ptz_written = 0U;
        const bool ptz_ok = Logger::write_all_with(
            data.data(), data.size(),
            [&](const char*, size_t n) -> ssize_t {
                ++partial_then_zero_calls;
                return partial_then_zero_calls == 1 ? static_cast<ssize_t>(std::min<size_t>(16U, n)) : 0;
            },
            -1, &ptz_err, &ptz_written);
        check(!ptz_ok && partial_then_zero_calls == 2 && ptz_err == EIO && ptz_written == 16U,
              "partial write followed by write()==0 aborts cleanly in 2 calls and reports 16 bytes written");

        std::string reconstructed;
        int partial_calls = 0;
        int partial_err = ENOSPC;
        size_t partial_written = 0U;
        const bool partial_ok = Logger::write_all_with(
            data.data(), data.size(),
            [&](const char* p, size_t n) -> ssize_t {
                ++partial_calls;
                const size_t step = std::min<size_t>(1U, n);
                reconstructed.append(p, step);
                return static_cast<ssize_t>(step);
            },
            -1, &partial_err, &partial_written);
        check(partial_ok && partial_calls == 4096 && reconstructed == data &&
                  partial_err == 0 && partial_written == data.size(),
              "1-byte partial writes deliver full 4096-byte payload and exact written_out");

        std::string eintr_out;
        int eintr_count = 0;
        int eintr_err = ENOSPC;
        size_t eintr_written = 0U;
        const bool eintr_ok = Logger::write_all_with(
            data.data(), data.size(),
            [&](const char* p, size_t n) -> ssize_t {
                if (eintr_count < 5) {
                    ++eintr_count;
                    errno = EINTR;
                    return -1;
                }
                const size_t chunk = std::min<size_t>(512U, n);
                eintr_out.append(p, chunk);
                return static_cast<ssize_t>(chunk);
            },
            -1, &eintr_err, &eintr_written);
        check(eintr_ok && eintr_count == 5 && eintr_out == data &&
                  eintr_err == 0 && eintr_written == data.size(),
              "EINTR retries succeed, clear err_out, and preserve full payload");

        int eagain_calls = 0;
        int eagain_err = 0;
        size_t eagain_written = 99U;
        const bool eagain_ok = Logger::write_all_with(
            data.data(), data.size(),
            [&](const char*, size_t) -> ssize_t {
                ++eagain_calls;
                errno = EAGAIN;
                return -1;
            },
            -1, &eagain_err, &eagain_written);
        check(!eagain_ok && eagain_calls == 5 && eagain_err == EAGAIN && eagain_written == 0U,
              "persistent EAGAIN exits after bounded retries and reports EAGAIN with 0 bytes written");

        int enospc_calls = 0;
        int enospc_err = 0;
        size_t enospc_written = 99U;
        const bool enospc_ok = Logger::write_all_with(
            data.data(), data.size(),
            [&](const char*, size_t) -> ssize_t {
                ++enospc_calls;
                errno = ENOSPC;
                return -1;
            },
            -1, &enospc_err, &enospc_written);
        check(!enospc_ok && enospc_calls == 1 && enospc_err == ENOSPC && enospc_written == 0U,
              "ENOSPC aborts immediately in 1 call and reports ENOSPC with 0 bytes written");

        for (int fail_err : {ENOSPC, EFBIG, EAGAIN}) {
            int calls = 0;
            int out_err = 0;
            size_t out_written = 0U;
            const bool ok = Logger::write_all_with(
                data.data(), data.size(),
                [&](const char*, size_t n) -> ssize_t {
                    ++calls;
                    if (calls == 1) return static_cast<ssize_t>(std::min<size_t>(16U, n));
                    errno = fail_err;
                    return -1;
                },
                -1, &out_err, &out_written);
            const int expected_calls = (fail_err == EAGAIN) ? 6 : 2;
            check(!ok && calls == expected_calls && out_err == fail_err && out_written == 16U,
                  "partial write followed by ENOSPC/EFBIG/EAGAIN reports exact 16 written bytes");
        }
    }

    // 4. Logger::init security checks (FIFO non-blocking rejection, hardlink, directory, NUL path,
    //    0600 permissions, min_ filtering, and zero FD leaks across repeated init/close).
    {
        Logger::get().close();
        int base_fd = ::dup(0);
        check(base_fd >= 0, "dup(0) baseline FD probe");
        if (base_fd >= 0) (void)::close(base_fd);

        check(!Logger::get().init("", LogLevel::INFO), "Logger::init rejects empty path");
        const std::string nul_path = (tmp.path / "bad").string() + std::string("\0tail", 5U);
        check(!Logger::get().init(nul_path, LogLevel::INFO), "Logger::init rejects embedded NUL path");
        check(!Logger::get().init(tmp.path.string(), LogLevel::INFO), "Logger::init rejects directory");

        const auto reg_path = tmp.path / "hard_target.log";
        const auto link_path = tmp.path / "hard_alias.log";
        {
            std::ofstream out(reg_path);
            out << "seed\n";
        }
        check(::link(reg_path.c_str(), link_path.c_str()) == 0, "create hardlink fixture");
        check(!Logger::get().init(link_path.string(), LogLevel::INFO) && !Logger::get().is_open(),
              "Logger::init rejects hardlinked file (st_nlink > 1)");

        const auto fifo_path = tmp.path / "readerless.fifo";
        check(::mkfifo(fifo_path.c_str(), 0600) == 0, "create readerless FIFO fixture");
        const auto fifo_t0 = std::chrono::steady_clock::now();
        const bool fifo_ok = Logger::get().init(fifo_path.string(), LogLevel::INFO);
        const auto fifo_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - fifo_t0)
                                 .count();
        check(!fifo_ok && !Logger::get().is_open() && fifo_ms < 500,
              "Logger::init rejects readerless FIFO promptly without blocking open()");

        const auto filter_path = tmp.path / "filtered.jsonl";
        check(Logger::get().init(filter_path.string(), LogLevel::WARN) && Logger::get().is_open(),
              "Logger::init opens regular file with LogLevel::WARN");
        struct stat st{};
        check(::stat(filter_path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600,
              "Logger creates regular log file with 0600 permissions");

        Logger::get().log(LogLevel::DEBUG, "f", "drop-debug");
        Logger::get().log(LogLevel::INFO, "f", "drop-info");
        Logger::get().log(LogLevel::WARN, "f", "keep-warn");
        Logger::get().log(LogLevel::ERROR, "f", "keep-error");
        for (int r = 0; r < 10; ++r) {
            check(Logger::get().init(filter_path.string(), LogLevel::WARN),
                  "repeated Logger::init reopens cleanly");
        }
        Logger::get().close();
        check(!Logger::get().is_open(), "Logger::close marks logger closed");

        const auto flines = split_lf_lines(read_file_bytes(filter_path));
        check(flines.size() == 2U &&
                  json::parse(flines[0]).at("lv") == "WRN" &&
                  json::parse(flines[1]).at("lv") == "ERR",
              "Logger respects min_ level filter (WARN suppresses DEBUG/INFO)");

        int after_fd = ::dup(0);
        if (after_fd >= 0) (void)::close(after_fd);
        check(base_fd >= 0 && after_fd == base_fd,
              "repeated Logger::init/close leaks 0 file descriptors");
    }

    // 5. 16-thread TSan/ASan+UBSan concurrency stress: Logger::log + init/close + now_str +
    //    locked OutputWriter::write_json + regex-free InputGuard::is_valid_host / is_safe_path.
    {
        const auto log_a = tmp.path / "stress_a.jsonl";
        const auto log_b = tmp.path / "stress_b.jsonl";
        const auto snap_path = tmp.path / "stress_export.json";
        check(Logger::get().init(log_a.string(), LogLevel::INFO),
              "initialize stress_a.jsonl for concurrency test");

        std::atomic<bool> stop{false};
        std::atomic<int> bad_ts{0};
        std::atomic<int> bad_guard{0};
        std::vector<std::thread> workers;
        workers.reserve(16U);

        for (int tid = 0; tid < 16; ++tid) {
            workers.emplace_back([&, tid]() {
                const std::string long_chunk(3000U, static_cast<char>('A' + (tid % 26)));
                const std::string mod = "worker-" + std::to_string(tid) + bidi_cases[0].utf8;
                for (int iter = 0; iter < 40; ++iter) {
                    const std::string ts = now_str();
                    if (!valid_now_ts(ts)) bad_ts.fetch_add(1, std::memory_order_relaxed);

                    if (!InputGuard::is_valid_host("sub-" + std::to_string(tid) + ".example.test") ||
                        !InputGuard::is_valid_host("::ffff:127.0.0.1") ||
                        InputGuard::is_valid_host("bad..example.test") ||
                        !InputGuard::is_safe_path("reports/run_" + std::to_string(tid) + ".json") ||
                        InputGuard::is_safe_path("../escape.json")) {
                        bad_guard.fetch_add(1, std::memory_order_relaxed);
                    }

                    if (iter % 10 == 0) {
                        Logger::get().log(LogLevel::WARN, mod,
                                          "long:" + long_chunk + "\t\n\x1b[0m" + bidi_cases[1].utf8);
                    } else {
                        Logger::get().log(LogLevel::INFO, mod, std::string("iter=") +
                                          std::to_string(iter) + '\0' + "\"ok\"" + bidi_cases[1].utf8);
                    }
                }
            });
        }

        std::thread lifecycle([&]() {
            for (int k = 0; k < 6; ++k) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                (void)Logger::get().init((k % 2 == 0) ? log_b.string() : log_a.string(),
                                         (k % 3 == 0) ? LogLevel::WARN : LogLevel::INFO);
                ScanResult snapshot;
                {
                    std::lock_guard<std::mutex> lk(g_result_mtx);
                    g_result.target = "stress-" + std::to_string(k) + ".example.test";
                    snapshot = g_result;
                }
                (void)OutputWriter::write_json(snapshot, snap_path.string());
            }
            stop.store(true, std::memory_order_relaxed);
        });

        for (auto& t : workers) t.join();
        lifecycle.join();
        Logger::get().close();

        check(bad_ts.load() == 0, "now_str() is thread-safe (localtime_r) under 16-thread stress");
        check(bad_guard.load() == 0,
              "regex-free InputGuard::is_valid_host/is_safe_path are thread-safe under 16-thread stress");

        size_t total_lines = 0U;
        bool all_valid = true;
        bool all_bidi_escaped = true;
        for (const auto& p : {log_a, log_b}) {
            if (!std::filesystem::exists(p)) continue;
            for (const auto& line : split_lf_lines(read_file_bytes(p))) {
                ++total_lines;
                try {
                    const auto j = json::parse(line);
                    if (!valid_iso_ts(j.at("t").get<std::string>())) all_valid = false;
                    all_bidi_escaped = all_bidi_escaped &&
                        line.find(bidi_cases[0].utf8) == std::string::npos &&
                        line.find(bidi_cases[1].utf8) == std::string::npos &&
                        j.at("mod").get<std::string>().find(bidi_cases[0].utf8) != std::string::npos &&
                        j.at("msg").get<std::string>().find(bidi_cases[1].utf8) != std::string::npos;
                } catch (...) {
                    all_valid = false;
                }
            }
        }
        check(total_lines > 0U && all_valid,
              "every concurrent JSONL record across init/close rotations is complete and valid JSON");
        check(total_lines > 0U && all_bidi_escaped, "C11 concurrent JSONL escapes bidi controls losslessly");
    }

    // 6. Regex-free InputGuard::is_valid_host & InputGuard::is_safe_path equivalence edge cases.
    {
        const std::string lbl63(63U, 'a');
        const std::string lbl64(64U, 'a');
        const std::string fqdn253 = lbl63 + "." + lbl63 + "." + lbl63 + "." + std::string(61U, 'b');
        const std::string fqdn254 = fqdn253 + "c";

        check(InputGuard::is_valid_host("localhost") &&
                  InputGuard::is_valid_host("a") &&
                  InputGuard::is_valid_host("a-b.c-0.example.test") &&
                  InputGuard::is_valid_host(lbl63) &&
                  InputGuard::is_valid_host(fqdn253) &&
                  InputGuard::is_valid_host("127.0.0.1") &&
                  InputGuard::is_valid_host("::1") &&
                  InputGuard::is_valid_host("::ffff:127.0.0.1"),
              "InputGuard::is_valid_host accepts valid hostnames, 63-char labels, 253-char FQDNs, IPv4, IPv6");
        check(!InputGuard::is_valid_host("") &&
                  !InputGuard::is_valid_host("-") &&
                  !InputGuard::is_valid_host("-lead.test") &&
                  !InputGuard::is_valid_host("trail-.test") &&
                  !InputGuard::is_valid_host(".dot.test") &&
                  !InputGuard::is_valid_host("dot.test.") &&
                  !InputGuard::is_valid_host("a..b.test") &&
                  !InputGuard::is_valid_host(lbl64) &&
                  !InputGuard::is_valid_host(fqdn254) &&
                  !InputGuard::is_valid_host(std::string("a\0b.test", 8U)) &&
                  !InputGuard::is_valid_host(":::") &&
                  !InputGuard::is_valid_host("1::2::3"),
              "InputGuard::is_valid_host rejects malformed labels, overlong names, NUL bytes, and invalid IPv6");
        check(InputGuard::is_safe_path("dir/file_1-2.json") &&
                  !InputGuard::is_safe_path("") &&
                  !InputGuard::is_safe_path("../etc/passwd") &&
                  !InputGuard::is_safe_path("bad;cmd") &&
                  !InputGuard::is_safe_path(std::string("a\0b", 3U)),
              "InputGuard::is_safe_path validates safe paths without std::regex");
    }

    // 7. Item 22: Logger::log() detects write_all_fd() failure (real RLIMIT_FSIZE -> EFBIG),
    //    emits exactly one stderr diagnostic line without flooding, tracks counts/summary,
    //    recovers after limit restoration, resets on init(), and stays race-free under 8 threads.
    {
        struct StderrCapture {
            int saved_fd = -1;
            int pipe_fds[2] = {-1, -1};
            bool active = false;

            StderrCapture() {
                if (::pipe(pipe_fds) != 0) return;
                (void)::fcntl(pipe_fds[0], F_SETFL, O_NONBLOCK);
                saved_fd = ::dup(STDERR_FILENO);
                if (saved_fd < 0) {
                    (void)::close(pipe_fds[0]);
                    (void)::close(pipe_fds[1]);
                    pipe_fds[0] = pipe_fds[1] = -1;
                    return;
                }
                if (::dup2(pipe_fds[1], STDERR_FILENO) < 0) {
                    (void)::close(saved_fd);
                    (void)::close(pipe_fds[0]);
                    (void)::close(pipe_fds[1]);
                    saved_fd = pipe_fds[0] = pipe_fds[1] = -1;
                    return;
                }
                active = true;
            }

            std::string finish() {
                if (!active) return {};
                active = false;
                (void)::dup2(saved_fd, STDERR_FILENO);
                (void)::close(saved_fd);
                saved_fd = -1;
                (void)::close(pipe_fds[1]);
                pipe_fds[1] = -1;
                std::string captured;
                char buf[512];
                for (;;) {
                    const ssize_t n = ::read(pipe_fds[0], buf, sizeof(buf));
                    if (n > 0) captured.append(buf, static_cast<size_t>(n));
                    else break;
                }
                (void)::close(pipe_fds[0]);
                pipe_fds[0] = -1;
                return captured;
            }

            ~StderrCapture() {
                if (active) (void)finish();
                if (saved_fd >= 0) (void)::close(saved_fd);
                if (pipe_fds[0] >= 0) (void)::close(pipe_fds[0]);
                if (pipe_fds[1] >= 0) (void)::close(pipe_fds[1]);
            }
        };

        {
            std::string marks;
            for (const auto& test : bidi_cases) marks += test.utf8;
            const auto take_diagnostic = [&](const std::filesystem::path& path) {
                std::ofstream(path) << '{';
                StderrCapture capture;
                const bool rejected = !Logger::get().init(path.string(), LogLevel::INFO);
                const bool unavailable = !Logger::get().log(LogLevel::INFO, "fixture", "message");
                const std::string stderr_text = capture.finish();
                check(rejected && unavailable && !stderr_text.empty(), "C11 capture log-tail diagnostic");
                return stderr_text;
            };
            const auto path = tmp.path / (u8"العربية עברית" + marks + "\r\xC2\x85\xE2\x80\xA8\xFF" "end");
            const std::string diag = take_diagnostic(path);
            const auto expected = tmp.path / (u8"العربية עברית???\ufffdend");
            check(split_lf_lines(diag).size() == 1U &&
                      diag.find("(" + expected.string() + "): ") != std::string::npos,
                  "C11 stderr displays safe single-line UTF-8 with the remaining filename intact");

            const auto nested = tmp.path / std::string(220U, 'a') / std::string(220U, 'b');
            std::filesystem::create_directories(nested);
            const std::string prefix = nested.string() + '/';
            const std::string clipped = prefix + std::string(511U - prefix.size(), 'c');
            const std::string near_limit = take_diagnostic(clipped + marks + u8"é-end");
            check(near_limit.find("(" + clipped + "): ") != std::string::npos,
                  "C11 stderr byte limit does not split a scalar");
            const std::string fits = take_diagnostic(clipped + marks + "Z-end");
            check(fits.find("(" + clipped + "Z): ") != std::string::npos,
                  "C11 stderr byte limit applies after bidi filtering");
        }

        struct ScopedFsizeLimit {
            struct rlimit original{};
            struct sigaction prev_sig{};
            bool rlimit_changed = false;
            bool sig_changed = false;

            explicit ScopedFsizeLimit(rlim_t soft_bytes) {
                struct sigaction ignore_action{};
                ignore_action.sa_handler = SIG_IGN;
                sigemptyset(&ignore_action.sa_mask);
                if (::sigaction(SIGXFSZ, &ignore_action, &prev_sig) == 0) {
                    sig_changed = true;
                }
                if (::getrlimit(RLIMIT_FSIZE, &original) == 0) {
                    struct rlimit limited = original;
                    if (original.rlim_cur == RLIM_INFINITY || original.rlim_cur > soft_bytes) {
                        limited.rlim_cur = soft_bytes;
                        if (::setrlimit(RLIMIT_FSIZE, &limited) == 0) {
                            rlimit_changed = true;
                        }
                    }
                }
            }

            void restore() {
                if (rlimit_changed) {
                    (void)::setrlimit(RLIMIT_FSIZE, &original);
                    rlimit_changed = false;
                }
                if (sig_changed) {
                    (void)::sigaction(SIGXFSZ, &prev_sig, nullptr);
                    sig_changed = false;
                }
            }

            ~ScopedFsizeLimit() { restore(); }
        };

        auto parse_expected_prefix = [](const std::string& raw,
                                        const std::vector<std::string>& expected_msgs,
                                        bool require_exact_line_count) {
            const auto lines = split_lf_lines(raw);
            if (require_exact_line_count && lines.size() != expected_msgs.size()) return false;
            if (lines.size() < expected_msgs.size()) return false;
            for (size_t i = 0U; i < expected_msgs.size(); ++i) {
                try {
                    const auto doc = json::parse(lines[i]);
                    if (!valid_iso_ts(doc.at("t").get<std::string>())) return false;
                    if (doc.at("msg").get<std::string>() != expected_msgs[i]) return false;
                } catch (...) {
                    return false;
                }
            }
            return true;
        };

        // 7A. C2 Partial-write EFBIG: fails closed, disables damaged stream with explicit diagnostic,
        //     never appends subsequent records onto a broken JSONL line, preserves prior confirmed JSON,
        //     and leaks 0 file descriptors.
        {
            Logger::get().close();
            const int base_fd = ::dup(0);
            if (base_fd >= 0) (void)::close(base_fd);

            const auto partial_log = tmp.path / "fsize_partial.jsonl";
            check(Logger::get().init(partial_log.string(), LogLevel::INFO) &&
                      Logger::get().write_error_count() == 0U &&
                      Logger::get().last_write_error() == 0 &&
                      !Logger::get().error_reported() &&
                      !Logger::get().stream_disabled() &&
                      !Logger::get().partial_write_faulted() &&
                      Logger::get().partial_write_bytes() == 0U &&
                      Logger::get().write_error_summary().empty(),
                  "C2/Item 22: Logger::init starts with clean write-error and fault diagnostics");

            check(Logger::get().log(LogLevel::INFO, "fsize", "pre-1") &&
                      Logger::get().log(LogLevel::INFO, "fsize", "pre-2"),
                  "C2: pre-limit JSONL records succeed");
            const size_t pre_size = static_cast<size_t>(std::filesystem::file_size(partial_log));

            {
                StderrCapture cap;
                ScopedFsizeLimit fsize_guard(static_cast<rlim_t>(pre_size + 16U));
                check(cap.active && fsize_guard.rlimit_changed,
                      "C2: stderr capture and partial RLIMIT_FSIZE fixture initialized");

                const bool first_ok = Logger::get().log(LogLevel::INFO, "fsize", std::string(128U, 'X'));
                const size_t first_count = Logger::get().write_error_count();
                const int first_errno = Logger::get().last_write_error();
                const bool first_reported = Logger::get().error_reported();
                const bool first_disabled = Logger::get().stream_disabled();
                const bool first_partial = Logger::get().partial_write_faulted();
                const size_t first_partial_bytes = Logger::get().partial_write_bytes();
                const bool first_open = Logger::get().is_open();
                const std::string first_summary = Logger::get().write_error_summary();

                bool all_followup_failed = true;
                for (int i = 0; i < 5; ++i) {
                    if (Logger::get().log(LogLevel::WARN, "fsize", std::string(128U, 'Y'))) {
                        all_followup_failed = false;
                    }
                }
                const bool filtered_debug_ok = Logger::get().log(LogLevel::DEBUG, "fsize", "below-min");
                const size_t total_count = Logger::get().write_error_count();
                const std::string total_summary = Logger::get().write_error_summary();
                fsize_guard.restore();
                const std::string stderr_text = cap.finish();

                const auto diag_lines = split_lf_lines(stderr_text);
                check(!first_ok && first_count == 1U && first_errno == EFBIG && first_reported &&
                          first_disabled && first_partial && first_partial_bytes == 16U && !first_open &&
                          first_summary.find(partial_log.string()) != std::string::npos &&
                          first_summary.find("errno=" + std::to_string(EFBIG)) != std::string::npos &&
                          first_summary.find("failed_writes=1") != std::string::npos &&
                          first_summary.find("partial_write=16B") != std::string::npos &&
                          first_summary.find("logging_disabled=true") != std::string::npos,
                      "C2: partial-write EFBIG fails closed, closes fd, and captures explicit diagnostics");
                check(all_followup_failed && filtered_debug_ok && total_count == 6U &&
                          total_summary.find("failed_writes=6") != std::string::npos &&
                          diag_lines.size() == 1U &&
                          diag_lines[0].find("log file write failed") != std::string::npos &&
                          diag_lines[0].find("errno=" + std::to_string(EFBIG)) != std::string::npos &&
                          diag_lines[0].find("partial write of 16 bytes") != std::string::npos &&
                          diag_lines[0].find("logging disabled") != std::string::npos,
                      "C2: follow-up failures stay fail-closed with 1 explicit stderr warning");
            }

            // Even after restoring RLIMIT_FSIZE, a partial-write faulted stream must NOT append onto the broken line.
            const bool after_restore_ok =
                Logger::get().log(LogLevel::INFO, "fsize", "must-not-corrupt-after-partial");
            check(!after_restore_ok && Logger::get().write_error_count() == 7U &&
                      Logger::get().last_write_error() == EFBIG &&
                      Logger::get().stream_disabled() && !Logger::get().is_open(),
                  "C2: post-restore log() returns false instead of appending onto partial JSONL line");
            Logger::get().close();
            check(!Logger::get().stream_disabled() &&
                      Logger::get().write_error_count() == 7U &&
                      Logger::get().partial_write_faulted() &&
                      !Logger::get().write_error_summary().empty(),
                  "C2: Logger write-error & partial-write diagnostics remain readable after close()");

            const std::string raw = read_file_bytes(partial_log);
            check(raw.size() == pre_size + 16U &&
                      raw.find("must-not-corrupt-after-partial") == std::string::npos &&
                      parse_expected_prefix(raw, {"pre-1", "pre-2"}, false),
                  "C2: partial-write file has 0 post-fault bytes and all confirmed pre-limit lines are valid JSON");

            const int after_fd = ::dup(0);
            if (after_fd >= 0) (void)::close(after_fd);
            check(base_fd >= 0 && after_fd == base_fd,
                  "C2: partial-write fail-closed path leaks 0 file descriptors");
        }

        // 7B. C2 Zero-byte EFBIG: record boundary remains intact, so transient failure recovers cleanly
        //     and 100% of lines in the JSONL file parse as valid JSON.
        {
            const auto zero_log = tmp.path / "fsize_zero_byte.jsonl";
            check(Logger::get().init(zero_log.string(), LogLevel::INFO),
                  "C2: init zero-byte EFBIG recovery log");
            check(Logger::get().log(LogLevel::INFO, "fsize", "zero-pre-1") &&
                      Logger::get().log(LogLevel::INFO, "fsize", "zero-pre-2"),
                  "C2: pre-limit records written before zero-byte EFBIG");
            const size_t pre_size = static_cast<size_t>(std::filesystem::file_size(zero_log));

            {
                StderrCapture cap;
                ScopedFsizeLimit fsize_guard(static_cast<rlim_t>(pre_size));
                check(cap.active && fsize_guard.rlimit_changed,
                      "C2: zero-byte RLIMIT_FSIZE fixture initialized");
                bool all_failed = true;
                for (int i = 0; i < 6; ++i) {
                    if (Logger::get().log(LogLevel::WARN, "fsize", std::string(128U, 'Z'))) {
                        all_failed = false;
                    }
                }
                fsize_guard.restore();
                const auto diag_lines = split_lf_lines(cap.finish());
                check(all_failed && Logger::get().write_error_count() == 6U &&
                          Logger::get().last_write_error() == EFBIG &&
                          Logger::get().is_open() &&
                          !Logger::get().stream_disabled() &&
                          !Logger::get().partial_write_faulted() &&
                          diag_lines.size() == 1U,
                      "C2: zero-byte EFBIG keeps stream open with intact boundary and 1 stderr warning");
            }

            const bool recovered_ok =
                Logger::get().log(LogLevel::INFO, "fsize", "recovered-after-zero-byte-limit");
            check(recovered_ok && Logger::get().write_error_count() == 6U &&
                      Logger::get().last_write_error() == EFBIG,
                  "C2: Logger recovers cleanly after zero-byte EFBIG while preserving error count");
            Logger::get().close();

            const std::string raw = read_file_bytes(zero_log);
            check(parse_expected_prefix(
                      raw, {"zero-pre-1", "zero-pre-2", "recovered-after-zero-byte-limit"}, true),
                  "C2: every single line (3/3) after zero-byte EFBIG recovery parses as valid JSON");
        }

        // 7C. C2 Escalation from zero-byte failure to partial-write failure emits explicit disable diagnostic.
        {
            const auto esc_log = tmp.path / "fsize_escalate.jsonl";
            check(Logger::get().init(esc_log.string(), LogLevel::INFO) &&
                      Logger::get().log(LogLevel::INFO, "esc", "esc-pre"),
                  "C2: init escalation log with 1 pre-limit record");
            const size_t pre_size = static_cast<size_t>(std::filesystem::file_size(esc_log));

            StderrCapture cap;
            bool zero_failed = false;
            bool still_open_after_zero = false;
            {
                ScopedFsizeLimit fsize_zero(static_cast<rlim_t>(pre_size));
                zero_failed = !Logger::get().log(LogLevel::INFO, "esc", std::string(64U, 'A'));
                still_open_after_zero = Logger::get().is_open() && !Logger::get().stream_disabled();
            }
            bool partial_failed = false;
            bool disabled_after_partial = false;
            {
                ScopedFsizeLimit fsize_partial(static_cast<rlim_t>(pre_size + 16U));
                partial_failed = !Logger::get().log(LogLevel::INFO, "esc", std::string(64U, 'B'));
                disabled_after_partial = Logger::get().stream_disabled() && !Logger::get().is_open();
            }
            const bool blocked_after = Logger::get().log(LogLevel::INFO, "esc", "esc-blocked");
            const auto esc_diag = split_lf_lines(cap.finish());
            Logger::get().close();

            const std::string esc_raw = read_file_bytes(esc_log);
            check(zero_failed && still_open_after_zero && partial_failed &&
                      disabled_after_partial && !blocked_after &&
                      esc_diag.size() == 2U &&
                      esc_diag[1].find("logging disabled") != std::string::npos &&
                      esc_raw.size() == pre_size + 16U &&
                      parse_expected_prefix(esc_raw, {"esc-pre"}, false),
                  "C2: transition from zero-byte error to partial-write fault emits disable diagnostic and halts");
        }

        // 7D. Re-init resets diagnostics cleanly; 8-thread concurrent partial-write EFBIG under TSan.
        {
            const auto mt_partial_log = tmp.path / "fsize_mt_partial.jsonl";
            check(Logger::get().init(mt_partial_log.string(), LogLevel::INFO) &&
                      Logger::get().write_error_count() == 0U &&
                      Logger::get().last_write_error() == 0 &&
                      !Logger::get().error_reported() &&
                      !Logger::get().stream_disabled() &&
                      !Logger::get().partial_write_faulted() &&
                      Logger::get().write_error_summary().empty(),
                  "C2: subsequent Logger::init() resets all error and partial-write fault diagnostics");

            check(Logger::get().log(LogLevel::INFO, "mt", "mt-pre-1") &&
                      Logger::get().log(LogLevel::INFO, "mt", "mt-pre-2"),
                  "C2: write 2 pre-limit lines for multi-threaded partial-write test");
            const size_t pre_size = static_cast<size_t>(std::filesystem::file_size(mt_partial_log));

            {
                StderrCapture cap;
                ScopedFsizeLimit fsize_guard(static_cast<rlim_t>(pre_size + 16U));
                std::atomic<int> false_returns{0};
                std::vector<std::thread> threads;
                threads.reserve(8U);
                for (int t = 0; t < 8; ++t) {
                    threads.emplace_back([&, t]() {
                        for (int k = 0; k < 5; ++k) {
                            if (!Logger::get().log(LogLevel::WARN, "mt-" + std::to_string(t),
                                                   std::string(128U, 'M'))) {
                                false_returns.fetch_add(1, std::memory_order_relaxed);
                            }
                        }
                    });
                }
                for (auto& th : threads) th.join();
                fsize_guard.restore();
                const auto mt_lines = split_lf_lines(cap.finish());
                check(false_returns.load() == 40 &&
                          Logger::get().write_error_count() == 40U &&
                          Logger::get().last_write_error() == EFBIG &&
                          Logger::get().stream_disabled() &&
                          Logger::get().partial_write_faulted() &&
                          mt_lines.size() == 1U,
                      "C2: 8-thread concurrent partial-write EFBIG disables stream cleanly with 1 warning");
            }

            std::atomic<int> post_false{0};
            std::vector<std::thread> post_threads;
            post_threads.reserve(4U);
            for (int t = 0; t < 4; ++t) {
                post_threads.emplace_back([&, t]() {
                    for (int k = 0; k < 5; ++k) {
                        if (!Logger::get().log(LogLevel::INFO, "mt-post-" + std::to_string(t),
                                               "must-not-write")) {
                            post_false.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                });
            }
            for (auto& th : post_threads) th.join();
            Logger::get().close();

            const std::string raw = read_file_bytes(mt_partial_log);
            check(post_false.load() == 20 &&
                      Logger::get().write_error_count() == 60U &&
                      raw.size() == pre_size + 16U &&
                      raw.find("must-not-write") == std::string::npos &&
                      parse_expected_prefix(raw, {"mt-pre-1", "mt-pre-2"}, false),
                  "C2: concurrent post-restore calls stay fail-closed and preserve confirmed JSONL records");
        }

        // 7E. 8-thread concurrent zero-byte EFBIG followed by 8-thread concurrent recovery under TSan.
        {
            const auto mt_zero_log = tmp.path / "fsize_mt_zero.jsonl";
            check(Logger::get().init(mt_zero_log.string(), LogLevel::INFO) &&
                      Logger::get().log(LogLevel::INFO, "mtz", "mtz-pre-1") &&
                      Logger::get().log(LogLevel::INFO, "mtz", "mtz-pre-2"),
                  "C2: init multi-threaded zero-byte recovery fixture");
            const size_t pre_size = static_cast<size_t>(std::filesystem::file_size(mt_zero_log));

            {
                StderrCapture cap;
                ScopedFsizeLimit fsize_guard(static_cast<rlim_t>(pre_size));
                std::atomic<int> false_returns{0};
                std::vector<std::thread> threads;
                threads.reserve(8U);
                for (int t = 0; t < 8; ++t) {
                    threads.emplace_back([&, t]() {
                        for (int k = 0; k < 5; ++k) {
                            if (!Logger::get().log(LogLevel::WARN, "mtz-" + std::to_string(t),
                                                   std::string(128U, 'Q'))) {
                                false_returns.fetch_add(1, std::memory_order_relaxed);
                            }
                        }
                    });
                }
                for (auto& th : threads) th.join();
                fsize_guard.restore();
                const auto mtz_lines = split_lf_lines(cap.finish());
                check(false_returns.load() == 40 && !Logger::get().stream_disabled() &&
                          mtz_lines.size() == 1U,
                      "C2: 8-thread zero-byte EFBIG keeps stream open with 1 stderr warning");
            }

            std::atomic<int> recovered_true{0};
            std::vector<std::thread> rec_threads;
            rec_threads.reserve(8U);
            for (int t = 0; t < 8; ++t) {
                rec_threads.emplace_back([&, t]() {
                    for (int k = 0; k < 5; ++k) {
                        if (Logger::get().log(LogLevel::INFO, "mtz-rec-" + std::to_string(t),
                                              "ok-" + std::to_string(k))) {
                            recovered_true.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                });
            }
            for (auto& th : rec_threads) th.join();
            Logger::get().close();

            const auto lines = split_lf_lines(read_file_bytes(mt_zero_log));
            bool all_42_valid = (lines.size() == 42U);
            for (const auto& ln : lines) {
                try {
                    const auto j = json::parse(ln);
                    if (!valid_iso_ts(j.at("t").get<std::string>())) all_42_valid = false;
                } catch (...) {
                    all_42_valid = false;
                }
            }
            check(recovered_true.load() == 40 && all_42_valid,
                  "C2: 8-thread concurrent recovery after zero-byte EFBIG yields 42/42 valid JSON lines");
        }

        // 7F. Multi-process concurrent writer safety (strictly single-threaded phase after joins):
        //     external writer's committed JSONL record must NEVER be truncated or corrupted when
        //     this process hits partial-write EFBIG.
        {
            const auto mp_log = tmp.path / "mp_shared.jsonl";
            check(Logger::get().init(mp_log.string(), LogLevel::INFO) &&
                      Logger::get().log(LogLevel::INFO, "parent", "parent-pre"),
                  "C2: init shared multi-process JSONL log");

            int go_pipe[2] = {-1, -1};
            int done_pipe[2] = {-1, -1};
            const bool pipes_ok = (::pipe(go_pipe) == 0 && ::pipe(done_pipe) == 0);
            check(pipes_ok, "C2: create synchronization pipes for multi-process test");
            if (pipes_ok) {
                const pid_t child = ::fork();
                if (child == 0) {
                    (void)::close(go_pipe[1]);
                    (void)::close(done_pipe[0]);
                    char token = 0;
                    if (::read(go_pipe[0], &token, 1U) != 1) _exit(2);
                    const int cfd = ::open(mp_log.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC);
                    if (cfd < 0) _exit(3);
                    const std::string line =
                        Logger::format_json_line("2026-12-06T00:00:00", LogLevel::INFO, "child", "child-committed");
                    const bool ok = Logger::write_all_fd(cfd, line.data(), line.size());
                    (void)::close(cfd);
                    if (!ok) _exit(4);
                    const char ack = '1';
                    if (::write(done_pipe[1], &ack, 1U) != 1) _exit(5);
                    (void)::close(go_pipe[0]);
                    (void)::close(done_pipe[1]);
                    _exit(0);
                }
                (void)::close(go_pipe[0]);
                (void)::close(done_pipe[1]);
                const char go = '1';
                const bool sent_go = (child > 0 && ::write(go_pipe[1], &go, 1U) == 1);
                char ack = 0;
                const bool got_ack = (sent_go && ::read(done_pipe[0], &ack, 1U) == 1 && ack == '1');
                (void)::close(go_pipe[1]);
                (void)::close(done_pipe[0]);
                int status = 0;
                const bool reaped = (child > 0 && ::waitpid(child, &status, 0) == child &&
                                     WIFEXITED(status) && WEXITSTATUS(status) == 0);
                check(got_ack && reaped, "C2: concurrent child process appended committed JSONL line");

                const size_t after_child_size = static_cast<size_t>(std::filesystem::file_size(mp_log));
                {
                    StderrCapture cap;
                    ScopedFsizeLimit fsize_guard(static_cast<rlim_t>(after_child_size + 16U));
                    const bool partial_ok =
                        Logger::get().log(LogLevel::INFO, "parent", std::string(128U, 'P'));
                    fsize_guard.restore();
                    (void)cap.finish();
                    check(!partial_ok && Logger::get().stream_disabled(),
                          "C2: parent fails closed on partial-write EFBIG without truncating shared log");
                }
                const bool parent_after_ok =
                    Logger::get().log(LogLevel::INFO, "parent", "parent-after-partial");
                Logger::get().close();

                const std::string mp_raw = read_file_bytes(mp_log);
                check(!parent_after_ok &&
                          mp_raw.size() == after_child_size + 16U &&
                          mp_raw.find("parent-after-partial") == std::string::npos &&
                          parse_expected_prefix(mp_raw, {"parent-pre", "child-committed"}, false),
                      "C2: both parent-pre and child-committed JSONL lines remain intact and valid JSON");
            } else {
                if (go_pipe[0] >= 0) (void)::close(go_pipe[0]);
                if (go_pipe[1] >= 0) (void)::close(go_pipe[1]);
                if (done_pipe[0] >= 0) (void)::close(done_pipe[0]);
                if (done_pipe[1] >= 0) (void)::close(done_pipe[1]);
                Logger::get().close();
            }
        }

        // 7G. C2 Reopen after partial write: close() + Logger::init(same_path) refuses fail-closed,
        //     emits explicit diagnostics, preserves all confirmed JSON records without truncation,
        //     and recovers cleanly when initialized on a fresh rotated file.
        {
            const auto reinit_log = tmp.path / "reinit_partial.jsonl";
            check(Logger::get().init(reinit_log.string(), LogLevel::INFO) &&
                      Logger::get().log(LogLevel::INFO, "reinit", "reinit-pre-1") &&
                      Logger::get().log(LogLevel::INFO, "reinit", "reinit-pre-2"),
                  "C2: seed 2 confirmed JSONL records before partial-write reopen test");
            const size_t pre_size = static_cast<size_t>(std::filesystem::file_size(reinit_log));

            {
                StderrCapture cap;
                ScopedFsizeLimit fsize_guard(static_cast<rlim_t>(pre_size + 16U));
                const bool partial_ok =
                    Logger::get().log(LogLevel::INFO, "reinit", std::string(128U, 'R'));
                fsize_guard.restore();
                (void)cap.finish();
                check(!partial_ok && Logger::get().stream_disabled(),
                      "C2: initial partial write disables stream before close()");
            }
            Logger::get().close();

            const bool reinit_ok = Logger::get().init(reinit_log.string(), LogLevel::INFO);
            const std::string reinit_err = Logger::get().init_error();
            check(!reinit_ok && !Logger::get().is_open() &&
                      Logger::get().stream_disabled() &&
                      Logger::get().tail_corrupted() &&
                      reinit_err.find("incomplete") != std::string::npos,
                  "C2: repeated Logger::init() on partial-tail JSONL fails closed with explicit init_error()");

            {
                StderrCapture cap;
                const bool log_after_1 =
                    Logger::get().log(LogLevel::INFO, "reinit", "must-not-append-1");
                const bool log_after_2 =
                    Logger::get().log(LogLevel::WARN, "reinit", "must-not-append-2");
                const auto diag_lines = split_lf_lines(cap.finish());
                const std::string summary = Logger::get().write_error_summary();
                check(!log_after_1 && !log_after_2 &&
                          Logger::get().write_error_count() == 2U &&
                          diag_lines.size() == 1U &&
                          diag_lines[0].find("log file disabled") != std::string::npos &&
                          diag_lines[0].find("incomplete") != std::string::npos &&
                          summary.find("existing_tail_corrupted=true, logging_disabled=true") != std::string::npos,
                      "C2: log() after rejected re-init returns false with 1 explicit warning and summary");
            }
            Logger::get().close();

            const std::string raw = read_file_bytes(reinit_log);
            check(raw.size() == pre_size + 16U &&
                      raw.find("must-not-append") == std::string::npos &&
                      parse_expected_prefix(raw, {"reinit-pre-1", "reinit-pre-2"}, false),
                  "C2: rejected re-init preserves exact file bytes and all previously confirmed JSONL records");

            const auto rotated_log = tmp.path / "reinit_rotated.jsonl";
            check(Logger::get().init(rotated_log.string(), LogLevel::INFO) &&
                      Logger::get().is_open() &&
                      !Logger::get().stream_disabled() &&
                      !Logger::get().tail_corrupted() &&
                      Logger::get().init_error().empty() &&
                      Logger::get().log(LogLevel::INFO, "reinit", "rotated-ok"),
                  "C2: Logger::init() on a fresh rotated file resets tail-fault state and logs cleanly");
            Logger::get().close();
            check(parse_expected_prefix(read_file_bytes(rotated_log), {"rotated-ok"}, true),
                  "C2: rotated log file contains valid parseable JSONL");
        }

        // 7H. C2 Existing-file tail matrix: rejects damaged tails without modifying bytes or leaking FDs;
        //     accepts empty files (including 0200 write-only empty files) and completed LF/CRLF JSONL files.
        {
            Logger::get().close();
            const int base_fd = ::dup(0);
            if (base_fd >= 0) (void)::close(base_fd);

            const std::string valid_line =
                Logger::format_json_line("2026-12-06T00:00:00", LogLevel::INFO, "tail", "valid-seed");
            const std::vector<std::pair<std::string, std::string>> damaged_cases = {
                {"one_brace.jsonl", "{"},
                {"single_lf.jsonl", "\n"},
                {"empty_crlf.jsonl", "\r\n"},
                {"valid_plus_partial.jsonl", valid_line + "{\"t\":\"2026-12-06"},
                {"trailing_blank_line.jsonl", valid_line + "\n"},
                {"trailing_nul_bytes.jsonl", valid_line + std::string("\0\0", 2U)},
            };

            bool all_damaged_rejected = true;
            for (const auto& entry : damaged_cases) {
                const auto p = tmp.path / entry.first;
                {
                    std::ofstream out(p, std::ios::binary | std::ios::trunc);
                    out.write(entry.second.data(), static_cast<std::streamsize>(entry.second.size()));
                }
                const bool ok = Logger::get().init(p.string(), LogLevel::INFO);
                const bool corrupted = Logger::get().tail_corrupted();
                const bool disabled = Logger::get().stream_disabled();
                const std::string after = read_file_bytes(p);
                Logger::get().close();
                if (ok || !corrupted || !disabled || after != entry.second) {
                    all_damaged_rejected = false;
                }
            }
            check(all_damaged_rejected,
                  "C2: Logger::init() rejects all 6 damaged-tail fixtures without altering file bytes");

            // Pre-existing 0-byte empty file (0600) opens and logs cleanly.
            const auto empty_log = tmp.path / "existing_empty.jsonl";
            {
                std::ofstream out(empty_log, std::ios::binary | std::ios::trunc);
            }
            check(Logger::get().init(empty_log.string(), LogLevel::INFO) &&
                      Logger::get().log(LogLevel::INFO, "tail", "from-empty"),
                  "C2: pre-existing empty 0600 log file opens and logs cleanly");
            Logger::get().close();
            check(parse_expected_prefix(read_file_bytes(empty_log), {"from-empty"}, true),
                  "C2: appended record in pre-existing empty file is valid JSON");

            // Pre-existing 0-byte write-only (0200) file stays usable without unnecessary read requirement.
            const auto wo_empty = tmp.path / "write_only_empty.jsonl";
            {
                std::ofstream out(wo_empty, std::ios::binary | std::ios::trunc);
            }
            check(::chmod(wo_empty.c_str(), 0200) == 0, "C2: chmod 0200 on empty write-only fixture");
            const bool wo_empty_init = Logger::get().init(wo_empty.string(), LogLevel::INFO);
            const bool wo_empty_log = wo_empty_init && Logger::get().log(LogLevel::INFO, "tail", "wo-empty-ok");
            Logger::get().close();
            (void)::chmod(wo_empty.c_str(), 0600);
            check(wo_empty_init && wo_empty_log &&
                      parse_expected_prefix(read_file_bytes(wo_empty), {"wo-empty-ok"}, true),
                  "C2: empty write-only (0200) file opens via O_WRONLY fallback and writes valid JSON");

            // Pre-existing non-empty write-only (0200) file fails closed when unprivileged (cannot verify tail).
            if (::geteuid() != 0) {
                const auto wo_nonempty = tmp.path / "write_only_nonempty.jsonl";
                {
                    std::ofstream out(wo_nonempty, std::ios::binary | std::ios::trunc);
                    out.write(valid_line.data(), static_cast<std::streamsize>(valid_line.size()));
                }
                check(::chmod(wo_nonempty.c_str(), 0200) == 0, "C2: chmod 0200 on non-empty write-only fixture");
                const bool wo_ne_init = Logger::get().init(wo_nonempty.string(), LogLevel::INFO);
                const bool wo_ne_tail = Logger::get().tail_corrupted();
                const int wo_ne_err = Logger::get().last_write_error();
                const std::string wo_ne_msg = Logger::get().init_error();
                Logger::get().close();
                (void)::chmod(wo_nonempty.c_str(), 0600);
                check(!wo_ne_init && wo_ne_tail && wo_ne_err == EACCES &&
                          wo_ne_msg.find("read permission denied") != std::string::npos &&
                          read_file_bytes(wo_nonempty) == valid_line,
                      "C2: non-empty unreadable (0200) log fails closed with EACCES without modifying file");
            }

            // Pre-existing valid completed LF and CRLF JSONL files open and append valid JSON.
            const auto valid_lf = tmp.path / "existing_valid_lf.jsonl";
            {
                std::ofstream out(valid_lf, std::ios::binary | std::ios::trunc);
                out.write(valid_line.data(), static_cast<std::streamsize>(valid_line.size()));
            }
            check(Logger::get().init(valid_lf.string(), LogLevel::INFO) &&
                      Logger::get().log(LogLevel::INFO, "tail", "appended-lf"),
                  "C2: existing LF-terminated JSONL file reopens and appends cleanly");
            Logger::get().close();
            check(parse_expected_prefix(read_file_bytes(valid_lf), {"valid-seed", "appended-lf"}, true),
                  "C2: all lines in reopened LF JSONL file parse cleanly");

            const auto valid_crlf = tmp.path / "existing_valid_crlf.jsonl";
            const std::string crlf_seed = valid_line.substr(0U, valid_line.size() - 1U) + "\r\n";
            {
                std::ofstream out(valid_crlf, std::ios::binary | std::ios::trunc);
                out.write(crlf_seed.data(), static_cast<std::streamsize>(crlf_seed.size()));
            }
            check(Logger::get().init(valid_crlf.string(), LogLevel::INFO) &&
                      Logger::get().log(LogLevel::INFO, "tail", "appended-crlf"),
                  "C2: existing CRLF-terminated JSONL file reopens and appends cleanly");
            Logger::get().close();
            {
                const auto crlf_lines = split_lf_lines(read_file_bytes(valid_crlf));
                bool crlf_valid = (crlf_lines.size() == 2U);
                if (crlf_valid) {
                    try {
                        crlf_valid = (json::parse(crlf_lines[0]).at("msg") == "valid-seed" &&
                                      json::parse(crlf_lines[1]).at("msg") == "appended-crlf");
                    } catch (...) {
                        crlf_valid = false;
                    }
                }
                check(crlf_valid, "C2: all lines in reopened CRLF JSONL file parse cleanly");
            }

            const int after_fd = ::dup(0);
            if (after_fd >= 0) (void)::close(after_fd);
            check(base_fd >= 0 && after_fd == base_fd,
                  "C2: existing-tail validation matrix leaks 0 file descriptors");
        }

        // 7I. C2 Zero-byte write failure preserves logging both in-session AND across close()+init().
        {
            const auto z_empty = tmp.path / "zero_reopen_empty.jsonl";
            check(Logger::get().init(z_empty.string(), LogLevel::INFO),
                  "C2: init empty file for zero-byte reopen check");
            {
                StderrCapture cap;
                ScopedFsizeLimit fsize_guard(0U);
                const bool blocked = Logger::get().log(LogLevel::INFO, "zero", "blocked-at-0");
                fsize_guard.restore();
                (void)cap.finish();
                check(!blocked && !Logger::get().stream_disabled() && Logger::get().is_open(),
                      "C2: zero-byte EFBIG on empty file keeps stream open");
            }
            check(Logger::get().log(LogLevel::INFO, "zero", "in-session-0"),
                  "C2: in-session log succeeds after zero-byte EFBIG on empty file");
            Logger::get().close();
            check(Logger::get().init(z_empty.string(), LogLevel::INFO) &&
                      Logger::get().log(LogLevel::INFO, "zero", "reopen-0"),
                  "C2: close()+init() on same file after zero-byte EFBIG succeeds");
            Logger::get().close();
            check(parse_expected_prefix(read_file_bytes(z_empty), {"in-session-0", "reopen-0"}, true),
                  "C2: all records after zero-byte EFBIG on empty file + reopen parse as valid JSON");

            const auto z_nonempty = tmp.path / "zero_reopen_nonempty.jsonl";
            check(Logger::get().init(z_nonempty.string(), LogLevel::INFO) &&
                      Logger::get().log(LogLevel::INFO, "zero", "zpre-1") &&
                      Logger::get().log(LogLevel::INFO, "zero", "zpre-2"),
                  "C2: seed non-empty file for zero-byte close()+init() check");
            const size_t pre_size = static_cast<size_t>(std::filesystem::file_size(z_nonempty));
            {
                StderrCapture cap;
                ScopedFsizeLimit fsize_guard(static_cast<rlim_t>(pre_size));
                const bool blocked = Logger::get().log(LogLevel::INFO, "zero", "blocked-at-boundary");
                fsize_guard.restore();
                (void)cap.finish();
                check(!blocked && !Logger::get().stream_disabled(),
                      "C2: zero-byte EFBIG at existing boundary keeps file intact");
            }
            Logger::get().close();
            check(Logger::get().init(z_nonempty.string(), LogLevel::INFO) &&
                      Logger::get().log(LogLevel::INFO, "zero", "reopen-nonempty-0"),
                  "C2: close()+init() after zero-byte EFBIG at existing boundary succeeds");
            Logger::get().close();
            check(parse_expected_prefix(
                      read_file_bytes(z_nonempty), {"zpre-1", "zpre-2", "reopen-nonempty-0"}, true),
                  "C2: all 3 records after non-empty zero-byte EFBIG + reopen parse as valid JSON");
        }
    }

    std::cout << checks << " logger & thread-safety checks, " << failures << " failures\n";
    return failures ? 1 : 0;
}

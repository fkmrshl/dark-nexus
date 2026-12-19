#pragma once

#include "unicode_display.hpp"

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

enum class LogLevel { DEBUG, INFO, WARN, ERROR };

class Logger {
public:
    static Logger& get() {
        static Logger instance;
        return instance;
    }

    ~Logger() { close(); }

    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;
    Logger(Logger&&) = delete;
    Logger& operator=(Logger&&) = delete;

    void close() noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        if (fd_ >= 0) {
            (void)::close(fd_);
            fd_ = -1;
        }
        stream_faulted_ = false;
    }

    bool is_open() const noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        return fd_ >= 0;
    }

    bool stream_disabled() const noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        return stream_faulted_;
    }

    bool partial_write_faulted() const noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        return partial_write_fault_;
    }

    size_t partial_write_bytes() const noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        return partial_write_bytes_;
    }

    bool tail_corrupted() const noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        return tail_corrupted_;
    }

    std::string init_error() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return init_error_;
    }

    size_t write_error_count() const noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        return write_errors_;
    }

    int last_write_error() const noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        return last_write_error_;
    }

    bool error_reported() const noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        return error_reported_;
    }

    std::string write_error_summary() const {
        std::lock_guard<std::mutex> lk(mtx_);
        if (write_errors_ == 0U) return {};
        std::string summary = "log file write failed (" + sanitize_diag_text(path_) + "): " +
                              sanitize_diag_text(errno_message(last_write_error_)) +
                              " (errno=" + std::to_string(last_write_error_) +
                              ", failed_writes=" + std::to_string(write_errors_);
        if (partial_write_fault_) {
            summary += ", partial_write=" + std::to_string(partial_write_bytes_) +
                       "B, logging_disabled=true";
        } else if (tail_corrupted_) {
            summary += ", existing_tail_corrupted=true, logging_disabled=true";
        }
        summary += ")";
        return summary;
    }

    bool init(const std::string& path, LogLevel min = LogLevel::INFO) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (fd_ >= 0) {
            (void)::close(fd_);
            fd_ = -1;
        }
        min_ = min;
        path_.clear();
        init_error_.clear();
        write_errors_ = 0U;
        last_write_error_ = 0;
        error_reported_ = false;
        fault_reported_ = false;
        stream_faulted_ = false;
        partial_write_fault_ = false;
        tail_corrupted_ = false;
        partial_write_bytes_ = 0U;

        if (path.empty() || path.find('\0') != std::string::npos) {
            init_error_ = "invalid log file path";
            return false;
        }

        // Open with O_RDWR first so any non-empty existing file's trailing JSONL record boundary
        // can be verified via pread() on the exact opened descriptor (no path re-lookup / TOCTOU).
        // Fall back to O_WRONLY on EACCES so empty write-only (0200) files stay usable without
        // expanding permission requirements. O_NONBLOCK prevents blocking on a readerless FIFO
        // before fstat() validates S_ISREG.
        bool can_read_fd = true;
        int new_fd = ::open(
            path.c_str(),
            O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC | O_NONBLOCK | O_NOCTTY,
            0600);
        int open_err = (new_fd < 0) ? errno : 0;
        if (new_fd < 0 && open_err == EACCES) {
            can_read_fd = false;
            new_fd = ::open(
                path.c_str(),
                O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NONBLOCK | O_NOCTTY,
                0600);
            open_err = (new_fd < 0) ? errno : 0;
        }
        if (new_fd < 0) {
            init_error_ = "expected a writable regular file without multiple hard links: " +
                          errno_message(open_err);
            return false;
        }

        struct stat info{};
        if (::fstat(new_fd, &info) != 0 || !S_ISREG(info.st_mode) ||
            info.st_nlink > 1U || info.st_size < 0) {
            (void)::close(new_fd);
            init_error_ = "expected a writable regular file without multiple hard links";
            return false;
        }

        if (info.st_size > 0) {
            if (!can_read_fd) {
                (void)::close(new_fd);
                path_ = path;
                stream_faulted_ = true;
                tail_corrupted_ = true;
                last_write_error_ = EACCES;
                init_error_ =
                    "cannot verify existing JSONL record boundary (read permission denied on non-empty log file)";
                return false;
            }
            int tail_err = 0;
            const TailCheck tc = validate_existing_tail(new_fd, info.st_size, &tail_err);
            if (tc != TailCheck::Ok) {
                (void)::close(new_fd);
                path_ = path;
                stream_faulted_ = true;
                tail_corrupted_ = true;
                if (tc == TailCheck::Unterminated) {
                    last_write_error_ = EILSEQ;
                    init_error_ =
                        "existing log file ends with an incomplete or corrupted JSONL record; "
                        "refusing to append to protect JSONL integrity";
                } else {
                    last_write_error_ = (tail_err != 0) ? tail_err : EIO;
                    init_error_ =
                        "cannot read existing log file tail to verify JSONL boundary: " +
                        errno_message(last_write_error_);
                }
                return false;
            }
        }

        const int flags = ::fcntl(new_fd, F_GETFL, 0);
        if (flags < 0 || ::fcntl(new_fd, F_SETFL, flags & ~O_NONBLOCK) != 0) {
            (void)::close(new_fd);
            init_error_ = "cannot configure log file descriptor";
            return false;
        }

        fd_ = new_fd;
        path_ = path;
        return true;
    }

    bool log(LogLevel lv, const std::string& mod, const std::string& msg) {
        std::string diag;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            if (lv < min_) return true;
            if (stream_faulted_) {
                ++write_errors_;
                if (tail_corrupted_ && !fault_reported_) {
                    error_reported_ = true;
                    fault_reported_ = true;
                    diag = "dark-nexus: warning: log file disabled (" +
                           sanitize_diag_text(path_) + "): " +
                           sanitize_diag_text(init_error_) + "\n";
                }
            } else {
                if (fd_ < 0) return true;

                const auto now = std::chrono::system_clock::now();
                const std::time_t t = std::chrono::system_clock::to_time_t(now);
                struct tm tm_buf{};
                char ts[32] = "1970-01-01T00:00:00";
                if (::localtime_r(&t, &tm_buf) != nullptr) {
                    if (std::strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tm_buf) == 0U) {
                        std::snprintf(ts, sizeof(ts), "1970-01-01T00:00:00");
                    }
                }

                const std::string line = format_json_line(ts, lv, mod, msg);
                int write_err = 0;
                size_t written_bytes = 0U;
                if (write_all_fd(fd_, line.data(), line.size(), &write_err, &written_bytes)) {
                    return true;
                }

                ++write_errors_;
                last_write_error_ = (write_err != 0) ? write_err : EIO;
                const bool partial = (written_bytes > 0U && written_bytes < line.size());
                if (partial) {
                    stream_faulted_ = true;
                    partial_write_fault_ = true;
                    partial_write_bytes_ = written_bytes;
                    (void)::close(fd_);
                    fd_ = -1;
                }
                if (partial && !fault_reported_) {
                    error_reported_ = true;
                    fault_reported_ = true;
                    diag = "dark-nexus: warning: log file write failed (" +
                           sanitize_diag_text(path_) + "): " +
                           sanitize_diag_text(errno_message(last_write_error_)) +
                           " (errno=" + std::to_string(last_write_error_) +
                           "; partial write of " + std::to_string(written_bytes) +
                           " bytes; logging disabled to protect JSONL integrity)\n";
                } else if (!partial && !error_reported_) {
                    error_reported_ = true;
                    diag = "dark-nexus: warning: log file write failed (" +
                           sanitize_diag_text(path_) + "): " +
                           sanitize_diag_text(errno_message(last_write_error_)) +
                           " (errno=" + std::to_string(last_write_error_) + ")\n";
                }
            }
        }
        if (!diag.empty()) {
            (void)write_all_fd(STDERR_FILENO, diag.data(), diag.size());
        }
        return false;
    }

    static std::string escape_json_string(std::string_view s) {
        std::string out;
        out.reserve(s.size());
        size_t i = 0U;
        while (i < s.size()) {
            const unsigned char c = static_cast<unsigned char>(s[i]);
            switch (c) {
                case '"':  out += "\\\""; ++i; continue;
                case '\\': out += "\\\\"; ++i; continue;
                case '\b': out += "\\b";  ++i; continue;
                case '\f': out += "\\f";  ++i; continue;
                case '\n': out += "\\n";  ++i; continue;
                case '\r': out += "\\r";  ++i; continue;
                case '\t': out += "\\t";  ++i; continue;
                default: break;
            }
            if (c < 0x20U || c == 0x7fU) {
                append_u16_hex(out, static_cast<uint16_t>(c));
                ++i;
                continue;
            }
            if (c < 0x80U) {
                out.push_back(static_cast<char>(c));
                ++i;
                continue;
            }

            // Preserve decoded field values. Escape controls that affect the
            // raw JSONL display, and escape invalid UTF-8 one byte at a time.
            const auto scalar = unicode::decode_utf8_prefix(s.substr(i));
            if (scalar.length == 0U) {
                append_u16_hex(out, static_cast<uint16_t>(c));
                ++i;
                continue;
            }

            const auto cp = scalar.value;
            if (cp <= 0x009FU || cp == 0x2028U || cp == 0x2029U ||
                unicode::is_bidi_control(cp)) {
                append_u16_hex(out, static_cast<uint16_t>(cp));
            } else {
                out.append(s.data() + i, scalar.length);
            }
            i += scalar.length;
        }
        return out;
    }

    static std::string format_json_line(std::string_view ts,
                                        LogLevel lv,
                                        std::string_view mod,
                                        std::string_view msg) {
        const std::string esc_mod = escape_json_string(mod);
        const std::string esc_msg = escape_json_string(msg);
        std::string line;
        line.reserve(48U + ts.size() + esc_mod.size() + esc_msg.size());
        line += "{\"t\":\"";
        line.append(ts.data(), ts.size());
        line += "\",\"lv\":\"";
        line += lvstr(lv);
        line += "\",\"mod\":\"";
        line += esc_mod;
        line += "\",\"msg\":\"";
        line += esc_msg;
        line += "\"}\n";
        return line;
    }

    template <typename WriteFn>
    static bool write_all_with(const char* data, size_t len, WriteFn&& write_fn,
                               int poll_fd = -1, int* err_out = nullptr,
                               size_t* written_out = nullptr) {
        if (err_out) *err_out = 0;
        if (written_out) *written_out = 0U;
        const char* ptr = data;
        size_t left = len;
        size_t total_written = 0U;
        int eagain_retries = 0;
        while (left > 0U) {
            const ssize_t written = write_fn(ptr, left);
            if (written > 0) {
                const size_t adv = static_cast<size_t>(written);
                if (adv >= left) {
                    total_written += left;
                    if (written_out) *written_out = total_written;
                    return true;
                }
                total_written += adv;
                ptr += adv;
                left -= adv;
                eagain_retries = 0;
                continue;
            }
            if (written == 0) {
                // Zero-byte write makes no forward progress; abort instead of spinning forever.
                if (err_out) *err_out = EIO;
                if (written_out) *written_out = total_written;
                return false;
            }
            const int err = errno;
            if (err == EINTR) {
                continue;
            }
            if (err == EAGAIN || err == EWOULDBLOCK) {
                if (++eagain_retries <= 4) {
                    if (poll_fd >= 0) {
                        pollfd pfd{poll_fd, POLLOUT, 0};
                        (void)::poll(&pfd, 1, 10);
                    }
                    continue;
                }
                if (err_out) *err_out = err;
                if (written_out) *written_out = total_written;
                return false;
            }
            if (err_out) *err_out = err;
            if (written_out) *written_out = total_written;
            return false;
        }
        if (written_out) *written_out = total_written;
        return true;
    }

    static bool write_all_fd(int fd, const char* data, size_t len,
                             int* err_out = nullptr, size_t* written_out = nullptr) {
        return write_all_with(
            data, len,
            [fd](const char* p, size_t n) -> ssize_t { return ::write(fd, p, n); },
            fd, err_out, written_out);
    }

private:
    Logger() = default;

    int fd_ = -1;
    mutable std::mutex mtx_;
    LogLevel min_ = LogLevel::INFO;
    std::string path_;
    size_t write_errors_ = 0U;
    int last_write_error_ = 0;
    bool error_reported_ = false;
    bool fault_reported_ = false;
    bool stream_faulted_ = false;
    bool partial_write_fault_ = false;
    bool tail_corrupted_ = false;
    size_t partial_write_bytes_ = 0U;
    std::string init_error_;

    enum class TailCheck { Ok, Unterminated, IoError };

    static TailCheck validate_existing_tail(int fd, off_t size, int* err_out = nullptr) noexcept {
        if (err_out) *err_out = 0;
        if (size <= 0) return TailCheck::Ok;
        if (size == 1) return TailCheck::Unterminated;

        const size_t want = (size >= static_cast<off_t>(3)) ? 3U : 2U;
        const off_t start_off = size - static_cast<off_t>(want);
        char buf[3] = {0, 0, 0};
        size_t got = 0U;
        while (got < want) {
            const ssize_t n = ::pread(
                fd,
                buf + got,
                want - got,
                start_off + static_cast<off_t>(got));
            if (n > 0) {
                got += static_cast<size_t>(n);
                continue;
            }
            if (n == 0) {
                return TailCheck::Unterminated;
            }
            if (errno == EINTR) {
                continue;
            }
            if (err_out) *err_out = errno;
            return TailCheck::IoError;
        }

        if (buf[want - 1U] != '\n') {
            return TailCheck::Unterminated;
        }

        const size_t prev_idx = want - 2U;
        unsigned char prev = static_cast<unsigned char>(buf[prev_idx]);
        if (prev == '\r') {
            if (prev_idx == 0U) {
                return TailCheck::Unterminated;
            }
            prev = static_cast<unsigned char>(buf[prev_idx - 1U]);
        }
        if (prev < 0x20U || prev == 0x7FU) {
            return TailCheck::Unterminated;
        }
        return TailCheck::Ok;
    }

    static std::string errno_message(int err) {
        if (err <= 0) return "unknown error";
        return std::generic_category().message(err);
    }

    static std::string sanitize_diag_text(std::string_view s) {
        constexpr size_t kMaxDiagBytes = 512U;
        std::string out;
        out.reserve(s.size() < kMaxDiagBytes ? s.size() : kMaxDiagBytes);
        for (size_t i = 0U; i < s.size() && out.size() < kMaxDiagBytes;) {
            const auto scalar = unicode::decode_utf8_prefix(s.substr(i));
            if (scalar.length == 0U) {
                if (unicode::replacement_character.size() > kMaxDiagBytes - out.size()) break;
                out.append(unicode::replacement_character);
                ++i;
                continue;
            }

            const auto cp = scalar.value;
            if (cp < 0x20U || (cp >= 0x7FU && cp <= 0x009FU) ||
                cp == 0x2028U || cp == 0x2029U) {
                out.push_back('?');
            } else if (!unicode::is_bidi_control(cp)) {
                if (scalar.length > kMaxDiagBytes - out.size()) break;
                out.append(s.data() + i, scalar.length);
            }
            i += scalar.length;
        }
        return out;
    }

    static void append_u16_hex(std::string& out, uint16_t value) {
        static constexpr char kHex[] = "0123456789abcdef";
        out.push_back('\\');
        out.push_back('u');
        out.push_back(kHex[(value >> 12U) & 0x0FU]);
        out.push_back(kHex[(value >> 8U) & 0x0FU]);
        out.push_back(kHex[(value >> 4U) & 0x0FU]);
        out.push_back(kHex[value & 0x0FU]);
    }

    static const char* lvstr(LogLevel l) {
        switch (l) {
            case LogLevel::DEBUG: return "DBG";
            case LogLevel::INFO:  return "INF";
            case LogLevel::WARN:  return "WRN";
            case LogLevel::ERROR: return "ERR";
        }
        return "?";
    }

    static std::string esc(const std::string& s) {
        return escape_json_string(s);
    }
};

#define LOG_INFO(mod,msg)  Logger::get().log(LogLevel::INFO,  mod, msg)
#define LOG_WARN(mod,msg)  Logger::get().log(LogLevel::WARN,  mod, msg)
#define LOG_ERR(mod,msg)   Logger::get().log(LogLevel::ERROR, mod, msg)

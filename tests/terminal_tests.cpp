#include "colors.hpp"

#include <algorithm>
#include <cassert>
#include <cstdlib>
#include <fcntl.h>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <unistd.h>

namespace {

struct ScopedFdSwap {
    int target_fd = -1;
    int saved_fd = -1;

    ScopedFdSwap(int target, int replacement) : target_fd(target), saved_fd(::dup(target)) {
        assert(saved_fd >= 0);
        assert(::dup2(replacement, target) >= 0);
    }
    ~ScopedFdSwap() {
        if (saved_fd >= 0) {
            (void)::dup2(saved_fd, target_fd);
            (void)::close(saved_fd);
        }
    }
    ScopedFdSwap(const ScopedFdSwap&) = delete;
    ScopedFdSwap& operator=(const ScopedFdSwap&) = delete;
};

struct ScopedFd {
    int fd = -1;
    explicit ScopedFd(int f) : fd(f) {}
    ~ScopedFd() {
        if (fd >= 0) (void)::close(fd);
    }
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;
};

} // namespace

int main() {
    // These captures outlive the terminal session installed by configure().
    static std::ostringstream captured_out;
    static std::ostringstream captured_err;
    std::cout.rdbuf(captured_out.rdbuf());
    std::cerr.rdbuf(captured_err.rdbuf());

    // 1. Non-TTY pipe checks (deterministic even if launched from an interactive terminal).
    {
        int pipe_fds[2]{-1, -1};
        assert(::pipe(pipe_fds) == 0);
        ScopedFd pipe_r(pipe_fds[0]);
        ScopedFd pipe_w(pipe_fds[1]);
        ScopedFdSwap out_pipe(STDOUT_FILENO, pipe_w.fd);
        ScopedFdSwap err_pipe(STDERR_FILENO, pipe_w.fd);

        terminal::configure(terminal::ColorMode::Never);
        assert(!terminal::color_enabled());
        assert(!terminal::interactive());
        assert(std::string(CYAN).empty());
        assert(terminal::stdout_buffer() == captured_out.rdbuf());
        std::cout << "ordinary\n" << CYAN << "result" << RESET << '\n';
        std::cout << "\033[2K\r" << "open port 443\n";
        std::cout << "\033" << "[31" << "mred\033[0m\n";
        std::cout << "\033]0;window title\007" << "visible\n";
        std::cout << "\033]8;;https://example.test\033\\link\033]8;;\033\\\n";
        std::cout << "status\r" << "result after status\n";
        std::cout << "CRLF\r\n";
        assert(captured_out.str() ==
            "ordinary\nresult\nopen port 443\nred\nvisible\nlink\nstatus\nresult after status\nCRLF\n");
        std::cerr << "\033[31merror\033[0m\n";
        assert(captured_err.str() == "error\n");

        captured_out.str("");
        terminal::configure(terminal::ColorMode::Always);
        assert(terminal::color_enabled());
        assert(!terminal::interactive());
        std::cout << CYAN << "accent" << RESET << '\n';
        assert(captured_out.str() == "\033[36maccent\033[0m\n");
        captured_out.str("");
        std::cout << "\033[2K\r" << "result\n";
        assert(captured_out.str() == "result\n");

        setenv("NO_COLOR", "", 1);
        terminal::configure(terminal::ColorMode::Auto);
        assert(!terminal::color_enabled());
        assert(!terminal::interactive());
        terminal::configure(terminal::ColorMode::Always);
        assert(terminal::color_enabled());
        unsetenv("NO_COLOR");
        setenv("TERM", "dumb", 1);
        terminal::configure(terminal::ColorMode::Auto);
        assert(!terminal::color_enabled());
        assert(!terminal::interactive());
    }

    // 2. Real POSIX PTY checks: tty interactivity (progress/controls) is independent of color.
    {
        ScopedFd master(::posix_openpt(O_RDWR | O_NOCTTY));
        assert(master.fd >= 0);
        assert(::grantpt(master.fd) == 0);
        assert(::unlockpt(master.fd) == 0);
        const char* slave_name = ::ptsname(master.fd);
        assert(slave_name != nullptr);
        ScopedFd slave(::open(slave_name, O_RDWR | O_NOCTTY));
        assert(slave.fd >= 0);

        ScopedFdSwap out_tty(STDOUT_FILENO, slave.fd);
        ScopedFdSwap err_tty(STDERR_FILENO, slave.fd);

        setenv("TERM", "xterm-256color", 1);
        unsetenv("NO_COLOR");

        // PTY + --no-color (ColorMode::Never): interactive progress ON, SGR color OFF and stripped.
        captured_out.str("");
        captured_err.str("");
        terminal::configure(terminal::ColorMode::Never);
        assert(terminal::interactive());
        assert(!terminal::color_enabled());
        assert(std::string(CYAN).empty());
        std::cout << "\r\033[2K  " << "\033[31m" << "50%" << "\033[0m" << "  scanning";
        assert(captured_out.str() == "\r\033[2K  50%  scanning");
        std::cerr << "\033[2K\033[33mwarn\033[0m\n";
        assert(captured_err.str() == "\033[2Kwarn\n");

        // PTY + NO_COLOR=1 in Auto mode: interactive progress ON, SGR color OFF and stripped.
        captured_out.str("");
        setenv("NO_COLOR", "1", 1);
        terminal::configure(terminal::ColorMode::Auto);
        assert(terminal::interactive());
        assert(!terminal::color_enabled());
        std::cout << "\r\033[2K" << "\033[36mprogress\033[0m";
        assert(captured_out.str() == "\r\033[2Kprogress");

        // PTY + Auto without NO_COLOR: both interactive progress and SGR color ON.
        captured_out.str("");
        unsetenv("NO_COLOR");
        terminal::configure(terminal::ColorMode::Auto);
        assert(terminal::interactive());
        assert(terminal::color_enabled());
        std::cout << "\r\033[2K" << CYAN << "progress" << RESET;
        assert(captured_out.str() == "\r\033[2K\033[36mprogress\033[0m");

        // PTY + TERM=dumb: both interactive progress and Auto color OFF and stripped.
        captured_out.str("");
        setenv("TERM", "dumb", 1);
        terminal::configure(terminal::ColorMode::Auto);
        assert(!terminal::interactive());
        assert(!terminal::color_enabled());
        std::cout << "\033[2K\r" << "\033[31mdumb\033[0m\n";
        assert(captured_out.str() == "dumb\n");
    }

    // Structured output writes through the original buffer without alteration.
    captured_out.str("");
    std::ostream report(terminal::stdout_buffer());
    report << "\"embedded\r\nline\",value\r\n";
    assert(captured_out.str() == "\"embedded\r\nline\",value\r\n");

    // A complete module write is serialized even when several workers emit
    // ANSI-wrapped results concurrently. Every result must survive exactly once.
    terminal::configure(terminal::ColorMode::Never);
    captured_out.str("");
    std::vector<std::thread> workers;
    for (int worker = 0; worker < 4; ++worker) {
        workers.emplace_back([worker] {
            for (int row = 0; row < 100; ++row) {
                const std::string result = "\033[36mworker=" + std::to_string(worker) +
                    " row=" + std::to_string(row) + "\033[0m\n";
                std::cout << result;
            }
        });
    }
    for (auto& worker : workers) worker.join();
    std::istringstream results(captured_out.str());
    std::string row;
    std::vector<std::string> lines;
    while (std::getline(results, row)) lines.push_back(row);
    std::sort(lines.begin(), lines.end());
    std::vector<std::string> expected;
    for (int worker = 0; worker < 4; ++worker)
        for (int row_number = 0; row_number < 100; ++row_number)
            expected.push_back("worker=" + std::to_string(worker) + " row=" + std::to_string(row_number));
    std::sort(expected.begin(), expected.end());
    assert(lines == expected);
    return 0;
}

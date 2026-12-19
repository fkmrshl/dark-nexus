#include "thread_pool.hpp"
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <pthread.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || \
    __has_feature(memory_sanitizer) || __has_feature(hwaddress_sanitizer) || \
    __has_feature(undefined_behavior_sanitizer) || __has_feature(leak_sanitizer)
#define THREAD_POOL_HAS_SANITIZER
#endif
#endif
#if !defined(DARK_NEXUS_TEST_ALLOW_RLIMIT_AS) || defined(DARK_NEXUS_TEST_HAS_MEMORY_RUNTIME) || \
    defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__) || defined(__SANITIZE_HWADDRESS__) || \
    defined(THREAD_POOL_HAS_SANITIZER)
int run_resource_test() {
    std::cerr << "thread_pool_resource requires an unsanitized test profile\n";
    return 1;
}
#else
enum class ResourceResult {
    expected_failure,
    setup_failed,
    control_failed,
    unexpected_exception,
    no_failure,
};

bool set_memory_limit(rlim_t stack_size) {
    constexpr rlim_t overhead = 256 * 1024;
    constexpr rlim_t max_stack_size = 64 * 1024 * 1024;
    if (stack_size == 0 || stack_size > max_stack_size) return false;
    const rlim_t headroom = 2 * stack_size + overhead;
    rlim_t pages = 0;
    const long page_size = ::sysconf(_SC_PAGESIZE);
    std::ifstream statm("/proc/self/statm");
    if (!(statm >> pages) || pages == 0 || page_size <= 0) return false;
    statm.close();
    const auto page_bytes = static_cast<rlim_t>(page_size);
    if (pages > (std::numeric_limits<rlim_t>::max() - headroom) / page_bytes) return false;

    rlimit limit{};
    if (::getrlimit(RLIMIT_AS, &limit) != 0) {
        std::perror("getrlimit(RLIMIT_AS)");
        return false;
    }
    const rlim_t cap = pages * page_bytes + headroom;
    if (limit.rlim_cur != RLIM_INFINITY && limit.rlim_cur <= cap) {
        std::cerr << "inherited address-space limit leaves insufficient headroom for the fixture\n";
        return false;
    }
    limit.rlim_cur = cap;
    if (::setrlimit(RLIMIT_AS, &limit) != 0) {
        std::perror("setrlimit(RLIMIT_AS)");
        return false;
    }
    return true;
}

ResourceResult test_resource_failure() {
    try {
        std::size_t stack_size = 0;
        // Measure the stack of a normal worker on this host before setting the cap.
        std::thread measure([&stack_size] {
            pthread_attr_t attributes;
            if (::pthread_getattr_np(::pthread_self(), &attributes) == 0) {
                (void)::pthread_attr_getstacksize(&attributes, &stack_size);
                (void)::pthread_attr_destroy(&attributes);
            }
        });
        measure.join();
        if (!set_memory_limit(static_cast<rlim_t>(stack_size))) return ResourceResult::setup_failed;
    } catch (const std::exception& error) {
        std::cerr << "resource setup: " << error.what() << '\n';
        return ResourceResult::setup_failed;
    }

    try {
        ThreadPool control(2);
        control.submit([] {}).get();
    } catch (const std::exception& error) {
        std::cerr << "positive control: " << error.what() << '\n';
        return ResourceResult::control_failed;
    }

    // The measured stack allowance fits a few workers, including cached stacks.
    constexpr std::size_t worker_limit = 32;
    try {
        ThreadPool excessive(worker_limit);
    } catch (const std::system_error& error) {
        if (error.code() == std::errc::resource_unavailable_try_again) {
            return ResourceResult::expected_failure;
        }
        std::cerr << "unexpected system error: " << error.what() << '\n';
        return ResourceResult::unexpected_exception;
    } catch (const std::exception& error) {
        std::cerr << "unexpected exception: " << error.what() << '\n';
        return ResourceResult::unexpected_exception;
    } catch (...) {
        return ResourceResult::unexpected_exception;
    }
    return ResourceResult::no_failure;
}

int run_resource_test() {
    const pid_t child = fork();
    if (child < 0) {
        std::perror("fork");
        return 1;
    }
    if (child == 0) _exit(static_cast<int>(test_resource_failure()));

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    int status = 0;
    for (;;) {
        const pid_t waited = ::waitpid(child, &status, WNOHANG);
        if (waited == child) break;
        if (waited < 0 && errno != EINTR) {
            std::perror("waitpid");
            return 1;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            std::cerr << "thread pool resource child timed out\n";
            if (::kill(child, SIGKILL) != 0 && errno != ESRCH) std::perror("kill");
            pid_t reaped;
            do {
                reaped = ::waitpid(child, &status, 0);
            } while (reaped < 0 && errno == EINTR);
            if (reaped < 0) std::perror("waitpid after timeout");
            return 1;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (WIFSIGNALED(status)) {
        std::cerr << "thread pool resource child terminated by signal " << WTERMSIG(status) << '\n';
        return 1;
    }
    if (!WIFEXITED(status)) {
        std::cerr << "thread pool resource child did not exit normally\n";
        return 1;
    }
    switch (static_cast<ResourceResult>(WEXITSTATUS(status))) {
    case ResourceResult::expected_failure:
        std::cout << "thread pool resource control passed and observed expected EAGAIN under RLIMIT_AS\n";
        return 0;
    case ResourceResult::setup_failed:
        std::cerr << "thread pool resource limit setup failed\n";
        break;
    case ResourceResult::control_failed:
        std::cerr << "thread pool creation under the limit failed its positive control\n";
        break;
    case ResourceResult::unexpected_exception:
        std::cerr << "thread pool resource child caught an unexpected exception\n";
        break;
    case ResourceResult::no_failure:
        std::cerr << "thread pool unexpectedly created all workers under the address-space limit\n";
        break;
    default:
        std::cerr << "thread pool resource child exited with status " << WEXITSTATUS(status) << '\n';
        break;
    }
    return 1;
}

#endif

} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--resource-failure") return run_resource_test();
    if (argc != 1) {
        std::cerr << "usage: thread_pool_tests [--resource-failure]\n";
        return 1;
    }
    ThreadPool pool(4);
    for (int pass = 0; pass < 200; ++pass) {
        std::atomic<int> finished{0};
        for (int i = 0; i < 50; ++i) pool.submit([&finished] { ++finished; });
        pool.wait();
        if (finished != 50) { std::cerr << "wait returned before all tasks finished\n"; return 1; }
    }
    auto failure = pool.submit([]() -> int { throw std::runtime_error("expected"); });
    pool.wait();
    try { failure.get(); return 1; } catch (const std::runtime_error&) {}
    std::weak_ptr<int> observer;
    {
        auto token = std::make_shared<int>(7);
        observer = token;
        pool.submit([held = std::move(token)]() { (void)*held; });
    }
    pool.wait();
    if (!observer.expired()) {
        std::cerr << "wait returned before task functor and captures were destroyed\n";
        return 1;
    }
    std::cout << "thread pool completion and exception checks passed\n";
}

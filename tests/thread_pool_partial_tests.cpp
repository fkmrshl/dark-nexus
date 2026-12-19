#include <iostream>

#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || \
    __has_feature(memory_sanitizer) || __has_feature(hwaddress_sanitizer)
#define PARTIAL_POOL_HAS_MEMORY_RUNTIME
#endif
#endif

#if defined(DARK_NEXUS_TEST_HAS_MEMORY_RUNTIME) || defined(__SANITIZE_ADDRESS__) || \
    defined(__SANITIZE_THREAD__) || defined(__SANITIZE_HWADDRESS__) || defined(PARTIAL_POOL_HAS_MEMORY_RUNTIME)

int main() {
    std::cerr << "thread_pool_partial_creation requires a build without pthread sanitizer interception\n";
    return 1;
}

#else

#include "thread_pool.hpp"
#include <cerrno>
#include <cstdio>
#include <dlfcn.h>
#include <pthread.h>
#include <string_view>
#include <system_error>

namespace {

enum class Fault {
    second_create,
    first_create,
    wrong_create_error,
    unobserved_join,
    join_error,
};

struct Attempt {
    Fault fault = Fault::second_create;
    unsigned create_calls = 0;
    unsigned created = 0;
    unsigned injected_at = 0;
    pthread_t worker{};
    unsigned join_calls = 0;
    unsigned joined = 0;
    bool propagated_eagain = false;
};

thread_local Attempt* active_attempt = nullptr;

struct ObserveAttempt {
    explicit ObserveAttempt(Attempt& attempt) { active_attempt = &attempt; }
    ~ObserveAttempt() { active_attempt = nullptr; }
    ObserveAttempt(const ObserveAttempt&) = delete;
    ObserveAttempt& operator=(const ObserveAttempt&) = delete;
};

} // namespace

extern "C" int pthread_create(pthread_t* thread, const pthread_attr_t* attributes,
                              void* (*start)(void*), void* argument) noexcept {
    // Interpose calls from the shared C++ runtime, even though its references are
    // not part of this executable's link-time input.
    static const auto real_create =
        reinterpret_cast<decltype(&::pthread_create)>(::dlsym(RTLD_NEXT, "pthread_create"));
    if (real_create == nullptr) return ENOSYS;

    Attempt* const attempt = active_attempt;
    if (attempt != nullptr) {
        ++attempt->create_calls;
        const unsigned fail_on = attempt->fault == Fault::first_create ? 1U : 2U;
        if (attempt->create_calls == fail_on) {
            attempt->injected_at = fail_on;
            return attempt->fault == Fault::wrong_create_error ? EINVAL : EAGAIN;
        }
    }

    const int result = real_create(thread, attributes, start, argument);
    if (attempt != nullptr && result == 0) {
        ++attempt->created;
        attempt->worker = *thread;
    }
    return result;
}

extern "C" int pthread_join(pthread_t thread, void** value) {
    static const auto real_join =
        reinterpret_cast<decltype(&::pthread_join)>(::dlsym(RTLD_NEXT, "pthread_join"));
    if (real_join == nullptr) return ENOSYS;

    Attempt* const attempt = active_attempt;
    if (attempt == nullptr) return real_join(thread, value);

    ++attempt->join_calls;
    const bool created_worker = attempt->created == 1 && ::pthread_equal(thread, attempt->worker) != 0;
    if (created_worker && attempt->fault == Fault::join_error) {
        std::fputs("negative control: returning EINVAL from pthread_join for the created worker\n", stderr);
        return EINVAL;
    }
    const int result = real_join(thread, value);
    if (result == 0 && created_worker && attempt->fault != Fault::unobserved_join) ++attempt->joined;
    return result;
}

int main(int argc, char** argv) {
    Attempt attempt;
    if (argc == 2) {
        const std::string_view mode(argv[1]);
        if (mode == "--fail-first") {
            attempt.fault = Fault::first_create;
        } else if (mode == "--wrong-create-error") {
            attempt.fault = Fault::wrong_create_error;
        } else if (mode == "--unobserved-join") {
            attempt.fault = Fault::unobserved_join;
        } else if (mode == "--join-error") {
            attempt.fault = Fault::join_error;
        } else {
            std::cerr << "unknown negative control\n";
            return 1;
        }
    } else if (argc != 1) {
        std::cerr << "expected at most one negative control\n";
        return 1;
    }

    try {
        ObserveAttempt observe(attempt);
        ThreadPool pool(2);
    } catch (const std::system_error& error) {
        attempt.propagated_eagain = error.code() == std::errc::resource_unavailable_try_again;
        if (!attempt.propagated_eagain) {
            std::cerr << "unexpected system error: " << error.what() << '\n';
        }
    } catch (const std::exception& error) {
        std::cerr << "unexpected exception type: " << error.what() << '\n';
    } catch (...) {
        std::cerr << "unexpected non-standard exception\n";
    }

    std::cout << "create_calls=" << attempt.create_calls << " created=" << attempt.created
              << " injected_at=" << attempt.injected_at << " join_calls=" << attempt.join_calls
              << " joined=" << attempt.joined << " propagated_eagain=" << attempt.propagated_eagain << '\n';
    if (attempt.create_calls != 2 || attempt.created != 1 || attempt.injected_at != 2 ||
        attempt.join_calls != 1 || attempt.joined != 1 || !attempt.propagated_eagain) {
        std::cerr << "partial ThreadPool creation and cleanup were not confirmed\n";
        return 1;
    }
    return 0;
}

#endif

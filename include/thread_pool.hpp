#pragma once

#include <thread>
#include <mutex>
#include <atomic>
#include <future>
#include <queue>
#include <condition_variable>
#include <functional>
#include <vector>

class ThreadPool {
public:
    explicit ThreadPool(size_t n = std::thread::hardware_concurrency())
        : stop_(false)
    {
        if (n == 0) n = 4;
        try {
            for (size_t i = 0; i < n; ++i) {
                workers_.emplace_back([this] {
                    for (;;) {
                        std::function<void()> task;
                        {
                            std::unique_lock<std::mutex> lk(mtx_);
                            cv_.wait(lk, [this]{ return stop_ || !tasks_.empty(); });
                            if (stop_ && tasks_.empty()) return;
                            task = std::move(tasks_.front());
                            tasks_.pop();
                            active_++;
                        }
                        struct ActiveGuard {
                            int& active;
                            std::mutex& mutex;
                            std::condition_variable& cv;
                            ~ActiveGuard() {
                                std::lock_guard<std::mutex> lock(mutex);
                                active--;
                                cv.notify_all();
                            }
                        } guard{active_, mtx_, done_cv_};
                        struct TaskClear {
                            std::function<void()>& t;
                            ~TaskClear() { t = nullptr; }
                        } clear{task};
                        task();
                    }
                });
            }
        } catch (...) {
            { std::lock_guard<std::mutex> lock(mtx_); stop_ = true; }
            cv_.notify_all();
            for (auto& worker : workers_) worker.join();
            throw;
        }
    }

    template<class F, class... Args>
    auto submit(F&& f, Args&&... args)
        -> std::future<typename std::invoke_result<F,Args...>::type>
    {
        using R = typename std::invoke_result<F,Args...>::type;
        auto task = std::make_shared<std::packaged_task<R()>>(
            std::bind(std::forward<F>(f), std::forward<Args>(args)...));
        auto fut = task->get_future();
        { std::lock_guard<std::mutex> lk(mtx_); tasks_.emplace([task]{ (*task)(); }); }
        cv_.notify_one();
        return fut;
    }

    void wait() {
        std::unique_lock<std::mutex> lk(mtx_);
        done_cv_.wait(lk, [this]{ return tasks_.empty() && active_ == 0; });
    }

    ~ThreadPool() {
        { std::unique_lock<std::mutex> lk(mtx_); stop_ = true; }
        cv_.notify_all();
        for (auto& w : workers_) w.join();
    }

private:
    std::vector<std::thread> workers_;
    std::queue<std::function<void()>> tasks_;
    mutable std::mutex mtx_;
    std::condition_variable cv_, done_cv_;
    std::atomic<bool> stop_;
    int active_{0};
};

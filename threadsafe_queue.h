#pragma once
#ifndef THREADSAFE_QUEUE_H
#define THREADSAFE_QUEUE_H

#include <deque>
#include <mutex>
#include <condition_variable>
#include <atomic>
#include <cstddef>


template<typename T>
class ThreadSafeQueue {
public:
    ThreadSafeQueue(size_t max_size = 10000) : max_size_(max_size), dropped_count_(0) {}


    void push(T item) {
        {
            std::lock_guard<std::mutex> lk(m_);
            if (q_.size() >= max_size_) {

                q_.pop_front();
                ++dropped_count_;
            }
            q_.push_back(std::move(item));
        }
        cv_.notify_one();
    }


    template<typename AtomicBool>
    bool pop(T& out, AtomicBool& running) {
        std::unique_lock<std::mutex> lk(m_);
        cv_.wait(lk, [&] { return !q_.empty() || !running.load(); });
        if (q_.empty()) return false;
        out = std::move(q_.front());
        q_.pop_front();
        return true;
    }

    bool try_pop(T& out) {
        std::lock_guard<std::mutex> lk(m_);
        if (q_.empty()) return false;
        out = std::move(q_.front());
        q_.pop_front();
        return true;
    }

    void notifyAll() {
        cv_.notify_all();
    }

    size_t size() const {
        std::lock_guard<std::mutex> lk(m_);
        return q_.size();
    }

    size_t dropped_count() const { return dropped_count_.load(); }

private:
    std::deque<T> q_;
    std::mutex m_;
    std::condition_variable cv_;
    const size_t max_size_;
    std::atomic<size_t> dropped_count_;
};

#endif // THREADSAFE_QUEUE_H

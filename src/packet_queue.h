#pragma once

#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <queue>
#include <vector>

struct RawPacket {
    std::vector<uint8_t> data;
};

class PacketQueue {
public:
    void push(RawPacket pkt) {
        {
            std::lock_guard<std::mutex> lock(mtx_);
            queue_.push(std::move(pkt));
        }
        cv_.notify_one();
    }

    // Returns false when the queue is closed and empty.
    bool pop(RawPacket& out) {
        std::unique_lock<std::mutex> lock(mtx_);
        cv_.wait(lock, [this] { return !queue_.empty() || done_; });

        if (queue_.empty()) {
            return false;
        }
        out = std::move(queue_.front());
        queue_.pop();
        return true;
    }

    void close() {
        {
            std::lock_guard<std::mutex> lock(mtx_);
            done_ = true;
        }
        cv_.notify_all();
    }

private:
    std::queue<RawPacket> queue_;
    std::mutex mtx_;
    std::condition_variable cv_;
    bool done_ = false;
};
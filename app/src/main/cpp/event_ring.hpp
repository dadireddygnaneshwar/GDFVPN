#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include "common_types.hpp"

namespace netpulse {

// Lock-free Single-Producer Single-Consumer ring buffer.
// Engine thread pushes EventRecords; Kotlin drain thread pops into a reusable direct ByteBuffer.
template <size_t Capacity>
class EventRing {
    static_assert((Capacity & (Capacity - 1)) == 0, "Capacity must be a power of 2");

public:
    EventRing() = default;

    bool push(const EventRecord& rec) noexcept {
        const size_t head = head_.load(std::memory_order_relaxed);
        const size_t next = (head + 1) & kMask;
        if (next == tail_.load(std::memory_order_acquire)) {
            dropped_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        std::memcpy(&buffer_[head], &rec, sizeof(EventRecord));
        head_.store(next, std::memory_order_release);
        return true;
    }

    size_t popBatchInto(uint8_t* dst, size_t maxBytes) noexcept {
        const size_t maxRecords = maxBytes / sizeof(EventRecord);
        if (maxRecords == 0) return 0;

        size_t tail = tail_.load(std::memory_order_relaxed);
        const size_t head = head_.load(std::memory_order_acquire);
        size_t count = 0;

        while (tail != head && count < maxRecords) {
            std::memcpy(dst + count * sizeof(EventRecord), &buffer_[tail], sizeof(EventRecord));
            tail = (tail + 1) & kMask;
            ++count;
        }
        if (count > 0) {
            tail_.store(tail, std::memory_order_release);
        }
        return count;
    }

    void clear() noexcept {
        head_.store(0, std::memory_order_relaxed);
        tail_.store(0, std::memory_order_relaxed);
        dropped_.store(0, std::memory_order_relaxed);
    }

    uint64_t droppedCount() const noexcept {
        return dropped_.load(std::memory_order_relaxed);
    }

private:
    static constexpr size_t kMask = Capacity - 1;
    EventRecord buffer_[Capacity]{};
    alignas(64) std::atomic<size_t> head_{0};
    alignas(64) std::atomic<size_t> tail_{0};
    std::atomic<uint64_t> dropped_{0};
};

} // namespace netpulse

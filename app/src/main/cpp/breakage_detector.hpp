#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

namespace netpulse {

enum BreakageAlertKind : uint8_t {
    ALERT_RETRY_STORM = 1,
    ALERT_ZERO_PAYLOAD_STALL = 2,
    ALERT_HIGH_UPLOAD_ANOMALY = 3,
    ALERT_STEALTH_BEACON = 4,
};

// Fixed-size POD alert record (160 bytes) pushed to Kotlin via lock-free SPSC ring
struct BreakageAlert {
    uint64_t timestampMs;
    int32_t uid;
    uint32_t metric;       // retry count, KB uploaded, or beacon period seconds
    uint8_t kind;          // BreakageAlertKind
    uint8_t reasonCode;    // original block reason code
    uint16_t reserved;
    char domain[140];
};
static_assert(sizeof(BreakageAlert) == 160, "BreakageAlert must be 160 bytes");

template <size_t Capacity>
class AlertRing {
    static_assert((Capacity & (Capacity - 1)) == 0, "Capacity must be power of 2");

public:
    bool push(const BreakageAlert& alert) noexcept {
        const size_t head = head_.load(std::memory_order_relaxed);
        const size_t next = (head + 1) & (Capacity - 1);
        if (next == tail_.load(std::memory_order_acquire)) return false;
        std::memcpy(&buf_[head], &alert, sizeof(BreakageAlert));
        head_.store(next, std::memory_order_release);
        return true;
    }

    size_t popBatchInto(uint8_t* dst, size_t maxBytes) noexcept {
        const size_t maxCount = maxBytes / sizeof(BreakageAlert);
        if (maxCount == 0) return 0;
        size_t tail = tail_.load(std::memory_order_relaxed);
        const size_t head = head_.load(std::memory_order_acquire);
        size_t n = 0;
        while (tail != head && n < maxCount) {
            std::memcpy(dst + n * sizeof(BreakageAlert), &buf_[tail], sizeof(BreakageAlert));
            tail = (tail + 1) & (Capacity - 1);
            ++n;
        }
        if (n > 0) tail_.store(tail, std::memory_order_release);
        return n;
    }

    void clear() noexcept {
        head_.store(0, std::memory_order_relaxed);
        tail_.store(0, std::memory_order_relaxed);
    }

private:
    BreakageAlert buf_[Capacity]{};
    alignas(64) std::atomic<size_t> head_{0};
    alignas(64) std::atomic<size_t> tail_{0};
};

// Zero-alloc Foreground Stall & Frustration Detector
class BreakageDetector {
public:
    static constexpr size_t kRetrySlots = 32;
    static constexpr size_t kCooldownSlots = 64;
    static constexpr uint64_t kRetryWindowMs = 4000;
    static constexpr uint8_t kRetryThreshold = 4;
    static constexpr uint64_t kStallWindowMs = 5000;
    static constexpr uint64_t kStallMaxAllowedBytes = 4096;
    static constexpr uint64_t kCooldownMs = 15ull * 60ull * 1000ull; // 15 min per app

    void reset() noexcept;
    void setForegroundUid(int32_t uid, uint64_t nowMs) noexcept;
    int32_t foregroundUid() const noexcept { return fgUid_; }

    void onAllowedBytes(int32_t uid, uint64_t bytes) noexcept;

    // Called when a domain is blocked for uid. May return true with populated outAlert.
    bool onBlockedDomain(
        int32_t uid,
        std::string_view domain,
        uint8_t reasonCode,
        uint64_t nowMs,
        uint64_t epochMs,
        BreakageAlert& outAlert
    ) noexcept;

    // Called periodically on the worker loop (~1s / GC tick) to check zero-payload stall window.
    bool checkStall(uint64_t nowMs, uint64_t epochMs, BreakageAlert& outAlert) noexcept;

private:
    struct RetrySlot {
        bool inUse = false;
        uint8_t count = 0;
        int32_t uid = -1;
        uint64_t domainHash = 0;
        uint64_t ts[8]{};
        char domain[140]{};
    };

    struct CooldownSlot {
        bool inUse = false;
        int32_t uid = -1;
        uint64_t lastAlertMs = 0;
    };

    struct StallWatch {
        bool active = false;
        int32_t uid = -1;
        uint8_t reasonCode = 0;
        uint64_t watchUntilMs = 0;
        uint64_t allowedBytesAccum = 0;
        char domain[140]{};
    };

    bool isInCooldown(int32_t uid, uint64_t nowMs) const noexcept;
    void markCooldown(int32_t uid, uint64_t nowMs) noexcept;

    int32_t fgUid_ = -1;
    RetrySlot retries_[kRetrySlots]{};
    CooldownSlot cooldowns_[kCooldownSlots]{};
    StallWatch stall_{};
};

} // namespace netpulse

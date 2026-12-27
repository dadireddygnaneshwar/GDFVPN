#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include "common_types.hpp"

namespace netpulse {

// Fixed-size 4-way set-associative UID cache for (5-tuple -> UID) attribution.
// Eliminates per-packet JNI ConnectivityManager.getConnectionOwnerUid() lookups.
class UidCache {
public:
    static constexpr size_t kSets = 256;
    static constexpr size_t kWays = 4; // 1024 entries
    static constexpr uint64_t kTtlMs = 120000; // 2 min max lifetime

    void clear() noexcept {
        std::memset(entries_, 0, sizeof(entries_));
    }

    void put(const FlowKey& key, int32_t uid, uint64_t nowMs) noexcept {
        const size_t setIdx = FlowKeyHash{}(key) & (kSets - 1);
        Entry* set = entries_[setIdx];

        for (size_t w = 0; w < kWays; ++w) {
            if (set[w].valid && set[w].key == key) {
                set[w].uid = uid;
                set[w].lastUsedMs = nowMs;
                return;
            }
        }

        size_t victim = 0;
        uint64_t oldest = UINT64_MAX;
        for (size_t w = 0; w < kWays; ++w) {
            if (!set[w].valid) {
                victim = w;
                break;
            }
            if (set[w].lastUsedMs < oldest) {
                oldest = set[w].lastUsedMs;
                victim = w;
            }
        }
        set[victim].key = key;
        set[victim].uid = uid;
        set[victim].lastUsedMs = nowMs;
        set[victim].valid = true;
    }

    bool lookup(const FlowKey& key, uint64_t nowMs, int32_t& outUid) noexcept {
        const size_t setIdx = FlowKeyHash{}(key) & (kSets - 1);
        Entry* set = entries_[setIdx];
        for (size_t w = 0; w < kWays; ++w) {
            if (set[w].valid && set[w].key == key) {
                if (nowMs - set[w].lastUsedMs > kTtlMs) {
                    set[w].valid = false;
                    return false;
                }
                set[w].lastUsedMs = nowMs;
                outUid = set[w].uid;
                return true;
            }
        }
        return false;
    }

private:
    struct Entry {
        FlowKey key{};
        uint64_t lastUsedMs = 0;
        int32_t uid = -1;
        bool valid = false;
    };

    Entry entries_[kSets][kWays]{};
};

} // namespace netpulse

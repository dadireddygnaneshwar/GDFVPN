#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include "common_types.hpp"

namespace netpulse {

// Fixed-size 4-way set-associative UID cache for (5-tuple -> UID) attribution
// PLUS a short-lived (localPort, proto) -> UID fallback cache for rapid UDP/QUIC bursts
// where sockets close before ConnectivityManager IPC returns.
// Never caches negative (-1) lookups for long intervals (prevents 2-min Unattributed pinning).
class UidCache {
public:
    static constexpr size_t kSets = 256;
    static constexpr size_t kWays = 4; // 1024 5-tuple entries
    static constexpr uint64_t kFlowTtlMs = 120000;   // 2 min for valid UIDs
    static constexpr uint64_t kPortTtlMs = 15000;    // 15s for rapid localPort burst fallback
    static constexpr size_t kPortSlots = 256;

    void clear() noexcept {
        for (auto& set : entries_) {
            for (auto& e : set) e = Entry{};
        }
        for (auto& p : portCache_) p = PortEntry{};
    }

    void put(const FlowKey& key, int32_t uid, uint64_t nowMs) noexcept {
        // Only store valid resolved UIDs so transient misses never poison the 5-tuple cache.
        if (uid < 0) return;

        const size_t setIdx = FlowKeyHash{}(key) & (kSets - 1);
        Entry* set = entries_[setIdx];

        for (size_t w = 0; w < kWays; ++w) {
            if (set[w].valid && set[w].key == key) {
                set[w].uid = uid;
                set[w].lastUsedMs = nowMs;
                putPortHint(key.srcPort, key.protocol, uid, nowMs);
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

        putPortHint(key.srcPort, key.protocol, uid, nowMs);
    }

    bool lookup(const FlowKey& key, uint64_t nowMs, int32_t& outUid) noexcept {
        const size_t setIdx = FlowKeyHash{}(key) & (kSets - 1);
        Entry* set = entries_[setIdx];
        for (size_t w = 0; w < kWays; ++w) {
            if (set[w].valid && set[w].key == key) {
                if (nowMs >= set[w].lastUsedMs && (nowMs - set[w].lastUsedMs) > kFlowTtlMs) {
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

    bool lookupPortHint(uint16_t localPort, uint8_t proto, uint64_t nowMs, int32_t& outUid) const noexcept {
        if (localPort == 0) return false;
        const size_t idx = ((uint32_t(localPort) * 2654435761u) ^ uint32_t(proto)) & (kPortSlots - 1);
        const PortEntry& e = portCache_[idx];
        if (e.valid && e.localPort == localPort && e.proto == proto &&
            nowMs >= e.lastUsedMs && (nowMs - e.lastUsedMs) <= kPortTtlMs) {
            outUid = e.uid;
            return true;
        }
        return false;
    }

private:
    void putPortHint(uint16_t localPort, uint8_t proto, int32_t uid, uint64_t nowMs) noexcept {
        if (localPort == 0 || uid < 0) return;
        const size_t idx = ((uint32_t(localPort) * 2654435761u) ^ uint32_t(proto)) & (kPortSlots - 1);
        PortEntry& e = portCache_[idx];
        e.localPort = localPort;
        e.proto = proto;
        e.uid = uid;
        e.lastUsedMs = nowMs;
        e.valid = true;
    }

    struct Entry {
        FlowKey key{};
        uint64_t lastUsedMs = 0;
        int32_t uid = -1;
        bool valid = false;
    };

    struct PortEntry {
        uint64_t lastUsedMs = 0;
        int32_t uid = -1;
        uint16_t localPort = 0;
        uint8_t proto = 0;
        bool valid = false;
    };

    Entry entries_[kSets][kWays]{};
    PortEntry portCache_[kPortSlots]{};
};

} // namespace netpulse

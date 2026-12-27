#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include "common_types.hpp"

namespace netpulse {

// Fixed-size zero-allocation reverse-DNS LRU cache (IP -> (domain, expiresAtMs)).
// Supports TTL expiry and IPv4-mapped IPv6 normalization.
class ReverseDnsCache {
public:
    static constexpr size_t kSets = 256;
    static constexpr size_t kWays = 4; // 1024 entries total (~168 KB)

    void clear() noexcept {
        std::memset(entries_, 0, sizeof(entries_));
    }

    void put(
        const uint8_t rawIp[16],
        bool rawIsIpv6,
        const char* domain,
        size_t domainLen,
        uint64_t nowMs,
        uint32_t ttlSec = 120
    ) noexcept {
        if (domain == nullptr || domainLen == 0) return;
        uint8_t ip[16]{};
        bool isIpv6 = false;
        normalizeIp(rawIp, rawIsIpv6, ip, isIpv6);

        const uint64_t ttlMs = static_cast<uint64_t>(ttlSec < 10 ? 10 : (ttlSec > 3600 ? 3600 : ttlSec)) * 1000ull;
        const uint64_t expiresAt = nowMs + ttlMs;

        const size_t setIdx = hashIp(ip, isIpv6) & (kSets - 1);
        Entry* set = entries_[setIdx];

        for (size_t w = 0; w < kWays; ++w) {
            if (set[w].valid && set[w].isIpv6 == isIpv6 &&
                std::memcmp(set[w].ip, ip, isIpv6 ? 16 : 4) == 0) {
                copyCStr(set[w].domain, sizeof(set[w].domain), domain, domainLen);
                set[w].expiresAtMs = expiresAt;
                set[w].seq = ++seqCounter_;
                return;
            }
        }

        size_t victim = 0;
        uint32_t oldestSeq = UINT32_MAX;
        for (size_t w = 0; w < kWays; ++w) {
            if (!set[w].valid || nowMs > set[w].expiresAtMs) {
                victim = w;
                break;
            }
            if (set[w].seq < oldestSeq) {
                oldestSeq = set[w].seq;
                victim = w;
            }
        }

        set[victim].valid = true;
        set[victim].isIpv6 = isIpv6;
        std::memcpy(set[victim].ip, ip, 16);
        copyCStr(set[victim].domain, sizeof(set[victim].domain), domain, domainLen);
        set[victim].expiresAtMs = expiresAt;
        set[victim].seq = ++seqCounter_;
    }

    bool lookup(const uint8_t rawIp[16], bool rawIsIpv6, uint64_t nowMs, char out[128]) const noexcept {
        uint8_t ip[16]{};
        bool isIpv6 = false;
        normalizeIp(rawIp, rawIsIpv6, ip, isIpv6);

        const size_t setIdx = hashIp(ip, isIpv6) & (kSets - 1);
        const Entry* set = entries_[setIdx];
        for (size_t w = 0; w < kWays; ++w) {
            if (set[w].valid && set[w].isIpv6 == isIpv6 &&
                std::memcmp(set[w].ip, ip, isIpv6 ? 16 : 4) == 0) {
                if (nowMs > set[w].expiresAtMs) {
                    out[0] = '\0';
                    return false;
                }
                std::memcpy(out, set[w].domain, 128);
                return true;
            }
        }
        out[0] = '\0';
        return false;
    }

private:
    struct Entry {
        uint8_t ip[16];
        char domain[128];
        uint64_t expiresAtMs;
        uint32_t seq;
        bool valid;
        bool isIpv6;
    };

    static size_t hashIp(const uint8_t ip[16], bool isIpv6) noexcept {
        uint32_t h = 2166136261u;
        const size_t n = isIpv6 ? 16 : 4;
        for (size_t i = 0; i < n; ++i) {
            h ^= ip[i];
            h *= 16777619u;
        }
        return h;
    }

    Entry entries_[kSets][kWays]{};
    uint32_t seqCounter_ = 0;
};

} // namespace netpulse

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include "common_types.hpp"

namespace netpulse {

// Fixed-size zero-allocation reverse-DNS cache (IP -> domain name).
// Uses simple clock/ring replacement with O(1) hashed bucket lookup (4-way associative).
class ReverseDnsCache {
public:
    static constexpr size_t kSets = 256;
    static constexpr size_t kWays = 4; // 1024 entries total (~150 KB)

    void clear() noexcept {
        std::memset(entries_, 0, sizeof(entries_));
    }

    void put(const uint8_t ip[16], bool isIpv6, const char* domain, size_t domainLen) noexcept {
        if (domain == nullptr || domainLen == 0) return;
        const size_t setIdx = hashIp(ip, isIpv6) & (kSets - 1);
        Entry* set = entries_[setIdx];

        // Update existing entry if present
        for (size_t w = 0; w < kWays; ++w) {
            if (set[w].valid && set[w].isIpv6 == isIpv6 &&
                std::memcmp(set[w].ip, ip, isIpv6 ? 16 : 4) == 0) {
                copyCStr(set[w].domain, sizeof(set[w].domain), domain, domainLen);
                set[w].seq = ++seqCounter_;
                return;
            }
        }

        // Replace empty or oldest entry in set
        size_t victim = 0;
        uint32_t oldestSeq = UINT32_MAX;
        for (size_t w = 0; w < kWays; ++w) {
            if (!set[w].valid) {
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
        std::memset(set[victim].ip, 0, 16);
        std::memcpy(set[victim].ip, ip, isIpv6 ? 16 : 4);
        copyCStr(set[victim].domain, sizeof(set[victim].domain), domain, domainLen);
        set[victim].seq = ++seqCounter_;
    }

    bool lookup(const uint8_t ip[16], bool isIpv6, char out[128]) const noexcept {
        const size_t setIdx = hashIp(ip, isIpv6) & (kSets - 1);
        const Entry* set = entries_[setIdx];
        for (size_t w = 0; w < kWays; ++w) {
            if (set[w].valid && set[w].isIpv6 == isIpv6 &&
                std::memcmp(set[w].ip, ip, isIpv6 ? 16 : 4) == 0) {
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

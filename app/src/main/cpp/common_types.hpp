#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>

namespace netpulse {

enum NetworkType : uint8_t {
    NET_OFFLINE = 0,
    NET_WIFI = 1,
    NET_CELLULAR = 2,
};

enum EngineMode : uint8_t {
    MODE_FULL_FIREWALL = 0,
    MODE_ECO_DNS_ONLY = 1,
};

enum DnsBlockMode : uint8_t {
    DNS_BLOCK_ZERO_IP = 0,
    DNS_BLOCK_NXDOMAIN = 1,
    DNS_BLOCK_REFUSED = 2,
};

enum BlockAction : uint8_t {
    ACTION_ALLOWED = 0,
    ACTION_BLOCKED_APP_WIFI = 1,
    ACTION_BLOCKED_APP_CELL = 2,
    ACTION_BLOCKED_APP_SCREEN_OFF = 3,
    ACTION_BLOCKED_SLEEP_SHIELD = 4,
    ACTION_BLOCKED_DNS_DOMAIN = 5,
    ACTION_BLOCKED_SNI_DOMAIN = 6,
    ACTION_BLOCKED_QUIC = 7,
    ACTION_BLOCKED_IPV6_LEAK = 8,
    ACTION_BLOCKED_APP_DOMAIN = 9,
};

enum ShieldCategory : uint8_t {
    CAT_NONE = 0,
    CAT_ADS = 1 << 0,
    CAT_TRACKERS = 1 << 1,
    CAT_OEM = 1 << 2,
    CAT_MALWARE = 1 << 3,
    CAT_USER_BLOCK = 1 << 4,
    CAT_USER_ALLOW = 1 << 5,
};

enum AppRuleFlag : uint8_t {
    RULE_NONE = 0,
    RULE_BLOCK_WIFI = 1 << 0,
    RULE_BLOCK_CELLULAR = 1 << 1,
    RULE_BLOCK_SCREEN_OFF = 1 << 2,
    RULE_SLEEP_EXEMPT = 1 << 3,
    RULE_BYPASS_APP = 1 << 4,
};

enum EventFlag : uint8_t {
    EVT_FLAG_NONE = 0,
    EVT_FLAG_SCREEN_OFF = 1 << 0,
    EVT_FLAG_CELLULAR = 1 << 1,
    EVT_FLAG_IPV6 = 1 << 2,
    EVT_FLAG_DNS_QUERY = 1 << 3,
    EVT_FLAG_SNI_MATCH = 1 << 4,
};

static constexpr uint8_t PROTO_ICMP = 1;
static constexpr uint8_t PROTO_TCP = 6;
static constexpr uint8_t PROTO_UDP = 17;
static constexpr uint8_t PROTO_ICMPV6 = 58;

static constexpr uint32_t VIRTUAL_DNS_IPV4 = (10u << 24) | (111u << 16) | (222u << 8) | 2u;
static constexpr uint16_t MAX_TCP_MSS = 1360;
static constexpr size_t MAX_EVENT_DOMAIN_LEN = 127;
static constexpr size_t MAX_EVENT_IP_LEN = 39;

// Fixed-size POD record (192 bytes) pushed across lock-free ring buffer to Kotlin.
struct EventRecord {
    uint64_t timestampMs;
    int32_t uid;
    uint32_t bytes;
    uint16_t srcPort;
    uint16_t dstPort;
    uint8_t protocol;
    uint8_t action;
    uint8_t category;
    uint8_t flags;
    char dstIp[40];
    char domain[128];
};

static_assert(sizeof(EventRecord) == 192, "EventRecord layout must match Kotlin ByteBuffer decoder");

struct FlowKey {
    uint8_t srcIp[16];
    uint8_t dstIp[16];
    uint16_t srcPort;
    uint16_t dstPort;
    uint8_t protocol;
    uint8_t isIpv6;
    uint16_t pad;

    bool operator==(const FlowKey& other) const noexcept {
        return std::memcmp(this, &other, sizeof(FlowKey)) == 0;
    }
};

struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const noexcept {
        uint64_t h = 14695981039346656037ull;
        const auto* bytes = reinterpret_cast<const uint8_t*>(&k);
        for (size_t i = 0; i < sizeof(FlowKey); ++i) {
            h ^= bytes[i];
            h *= 1099511628211ull;
        }
        return static_cast<size_t>(h);
    }
};

inline uint64_t readU64Be(const uint8_t* p) noexcept {
    return (uint64_t(p[0]) << 56) | (uint64_t(p[1]) << 48) |
           (uint64_t(p[2]) << 40) | (uint64_t(p[3]) << 32) |
           (uint64_t(p[4]) << 24) | (uint64_t(p[5]) << 16) |
           (uint64_t(p[6]) << 8)  |  uint64_t(p[7]);
}

inline uint32_t readU32Be(const uint8_t* p) noexcept {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8)  |  uint32_t(p[3]);
}

inline uint16_t readU16Be(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | uint16_t(p[1]));
}

inline void writeU32Be(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

inline void writeU16Be(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

inline void copyCStr(char* dst, size_t dstCap, const char* src, size_t srcLen) noexcept {
    if (dstCap == 0) return;
    size_t n = srcLen < (dstCap - 1) ? srcLen : (dstCap - 1);
    if (n > 0 && src != nullptr) {
        std::memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

inline void formatIpAddress(const uint8_t ip[16], bool isIpv6, char out[40]) noexcept {
    if (!isIpv6) {
        const unsigned a = ip[0], b = ip[1], c = ip[2], d = ip[3];
        char* p = out;
        auto writeOctet = [&p](unsigned v) {
            if (v >= 100) {
                *p++ = static_cast<char>('0' + (v / 100));
                v %= 100;
                *p++ = static_cast<char>('0' + (v / 10));
                *p++ = static_cast<char>('0' + (v % 10));
            } else if (v >= 10) {
                *p++ = static_cast<char>('0' + (v / 10));
                *p++ = static_cast<char>('0' + (v % 10));
            } else {
                *p++ = static_cast<char>('0' + v);
            }
        };
        writeOctet(a); *p++ = '.';
        writeOctet(b); *p++ = '.';
        writeOctet(c); *p++ = '.';
        writeOctet(d); *p = '\0';
    } else {
        static constexpr char kHex[] = "0123456789abcdef";
        char* p = out;
        for (int i = 0; i < 8; ++i) {
            if (i > 0) *p++ = ':';
            uint16_t group = readU16Be(ip + i * 2);
            bool started = false;
            for (int s = 12; s >= 0; s -= 4) {
                uint8_t nib = static_cast<uint8_t>((group >> s) & 0xFu);
                if (nib != 0 || started || s == 0) {
                    *p++ = kHex[nib];
                    started = true;
                }
            }
        }
        *p = '\0';
    }
}

struct EngineStats {
    uint64_t packetsIn;
    uint64_t packetsOut;
    uint64_t bytesAllowed;
    uint64_t bytesBlocked;
    uint64_t allowedFlows;
    uint64_t blockedFlows;
    uint64_t ghostPings;
    uint64_t dnsBlocked;
    uint64_t sniBlocked;
    uint64_t droppedEvents;
    uint64_t activeTcp;
    uint64_t activeUdp;
};

} // namespace netpulse

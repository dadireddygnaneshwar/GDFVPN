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
    MODE_LITE_BLACKHOLE = 2,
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
    ACTION_BLOCKED_STRICT_DNS = 10,
    ACTION_BLOCKED_DGA = 11,
    ACTION_BLOCKED_TIER3_STRICT = 12,
};

enum DecisionReason : uint8_t {
    REASON_NONE = 0,
    REASON_ALLOWED_NORMAL = 1,
    REASON_TIER0_CRITICAL_ALLOW = 2,
    REASON_FIRST_PARTY_SAFE = 3,
    REASON_TIER1_PURE_AD = 4,
    REASON_TIER2_THIRD_PARTY = 5,
    REASON_TIER3_STRICT = 6,
    REASON_CNAME_CLOAK = 7,
    REASON_SELF_HEALED = 8,
    REASON_APP_POLICY = 9,
    REASON_USER_BLOCK = 10,
    REASON_USER_ALLOW = 11,
    REASON_QUIC_DOWNGRADE = 12,
    REASON_STRICT_DNS = 13,
    REASON_DRAIN_SURVIVED = 14,
    REASON_SLEEP_MEDIA_SAFE = 15,
    REASON_SLEEP_CALL_SAFE = 16,
    REASON_SUSPECT_DGA = 17,
    REASON_STEALTH_BEACON = 18,
    REASON_HIGH_UPLOAD = 19,
    REASON_OBSERVE_ONLY = 20,
};

enum AnomalyFlag : uint8_t {
    ANOM_NONE = 0,
    ANOM_SUSPECT_DGA = 1 << 0,
    ANOM_STEALTH_BEACON = 1 << 1,
    ANOM_HIGH_UPLOAD = 1 << 2,
    ANOM_FIRST_PARTY = 1 << 3,
    ANOM_THIRD_PARTY = 1 << 4,
    ANOM_SELF_HEALED = 1 << 5,
    ANOM_DRAIN_TRANSFER = 1 << 6,
    ANOM_OS_PUSH = 1 << 7,
};

enum ShieldCategory : uint8_t {
    CAT_NONE = 0,
    CAT_ADS = 1 << 0,
    CAT_TRACKERS = 1 << 1,   // Analytics
    CAT_OEM = 1 << 2,        // OEM Telemetry
    CAT_MALWARE = 1 << 3,    // Malware / Crypto
    CAT_SOCIAL = 1 << 4,     // Social Trackers
    CAT_USER_BLOCK = 1 << 5,
    CAT_USER_ALLOW = 1 << 6,
};

static constexpr uint8_t SHIELD_ALL_MASK = 0x1Fu;

enum AppRuleFlag : uint8_t {
    RULE_NONE = 0,
    RULE_BLOCK_WIFI = 1 << 0,
    RULE_BLOCK_CELLULAR = 1 << 1,
    RULE_BLOCK_SCREEN_OFF = 1 << 2,
    RULE_SLEEP_EXEMPT = 1 << 3,
    RULE_BYPASS_APP = 1 << 4,
    RULE_OBSERVE_MODE = 1 << 5,
    RULE_STRICT_PROFILE = 1 << 6,
    RULE_OFFLINE_JAIL = 1 << 7,
};

enum EventFlag : uint8_t {
    EVT_FLAG_NONE = 0,
    EVT_FLAG_SCREEN_OFF = 1 << 0,
    EVT_FLAG_CELLULAR = 1 << 1,
    EVT_FLAG_IPV6 = 1 << 2,
    EVT_FLAG_DNS_QUERY = 1 << 3,
    EVT_FLAG_SNI_MATCH = 1 << 4,
    EVT_FLAG_CNAME_BLOCK = 1 << 5,
    EVT_FLAG_OBSERVE = 1 << 6,
};

static constexpr uint8_t PROTO_ICMP = 1;
static constexpr uint8_t PROTO_TCP = 6;
static constexpr uint8_t PROTO_UDP = 17;
static constexpr uint8_t PROTO_ICMPV6 = 58;

static constexpr uint32_t VIRTUAL_DNS_IPV4 = (10u << 24) | (111u << 16) | (222u << 8) | 2u;
static constexpr uint16_t MAX_TCP_MSS = 1360;
static constexpr size_t MAX_EVENT_DOMAIN_LEN = 127;
static constexpr size_t MAX_EVENT_IP_LEN = 39;

// Never apply blanket Wi-Fi/Mobile/Screen-Off blackouts to critical OS UIDs
// (0=root, 1000=system, 1001=radio/IMS/VoWiFi, 1051=netd/dns, 1073=network_stack)
inline bool isProtectedSystemUid(int32_t uid) noexcept {
    return uid == 0 || uid == 1000 || uid == 1001 || uid == 1051 || uid == 1073;
}

// Fixed-size POD record (208 bytes) pushed across lock-free ring buffer to Kotlin.
struct EventRecord {
    uint64_t timestampMs;     // 0
    int32_t uid;              // 8
    uint32_t bytes;           // 12
    uint16_t srcPort;         // 16
    uint16_t dstPort;         // 18
    uint8_t protocol;         // 20
    uint8_t action;           // 21
    uint8_t category;         // 22
    uint8_t flags;            // 23
    char dstIp[40];           // 24
    char domain[128];         // 64
    uint8_t reasonCode;       // 192
    uint8_t anomalyFlags;     // 193
    uint8_t dgaScore;         // 194
    uint8_t tier;             // 195 (0..3 or 0xFF unlisted)
    uint16_t callerEntityId;  // 196
    uint16_t domainEntityId;  // 198
    uint16_t asnOrgIdx;       // 200
    uint16_t beaconPeriodSec; // 202
    uint32_t extraMeta;       // 204
};

static_assert(sizeof(EventRecord) == 208, "EventRecord layout must match Kotlin ByteBuffer decoder");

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

inline bool isIpv4MappedIpv6(const uint8_t ip[16]) noexcept {
    for (int i = 0; i < 10; ++i) {
        if (ip[i] != 0) return false;
    }
    return ip[10] == 0xFFu && ip[11] == 0xFFu;
}

inline void normalizeIp(const uint8_t inIp[16], bool inIsIpv6, uint8_t outIp[16], bool& outIsIpv6) noexcept {
    std::memset(outIp, 0, 16);
    if (inIsIpv6 && isIpv4MappedIpv6(inIp)) {
        std::memcpy(outIp, inIp + 12, 4);
        outIsIpv6 = false;
    } else if (inIsIpv6) {
        std::memcpy(outIp, inIp, 16);
        outIsIpv6 = true;
    } else {
        std::memcpy(outIp, inIp, 4);
        outIsIpv6 = false;
    }
}

inline bool isPublicDohBootstrapIp(const uint8_t rawIp[16], bool rawIsIpv6) noexcept {
    uint8_t ip[16]{};
    bool isIpv6 = false;
    normalizeIp(rawIp, rawIsIpv6, ip, isIpv6);

    if (!isIpv6) {
        const uint32_t v = readU32Be(ip);
        switch (v) {
            case 0x01010101u: // 1.1.1.1 Cloudflare
            case 0x01000001u: // 1.0.0.1 Cloudflare
            case 0x08080808u: // 8.8.8.8 Google
            case 0x08080404u: // 8.8.4.4 Google
            case 0x09090909u: // 9.9.9.9 Quad9
            case 0x95707070u: // 149.112.112.112 Quad9
            case 0x5E8C0E0Eu: // 94.140.14.14 AdGuard
            case 0x5E8C0F0Fu: // 94.140.15.15 AdGuard
            case 0x2D5A1C00u: // 45.90.28.0 NextDNS
            case 0x2D5A1E00u: // 45.90.30.0 NextDNS
            case 0xD043DEDEul: // 208.67.222.222 OpenDNS
            case 0xD043DCDCul: // 208.67.220.220 OpenDNS
                return true;
            default:
                return false;
        }
    }

    static constexpr uint8_t kDohV6[][16] = {
        {0x26,0x06,0x47,0x00,0x47,0x00,0,0,0,0,0,0,0,0,0x11,0x11},
        {0x26,0x06,0x47,0x00,0x47,0x00,0,0,0,0,0,0,0,0,0x10,0x01},
        {0x20,0x01,0x48,0x60,0x48,0x60,0,0,0,0,0,0,0,0,0x88,0x88},
        {0x20,0x01,0x48,0x60,0x48,0x60,0,0,0,0,0,0,0,0,0x88,0x44},
        {0x26,0x20,0x00,0xfe,0,0,0,0,0,0,0,0,0,0,0x00,0xfe},
        {0x26,0x20,0x00,0xfe,0,0,0,0,0,0,0,0,0,0,0x00,0x09},
        {0x2a,0x10,0x50,0xc0,0,0,0,0,0,0,0,0,0x0a,0xd1,0x00,0xff},
        {0x2a,0x10,0x50,0xc0,0,0,0,0,0,0,0,0,0x0a,0xd2,0x00,0xff},
    };
    for (const auto& cand : kDohV6) {
        if (std::memcmp(ip, cand, 16) == 0) return true;
    }
    return false;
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
    uint8_t normIp[16]{};
    bool normV6 = false;
    normalizeIp(ip, isIpv6, normIp, normV6);
    if (!normV6) {
        const unsigned a = normIp[0], b = normIp[1], c = normIp[2], d = normIp[3];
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
            uint16_t group = readU16Be(normIp + i * 2);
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
    uint64_t firstPartyAllowed;
    uint64_t tier0Allowed;
    uint64_t dgaFlagged;
    uint64_t beaconsDetected;
};

} // namespace netpulse

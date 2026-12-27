#pragma once

#include <cstddef>
#include <cstdint>
#include "common_types.hpp"

namespace netpulse {

static constexpr uint16_t DNS_TYPE_A = 1;
static constexpr uint16_t DNS_TYPE_CNAME = 5;
static constexpr uint16_t DNS_TYPE_AAAA = 28;
static constexpr uint16_t DNS_TYPE_SVCB = 64;
static constexpr uint16_t DNS_TYPE_HTTPS = 65;

struct DnsQuery {
    uint16_t txId = 0;
    uint16_t flags = 0;
    uint16_t qdCount = 0;
    uint16_t qType = 0;
    uint16_t qClass = 0;
    size_t questionEndOffset = 0;
    char domain[256]{};
    size_t domainLen = 0;
    bool valid = false;
};

struct DnsAnswerIp {
    uint8_t ip[16]{};
    bool isIpv6 = false;
};

struct DnsParsedResponse {
    uint16_t txId = 0;
    char queryDomain[256]{};
    size_t queryDomainLen = 0;
    DnsAnswerIp ips[8]{};
    size_t ipCount = 0;
    char cnames[4][256]{};
    size_t cnameCount = 0;
    bool valid = false;
};

bool parseDnsQuery(const uint8_t* pkt, size_t len, DnsQuery& out) noexcept;

// Synthesizes a blocked DNS response into outBuf (must be >= 512 bytes).
// Returns byte length written, or 0 on error.
size_t buildBlockedDnsResponse(
    const uint8_t* queryPkt,
    size_t queryLen,
    const DnsQuery& query,
    DnsBlockMode mode,
    uint8_t* outBuf,
    size_t outCap
) noexcept;

bool parseDnsResponse(const uint8_t* pkt, size_t len, DnsParsedResponse& out) noexcept;

} // namespace netpulse

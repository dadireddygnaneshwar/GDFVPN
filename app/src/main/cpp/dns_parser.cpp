#include "dns_parser.hpp"

#include <cstring>

namespace netpulse {

namespace {

inline char lowerAscii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c + 32);
    return c;
}

bool decodeDnsName(
    const uint8_t* pkt,
    size_t len,
    size_t startOffset,
    char out[256],
    size_t& outLen,
    size_t& endOffsetAfterName
) noexcept {
    if (startOffset >= len) return false;

    size_t pos = startOffset;
    size_t outPos = 0;
    bool jumped = false;
    int jumps = 0;
    endOffsetAfterName = 0;

    while (true) {
        if (pos >= len) return false;
        const uint8_t labelLen = pkt[pos];

        if (labelLen == 0) {
            if (!jumped) {
                endOffsetAfterName = pos + 1;
            }
            out[outPos] = '\0';
            outLen = outPos;
            return outPos > 0 || startOffset == pos;
        }

        if ((labelLen & 0xC0u) == 0xC0u) {
            if (pos + 1 >= len) return false;
            if (++jumps > 16) return false;
            const size_t target = (size_t(labelLen & 0x3Fu) << 8) | size_t(pkt[pos + 1]);
            if (target >= len) return false;
            if (!jumped) {
                endOffsetAfterName = pos + 2;
                jumped = true;
            }
            pos = target;
            continue;
        }

        if ((labelLen & 0xC0u) != 0) return false;

        if (pos + 1 + labelLen > len) return false;
        if (outPos > 0) {
            if (outPos + 1 >= 255) return false;
            out[outPos++] = '.';
        }
        if (outPos + labelLen >= 255) return false;

        for (uint8_t i = 0; i < labelLen; ++i) {
            out[outPos++] = lowerAscii(static_cast<char>(pkt[pos + 1 + i]));
        }
        pos += 1 + labelLen;
    }
}

// Appends a compact RFC 2308 negative-caching SOA record (37 bytes total) pointing at QNAME (0xC00C)
size_t appendNegativeSoaRecord(uint8_t* out, size_t offset, size_t outCap, uint32_t ttlSec) noexcept {
    // NAME: root (1) + TYPE(2) + CLASS(2) + TTL(4) + RDLEN(2) + MNAME(1) + RNAME(1) + 5*uint32(20) = 33 bytes
    static constexpr size_t kSoaBytes = 33;
    if (offset + kSoaBytes > outCap) return 0;
    uint8_t* p = out + offset;
    p[0] = 0x00;                          // Root zone owner "."
    writeU16Be(p + 1, DNS_TYPE_SOA);
    writeU16Be(p + 3, 1);                 // IN
    writeU32Be(p + 5, ttlSec);            // TTL
    writeU16Be(p + 9, 22);                // RDLENGTH (1+1+20)
    p[11] = 0x00;                         // MNAME "."
    p[12] = 0x00;                         // RNAME "."
    writeU32Be(p + 13, 1);                // Serial
    writeU32Be(p + 17, 60);               // Refresh
    writeU32Be(p + 21, 60);               // Retry
    writeU32Be(p + 25, 60);               // Expire
    writeU32Be(p + 29, ttlSec);           // Minimum TTL
    return kSoaBytes;
}

} // namespace

bool parseDnsQuery(const uint8_t* pkt, size_t len, DnsQuery& out) noexcept {
    out = DnsQuery{};
    if (pkt == nullptr || len < 12) return false;

    const uint16_t flags = readU16Be(pkt + 2);
    if ((flags & 0x8000u) != 0 || ((flags >> 11) & 0x0Fu) != 0) return false;

    const uint16_t qdCount = readU16Be(pkt + 4);
    if (qdCount == 0) return false;

    size_t nameEnd = 0;
    size_t domainLen = 0;
    if (!decodeDnsName(pkt, len, 12, out.domain, domainLen, nameEnd)) return false;
    if (nameEnd + 4 > len) return false;

    out.txId = readU16Be(pkt);
    out.flags = flags;
    out.qdCount = qdCount;
    out.qType = readU16Be(pkt + nameEnd);
    out.qClass = readU16Be(pkt + nameEnd + 2);
    out.questionEndOffset = nameEnd + 4;
    out.domainLen = domainLen;
    out.valid = (domainLen > 0);
    return out.valid;
}

size_t buildNoDataDnsResponse(
    const uint8_t* queryPkt,
    size_t queryLen,
    const DnsQuery& query,
    uint32_t ttlSec,
    uint8_t* outBuf,
    size_t outCap
) noexcept {
    if (!query.valid || queryPkt == nullptr || outBuf == nullptr) return 0;
    if (query.questionEndOffset > queryLen || query.questionEndOffset < 12) return 0;

    const size_t baseLen = query.questionEndOffset;
    if (baseLen > outCap) return 0;

    std::memcpy(outBuf, queryPkt, baseLen);
    const uint16_t respFlags = 0x8080u | (query.flags & 0x0100u); // QR=1, RA=1, NOERROR
    writeU16Be(outBuf + 2, respFlags);
    writeU16Be(outBuf + 4, 1); // QDCOUNT = 1
    writeU16Be(outBuf + 6, 0); // ANCOUNT = 0
    writeU16Be(outBuf + 10, 0); // ARCOUNT = 0

    const size_t soaLen = appendNegativeSoaRecord(outBuf, baseLen, outCap, ttlSec);
    if (soaLen > 0) {
        writeU16Be(outBuf + 8, 1); // NSCOUNT = 1
        return baseLen + soaLen;
    }
    writeU16Be(outBuf + 8, 0);
    return baseLen;
}

size_t buildBlockedDnsResponse(
    const uint8_t* queryPkt,
    size_t queryLen,
    const DnsQuery& query,
    DnsBlockMode mode,
    uint8_t* outBuf,
    size_t outCap
) noexcept {
    if (!query.valid || queryPkt == nullptr || outBuf == nullptr) return 0;
    if (query.questionEndOffset > queryLen || query.questionEndOffset < 12) return 0;

    const size_t baseLen = query.questionEndOffset;
    if (baseLen > outCap) return 0;

    std::memcpy(outBuf, queryPkt, baseLen);
    uint16_t respFlags = 0x8080u | (query.flags & 0x0100u);

    if (mode == DNS_BLOCK_NXDOMAIN) {
        respFlags |= 3u;
        writeU16Be(outBuf + 2, respFlags);
        writeU16Be(outBuf + 4, 1);
        writeU16Be(outBuf + 6, 0);
        writeU16Be(outBuf + 10, 0);
        const size_t soaLen = appendNegativeSoaRecord(outBuf, baseLen, outCap, 60);
        writeU16Be(outBuf + 8, soaLen > 0 ? 1 : 0);
        return baseLen + soaLen;
    } else if (mode == DNS_BLOCK_REFUSED) {
        respFlags |= 5u;
        writeU16Be(outBuf + 2, respFlags);
        writeU16Be(outBuf + 4, 1);
        writeU16Be(outBuf + 6, 0);
        writeU16Be(outBuf + 8, 0);
        writeU16Be(outBuf + 10, 0);
        return baseLen;
    }

    // ZERO_IP mode: 0.0.0.0 for A, :: for AAAA, NOERROR+SOA (TTL 60s) for HTTPS/SVCB/others
    if (query.qType == DNS_TYPE_A) {
        if (baseLen + 16 > outCap) return 0;
        uint8_t* ans = outBuf + baseLen;
        ans[0] = 0xC0; ans[1] = 0x0C;
        writeU16Be(ans + 2, DNS_TYPE_A);
        writeU16Be(ans + 4, 1);
        writeU32Be(ans + 6, 60);
        writeU16Be(ans + 10, 4);
        std::memset(ans + 12, 0, 4);
        writeU16Be(outBuf + 2, respFlags);
        writeU16Be(outBuf + 4, 1);
        writeU16Be(outBuf + 6, 1);
        writeU16Be(outBuf + 8, 0);
        writeU16Be(outBuf + 10, 0);
        return baseLen + 16;
    } else if (query.qType == DNS_TYPE_AAAA) {
        if (baseLen + 28 > outCap) return 0;
        uint8_t* ans = outBuf + baseLen;
        ans[0] = 0xC0; ans[1] = 0x0C;
        writeU16Be(ans + 2, DNS_TYPE_AAAA);
        writeU16Be(ans + 4, 1);
        writeU32Be(ans + 6, 60);
        writeU16Be(ans + 10, 16);
        std::memset(ans + 12, 0, 16);
        writeU16Be(outBuf + 2, respFlags);
        writeU16Be(outBuf + 4, 1);
        writeU16Be(outBuf + 6, 1);
        writeU16Be(outBuf + 8, 0);
        writeU16Be(outBuf + 10, 0);
        return baseLen + 28;
    }

    return buildNoDataDnsResponse(queryPkt, queryLen, query, 60, outBuf, outCap);
}

size_t buildBlockedReplyFromResponse(
    const uint8_t* respPkt,
    size_t respLen,
    DnsBlockMode mode,
    uint8_t* outBuf,
    size_t outCap
) noexcept {
    if (respPkt == nullptr || respLen < 12 || outBuf == nullptr) return 0;
    const uint16_t qdCount = readU16Be(respPkt + 4);
    if (qdCount == 0) return 0;

    DnsQuery synth{};
    char tmpName[256];
    size_t tmpLen = 0;
    size_t nameEnd = 0;
    if (!decodeDnsName(respPkt, respLen, 12, tmpName, tmpLen, nameEnd)) return 0;
    if (nameEnd + 4 > respLen) return 0;

    synth.txId = readU16Be(respPkt);
    synth.flags = readU16Be(respPkt + 2) & 0x0100u; // Preserve RD only
    synth.qdCount = 1;
    synth.qType = readU16Be(respPkt + nameEnd);
    synth.qClass = readU16Be(respPkt + nameEnd + 2);
    synth.questionEndOffset = nameEnd + 4;
    copyCStr(synth.domain, sizeof(synth.domain), tmpName, tmpLen);
    synth.domainLen = tmpLen;
    synth.valid = (tmpLen > 0);

    return buildBlockedDnsResponse(respPkt, respLen, synth, mode, outBuf, outCap);
}

bool parseDnsResponse(const uint8_t* pkt, size_t len, DnsParsedResponse& out) noexcept {
    out = DnsParsedResponse{};
    if (pkt == nullptr || len < 12) return false;

    const uint16_t flags = readU16Be(pkt + 2);
    if ((flags & 0x8000u) == 0) return false;

    out.txId = readU16Be(pkt);
    const uint16_t qdCount = readU16Be(pkt + 4);
    const uint16_t anCount = readU16Be(pkt + 6);

    size_t pos = 12;
    for (uint16_t q = 0; q < qdCount; ++q) {
        char tmp[256];
        size_t tmpLen = 0;
        size_t afterName = 0;
        if (!decodeDnsName(pkt, len, pos, tmp, tmpLen, afterName)) return false;
        if (afterName + 4 > len) return false;
        if (q == 0 && tmpLen > 0) {
            copyCStr(out.queryDomain, sizeof(out.queryDomain), tmp, tmpLen);
            out.queryDomainLen = tmpLen;
        }
        pos = afterName + 4;
    }

    for (uint16_t a = 0; a < anCount; ++a) {
        char rrName[256];
        size_t rrNameLen = 0;
        size_t afterName = 0;
        if (!decodeDnsName(pkt, len, pos, rrName, rrNameLen, afterName)) break;
        if (afterName + 10 > len) break;

        const uint16_t rrType = readU16Be(pkt + afterName);
        uint32_t ttl = readU32Be(pkt + afterName + 4);
        if (ttl < 10) ttl = 10;
        if (ttl > 3600) ttl = 3600;
        const uint16_t rdLen = readU16Be(pkt + afterName + 8);
        const size_t rdataOff = afterName + 10;
        if (rdataOff + rdLen > len) break;

        if (rrType == DNS_TYPE_A && rdLen == 4 && out.ipCount < 8) {
            DnsAnswerIp& slot = out.ips[out.ipCount++];
            std::memset(slot.ip, 0, 16);
            std::memcpy(slot.ip, pkt + rdataOff, 4);
            slot.ttlSec = ttl;
            slot.isIpv6 = false;
        } else if (rrType == DNS_TYPE_AAAA && rdLen == 16 && out.ipCount < 8) {
            DnsAnswerIp& slot = out.ips[out.ipCount++];
            std::memcpy(slot.ip, pkt + rdataOff, 16);
            slot.ttlSec = ttl;
            slot.isIpv6 = true;
        } else if (rrType == DNS_TYPE_CNAME && out.cnameCount < 8) {
            size_t cnameLen = 0;
            size_t cnameEnd = 0;
            if (decodeDnsName(pkt, len, rdataOff, out.cnames[out.cnameCount], cnameLen, cnameEnd) && cnameLen > 0) {
                ++out.cnameCount;
            }
        }

        pos = rdataOff + rdLen;
    }

    out.valid = (out.queryDomainLen > 0);
    return out.valid;
}

} // namespace netpulse

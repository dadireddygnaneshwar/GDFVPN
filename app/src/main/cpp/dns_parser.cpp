#include "dns_parser.hpp"

#include <cstring>

namespace netpulse {

namespace {

inline char lowerAscii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c + 32);
    return c;
}

// Safely decodes a DNS wire-format name with compression pointer loop protection.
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

        // Compression pointer (top 2 bits = 11)
        if ((labelLen & 0xC0u) == 0xC0u) {
            if (pos + 1 >= len) return false;
            if (++jumps > 16) return false; // Prevent pointer loops
            const size_t target = (size_t(labelLen & 0x3Fu) << 8) | size_t(pkt[pos + 1]);
            if (target >= len) return false;
            if (!jumped) {
                endOffsetAfterName = pos + 2;
                jumped = true;
            }
            pos = target;
            continue;
        }

        // Reserved label types (01 or 10)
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

} // namespace

bool parseDnsQuery(const uint8_t* pkt, size_t len, DnsQuery& out) noexcept {
    out = DnsQuery{};
    if (pkt == nullptr || len < 12) return false;

    const uint16_t flags = readU16Be(pkt + 2);
    // Must be a query (QR == 0) and standard query (OPCODE == 0)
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

    // Copy header + first question section verbatim
    std::memcpy(outBuf, queryPkt, baseLen);

    // Header flags: preserve RD (bit 8), set QR=1 (bit 15), RA=1 (bit 7), AA=0
    uint16_t respFlags = 0x8080u | (query.flags & 0x0100u);
    uint16_t anCount = 0;

    if (mode == DNS_BLOCK_NXDOMAIN) {
        respFlags |= 3u; // RCODE = NXDOMAIN
    } else if (mode == DNS_BLOCK_REFUSED) {
        respFlags |= 5u; // RCODE = REFUSED
    } else {
        // ZERO_IP mode: NOERROR with 0.0.0.0 for A, :: for AAAA, empty NOERROR for HTTPS/SVCB
        if (query.qType == DNS_TYPE_A) {
            if (baseLen + 16 > outCap) return 0;
            uint8_t* ans = outBuf + baseLen;
            ans[0] = 0xC0; ans[1] = 0x0C; // Pointer to QNAME at offset 12
            writeU16Be(ans + 2, DNS_TYPE_A);
            writeU16Be(ans + 4, 1); // IN class
            writeU32Be(ans + 6, 60); // TTL 60s
            writeU16Be(ans + 10, 4); // RDLENGTH 4
            std::memset(ans + 12, 0, 4); // 0.0.0.0
            anCount = 1;
            writeU16Be(outBuf + 2, respFlags);
            writeU16Be(outBuf + 4, 1); // QDCOUNT = 1
            writeU16Be(outBuf + 6, anCount);
            writeU16Be(outBuf + 8, 0); // NSCOUNT
            writeU16Be(outBuf + 10, 0); // ARCOUNT
            return baseLen + 16;
        } else if (query.qType == DNS_TYPE_AAAA) {
            if (baseLen + 28 > outCap) return 0;
            uint8_t* ans = outBuf + baseLen;
            ans[0] = 0xC0; ans[1] = 0x0C;
            writeU16Be(ans + 2, DNS_TYPE_AAAA);
            writeU16Be(ans + 4, 1);
            writeU32Be(ans + 6, 60);
            writeU16Be(ans + 10, 16); // RDLENGTH 16
            std::memset(ans + 12, 0, 16); // ::
            anCount = 1;
            writeU16Be(outBuf + 2, respFlags);
            writeU16Be(outBuf + 4, 1);
            writeU16Be(outBuf + 6, anCount);
            writeU16Be(outBuf + 8, 0);
            writeU16Be(outBuf + 10, 0);
            return baseLen + 28;
        }
    }

    writeU16Be(outBuf + 2, respFlags);
    writeU16Be(outBuf + 4, 1);
    writeU16Be(outBuf + 6, anCount);
    writeU16Be(outBuf + 8, 0);
    writeU16Be(outBuf + 10, 0);
    return baseLen;
}

bool parseDnsResponse(const uint8_t* pkt, size_t len, DnsParsedResponse& out) noexcept {
    out = DnsParsedResponse{};
    if (pkt == nullptr || len < 12) return false;

    const uint16_t flags = readU16Be(pkt + 2);
    if ((flags & 0x8000u) == 0) return false; // Must be response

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
        const uint16_t rdLen = readU16Be(pkt + afterName + 8);
        const size_t rdataOff = afterName + 10;
        if (rdataOff + rdLen > len) break;

        if (rrType == DNS_TYPE_A && rdLen == 4 && out.ipCount < 8) {
            DnsAnswerIp& slot = out.ips[out.ipCount++];
            std::memset(slot.ip, 0, 16);
            std::memcpy(slot.ip, pkt + rdataOff, 4);
            slot.isIpv6 = false;
        } else if (rrType == DNS_TYPE_AAAA && rdLen == 16 && out.ipCount < 8) {
            DnsAnswerIp& slot = out.ips[out.ipCount++];
            std::memcpy(slot.ip, pkt + rdataOff, 16);
            slot.isIpv6 = true;
        } else if (rrType == DNS_TYPE_CNAME && out.cnameCount < 4) {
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

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include "common_types.hpp"

namespace netpulse {

static constexpr uint8_t TCP_FIN = 0x01;
static constexpr uint8_t TCP_SYN = 0x02;
static constexpr uint8_t TCP_RST = 0x04;
static constexpr uint8_t TCP_PSH = 0x08;
static constexpr uint8_t TCP_ACK = 0x10;

struct ParsedPacket {
    bool valid = false;
    bool isIpv6 = false;
    bool isFragment = false;
    uint8_t protocol = 0;
    uint8_t srcIp[16]{};
    uint8_t dstIp[16]{};
    size_t ipHeaderLen = 0;
    size_t totalLen = 0;
    size_t l4Offset = 0;
    size_t l4Len = 0;

    uint16_t srcPort = 0;
    uint16_t dstPort = 0;

    // TCP specific
    uint32_t tcpSeq = 0;
    uint32_t tcpAck = 0;
    uint16_t tcpWindow = 0;
    uint8_t tcpFlags = 0;
    uint16_t tcpMss = 0;
    size_t tcpHeaderLen = 0;

    size_t payloadOffset = 0;
    size_t payloadLen = 0;
};

inline uint32_t checksumAdd(uint32_t sum, const uint8_t* data, size_t len) noexcept {
    size_t i = 0;
    while (i + 1 < len) {
        sum += (uint32_t(data[i]) << 8) | uint32_t(data[i + 1]);
        i += 2;
    }
    if (i < len) {
        sum += uint32_t(data[i]) << 8;
    }
    return sum;
}

inline uint16_t checksumFinalize(uint32_t sum) noexcept {
    while ((sum >> 16) != 0) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

inline uint16_t ipv4HeaderChecksum(const uint8_t* ipHdr, size_t ihl) noexcept {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < ihl; i += 2) {
        if (i == 10) continue;
        sum += (uint32_t(ipHdr[i]) << 8) | uint32_t(ipHdr[i + 1]);
    }
    return checksumFinalize(sum);
}

inline uint16_t transportChecksumIpv4(
    const uint8_t srcIp[4],
    const uint8_t dstIp[4],
    uint8_t proto,
    const uint8_t* l4,
    size_t l4Len
) noexcept {
    uint32_t sum = 0;
    sum = checksumAdd(sum, srcIp, 4);
    sum = checksumAdd(sum, dstIp, 4);
    sum += proto;
    sum += static_cast<uint32_t>(l4Len);
    sum = checksumAdd(sum, l4, l4Len);
    return checksumFinalize(sum);
}

inline uint16_t transportChecksumIpv6(
    const uint8_t srcIp[16],
    const uint8_t dstIp[16],
    uint8_t proto,
    const uint8_t* l4,
    size_t l4Len
) noexcept {
    uint32_t sum = 0;
    sum = checksumAdd(sum, srcIp, 16);
    sum = checksumAdd(sum, dstIp, 16);
    sum += static_cast<uint32_t>((l4Len >> 16) & 0xFFFFu);
    sum += static_cast<uint32_t>(l4Len & 0xFFFFu);
    sum += proto;
    sum = checksumAdd(sum, l4, l4Len);
    return checksumFinalize(sum);
}

inline uint16_t parseTcpMssOption(const uint8_t* tcpHdr, size_t tcpHdrLen) noexcept {
    size_t pos = 20;
    while (pos < tcpHdrLen) {
        uint8_t kind = tcpHdr[pos];
        if (kind == 0) break;
        if (kind == 1) { ++pos; continue; }
        if (pos + 1 >= tcpHdrLen) break;
        uint8_t optLen = tcpHdr[pos + 1];
        if (optLen < 2 || pos + optLen > tcpHdrLen) break;
        if (kind == 2 && optLen == 4) {
            return readU16Be(tcpHdr + pos + 2);
        }
        pos += optLen;
    }
    return 0;
}

inline bool clampTcpMssInPlace(uint8_t* pkt, const ParsedPacket& parsed, uint16_t maxMss) noexcept {
    if (!parsed.valid || parsed.protocol != PROTO_TCP || parsed.tcpHeaderLen <= 20) return false;
    uint8_t* tcpHdr = pkt + parsed.l4Offset;
    size_t pos = 20;
    bool changed = false;
    while (pos < parsed.tcpHeaderLen) {
        uint8_t kind = tcpHdr[pos];
        if (kind == 0) break;
        if (kind == 1) { ++pos; continue; }
        if (pos + 1 >= parsed.tcpHeaderLen) break;
        uint8_t optLen = tcpHdr[pos + 1];
        if (optLen < 2 || pos + optLen > parsed.tcpHeaderLen) break;
        if (kind == 2 && optLen == 4) {
            uint16_t cur = readU16Be(tcpHdr + pos + 2);
            if (cur > maxMss) {
                writeU16Be(tcpHdr + pos + 2, maxMss);
                changed = true;
            }
            break;
        }
        pos += optLen;
    }
    if (changed) {
        writeU16Be(tcpHdr + 16, 0);
        uint16_t csum = parsed.isIpv6
            ? transportChecksumIpv6(parsed.srcIp, parsed.dstIp, PROTO_TCP, tcpHdr, parsed.l4Len)
            : transportChecksumIpv4(parsed.srcIp, parsed.dstIp, PROTO_TCP, tcpHdr, parsed.l4Len);
        writeU16Be(tcpHdr + 16, csum);
    }
    return changed;
}

inline bool parseIpPacket(const uint8_t* pkt, size_t len, ParsedPacket& out) noexcept {
    out = ParsedPacket{};
    if (pkt == nullptr || len < 20) return false;

    const uint8_t ver = static_cast<uint8_t>((pkt[0] >> 4) & 0x0Fu);
    if (ver == 4) {
        const size_t ihl = size_t(pkt[0] & 0x0Fu) * 4u;
        if (ihl < 20 || ihl > len) return false;
        const size_t totalLen = readU16Be(pkt + 2);
        if (totalLen < ihl || totalLen > len) return false;

        const uint16_t fragField = readU16Be(pkt + 6);
        out.isFragment = ((fragField & 0x1FFFu) != 0) || ((fragField & 0x2000u) != 0);
        out.isIpv6 = false;
        out.protocol = pkt[9];
        std::memcpy(out.srcIp, pkt + 12, 4);
        std::memcpy(out.dstIp, pkt + 16, 4);
        out.ipHeaderLen = ihl;
        out.totalLen = totalLen;
        out.l4Offset = ihl;
        out.l4Len = totalLen - ihl;
    } else if (ver == 6) {
        if (len < 40) return false;
        const size_t payloadLen = readU16Be(pkt + 4);
        const size_t totalLen = 40 + payloadLen;
        if (totalLen > len) return false;

        uint8_t nextHdr = pkt[6];
        size_t off = 40;
        // Walk IPv6 extension headers with bounded loop (Hop-by-Hop 0, Routing 43, Frag 44, AH 51, DestOpts 60)
        for (int i = 0; i < 8; ++i) {
            if (nextHdr == 0 || nextHdr == 43 || nextHdr == 60) {
                if (off + 8 > totalLen) return false;
                uint8_t hdrExtLen = pkt[off + 1];
                size_t extSize = (size_t(hdrExtLen) + 1u) * 8u;
                if (off + extSize > totalLen) return false;
                nextHdr = pkt[off];
                off += extSize;
            } else if (nextHdr == 51) { // Authentication Header (AH): (len + 2) * 4 bytes
                if (off + 8 > totalLen) return false;
                uint8_t ahLen = pkt[off + 1];
                size_t extSize = (size_t(ahLen) + 2u) * 4u;
                if (off + extSize > totalLen) return false;
                nextHdr = pkt[off];
                off += extSize;
            } else if (nextHdr == 44) { // Fragment Header
                if (off + 8 > totalLen) return false;
                const uint16_t fragOffFlags = readU16Be(pkt + off + 2);
                const bool hasFragOffset = (fragOffFlags & 0xFFF8u) != 0;
                const bool hasMoreFrags = (fragOffFlags & 0x0001u) != 0;
                if (hasFragOffset || hasMoreFrags) {
                    out.isFragment = true;
                }
                nextHdr = pkt[off];
                off += 8;
            } else {
                break;
            }
        }

        out.isIpv6 = true;
        out.protocol = nextHdr;
        std::memcpy(out.srcIp, pkt + 8, 16);
        std::memcpy(out.dstIp, pkt + 24, 16);
        out.ipHeaderLen = off;
        out.totalLen = totalLen;
        out.l4Offset = off;
        out.l4Len = totalLen - off;
    } else {
        return false;
    }

    if (out.isFragment) {
        out.valid = true;
        return true;
    }

    const uint8_t* l4 = pkt + out.l4Offset;
    if (out.protocol == PROTO_TCP) {
        if (out.l4Len < 20) return false;
        const size_t tcpHdrLen = size_t((l4[12] >> 4) & 0x0Fu) * 4u;
        if (tcpHdrLen < 20 || tcpHdrLen > out.l4Len) return false;
        out.srcPort = readU16Be(l4);
        out.dstPort = readU16Be(l4 + 2);
        out.tcpSeq = readU32Be(l4 + 4);
        out.tcpAck = readU32Be(l4 + 8);
        out.tcpFlags = l4[13];
        out.tcpWindow = readU16Be(l4 + 14);
        out.tcpHeaderLen = tcpHdrLen;
        out.tcpMss = (tcpHdrLen > 20 && (out.tcpFlags & TCP_SYN)) ? parseTcpMssOption(l4, tcpHdrLen) : 0;
        out.payloadOffset = out.l4Offset + tcpHdrLen;
        out.payloadLen = out.l4Len - tcpHdrLen;
        out.valid = true;
        return true;
    } else if (out.protocol == PROTO_UDP) {
        if (out.l4Len < 8) return false;
        const uint16_t udpLen = readU16Be(l4 + 4);
        if (udpLen < 8 || udpLen > out.l4Len) return false;
        out.srcPort = readU16Be(l4);
        out.dstPort = readU16Be(l4 + 2);
        out.payloadOffset = out.l4Offset + 8;
        out.payloadLen = udpLen - 8;
        out.valid = true;
        return true;
    } else if (out.protocol == PROTO_ICMP || out.protocol == PROTO_ICMPV6) {
        out.payloadOffset = out.l4Offset;
        out.payloadLen = out.l4Len;
        out.valid = true;
        return true;
    }

    out.valid = true;
    return true;
}

inline size_t buildTcpPacket(
    bool isIpv6,
    const uint8_t srcIp[16],
    const uint8_t dstIp[16],
    uint16_t srcPort,
    uint16_t dstPort,
    uint32_t seq,
    uint32_t ack,
    uint8_t flags,
    uint16_t window,
    uint16_t mssOption,
    const uint8_t* payload,
    size_t payloadLen,
    uint8_t* outBuf,
    size_t outCap
) noexcept {
    const size_t ipHdrLen = isIpv6 ? 40 : 20;
    const size_t tcpHdrLen = (mssOption > 0) ? 24 : 20;
    const size_t totalLen = ipHdrLen + tcpHdrLen + payloadLen;
    if (totalLen > outCap) return 0;

    uint8_t* tcp = outBuf + ipHdrLen;
    std::memset(outBuf, 0, ipHdrLen + tcpHdrLen);

    if (!isIpv6) {
        outBuf[0] = 0x45;
        writeU16Be(outBuf + 2, static_cast<uint16_t>(totalLen));
        outBuf[6] = 0x40;
        outBuf[8] = 64;
        outBuf[9] = PROTO_TCP;
        std::memcpy(outBuf + 12, srcIp, 4);
        std::memcpy(outBuf + 16, dstIp, 4);
        writeU16Be(outBuf + 10, ipv4HeaderChecksum(outBuf, 20));
    } else {
        outBuf[0] = 0x60;
        writeU16Be(outBuf + 4, static_cast<uint16_t>(tcpHdrLen + payloadLen));
        outBuf[6] = PROTO_TCP;
        outBuf[7] = 64;
        std::memcpy(outBuf + 8, srcIp, 16);
        std::memcpy(outBuf + 24, dstIp, 16);
    }

    writeU16Be(tcp, srcPort);
    writeU16Be(tcp + 2, dstPort);
    writeU32Be(tcp + 4, seq);
    writeU32Be(tcp + 8, ack);
    tcp[12] = static_cast<uint8_t>((tcpHdrLen / 4u) << 4);
    tcp[13] = flags;
    writeU16Be(tcp + 14, window);
    if (mssOption > 0) {
        tcp[20] = 2;
        tcp[21] = 4;
        writeU16Be(tcp + 22, mssOption);
    }
    if (payloadLen > 0 && payload != nullptr) {
        std::memcpy(tcp + tcpHdrLen, payload, payloadLen);
    }

    const size_t l4Len = tcpHdrLen + payloadLen;
    const uint16_t csum = isIpv6
        ? transportChecksumIpv6(srcIp, dstIp, PROTO_TCP, tcp, l4Len)
        : transportChecksumIpv4(srcIp, dstIp, PROTO_TCP, tcp, l4Len);
    writeU16Be(tcp + 16, csum);
    return totalLen;
}

inline size_t buildSyntheticTcpRst(
    const ParsedPacket& req,
    uint8_t* outBuf,
    size_t outCap
) noexcept {
    if (!req.valid || req.protocol != PROTO_TCP) return 0;
    uint32_t rstSeq = 0;
    uint32_t rstAck = 0;
    uint8_t rstFlags = TCP_RST | TCP_ACK;
    if ((req.tcpFlags & TCP_ACK) != 0 && (req.tcpFlags & TCP_SYN) == 0) {
        rstSeq = req.tcpAck;
        uint32_t segLen = static_cast<uint32_t>(req.payloadLen);
        if (req.tcpFlags & TCP_FIN) segLen += 1;
        rstAck = req.tcpSeq + segLen;
        rstFlags = (segLen > 0) ? (TCP_RST | TCP_ACK) : TCP_RST;
    } else {
        uint32_t segLen = static_cast<uint32_t>(req.payloadLen);
        if (req.tcpFlags & TCP_SYN) segLen += 1;
        if (req.tcpFlags & TCP_FIN) segLen += 1;
        rstSeq = 0;
        rstAck = req.tcpSeq + (segLen > 0 ? segLen : 1u);
        rstFlags = TCP_RST | TCP_ACK;
    }
    return buildTcpPacket(
        req.isIpv6,
        req.dstIp, req.srcIp,
        req.dstPort, req.srcPort,
        rstSeq, rstAck,
        rstFlags, 0, 0,
        nullptr, 0,
        outBuf, outCap
    );
}

inline size_t buildUdpPacket(
    bool isIpv6,
    const uint8_t srcIp[16],
    const uint8_t dstIp[16],
    uint16_t srcPort,
    uint16_t dstPort,
    const uint8_t* payload,
    size_t payloadLen,
    uint8_t* outBuf,
    size_t outCap
) noexcept {
    const size_t ipHdrLen = isIpv6 ? 40 : 20;
    const size_t udpLen = 8 + payloadLen;
    const size_t totalLen = ipHdrLen + udpLen;
    if (totalLen > outCap || udpLen > 65535) return 0;

    uint8_t* udp = outBuf + ipHdrLen;
    std::memset(outBuf, 0, ipHdrLen + 8);

    if (!isIpv6) {
        outBuf[0] = 0x45;
        writeU16Be(outBuf + 2, static_cast<uint16_t>(totalLen));
        outBuf[8] = 64;
        outBuf[9] = PROTO_UDP;
        std::memcpy(outBuf + 12, srcIp, 4);
        std::memcpy(outBuf + 16, dstIp, 4);
        writeU16Be(outBuf + 10, ipv4HeaderChecksum(outBuf, 20));
    } else {
        outBuf[0] = 0x60;
        writeU16Be(outBuf + 4, static_cast<uint16_t>(udpLen));
        outBuf[6] = PROTO_UDP;
        outBuf[7] = 64;
        std::memcpy(outBuf + 8, srcIp, 16);
        std::memcpy(outBuf + 24, dstIp, 16);
    }

    writeU16Be(udp, srcPort);
    writeU16Be(udp + 2, dstPort);
    writeU16Be(udp + 4, static_cast<uint16_t>(udpLen));
    if (payloadLen > 0 && payload != nullptr) {
        std::memcpy(udp + 8, payload, payloadLen);
    }

    uint16_t csum = isIpv6
        ? transportChecksumIpv6(srcIp, dstIp, PROTO_UDP, udp, udpLen)
        : transportChecksumIpv4(srcIp, dstIp, PROTO_UDP, udp, udpLen);
    if (isIpv6 && csum == 0) csum = 0xFFFFu;
    writeU16Be(udp + 6, csum);
    return totalLen;
}

inline size_t buildIcmpUnreachable(
    const uint8_t* origPkt,
    size_t origLen,
    const ParsedPacket& req,
    bool adminProhibited,
    uint8_t* outBuf,
    size_t outCap
) noexcept {
    if (!req.valid || origPkt == nullptr) return 0;
    if (!req.isIpv6) {
        const size_t quoteLen = (req.ipHeaderLen + 8 <= origLen) ? (req.ipHeaderLen + 8) : origLen;
        const size_t icmpLen = 8 + quoteLen;
        const size_t totalLen = 20 + icmpLen;
        if (totalLen > outCap) return 0;
        std::memset(outBuf, 0, totalLen);
        outBuf[0] = 0x45;
        writeU16Be(outBuf + 2, static_cast<uint16_t>(totalLen));
        outBuf[8] = 64;
        outBuf[9] = PROTO_ICMP;
        std::memcpy(outBuf + 12, req.dstIp, 4);
        std::memcpy(outBuf + 16, req.srcIp, 4);
        writeU16Be(outBuf + 10, ipv4HeaderChecksum(outBuf, 20));
        outBuf[20] = 3; // Destination Unreachable
        outBuf[21] = adminProhibited ? 13 : 3; // Admin Prohibited (13) or Port Unreachable (3)
        std::memcpy(outBuf + 28, origPkt, quoteLen);
        writeU16Be(outBuf + 22, checksumFinalize(checksumAdd(0, outBuf + 20, icmpLen)));
        return totalLen;
    } else {
        const size_t maxQuote = 1232;
        const size_t quoteLen = origLen < maxQuote ? origLen : maxQuote;
        const size_t icmpLen = 8 + quoteLen;
        const size_t totalLen = 40 + icmpLen;
        if (totalLen > outCap) return 0;
        std::memset(outBuf, 0, totalLen);
        outBuf[0] = 0x60;
        writeU16Be(outBuf + 4, static_cast<uint16_t>(icmpLen));
        outBuf[6] = PROTO_ICMPV6;
        outBuf[7] = 64;
        std::memcpy(outBuf + 8, req.dstIp, 16);
        std::memcpy(outBuf + 24, req.srcIp, 16);
        outBuf[40] = 1; // Destination Unreachable
        outBuf[41] = adminProhibited ? 1 : 4; // Admin Prohibited (1) or Port Unreachable (4)
        std::memcpy(outBuf + 48, origPkt, quoteLen);
        writeU16Be(outBuf + 42, transportChecksumIpv6(outBuf + 8, outBuf + 24, PROTO_ICMPV6, outBuf + 40, icmpLen));
        return totalLen;
    }
}

inline size_t buildIcmpPortUnreachable(
    const uint8_t* origPkt,
    size_t origLen,
    const ParsedPacket& req,
    uint8_t* outBuf,
    size_t outCap
) noexcept {
    return buildIcmpUnreachable(origPkt, origLen, req, false, outBuf, outCap);
}

} // namespace netpulse

#include "sni_parser.hpp"

#include "common_types.hpp"

namespace netpulse {

namespace {

inline char toLowerAscii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c + 32);
    return c;
}

} // namespace

SniResult extractTlsSni(
    const uint8_t* data,
    size_t len,
    char outHost[256],
    size_t& outLen
) noexcept {
    outLen = 0;
    if (data == nullptr || len == 0) return SniResult::NEED_MORE;
    if (len < 5) {
        // Reject immediately if first byte cannot be TLS Handshake (0x16)
        return (data[0] == 0x16) ? SniResult::NEED_MORE : SniResult::NOT_TLS;
    }

    // TLS Record header: content_type=0x16 (Handshake), version=0x03 0x00..0x04
    if (data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04) {
        return SniResult::NOT_TLS;
    }

    const uint16_t recordLen = readU16Be(data + 3);
    if (recordLen == 0 || recordLen > 16384 + 2048) {
        return SniResult::NOT_TLS;
    }

    const size_t availRecord = (len - 5 < recordLen) ? (len - 5) : recordLen;
    if (availRecord < 4) return SniResult::NEED_MORE;

    size_t pos = 5;
    // Handshake type 0x01 = ClientHello
    if (data[pos] != 0x01) {
        return SniResult::NOT_TLS;
    }
    const size_t hsLen = (size_t(data[pos + 1]) << 16) |
                         (size_t(data[pos + 2]) << 8) |
                          size_t(data[pos + 3]);
    pos += 4;
    if (hsLen == 0 || hsLen > 65536) return SniResult::NOT_TLS;

    // ClientHello: legacy_version (2) + random (32) = 34 bytes
    if (pos + 34 > len) return SniResult::NEED_MORE;
    pos += 34;

    // legacy_session_id
    if (pos + 1 > len) return SniResult::NEED_MORE;
    const size_t sessionIdLen = data[pos++];
    if (sessionIdLen > 32) return SniResult::NOT_TLS;
    if (pos + sessionIdLen > len) return SniResult::NEED_MORE;
    pos += sessionIdLen;

    // cipher_suites
    if (pos + 2 > len) return SniResult::NEED_MORE;
    const size_t cipherLen = readU16Be(data + pos);
    pos += 2;
    if ((cipherLen & 1u) != 0) return SniResult::NOT_TLS;
    if (pos + cipherLen > len) return SniResult::NEED_MORE;
    pos += cipherLen;

    // compression_methods
    if (pos + 1 > len) return SniResult::NEED_MORE;
    const size_t compLen = data[pos++];
    if (compLen == 0) return SniResult::NOT_TLS;
    if (pos + compLen > len) return SniResult::NEED_MORE;
    pos += compLen;

    // extensions length
    if (pos + 2 > len) {
        return (len < 5u + static_cast<size_t>(recordLen)) ? SniResult::NEED_MORE : SniResult::NO_SNI;
    }
    const size_t extTotalLen = readU16Be(data + pos);
    pos += 2;

    const size_t extEnd = (pos + extTotalLen <= len) ? (pos + extTotalLen) : len;
    const bool truncated = (pos + extTotalLen > len);

    while (pos + 4 <= extEnd) {
        const uint16_t extType = readU16Be(data + pos);
        const uint16_t extLen = readU16Be(data + pos + 2);
        pos += 4;
        if (pos + extLen > extEnd) {
            return truncated ? SniResult::NEED_MORE : SniResult::NO_SNI;
        }

        if (extType == 0x0000) { // server_name extension
            if (extLen < 2) return SniResult::NO_SNI;
            const size_t listLen = readU16Be(data + pos);
            if (2 + listLen > extLen) return SniResult::NO_SNI;

            size_t sp = pos + 2;
            const size_t listEnd = sp + listLen;
            while (sp + 3 <= listEnd) {
                const uint8_t nameType = data[sp];
                const uint16_t nameLen = readU16Be(data + sp + 1);
                sp += 3;
                if (sp + nameLen > listEnd) return SniResult::NO_SNI;
                if (nameType == 0x00 && nameLen > 0 && nameLen <= 253) {
                    for (uint16_t i = 0; i < nameLen; ++i) {
                        outHost[i] = toLowerAscii(static_cast<char>(data[sp + i]));
                    }
                    outHost[nameLen] = '\0';
                    outLen = nameLen;
                    return SniResult::FOUND;
                }
                sp += nameLen;
            }
            return SniResult::NO_SNI;
        }
        pos += extLen;
    }

    return truncated ? SniResult::NEED_MORE : SniResult::NO_SNI;
}

} // namespace netpulse

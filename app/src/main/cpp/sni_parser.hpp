#pragma once

#include <cstddef>
#include <cstdint>

namespace netpulse {

enum class SniResult : uint8_t {
    FOUND = 0,
    NOT_TLS = 1,
    NO_SNI = 2,
    NEED_MORE = 3,
};

// Passively extracts the plaintext SNI hostname from a TLS ClientHello packet.
// Zero decryption, zero heap allocations, strict bounds checking against overreads.
SniResult extractTlsSni(
    const uint8_t* data,
    size_t len,
    char outHost[256],
    size_t& outLen
) noexcept;

} // namespace netpulse

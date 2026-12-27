#pragma once

#include <cstddef>
#include <cstdint>
#include "common_types.hpp"
#include "packet_headers.hpp"

namespace netpulse {

class EngineContext;

class UdpProxy {
public:
    static constexpr size_t kMaxSessions = 256;
    static constexpr uint64_t kIdleTimeoutMs = 60000;
    static constexpr uint64_t kDnsTimeoutMs = 10000;

    UdpProxy() = default;
    ~UdpProxy();

    UdpProxy(const UdpProxy&) = delete;
    UdpProxy& operator=(const UdpProxy&) = delete;

    void init(EngineContext* ctx, int epollFd) noexcept;
    void closeAll() noexcept;

    void handlePacket(const uint8_t* rawPkt, size_t rawLen, const ParsedPacket& parsed, uint64_t nowMs) noexcept;
    void handleSocketEvent(size_t slotIdx, uint32_t events, uint64_t nowMs) noexcept;
    void garbageCollect(uint64_t nowMs) noexcept;

    size_t activeCount() const noexcept { return activeCount_; }

private:
    struct Session {
        bool inUse = false;
        bool isIpv6 = false;
        bool isDns = false;
        int fd = -1;
        int32_t uid = -1;
        uint64_t lastActiveMs = 0;
        uint8_t clientIp[16]{};
        uint8_t origDstIp[16]{};
        uint16_t clientPort = 0;
        uint16_t origDstPort = 0;
        uint8_t flags = 0;
        char domain[128]{};
    };

    void closeSession(size_t idx) noexcept;
    size_t findOrCreateSession(
        const ParsedPacket& parsed,
        int32_t uid,
        bool isDns,
        const uint8_t upstreamIp[16],
        uint16_t upstreamPort,
        bool upstreamIsIpv6,
        uint64_t nowMs
    ) noexcept;

    EngineContext* ctx_ = nullptr;
    int epollFd_ = -1;
    Session sessions_[kMaxSessions]{};
    size_t activeCount_ = 0;
    uint8_t recvBuf_[65536]{};
    uint8_t txBuf_[65536]{};
};

} // namespace netpulse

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
    static constexpr size_t kHashSize = 512; // Power of 2, <= 50% load factor for O(1) lookup
    static constexpr uint64_t kIdleTimeoutMs = 30000; // 30s UDP idle timeout
    static constexpr uint64_t kDnsTimeoutMs = 10000;  // 10s DNS idle timeout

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
        bool loggedOpen = false;
        bool isTier0Push = false;
        int fd = -1;
        int32_t uid = -1;
        uint32_t cachedEpoch = 0;
        BlockAction cachedAction = ACTION_ALLOWED;
        uint64_t lastActiveMs = 0;
        FlowKey key{};
        uint8_t clientIp[16]{};
        uint8_t origDstIp[16]{};
        uint16_t clientPort = 0;
        uint16_t origDstPort = 0;
        uint8_t flags = 0;
        char domain[128]{};
    };

    static constexpr uint16_t kEmpty = 0xFFFFu;
    static constexpr uint16_t kTombstone = 0xFFFEu;

    void hashReset() noexcept;
    size_t hashFind(const FlowKey& key) const noexcept;
    void hashInsert(const FlowKey& key, size_t slot) noexcept;
    void hashRemove(const FlowKey& key) noexcept;

    void closeSession(size_t idx) noexcept;
    size_t findOrCreateSession(
        const ParsedPacket& parsed,
        const FlowKey& flowKey,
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
    uint16_t hashTable_[kHashSize]{};
    size_t activeCount_ = 0;
    uint8_t recvBuf_[65536]{};
    uint8_t txBuf_[65536]{};
};

} // namespace netpulse

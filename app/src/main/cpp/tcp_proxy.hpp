#pragma once

#include <cstddef>
#include <cstdint>
#include "common_types.hpp"
#include "packet_headers.hpp"

namespace netpulse {

class EngineContext;

class TcpProxy {
public:
    static constexpr size_t kMaxSessions = 512;
    static constexpr size_t kToUpstreamCap = 4096;
    static constexpr size_t kSniPoolSlots = 32;
    static constexpr size_t kSniBufCap = 2560; // Handles post-quantum TLS ClientHello
    static constexpr uint64_t kEstablishedTimeoutMs = 300000; // 300s
    static constexpr uint64_t kTransientTimeoutMs = 30000;    // 30s

    TcpProxy() = default;
    ~TcpProxy();

    TcpProxy(const TcpProxy&) = delete;
    TcpProxy& operator=(const TcpProxy&) = delete;

    void init(EngineContext* ctx, int epollFd) noexcept;
    void closeAll() noexcept;

    void handlePacket(const uint8_t* rawPkt, size_t rawLen, const ParsedPacket& parsed, uint64_t nowMs) noexcept;
    void handleSocketEvent(size_t slotIdx, uint32_t events, uint64_t nowMs) noexcept;
    void garbageCollect(uint64_t nowMs) noexcept;

    size_t activeCount() const noexcept { return activeCount_; }

private:
    enum class State : uint8_t {
        CLOSED = 0,
        SYN_SENT = 1,
        ESTABLISHED = 2,
        FIN_WAIT = 3,
        CLOSE_WAIT = 4,
    };

    struct Session {
        State state = State::CLOSED;
        bool isIpv6 = false;
        bool sniChecked = false;
        bool clientFinReceived = false;
        bool serverFinSent = false;
        bool upstreamShutdownWr = false;
        bool wantEpollOut = false;
        bool wantEpollIn = false;
        uint8_t sniSlot = 0xFF; // Index into sniPool_ when buffering fragmented ClientHello
        uint8_t evtFlags = 0;

        int fd = -1;
        int32_t uid = -1;
        uint64_t lastActiveMs = 0;

        uint8_t clientIp[16]{};
        uint8_t dstIp[16]{};
        uint16_t clientPort = 0;
        uint16_t dstPort = 0;

        uint32_t clientNextSeq = 0;
        uint32_t serverNextSeq = 0;
        uint32_t clientWindowEnd = 0;
        uint16_t clientMss = MAX_TCP_MSS;

        uint16_t toUpLen = 0;
        uint16_t toUpOff = 0;
        uint8_t toUpstream[kToUpstreamCap]{};

        char domain[128]{};
    };

    struct SniBuffer {
        bool inUse = false;
        uint16_t len = 0;
        uint8_t data[kSniBufCap]{};
    };

    size_t findSession(const ParsedPacket& parsed) const noexcept;
    size_t allocSession(uint64_t nowMs) noexcept;
    void closeSession(size_t idx, bool sendRstToClient) noexcept;
    void releaseSniSlot(Session& s) noexcept;
    void updateEpollInterest(size_t idx) noexcept;
    void sendControlSegment(const Session& s, uint8_t flags, uint16_t mssOpt) noexcept;
    uint16_t advertisedWindow(const Session& s) const noexcept;
    bool flushToUpstream(size_t idx, uint64_t nowMs) noexcept;
    bool processSniOrQueue(size_t idx, const uint8_t* payload, size_t payloadLen, uint64_t nowMs) noexcept;

    EngineContext* ctx_ = nullptr;
    int epollFd_ = -1;
    Session sessions_[kMaxSessions]{};
    SniBuffer sniPool_[kSniPoolSlots]{};
    size_t activeCount_ = 0;
    uint32_t issCounter_ = 0x4E500001u;
    uint8_t readBuf_[MAX_TCP_MSS]{};
    uint8_t txBuf_[1600]{};
};

} // namespace netpulse

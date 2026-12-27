#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string_view>
#include <thread>
#include <vector>

#include "common_types.hpp"
#include "event_ring.hpp"
#include "packet_headers.hpp"
#include "reverse_dns_cache.hpp"
#include "rule_snapshot.hpp"
#include "tcp_proxy.hpp"
#include "uid_cache.hpp"

namespace netpulse {

class UdpProxy;

struct PlatformCallbacks {
    void* userData = nullptr;
    bool (*protectSocket)(void* userData, int fd) = nullptr;
    int32_t (*lookupUid)(
        void* userData,
        uint8_t proto,
        bool isIpv6,
        const uint8_t srcIp[16],
        uint16_t srcPort,
        const uint8_t dstIp[16],
        uint16_t dstPort
    ) = nullptr;
    void (*onThreadStart)(void* userData) = nullptr;
    void (*onThreadExit)(void* userData) = nullptr;
};

class EngineContext {
public:
    EngineContext() = default;
    ~EngineContext();

    bool start(int tunFd, EngineMode mode, int32_t selfUid, const PlatformCallbacks& cb) noexcept;
    void stop() noexcept;
    bool isRunning() const noexcept { return running_.load(std::memory_order_acquire); }

    void setNetworkState(NetworkType type, const uint8_t upstreamDnsIp[16], bool isIpv6) noexcept;
    void setScreenState(bool isScreenOff, bool sleepShieldActive) noexcept;
    void setConfig(bool blockQuic, bool blockIpv6Leaks, DnsBlockMode dnsBlockMode, uint8_t shieldMask) noexcept;

    // Staging API for rebuilding immutable RuleSnapshot cleanly off the hot thread.
    void resetStagingRules() noexcept;
    size_t addStagingTextBuffer(const char* data, size_t len, uint8_t categoryBit) noexcept;
    size_t addStagingGzBytes(const uint8_t* data, size_t len, uint8_t categoryBit) noexcept;
    bool addStagingDomain(std::string_view domain, uint8_t categoryBit) noexcept;
    bool addStagingAppDomain(int32_t uid, std::string_view domain, bool isAllow) noexcept;
    void setStagingAppRules(const int32_t* uids, const uint8_t* flags, size_t count) noexcept;
    size_t commitStagingRules() noexcept;

    // Fast atomic update for per-app Wi-Fi / Cellular / Screen-Off toggles without reloading tries.
    void updateAppRulesLive(const int32_t* uids, const uint8_t* flags, size_t count) noexcept;

    size_t drainEventsInto(uint8_t* dst, size_t maxBytes) noexcept {
        return eventRing_.popBatchInto(dst, maxBytes);
    }

    EngineStats getStats() const noexcept;

    // Methods invoked from UdpProxy / TcpProxy on the engine thread (zero locks)
    EngineMode engineMode() const noexcept { return static_cast<EngineMode>(mode_.load(std::memory_order_relaxed)); }
    NetworkType networkType() const noexcept { return static_cast<NetworkType>(networkType_.load(std::memory_order_relaxed)); }
    bool isScreenOff() const noexcept { return isScreenOff_.load(std::memory_order_relaxed); }
    bool sleepShieldActive() const noexcept { return sleepShieldActive_.load(std::memory_order_relaxed); }
    bool blockQuic() const noexcept { return blockQuic_.load(std::memory_order_relaxed); }
    bool blockIpv6Leaks() const noexcept { return blockIpv6Leaks_.load(std::memory_order_relaxed); }
    DnsBlockMode dnsBlockMode() const noexcept { return static_cast<DnsBlockMode>(dnsBlockMode_.load(std::memory_order_relaxed)); }
    uint8_t shieldMask() const noexcept { return shieldMask_.load(std::memory_order_relaxed); }

    void getUpstreamDns(uint8_t outIp[16], bool& outIsIpv6) const noexcept;
    bool protectSocket(int fd) const noexcept;
    int32_t resolveUid(const ParsedPacket& parsed, uint64_t nowMs) noexcept;
    BlockAction evaluateAppPolicy(int32_t uid) const noexcept;
    TrieMatch matchDomain(int32_t uid, std::string_view domain, bool& isAppOverride) const noexcept;
    ReverseDnsCache& reverseDns() noexcept { return reverseDns_; }
    void writeTun(const uint8_t* data, size_t len) noexcept;
    void addAllowedBytes(uint64_t bytes) noexcept { bytesAllowed_.fetch_add(bytes, std::memory_order_relaxed); }

    void recordEvent(
        uint64_t nowMs,
        int32_t uid,
        uint16_t srcPort,
        uint16_t dstPort,
        uint8_t proto,
        BlockAction action,
        uint8_t category,
        uint8_t flags,
        uint32_t bytes,
        const uint8_t dstIp[16],
        bool isIpv6,
        const char* domain
    ) noexcept;

private:
    void workerLoop() noexcept;
    void wakeWorker() noexcept;
    void applyPendingUpdatesOnWorker() noexcept;

    PlatformCallbacks cb_{};
    int tunFd_ = -1;
    int epollFd_ = -1;
    int wakeFd_ = -1;
    int32_t selfUid_ = -1;
    std::thread worker_;

    std::atomic<bool> running_{false};
    std::atomic<bool> stopRequested_{false};
    std::atomic<uint8_t> mode_{MODE_FULL_FIREWALL};
    std::atomic<uint8_t> networkType_{NET_WIFI};
    std::atomic<bool> isScreenOff_{false};
    std::atomic<bool> sleepShieldActive_{false};
    std::atomic<bool> blockQuic_{true};
    std::atomic<bool> blockIpv6Leaks_{true};
    std::atomic<uint8_t> dnsBlockMode_{DNS_BLOCK_ZERO_IP};
    std::atomic<uint8_t> shieldMask_{CAT_ADS | CAT_TRACKERS | CAT_OEM | CAT_MALWARE};

    mutable std::mutex dnsMutex_;
    uint8_t upstreamDnsIp_[16]{1, 1, 1, 1};
    bool upstreamDnsIsIpv6_ = false;

    std::mutex pendingMutex_;
    std::shared_ptr<RuleSnapshot> pendingSnapshot_;
    std::vector<std::pair<int32_t, uint8_t>> pendingAppFlags_;
    bool hasPendingSnapshot_ = false;
    bool hasPendingAppFlags_ = false;

    // Owned exclusively by engine worker thread (zero lock on hot packet path!)
    std::shared_ptr<RuleSnapshot> activeSnapshot_;
    std::vector<std::pair<int32_t, uint8_t>> liveAppFlagsSorted_;

    // Staging builder (guarded by stagingMutex_)
    std::mutex stagingMutex_;
    std::shared_ptr<RuleSnapshot> stagingSnapshot_;
    std::vector<AppDomainOverride> stagingAppDomains_;

    EventRing<1024> eventRing_;
    ReverseDnsCache reverseDns_;
    UidCache uidCache_;
    UdpProxy* udpProxy_ = nullptr;
    TcpProxy* tcpProxy_ = nullptr;

    std::atomic<uint64_t> packetsIn_{0};
    std::atomic<uint64_t> packetsOut_{0};
    std::atomic<uint64_t> bytesAllowed_{0};
    std::atomic<uint64_t> bytesBlocked_{0};
    std::atomic<uint64_t> allowedFlows_{0};
    std::atomic<uint64_t> blockedFlows_{0};
    std::atomic<uint64_t> ghostPings_{0};
    std::atomic<uint64_t> dnsBlocked_{0};
    std::atomic<uint64_t> sniBlocked_{0};
    std::atomic<uint64_t> activeTcpCount_{0};
    std::atomic<uint64_t> activeUdpCount_{0};
};

} // namespace netpulse

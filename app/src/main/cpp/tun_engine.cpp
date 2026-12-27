#include "tun_engine.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <new>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/prctl.h>
#include <unistd.h>
#include <zlib.h>

#include "udp_proxy.hpp"

namespace netpulse {

namespace {

static constexpr uint64_t kFdKindTun = 1ull << 32;
static constexpr uint64_t kFdKindWake = 2ull << 32;
static constexpr uint64_t kFdKindUdp = 3ull << 32;
static constexpr uint64_t kFdKindTcp = 4ull << 32;
static constexpr uint64_t kFdKindMask = 0xFFFFFFFFull << 32;
static constexpr uint64_t kSlotMask = 0xFFFFFFFFull;

uint64_t nowEpochMs() noexcept {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count()
    );
}

uint64_t nowMonotonicMs() noexcept {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count()
    );
}

void setNonBlocking(int fd) noexcept {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

} // namespace

EngineContext::~EngineContext() {
    stop();
}

bool EngineContext::start(int tunFd, EngineMode mode, int32_t selfUid, const PlatformCallbacks& cb) noexcept {
    if (running_.load(std::memory_order_acquire)) {
        stop();
    }
    if (tunFd < 0) return false;

    tunFd_ = tunFd;
    selfUid_ = selfUid;
    cb_ = cb;
    mode_.store(static_cast<uint8_t>(mode), std::memory_order_relaxed);
    stopRequested_.store(false, std::memory_order_relaxed);

    epollFd_ = epoll_create1(EPOLL_CLOEXEC);
    if (epollFd_ < 0) return false;

    wakeFd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wakeFd_ < 0) {
        ::close(epollFd_);
        epollFd_ = -1;
        return false;
    }

    setNonBlocking(tunFd_);

    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.u64 = kFdKindTun;
    if (epoll_ctl(epollFd_, EPOLL_CTL_ADD, tunFd_, &ev) < 0) {
        ::close(wakeFd_);
        ::close(epollFd_);
        wakeFd_ = -1;
        epollFd_ = -1;
        return false;
    }

    ev.events = EPOLLIN;
    ev.data.u64 = kFdKindWake;
    if (epoll_ctl(epollFd_, EPOLL_CTL_ADD, wakeFd_, &ev) < 0) {
        ::close(wakeFd_);
        ::close(epollFd_);
        wakeFd_ = -1;
        epollFd_ = -1;
        return false;
    }

    reverseDns_.clear();
    uidCache_.clear();
    eventRing_.clear();

    packetsIn_.store(0, std::memory_order_relaxed);
    packetsOut_.store(0, std::memory_order_relaxed);
    bytesAllowed_.store(0, std::memory_order_relaxed);
    bytesBlocked_.store(0, std::memory_order_relaxed);
    allowedFlows_.store(0, std::memory_order_relaxed);
    blockedFlows_.store(0, std::memory_order_relaxed);
    ghostPings_.store(0, std::memory_order_relaxed);
    dnsBlocked_.store(0, std::memory_order_relaxed);
    sniBlocked_.store(0, std::memory_order_relaxed);

    if (!activeSnapshot_) {
        std::lock_guard<std::mutex> lock(pendingMutex_);
        if (pendingSnapshot_) {
            activeSnapshot_ = pendingSnapshot_;
            liveAppFlagsSorted_ = activeSnapshot_->appFlagsSorted;
            hasPendingSnapshot_ = false;
        } else {
            auto emptySnap = std::make_shared<RuleSnapshot>();
            emptySnap->globalTrie.finalize();
            activeSnapshot_ = std::move(emptySnap);
        }
    }

    udpProxy_ = new (std::nothrow) UdpProxy();
    tcpProxy_ = new (std::nothrow) TcpProxy();
    if (!udpProxy_ || !tcpProxy_) {
        delete udpProxy_;
        delete tcpProxy_;
        udpProxy_ = nullptr;
        tcpProxy_ = nullptr;
        ::close(wakeFd_);
        ::close(epollFd_);
        wakeFd_ = -1;
        epollFd_ = -1;
        return false;
    }

    udpProxy_->init(this, epollFd_);
    tcpProxy_->init(this, epollFd_);

    running_.store(true, std::memory_order_release);
    worker_ = std::thread(&EngineContext::workerLoop, this);
    return true;
}

void EngineContext::stop() noexcept {
    if (!running_.load(std::memory_order_acquire) && !worker_.joinable()) {
        return;
    }
    stopRequested_.store(true, std::memory_order_release);
    wakeWorker();
    if (worker_.joinable()) {
        worker_.join();
    }
    if (udpProxy_) {
        udpProxy_->closeAll();
        delete udpProxy_;
        udpProxy_ = nullptr;
    }
    if (tcpProxy_) {
        tcpProxy_->closeAll();
        delete tcpProxy_;
        tcpProxy_ = nullptr;
    }
    if (wakeFd_ >= 0) {
        ::close(wakeFd_);
        wakeFd_ = -1;
    }
    if (epollFd_ >= 0) {
        ::close(epollFd_);
        epollFd_ = -1;
    }
    tunFd_ = -1;
    activeTcpCount_.store(0, std::memory_order_relaxed);
    activeUdpCount_.store(0, std::memory_order_relaxed);
    running_.store(false, std::memory_order_release);
}

void EngineContext::wakeWorker() noexcept {
    if (wakeFd_ >= 0) {
        uint64_t val = 1;
        (void)::write(wakeFd_, &val, sizeof(val));
    }
}

void EngineContext::setNetworkState(
    NetworkType type,
    const uint8_t upstreamV4[4],
    bool hasV4,
    const uint8_t upstreamV6[16],
    bool hasV6
) noexcept {
    networkType_.store(static_cast<uint8_t>(type), std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lock(dnsMutex_);
        if (hasV4 && upstreamV4 != nullptr) {
            std::memcpy(upstreamDnsV4_, upstreamV4, 4);
            hasUpstreamV4_ = true;
        } else {
            hasUpstreamV4_ = false;
        }
        if (hasV6 && upstreamV6 != nullptr) {
            std::memcpy(upstreamDnsV6_, upstreamV6, 16);
            hasUpstreamV6_ = true;
        } else {
            hasUpstreamV6_ = false;
        }
        if (!hasUpstreamV4_ && !hasUpstreamV6_) {
            upstreamDnsV4_[0] = 1; upstreamDnsV4_[1] = 1; upstreamDnsV4_[2] = 1; upstreamDnsV4_[3] = 1;
            hasUpstreamV4_ = true;
        }
    }
    policyEpoch_.fetch_add(1, std::memory_order_relaxed);
    wakeWorker();
}

void EngineContext::setScreenState(bool isScreenOff, bool sleepShieldActive) noexcept {
    isScreenOff_.store(isScreenOff, std::memory_order_relaxed);
    sleepShieldActive_.store(sleepShieldActive, std::memory_order_relaxed);
    policyEpoch_.fetch_add(1, std::memory_order_relaxed);
    wakeWorker();
}

void EngineContext::setConfig(
    bool blockQuic,
    bool suppressIpv6Aaaa,
    bool strictDnsGuard,
    DnsBlockMode dnsBlockMode,
    uint8_t shieldMask
) noexcept {
    blockQuic_.store(blockQuic, std::memory_order_relaxed);
    suppressIpv6Aaaa_.store(suppressIpv6Aaaa, std::memory_order_relaxed);
    strictDnsGuard_.store(strictDnsGuard, std::memory_order_relaxed);
    dnsBlockMode_.store(static_cast<uint8_t>(dnsBlockMode), std::memory_order_relaxed);
    shieldMask_.store(static_cast<uint8_t>(shieldMask & SHIELD_ALL_MASK), std::memory_order_relaxed);
    policyEpoch_.fetch_add(1, std::memory_order_relaxed);
    wakeWorker();
}

void EngineContext::getUpstreamDnsForFamily(bool preferIpv6, uint8_t outIp[16], bool& outIsIpv6) const noexcept {
    std::lock_guard<std::mutex> lock(dnsMutex_);
    std::memset(outIp, 0, 16);
    if (preferIpv6 && hasUpstreamV6_) {
        std::memcpy(outIp, upstreamDnsV6_, 16);
        outIsIpv6 = true;
        return;
    }
    if (hasUpstreamV4_) {
        std::memcpy(outIp, upstreamDnsV4_, 4);
        outIsIpv6 = false;
        return;
    }
    if (hasUpstreamV6_) {
        std::memcpy(outIp, upstreamDnsV6_, 16);
        outIsIpv6 = true;
        return;
    }
    outIp[0] = 1; outIp[1] = 1; outIp[2] = 1; outIp[3] = 1;
    outIsIpv6 = false;
}

void EngineContext::resetStagingRules() noexcept {
    std::lock_guard<std::mutex> lock(stagingMutex_);
    stagingSnapshot_ = std::make_shared<RuleSnapshot>();
    stagingAppDomains_.clear();
}

size_t EngineContext::addStagingTextBuffer(const char* data, size_t len, uint8_t categoryBit) noexcept {
    std::lock_guard<std::mutex> lock(stagingMutex_);
    if (!stagingSnapshot_) stagingSnapshot_ = std::make_shared<RuleSnapshot>();
    return stagingSnapshot_->globalTrie.loadTextBuffer(data, len, categoryBit);
}

size_t EngineContext::addStagingGzBytes(const uint8_t* data, size_t len, uint8_t categoryBit) noexcept {
    if (data == nullptr || len == 0) return 0;

    z_stream strm{};
    strm.next_in = const_cast<Bytef*>(data);
    strm.avail_in = static_cast<uInt>(len);
    if (inflateInit2(&strm, 16 + MAX_WBITS) != Z_OK) {
        return 0;
    }

    std::string decompressed;
    decompressed.reserve(len * 4);
    char chunk[16384];
    int ret = Z_OK;
    while (ret == Z_OK) {
        strm.next_out = reinterpret_cast<Bytef*>(chunk);
        strm.avail_out = sizeof(chunk);
        ret = inflate(&strm, Z_NO_FLUSH);
        if (ret != Z_OK && ret != Z_STREAM_END) {
            inflateEnd(&strm);
            return 0;
        }
        const size_t have = sizeof(chunk) - strm.avail_out;
        decompressed.append(chunk, have);
        if (decompressed.size() > 16u * 1024u * 1024u) {
            inflateEnd(&strm);
            return 0;
        }
    }
    inflateEnd(&strm);

    std::lock_guard<std::mutex> lock(stagingMutex_);
    if (!stagingSnapshot_) stagingSnapshot_ = std::make_shared<RuleSnapshot>();
    return stagingSnapshot_->globalTrie.loadTextBuffer(decompressed.data(), decompressed.size(), categoryBit);
}

bool EngineContext::addStagingDomain(std::string_view domain, uint8_t categoryBit) noexcept {
    std::lock_guard<std::mutex> lock(stagingMutex_);
    if (!stagingSnapshot_) stagingSnapshot_ = std::make_shared<RuleSnapshot>();
    return stagingSnapshot_->globalTrie.insertRawLine(domain, categoryBit);
}

bool EngineContext::addStagingAppDomain(int32_t uid, std::string_view domain, bool isAllow) noexcept {
    if (uid < 0 || domain.empty()) return false;
    std::lock_guard<std::mutex> lock(stagingMutex_);
    stagingAppDomains_.push_back(AppDomainOverride{uid, std::string(domain), isAllow});
    return true;
}

void EngineContext::setStagingAppRules(const int32_t* uids, const uint8_t* flags, size_t count) noexcept {
    std::lock_guard<std::mutex> lock(stagingMutex_);
    if (!stagingSnapshot_) stagingSnapshot_ = std::make_shared<RuleSnapshot>();
    auto& vec = stagingSnapshot_->appFlagsSorted;
    vec.clear();
    vec.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        vec.emplace_back(uids[i], flags[i]);
    }
    std::sort(vec.begin(), vec.end(), [](const auto& a, const auto& b) {
        return a.first < b.first;
    });
}

size_t EngineContext::commitStagingRules() noexcept {
    std::shared_ptr<RuleSnapshot> snap;
    std::vector<AppDomainOverride> appDoms;
    {
        std::lock_guard<std::mutex> lock(stagingMutex_);
        if (!stagingSnapshot_) return 0;
        snap = std::move(stagingSnapshot_);
        appDoms = std::move(stagingAppDomains_);
    }

    for (const auto& ov : appDoms) {
        snap->perAppTries[ov.uid].insertRawLine(ov.domain, ov.isAllow ? CAT_USER_ALLOW : CAT_USER_BLOCK);
    }
    for (auto& kv : snap->perAppTries) {
        kv.second.finalize();
    }
    snap->globalTrie.finalize();
    const size_t totalDomains = snap->globalTrie.domainCount();

    {
        std::lock_guard<std::mutex> lock(pendingMutex_);
        pendingSnapshot_ = std::move(snap);
        hasPendingSnapshot_ = true;
    }
    wakeWorker();
    return totalDomains;
}

void EngineContext::updateAppRulesLive(const int32_t* uids, const uint8_t* flags, size_t count) noexcept {
    std::vector<std::pair<int32_t, uint8_t>> sorted;
    sorted.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        sorted.emplace_back(uids[i], flags[i]);
    }
    std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
        return a.first < b.first;
    });

    {
        std::lock_guard<std::mutex> lock(pendingMutex_);
        pendingAppFlags_ = std::move(sorted);
        hasPendingAppFlags_ = true;
    }
    wakeWorker();
}

void EngineContext::applyPendingUpdatesOnWorker() noexcept {
    std::shared_ptr<RuleSnapshot> newSnap;
    std::vector<std::pair<int32_t, uint8_t>> newFlags;
    bool gotSnap = false;
    bool gotFlags = false;
    {
        std::lock_guard<std::mutex> lock(pendingMutex_);
        if (hasPendingSnapshot_) {
            newSnap = std::move(pendingSnapshot_);
            hasPendingSnapshot_ = false;
            gotSnap = true;
        }
        if (hasPendingAppFlags_) {
            newFlags = std::move(pendingAppFlags_);
            hasPendingAppFlags_ = false;
            gotFlags = true;
        }
    }
    if (gotSnap && newSnap) {
        activeSnapshot_ = std::move(newSnap);
        if (!gotFlags) {
            liveAppFlagsSorted_ = activeSnapshot_->appFlagsSorted;
        }
        policyEpoch_.fetch_add(1, std::memory_order_relaxed);
    }
    if (gotFlags) {
        liveAppFlagsSorted_ = std::move(newFlags);
        policyEpoch_.fetch_add(1, std::memory_order_relaxed);
    }
}

bool EngineContext::protectSocket(int fd) const noexcept {
    if (cb_.protectSocket == nullptr) return true;
    return cb_.protectSocket(cb_.userData, fd);
}

int32_t EngineContext::resolveUid(const ParsedPacket& parsed, uint64_t nowMs) noexcept {
    FlowKey key{};
    bool normSrcV6 = false, normDstV6 = false;
    normalizeIp(parsed.srcIp, parsed.isIpv6, key.srcIp, normSrcV6);
    normalizeIp(parsed.dstIp, parsed.isIpv6, key.dstIp, normDstV6);
    key.srcPort = parsed.srcPort;
    key.dstPort = parsed.dstPort;
    key.protocol = parsed.protocol;
    key.isIpv6 = (normSrcV6 || normDstV6) ? 1 : 0;

    int32_t cachedUid = -1;
    if (uidCache_.lookup(key, nowMs, cachedUid)) {
        return cachedUid;
    }

    int32_t uid = -1;
    if (cb_.lookupUid != nullptr && (parsed.protocol == PROTO_TCP || parsed.protocol == PROTO_UDP)) {
        uid = cb_.lookupUid(
            cb_.userData,
            parsed.protocol,
            key.isIpv6 != 0,
            key.srcIp,
            parsed.srcPort,
            key.dstIp,
            parsed.dstPort
        );
    }

    if (uid >= 0) {
        uidCache_.put(key, uid, nowMs);
        return uid;
    }

    // Fallback for ultra-short UDP/QUIC bursts where the socket closed before binder IPC returned
    int32_t portUid = -1;
    if (uidCache_.lookupPortHint(parsed.srcPort, parsed.protocol, nowMs, portUid)) {
        return portUid;
    }
    return -1;
}

uint8_t EngineContext::getAppFlags(int32_t uid) const noexcept {
    if (uid < 0 || liveAppFlagsSorted_.empty()) return RULE_NONE;
    auto it = std::lower_bound(
        liveAppFlagsSorted_.begin(),
        liveAppFlagsSorted_.end(),
        uid,
        [](const std::pair<int32_t, uint8_t>& item, int32_t target) {
            return item.first < target;
        }
    );
    if (it != liveAppFlagsSorted_.end() && it->first == uid) {
        return it->second;
    }
    return RULE_NONE;
}

bool EngineContext::isAppObserveMode(int32_t uid) const noexcept {
    return (getAppFlags(uid) & RULE_OBSERVE_MODE) != 0;
}

bool EngineContext::isAppBypassed(int32_t uid) const noexcept {
    return (getAppFlags(uid) & RULE_BYPASS_APP) != 0;
}

BlockAction EngineContext::evaluateAppPolicy(int32_t uid) const noexcept {
    if (uid < 0 || uid == selfUid_) return ACTION_ALLOWED;
    const uint8_t flags = getAppFlags(uid);
    if ((flags & RULE_BYPASS_APP) != 0) return ACTION_ALLOWED;

    const NetworkType net = networkType();
    if (net == NET_CELLULAR && (flags & RULE_BLOCK_CELLULAR) != 0) {
        return ACTION_BLOCKED_APP_CELL;
    }
    if (net == NET_WIFI && (flags & RULE_BLOCK_WIFI) != 0) {
        return ACTION_BLOCKED_APP_WIFI;
    }
    if (isScreenOff()) {
        if ((flags & RULE_BLOCK_SCREEN_OFF) != 0) {
            return ACTION_BLOCKED_APP_SCREEN_OFF;
        }
        if (sleepShieldActive() && uid >= 10000 && (flags & RULE_SLEEP_EXEMPT) == 0) {
            return ACTION_BLOCKED_SLEEP_SHIELD;
        }
    }
    return ACTION_ALLOWED;
}

TrieMatch EngineContext::matchDomain(int32_t uid, std::string_view domain, bool& isAppOverride) const noexcept {
    if (!activeSnapshot_) {
        isAppOverride = false;
        return TrieMatch{};
    }
    return activeSnapshot_->matchDomain(uid, domain, shieldMask(), isAppOverride);
}

void EngineContext::writeTun(const uint8_t* data, size_t len) noexcept {
    if (tunFd_ < 0 || data == nullptr || len == 0) return;
    const ssize_t written = ::write(tunFd_, data, len);
    if (written > 0) {
        packetsOut_.fetch_add(1, std::memory_order_relaxed);
    }
}

void EngineContext::recordEvent(
    uint64_t /*nowMs*/,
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
) noexcept {
    if (action == ACTION_ALLOWED) {
        allowedFlows_.fetch_add(1, std::memory_order_relaxed);
    } else {
        blockedFlows_.fetch_add(1, std::memory_order_relaxed);
        bytesBlocked_.fetch_add(bytes, std::memory_order_relaxed);
        if (action == ACTION_BLOCKED_DNS_DOMAIN || action == ACTION_BLOCKED_STRICT_DNS) {
            dnsBlocked_.fetch_add(1, std::memory_order_relaxed);
        } else if (action == ACTION_BLOCKED_SNI_DOMAIN) {
            sniBlocked_.fetch_add(1, std::memory_order_relaxed);
        }
    }
    if ((flags & EVT_FLAG_SCREEN_OFF) != 0) {
        ghostPings_.fetch_add(1, std::memory_order_relaxed);
    }

    EventRecord rec{};
    rec.timestampMs = nowEpochMs();
    rec.uid = uid;
    rec.bytes = bytes;
    rec.srcPort = srcPort;
    rec.dstPort = dstPort;
    rec.protocol = proto;
    rec.action = static_cast<uint8_t>(action);
    rec.category = category;
    rec.flags = flags;
    formatIpAddress(dstIp, isIpv6, rec.dstIp);
    if (domain != nullptr && domain[0] != '\0') {
        copyCStr(rec.domain, sizeof(rec.domain), domain, std::strlen(domain));
    }
    eventRing_.push(rec);
}

EngineStats EngineContext::getStats() const noexcept {
    EngineStats s{};
    s.packetsIn = packetsIn_.load(std::memory_order_relaxed);
    s.packetsOut = packetsOut_.load(std::memory_order_relaxed);
    s.bytesAllowed = bytesAllowed_.load(std::memory_order_relaxed);
    s.bytesBlocked = bytesBlocked_.load(std::memory_order_relaxed);
    s.allowedFlows = allowedFlows_.load(std::memory_order_relaxed);
    s.blockedFlows = blockedFlows_.load(std::memory_order_relaxed);
    s.ghostPings = ghostPings_.load(std::memory_order_relaxed);
    s.dnsBlocked = dnsBlocked_.load(std::memory_order_relaxed);
    s.sniBlocked = sniBlocked_.load(std::memory_order_relaxed);
    s.droppedEvents = eventRing_.droppedCount();
    s.activeTcp = activeTcpCount_.load(std::memory_order_relaxed);
    s.activeUdp = activeUdpCount_.load(std::memory_order_relaxed);
    return s;
}

void EngineContext::workerLoop() noexcept {
    prctl(PR_SET_NAME, "netpulse-tun", 0, 0, 0);
    if (cb_.onThreadStart != nullptr) {
        cb_.onThreadStart(cb_.userData);
    }

    static constexpr int kMaxEvents = 64;
    epoll_event events[kMaxEvents];
    uint8_t tunBuf[65536];
    uint64_t lastGcMs = nowMonotonicMs();

    while (!stopRequested_.load(std::memory_order_acquire)) {
        const int nfds = epoll_wait(epollFd_, events, kMaxEvents, 2000);
        const uint64_t nowMs = nowMonotonicMs();

        if (nfds < 0) {
            if (errno == EINTR) continue;
            break;
        }

        for (int i = 0; i < nfds; ++i) {
            const uint64_t tag = events[i].data.u64;
            const uint64_t kind = tag & kFdKindMask;
            const size_t slot = static_cast<size_t>(tag & kSlotMask);

            if (kind == kFdKindWake) {
                uint64_t drain = 0;
                while (::read(wakeFd_, &drain, sizeof(drain)) > 0) {}
                applyPendingUpdatesOnWorker();
                if (stopRequested_.load(std::memory_order_acquire)) break;
            } else if (kind == kFdKindTun) {
                for (int burst = 0; burst < 64; ++burst) {
                    const ssize_t n = ::read(tunFd_, tunBuf, sizeof(tunBuf));
                    if (n < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        stopRequested_.store(true, std::memory_order_release);
                        break;
                    }
                    if (n == 0) break;

                    packetsIn_.fetch_add(1, std::memory_order_relaxed);
                    ParsedPacket parsed;
                    if (!parseIpPacket(tunBuf, static_cast<size_t>(n), parsed) || parsed.isFragment) {
                        continue;
                    }
                    if (engineMode() == MODE_LITE_BLACKHOLE) {
                        uint8_t rejectBuf[1600];
                        if (parsed.protocol == PROTO_TCP) {
                            const size_t rstLen = buildSyntheticTcpRst(parsed, rejectBuf, sizeof(rejectBuf));
                            if (rstLen > 0) writeTun(rejectBuf, rstLen);
                        } else if (parsed.protocol == PROTO_UDP) {
                            const size_t icmpLen = buildIcmpUnreachable(tunBuf, static_cast<size_t>(n), parsed, true, rejectBuf, sizeof(rejectBuf));
                            if (icmpLen > 0) writeTun(rejectBuf, icmpLen);
                        }
                        continue;
                    }
                    if (parsed.protocol == PROTO_UDP) {
                        udpProxy_->handlePacket(tunBuf, static_cast<size_t>(n), parsed, nowMs);
                    } else if (parsed.protocol == PROTO_TCP) {
                        if (engineMode() == MODE_FULL_FIREWALL) {
                            tcpProxy_->handlePacket(tunBuf, static_cast<size_t>(n), parsed, nowMs);
                        }
                    }
                }
            } else if (kind == kFdKindUdp) {
                udpProxy_->handleSocketEvent(slot, events[i].events, nowMs);
            } else if (kind == kFdKindTcp) {
                tcpProxy_->handleSocketEvent(slot, events[i].events, nowMs);
            }
        }

        if (nowMs - lastGcMs >= 5000) {
            udpProxy_->garbageCollect(nowMs);
            tcpProxy_->garbageCollect(nowMs);
            lastGcMs = nowMs;
        }
        activeTcpCount_.store(tcpProxy_->activeCount(), std::memory_order_relaxed);
        activeUdpCount_.store(udpProxy_->activeCount(), std::memory_order_relaxed);
    }

    if (cb_.onThreadExit != nullptr) {
        cb_.onThreadExit(cb_.userData);
    }
}

} // namespace netpulse

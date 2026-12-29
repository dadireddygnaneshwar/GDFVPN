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

bool EngineContext::mapRulesFd(int fd, int64_t off, int64_t len) noexcept {
    std::lock_guard<std::mutex> lock(brainMutex_);
    return tieredRules_.mapFd(fd, off, len);
}

bool EngineContext::mapEntitiesFd(int fd, int64_t off, int64_t len) noexcept {
    std::lock_guard<std::mutex> lock(brainMutex_);
    return entityGraph_.mapFd(fd, off, len);
}

bool EngineContext::mapAsnFd(int fd, int64_t off, int64_t len) noexcept {
    std::lock_guard<std::mutex> lock(brainMutex_);
    return asnMap_.mapFd(fd, off, len);
}

bool EngineContext::mapBrainPaths(const char* rulesPath, const char* entitiesPath, const char* asnPath) noexcept {
    std::lock_guard<std::mutex> lock(brainMutex_);
    bool ok = true;
    if (rulesPath) ok = tieredRules_.mapPath(rulesPath) && ok;
    if (entitiesPath) ok = entityGraph_.mapPath(entitiesPath) && ok;
    if (asnPath) ok = asnMap_.mapPath(asnPath) && ok;
    return ok;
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
    alertRing_.clear();
    anomalyEngine_.reset();
    breakageDetector_.reset();

    packetsIn_.store(0, std::memory_order_relaxed);
    packetsOut_.store(0, std::memory_order_relaxed);
    bytesAllowed_.store(0, std::memory_order_relaxed);
    bytesBlocked_.store(0, std::memory_order_relaxed);
    allowedFlows_.store(0, std::memory_order_relaxed);
    blockedFlows_.store(0, std::memory_order_relaxed);
    ghostPings_.store(0, std::memory_order_relaxed);
    dnsBlocked_.store(0, std::memory_order_relaxed);
    sniBlocked_.store(0, std::memory_order_relaxed);
    firstPartyAllowed_.store(0, std::memory_order_relaxed);
    tier0Allowed_.store(0, std::memory_order_relaxed);
    dgaFlagged_.store(0, std::memory_order_relaxed);
    beaconsDetected_.store(0, std::memory_order_relaxed);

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
        const ssize_t rc = ::write(wakeFd_, &val, sizeof(val));
        (void)rc;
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
    const bool prevOff = isScreenOff_.exchange(isScreenOff, std::memory_order_relaxed);
    sleepShieldActive_.store(sleepShieldActive, std::memory_order_relaxed);
    if (prevOff && !isScreenOff) {
        anomalyEngine_.resetScreenOffUploads();
    }
    policyEpoch_.fetch_add(1, std::memory_order_relaxed);
    wakeWorker();
}

void EngineContext::setActivityState(bool mediaActive, int32_t mediaUid, bool callActive, int32_t callUid) noexcept {
    mediaActive_.store(mediaActive, std::memory_order_relaxed);
    activeMediaUid_.store(mediaUid, std::memory_order_relaxed);
    callActive_.store(callActive, std::memory_order_relaxed);
    activeCallUid_.store(callUid, std::memory_order_relaxed);
    policyEpoch_.fetch_add(1, std::memory_order_relaxed);
    wakeWorker();
}

void EngineContext::setForegroundUid(int32_t uid) noexcept {
    pendingFgUid_.store(uid, std::memory_order_relaxed);
    hasPendingFgUid_.store(true, std::memory_order_release);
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

bool EngineContext::addStagingAppDomain(int32_t uid, std::string_view domain, bool isAllow, bool isSelfHealed) noexcept {
    if (uid < 0 || domain.empty()) return false;
    std::lock_guard<std::mutex> lock(stagingMutex_);
    stagingAppDomains_.push_back(AppDomainOverride{uid, std::string(domain), isAllow, isSelfHealed});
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

void EngineContext::addStagingAppMeta(int32_t uid, uint16_t entityId, uint8_t pkgFlags, std::string_view pkgName) noexcept {
    if (uid < 0) return;
    std::lock_guard<std::mutex> lock(stagingMutex_);
    if (!stagingSnapshot_) stagingSnapshot_ = std::make_shared<RuleSnapshot>();
    stagingSnapshot_->appMetaSorted.push_back(AppMetaEntry{uid, entityId, pkgFlags, std::string(pkgName)});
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
        if (ov.isSelfHealed && ov.isAllow) {
            snap->perAppSelfHealTries[ov.uid].insertRawLine(ov.domain, CAT_USER_ALLOW);
        } else {
            snap->perAppTries[ov.uid].insertRawLine(ov.domain, ov.isAllow ? CAT_USER_ALLOW : CAT_USER_BLOCK);
        }
    }
    for (auto& kv : snap->perAppTries) {
        kv.second.finalize();
    }
    for (auto& kv : snap->perAppSelfHealTries) {
        kv.second.finalize();
    }
    std::sort(snap->appMetaSorted.begin(), snap->appMetaSorted.end(), [](const AppMetaEntry& a, const AppMetaEntry& b) {
        return a.uid < b.uid;
    });
    snap->globalTrie.finalize();
    const size_t totalDomains = tieredRules_.isLoaded()
        ? (tieredRules_.totalDomains() + snap->globalTrie.domainCount())
        : snap->globalTrie.domainCount();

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
    if (hasPendingFgUid_.exchange(false, std::memory_order_acquire)) {
        breakageDetector_.setForegroundUid(pendingFgUid_.load(std::memory_order_relaxed), nowMonotonicMs());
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

const AppMetaEntry* EngineContext::getAppMeta(int32_t uid) const noexcept {
    if (!activeSnapshot_) return nullptr;
    return activeSnapshot_->getAppMeta(uid);
}

bool EngineContext::isAppObserveMode(int32_t uid) const noexcept {
    return (getAppFlags(uid) & RULE_OBSERVE_MODE) != 0;
}

bool EngineContext::isAppBypassed(int32_t uid) const noexcept {
    return (getAppFlags(uid) & RULE_BYPASS_APP) != 0;
}

bool EngineContext::isAppStrict(int32_t uid) const noexcept {
    return (getAppFlags(uid) & RULE_STRICT_PROFILE) != 0;
}

bool EngineContext::isAppCloudBackup(int32_t uid) const noexcept {
    const AppMetaEntry* m = getAppMeta(uid);
    return m != nullptr && (m->pkgFlags & PKG_FLAG_CLOUD_BACKUP) != 0;
}

bool EngineContext::isAppMediaOrComms(int32_t uid) const noexcept {
    const AppMetaEntry* m = getAppMeta(uid);
    return m != nullptr && (m->pkgFlags & PKG_FLAG_MEDIA_COMMS) != 0;
}

BlockAction EngineContext::evaluateAppPolicy(
    int32_t uid,
    bool isTier0Push,
    bool isDrainTransfer,
    uint8_t* outReason
) const noexcept {
    if (outReason) *outReason = REASON_ALLOWED_NORMAL;
    // Protected System UIDs: never apply blanket blackouts to root/system/radio/netd/network_stack
    if (uid < 0 || uid == selfUid_ || isProtectedSystemUid(uid)) return ACTION_ALLOWED;

    const uint8_t flags = getAppFlags(uid);
    if ((flags & RULE_BYPASS_APP) != 0) return ACTION_ALLOWED;

    const NetworkType net = networkType();

    // Offline Jail overrides even Tier 0 push and drain transfers
    if ((flags & RULE_OFFLINE_JAIL) != 0) {
        if (outReason) *outReason = REASON_APP_POLICY;
        return (net == NET_CELLULAR) ? ACTION_BLOCKED_APP_CELL : ACTION_BLOCKED_APP_WIFI;
    }

    if (net == NET_CELLULAR && (flags & RULE_BLOCK_CELLULAR) != 0) {
        if (outReason) *outReason = REASON_APP_POLICY;
        return ACTION_BLOCKED_APP_CELL;
    }
    if (net == NET_WIFI && (flags & RULE_BLOCK_WIFI) != 0) {
        if (outReason) *outReason = REASON_APP_POLICY;
        return ACTION_BLOCKED_APP_WIFI;
    }

    if (isScreenOff()) {
        // Activity-Aware Smart Sleep Shield guards
        if (isTier0Push) {
            if (outReason) *outReason = REASON_TIER0_CRITICAL_ALLOW;
            return ACTION_ALLOWED;
        }
        if (isDrainTransfer) {
            if (outReason) *outReason = REASON_DRAIN_SURVIVED;
            return ACTION_ALLOWED;
        }
        if (callActive() && (uid == activeCallUid() || isAppMediaOrComms(uid))) {
            if (outReason) *outReason = REASON_SLEEP_CALL_SAFE;
            return ACTION_ALLOWED;
        }
        if (mediaActive() && (uid == activeMediaUid() || isAppMediaOrComms(uid))) {
            if (outReason) *outReason = REASON_SLEEP_MEDIA_SAFE;
            return ACTION_ALLOWED;
        }
        if ((flags & RULE_BLOCK_SCREEN_OFF) != 0) {
            if (outReason) *outReason = REASON_APP_POLICY;
            return ACTION_BLOCKED_APP_SCREEN_OFF;
        }
        if (sleepShieldActive() && uid >= 10000 && (flags & RULE_SLEEP_EXEMPT) == 0) {
            if (outReason) *outReason = REASON_APP_POLICY;
            return ACTION_BLOCKED_SLEEP_SHIELD;
        }
    }
    return ACTION_ALLOWED;
}

DomainDecision EngineContext::evaluateDomainDecision(
    int32_t uid,
    std::string_view domain,
    bool isCnameTarget
) noexcept {
    DomainDecision d{};
    if (domain.empty()) return d;

    const uint8_t appFlags = getAppFlags(uid);
    const bool strictProfile = (appFlags & RULE_STRICT_PROFILE) != 0;
    const uint8_t activeMask = shieldMask();

    const AppMetaEntry* meta = getAppMeta(uid);
    const uint16_t callerEntity = meta ? meta->entityId : 0;
    const std::string_view callerPkg = meta ? std::string_view(meta->packageName) : std::string_view{};
    d.callerEntityId = callerEntity;

    // 1. Self-healed scoped per-app allow rule (highest user repair precedence)
    if (activeSnapshot_ && uid >= 0 && !activeSnapshot_->perAppSelfHealTries.empty()) {
        auto it = activeSnapshot_->perAppSelfHealTries.find(uid);
        if (it != activeSnapshot_->perAppSelfHealTries.end()) {
            const TrieMatch hm = it->second.match(domain, 0);
            if (hm.isExplicitAllow) {
                d.isBlocked = false;
                d.isAppOverride = true;
                d.isSelfHealed = true;
                d.reasonCode = REASON_SELF_HEALED;
                d.anomalyFlags |= ANOM_SELF_HEALED;
                return d;
            }
        }
    }

    // 2. Manual per-app domain override
    if (activeSnapshot_ && uid >= 0 && !activeSnapshot_->perAppTries.empty()) {
        auto it = activeSnapshot_->perAppTries.find(uid);
        if (it != activeSnapshot_->perAppTries.end()) {
            const TrieMatch am = it->second.match(domain, 0);
            if (am.isExplicitAllow) {
                d.isBlocked = false;
                d.isAppOverride = true;
                d.reasonCode = REASON_USER_ALLOW;
                return d;
            }
            if (am.isExplicitBlock) {
                d.isBlocked = true;
                d.isAppOverride = true;
                d.effectiveCategory = CAT_USER_BLOCK;
                d.reasonCode = REASON_USER_BLOCK;
                return d;
            }
        }
    }

    // 3. Dynamic Global Allowlist (explicit user override)
    TrieMatch dynMatch{};
    if (activeSnapshot_) {
        dynMatch = activeSnapshot_->globalTrie.match(domain, activeMask);
        if (dynMatch.isExplicitAllow) {
            d.isBlocked = false;
            d.reasonCode = REASON_USER_ALLOW;
            return d;
        }
    }

    // 4. Entity ownership lookup (mmap entity_graph.bin + heuristic reversed package)
    uint16_t domEntity = 0;
    bool firstParty = false;
    if (entityGraph_.isLoaded()) {
        firstParty = entityGraph_.isFirstParty(callerEntity, callerPkg, domain, domEntity);
        d.domainEntityId = domEntity;
        d.isFirstParty = firstParty;
        if (firstParty) d.anomalyFlags |= ANOM_FIRST_PARTY;
        else if (domEntity != 0) d.anomalyFlags |= ANOM_THIRD_PARTY;
    }

    // 5. Tiered Confidence Rules (mmap rules_tiered.bin — NPR2)
    if (tieredRules_.isLoaded()) {
        const TieredMatch tm = tieredRules_.match(domain);
        d.isCdnSkip = tm.isCdnSkip();
        d.isOsPush = tm.isOsPush();
        if (d.isOsPush) d.anomalyFlags |= ANOM_OS_PUSH;
        d.tier = tm.highestTier();
        d.effectiveCategory = tm.catMask;

        // Tier 0 Critical Allow beats ALL blocklists (incl. accidental global hosts entries!)
        if (tm.isTier0Allow()) {
            d.isBlocked = false;
            d.tier = 0;
            d.reasonCode = REASON_TIER0_CRITICAL_ALLOW;
            tier0Allowed_.fetch_add(1, std::memory_order_relaxed);
            return d;
        }

        // CDN-safe CNAME rule: never block solely because a CNAME points to a shared cloud CDN
        if (isCnameTarget && tm.isCdnSkip() && !tm.isTier1Block() && !tm.isTier2Tracker()) {
            d.isBlocked = false;
            d.reasonCode = REASON_ALLOWED_NORMAL;
            return d;
        }

        // Tier 1: Pure ad / malware / verified zero-breakage telemetry leaves
        if (tm.isTier1Block()) {
            const bool catEnabled = (tm.catMask == 0) || ((tm.catMask & activeMask) != 0) || ((tm.catMask & CAT_MALWARE) != 0);
            if (catEnabled) {
                d.isBlocked = true;
                d.tier = 1;
                d.reasonCode = isCnameTarget ? REASON_CNAME_CLOAK : REASON_TIER1_PURE_AD;
                return d;
            }
        }

        // Tier 2: Analytics / attribution / social / OEM trackers
        if (tm.isTier2Tracker()) {
            if (firstParty) {
                // First-Party Safe: never break owner app's login/feed/media/API!
                d.isBlocked = false;
                d.tier = 2;
                d.reasonCode = REASON_FIRST_PARTY_SAFE;
                firstPartyAllowed_.fetch_add(1, std::memory_order_relaxed);
                return d;
            }
            const bool catEnabled = (tm.catMask == 0) || ((tm.catMask & activeMask) != 0);
            if (catEnabled) {
                d.isBlocked = true;
                d.tier = 2;
                d.reasonCode = isCnameTarget ? REASON_CNAME_CLOAK : REASON_TIER2_THIRD_PARTY;
                return d;
            }
        }

        // Tier 3: Aggressive / deep-link / referral wrappers (OFF by default; active only in Strict Privacy)
        if (tm.isTier3Aggressive()) {
            if (firstParty) {
                d.isBlocked = false;
                d.tier = 3;
                d.reasonCode = REASON_FIRST_PARTY_SAFE;
                firstPartyAllowed_.fetch_add(1, std::memory_order_relaxed);
                return d;
            }
            if (strictProfile) {
                d.isBlocked = true;
                d.tier = 3;
                d.reasonCode = isCnameTarget ? REASON_CNAME_CLOAK : REASON_TIER3_STRICT;
                return d;
            }
        }
    }

    // 6. Dynamic user global blocklist & imported hosts lists
    if (dynMatch.isBlocked) {
        d.isBlocked = true;
        d.effectiveCategory = dynMatch.effectiveCategory;
        d.reasonCode = isCnameTarget ? REASON_CNAME_CLOAK : REASON_USER_BLOCK;
        return d;
    }

    // 7. Unlisted domain: zero-alloc DGA & entropy scorer
    if (!isCnameTarget && d.tier == 0xFFu) {
        const uint8_t score = AnomalyEngine::scoreDga(domain);
        d.dgaScore = score;
        if (score >= 72) {
            d.anomalyFlags |= ANOM_SUSPECT_DGA;
            dgaFlagged_.fetch_add(1, std::memory_order_relaxed);
            if (strictProfile) {
                d.isBlocked = true;
                d.reasonCode = REASON_SUSPECT_DGA;
                return d;
            }
        }
    }

    d.reasonCode = REASON_ALLOWED_NORMAL;
    return d;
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

void EngineContext::addAllowedBytes(int32_t uid, uint64_t bytes, bool isUpload, bool isDrainTransfer) noexcept {
    bytesAllowed_.fetch_add(bytes, std::memory_order_relaxed);
    breakageDetector_.onAllowedBytes(uid, bytes);

    // Silent background exfiltration detector: track screen-off tx vs rx on non-drain flows
    if (isScreenOff() && !isDrainTransfer && uid >= 10000) {
        uint32_t txKb = 0;
        const bool isCloud = isAppCloudBackup(uid);
        if (anomalyEngine_.recordScreenOffTraffic(
                uid,
                isUpload ? static_cast<uint32_t>(bytes) : 0u,
                isUpload ? 0u : static_cast<uint32_t>(bytes),
                isCloud,
                txKb
            )) {
            BreakageAlert alert{};
            alert.timestampMs = nowEpochMs();
            alert.uid = uid;
            alert.metric = txKb;
            alert.kind = ALERT_HIGH_UPLOAD_ANOMALY;
            alert.reasonCode = REASON_HIGH_UPLOAD;
            copyCStr(alert.domain, sizeof(alert.domain), "background upload", 17);
            alertRing_.push(alert);
        }
    }
}

void EngineContext::recordEvent(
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
    const char* domain,
    const DomainDecision* decision,
    uint8_t overrideReason
) noexcept {
    if (action == ACTION_ALLOWED) {
        allowedFlows_.fetch_add(1, std::memory_order_relaxed);
    } else {
        blockedFlows_.fetch_add(1, std::memory_order_relaxed);
        bytesBlocked_.fetch_add(bytes, std::memory_order_relaxed);
        if (action == ACTION_BLOCKED_DNS_DOMAIN || action == ACTION_BLOCKED_STRICT_DNS ||
            action == ACTION_BLOCKED_DGA || action == ACTION_BLOCKED_TIER3_STRICT) {
            dnsBlocked_.fetch_add(1, std::memory_order_relaxed);
        } else if (action == ACTION_BLOCKED_SNI_DOMAIN) {
            sniBlocked_.fetch_add(1, std::memory_order_relaxed);
        }
    }
    if ((flags & EVT_FLAG_SCREEN_OFF) != 0) {
        ghostPings_.fetch_add(1, std::memory_order_relaxed);
    }

    const uint64_t epochMs = nowEpochMs();
    EventRecord rec{};
    rec.timestampMs = epochMs;
    rec.uid = uid;
    rec.bytes = bytes;
    rec.srcPort = srcPort;
    rec.dstPort = dstPort;
    rec.protocol = proto;
    rec.action = static_cast<uint8_t>(action);
    rec.category = category;
    rec.flags = flags;
    formatIpAddress(dstIp, isIpv6, rec.dstIp);
    const bool hasDom = (domain != nullptr && domain[0] != '\0');
    if (hasDom) {
        copyCStr(rec.domain, sizeof(rec.domain), domain, std::strlen(domain));
    }

    if (decision != nullptr) {
        rec.reasonCode = (overrideReason != REASON_NONE) ? overrideReason : decision->reasonCode;
        rec.anomalyFlags = decision->anomalyFlags;
        rec.dgaScore = decision->dgaScore;
        rec.tier = decision->tier;
        rec.callerEntityId = decision->callerEntityId;
        rec.domainEntityId = decision->domainEntityId;
    } else {
        rec.reasonCode = overrideReason;
        rec.tier = 0xFFu;
    }

    // ASN lookup (zero-alloc O(log n) binary search on mmap asn_ip.bin)
    if (asnMap_.isLoaded()) {
        const AsnInfo asn = asnMap_.lookup(dstIp, isIpv6);
        rec.asnOrgIdx = asn.orgIdx;
    }

    // Metronomic Beacon Detection on non-TIER_0/non-OS-push screen-off traffic
    if ((flags & EVT_FLAG_SCREEN_OFF) != 0 && rec.tier != 0 && (rec.anomalyFlags & ANOM_OS_PUSH) == 0 && uid >= 10000) {
        const std::string_view hostKey = hasDom ? std::string_view(rec.domain) : std::string_view(rec.dstIp);
        uint16_t periodSec = 0;
        if (anomalyEngine_.recordScreenOffPing(uid, hostKey, nowMs, periodSec)) {
            rec.anomalyFlags |= ANOM_STEALTH_BEACON;
            rec.beaconPeriodSec = periodSec;
            beaconsDetected_.fetch_add(1, std::memory_order_relaxed);
            BreakageAlert ba{};
            ba.timestampMs = epochMs;
            ba.uid = uid;
            ba.metric = periodSec;
            ba.kind = ALERT_STEALTH_BEACON;
            ba.reasonCode = REASON_STEALTH_BEACON;
            copyCStr(ba.domain, sizeof(ba.domain), hostKey.data(), hostKey.size());
            alertRing_.push(ba);
        }
    }

    // Foreground Breakage / Retry-Storm Detection (only when screen is ON and domain blocked)
    if (!isScreenOff() && action != ACTION_ALLOWED && hasDom &&
        (action == ACTION_BLOCKED_DNS_DOMAIN || action == ACTION_BLOCKED_SNI_DOMAIN ||
         action == ACTION_BLOCKED_TIER3_STRICT || action == ACTION_BLOCKED_DGA)) {
        BreakageAlert alert{};
        if (breakageDetector_.onBlockedDomain(uid, rec.domain, rec.reasonCode, nowMs, epochMs, alert)) {
            alertRing_.push(alert);
        }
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
    s.firstPartyAllowed = firstPartyAllowed_.load(std::memory_order_relaxed);
    s.tier0Allowed = tier0Allowed_.load(std::memory_order_relaxed);
    s.dgaFlagged = dgaFlagged_.load(std::memory_order_relaxed);
    s.beaconsDetected = beaconsDetected_.load(std::memory_order_relaxed);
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
    uint64_t lastStallCheckMs = lastGcMs;

    while (!stopRequested_.load(std::memory_order_acquire)) {
        const int nfds = epoll_wait(epollFd_, events, kMaxEvents, 1500);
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
                            if (icmpLen > 0) writeTun(icmpLen > 0 ? rejectBuf : nullptr, icmpLen);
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

        if (nowMs - lastStallCheckMs >= 1000) {
            BreakageAlert stallAlert{};
            if (!isScreenOff() && breakageDetector_.checkStall(nowMs, nowEpochMs(), stallAlert)) {
                alertRing_.push(stallAlert);
            }
            lastStallCheckMs = nowMs;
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

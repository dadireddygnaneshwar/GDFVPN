#include "tcp_proxy.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "sni_parser.hpp"
#include "tun_engine.hpp"

namespace netpulse {

namespace {

static constexpr uint64_t kFdKindTcp = 4ull << 32;
static constexpr uint64_t kDrainTransferThresholdBytes = 128ull * 1024ull;

inline bool seqLt(uint32_t a, uint32_t b) noexcept {
    return static_cast<int32_t>(a - b) < 0;
}

inline uint8_t buildTcpEvtFlags(const EngineContext& ctx, bool isIpv6) noexcept {
    uint8_t f = EVT_FLAG_NONE;
    if (ctx.isScreenOff()) f |= EVT_FLAG_SCREEN_OFF;
    if (ctx.networkType() == NET_CELLULAR) f |= EVT_FLAG_CELLULAR;
    if (isIpv6) f |= EVT_FLAG_IPV6;
    return f;
}

inline FlowKey makeFlowKey(const ParsedPacket& parsed) noexcept {
    FlowKey k{};
    bool s6 = false, d6 = false;
    normalizeIp(parsed.srcIp, parsed.isIpv6, k.srcIp, s6);
    normalizeIp(parsed.dstIp, parsed.isIpv6, k.dstIp, d6);
    k.srcPort = parsed.srcPort;
    k.dstPort = parsed.dstPort;
    k.protocol = parsed.protocol;
    k.isIpv6 = (s6 || d6) ? 1 : 0;
    return k;
}

inline BlockAction actionForTcpDecision(const DomainDecision& dec, bool isSni) noexcept {
    if (dec.isAppOverride) return ACTION_BLOCKED_APP_DOMAIN;
    if (dec.reasonCode == REASON_SUSPECT_DGA) return ACTION_BLOCKED_DGA;
    if (dec.reasonCode == REASON_TIER3_STRICT) return ACTION_BLOCKED_TIER3_STRICT;
    return isSni ? ACTION_BLOCKED_SNI_DOMAIN : ACTION_BLOCKED_DNS_DOMAIN;
}

} // namespace

TcpProxy::~TcpProxy() {
    closeAll();
}

void TcpProxy::hashReset() noexcept {
    for (size_t i = 0; i < kHashSize; ++i) hashTable_[i] = kEmpty;
}

size_t TcpProxy::hashFind(const FlowKey& key) const noexcept {
    const size_t mask = kHashSize - 1;
    size_t idx = FlowKeyHash{}(key) & mask;
    for (size_t step = 0; step < kHashSize; ++step) {
        const uint16_t entry = hashTable_[idx];
        if (entry == kEmpty) return kMaxSessions;
        if (entry < kMaxSessions && sessions_[entry].state != State::CLOSED && sessions_[entry].key == key) {
            return entry;
        }
        idx = (idx + 1) & mask;
    }
    return kMaxSessions;
}

void TcpProxy::hashInsert(const FlowKey& key, size_t slot) noexcept {
    const size_t mask = kHashSize - 1;
    size_t idx = FlowKeyHash{}(key) & mask;
    size_t firstTomb = kHashSize;
    for (size_t step = 0; step < kHashSize; ++step) {
        const uint16_t entry = hashTable_[idx];
        if (entry == kEmpty) {
            hashTable_[firstTomb < kHashSize ? firstTomb : idx] = static_cast<uint16_t>(slot);
            return;
        }
        if (entry == kTombstone && firstTomb == kHashSize) {
            firstTomb = idx;
        } else if (entry < kMaxSessions && sessions_[entry].state != State::CLOSED && sessions_[entry].key == key) {
            hashTable_[idx] = static_cast<uint16_t>(slot);
            return;
        }
        idx = (idx + 1) & mask;
    }
    if (firstTomb < kHashSize) {
        hashTable_[firstTomb] = static_cast<uint16_t>(slot);
    }
}

void TcpProxy::hashRemove(const FlowKey& key) noexcept {
    const size_t mask = kHashSize - 1;
    size_t idx = FlowKeyHash{}(key) & mask;
    for (size_t step = 0; step < kHashSize; ++step) {
        const uint16_t entry = hashTable_[idx];
        if (entry == kEmpty) return;
        if (entry < kMaxSessions && sessions_[entry].state != State::CLOSED && sessions_[entry].key == key) {
            hashTable_[idx] = kTombstone;
            return;
        }
        idx = (idx + 1) & mask;
    }
}

void TcpProxy::init(EngineContext* ctx, int epollFd) noexcept {
    ctx_ = ctx;
    epollFd_ = epollFd;
    activeCount_ = 0;
    hashReset();
}

void TcpProxy::releaseSniSlot(Session& s) noexcept {
    if (s.sniSlot < kSniPoolSlots) {
        sniPool_[s.sniSlot].inUse = false;
        sniPool_[s.sniSlot].len = 0;
        s.sniSlot = 0xFF;
    }
}

void TcpProxy::closeSession(size_t idx, bool sendRstToClient) noexcept {
    if (idx >= kMaxSessions) return;
    Session& s = sessions_[idx];
    if (s.state == State::CLOSED) return;

    hashRemove(s.key);
    if (sendRstToClient && ctx_ != nullptr) {
        sendControlSegment(s, TCP_RST | TCP_ACK, 0);
    }
    releaseSniSlot(s);
    if (s.fd >= 0) {
        if (epollFd_ >= 0) {
            epoll_ctl(epollFd_, EPOLL_CTL_DEL, s.fd, nullptr);
        }
        ::close(s.fd);
        s.fd = -1;
    }
    s.state = State::CLOSED;
    if (activeCount_ > 0) --activeCount_;
}

void TcpProxy::closeAll() noexcept {
    for (size_t i = 0; i < kMaxSessions; ++i) {
        closeSession(i, false);
    }
    hashReset();
    activeCount_ = 0;
}

void TcpProxy::garbageCollect(uint64_t nowMs) noexcept {
    for (size_t i = 0; i < kMaxSessions; ++i) {
        const Session& s = sessions_[i];
        if (s.state == State::CLOSED) continue;
        const uint64_t limit = (s.state == State::ESTABLISHED) ? kEstablishedTimeoutMs : kTransientTimeoutMs;
        if (nowMs >= s.lastActiveMs && (nowMs - s.lastActiveMs) > limit) {
            closeSession(i, true);
        }
    }
}

size_t TcpProxy::allocSession(uint64_t nowMs) noexcept {
    size_t victim = kMaxSessions;
    uint64_t oldestTime = UINT64_MAX;
    for (size_t i = 0; i < kMaxSessions; ++i) {
        if (sessions_[i].state == State::CLOSED) {
            return i;
        }
        uint64_t score = sessions_[i].lastActiveMs;
        if (sessions_[i].state != State::ESTABLISHED && score > 60000) score -= 60000;
        if (score < oldestTime) {
            oldestTime = score;
            victim = i;
        }
    }
    if (victim < kMaxSessions && nowMs >= sessions_[victim].lastActiveMs) {
        closeSession(victim, true);
        return victim;
    }
    return kMaxSessions;
}

uint16_t TcpProxy::advertisedWindow(const Session& s) const noexcept {
    const size_t used = s.toUpLen - s.toUpOff;
    const size_t avail = (used < kToUpstreamCap) ? (kToUpstreamCap - used) : 0;
    return static_cast<uint16_t>(avail);
}

void TcpProxy::sendControlSegment(const Session& s, uint8_t flags, uint16_t mssOpt) noexcept {
    const uint16_t win = (flags & TCP_RST) ? 0 : advertisedWindow(s);
    const size_t len = buildTcpPacket(
        s.isIpv6,
        s.dstIp, s.clientIp,
        s.dstPort, s.clientPort,
        s.serverNextSeq, s.clientNextSeq,
        flags, win, mssOpt,
        nullptr, 0,
        txBuf_, sizeof(txBuf_)
    );
    if (len > 0) ctx_->writeTun(txBuf_, len);
}

void TcpProxy::updateEpollInterest(size_t idx) noexcept {
    Session& s = sessions_[idx];
    if (s.fd < 0 || epollFd_ < 0) return;

    const bool wantOut = (s.state == State::SYN_SENT) || (s.toUpOff < s.toUpLen);
    const bool wantIn = (s.state == State::ESTABLISHED || s.state == State::CLOSE_WAIT) &&
                        !s.serverFinSent &&
                        seqLt(s.serverNextSeq, s.clientWindowEnd);

    if (wantOut == s.wantEpollOut && wantIn == s.wantEpollIn) return;
    uint32_t evMask = EPOLLERR | EPOLLHUP;
    if (wantIn) evMask |= EPOLLIN;
    if (wantOut) evMask |= EPOLLOUT;

    epoll_event ev{};
    ev.events = evMask;
    ev.data.u64 = kFdKindTcp | static_cast<uint64_t>(idx);
    if (epoll_ctl(epollFd_, EPOLL_CTL_MOD, s.fd, &ev) == 0) {
        s.wantEpollOut = wantOut;
        s.wantEpollIn = wantIn;
    }
}

bool TcpProxy::flushToUpstream(size_t idx, uint64_t nowMs) noexcept {
    Session& s = sessions_[idx];
    if (s.fd < 0 || s.state == State::SYN_SENT) return true;

    while (s.toUpOff < s.toUpLen) {
        const size_t rem = s.toUpLen - s.toUpOff;
        const ssize_t sent = ::send(s.fd, s.toUpstream + s.toUpOff, rem, MSG_NOSIGNAL);
        if (sent > 0) {
            s.toUpOff = static_cast<uint16_t>(s.toUpOff + static_cast<size_t>(sent));
            s.lastActiveMs = nowMs;
            s.totalBytesTransferred += static_cast<uint64_t>(sent);
            if (s.openedScreenOn && s.totalBytesTransferred > kDrainTransferThresholdBytes) {
                s.isDrainTransfer = true;
            }
            ctx_->addAllowedBytes(s.uid, static_cast<uint64_t>(sent), true, s.isDrainTransfer);
        } else if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            closeSession(idx, true);
            return false;
        }
    }

    if (s.toUpOff == s.toUpLen) {
        s.toUpOff = 0;
        s.toUpLen = 0;
        if (s.clientFinReceived && !s.upstreamShutdownWr && s.sniSlot == 0xFF) {
            ::shutdown(s.fd, SHUT_WR);
            s.upstreamShutdownWr = true;
        }
    }
    updateEpollInterest(idx);
    return true;
}

bool TcpProxy::processSniOrQueue(
    size_t idx,
    const uint8_t* payload,
    size_t payloadLen,
    uint64_t nowMs
) noexcept {
    Session& s = sessions_[idx];
    if (payloadLen == 0) return true;

    if (s.sniChecked || s.dstPort != 443) {
        if (s.toUpOff > 0) {
            if (s.toUpOff < s.toUpLen) {
                const size_t rem = s.toUpLen - s.toUpOff;
                std::memmove(s.toUpstream, s.toUpstream + s.toUpOff, rem);
                s.toUpLen = static_cast<uint16_t>(rem);
            } else {
                s.toUpLen = 0;
            }
            s.toUpOff = 0;
        }
        const size_t freeCap = kToUpstreamCap - s.toUpLen;
        if (payloadLen <= freeCap) {
            std::memcpy(s.toUpstream + s.toUpLen, payload, payloadLen);
            s.toUpLen = static_cast<uint16_t>(s.toUpLen + payloadLen);
        }
        return flushToUpstream(idx, nowMs);
    }

    const uint8_t* inspectPtr = payload;
    size_t inspectLen = payloadLen;

    if (s.sniSlot < kSniPoolSlots) {
        SniBuffer& sb = sniPool_[s.sniSlot];
        const size_t copyN = (payloadLen < (kSniBufCap - sb.len)) ? payloadLen : (kSniBufCap - sb.len);
        std::memcpy(sb.data + sb.len, payload, copyN);
        sb.len = static_cast<uint16_t>(sb.len + copyN);
        inspectPtr = sb.data;
        inspectLen = sb.len;
    }

    char sniHost[256]{};
    size_t sniLen = 0;
    const SniResult res = extractTlsSni(inspectPtr, inspectLen, sniHost, sniLen);

    if (res == SniResult::NEED_MORE && inspectLen < kSniBufCap) {
        if (s.sniSlot == 0xFF) {
            for (uint8_t i = 0; i < kSniPoolSlots; ++i) {
                if (!sniPool_[i].inUse) {
                    sniPool_[i].inUse = true;
                    const size_t copyN = payloadLen < kSniBufCap ? payloadLen : kSniBufCap;
                    std::memcpy(sniPool_[i].data, payload, copyN);
                    sniPool_[i].len = static_cast<uint16_t>(copyN);
                    s.sniSlot = i;
                    return true;
                }
            }
        } else {
            return true;
        }
    }

    s.sniChecked = true;
    const bool observeMode = ctx_->isAppObserveMode(s.uid);
    if (res == SniResult::FOUND && sniLen > 0) {
        copyCStr(s.domain, sizeof(s.domain), sniHost, sniLen);
        const DomainDecision dec = ctx_->evaluateDomainDecision(s.uid, std::string_view(sniHost, sniLen), false);
        s.isTier0Push = (dec.tier == 0 || dec.isOsPush);
        if (dec.isBlocked && (!observeMode || dec.isAppOverride)) {
            ctx_->recordEvent(
                nowMs, s.uid, s.clientPort, s.dstPort, PROTO_TCP,
                actionForTcpDecision(dec, true),
                dec.effectiveCategory,
                static_cast<uint8_t>(s.evtFlags | EVT_FLAG_SNI_MATCH),
                static_cast<uint32_t>(inspectLen), s.dstIp, s.isIpv6, sniHost,
                &dec, dec.reasonCode
            );
            closeSession(idx, true);
            return false;
        }
        const uint8_t loggedFlags = static_cast<uint8_t>(
            s.evtFlags | EVT_FLAG_SNI_MATCH | ((observeMode && dec.isBlocked) ? EVT_FLAG_OBSERVE : 0)
        );
        ctx_->recordEvent(
            nowMs, s.uid, s.clientPort, s.dstPort, PROTO_TCP,
            ACTION_ALLOWED,
            (observeMode && dec.isBlocked) ? dec.effectiveCategory : static_cast<uint8_t>(CAT_NONE),
            loggedFlags,
            static_cast<uint32_t>(inspectLen), s.dstIp, s.isIpv6, sniHost,
            &dec, (observeMode && dec.isBlocked) ? static_cast<uint8_t>(REASON_OBSERVE_ONLY) : dec.reasonCode
        );
    } else if (s.domain[0] != '\0') {
        const DomainDecision dec = ctx_->evaluateDomainDecision(s.uid, s.domain, false);
        s.isTier0Push = (dec.tier == 0 || dec.isOsPush);
        if (dec.isBlocked && (!observeMode || dec.isAppOverride)) {
            ctx_->recordEvent(
                nowMs, s.uid, s.clientPort, s.dstPort, PROTO_TCP,
                actionForTcpDecision(dec, false),
                dec.effectiveCategory, s.evtFlags,
                static_cast<uint32_t>(inspectLen), s.dstIp, s.isIpv6, s.domain,
                &dec, dec.reasonCode
            );
            closeSession(idx, true);
            return false;
        }
    }

    if (s.sniSlot < kSniPoolSlots) {
        SniBuffer& sb = sniPool_[s.sniSlot];
        const size_t copyN = sb.len < kToUpstreamCap ? sb.len : kToUpstreamCap;
        std::memcpy(s.toUpstream, sb.data, copyN);
        s.toUpOff = 0;
        s.toUpLen = static_cast<uint16_t>(copyN);
        releaseSniSlot(s);
    } else {
        const size_t freeCap = kToUpstreamCap - s.toUpLen;
        if (payloadLen <= freeCap) {
            std::memcpy(s.toUpstream + s.toUpLen, payload, payloadLen);
            s.toUpLen = static_cast<uint16_t>(s.toUpLen + payloadLen);
        }
    }

    return flushToUpstream(idx, nowMs);
}

void TcpProxy::handlePacket(
    const uint8_t* rawPkt,
    size_t rawLen,
    const ParsedPacket& parsed,
    uint64_t nowMs
) noexcept {
    if (ctx_ == nullptr || !parsed.valid || parsed.protocol != PROTO_TCP) return;

    const FlowKey flowKey = makeFlowKey(parsed);
    const size_t existingIdx = hashFind(flowKey);

    if (existingIdx == kMaxSessions) {
        if ((parsed.tcpFlags & TCP_SYN) == 0 || (parsed.tcpFlags & TCP_ACK) != 0) {
            if ((parsed.tcpFlags & TCP_RST) == 0) {
                const size_t rstLen = buildSyntheticTcpRst(parsed, txBuf_, sizeof(txBuf_));
                if (rstLen > 0) ctx_->writeTun(txBuf_, rstLen);
            }
            return;
        }

        const int32_t uid = ctx_->resolveUid(parsed, nowMs);
        const uint8_t evtFlags = buildTcpEvtFlags(*ctx_, parsed.isIpv6);

        char domainHint[128]{};
        ctx_->reverseDns().lookup(parsed.dstIp, parsed.isIpv6, nowMs, domainHint);
        const bool hasHint = (domainHint[0] != '\0');
        DomainDecision dec{};
        if (hasHint) {
            dec = ctx_->evaluateDomainDecision(uid, domainHint, false);
        }
        const bool isTier0 = (dec.tier == 0 || dec.isOsPush);

        // Strict DNS Guard (global OR per-app Strict Privacy)
        if ((ctx_->strictDnsGuard() || ctx_->isAppStrict(uid)) && !ctx_->isAppBypassed(uid) && !dec.isSelfHealed &&
            (parsed.dstPort == 853 || (parsed.dstPort == 443 && isPublicDohBootstrapIp(parsed.dstIp, parsed.isIpv6)))) {
            const size_t rstLen = buildSyntheticTcpRst(parsed, txBuf_, sizeof(txBuf_));
            if (rstLen > 0) ctx_->writeTun(txBuf_, rstLen);
            ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_TCP,
                              ACTION_BLOCKED_STRICT_DNS, CAT_NONE, evtFlags,
                              static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, domainHint,
                              hasHint ? &dec : nullptr, REASON_STRICT_DNS);
            return;
        }

        // Activity-aware per-app firewall check (protects OS UIDs, calls, media, Tier-0 push)
        uint8_t appReason = REASON_ALLOWED_NORMAL;
        const BlockAction appAction = ctx_->evaluateAppPolicy(uid, isTier0, false, &appReason);
        if (appAction != ACTION_ALLOWED) {
            const size_t rstLen = buildSyntheticTcpRst(parsed, txBuf_, sizeof(txBuf_));
            if (rstLen > 0) ctx_->writeTun(txBuf_, rstLen);
            ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_TCP,
                              appAction, CAT_NONE, evtFlags,
                              static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, domainHint,
                              hasHint ? &dec : nullptr, appReason);
            return;
        }

        // Pre-block if reverse-DNS maps to a blocked domain
        if (hasHint) {
            const bool observeMode = ctx_->isAppObserveMode(uid);
            if (dec.isBlocked && (!observeMode || dec.isAppOverride)) {
                const size_t rstLen = buildSyntheticTcpRst(parsed, txBuf_, sizeof(txBuf_));
                if (rstLen > 0) ctx_->writeTun(txBuf_, rstLen);
                ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_TCP,
                                  actionForTcpDecision(dec, false), dec.effectiveCategory, evtFlags,
                                  static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, domainHint,
                                  &dec, dec.reasonCode);
                return;
            }
        }

        const size_t slot = allocSession(nowMs);
        if (slot >= kMaxSessions) {
            const size_t rstLen = buildSyntheticTcpRst(parsed, txBuf_, sizeof(txBuf_));
            if (rstLen > 0) ctx_->writeTun(txBuf_, rstLen);
            return;
        }

        const int af = parsed.isIpv6 ? AF_INET6 : AF_INET;
        int fd = ::socket(af, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
        if (fd < 0) {
            const size_t rstLen = buildSyntheticTcpRst(parsed, txBuf_, sizeof(txBuf_));
            if (rstLen > 0) ctx_->writeTun(txBuf_, rstLen);
            return;
        }

        int one = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        if (!ctx_->protectSocket(fd)) {
            ::close(fd);
            const size_t rstLen = buildSyntheticTcpRst(parsed, txBuf_, sizeof(txBuf_));
            if (rstLen > 0) ctx_->writeTun(txBuf_, rstLen);
            return;
        }

        int rc = -1;
        if (!parsed.isIpv6) {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(parsed.dstPort);
            std::memcpy(&addr.sin_addr, parsed.dstIp, 4);
            rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
        } else {
            sockaddr_in6 addr{};
            addr.sin6_family = AF_INET6;
            addr.sin6_port = htons(parsed.dstPort);
            std::memcpy(&addr.sin6_addr, parsed.dstIp, 16);
            rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
        }

        if (rc < 0 && errno != EINPROGRESS) {
            ::close(fd);
            const size_t rstLen = buildSyntheticTcpRst(parsed, txBuf_, sizeof(txBuf_));
            if (rstLen > 0) ctx_->writeTun(txBuf_, rstLen);
            return;
        }

        Session& s = sessions_[slot];
        s = Session{};
        s.state = (rc == 0) ? State::ESTABLISHED : State::SYN_SENT;
        s.isIpv6 = parsed.isIpv6;
        s.openedScreenOn = !ctx_->isScreenOff();
        s.isTier0Push = isTier0;
        s.fd = fd;
        s.uid = uid;
        s.cachedEpoch = ctx_->policyEpoch();
        s.cachedAction = ACTION_ALLOWED;
        s.evtFlags = evtFlags;
        s.lastActiveMs = nowMs;
        s.key = flowKey;
        std::memcpy(s.clientIp, parsed.srcIp, 16);
        std::memcpy(s.dstIp, parsed.dstIp, 16);
        s.clientPort = parsed.srcPort;
        s.dstPort = parsed.dstPort;
        s.clientNextSeq = parsed.tcpSeq + 1;
        s.clientMss = (parsed.tcpMss > 0 && parsed.tcpMss < MAX_TCP_MSS) ? parsed.tcpMss : MAX_TCP_MSS;
        s.serverNextSeq = issCounter_;
        issCounter_ += 64001u;
        s.clientWindowEnd = s.serverNextSeq + (parsed.tcpWindow > 0 ? parsed.tcpWindow : 16384u);
        if (hasHint) {
            copyCStr(s.domain, sizeof(s.domain), domainHint, std::strlen(domainHint));
        }

        epoll_event ev{};
        ev.events = (s.state == State::SYN_SENT ? EPOLLOUT : EPOLLIN) | EPOLLERR | EPOLLHUP;
        ev.data.u64 = kFdKindTcp | static_cast<uint64_t>(slot);
        if (epoll_ctl(epollFd_, EPOLL_CTL_ADD, fd, &ev) < 0) {
            ::close(fd);
            s.state = State::CLOSED;
            s.fd = -1;
            return;
        }
        s.wantEpollOut = (s.state == State::SYN_SENT);
        s.wantEpollIn = (s.state == State::ESTABLISHED);
        hashInsert(flowKey, slot);
        ++activeCount_;

        if (s.state == State::ESTABLISHED) {
            sendControlSegment(s, TCP_SYN | TCP_ACK, MAX_TCP_MSS);
            s.serverNextSeq += 1;
            s.clientWindowEnd = s.serverNextSeq + (parsed.tcpWindow > 0 ? parsed.tcpWindow : 16384u);
            if (parsed.dstPort != 443) {
                ctx_->recordEvent(nowMs, uid, s.clientPort, s.dstPort, PROTO_TCP,
                                  ACTION_ALLOWED, CAT_NONE, evtFlags,
                                  static_cast<uint32_t>(rawLen), s.dstIp, s.isIpv6, s.domain,
                                  hasHint ? &dec : nullptr, appReason != REASON_ALLOWED_NORMAL ? appReason : dec.reasonCode);
            }
        }
        return;
    }

    Session& s = sessions_[existingIdx];
    s.lastActiveMs = nowMs;

    if ((parsed.tcpFlags & TCP_RST) != 0) {
        closeSession(existingIdx, false);
        return;
    }

    if ((parsed.tcpFlags & TCP_SYN) != 0) {
        return;
    }

    const uint32_t newWinEnd = parsed.tcpAck + static_cast<uint32_t>(parsed.tcpWindow);
    if (seqLt(s.clientWindowEnd, newWinEnd)) {
        s.clientWindowEnd = newWinEnd;
    }

    if (s.state == State::FIN_WAIT && parsed.tcpAck == s.serverNextSeq && s.clientFinReceived) {
        closeSession(existingIdx, false);
        return;
    }

    if (s.state == State::SYN_SENT) {
        return;
    }

    // Re-evaluate only on policyEpoch change; respects Tier-0 push, drain transfers, calls, and media!
    uint8_t appReason = REASON_ALLOWED_NORMAL;
    if (s.cachedEpoch != ctx_->policyEpoch()) {
        s.cachedAction = ctx_->evaluateAppPolicy(s.uid, s.isTier0Push, s.isDrainTransfer, &appReason);
        s.cachedEpoch = ctx_->policyEpoch();
    }
    if (s.cachedAction != ACTION_ALLOWED) {
        ctx_->recordEvent(nowMs, s.uid, s.clientPort, s.dstPort, PROTO_TCP,
                          s.cachedAction, CAT_NONE, buildTcpEvtFlags(*ctx_, s.isIpv6),
                          static_cast<uint32_t>(rawLen), s.dstIp, s.isIpv6, s.domain,
                          nullptr, appReason);
        closeSession(existingIdx, true);
        return;
    }

    bool needAck = false;
    if (parsed.payloadLen > 0) {
        if (parsed.tcpSeq == s.clientNextSeq) {
            const size_t freeCap = kToUpstreamCap - (s.toUpLen - s.toUpOff);
            const bool canAccept = (s.sniSlot < kSniPoolSlots) || (parsed.payloadLen <= freeCap);
            if (canAccept) {
                s.clientNextSeq += static_cast<uint32_t>(parsed.payloadLen);
                needAck = true;
                if (!processSniOrQueue(existingIdx, rawPkt + parsed.payloadOffset, parsed.payloadLen, nowMs)) {
                    return;
                }
            }
        } else {
            needAck = true;
        }
    }

    if ((parsed.tcpFlags & TCP_FIN) != 0 && !s.clientFinReceived) {
        const uint32_t finSeq = parsed.tcpSeq + static_cast<uint32_t>(parsed.payloadLen);
        if (finSeq == s.clientNextSeq) {
            s.clientFinReceived = true;
            s.clientNextSeq += 1;
            needAck = true;
            if (s.toUpOff == s.toUpLen && s.sniSlot == 0xFF && !s.upstreamShutdownWr && s.fd >= 0) {
                ::shutdown(s.fd, SHUT_WR);
                s.upstreamShutdownWr = true;
            }
            if (s.state == State::ESTABLISHED) {
                s.state = State::CLOSE_WAIT;
            }
        }
    }

    if (needAck) {
        sendControlSegment(s, TCP_ACK, 0);
    }

    updateEpollInterest(existingIdx);
}

void TcpProxy::handleSocketEvent(size_t slotIdx, uint32_t events, uint64_t nowMs) noexcept {
    if (slotIdx >= kMaxSessions || sessions_[slotIdx].state == State::CLOSED) return;
    Session& s = sessions_[slotIdx];

    if ((events & EPOLLERR) != 0) {
        closeSession(slotIdx, true);
        return;
    }

    if (s.state == State::SYN_SENT) {
        if ((events & (EPOLLOUT | EPOLLHUP)) == 0) return;
        int soErr = 0;
        socklen_t len = sizeof(soErr);
        if (::getsockopt(s.fd, SOL_SOCKET, SO_ERROR, &soErr, &len) < 0 || soErr != 0) {
            closeSession(slotIdx, true);
            return;
        }
        s.state = State::ESTABLISHED;
        s.lastActiveMs = nowMs;
        sendControlSegment(s, TCP_SYN | TCP_ACK, MAX_TCP_MSS);
        s.serverNextSeq += 1;
        if (!seqLt(s.serverNextSeq, s.clientWindowEnd)) {
            s.clientWindowEnd = s.serverNextSeq + 16384u;
        }
        if (s.dstPort != 443) {
            ctx_->recordEvent(nowMs, s.uid, s.clientPort, s.dstPort, PROTO_TCP,
                              ACTION_ALLOWED, CAT_NONE, s.evtFlags, 0, s.dstIp, s.isIpv6, s.domain);
        }
        updateEpollInterest(slotIdx);
        return;
    }

    if ((events & EPOLLOUT) != 0 && s.toUpOff < s.toUpLen) {
        if (!flushToUpstream(slotIdx, nowMs)) return;
    }

    if ((events & (EPOLLIN | EPOLLHUP)) != 0 && !s.serverFinSent) {
        for (int burst = 0; burst < 4; ++burst) {
            const int32_t winAvail = static_cast<int32_t>(s.clientWindowEnd - s.serverNextSeq);
            if (winAvail <= 0) break;

            size_t maxChunk = static_cast<size_t>(winAvail);
            if (maxChunk > s.clientMss) maxChunk = s.clientMss;
            if (maxChunk > sizeof(readBuf_)) maxChunk = sizeof(readBuf_);

            const ssize_t n = ::recv(s.fd, readBuf_, maxChunk, 0);
            if (n > 0) {
                s.lastActiveMs = nowMs;
                const size_t pktLen = buildTcpPacket(
                    s.isIpv6,
                    s.dstIp, s.clientIp,
                    s.dstPort, s.clientPort,
                    s.serverNextSeq, s.clientNextSeq,
                    TCP_PSH | TCP_ACK,
                    advertisedWindow(s),
                    0,
                    readBuf_, static_cast<size_t>(n),
                    txBuf_, sizeof(txBuf_)
                );
                if (pktLen > 0) {
                    ctx_->writeTun(txBuf_, pktLen);
                    s.serverNextSeq += static_cast<uint32_t>(n);
                    s.totalBytesTransferred += static_cast<uint64_t>(n);
                    if (s.openedScreenOn && s.totalBytesTransferred > kDrainTransferThresholdBytes) {
                        s.isDrainTransfer = true;
                    }
                    ctx_->addAllowedBytes(s.uid, static_cast<uint64_t>(n), false, s.isDrainTransfer);
                }
            } else if (n == 0) {
                s.serverFinSent = true;
                sendControlSegment(s, TCP_FIN | TCP_ACK, 0);
                s.serverNextSeq += 1;
                s.state = State::FIN_WAIT;
                break;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                closeSession(slotIdx, true);
                return;
            }
        }
        updateEpollInterest(slotIdx);
    }
}

} // namespace netpulse

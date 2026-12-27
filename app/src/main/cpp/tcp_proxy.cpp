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

} // namespace

TcpProxy::~TcpProxy() {
    closeAll();
}

void TcpProxy::init(EngineContext* ctx, int epollFd) noexcept {
    ctx_ = ctx;
    epollFd_ = epollFd;
    activeCount_ = 0;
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

size_t TcpProxy::findSession(const ParsedPacket& parsed) const noexcept {
    const size_t ipBytes = parsed.isIpv6 ? 16 : 4;
    for (size_t i = 0; i < kMaxSessions; ++i) {
        const Session& s = sessions_[i];
        if (s.state != State::CLOSED && s.isIpv6 == parsed.isIpv6 &&
            s.clientPort == parsed.srcPort && s.dstPort == parsed.dstPort &&
            std::memcmp(s.clientIp, parsed.srcIp, ipBytes) == 0 &&
            std::memcmp(s.dstIp, parsed.dstIp, ipBytes) == 0) {
            return i;
        }
    }
    return kMaxSessions;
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
            ctx_->addAllowedBytes(static_cast<uint64_t>(sent));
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

    // Fast path: already checked SNI or non-443 flow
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

    // TLS SNI passive inspection path (Zero-MITM)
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
                    return true; // Wait for next TLS ClientHello segment
                }
            }
            // Pool busy: pass through without stalling
        } else {
            return true;
        }
    }

    s.sniChecked = true;
    if (res == SniResult::FOUND && sniLen > 0) {
        copyCStr(s.domain, sizeof(s.domain), sniHost, sniLen);
        bool isAppOverride = false;
        const TrieMatch match = ctx_->matchDomain(s.uid, std::string_view(sniHost, sniLen), isAppOverride);
        if (match.isBlocked) {
            ctx_->recordEvent(
                nowMs, s.uid, s.clientPort, s.dstPort, PROTO_TCP,
                isAppOverride ? ACTION_BLOCKED_APP_DOMAIN : ACTION_BLOCKED_SNI_DOMAIN,
                match.effectiveCategory,
                static_cast<uint8_t>(s.evtFlags | EVT_FLAG_SNI_MATCH),
                static_cast<uint32_t>(inspectLen), s.dstIp, s.isIpv6, sniHost
            );
            closeSession(idx, true);
            return false;
        }
        ctx_->recordEvent(
            nowMs, s.uid, s.clientPort, s.dstPort, PROTO_TCP,
            ACTION_ALLOWED, CAT_NONE,
            static_cast<uint8_t>(s.evtFlags | EVT_FLAG_SNI_MATCH),
            static_cast<uint32_t>(inspectLen), s.dstIp, s.isIpv6, sniHost
        );
    } else if (s.domain[0] != '\0') {
        // Fallback: no SNI, check cached reverse-DNS domain
        bool isAppOverride = false;
        const TrieMatch match = ctx_->matchDomain(s.uid, s.domain, isAppOverride);
        if (match.isBlocked) {
            ctx_->recordEvent(
                nowMs, s.uid, s.clientPort, s.dstPort, PROTO_TCP,
                isAppOverride ? ACTION_BLOCKED_APP_DOMAIN : ACTION_BLOCKED_DNS_DOMAIN,
                match.effectiveCategory, s.evtFlags,
                static_cast<uint32_t>(inspectLen), s.dstIp, s.isIpv6, s.domain
            );
            closeSession(idx, true);
            return false;
        }
    }

    // Flush buffered SNI bytes (if any) into upstream socket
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

    const size_t existingIdx = findSession(parsed);
    if (existingIdx == kMaxSessions) {
        // Only handle new connections starting with SYN (without ACK)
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
        ctx_->reverseDns().lookup(parsed.dstIp, parsed.isIpv6, domainHint);

        // IPv6 leak shield: send RST immediately so apps fall back safely to IPv4
        if (parsed.isIpv6 && ctx_->blockIpv6Leaks()) {
            const size_t rstLen = buildSyntheticTcpRst(parsed, txBuf_, sizeof(txBuf_));
            if (rstLen > 0) ctx_->writeTun(txBuf_, rstLen);
            ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_TCP,
                              ACTION_BLOCKED_IPV6_LEAK, CAT_NONE, evtFlags,
                              static_cast<uint32_t>(rawLen), parsed.dstIp, true, domainHint);
            return;
        }

        // Per-app firewall rule check (Wi-Fi / Cellular / Screen-Off / Sleep Shield)
        const BlockAction appAction = ctx_->evaluateAppPolicy(uid);
        if (appAction != ACTION_ALLOWED) {
            const size_t rstLen = buildSyntheticTcpRst(parsed, txBuf_, sizeof(txBuf_));
            if (rstLen > 0) ctx_->writeTun(txBuf_, rstLen);
            ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_TCP,
                              appAction, CAT_NONE, evtFlags,
                              static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, domainHint);
            return;
        }

        // Pre-block if destination IP maps via reverse-DNS to a blocked domain
        if (domainHint[0] != '\0') {
            bool isAppOv = false;
            const TrieMatch dm = ctx_->matchDomain(uid, domainHint, isAppOv);
            if (dm.isBlocked) {
                const size_t rstLen = buildSyntheticTcpRst(parsed, txBuf_, sizeof(txBuf_));
                if (rstLen > 0) ctx_->writeTun(txBuf_, rstLen);
                ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_TCP,
                                  isAppOv ? ACTION_BLOCKED_APP_DOMAIN : ACTION_BLOCKED_DNS_DOMAIN,
                                  dm.effectiveCategory, evtFlags,
                                  static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, domainHint);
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
        s.fd = fd;
        s.uid = uid;
        s.evtFlags = evtFlags;
        s.lastActiveMs = nowMs;
        std::memcpy(s.clientIp, parsed.srcIp, 16);
        std::memcpy(s.dstIp, parsed.dstIp, 16);
        s.clientPort = parsed.srcPort;
        s.dstPort = parsed.dstPort;
        s.clientNextSeq = parsed.tcpSeq + 1;
        s.clientMss = (parsed.tcpMss > 0 && parsed.tcpMss < MAX_TCP_MSS) ? parsed.tcpMss : MAX_TCP_MSS;
        s.serverNextSeq = issCounter_;
        issCounter_ += 64001u;
        s.clientWindowEnd = s.serverNextSeq + (parsed.tcpWindow > 0 ? parsed.tcpWindow : 16384u);
        if (domainHint[0] != '\0') {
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
        ++activeCount_;

        if (s.state == State::ESTABLISHED) {
            sendControlSegment(s, TCP_SYN | TCP_ACK, MAX_TCP_MSS);
            s.serverNextSeq += 1;
            s.clientWindowEnd = s.serverNextSeq + (parsed.tcpWindow > 0 ? parsed.tcpWindow : 16384u);
            if (parsed.dstPort != 443) {
                ctx_->recordEvent(nowMs, uid, s.clientPort, s.dstPort, PROTO_TCP,
                                  ACTION_ALLOWED, CAT_NONE, evtFlags,
                                  static_cast<uint32_t>(rawLen), s.dstIp, s.isIpv6, s.domain);
            }
        }
        return;
    }

    // Existing session packet
    Session& s = sessions_[existingIdx];
    s.lastActiveMs = nowMs;

    if ((parsed.tcpFlags & TCP_RST) != 0) {
        closeSession(existingIdx, false);
        return;
    }

    // Ignore duplicate SYN while connecting
    if ((parsed.tcpFlags & TCP_SYN) != 0) {
        return;
    }

    // Update client's advertised receive window (unscaled 16-bit window)
    const uint32_t newWinEnd = parsed.tcpAck + static_cast<uint32_t>(parsed.tcpWindow);
    if (seqLt(s.clientWindowEnd, newWinEnd)) {
        s.clientWindowEnd = newWinEnd;
    }

    // In FIN_WAIT, if client ACKs our FIN and has already sent its own FIN, session is done
    if (s.state == State::FIN_WAIT && parsed.tcpAck == s.serverNextSeq && s.clientFinReceived) {
        closeSession(existingIdx, false);
        return;
    }

    if (s.state == State::SYN_SENT) {
        return;
    }

    // Re-check app policy live in case user toggled firewall mid-connection!
    const BlockAction liveAct = ctx_->evaluateAppPolicy(s.uid);
    if (liveAct != ACTION_ALLOWED) {
        ctx_->recordEvent(nowMs, s.uid, s.clientPort, s.dstPort, PROTO_TCP,
                          liveAct, CAT_NONE, buildTcpEvtFlags(*ctx_, s.isIpv6),
                          static_cast<uint32_t>(rawLen), s.dstIp, s.isIpv6, s.domain);
        closeSession(existingIdx, true);
        return;
    }

    bool needAck = false;
    if (parsed.payloadLen > 0) {
        // Accept contiguous in-order segment (or trim overlap)
        if (parsed.tcpSeq == s.clientNextSeq) {
            const size_t freeCap = kToUpstreamCap - (s.toUpLen - s.toUpOff);
            const bool canAccept = (s.sniSlot < kSniPoolSlots) || (parsed.payloadLen <= freeCap);
            if (canAccept) {
                s.clientNextSeq += static_cast<uint32_t>(parsed.payloadLen);
                needAck = true;
                if (!processSniOrQueue(existingIdx, rawPkt + parsed.payloadOffset, parsed.payloadLen, nowMs)) {
                    return; // Closed (e.g. blocked by SNI)
                }
            }
        } else {
            // Re-ACK expected sequence to trigger clean client retransmission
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
        // Send SYN-ACK with clamped MSS=1360 to prevent fragmentation stalls
        sendControlSegment(s, TCP_SYN | TCP_ACK, MAX_TCP_MSS);
        s.serverNextSeq += 1;
        // Ensure initial window stays valid after SYN seq consumption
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
        // Limit burst per epoll tick for fairness across flows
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
                    ctx_->addAllowedBytes(static_cast<uint64_t>(n));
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

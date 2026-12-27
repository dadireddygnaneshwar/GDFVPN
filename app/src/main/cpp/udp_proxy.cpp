#include "udp_proxy.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dns_parser.hpp"
#include "tun_engine.hpp"

namespace netpulse {

namespace {

static constexpr uint64_t kFdKindUdp = 3ull << 32;

inline bool isVirtualDnsIpv4(const uint8_t ip[16], bool isIpv6) noexcept {
    if (isIpv6) return false;
    return readU32Be(ip) == VIRTUAL_DNS_IPV4;
}

inline uint8_t buildBaseFlags(const EngineContext& ctx, bool isIpv6, bool isDns) noexcept {
    uint8_t f = EVT_FLAG_NONE;
    if (ctx.isScreenOff()) f |= EVT_FLAG_SCREEN_OFF;
    if (ctx.networkType() == NET_CELLULAR) f |= EVT_FLAG_CELLULAR;
    if (isIpv6) f |= EVT_FLAG_IPV6;
    if (isDns) f |= EVT_FLAG_DNS_QUERY;
    return f;
}

} // namespace

UdpProxy::~UdpProxy() {
    closeAll();
}

void UdpProxy::init(EngineContext* ctx, int epollFd) noexcept {
    ctx_ = ctx;
    epollFd_ = epollFd;
    activeCount_ = 0;
}

void UdpProxy::closeSession(size_t idx) noexcept {
    if (idx >= kMaxSessions || !sessions_[idx].inUse) return;
    Session& s = sessions_[idx];
    if (s.fd >= 0) {
        if (epollFd_ >= 0) {
            epoll_ctl(epollFd_, EPOLL_CTL_DEL, s.fd, nullptr);
        }
        ::close(s.fd);
        s.fd = -1;
    }
    s.inUse = false;
    if (activeCount_ > 0) --activeCount_;
}

void UdpProxy::closeAll() noexcept {
    for (size_t i = 0; i < kMaxSessions; ++i) {
        closeSession(i);
    }
    activeCount_ = 0;
}

void UdpProxy::garbageCollect(uint64_t nowMs) noexcept {
    for (size_t i = 0; i < kMaxSessions; ++i) {
        if (!sessions_[i].inUse) continue;
        const uint64_t limit = sessions_[i].isDns ? kDnsTimeoutMs : kIdleTimeoutMs;
        if (nowMs >= sessions_[i].lastActiveMs && (nowMs - sessions_[i].lastActiveMs) > limit) {
            closeSession(i);
        }
    }
}

size_t UdpProxy::findOrCreateSession(
    const ParsedPacket& parsed,
    int32_t uid,
    bool isDns,
    const uint8_t upstreamIp[16],
    uint16_t upstreamPort,
    bool upstreamIsIpv6,
    uint64_t nowMs
) noexcept {
    // Reuse existing matching session (for non-DNS UDP flows)
    if (!isDns) {
        for (size_t i = 0; i < kMaxSessions; ++i) {
            const Session& s = sessions_[i];
            if (s.inUse && !s.isDns && s.isIpv6 == parsed.isIpv6 &&
                s.clientPort == parsed.srcPort && s.origDstPort == parsed.dstPort &&
                std::memcmp(s.clientIp, parsed.srcIp, parsed.isIpv6 ? 16 : 4) == 0 &&
                std::memcmp(s.origDstIp, parsed.dstIp, parsed.isIpv6 ? 16 : 4) == 0) {
                return i;
            }
        }
    }

    // Find empty slot or oldest victim (prefer evicting DNS slots)
    size_t victim = kMaxSessions;
    uint64_t oldestTime = UINT64_MAX;
    for (size_t i = 0; i < kMaxSessions; ++i) {
        if (!sessions_[i].inUse) {
            victim = i;
            break;
        }
        uint64_t score = sessions_[i].lastActiveMs;
        if (sessions_[i].isDns && score > 15000) score -= 15000;
        if (score < oldestTime) {
            oldestTime = score;
            victim = i;
        }
    }
    if (victim == kMaxSessions) return kMaxSessions;
    if (sessions_[victim].inUse) {
        closeSession(victim);
    }

    const int domain = upstreamIsIpv6 ? AF_INET6 : AF_INET;
    int fd = ::socket(domain, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (fd < 0) return kMaxSessions;

    if (!ctx_->protectSocket(fd)) {
        ::close(fd);
        return kMaxSessions;
    }

    int rc = -1;
    if (!upstreamIsIpv6) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(upstreamPort);
        std::memcpy(&addr.sin_addr, upstreamIp, 4);
        rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    } else {
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(upstreamPort);
        std::memcpy(&addr.sin6_addr, upstreamIp, 16);
        rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    }
    if (rc < 0 && errno != EINPROGRESS) {
        ::close(fd);
        return kMaxSessions;
    }

    epoll_event ev{};
    ev.events = EPOLLIN | EPOLLERR | EPOLLHUP;
    ev.data.u64 = kFdKindUdp | static_cast<uint64_t>(victim);
    if (epoll_ctl(epollFd_, EPOLL_CTL_ADD, fd, &ev) < 0) {
        ::close(fd);
        return kMaxSessions;
    }

    Session& s = sessions_[victim];
    s = Session{};
    s.inUse = true;
    s.isIpv6 = parsed.isIpv6;
    s.isDns = isDns;
    s.fd = fd;
    s.uid = uid;
    s.lastActiveMs = nowMs;
    std::memcpy(s.clientIp, parsed.srcIp, 16);
    std::memcpy(s.origDstIp, parsed.dstIp, 16);
    s.clientPort = parsed.srcPort;
    s.origDstPort = parsed.dstPort;
    s.flags = buildBaseFlags(*ctx_, parsed.isIpv6, isDns);
    ++activeCount_;
    return victim;
}

void UdpProxy::handlePacket(
    const uint8_t* rawPkt,
    size_t rawLen,
    const ParsedPacket& parsed,
    uint64_t nowMs
) noexcept {
    if (ctx_ == nullptr || !parsed.valid || parsed.protocol != PROTO_UDP) return;

    const bool isDns = (parsed.dstPort == 53) || isVirtualDnsIpv4(parsed.dstIp, parsed.isIpv6);
    const int32_t uid = ctx_->resolveUid(parsed, nowMs);
    const uint8_t evtFlags = buildBaseFlags(*ctx_, parsed.isIpv6, isDns);

    // IPv6 leak guard (non-DNS IPv6 rejected cleanly so apps fall back to IPv4)
    if (!isDns && parsed.isIpv6 && ctx_->blockIpv6Leaks()) {
        const size_t icmpLen = buildIcmpPortUnreachable(rawPkt, rawLen, parsed, txBuf_, sizeof(txBuf_));
        if (icmpLen > 0) ctx_->writeTun(txBuf_, icmpLen);
        ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                          ACTION_BLOCKED_IPV6_LEAK, CAT_NONE, evtFlags,
                          static_cast<uint32_t>(rawLen), parsed.dstIp, true, nullptr);
        return;
    }

    // DNS interception path (both Full Firewall and Eco DNS-Only modes)
    if (isDns) {
        const uint8_t* payload = rawPkt + parsed.payloadOffset;
        DnsQuery query;
        if (!parseDnsQuery(payload, parsed.payloadLen, query)) {
            return;
        }

        const BlockAction appAction = ctx_->evaluateAppPolicy(uid);
        if (appAction != ACTION_ALLOWED) {
            uint8_t dnsResp[512];
            const size_t dnsLen = buildBlockedDnsResponse(
                payload, parsed.payloadLen, query, DNS_BLOCK_REFUSED, dnsResp, sizeof(dnsResp)
            );
            if (dnsLen > 0) {
                const size_t pktLen = buildUdpPacket(
                    parsed.isIpv6, parsed.dstIp, parsed.srcIp,
                    parsed.dstPort, parsed.srcPort,
                    dnsResp, dnsLen, txBuf_, sizeof(txBuf_)
                );
                if (pktLen > 0) ctx_->writeTun(txBuf_, pktLen);
            }
            ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                              appAction, CAT_NONE, evtFlags,
                              static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, query.domain);
            return;
        }

        // Domain filter lookup (per-app override -> global radix trie)
        bool isAppOverride = false;
        const TrieMatch match = ctx_->matchDomain(uid, std::string_view(query.domain, query.domainLen), isAppOverride);
        if (match.isBlocked) {
            uint8_t dnsResp[512];
            const DnsBlockMode mode = ctx_->dnsBlockMode();
            const size_t dnsLen = buildBlockedDnsResponse(
                payload, parsed.payloadLen, query, mode, dnsResp, sizeof(dnsResp)
            );
            if (dnsLen > 0) {
                const size_t pktLen = buildUdpPacket(
                    parsed.isIpv6, parsed.dstIp, parsed.srcIp,
                    parsed.dstPort, parsed.srcPort,
                    dnsResp, dnsLen, txBuf_, sizeof(txBuf_)
                );
                if (pktLen > 0) ctx_->writeTun(txBuf_, pktLen);
            }
            const BlockAction act = isAppOverride ? ACTION_BLOCKED_APP_DOMAIN : ACTION_BLOCKED_DNS_DOMAIN;
            ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                              act, match.effectiveCategory, evtFlags,
                              static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, query.domain);
            return;
        }

        // Allowed DNS query: forward to active upstream DNS server
        uint8_t upstreamIp[16]{};
        bool upstreamIsIpv6 = false;
        if (isVirtualDnsIpv4(parsed.dstIp, parsed.isIpv6)) {
            ctx_->getUpstreamDns(upstreamIp, upstreamIsIpv6);
        } else {
            // If app sent directly to 8.8.8.8:53 or custom IP, forward to user-selected upstream
            // to guarantee consistent DNS resolution on active network
            ctx_->getUpstreamDns(upstreamIp, upstreamIsIpv6);
        }

        const size_t slot = findOrCreateSession(parsed, uid, true, upstreamIp, 53, upstreamIsIpv6, nowMs);
        if (slot < kMaxSessions) {
            Session& s = sessions_[slot];
            copyCStr(s.domain, sizeof(s.domain), query.domain, query.domainLen);
            s.lastActiveMs = nowMs;
            (void)::send(s.fd, payload, parsed.payloadLen, MSG_NOSIGNAL);
            ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                              ACTION_ALLOWED, CAT_NONE, evtFlags,
                              static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, query.domain);
        }
        return;
    }

    // Eco DNS-Only mode should never receive non-DNS UDP, but guard safely
    if (ctx_->engineMode() == MODE_ECO_DNS_ONLY) return;

    char domainHint[128]{};
    ctx_->reverseDns().lookup(parsed.dstIp, parsed.isIpv6, domainHint);

    // Per-app blocking (Wi-Fi / Cellular / Screen-Off / Sleep Shield)
    const BlockAction appAction = ctx_->evaluateAppPolicy(uid);
    if (appAction != ACTION_ALLOWED) {
        ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                          appAction, CAT_NONE, evtFlags,
                          static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, domainHint);
        return;
    }

    // Optional Block QUIC (UDP 443) -> ICMP Port Unreachable for instant fallback to TCP 443
    if (parsed.dstPort == 443 && ctx_->blockQuic()) {
        const size_t icmpLen = buildIcmpPortUnreachable(rawPkt, rawLen, parsed, txBuf_, sizeof(txBuf_));
        if (icmpLen > 0) ctx_->writeTun(txBuf_, icmpLen);
        ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                          ACTION_BLOCKED_QUIC, CAT_NONE, evtFlags,
                          static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, domainHint);
        return;
    }

    // Check reverse-DNS domain against trie for UDP flows too
    if (domainHint[0] != '\0') {
        bool isAppOverride = false;
        const TrieMatch m = ctx_->matchDomain(uid, domainHint, isAppOverride);
        if (m.isBlocked) {
            const size_t icmpLen = buildIcmpPortUnreachable(rawPkt, rawLen, parsed, txBuf_, sizeof(txBuf_));
            if (icmpLen > 0) ctx_->writeTun(txBuf_, icmpLen);
            ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                              isAppOverride ? ACTION_BLOCKED_APP_DOMAIN : ACTION_BLOCKED_DNS_DOMAIN,
                              m.effectiveCategory, evtFlags,
                              static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, domainHint);
            return;
        }
    }

    const size_t slot = findOrCreateSession(parsed, uid, false, parsed.dstIp, parsed.dstPort, parsed.isIpv6, nowMs);
    if (slot < kMaxSessions) {
        Session& s = sessions_[slot];
        s.lastActiveMs = nowMs;
        if (s.domain[0] == '\0' && domainHint[0] != '\0') {
            copyCStr(s.domain, sizeof(s.domain), domainHint, std::strlen(domainHint));
        }
        const uint8_t* payload = rawPkt + parsed.payloadOffset;
        const ssize_t sent = ::send(s.fd, payload, parsed.payloadLen, MSG_NOSIGNAL);
        if (sent > 0) {
            ctx_->addAllowedBytes(static_cast<uint64_t>(rawLen));
        }
    }
}

void UdpProxy::handleSocketEvent(size_t slotIdx, uint32_t events, uint64_t nowMs) noexcept {
    if (slotIdx >= kMaxSessions || !sessions_[slotIdx].inUse) return;
    Session& s = sessions_[slotIdx];

    if ((events & (EPOLLERR | EPOLLHUP)) != 0) {
        closeSession(slotIdx);
        return;
    }
    if ((events & EPOLLIN) == 0) return;

    while (true) {
        const ssize_t n = ::recv(s.fd, recvBuf_, sizeof(recvBuf_), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            closeSession(slotIdx);
            return;
        }
        if (n == 0) break;

        s.lastActiveMs = nowMs;
        if (s.isDns) {
            DnsParsedResponse resp;
            if (parseDnsResponse(recvBuf_, static_cast<size_t>(n), resp)) {
                const char* recDomain = (resp.queryDomainLen > 0) ? resp.queryDomain : s.domain;
                const size_t recLen = std::strlen(recDomain);
                for (size_t i = 0; i < resp.ipCount; ++i) {
                    ctx_->reverseDns().put(resp.ips[i].ip, resp.ips[i].isIpv6, recDomain, recLen);
                }
                // CNAME cloaking protection: if upstream resolved to a blocked CNAME target, rewrite response
                for (size_t c = 0; c < resp.cnameCount; ++c) {
                    bool isAppOv = false;
                    const TrieMatch cm = ctx_->matchDomain(s.uid, resp.cnames[c], isAppOv);
                    if (cm.isBlocked) {
                        // Synthesize minimal blocked empty reply matching transaction ID
                        uint8_t blockedBuf[512];
                        if (n >= 12 && static_cast<size_t>(n) <= sizeof(blockedBuf)) {
                            std::memcpy(blockedBuf, recvBuf_, static_cast<size_t>(n));
                            uint16_t flags = readU16Be(blockedBuf + 2);
                            flags = static_cast<uint16_t>((flags & 0x8100u) | 0x8080u | 3u); // NXDOMAIN
                            writeU16Be(blockedBuf + 2, flags);
                            writeU16Be(blockedBuf + 6, 0); // ANCOUNT=0
                            writeU16Be(blockedBuf + 8, 0);
                            writeU16Be(blockedBuf + 10, 0);
                            const size_t pktLen = buildUdpPacket(
                                s.isIpv6, s.origDstIp, s.clientIp,
                                s.origDstPort, s.clientPort,
                                blockedBuf, 12, txBuf_, sizeof(txBuf_)
                            );
                            if (pktLen > 0) ctx_->writeTun(txBuf_, pktLen);
                        }
                        ctx_->recordEvent(nowMs, s.uid, s.clientPort, s.origDstPort, PROTO_UDP,
                                          isAppOv ? ACTION_BLOCKED_APP_DOMAIN : ACTION_BLOCKED_DNS_DOMAIN,
                                          cm.effectiveCategory, s.flags,
                                          static_cast<uint32_t>(n), s.origDstIp, s.isIpv6, resp.cnames[c]);
                        closeSession(slotIdx);
                        return;
                    }
                }
            }
        }

        const size_t pktLen = buildUdpPacket(
            s.isIpv6, s.origDstIp, s.clientIp,
            s.origDstPort, s.clientPort,
            recvBuf_, static_cast<size_t>(n), txBuf_, sizeof(txBuf_)
        );
        if (pktLen > 0) {
            ctx_->writeTun(txBuf_, pktLen);
            ctx_->addAllowedBytes(static_cast<uint64_t>(pktLen));
        }

        // One-shot cleanup for DNS queries to keep pool fresh
        if (s.isDns) {
            closeSession(slotIdx);
            return;
        }
    }
}

} // namespace netpulse

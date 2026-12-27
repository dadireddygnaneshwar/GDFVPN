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

} // namespace

UdpProxy::~UdpProxy() {
    closeAll();
}

void UdpProxy::hashReset() noexcept {
    for (size_t i = 0; i < kHashSize; ++i) hashTable_[i] = kEmpty;
}

size_t UdpProxy::hashFind(const FlowKey& key) const noexcept {
    const size_t mask = kHashSize - 1;
    size_t idx = FlowKeyHash{}(key) & mask;
    for (size_t step = 0; step < kHashSize; ++step) {
        const uint16_t entry = hashTable_[idx];
        if (entry == kEmpty) return kMaxSessions;
        if (entry < kMaxSessions && sessions_[entry].inUse && sessions_[entry].key == key) {
            return entry;
        }
        idx = (idx + 1) & mask;
    }
    return kMaxSessions;
}

void UdpProxy::hashInsert(const FlowKey& key, size_t slot) noexcept {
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
        } else if (entry < kMaxSessions && sessions_[entry].inUse && sessions_[entry].key == key) {
            hashTable_[idx] = static_cast<uint16_t>(slot);
            return;
        }
        idx = (idx + 1) & mask;
    }
    if (firstTomb < kHashSize) {
        hashTable_[firstTomb] = static_cast<uint16_t>(slot);
    }
}

void UdpProxy::hashRemove(const FlowKey& key) noexcept {
    const size_t mask = kHashSize - 1;
    size_t idx = FlowKeyHash{}(key) & mask;
    for (size_t step = 0; step < kHashSize; ++step) {
        const uint16_t entry = hashTable_[idx];
        if (entry == kEmpty) return;
        if (entry < kMaxSessions && sessions_[entry].inUse && sessions_[entry].key == key) {
            hashTable_[idx] = kTombstone;
            return;
        }
        idx = (idx + 1) & mask;
    }
}

void UdpProxy::init(EngineContext* ctx, int epollFd) noexcept {
    ctx_ = ctx;
    epollFd_ = epollFd;
    activeCount_ = 0;
    hashReset();
}

void UdpProxy::closeSession(size_t idx) noexcept {
    if (idx >= kMaxSessions || !sessions_[idx].inUse) return;
    Session& s = sessions_[idx];
    if (!s.isDns) {
        hashRemove(s.key);
    }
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
    hashReset();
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
    const FlowKey& flowKey,
    int32_t uid,
    bool isDns,
    const uint8_t upstreamIp[16],
    uint16_t upstreamPort,
    bool upstreamIsIpv6,
    uint64_t nowMs
) noexcept {
    if (!isDns) {
        const size_t found = hashFind(flowKey);
        if (found < kMaxSessions) return found;
    }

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
    s.cachedEpoch = ctx_->policyEpoch();
    s.cachedAction = ACTION_ALLOWED;
    s.lastActiveMs = nowMs;
    s.key = flowKey;
    std::memcpy(s.clientIp, parsed.srcIp, 16);
    std::memcpy(s.origDstIp, parsed.dstIp, 16);
    s.clientPort = parsed.srcPort;
    s.origDstPort = parsed.dstPort;
    s.flags = buildBaseFlags(*ctx_, parsed.isIpv6, isDns);
    if (!isDns) {
        hashInsert(flowKey, victim);
    }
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
    const FlowKey flowKey = makeFlowKey(parsed);
    const uint8_t evtFlags = buildBaseFlags(*ctx_, parsed.isIpv6, isDns);

    // O(1) fast path for established non-DNS UDP flows (no repeated UID lookup or linear scan!)
    if (!isDns) {
        const size_t existing = hashFind(flowKey);
        if (existing < kMaxSessions) {
            Session& s = sessions_[existing];
            s.lastActiveMs = nowMs;
            if (s.cachedEpoch != ctx_->policyEpoch()) {
                s.cachedAction = ctx_->evaluateAppPolicy(s.uid);
                s.cachedEpoch = ctx_->policyEpoch();
            }
            if (s.cachedAction != ACTION_ALLOWED) {
                const size_t icmpLen = buildIcmpUnreachable(rawPkt, rawLen, parsed, true, txBuf_, sizeof(txBuf_));
                if (icmpLen > 0) ctx_->writeTun(txBuf_, icmpLen);
                ctx_->recordEvent(nowMs, s.uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                                  s.cachedAction, CAT_NONE, evtFlags,
                                  static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, s.domain);
                closeSession(existing);
                return;
            }
            const uint8_t* payload = rawPkt + parsed.payloadOffset;
            const ssize_t sent = ::send(s.fd, payload, parsed.payloadLen, MSG_NOSIGNAL);
            if (sent > 0) {
                ctx_->addAllowedBytes(static_cast<uint64_t>(rawLen));
            }
            return;
        }
    }

    // Immediate UID resolution on the very first packet of a new 5-tuple
    const int32_t uid = ctx_->resolveUid(parsed, nowMs);

    // DNS interception path (Full Firewall & Eco DNS-Only modes)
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

        // Smart AAAA Suppression (IPv4-Only fallback toggle): reply NOERROR / NODATA + 60s SOA
        // instead of dropping IPv6 packets post-connect!
        if (query.qType == DNS_TYPE_AAAA && ctx_->suppressIpv6Aaaa()) {
            uint8_t dnsResp[512];
            const size_t dnsLen = buildNoDataDnsResponse(
                payload, parsed.payloadLen, query, 60, dnsResp, sizeof(dnsResp)
            );
            if (dnsLen > 0) {
                const size_t pktLen = buildUdpPacket(
                    parsed.isIpv6, parsed.dstIp, parsed.srcIp,
                    parsed.dstPort, parsed.srcPort,
                    dnsResp, dnsLen, txBuf_, sizeof(txBuf_)
                );
                if (pktLen > 0) ctx_->writeTun(txBuf_, pktLen);
            }
            return;
        }

        // Domain filter lookup (per-app override -> global compressed radix trie)
        bool isAppOverride = false;
        const TrieMatch match = ctx_->matchDomain(uid, std::string_view(query.domain, query.domainLen), isAppOverride);
        const bool observeMode = ctx_->isAppObserveMode(uid);
        if (match.isBlocked && (!observeMode || isAppOverride)) {
            uint8_t dnsResp[512];
            const size_t dnsLen = buildBlockedDnsResponse(
                payload, parsed.payloadLen, query, ctx_->dnsBlockMode(), dnsResp, sizeof(dnsResp)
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

        // Dual-stack upstream DNS selection
        uint8_t upstreamIp[16]{};
        bool upstreamIsIpv6 = false;
        ctx_->getUpstreamDnsForFamily(parsed.isIpv6, upstreamIp, upstreamIsIpv6);

        const size_t slot = findOrCreateSession(parsed, flowKey, uid, true, upstreamIp, 53, upstreamIsIpv6, nowMs);
        if (slot < kMaxSessions) {
            Session& s = sessions_[slot];
            copyCStr(s.domain, sizeof(s.domain), query.domain, query.domainLen);
            s.lastActiveMs = nowMs;
            (void)::send(s.fd, payload, parsed.payloadLen, MSG_NOSIGNAL);
            const uint8_t loggedFlags = (observeMode && match.isBlocked)
                ? static_cast<uint8_t>(evtFlags | EVT_FLAG_OBSERVE)
                : evtFlags;
            ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                              ACTION_ALLOWED,
                              (observeMode && match.isBlocked) ? match.effectiveCategory : CAT_NONE,
                              loggedFlags,
                              static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, query.domain);
        }
        return;
    }

    if (ctx_->engineMode() == MODE_ECO_DNS_ONLY) return;

    char domainHint[128]{};
    ctx_->reverseDns().lookup(parsed.dstIp, parsed.isIpv6, nowMs, domainHint);

    // Per-app blocking (Wi-Fi / Cellular / Screen-Off / Sleep Shield) with ICMP Admin Prohibited fast-fail
    const BlockAction appAction = ctx_->evaluateAppPolicy(uid);
    if (appAction != ACTION_ALLOWED) {
        const size_t icmpLen = buildIcmpUnreachable(rawPkt, rawLen, parsed, true, txBuf_, sizeof(txBuf_));
        if (icmpLen > 0) ctx_->writeTun(txBuf_, icmpLen);
        ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                          appAction, CAT_NONE, evtFlags,
                          static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, domainHint);
        return;
    }

    // Strict DNS Guard: reject UDP:853 (DoQ) and public DoH bootstrap IPs on port 443
    if (ctx_->strictDnsGuard() && !ctx_->isAppBypassed(uid) &&
        (parsed.dstPort == 853 || (parsed.dstPort == 443 && isPublicDohBootstrapIp(parsed.dstIp, parsed.isIpv6)))) {
        const size_t icmpLen = buildIcmpUnreachable(rawPkt, rawLen, parsed, true, txBuf_, sizeof(txBuf_));
        if (icmpLen > 0) ctx_->writeTun(txBuf_, icmpLen);
        ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                          ACTION_BLOCKED_STRICT_DNS, CAT_NONE, evtFlags,
                          static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, domainHint);
        return;
    }

    // Optional QUIC Downgrade (UDP 443) -> ICMP Port Unreachable for instant fallback to TCP 443 (SNI!)
    if (parsed.dstPort == 443 && ctx_->blockQuic()) {
        const size_t icmpLen = buildIcmpPortUnreachable(rawPkt, rawLen, parsed, txBuf_, sizeof(txBuf_));
        if (icmpLen > 0) ctx_->writeTun(txBuf_, icmpLen);
        ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                          ACTION_BLOCKED_QUIC, CAT_NONE, evtFlags,
                          static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, domainHint);
        return;
    }

    // Reverse-DNS domain rule check for non-DNS UDP flows
    if (domainHint[0] != '\0') {
        bool isAppOverride = false;
        const TrieMatch m = ctx_->matchDomain(uid, domainHint, isAppOverride);
        const bool observeMode = ctx_->isAppObserveMode(uid);
        if (m.isBlocked && (!observeMode || isAppOverride)) {
            const size_t icmpLen = buildIcmpUnreachable(rawPkt, rawLen, parsed, true, txBuf_, sizeof(txBuf_));
            if (icmpLen > 0) ctx_->writeTun(txBuf_, icmpLen);
            ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                              isAppOverride ? ACTION_BLOCKED_APP_DOMAIN : ACTION_BLOCKED_DNS_DOMAIN,
                              m.effectiveCategory, evtFlags,
                              static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, domainHint);
            return;
        }
    }

    // True dual-stack forwarding (IPv4 and IPv6 forwarded natively via protected socket)
    const size_t slot = findOrCreateSession(parsed, flowKey, uid, false, parsed.dstIp, parsed.dstPort, parsed.isIpv6, nowMs);
    if (slot < kMaxSessions) {
        Session& s = sessions_[slot];
        s.lastActiveMs = nowMs;
        if (s.domain[0] == '\0' && domainHint[0] != '\0') {
            copyCStr(s.domain, sizeof(s.domain), domainHint, std::strlen(domainHint));
        }
        if (!s.loggedOpen) {
            s.loggedOpen = true;
            ctx_->recordEvent(nowMs, uid, parsed.srcPort, parsed.dstPort, PROTO_UDP,
                              ACTION_ALLOWED, CAT_NONE, evtFlags,
                              static_cast<uint32_t>(rawLen), parsed.dstIp, parsed.isIpv6, s.domain);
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
                const bool observeMode = ctx_->isAppObserveMode(s.uid);

                // CNAME cloaking protection: check ENTIRE CNAME chain before forwarding response!
                for (size_t c = 0; c < resp.cnameCount; ++c) {
                    bool isAppOv = false;
                    const TrieMatch cm = ctx_->matchDomain(s.uid, resp.cnames[c], isAppOv);
                    if (cm.isBlocked && (!observeMode || isAppOv)) {
                        uint8_t blockedBuf[512];
                        // Synthesize a VALID blocked reply preserving the full question section (fixes malformed 12-byte bug!)
                        const size_t blockedLen = buildBlockedReplyFromResponse(
                            recvBuf_, static_cast<size_t>(n), ctx_->dnsBlockMode(), blockedBuf, sizeof(blockedBuf)
                        );
                        if (blockedLen > 0) {
                            const size_t pktLen = buildUdpPacket(
                                s.isIpv6, s.origDstIp, s.clientIp,
                                s.origDstPort, s.clientPort,
                                blockedBuf, blockedLen, txBuf_, sizeof(txBuf_)
                            );
                            if (pktLen > 0) ctx_->writeTun(txBuf_, pktLen);
                        }
                        ctx_->recordEvent(nowMs, s.uid, s.clientPort, s.origDstPort, PROTO_UDP,
                                          isAppOv ? ACTION_BLOCKED_APP_DOMAIN : ACTION_BLOCKED_DNS_DOMAIN,
                                          cm.effectiveCategory,
                                          static_cast<uint8_t>(s.flags | EVT_FLAG_CNAME_BLOCK),
                                          static_cast<uint32_t>(n), s.origDstIp, s.isIpv6, resp.cnames[c]);
                        closeSession(slotIdx);
                        return;
                    }
                }

                // Store IP -> (domain, expiresAtMs) with DNS record TTL
                for (size_t i = 0; i < resp.ipCount; ++i) {
                    ctx_->reverseDns().put(
                        resp.ips[i].ip,
                        resp.ips[i].isIpv6,
                        recDomain,
                        recLen,
                        nowMs,
                        resp.ips[i].ttlSec
                    );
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

        if (s.isDns) {
            closeSession(slotIdx);
            return;
        }
    }
}

} // namespace netpulse

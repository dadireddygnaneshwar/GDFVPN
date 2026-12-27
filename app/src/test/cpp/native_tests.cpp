#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "common_types.hpp"
#include "dns_parser.hpp"
#include "domain_trie.hpp"
#include "event_ring.hpp"
#include "packet_headers.hpp"
#include "reverse_dns_cache.hpp"
#include "sni_parser.hpp"
#include "uid_cache.hpp"

using namespace netpulse;

static int gPassed = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL at line %d: %s\n", __LINE__, #cond); \
        return 1; \
    } \
    ++gPassed; \
} while (0)

static std::vector<uint8_t> buildTestDnsQuery(const char* domain, uint16_t qType, uint16_t txId = 0x1234) {
    std::vector<uint8_t> p(12, 0);
    writeU16Be(&p[0], txId);
    writeU16Be(&p[2], 0x0100);
    writeU16Be(&p[4], 1);
    std::string d(domain);
    size_t start = 0;
    while (start < d.size()) {
        size_t dot = d.find('.', start);
        if (dot == std::string::npos) dot = d.size();
        size_t len = dot - start;
        p.push_back(static_cast<uint8_t>(len));
        for (size_t i = start; i < dot; ++i) p.push_back(static_cast<uint8_t>(d[i]));
        start = dot + 1;
    }
    p.push_back(0);
    p.push_back(static_cast<uint8_t>((qType >> 8) & 0xFF));
    p.push_back(static_cast<uint8_t>(qType & 0xFF));
    p.push_back(0); p.push_back(1);
    return p;
}

static std::vector<uint8_t> buildTestTlsClientHello(const char* sni, bool includeSni = true) {
    std::vector<uint8_t> ext;
    if (includeSni) {
        std::string host(sni);
        uint16_t nameLen = static_cast<uint16_t>(host.size());
        uint16_t listLen = static_cast<uint16_t>(3 + nameLen);
        uint16_t extLen = static_cast<uint16_t>(2 + listLen);
        ext.push_back(0x00); ext.push_back(0x00);
        ext.push_back(static_cast<uint8_t>(extLen >> 8));
        ext.push_back(static_cast<uint8_t>(extLen & 0xFF));
        ext.push_back(static_cast<uint8_t>(listLen >> 8));
        ext.push_back(static_cast<uint8_t>(listLen & 0xFF));
        ext.push_back(0x00);
        ext.push_back(static_cast<uint8_t>(nameLen >> 8));
        ext.push_back(static_cast<uint8_t>(nameLen & 0xFF));
        for (char c : host) ext.push_back(static_cast<uint8_t>(c));
    }
    ext.push_back(0x00); ext.push_back(0x17);
    ext.push_back(0x00); ext.push_back(0x00);

    std::vector<uint8_t> body;
    body.push_back(0x03); body.push_back(0x03);
    for (int i = 0; i < 32; ++i) body.push_back(static_cast<uint8_t>(i));
    body.push_back(0x00);
    body.push_back(0x00); body.push_back(0x04);
    body.push_back(0x13); body.push_back(0x01);
    body.push_back(0xC0); body.push_back(0x2F);
    body.push_back(0x01); body.push_back(0x00);
    body.push_back(static_cast<uint8_t>(ext.size() >> 8));
    body.push_back(static_cast<uint8_t>(ext.size() & 0xFF));
    body.insert(body.end(), ext.begin(), ext.end());

    std::vector<uint8_t> hs;
    hs.push_back(0x01);
    hs.push_back(static_cast<uint8_t>((body.size() >> 16) & 0xFF));
    hs.push_back(static_cast<uint8_t>((body.size() >> 8) & 0xFF));
    hs.push_back(static_cast<uint8_t>(body.size() & 0xFF));
    hs.insert(hs.end(), body.begin(), body.end());

    std::vector<uint8_t> rec;
    rec.push_back(0x16);
    rec.push_back(0x03); rec.push_back(0x01);
    rec.push_back(static_cast<uint8_t>(hs.size() >> 8));
    rec.push_back(static_cast<uint8_t>(hs.size() & 0xFF));
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

static int testDomainTrieAndBenchmark() {
    DomainTrie trie;
    CHECK(trie.insert("doubleclick.net", CAT_ADS));
    CHECK(trie.insert("app-measurement.com", CAT_TRACKERS));
    CHECK(trie.insert("tracking.miui.com", CAT_OEM));
    CHECK(trie.insert("graph.facebook.com", CAT_SOCIAL));
    CHECK(trie.insert("evil-phish.example", CAT_MALWARE));
    CHECK(trie.insert("api.doubleclick.net", CAT_USER_ALLOW));
    CHECK(trie.insert("pixel.api.doubleclick.net", CAT_USER_BLOCK));
    trie.finalize();

    // 5-shield verification
    CHECK(trie.match("sub.graph.facebook.com", CAT_SOCIAL).isBlocked);
    CHECK(trie.match("sub.graph.facebook.com", CAT_SOCIAL).effectiveCategory == CAT_SOCIAL);
    CHECK(!trie.match("sub.graph.facebook.com", CAT_ADS).isBlocked);
    CHECK(!trie.match("notdoubleclick.net", SHIELD_ALL_MASK).isBlocked);
    CHECK(!trie.match("api.doubleclick.net", SHIELD_ALL_MASK).isBlocked);
    CHECK(trie.match("pixel.api.doubleclick.net", SHIELD_ALL_MASK).isBlocked);

    // 55,000-domain RAM & latency benchmark (target < 0.1 ms = 100 us per lookup)
    DomainTrie bigTrie;
    for (int i = 0; i < 55000; ++i) {
        std::string d = "trk" + std::to_string(i) + ".node" + std::to_string(i % 200) + ".metrics-net.org";
        bigTrie.insert(d, (i % 5 == 0) ? CAT_SOCIAL : CAT_TRACKERS);
    }
    bigTrie.finalize();
    CHECK(bigTrie.domainCount() == 55000);

    const std::string qHit = "sub.trk4242.node42.metrics-net.org";
    const std::string qMiss = "cdn.api.legit-service.com";
    volatile uint32_t sink = 0;
    const auto t0 = std::chrono::steady_clock::now();
    constexpr int kLookups = 100000;
    for (int i = 0; i < kLookups; ++i) {
        const auto m = bigTrie.match((i & 1) ? qHit : qMiss, SHIELD_ALL_MASK);
        sink += m.isBlocked ? 1u : 0u;
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double totalUs = static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count());
    const double avgUs = totalUs / static_cast<double>(kLookups);
    const size_t bytes = bigTrie.memoryBytes();
    std::printf("55k-domain trie: %.2f MB (%zu nodes), %d lookups -> %.3f us/lookup (sink=%u)\n",
                static_cast<double>(bytes) / (1024.0 * 1024.0), bigTrie.nodeCount(), kLookups, avgUs, sink);
    CHECK(bytes < 10u * 1024u * 1024u);
    CHECK(avgUs < 100.0); // Strictly < 0.1 ms per lookup!
    return 0;
}

static int testDnsParserAndCname() {
    auto qA = buildTestDnsQuery("Ads.DoubleClick.Net", DNS_TYPE_A, 0xABCD);
    DnsQuery q{};
    CHECK(parseDnsQuery(qA.data(), qA.size(), q));
    CHECK(q.txId == 0xABCD && q.qType == DNS_TYPE_A);

    uint8_t resp[512];
    size_t rLen = buildBlockedDnsResponse(qA.data(), qA.size(), q, DNS_BLOCK_ZERO_IP, resp, sizeof(resp));
    CHECK(rLen == qA.size() + 16);
    CHECK(readU32Be(resp + qA.size() + 6) == 60u); // TTL=60s

    // Smart AAAA Suppression: valid NOERROR / NODATA + SOA (TTL=60s)
    auto q6 = buildTestDnsQuery("api.example.com", DNS_TYPE_AAAA, 0x2222);
    CHECK(parseDnsQuery(q6.data(), q6.size(), q));
    rLen = buildNoDataDnsResponse(q6.data(), q6.size(), q, 60, resp, sizeof(resp));
    CHECK(rLen == q6.size() + 33);
    CHECK((readU16Be(resp + 2) & 0x000Fu) == 0); // NOERROR
    CHECK(readU16Be(resp + 6) == 0);             // ANCOUNT = 0
    CHECK(readU16Be(resp + 8) == 1);             // NSCOUNT = 1 (SOA)

    // Compression pointer loop guard
    uint8_t evilLoop[16] = {
        0x01, 0x02, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00, 0x01
    };
    CHECK(!parseDnsQuery(evilLoop, sizeof(evilLoop), q));

    // Upstream response with CNAME + A (TTL 180s) -> verify buildBlockedReplyFromResponse preserves full question!
    std::vector<uint8_t> up = buildTestDnsQuery("analytics.myapp.com", DNS_TYPE_A, 0x7777);
    writeU16Be(&up[2], 0x8180);
    writeU16Be(&up[6], 2);
    std::vector<uint8_t> cnameRdata;
    const std::string cs = "collector.eviltracker.net";
    size_t st = 0;
    while (st < cs.size()) {
        size_t dot = cs.find('.', st);
        if (dot == std::string::npos) dot = cs.size();
        cnameRdata.push_back(static_cast<uint8_t>(dot - st));
        for (size_t i = st; i < dot; ++i) cnameRdata.push_back(static_cast<uint8_t>(cs[i]));
        st = dot + 1;
    }
    cnameRdata.push_back(0);
    up.push_back(0xC0); up.push_back(0x0C);
    up.push_back(0x00); up.push_back(0x05);
    up.push_back(0x00); up.push_back(0x01);
    up.push_back(0); up.push_back(0); up.push_back(0); up.push_back(180);
    up.push_back(0); up.push_back(static_cast<uint8_t>(cnameRdata.size()));
    up.insert(up.end(), cnameRdata.begin(), cnameRdata.end());
    up.push_back(0xC0); up.push_back(0x0C);
    up.push_back(0x00); up.push_back(0x01);
    up.push_back(0x00); up.push_back(0x01);
    up.push_back(0); up.push_back(0); up.push_back(0); up.push_back(180);
    up.push_back(0); up.push_back(4);
    up.push_back(93); up.push_back(184); up.push_back(216); up.push_back(34);

    DnsParsedResponse parsed{};
    CHECK(parseDnsResponse(up.data(), up.size(), parsed));
    CHECK(parsed.cnameCount == 1);
    CHECK(std::strcmp(parsed.cnames[0], "collector.eviltracker.net") == 0);
    CHECK(parsed.ipCount == 1 && parsed.ips[0].ttlSec == 180);

    size_t blkLen = buildBlockedReplyFromResponse(up.data(), up.size(), DNS_BLOCK_NXDOMAIN, resp, sizeof(resp));
    CHECK(blkLen > 12); // Must preserve full question section + SOA!
    CHECK(readU16Be(resp + 4) == 1);
    CHECK((readU16Be(resp + 2) & 0x000Fu) == 3); // NXDOMAIN
    DnsParsedResponse blkParsed{};
    CHECK(parseDnsResponse(resp, blkLen, blkParsed));
    CHECK(std::strcmp(blkParsed.queryDomain, "analytics.myapp.com") == 0);
    return 0;
}

static int testSniAndPacketsAndCaches() {
    auto ch = buildTestTlsClientHello("Ads.TikTok.Com", true);
    char host[256]{};
    size_t hostLen = 0;
    CHECK(extractTlsSni(ch.data(), ch.size(), host, hostLen) == SniResult::FOUND);
    CHECK(std::strcmp(host, "ads.tiktok.com") == 0);
    CHECK(extractTlsSni(ch.data(), ch.size() - 12, host, hostLen) == SniResult::NEED_MORE);

    // IPv4 TCP SYN -> RST+ACK + ICMPv4 Admin Prohibited (Type 3 Code 13)
    uint8_t src4[16]{10, 111, 222, 1};
    uint8_t dst4[16]{1, 1, 1, 1};
    CHECK(isPublicDohBootstrapIp(dst4, false));
    uint8_t mapped4[16]{0,0,0,0,0,0,0,0,0,0,0xFF,0xFF,8,8,8,8};
    CHECK(isPublicDohBootstrapIp(mapped4, true));

    uint8_t pkt[256];
    size_t len = buildTcpPacket(false, src4, dst4, 54321, 443, 1000, 0, TCP_SYN, 65535, 1460, nullptr, 0, pkt, sizeof(pkt));
    ParsedPacket parsed{};
    CHECK(parseIpPacket(pkt, len, parsed));
    CHECK(transportChecksumIpv4(parsed.srcIp, parsed.dstIp, PROTO_TCP, pkt + parsed.l4Offset, parsed.l4Len) == 0);

    uint8_t rst[256];
    size_t rstLen = buildSyntheticTcpRst(parsed, rst, sizeof(rst));
    ParsedPacket rp{};
    CHECK(parseIpPacket(rst, rstLen, rp));
    CHECK((rp.tcpFlags & (TCP_RST | TCP_ACK)) == (TCP_RST | TCP_ACK));
    CHECK(rp.tcpAck == 1001);
    CHECK(transportChecksumIpv4(rp.srcIp, rp.dstIp, PROTO_TCP, rst + rp.l4Offset, rp.l4Len) == 0);

    // ICMPv4 Admin Prohibited vs Port Unreachable
    uint8_t udp4[256];
    const uint8_t dpl[8]{1,2,3,4};
    size_t uLen = buildUdpPacket(false, src4, dst4, 51111, 443, dpl, sizeof(dpl), udp4, sizeof(udp4));
    CHECK(parseIpPacket(udp4, uLen, parsed));
    uint8_t icmp[256];
    size_t iLen = buildIcmpUnreachable(udp4, uLen, parsed, true, icmp, sizeof(icmp));
    CHECK(iLen > 28 && icmp[20] == 3 && icmp[21] == 13);
    iLen = buildIcmpPortUnreachable(udp4, uLen, parsed, icmp, sizeof(icmp));
    CHECK(iLen > 28 && icmp[20] == 3 && icmp[21] == 3);

    // IPv6 with atomic Fragment header (offset=0, M=0) MUST NOT be treated as fragmented!
    uint8_t src6[16]{0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1};
    uint8_t dst6[16]{0x26,0x06,0x47,0x00,0x47,0x00,0,0,0,0,0,0,0,0,0x11,0x11};
    CHECK(isPublicDohBootstrapIp(dst6, true));
    uint8_t v6Frag[80]{};
    v6Frag[0] = 0x60;
    writeU16Be(v6Frag + 4, 8 + 20); // Fragment hdr (8) + TCP hdr (20)
    v6Frag[6] = 44;                 // Next header = Fragment
    v6Frag[7] = 64;
    std::memcpy(v6Frag + 8, src6, 16);
    std::memcpy(v6Frag + 24, dst6, 16);
    v6Frag[40] = PROTO_TCP;
    // Offset = 0, M = 0 (atomic fragment)
    v6Frag[48 + 12] = 0x50; // TCP hdr len = 20
    writeU16Be(v6Frag + 48, 50000);
    writeU16Be(v6Frag + 50, 443);
    CHECK(parseIpPacket(v6Frag, 68, parsed));
    CHECK(parsed.isIpv6 && !parsed.isFragment && parsed.protocol == PROTO_TCP && parsed.dstPort == 443);

    // ICMPv6 Admin Prohibited (Type 1 Code 1)
    uint8_t udp6[256];
    uLen = buildUdpPacket(true, src6, dst6, 51111, 443, dpl, sizeof(dpl), udp6, sizeof(udp6));
    CHECK(parseIpPacket(udp6, uLen, parsed));
    iLen = buildIcmpUnreachable(udp6, uLen, parsed, true, icmp, sizeof(icmp));
    CHECK(iLen > 48 && icmp[40] == 1 && icmp[41] == 1);

    // ReverseDnsCache TTL expiry & mapped IPv4 normalization
    ReverseDnsCache rdns;
    rdns.put(mapped4, true, "dns.google", 10, 1000, 60);
    uint8_t g4[16]{8,8,8,8};
    CHECK(rdns.lookup(g4, false, 30000, host));
    CHECK(std::strcmp(host, "dns.google") == 0);
    CHECK(!rdns.lookup(g4, false, 62000, host)); // Expired after 60s!

    // UidCache: never caches -1, supports (localPort, proto) burst fallback!
    UidCache uc;
    FlowKey fk{};
    std::memcpy(fk.srcIp, src4, 4);
    std::memcpy(fk.dstIp, dst4, 4);
    fk.srcPort = 55123;
    fk.dstPort = 443;
    fk.protocol = PROTO_UDP;
    uc.put(fk, -1, 1000);
    int32_t outUid = -99;
    CHECK(!uc.lookup(fk, 1001, outUid)); // Must NOT cache negative UID!
    uc.put(fk, 10345, 2000);
    CHECK(uc.lookup(fk, 3000, outUid) && outUid == 10345);
    CHECK(uc.lookupPortHint(55123, PROTO_UDP, 10000, outUid) && outUid == 10345);
    CHECK(!uc.lookupPortHint(55123, PROTO_UDP, 25000, outUid)); // Expired after 15s!

    return 0;
}

int main() {
    if (testDomainTrieAndBenchmark() != 0) return 1;
    if (testDnsParserAndCname() != 0) return 1;
    if (testSniAndPacketsAndCaches() != 0) return 1;
    std::printf("ALL NATIVE C++20 PHASE 4 TESTS PASSED (%d checks)\n", gPassed);
    return 0;
}

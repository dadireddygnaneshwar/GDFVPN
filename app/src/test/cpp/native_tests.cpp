#include <cassert>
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
    writeU16Be(&p[2], 0x0100); // RD=1
    writeU16Be(&p[4], 1);      // QDCOUNT=1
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
    p.push_back(0); p.push_back(1); // QCLASS=IN
    return p;
}

static std::vector<uint8_t> buildTestTlsClientHello(const char* sni, bool includeSni = true) {
    std::vector<uint8_t> ext;
    if (includeSni) {
        std::string host(sni);
        uint16_t nameLen = static_cast<uint16_t>(host.size());
        uint16_t listLen = static_cast<uint16_t>(3 + nameLen);
        uint16_t extLen = static_cast<uint16_t>(2 + listLen);
        ext.push_back(0x00); ext.push_back(0x00); // server_name
        ext.push_back(static_cast<uint8_t>(extLen >> 8));
        ext.push_back(static_cast<uint8_t>(extLen & 0xFF));
        ext.push_back(static_cast<uint8_t>(listLen >> 8));
        ext.push_back(static_cast<uint8_t>(listLen & 0xFF));
        ext.push_back(0x00); // host_name
        ext.push_back(static_cast<uint8_t>(nameLen >> 8));
        ext.push_back(static_cast<uint8_t>(nameLen & 0xFF));
        for (char c : host) ext.push_back(static_cast<uint8_t>(c));
    }
    // Add dummy ALPN extension before/after
    ext.push_back(0x00); ext.push_back(0x17); // extended_master_secret
    ext.push_back(0x00); ext.push_back(0x00);

    std::vector<uint8_t> body;
    body.push_back(0x03); body.push_back(0x03); // TLS 1.2 legacy version
    for (int i = 0; i < 32; ++i) body.push_back(static_cast<uint8_t>(i)); // random
    body.push_back(0x00); // session_id len
    body.push_back(0x00); body.push_back(0x04); // 2 cipher suites
    body.push_back(0x13); body.push_back(0x01);
    body.push_back(0xC0); body.push_back(0x2F);
    body.push_back(0x01); body.push_back(0x00); // compression methods
    body.push_back(static_cast<uint8_t>(ext.size() >> 8));
    body.push_back(static_cast<uint8_t>(ext.size() & 0xFF));
    body.insert(body.end(), ext.begin(), ext.end());

    std::vector<uint8_t> hs;
    hs.push_back(0x01); // ClientHello
    hs.push_back(static_cast<uint8_t>((body.size() >> 16) & 0xFF));
    hs.push_back(static_cast<uint8_t>((body.size() >> 8) & 0xFF));
    hs.push_back(static_cast<uint8_t>(body.size() & 0xFF));
    hs.insert(hs.end(), body.begin(), body.end());

    std::vector<uint8_t> rec;
    rec.push_back(0x16); // Handshake
    rec.push_back(0x03); rec.push_back(0x01); // TLS 1.0 record header
    rec.push_back(static_cast<uint8_t>(hs.size() >> 8));
    rec.push_back(static_cast<uint8_t>(hs.size() & 0xFF));
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

static int testDomainTrie() {
    DomainTrie trie;
    CHECK(trie.insert("doubleclick.net", CAT_ADS));
    CHECK(trie.insert("app-measurement.com", CAT_TRACKERS));
    CHECK(trie.insert("tracking.miui.com", CAT_OEM));
    CHECK(trie.insert("evil-phish.example", CAT_MALWARE));
    CHECK(trie.insert("api.doubleclick.net", CAT_USER_ALLOW));
    CHECK(trie.insert("pixel.api.doubleclick.net", CAT_USER_BLOCK));

    const char* hostsSample =
        "# comment line\n"
        "! adblock header\n"
        "0.0.0.0 localhost\n"
        "0.0.0.0 127.0.0.1\n"
        "0.0.0.0 ads.yahoo.com # inline comment\n"
        "127.0.0.1 metrics.icloud.com\n"
        "||telemetry.example.org^$third-party\n"
        "@@||safe.example.org^\n"
        "  *.popads.net. \n";
    CHECK(trie.loadTextBuffer(hostsSample, std::strlen(hostsSample), CAT_ADS) == 4);
    trie.finalize();

    const uint8_t allShields = CAT_ADS | CAT_TRACKERS | CAT_OEM | CAT_MALWARE;
    // Exact & subdomain match
    CHECK(trie.match("doubleclick.net", allShields).isBlocked);
    CHECK(trie.match("a.b.ad.DOUBLECLICK.NET.", allShields).isBlocked);
    // Label-boundary safety (MUST NOT false-match suffixes!)
    CHECK(!trie.match("notdoubleclick.net", allShields).isBlocked);
    CHECK(!trie.match("mydoubleclick.net", allShields).isBlocked);
    CHECK(!trie.match("doubleclick.net.org", allShields).isBlocked);
    // Precedence overrides
    CHECK(!trie.match("api.doubleclick.net", allShields).isBlocked);
    CHECK(trie.match("api.doubleclick.net", allShields).isExplicitAllow);
    CHECK(trie.match("pixel.api.doubleclick.net", allShields).isBlocked);
    CHECK(trie.match("pixel.api.doubleclick.net", allShields).isExplicitBlock);
    // Category toggles
    CHECK(!trie.match("tracking.miui.com", CAT_ADS).isBlocked);
    CHECK(trie.match("tracking.miui.com", CAT_OEM).isBlocked);
    // Hosts / Adblock entries
    CHECK(trie.match("sub.ads.yahoo.com", CAT_ADS).isBlocked);
    CHECK(trie.match("metrics.icloud.com", CAT_ADS).isBlocked);
    CHECK(trie.match("x.telemetry.example.org", CAT_ADS).isBlocked);
    CHECK(!trie.match("safe.example.org", CAT_ADS).isBlocked);
    CHECK(trie.match("serve.popads.net", CAT_ADS).isBlocked);

    // 55,000-domain RAM budget test
    DomainTrie bigTrie;
    for (int i = 0; i < 55000; ++i) {
        std::string d = "trk" + std::to_string(i) + ".node" + std::to_string(i % 200) + ".metrics-net.org";
        bigTrie.insert(d, CAT_TRACKERS);
    }
    bigTrie.finalize();
    CHECK(bigTrie.domainCount() == 55000);
    CHECK(bigTrie.match("sub.trk42.node42.metrics-net.org", CAT_TRACKERS).isBlocked);
    CHECK(!bigTrie.match("sub.nottrk42.node42.metrics-net.org", CAT_TRACKERS).isBlocked);
    const size_t bytes = bigTrie.memoryBytes();
    std::printf("55k-domain radix trie RAM: %.2f MB (%zu nodes)\n",
                static_cast<double>(bytes) / (1024.0 * 1024.0), bigTrie.nodeCount());
    CHECK(bytes < 10u * 1024u * 1024u);
    return 0;
}

static int testDnsParser() {
    auto qA = buildTestDnsQuery("Ads.DoubleClick.Net", DNS_TYPE_A, 0xABCD);
    DnsQuery q{};
    CHECK(parseDnsQuery(qA.data(), qA.size(), q));
    CHECK(q.txId == 0xABCD);
    CHECK(q.qType == DNS_TYPE_A);
    CHECK(std::strcmp(q.domain, "ads.doubleclick.net") == 0);

    uint8_t resp[512];
    size_t rLen = buildBlockedDnsResponse(qA.data(), qA.size(), q, DNS_BLOCK_ZERO_IP, resp, sizeof(resp));
    CHECK(rLen == qA.size() + 16);
    DnsParsedResponse parsed{};
    CHECK(parseDnsResponse(resp, rLen, parsed));
    CHECK(parsed.ipCount == 1 && !parsed.ips[0].isIpv6);
    CHECK(parsed.ips[0].ip[0] == 0 && parsed.ips[0].ip[1] == 0 &&
          parsed.ips[0].ip[2] == 0 && parsed.ips[0].ip[3] == 0);

    // AAAA -> ::
    auto q6 = buildTestDnsQuery("track.example.com", DNS_TYPE_AAAA, 0x2222);
    CHECK(parseDnsQuery(q6.data(), q6.size(), q));
    rLen = buildBlockedDnsResponse(q6.data(), q6.size(), q, DNS_BLOCK_ZERO_IP, resp, sizeof(resp));
    CHECK(rLen == q6.size() + 28);
    CHECK(parseDnsResponse(resp, rLen, parsed));
    CHECK(parsed.ipCount == 1 && parsed.ips[0].isIpv6);

    // HTTPS RR -> NOERROR empty
    auto qH = buildTestDnsQuery("track.example.com", DNS_TYPE_HTTPS, 0x3333);
    CHECK(parseDnsQuery(qH.data(), qH.size(), q));
    rLen = buildBlockedDnsResponse(qH.data(), qH.size(), q, DNS_BLOCK_ZERO_IP, resp, sizeof(resp));
    CHECK(rLen == qH.size());
    CHECK((readU16Be(resp + 2) & 0x000Fu) == 0);
    CHECK(readU16Be(resp + 6) == 0);

    // NXDOMAIN
    rLen = buildBlockedDnsResponse(qA.data(), qA.size(), q, DNS_BLOCK_NXDOMAIN, resp, sizeof(resp));
    CHECK((readU16Be(resp + 2) & 0x000Fu) == 3);

    // REFUSED
    rLen = buildBlockedDnsResponse(qA.data(), qA.size(), q, DNS_BLOCK_REFUSED, resp, sizeof(resp));
    CHECK((readU16Be(resp + 2) & 0x000Fu) == 5);

    // Compression pointer infinite loop guard
    uint8_t evilLoop[16] = {
        0x01, 0x02, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00, 0x01
    };
    CHECK(!parseDnsQuery(evilLoop, sizeof(evilLoop), q));

    // Upstream response with A + CNAME
    std::vector<uint8_t> up = buildTestDnsQuery("analytics.myapp.com", DNS_TYPE_A, 0x7777);
    writeU16Be(&up[2], 0x8180); // QR=1, RD=1, RA=1
    writeU16Be(&up[6], 2);      // ANCOUNT=2
    // Answer 1: CNAME -> collector.eviltracker.net
    const char* cname = "collector.eviltracker.net";
    std::vector<uint8_t> cnameRdata;
    size_t st = 0;
    std::string cs(cname);
    while (st < cs.size()) {
        size_t dot = cs.find('.', st);
        if (dot == std::string::npos) dot = cs.size();
        cnameRdata.push_back(static_cast<uint8_t>(dot - st));
        for (size_t i = st; i < dot; ++i) cnameRdata.push_back(static_cast<uint8_t>(cs[i]));
        st = dot + 1;
    }
    cnameRdata.push_back(0);
    up.push_back(0xC0); up.push_back(0x0C);
    up.push_back(0x00); up.push_back(0x05); // CNAME
    up.push_back(0x00); up.push_back(0x01); // IN
    up.push_back(0); up.push_back(0); up.push_back(0); up.push_back(60);
    up.push_back(0); up.push_back(static_cast<uint8_t>(cnameRdata.size()));
    up.insert(up.end(), cnameRdata.begin(), cnameRdata.end());
    // Answer 2: A -> 93.184.216.34
    up.push_back(0xC0); up.push_back(0x0C);
    up.push_back(0x00); up.push_back(0x01);
    up.push_back(0x00); up.push_back(0x01);
    up.push_back(0); up.push_back(0); up.push_back(0); up.push_back(60);
    up.push_back(0); up.push_back(4);
    up.push_back(93); up.push_back(184); up.push_back(216); up.push_back(34);

    CHECK(parseDnsResponse(up.data(), up.size(), parsed));
    CHECK(parsed.cnameCount == 1);
    CHECK(std::strcmp(parsed.cnames[0], "collector.eviltracker.net") == 0);
    CHECK(parsed.ipCount == 1);
    CHECK(parsed.ips[0].ip[0] == 93 && parsed.ips[0].ip[3] == 34);
    return 0;
}

static int testSniParser() {
    auto ch = buildTestTlsClientHello("Ads.TikTok.Com", true);
    char host[256]{};
    size_t hostLen = 0;
    CHECK(extractTlsSni(ch.data(), ch.size(), host, hostLen) == SniResult::FOUND);
    CHECK(std::strcmp(host, "ads.tiktok.com") == 0);

    // Fragmented ClientHello
    CHECK(extractTlsSni(ch.data(), ch.size() - 12, host, hostLen) == SniResult::NEED_MORE);
    CHECK(extractTlsSni(ch.data(), 3, host, hostLen) == SniResult::NEED_MORE);

    // Non-TLS
    const char* http = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    CHECK(extractTlsSni(reinterpret_cast<const uint8_t*>(http), std::strlen(http), host, hostLen) == SniResult::NOT_TLS);

    // ClientHello without SNI
    auto noSni = buildTestTlsClientHello("", false);
    CHECK(extractTlsSni(noSni.data(), noSni.size(), host, hostLen) == SniResult::NO_SNI);
    return 0;
}

static int testPacketHeaders() {
    uint8_t src4[16]{10, 111, 222, 1};
    uint8_t dst4[16]{93, 184, 216, 34};
    uint8_t pkt[256];
    size_t len = buildTcpPacket(false, src4, dst4, 54321, 443, 1000, 0, TCP_SYN, 65535, 1460, nullptr, 0, pkt, sizeof(pkt));
    CHECK(len == 44);
    CHECK(ipv4HeaderChecksum(pkt, 20) == readU16Be(pkt + 10));

    ParsedPacket parsed{};
    CHECK(parseIpPacket(pkt, len, parsed));
    CHECK(!parsed.isIpv6 && parsed.protocol == PROTO_TCP);
    CHECK(parsed.srcPort == 54321 && parsed.dstPort == 443);
    CHECK(parsed.tcpMss == 1460);
    CHECK(transportChecksumIpv4(parsed.srcIp, parsed.dstIp, PROTO_TCP, pkt + parsed.l4Offset, parsed.l4Len) == 0);

    // Clamp MSS to 1360
    CHECK(clampTcpMssInPlace(pkt, parsed, MAX_TCP_MSS));
    CHECK(parseIpPacket(pkt, len, parsed));
    CHECK(parsed.tcpMss == 1360);
    CHECK(transportChecksumIpv4(parsed.srcIp, parsed.dstIp, PROTO_TCP, pkt + parsed.l4Offset, parsed.l4Len) == 0);

    // Synthetic RST-ACK for SYN
    uint8_t rst[256];
    size_t rstLen = buildSyntheticTcpRst(parsed, rst, sizeof(rst));
    CHECK(rstLen == 40);
    ParsedPacket rp{};
    CHECK(parseIpPacket(rst, rstLen, rp));
    CHECK((rp.tcpFlags & (TCP_RST | TCP_ACK)) == (TCP_RST | TCP_ACK));
    CHECK(rp.tcpAck == 1001);
    CHECK(rp.srcPort == 443 && rp.dstPort == 54321);
    CHECK(ipv4HeaderChecksum(rst, 20) == readU16Be(rst + 10));
    CHECK(transportChecksumIpv4(rp.srcIp, rp.dstIp, PROTO_TCP, rst + rp.l4Offset, rp.l4Len) == 0);

    // IPv6 TCP + synthetic RST
    uint8_t src6[16]{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    uint8_t dst6[16]{0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0x20};
    len = buildTcpPacket(true, src6, dst6, 40000, 443, 500, 0, TCP_SYN, 32768, 1440, nullptr, 0, pkt, sizeof(pkt));
    CHECK(len == 64);
    CHECK(parseIpPacket(pkt, len, parsed));
    CHECK(parsed.isIpv6 && parsed.tcpMss == 1440);
    CHECK(transportChecksumIpv6(parsed.srcIp, parsed.dstIp, PROTO_TCP, pkt + parsed.l4Offset, parsed.l4Len) == 0);

    rstLen = buildSyntheticTcpRst(parsed, rst, sizeof(rst));
    CHECK(rstLen == 60);
    CHECK(parseIpPacket(rst, rstLen, rp));
    CHECK(rp.isIpv6 && (rp.tcpFlags & (TCP_RST | TCP_ACK)) == (TCP_RST | TCP_ACK));
    CHECK(transportChecksumIpv6(rp.srcIp, rp.dstIp, PROTO_TCP, rst + rp.l4Offset, rp.l4Len) == 0);

    // ICMPv4 Port Unreachable for QUIC UDP 443
    uint8_t quicPkt[256];
    const uint8_t dummyPayload[12]{1, 2, 3, 4};
    size_t qLen = buildUdpPacket(false, src4, dst4, 51111, 443, dummyPayload, sizeof(dummyPayload), quicPkt, sizeof(quicPkt));
    CHECK(parseIpPacket(quicPkt, qLen, parsed));
    uint8_t icmp[256];
    size_t icmpLen = buildIcmpPortUnreachable(quicPkt, qLen, parsed, icmp, sizeof(icmp));
    CHECK(icmpLen == 20 + 8 + 20 + 8);
    CHECK(icmp[9] == PROTO_ICMP && icmp[20] == 3 && icmp[21] == 3);
    CHECK(ipv4HeaderChecksum(icmp, 20) == readU16Be(icmp + 10));
    return 0;
}

static int testRingAndReverseDns() {
    EventRing<8> ring;
    for (int i = 0; i < 10; ++i) {
        EventRecord r{};
        r.uid = 10000 + i;
        r.bytes = static_cast<uint32_t>(i * 10);
        ring.push(r);
    }
    CHECK(ring.droppedCount() == 3); // Capacity 8 holds 7 records
    uint8_t buf[sizeof(EventRecord) * 8];
    size_t popped = ring.popBatchInto(buf, sizeof(buf));
    CHECK(popped == 7);
    EventRecord first{};
    std::memcpy(&first, buf, sizeof(EventRecord));
    CHECK(first.uid == 10000);

    ReverseDnsCache rdns;
    uint8_t ip[16]{142, 250, 183, 14};
    rdns.put(ip, false, "www.google.com", 14);
    char out[128]{};
    CHECK(rdns.lookup(ip, false, out));
    CHECK(std::strcmp(out, "www.google.com") == 0);
    return 0;
}

int main() {
    if (testDomainTrie() != 0) return 1;
    if (testDnsParser() != 0) return 1;
    if (testSniParser() != 0) return 1;
    if (testPacketHeaders() != 0) return 1;
    if (testRingAndReverseDns() != 0) return 1;
    std::printf("ALL NATIVE C++20 TESTS PASSED (%d checks)\n", gPassed);
    return 0;
}

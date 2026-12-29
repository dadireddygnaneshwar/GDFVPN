#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>

#include "anomaly_engine.hpp"
#include "breakage_detector.hpp"
#include "common_types.hpp"
#include "offline_brain.hpp"
#include "tun_engine.hpp"

// Override global operator new to assert ZERO heap allocations on the native hot path!
static std::atomic<bool> gTrackAllocs{false};
static std::atomic<uint64_t> gAllocCount{0};

void* operator new(std::size_t sz) {
    if (gTrackAllocs.load(std::memory_order_relaxed)) {
        gAllocCount.fetch_add(1, std::memory_order_relaxed);
    }
    void* p = std::malloc(sz ? sz : 1);
    if (!p) throw std::bad_alloc();
    return p;
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }

using namespace netpulse;

static int gPassed = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL at line %d: %s\n", __LINE__, #cond); \
        return 1; \
    } \
    ++gPassed; \
} while (0)

static bool parseV4(const char* s, uint8_t out[16]) {
    std::memset(out, 0, 16);
    return inet_pton(AF_INET, s, out) == 1;
}
static bool parseV6(const char* s, uint8_t out[16]) {
    std::memset(out, 0, 16);
    return inet_pton(AF_INET6, s, out) == 1;
}

int main(int argc, char** argv) {
    const char* assetsDir = (argc >= 2) ? argv[1] : "app/src/main/assets";
    const std::string rulesPath = std::string(assetsDir) + "/rules_tiered.bin";
    const std::string entPath = std::string(assetsDir) + "/entity_graph.bin";
    const std::string asnPath = std::string(assetsDir) + "/asn_ip.bin";

    // 1. Benchmark mmap load time (< 5 ms target!)
    const auto mapStart = std::chrono::steady_clock::now();
    EngineContext ctx;
    CHECK(ctx.mapBrainPaths(rulesPath.c_str(), entPath.c_str(), asnPath.c_str()));
    const auto mapEnd = std::chrono::steady_clock::now();
    const double mapMs = static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(mapEnd - mapStart).count()) / 1000.0;
    std::printf(
        "mmap load: %.3f ms (rules=%zu B / %u doms, entities=%zu B / %u ents, asn=%zu B / %u v4 + %u v6)\n",
        mapMs,
        ctx.tieredRules().mappedBytes(), ctx.tieredRules().totalDomains(),
        ctx.entityGraph().mappedBytes(), ctx.entityGraph().entityCount(),
        ctx.asnMap().mappedBytes(), ctx.asnMap().v4Count(), ctx.asnMap().v6Count()
    );
    CHECK(mapMs < 5.0);

    // Stage app metadata for realistic UID attribution tests
    ctx.resetStagingRules();
    const auto igPkg = ctx.entityGraph().lookupPackage("com.instagram.android");
    CHECK(igPkg.entityId == 1); // Meta
    const auto ytPkg = ctx.entityGraph().lookupPackage("com.google.android.youtube");
    CHECK(ytPkg.entityId == 2); // Google
    const auto hdfcPkg = ctx.entityGraph().lookupPackage("com.snapwork.hdfc");
    CHECK(hdfcPkg.isCritical());
    const auto gdrivePkg = ctx.entityGraph().lookupPackage("com.google.android.apps.docs");
    CHECK(gdrivePkg.isCloudBackup());

    ctx.addStagingAppMeta(10101, igPkg.entityId, igPkg.flags, "com.instagram.android");
    ctx.addStagingAppMeta(10102, 0, 0, "com.random.game");
    ctx.addStagingAppMeta(10103, ytPkg.entityId, ytPkg.flags, "com.google.android.youtube");
    ctx.addStagingAppMeta(10104, 0, 0, "com.strict.browser");
    ctx.addStagingAppMeta(10105, 0, 0, "in.mycustombrand.android"); // unlisted heuristic app
    ctx.addStagingAppMeta(10106, 0, 0, "com.jailed.app");
    ctx.addStagingAppMeta(10107, gdrivePkg.entityId, gdrivePkg.flags, "com.google.android.apps.docs");

    const int32_t uids[] = {10104, 10106};
    const uint8_t flags[] = {RULE_STRICT_PROFILE, RULE_OFFLINE_JAIL};
    ctx.setStagingAppRules(uids, flags, 2);

    // Add a global user block accidentally targeting FCM to prove Tier 0 beats global blocklists!
    ctx.addStagingDomain("fcm.googleapis.com", CAT_USER_BLOCK);
    // Add scoped self-heal rule for com.random.game -> graph.facebook.com
    // (tested separately below on UID 10108)
    ctx.addStagingAppMeta(10108, 0, 0, "com.healed.app");
    ctx.addStagingAppDomain(10108, "graph.facebook.com", true, true);
    ctx.commitStagingRules();

    // Start briefly? No — test directly via start? Actually workerLoop applies pendingSnapshot_,
    // so run a tiny direct RuleSnapshot test + direct mmap tests + check EngineContext via a pipe!
    // Wait: let's add a lightweight socketpair/pipe to run applyPendingUpdatesOnWorker or test via mmap directly.
    int dummyPipe[2];
    CHECK(::pipe(dummyPipe) == 0);
    PlatformCallbacks cb{};
    CHECK(ctx.start(dummyPipe[0], MODE_FULL_FIREWALL, 10999, cb));
    // Give worker thread a moment to consume wakeFd and swap pendingSnapshot_
    std::this_thread::sleep_for(std::chrono::milliseconds(40));

    // 2. Anti-Breakage Tier 0 Override tests
    {
        gAllocCount.store(0);
        gTrackAllocs.store(true);

        const char* t0Hosts[] = {
            "mtalk.google.com",
            "alt5-mtalk.google.com",
            "fcm.googleapis.com",
            "connectivitycheck.gstatic.com",
            "ocsp.digicert.com",
            "upi.npci.org.in",
            "api.razorpay.com",
            "challenges.cloudflare.com",
            "accounts.google.com"
        };
        for (const char* h : t0Hosts) {
            const DomainDecision d = ctx.evaluateDomainDecision(10102, h, false);
            CHECK(!d.isBlocked);
            CHECK(d.tier == 0);
            CHECK(d.reasonCode == REASON_TIER0_CRITICAL_ALLOW);
        }

        // 3. First-Party vs Third-Party Entity Ownership
        const DomainDecision igGraph = ctx.evaluateDomainDecision(10101, "graph.facebook.com", false);
        CHECK(!igGraph.isBlocked);
        CHECK(igGraph.isFirstParty);
        CHECK(igGraph.reasonCode == REASON_FIRST_PARTY_SAFE);

        const DomainDecision gameGraph = ctx.evaluateDomainDecision(10102, "graph.facebook.com", false);
        CHECK(gameGraph.isBlocked);
        CHECK(!gameGraph.isFirstParty);
        CHECK(gameGraph.tier == 2);
        CHECK(gameGraph.reasonCode == REASON_TIER2_THIRD_PARTY);

        // First-Party still blocks Tier 1 pure ad leaf (ads.youtube.com, pagead2.googlesyndication.com, app-measurement.com)!
        const DomainDecision ytAd = ctx.evaluateDomainDecision(10103, "ads.youtube.com", false);
        CHECK(ytAd.isBlocked);
        CHECK(ytAd.tier == 1);
        CHECK(ytAd.reasonCode == REASON_TIER1_PURE_AD);

        const DomainDecision ytPageAd = ctx.evaluateDomainDecision(10103, "pagead2.googlesyndication.com", false);
        CHECK(ytPageAd.isBlocked);
        CHECK(ytPageAd.tier == 1);

        // Heuristic First-Party check on unlisted app
        CHECK(EntityGraphMap::isFirstPartyHeuristic("in.swiggy.android", "swiggy.in"));
        CHECK(EntityGraphMap::isFirstPartyHeuristic("com.spotify.music", "spotify.com"));
        CHECK(!EntityGraphMap::isFirstPartyHeuristic("com.random.game", "facebook.com"));

        // Scoped self-heal allow overrides Tier 2 block ONLY for healed UID
        const DomainDecision healed = ctx.evaluateDomainDecision(10108, "graph.facebook.com", false);
        CHECK(!healed.isBlocked);
        CHECK(healed.isSelfHealed);
        CHECK(healed.reasonCode == REASON_SELF_HEALED);

        // Tier 3 aggressive: OFF in Smart Balanced (10102), ON in Strict Privacy (10104)
        const DomainDecision t3Bal = ctx.evaluateDomainDecision(10102, "app.link", false);
        CHECK(!t3Bal.isBlocked);
        const DomainDecision t3Strict = ctx.evaluateDomainDecision(10104, "app.link", false);
        CHECK(t3Strict.isBlocked);
        CHECK(t3Strict.reasonCode == REASON_TIER3_STRICT);

        // 4. CDN-Safe CNAME filtering
        const DomainDecision cdnHop = ctx.evaluateDomainDecision(10102, "d123.cloudfront.net", true);
        CHECK(!cdnHop.isBlocked);
        CHECK(cdnHop.isCdnSkip);

        const DomainDecision cnameTrack = ctx.evaluateDomainDecision(10102, "tracker.omtrdc.net", true);
        CHECK(cnameTrack.isBlocked);
        CHECK(cnameTrack.reasonCode == REASON_CNAME_CLOAK);

        // 5. Protected System UIDs & Activity-Aware Sleep Shield
        uint8_t reason = 0;
        ctx.setScreenState(true, true);
        CHECK(ctx.evaluateAppPolicy(0, false, false, &reason) == ACTION_ALLOWED);
        CHECK(ctx.evaluateAppPolicy(1000, false, false, &reason) == ACTION_ALLOWED);
        CHECK(ctx.evaluateAppPolicy(1001, false, false, &reason) == ACTION_ALLOWED);
        CHECK(ctx.evaluateAppPolicy(1051, false, false, &reason) == ACTION_ALLOWED);
        CHECK(ctx.evaluateAppPolicy(1073, false, false, &reason) == ACTION_ALLOWED);

        // Normal app blocked by sleep shield, unless Tier-0 push OR Drain transfer OR Media/Call active
        CHECK(ctx.evaluateAppPolicy(10102, false, false, &reason) == ACTION_BLOCKED_SLEEP_SHIELD);
        CHECK(ctx.evaluateAppPolicy(10102, true, false, &reason) == ACTION_ALLOWED);
        CHECK(reason == REASON_TIER0_CRITICAL_ALLOW);
        CHECK(ctx.evaluateAppPolicy(10102, false, true, &reason) == ACTION_ALLOWED);
        CHECK(reason == REASON_DRAIN_SURVIVED);

        // Offline Jail blocks even Tier-0 push and drain transfers!
        CHECK(ctx.evaluateAppPolicy(10106, true, true, &reason) != ACTION_ALLOWED);

        ctx.setActivityState(true, 10102, false, -1);
        CHECK(ctx.evaluateAppPolicy(10102, false, false, &reason) == ACTION_ALLOWED);
        CHECK(reason == REASON_SLEEP_MEDIA_SAFE);
        ctx.setActivityState(false, -1, true, 10102);
        CHECK(ctx.evaluateAppPolicy(10102, false, false, &reason) == ACTION_ALLOWED);
        CHECK(reason == REASON_SLEEP_CALL_SAFE);
        ctx.setActivityState(false, -1, false, -1);
        ctx.setScreenState(false, false);

        // 6. ASN IPv4 + IPv6 + IPv4-mapped IPv6 lookup
        uint8_t ip[16]{};
        CHECK(parseV4("142.250.193.14", ip));
        AsnInfo gAsn = ctx.asnMap().lookup(ip, false);
        CHECK(gAsn.asn == 15169);

        // Most-specific CIDR wins: 35.186.224.25 -> Spotify AB (AS8403) inside GCP /13!
        CHECK(parseV4("35.186.224.25", ip));
        AsnInfo spAsn = ctx.asnMap().lookup(ip, false);
        CHECK(spAsn.asn == 8403);

        // IPv6 Jio 5G
        CHECK(parseV6("2409:4000::1234", ip));
        AsnInfo jioAsn = ctx.asnMap().lookup(ip, true);
        CHECK(jioAsn.asn == 55836);

        // IPv4-mapped IPv6 Cloudflare DNS
        CHECK(parseV6("::ffff:1.1.1.1", ip));
        AsnInfo cfAsn = ctx.asnMap().lookup(ip, true);
        CHECK(cfAsn.asn == 13335);

        // 7. Anomaly Engine: DGA scorer, Metronomic Beacon, High Upload Exfiltration
        const uint8_t dgaBad = AnomalyEngine::scoreDga("k9x4m2p8q1z.top");
        const uint8_t dgaGood = AnomalyEngine::scoreDga("api.github.com");
        std::printf("DGA scores: k9x4m2p8q1z.top=%u, api.github.com=%u\n", dgaBad, dgaGood);
        CHECK(dgaBad >= 72);
        CHECK(dgaGood < 30);

        AnomalyEngine anom;
        uint16_t periodSec = 0;
        const uint64_t pingTimes[] = {10000, 70500, 130000, 191000, 250500, 310200}; // 60s +/- 1s
        bool beaconFired = false;
        for (uint64_t t : pingTimes) {
            if (anom.recordScreenOffPing(10102, "stealth.example.net", t, periodSec)) {
                beaconFired = true;
            }
        }
        CHECK(beaconFired);
        CHECK(periodSec >= 58 && periodSec <= 62);
        std::printf("Beacon detected: period=%us\n", periodSec);

        uint32_t txKb = 0;
        CHECK(!anom.recordScreenOffTraffic(10107, 900 * 1024, 1024, true, txKb)); // cloud backup exempt
        CHECK(anom.recordScreenOffTraffic(10102, 600 * 1024, 10 * 1024, false, txKb));
        CHECK(txKb == 600);

        // 8. Breakage Detector: 5 rapid retries in 2s -> ALERT_RETRY_STORM, debounced!
        BreakageDetector bd;
        bd.setForegroundUid(10102, 1000);
        BreakageAlert alert{};
        bool fired = false;
        for (int i = 0; i < 5; ++i) {
            if (bd.onBlockedDomain(10102, "api.stuckapp.com", REASON_TIER2_THIRD_PARTY, 1000 + i * 400, 99999, alert)) {
                fired = true;
                break;
            }
        }
        CHECK(fired);
        CHECK(alert.kind == ALERT_RETRY_STORM);
        CHECK(std::strcmp(alert.domain, "api.stuckapp.com") == 0);
        // Debounce check (15 min per app)
        CHECK(!bd.onBlockedDomain(10102, "api.stuckapp.com", REASON_TIER2_THIRD_PARTY, 5000, 99999, alert));

        // Zero-payload stall signature check on a different UID
        bd.setForegroundUid(10103, 10000);
        CHECK(!bd.onBlockedDomain(10103, "cfg.app.com", REASON_TIER2_THIRD_PARTY, 10000, 99999, alert));
        bd.onAllowedBytes(10103, 512); // < 4 KB
        CHECK(bd.checkStall(16000, 105999, alert));
        CHECK(alert.kind == ALERT_ZERO_PAYLOAD_STALL);
        CHECK(std::strcmp(alert.domain, "cfg.app.com") == 0);

        // Confirm ZERO heap allocations occurred across the entire hot-path suite!
        gTrackAllocs.store(false);
        const uint64_t hotAllocs = gAllocCount.load();
        std::printf("Hot-path heap allocations across all checks: %llu\n", static_cast<unsigned long long>(hotAllocs));
        CHECK(hotAllocs == 0);
    }

    // 9. Latency Benchmark: 100k mixed lookups (Tiered Trie + Entity Graph + ASN) < 50 us/lookup!
    {
        uint8_t ip1[16]{};
        parseV4("142.250.193.14", ip1);
        volatile uint64_t sink = 0;
        constexpr int kIters = 100000;
        const auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < kIters; ++i) {
            const char* dom = (i & 1) ? "sub.graph.facebook.com" : "api.legit-site.org";
            const DomainDecision d = ctx.evaluateDomainDecision(10102, dom, false);
            const AsnInfo a = ctx.asnMap().lookup(ip1, false);
            sink += d.reasonCode + a.asn;
        }
        const auto t1 = std::chrono::steady_clock::now();
        const double avgUs = static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count()) / kIters;
        std::printf("Combined v2 hot-path (Tiered Trie + Entity + DGA + ASN): %.3f us/lookup (sink=%llu)\n",
                    avgUs, static_cast<unsigned long long>(sink));
        CHECK(avgUs < 50.0);
    }

    ctx.stop();
    ::close(dummyPipe[0]);
    ::close(dummyPipe[1]);

    std::printf("ALL %d V2 NATIVE CHECKS PASSED!\n", gPassed);
    return 0;
}

# NetPulse Guard (GDFVPN)

**Made by Dadireddy Gnaneshwar Reddy (GD)**

NetPulse Guard is a context-aware, self-healing, no-root local Android firewall, ad/tracker domain blocker, and **Silent-Traffic Radar** powered by Android's local `VpnService`, a zero-allocation C++20 NDK packet engine, zero-copy POSIX `mmap` offline intelligence databases, and a Jetpack Compose (Material 3) OLED UI.

- **Zero remote VPN servers** — all inspection and filtering happen locally on-device
- **Zero accounts, zero analytics, zero background network calls**
- **Large Offline Brain, Tiny Runtime Footprint** — pointer-free binary `.bin` assets (`rules_tiered.bin`, `entity_graph.bin`, `asn_ip.bin`) mapped read-only via POSIX `mmap` directly from the APK with zero Java heap copy (`0.080 ms` load, `0.420 µs` combined hot-path lookup, `0` hot-path heap allocations)
- **Android 10–16 ready** (`minSdk = 29`, `targetSdk = 35`, `foregroundServiceType="specialUse"`, 16 KB ELF page-aligned native libs)
- **Release APK** — `5.38 MB` (`5.13 MiB`), R8 full mode + resource shrinking, `arm64-v8a` + `armeabi-v7a`

---

## Download

Download the latest signed APK directly from this repository:
- [`releases/NetPulseGuard-v2.0.0.apk`](https://github.com/dadireddygnaneshwar/GDFVPN/raw/main/releases/NetPulseGuard-v2.0.0.apk) (`arm64-v8a` + `armeabi-v7a`, Android 10+, `5,379,362 bytes`)
- Previous releases: [v1.1.0](https://github.com/dadireddygnaneshwar/GDFVPN/releases/tag/v1.1.0) · [v1.0.0](https://github.com/dadireddygnaneshwar/GDFVPN/releases/tag/v1.0.0)
- Browse [GitHub Releases](https://github.com/dadireddygnaneshwar/GDFVPN/releases/tag/v2.0.0).

> **Note:** Release APKs are signed with a local debug key for immediate sideloading via `adb install -r` or direct Android install. Replace `signingConfig` in [`app/build.gradle.kts`](app/build.gradle.kts) with your private keystore for production distribution.

```bash
adb install -r NetPulseGuard-v2.0.0.apk
```

---

## What's New in v2.0.0

### 1. Anti-Breakage Intelligence (`mmap` Offline Brain)
- **Zero-Copy Binary Assets (`noCompress += listOf("bin")`):** Generated deterministically via `./gradlew :app:generateOfflineBrain` ([`tools/BrainGenerator.java`](tools/BrainGenerator.java) over [`tools/brain_data/`](tools/brain_data/) + `default_blocklist.gz`):
  - **`assets/rules_tiered.bin`** (`1.78 MiB`, 52,442 domains, 71,057 radix-trie nodes)
  - **`assets/entity_graph.bin`** (`23.0 KiB`, 100 entities, 180 PSL entries, 350 domains, 169 exact + 56 prefix packages)
  - **`assets/asn_ip.bin`** (`10.7 KiB`, 81 organizations, 396 disjoint IPv4 ranges, 57 disjoint IPv6 ranges)
- **4-Tier Priority Model** (highest priority wins):
  - **`TIER_0_CRITICAL_ALLOW` (303 entries, 59 push):** Overrides all blocklists for FCM/push (`mtalk.google.com`, `fcm.googleapis.com`), captive portals, NTP, Play Integrity, VoWiFi/IMS/ePDG, OAuth/SSO, CAPTCHA/Turnstile, global & Indian UPI/payment rails (NPCI, Razorpay, PayU, Cashfree, BillDesk, PhonePe/Paytm/GPay rails, Stripe, 3DS ACS), and OCSP/CRL certificate validation.
  - **`TIER_1_PURE_AD_MALWARE` (49,786 entries):** Pure ad-serving, malware/crypto, and verified zero-breakage telemetry leaves (`ads.youtube.com`, `pagead2.googlesyndication.com`, `app-measurement.com`). Blocked even for first-party apps.
  - **`TIER_2_THIRD_PARTY_TRACKERS` (2,207 entries):** Analytics, attribution, OEM, and social trackers. Allowed for **First-Party** owner apps and blocked for **Third-Party** callers.
  - **`TIER_3_AGGRESSIVE_OPTIONAL` (79 entries):** Deep-link trackers (`app.link`, `adj.st`, `onelink.me`) and referral wrappers (`t.co`, `lnkd.in`). OFF by default; active only in per-app **Strict Privacy** profile.
- **First-Party vs. Third-Party Entity Ownership:** Uses `eTLD+1` (Public Suffix List) + curated entity graph + dynamic reversed-package heuristic matching (`in.swiggy.android` ↔ `swiggy.in`), so `com.instagram.android -> graph.facebook.com` stays allowed while `com.random.game -> graph.facebook.com` is blocked.
- **CDN-Safe & Tier-0-Safe CNAME Cloaking Filter:** Skips 67 shared cloud CDN suffixes (`cloudfront.net`, `akamaized.net`, `fastly.net`, `cloudflare.net`, etc.) and never triggers CNAME blocking on `TIER_0_CRITICAL_ALLOW` domains.
- **Protected System UIDs & Critical App Auto-Protection:** Never blackouts UIDs `0`, `1000`, `1001`, `1051`, or `1073`. Auto-classifies Banking, UPI, Wallet, Authenticator/2FA, Gov/ID, and Emergency/Dialer apps into the **Transparent Pass-Through** profile on first scan and `PACKAGE_ADDED`.

### 2. Real-Time Breakage Detector & Self-Healing Copilot
- **Zero-Alloc C++20 Stall Detector (`breakage_detector.cpp`):**
  - **Retry Storm:** Foreground app hits the same blocked domain `>= 4` times within `4 s`.
  - **Zero-Payload Stall:** Foreground app gets blocked and completes `< 4 KB` of allowed traffic within the next `5 s`.
- **Actionable Silent Repair Notification (`RepairActionReceiver.kt`):** Debounced max once per app per 15 min, with 1-tap **`Allow 10m (Test Fix)`** and **`Fix Permanently`** scoped `(uid, domain)` buttons—works directly from the notification shade.
- **Repair Current App Sheet & False-Positive Promotion:** Inspect the last 5 blocked domains for the active foreground app (sorted by breakage likelihood) with 1-tap unblock or 15-min temporary exemption. If the same Tier 2/3 domain is unblocked across `3+` unrelated apps, Radar prompts to promote it to the Global Allowlist.

### 3. Activity-Aware Sleep Shield & 4-Tier Smart Profiles
- **Context-Aware Guards (`ActivityStateMonitor.kt` & `tcp_proxy.cpp`):** Suspends Screen-Off Blackout during active audio/media playback, active voice/VoIP calls (`MODE_IN_CALL` / `MODE_IN_COMMUNICATION`), `USER_INITIATED_TRANSFER` TCP flows (`> 128 KB` opened while screen ON), and `TIER_0` push sockets (unless **Offline Jail** is selected).
- **Per-App Smart Profiles:** `Transparent (Banking)`, `Smart Balanced` (default), `Strict Privacy` (Tier 1+2+3 + per-app QUIC downgrade + Strict DNS Guard + DGA auto-block + screen-off lock), and `Offline Jail` (complete Wi-Fi + Mobile blackout).

### 4. On-Device Zero-Alloc Threat & Anomaly Engine (`anomaly_engine.cpp`)
- **Offline IP-to-ASN / Org Lookup (`asn_ip.bin`):** Binary search over disjoint IPv4/IPv6 CIDR intervals in `< 2 µs` labels raw IPs (e.g., `Google LLC (AS15169)`, `Reliance Jio 5G (AS55836)`).
- **DGA & Entropy Scorer:** Flags algorithmic unknown domains (`k9x4m2p8q1z.top` → `89/100`, `api.github.com` → `0/100`) and optionally auto-blocks them in Strict Privacy mode.
- **Metronomic Beacon Detector:** Fixed 8-timestamp ring per `(uid, host)` flags low-jitter (`CV < 0.12`, `>= 5` screen-off pings) non-push endpoints as `STEALTH_BEACON` with exact period and boosts Ghost Ranking score.
- **Silent Background Exfiltration Alert:** Flags non-cloud/backup apps uploading `> 512 KB` while locked with `tx / (rx + 1) > 4.0`, offering a 1-tap **`Block Background Now`** action.

### 5. Core TUN Engine & OLED UI
- True dual-stack IPv4 + IPv6 (`0.0.0.0/0` & `::/0`) forwarding with `setUnderlyingNetworks()`, O(1) 5-tuple hash tables (512 TCP / 256 UDP), fast-fail TCP `RST+ACK` / ICMP Admin Prohibited / `TTL=60s` DNS responses, optional **Smart AAAA Suppression**, **QUIC Downgrade**, **Strict DNS Guard**, **Eco DNS**, **Lite Blackhole**, and **24h Observe & Harden**.
- **Radar Tab:** Health & Breakage banner, Repair App sheet, active alert & false-positive promotion cards, exact decision reason pills, ASN org sub-labels, and `BEACON` chips.
- **Apps Tab:** `Critical` filter chip, `BANK/UPI` / `PASS` / `STRICT` / `JAIL` badges, entity owner label, and 1-tap Smart Profile selector.
- **Shields Tab:** 4-tier `mmap` offline brain counts, 5 category shields, custom rules, and offline hosts import.
- **Engine Tab:** Operating modes, diagnostics, v2 counters (`1st-P`, `T0`, `DGA`, `Beacons`), and **Test & Diagnose App** (60-second Watch & Fix session).

---

## Verified Benchmarks & Tests (v2.0.0)

| Check | Result |
|---|---|
| `mmap` binary database load (`rules_tiered.bin` + `entity_graph.bin` + `asn_ip.bin`) | **`0.080 ms`** (target `< 5 ms`) |
| Combined hot-path lookup (Tiered Trie + Entity Graph + DGA + ASN) | **`0.420 µs/lookup`** (target `< 50 µs`) |
| Hot-path heap allocations (`operator new` counter) | **`0`** |
| Host C++20 v1 suite (`native_tests.cpp`) | **61 checks passed** (`55k` trie: `1.48 MB`, `0.047 µs/lookup`) |
| Host C++20 v2 suite (`v2_tests.cpp`, `-O3 -Wall -Wextra -Werror`) | **100 checks passed** |
| JVM unit tests (`NetPulseUnitTest.kt`) | **8/8 passed** (`0` failures, `0` errors) |
| Estimated active runtime RSS | **~22–30 MB** (target `< 35 MB`, clean `mmap` + fixed native pools; physical-device RSS not measured) |

---

## Permissions

`android.permission.INTERNET` is declared **solely** so the local TUN engine can forward allowed apps' protected sockets and upstream DNS queries. The app itself makes zero background network requests, zero telemetry pings, and zero automatic downloads.

Other permissions: `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`, `RECEIVE_BOOT_COMPLETED`, `QUERY_ALL_PACKAGES`, and strictly optional `PACKAGE_USAGE_STATS` (graceful fallback if not granted).

---

## Building Locally

Requirements: JDK 17+, Android SDK (`compileSdk 35`, `build-tools 35.0.0`), NDK `27.2.12479018`, CMake `3.22.1`.

```bash
# Regenerate uncompressed mmap binary assets deterministically
./gradlew :app:generateOfflineBrain --no-daemon

# Run native C++20 v1 & v2 test suites and benchmarks
g++ -std=c++20 -O3 -Wall -Wextra -Werror -Iapp/src/main/cpp \
  app/src/main/cpp/domain_trie.cpp app/src/main/cpp/dns_parser.cpp app/src/main/cpp/sni_parser.cpp \
  app/src/test/cpp/native_tests.cpp -o /tmp/np_v1_tests && /tmp/np_v1_tests

g++ -std=c++20 -O3 -Wall -Wextra -Werror -Iapp/src/main/cpp \
  app/src/main/cpp/domain_trie.cpp app/src/main/cpp/offline_brain.cpp \
  app/src/main/cpp/anomaly_engine.cpp app/src/main/cpp/breakage_detector.cpp \
  app/src/main/cpp/dns_parser.cpp app/src/main/cpp/sni_parser.cpp \
  app/src/main/cpp/udp_proxy.cpp app/src/main/cpp/tcp_proxy.cpp app/src/main/cpp/tun_engine.cpp \
  app/src/test/cpp/v2_tests.cpp -lz -pthread -o /tmp/np_v2_tests && /tmp/np_v2_tests app/src/main/assets

# Run JVM unit tests & build R8-shrunk Release APK (RAM-safe caps in gradle.properties)
CMAKE_BUILD_PARALLEL_LEVEL=2 ./gradlew testDebugUnitTest assembleRelease --no-daemon
```

---

## License

Licensed under the [GNU General Public License v3.0](LICENSE).

Made by **Dadireddy Gnaneshwar Reddy (GD)**.
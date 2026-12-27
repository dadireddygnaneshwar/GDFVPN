# NetPulse Guard (GDFVPN)

**Made by Dadireddy Gnaneshwar Reddy (GD)**

NetPulse Guard is a lightweight, no-root local Android firewall, ad/tracker domain blocker, and **Silent-Traffic Radar** built on Android's local `VpnService` with a C++20 NDK packet engine and Jetpack Compose (Material 3) OLED UI.

- **Zero remote VPN servers** — all filtering happens locally on-device
- **Zero accounts, zero analytics, zero background network calls**
- **Android 10–16 ready** (`minSdk = 29`, `targetSdk = 35`, `foregroundServiceType="specialUse"`)
- **Tiny release APK** — ~3.3 MB (R8 full mode + resource shrinking, `arm64-v8a` + `armeabi-v7a`)

---

## Download

Download the latest signed APK directly from this repository:
- [`releases/NetPulseGuard-v1.1.0.apk`](https://github.com/dadireddygnaneshwar/GDFVPN/raw/main/releases/NetPulseGuard-v1.1.0.apk) (`arm64-v8a` + `armeabi-v7a`, Android 10+)
- Or browse [GitHub Releases](https://github.com/dadireddygnaneshwar/GDFVPN/releases/tag/v1.1.0).

> **Note:** Release APKs are signed with a local debug key for immediate sideloading via `adb install -r` or direct Android install. Replace `signingConfig` in [`app/build.gradle.kts`](app/build.gradle.kts) with your private keystore for production distribution.

```bash
adb install -r NetPulseGuard-v1.1.0.apk
```

---

## Key Features (v1.1.0)

### Adaptive Local TUN Engine (C++20 NDK)
- **Full Engine (Default):** True dual-stack IPv4 + IPv6 (`0.0.0.0/0` & `::/0`) forwarding with `setUnderlyingNetworks()` for seamless Wi-Fi ↔ 5G handoffs.
  - Non-blocking `epoll` packet loop with wake-up `eventfd`, **O(1) open-addressed 5-tuple flow hash tables**, per-flow `policyEpoch` caching, and bounded pools (512 TCP / 256 UDP; `30s` UDP / `120s` TCP idle timeouts).
  - Self-loop protection via `addDisallowedApplication(packageName)` and JNI `VpnService.protect(fd)` on every upstream socket.
  - Immediate UID attribution via `ConnectivityManager.getConnectionOwnerUid()` with IPv4-mapped IPv6 (`::ffff:x.x.x.x`) normalization, non-poisoning cache (never pins `-1`), and 15s `(localPort, proto)` burst fallback.
  - Fast-fail rejects on every blocked path: synthetic TCP `RST+ACK`, ICMPv4/v6 **Admin Prohibited** (`3/13`, `1/1`) for policy blocks, **Port Unreachable** (`3/3`, `1/4`) for QUIC downgrade, and `TTL=60s` DNS responses with RFC 2308 negative SOA caching.
  - Optional **IPv4-Only / Smart AAAA Suppression** (`NOERROR`/`NODATA` + 60s SOA on `AAAA` DNS queries instead of dropping IPv6 post-connect).
  - Optional **QUIC Downgrade (`UDP:443`)** and **Strict DNS Guard** (`TCP/UDP:853` DoT/DoQ + public DoH bootstrap IPs).
  - Passive zero-MITM TLS `ClientHello` SNI inspection on `TCP:443` and valid **CNAME Cloaking Defense** across 8-deep CNAME chains.
- **Eco DNS-Only Mode:** Routes only virtual DNS (`10.111.222.2/32`) through TUN for ultra-low battery usage and full line speed.
- **Lite Blackhole Mode:** Uses `addAllowedApplication()` for *only* blocked apps under the active transport (`Wi-Fi` vs `Mobile Data`) so allowed apps bypass VPN completely.

### Offline Domain Filtering (5 Shields)
- **Reverse-Domain Compressed Radix Trie (`domain_trie.cpp`):** Exact and wildcard subdomain matching with strict label-boundary safety. Benchmarked at **1.48 MB RAM** and **0.056 µs/lookup** across **55,000 domains**.
- **Bundled Starter Blocklist (`app/src/main/assets/default_blocklist.gz`):** **52,011** deduplicated offline domains across 5 toggleable shields:
  - **Ads & Popups** (41,739)
  - **Analytics & Telemetry** (2,014)
  - **OEM & OS Telemetry** (167)
  - **Social Trackers** (91)
  - **Malware & Crypto** (8,000)
- **TTL-Aware Reverse-DNS Cache:** Maps `A`/`AAAA` answers `IP -> (domain, expiresAtMs)` using DNS record TTLs so TCP/UDP/QUIC flows display accurate hostnames.
- **Local Hosts / Adblock Import:** Offline `.txt` import via Storage Access Framework, plus Global Allow/Block lists and per-app domain overrides.

### Smart Radar & Controls
- **Lock-free SPSC Ring Buffer (2048 slots):** Batches every `750 ms` while active/screen-on and throttles to `5 s` while locked/backgrounded (UI chart/list redraws paused when backgrounded or screen off).
- **Behavioral Ghost Ping Detector:** Combines screen-off state, optional `UsageStatsManager` (`>15 min` foreground idle), burst attempts, tracker category, and OS-push discounting (`mtalk.google.com`, `fcm.googleapis.com`).
- **Actionable Live Feed & 10-Min Break-Glass Timer:** Tap any event to allow an app or domain temporarily for 10 minutes (auto-reverts), block/allow globally or per app, or cut background data.
- **Smart 24h Observe & Harden Mode (Per-App):** Passively logs domains, separates core endpoints from third-party trackers, and offers a one-tap **Apply Hardened Profile** action.
- **Global Sleep Shield**, **Private DNS Conflict Detector**, **Quick Settings Tile**, **Boot Receiver**, and local CSV/JSON export.

---

## Permissions

`android.permission.INTERNET` is declared **solely** so the local TUN engine can forward allowed apps' protected sockets and upstream DNS queries. The app itself makes zero background network requests, zero telemetry pings, and zero automatic downloads.

Other permissions: `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`, `RECEIVE_BOOT_COMPLETED`, `QUERY_ALL_PACKAGES`, and strictly optional `PACKAGE_USAGE_STATS` (graceful fallback if not granted).

---

## Building Locally

Requirements: JDK 17+, Android SDK (`compileSdk 35`, `build-tools 35.0.0`), NDK `27.2.12479018`, CMake `3.22.1`.

```bash
# Run native C++20 unit tests & 55k-domain benchmark
g++ -std=c++20 -O3 -Wall -Wextra -Werror -fno-exceptions -fno-rtti \
  -Iapp/src/main/cpp \
  app/src/main/cpp/domain_trie.cpp \
  app/src/main/cpp/dns_parser.cpp \
  app/src/main/cpp/sni_parser.cpp \
  app/src/test/cpp/native_tests.cpp \
  -o /tmp/netpulse_native_tests && /tmp/netpulse_native_tests

# Run JVM unit tests & build Debug APK (RAM-safe settings in gradle.properties)
CMAKE_BUILD_PARALLEL_LEVEL=2 ./gradlew testDebugUnitTest assembleDebug --no-daemon

# Build R8-shrunk Release APK (arm64-v8a + armeabi-v7a)
CMAKE_BUILD_PARALLEL_LEVEL=2 ./gradlew assembleRelease --no-daemon
```

---

## License

Licensed under the [GNU General Public License v3.0](LICENSE).

Made by **Dadireddy Gnaneshwar Reddy (GD)**.
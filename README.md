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
- [`releases/NetPulseGuard-v1.0.0.apk`](https://github.com/dadireddygnaneshwar/GDFVPN/raw/main/releases/NetPulseGuard-v1.0.0.apk) (`3,308,001 bytes` / 3.15 MiB, `arm64-v8a` + `armeabi-v7a`)
- Or browse [GitHub Releases](https://github.com/dadireddygnaneshwar/GDFVPN/releases/tag/v1.0.0).

> **Note:** Release APKs in `v1.0.0` are signed with a local debug key for immediate sideloading via `adb install -r` or direct Android install. Replace `signingConfig` in [`app/build.gradle.kts`](app/build.gradle.kts) with your private keystore for production distribution.

```bash
adb install -r NetPulseGuard-v1.0.0.apk
```

---

## Key Features

### Dual-Mode Local TUN Engine (C++20 NDK)
- **Full Firewall Mode (Default):** Routes `0.0.0.0/0` and `::/0` into the local TUN interface (`10.111.222.1/32`, virtual DNS `10.111.222.2`, MTU `1500`).
  - Non-blocking `epoll` packet loop with wake-up `eventfd` for instant rule reloads and shutdown.
  - Self-loop protection via `addDisallowedApplication(packageName)` and JNI `VpnService.protect(fd)` on every upstream socket.
  - Per-flow UID attribution cached via `ConnectivityManager.getConnectionOwnerUid()` (zero per-packet JNI lookup overhead).
  - Hard per-app Wi-Fi / Mobile Data / Screen-Off blocking (drops UDP, injects synthetic TCP `RST`).
  - Passive zero-MITM TLS `ClientHello` SNI inspection on TCP 443.
  - Optional **Block QUIC (UDP 443)** (returns ICMP Port Unreachable for clean TCP 443 fallback) and **Block IPv6 Leaks**.
  - Spec-safe TCP proxy with `MSS=1360` clamping and bounded session pools (512 TCP / 256 UDP).
- **Eco DNS-Only Mode:** Routes only virtual DNS (`10.111.222.2/32`) through TUN for ultra-low battery usage and full line speed.

### Offline Domain Filtering & Privacy
- **Reverse-Domain Compressed Radix Trie (`domain_trie.cpp`):** Matches exact and wildcard subdomains with strict label-boundary safety (`doubleclick.net` matches `a.b.doubleclick.net`, never `notdoubleclick.net`). Benchmarked at **1.48 MB RAM for 55,000 domains**.
- **Bundled Offline Starter Blocklist (`app/src/main/assets/default_blocklist.gz`):** 52,000 deduplicated domains across 4 toggleable shields:
  - **Ads & Popups** (41,807)
  - **Analytics & App Trackers** (2,026)
  - **OEM & OS Telemetry** (167)
  - **Malware & Phishing Domains** (8,000)
- **DNS Interception & CNAME Cloaking Guard:** Synthesizes `0.0.0.0` / `::` (or `NXDOMAIN` / `REFUSED`) locally for `A`, `AAAA`, `HTTPS`/`SVCB` queries and caches resolved IPs in a fixed-size 1,024-entry reverse-DNS cache.
- **Local Hosts / Adblock Import:** Offline `.txt` import via Storage Access Framework, plus Global Allow/Block lists and per-app domain overrides.

### Silent-Traffic Radar & Live Monitors
- **Lock-free SPSC Ring Buffer** drained every 1.5s into local **SQLite (WAL mode)** with auto-pruning (`24h` / `7d` retention, hard 50,000-row cap).
- **Ghost Pings (Screen-Off Feed):** Highlights domains contacted while the screen is locked, ranked by attempt count and bytes.
- **Global Sleep Shield** with configurable grace delay (`0s` / `30s` / `60s` / `180s`) and per-app exemptions.
- **Private DNS Conflict Detector** with quick shortcut to system settings.
- **Quick Settings Tile (`NetPulseTileService`)** and optional **Auto-Start on Boot (`BootReceiver`)**.
- **Local Export:** Export radar logs (`.csv`) and firewall rules (`.json`) via Storage Access Framework.

---

## Permissions

`android.permission.INTERNET` is declared **solely** so the local TUN engine can forward allowed apps' protected sockets and upstream DNS queries. The app itself makes zero background network requests, zero telemetry pings, and zero automatic downloads.

Other permissions: `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`, `RECEIVE_BOOT_COMPLETED`, `QUERY_ALL_PACKAGES`.

---

## Building Locally

Requirements: JDK 17+, Android SDK (`compileSdk 35`, `build-tools 35.0.0`), NDK `27.2.12479018`, CMake `3.22.1`.

```bash
# Run native C++20 unit tests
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
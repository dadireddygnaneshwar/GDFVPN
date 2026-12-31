# NetPulse Guard — Project Rules

## Authorship & Attribution
- Always credit **Dadireddy Gnaneshwar Reddy (GD)** in the `About` section of `EngineSettingsScreen.kt`, `README.md`, release commits, tags, and GitHub Releases.

## Local-Only & RAM-Safe Execution
- Never use remote agents, Docker containers, parallel Git worktrees, or Android Emulators for builds/tests in this repository.
- Run builds and native compilation sequentially and preserve the memory caps in `gradle.properties` (`-Xmx2048m`, `org.gradle.parallel=false`, `org.gradle.workers.max=2`, `kotlin.daemon.jvmargs=-Xmx1024m`).
- Always pass `--no-daemon` to `./gradlew` and `CMAKE_BUILD_PARALLEL_LEVEL=2` for native builds.
- Keep `debug` ABI restricted to `arm64-v8a`; enable `arm64-v8a` and `armeabi-v7a` only for `release`.
- Never launch a build or generator in the same parallel tool batch as an edit to its input file.

## Privacy, Permissions & Dependency Bans
- `android.permission.INTERNET` exists **solely** for the local TUN engine to forward allowed apps' protected sockets and upstream DNS. Do not add background network calls, telemetry, or automatic downloads.
- Keep `android.permission.PACKAGE_USAGE_STATS` strictly optional with graceful fallback when Usage Access is not granted.
- **Banned dependencies:** Never add `material-icons-extended`, OkHttp/Retrofit/Ktor, Firebase, Lottie, or heavy charting libraries. Keep icons and Compose `Canvas` charts in-house.

## Android Compliance & Native Engine Invariants
- Preserve `android:foregroundServiceType="specialUse"` with `PROPERTY_SPECIAL_USE_FGS_SUBTYPE = "local_vpn_firewall"` on `NetPulseVpnService`, `android:exported="false"` on `RepairActionReceiver`, and self-loop prevention (`addDisallowedApplication(packageName)` + `VpnService.protect(fd)` before `connect()`).
- Keep 16 KB ELF page alignment (`-Wl,-z,max-page-size=16384` in `app/src/main/cpp/CMakeLists.txt`).
- Keep `androidResources { noCompress += listOf("bin") }` in `app/build.gradle.kts` so `rules_tiered.bin`, `entity_graph.bin`, and `asn_ip.bin` remain `Stored` (0% compression) for direct POSIX `mmap`.
- Preserve zero per-packet heap allocations on the native packet-forwarding hot path and keep R8 full shrinking enabled (`android.enableR8.fullMode=true`, `isMinifyEnabled = true`, `isShrinkResources = true` on release).

## Anti-Breakage & Binary Layout Sync
- `TIER_0_CRITICAL_ALLOW` (push, captive portal, NTP, OCSP/CRL, auth, payment rails) must always beat all blocklist tiers.
- Never apply blanket Wi-Fi/Mobile/Screen-Off blackouts to `isProtectedSystemUid()` UIDs (`0`, `1000`, `1001`, `1051`, `1073`).
- Preserve First-Party vs. Third-Party entity rules and the CDN-safe CNAME skip-list.
- Keep exact binary layout parity between C++ and Kotlin/Java:
  - `EventRecord` = `208` bytes (`static_assert` in `app/src/main/cpp/common_types.hpp`)
  - `BreakageAlert` = `160` bytes (`static_assert` in `app/src/main/cpp/breakage_detector.hpp`)
  - Offline brain magic headers in `tools/BrainGenerator.java` and `app/src/main/cpp/offline_brain.cpp`: `NPR2` (`rules_tiered.bin`), `NPE2` (`entity_graph.bin`), `NPA2` (`asn_ip.bin`).

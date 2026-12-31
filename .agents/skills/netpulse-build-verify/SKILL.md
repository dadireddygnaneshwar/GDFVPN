---
name: netpulse-build-verify
description: >-
  Builds, tests, benchmarks, and audits NetPulse Guard in this repository,
  including offline mmap brain generation (tools/BrainGenerator.java), host C++20
  -Werror unit tests, RAM-safe Gradle builds, and release APK verification. Use
  whenever modifying native C++ code, offline brain datasets, Gradle config, or
  preparing a NetPulse Guard build or release.
---

# NetPulse Guard Build & Verification Runbook

Execute steps sequentially. Do not run parallel Gradle daemons or launch a
command in the same parallel tool batch as edits to its inputs.

## 1. Regenerate Offline `mmap` Brain Assets (when `tools/` or `default_blocklist.gz` changed)

```bash
./gradlew :app:generateOfflineBrain --no-daemon
```

- Uses `tools/BrainGenerator.java` via Gradle `Exec` (do **not** move this logic
  into an inline `doLast {}` block with local Kotlin `data class`es — Kotlin IR
  lowering crashes in `app/build.gradle.kts`, and `Project.java` shadows `java.*`
  imports).
- Tier precedence invariant: `tier3_aggressive.txt` entries must clear
  `TIER1_BLOCK | TIER2_TRACKER`, and `tier1_pure_ads_leaves.txt` entries must
  clear `TIER2_TRACKER` so overlaps do not misclassify Tier 3 domains as Tier 1/2.
- Confirm outputs updated in `app/src/main/assets/`:
  `rules_tiered.bin` (`NPR2`), `entity_graph.bin` (`NPE2`), `asn_ip.bin` (`NPA2`).

## 2. Run Host C++20 Unit Tests (`-O3 -Wall -Wextra -Werror`)

Compile to `/tmp/` (avoid leaving host binaries in the repo):

```bash
# Core parser, trie, DNS, SNI, packet headers, ring buffer, UID cache
g++ -std=c++20 -O3 -Wall -Wextra -Werror -Iapp/src/main/cpp \
  app/src/test/cpp/native_tests.cpp \
  app/src/main/cpp/domain_trie.cpp \
  app/src/main/cpp/dns_parser.cpp \
  app/src/main/cpp/sni_parser.cpp \
  -o /tmp/native_tests && /tmp/native_tests

# v2 mmap brain, anti-breakage, breakage detector, anomaly engine, zero-alloc check
g++ -std=c++20 -O3 -Wall -Wextra -Werror -Iapp/src/main/cpp \
  app/src/test/cpp/v2_tests.cpp \
  app/src/main/cpp/offline_brain.cpp \
  app/src/main/cpp/anomaly_engine.cpp \
  app/src/main/cpp/breakage_detector.cpp \
  app/src/main/cpp/domain_trie.cpp \
  app/src/main/cpp/dns_parser.cpp \
  app/src/main/cpp/sni_parser.cpp \
  app/src/main/cpp/udp_proxy.cpp \
  app/src/main/cpp/tcp_proxy.cpp \
  app/src/main/cpp/tun_engine.cpp \
  -lz -pthread -o /tmp/v2_tests && /tmp/v2_tests
```

Clean up `/tmp/native_tests /tmp/v2_tests` if desired. Both binaries must exit `0`
with zero warnings.

## 3. Run RAM-Safe JVM Tests & Release Build

```bash
CMAKE_BUILD_PARALLEL_LEVEL=2 ./gradlew testDebugUnitTest assembleRelease --no-daemon
```

- Check JUnit XML under `app/build/test-results/testDebugUnitTest/` confirms
  `failures="0" errors="0"`.
- Keep the Google GCS Maven Central mirror
  (`https://maven-central.storage-download.googleapis.com/maven2/`) ahead of
  `mavenCentral()` in `settings.gradle.kts` to avoid HTTP 429 throttling.

## 4. Audit Release APK

Output APK: `app/build/outputs/apk/release/app-release.apk`. Verify:

1. **Uncompressed `.bin` assets (`Stored`, 0% compression):**
   ```bash
   unzip -lv app/build/outputs/apk/release/app-release.apk | grep '\.bin$'
   ```
2. **16 KB ELF page alignment (`LOAD` align `0x4000`) on `arm64-v8a`:**
   Locate `llvm-readelf` under `$ANDROID_SDK_ROOT/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf`, extract `lib/arm64-v8a/libnetpulse_native.so` to `/tmp/`, and verify `LOAD` segments show `0x4000`.
3. **Merged manifest:**
   Check `app/build/intermediates/merged_manifests/release/processReleaseManifest/AndroidManifest.xml` for `foregroundServiceType="specialUse"`, `local_vpn_firewall`, `RepairActionReceiver` (`exported="false"`), optional `PACKAGE_USAGE_STATS`, and no unexpected permissions or third-party SDKs.
4. **Handoff info:** Report exact APK byte size, `.bin` asset sizes, and `adb install -r <apk_path>`.

## Known Gotchas

- **AAPT2 `.gz` decompression:** AAPT2 can strip/decompress `default_blocklist.gz` into `assets/default_blocklist`; keep the fallback asset name and `0x1F 0x8B` gzip magic check in `BlocklistRepository.kt`.
- **Host glibc `-Werror` traps:** Capture `(void)rc` on `::write(...)` (`-Werror=unused-result`), cast matching enum/integer types in ternaries (`-Werror=extra`), avoid `std::memset` on non-trivial structs (`-Werror=class-memaccess`), and avoid unused static helpers under NDK `-Wunused-function`.
- **Java JNI struct strings:** Cast string literals assigned to `JavaVMAttachArgs::name` with `const_cast<char*>(...)`.

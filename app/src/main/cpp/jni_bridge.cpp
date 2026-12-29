#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <jni.h>
#include <mutex>
#include <string>
#include <vector>

#include "tun_engine.hpp"

namespace {

JavaVM* gVm = nullptr;
std::mutex gServiceMutex;
jobject gServiceRef = nullptr;
jmethodID gProtectMethod = nullptr;
jmethodID gLookupUidMethod = nullptr;

thread_local JNIEnv* tEngineEnv = nullptr;
netpulse::EngineContext gEngine;

bool parseIpV4Literal(const char* ipStr, uint8_t outIp[4]) noexcept {
    if (ipStr == nullptr || ipStr[0] == '\0') return false;
    in_addr v4{};
    if (inet_pton(AF_INET, ipStr, &v4) == 1) {
        std::memcpy(outIp, &v4, 4);
        return true;
    }
    return false;
}

bool parseIpV6Literal(const char* ipStr, uint8_t outIp[16]) noexcept {
    if (ipStr == nullptr || ipStr[0] == '\0') return false;
    in6_addr v6{};
    if (inet_pton(AF_INET6, ipStr, &v6) == 1) {
        std::memcpy(outIp, &v6, 16);
        return true;
    }
    return false;
}

void onEngineThreadStart(void*) {
    if (gVm == nullptr) return;
    JNIEnv* env = nullptr;
    JavaVMAttachArgs args{};
    args.version = JNI_VERSION_1_6;
    args.name = const_cast<char*>("netpulse-tun");
    args.group = nullptr;
    if (gVm->AttachCurrentThread(&env, &args) == JNI_OK) {
        tEngineEnv = env;
    }
}

void onEngineThreadExit(void*) {
    if (gVm != nullptr && tEngineEnv != nullptr) {
        gVm->DetachCurrentThread();
        tEngineEnv = nullptr;
    }
}

bool protectSocketCb(void*, int fd) {
    if (tEngineEnv == nullptr || gServiceRef == nullptr || gProtectMethod == nullptr) {
        return false;
    }
    jboolean ok = tEngineEnv->CallBooleanMethod(gServiceRef, gProtectMethod, static_cast<jint>(fd));
    if (tEngineEnv->ExceptionCheck()) {
        tEngineEnv->ExceptionClear();
        return false;
    }
    return ok == JNI_TRUE;
}

int32_t lookupUidCb(
    void*,
    uint8_t proto,
    bool isIpv6,
    const uint8_t srcIp[16],
    uint16_t srcPort,
    const uint8_t dstIp[16],
    uint16_t dstPort
) {
    if (tEngineEnv == nullptr || gServiceRef == nullptr || gLookupUidMethod == nullptr) {
        return -1;
    }
    jlong srcHi = 0, srcLo = 0, dstHi = 0, dstLo = 0;
    if (isIpv6) {
        srcHi = static_cast<jlong>(netpulse::readU64Be(srcIp));
        srcLo = static_cast<jlong>(netpulse::readU64Be(srcIp + 8));
        dstHi = static_cast<jlong>(netpulse::readU64Be(dstIp));
        dstLo = static_cast<jlong>(netpulse::readU64Be(dstIp + 8));
    } else {
        srcLo = static_cast<jlong>(netpulse::readU32Be(srcIp));
        dstLo = static_cast<jlong>(netpulse::readU32Be(dstIp));
    }

    jint uid = tEngineEnv->CallIntMethod(
        gServiceRef,
        gLookupUidMethod,
        static_cast<jint>(proto),
        static_cast<jint>(isIpv6 ? 1 : 0),
        static_cast<jint>(srcPort),
        static_cast<jint>(dstPort),
        srcHi, srcLo, dstHi, dstLo
    );
    if (tEngineEnv->ExceptionCheck()) {
        tEngineEnv->ExceptionClear();
        return -1;
    }
    return static_cast<int32_t>(uid);
}

void releaseServiceRef(JNIEnv* env) {
    std::lock_guard<std::mutex> lock(gServiceMutex);
    if (gServiceRef != nullptr) {
        env->DeleteGlobalRef(gServiceRef);
        gServiceRef = nullptr;
    }
    gProtectMethod = nullptr;
    gLookupUidMethod = nullptr;
}

} // namespace

extern "C" {

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    gVm = vm;
    return JNI_VERSION_1_6;
}

JNIEXPORT jboolean JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeMapBrainAssets(
    JNIEnv*,
    jobject /*thiz*/,
    jint rulesFd, jlong rulesOff, jlong rulesLen,
    jint entFd, jlong entOff, jlong entLen,
    jint asnFd, jlong asnOff, jlong asnLen
) {
    const bool rOk = gEngine.mapRulesFd(static_cast<int>(rulesFd), rulesOff, rulesLen);
    const bool eOk = gEngine.mapEntitiesFd(static_cast<int>(entFd), entOff, entLen);
    const bool aOk = gEngine.mapAsnFd(static_cast<int>(asnFd), asnOff, asnLen);
    return (rOk && eOk && aOk) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jint JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeGetEntityInfoForPkg(
    JNIEnv* env,
    jobject /*thiz*/,
    jstring pkgName
) {
    if (pkgName == nullptr) return 0;
    const char* chars = env->GetStringUTFChars(pkgName, nullptr);
    if (chars == nullptr) return 0;
    const netpulse::PkgEntityInfo info = gEngine.entityGraph().lookupPackage(chars);
    env->ReleaseStringUTFChars(pkgName, chars);
    return static_cast<jint>((static_cast<uint32_t>(info.flags) << 12) | info.entityId);
}

JNIEXPORT jstring JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeGetEntityName(
    JNIEnv* env,
    jobject /*thiz*/,
    jint entityId
) {
    const char* name = gEngine.entityGraph().entityName(static_cast<uint16_t>(entityId));
    return env->NewStringUTF(name ? name : "Unknown");
}

JNIEXPORT jstring JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeGetAsnLabel(
    JNIEnv* env,
    jobject /*thiz*/,
    jint orgIdx
) {
    const netpulse::AsnInfo info = gEngine.asnMap().getOrg(static_cast<uint16_t>(orgIdx));
    char buf[160];
    if (info.asn > 0) {
        std::snprintf(buf, sizeof(buf), "%s (AS%u)", info.name ? info.name : "Unknown", info.asn);
    } else {
        std::snprintf(buf, sizeof(buf), "%s", info.name ? info.name : "Unknown Network");
    }
    return env->NewStringUTF(buf);
}

JNIEXPORT jint JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeGetAsnCategory(
    JNIEnv*,
    jobject /*thiz*/,
    jint orgIdx
) {
    return static_cast<jint>(gEngine.asnMap().getOrg(static_cast<uint16_t>(orgIdx)).orgCat);
}

JNIEXPORT jboolean JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeStart(
    JNIEnv* env,
    jobject /*thiz*/,
    jint tunFd,
    jint mode,
    jint selfUid,
    jobject vpnService
) {
    if (vpnService == nullptr || tunFd < 0) return JNI_FALSE;

    {
        std::lock_guard<std::mutex> lock(gServiceMutex);
        if (gServiceRef != nullptr) {
            env->DeleteGlobalRef(gServiceRef);
        }
        gServiceRef = env->NewGlobalRef(vpnService);
        jclass cls = env->GetObjectClass(gServiceRef);
        gProtectMethod = env->GetMethodID(cls, "protectSocket", "(I)Z");
        gLookupUidMethod = env->GetMethodID(cls, "lookupOwnerUid", "(IIIIJJJJ)I");
        env->DeleteLocalRef(cls);
        if (gProtectMethod == nullptr || gLookupUidMethod == nullptr) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteGlobalRef(gServiceRef);
            gServiceRef = nullptr;
            return JNI_FALSE;
        }
    }

    netpulse::PlatformCallbacks cb{};
    cb.protectSocket = protectSocketCb;
    cb.lookupUid = lookupUidCb;
    cb.onThreadStart = onEngineThreadStart;
    cb.onThreadExit = onEngineThreadExit;

    const auto engMode = (mode == netpulse::MODE_ECO_DNS_ONLY)
        ? netpulse::MODE_ECO_DNS_ONLY
        : (mode == netpulse::MODE_LITE_BLACKHOLE
            ? netpulse::MODE_LITE_BLACKHOLE
            : netpulse::MODE_FULL_FIREWALL);
    bool ok = gEngine.start(static_cast<int>(tunFd), engMode, static_cast<int32_t>(selfUid), cb);
    if (!ok) {
        releaseServiceRef(env);
        return JNI_FALSE;
    }
    return JNI_TRUE;
}

JNIEXPORT void JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeStop(JNIEnv* env, jobject /*thiz*/) {
    gEngine.stop();
    releaseServiceRef(env);
}

JNIEXPORT jboolean JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeIsRunning(JNIEnv*, jobject /*thiz*/) {
    return gEngine.isRunning() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeSetNetworkState(
    JNIEnv* env,
    jobject /*thiz*/,
    jint networkType,
    jstring upstreamDnsV4,
    jstring upstreamDnsV6
) {
    uint8_t ip4[4]{};
    uint8_t ip6[16]{};
    bool has4 = false;
    bool has6 = false;
    if (upstreamDnsV4 != nullptr) {
        const char* chars = env->GetStringUTFChars(upstreamDnsV4, nullptr);
        has4 = parseIpV4Literal(chars, ip4);
        env->ReleaseStringUTFChars(upstreamDnsV4, chars);
    }
    if (upstreamDnsV6 != nullptr) {
        const char* chars = env->GetStringUTFChars(upstreamDnsV6, nullptr);
        has6 = parseIpV6Literal(chars, ip6);
        env->ReleaseStringUTFChars(upstreamDnsV6, chars);
    }
    gEngine.setNetworkState(static_cast<netpulse::NetworkType>(networkType), ip4, has4, ip6, has6);
}

JNIEXPORT void JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeSetScreenState(
    JNIEnv*,
    jobject /*thiz*/,
    jboolean isScreenOff,
    jboolean sleepShieldActive
) {
    gEngine.setScreenState(isScreenOff == JNI_TRUE, sleepShieldActive == JNI_TRUE);
}

JNIEXPORT void JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeSetActivityState(
    JNIEnv*,
    jobject /*thiz*/,
    jboolean mediaActive,
    jint mediaUid,
    jboolean callActive,
    jint callUid
) {
    gEngine.setActivityState(
        mediaActive == JNI_TRUE, static_cast<int32_t>(mediaUid),
        callActive == JNI_TRUE, static_cast<int32_t>(callUid)
    );
}

JNIEXPORT void JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeSetForegroundUid(
    JNIEnv*,
    jobject /*thiz*/,
    jint uid
) {
    gEngine.setForegroundUid(static_cast<int32_t>(uid));
}

JNIEXPORT void JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeSetConfig(
    JNIEnv*,
    jobject /*thiz*/,
    jboolean blockQuic,
    jboolean suppressIpv6Aaaa,
    jboolean strictDnsGuard,
    jint dnsBlockMode,
    jint shieldMask
) {
    gEngine.setConfig(
        blockQuic == JNI_TRUE,
        suppressIpv6Aaaa == JNI_TRUE,
        strictDnsGuard == JNI_TRUE,
        static_cast<netpulse::DnsBlockMode>(dnsBlockMode),
        static_cast<uint8_t>(shieldMask & netpulse::SHIELD_ALL_MASK)
    );
}

JNIEXPORT void JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeResetStagingRules(JNIEnv*, jobject /*thiz*/) {
    gEngine.resetStagingRules();
}

JNIEXPORT jint JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeAddBlocklistGzBytes(
    JNIEnv* env,
    jobject /*thiz*/,
    jbyteArray gzBytes,
    jint categoryBit
) {
    if (gzBytes == nullptr) return 0;
    const jsize len = env->GetArrayLength(gzBytes);
    if (len <= 0) return 0;
    jbyte* ptr = env->GetByteArrayElements(gzBytes, nullptr);
    if (ptr == nullptr) return 0;
    size_t added = gEngine.addStagingGzBytes(
        reinterpret_cast<const uint8_t*>(ptr),
        static_cast<size_t>(len),
        static_cast<uint8_t>(categoryBit & 0xFF)
    );
    env->ReleaseByteArrayElements(gzBytes, ptr, JNI_ABORT);
    return static_cast<jint>(added);
}

JNIEXPORT jint JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeAddBlocklistTextBytes(
    JNIEnv* env,
    jobject /*thiz*/,
    jbyteArray textBytes,
    jint categoryBit
) {
    if (textBytes == nullptr) return 0;
    const jsize len = env->GetArrayLength(textBytes);
    if (len <= 0) return 0;
    jbyte* ptr = env->GetByteArrayElements(textBytes, nullptr);
    if (ptr == nullptr) return 0;
    size_t added = gEngine.addStagingTextBuffer(
        reinterpret_cast<const char*>(ptr),
        static_cast<size_t>(len),
        static_cast<uint8_t>(categoryBit & 0xFF)
    );
    env->ReleaseByteArrayElements(textBytes, ptr, JNI_ABORT);
    return static_cast<jint>(added);
}

JNIEXPORT jint JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeAddDomains(
    JNIEnv* env,
    jobject /*thiz*/,
    jobjectArray domains,
    jint categoryBit
) {
    if (domains == nullptr) return 0;
    const jsize count = env->GetArrayLength(domains);
    jint added = 0;
    for (jsize i = 0; i < count; ++i) {
        auto jstr = static_cast<jstring>(env->GetObjectArrayElement(domains, i));
        if (jstr == nullptr) continue;
        const char* chars = env->GetStringUTFChars(jstr, nullptr);
        if (chars != nullptr) {
            if (gEngine.addStagingDomain(chars, static_cast<uint8_t>(categoryBit & 0xFF))) {
                ++added;
            }
            env->ReleaseStringUTFChars(jstr, chars);
        }
        env->DeleteLocalRef(jstr);
    }
    return added;
}

JNIEXPORT void JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeAddAppDomainRule(
    JNIEnv* env,
    jobject /*thiz*/,
    jint uid,
    jstring domain,
    jboolean isAllow,
    jboolean isSelfHealed
) {
    if (domain == nullptr) return;
    const char* chars = env->GetStringUTFChars(domain, nullptr);
    if (chars != nullptr) {
        gEngine.addStagingAppDomain(
            static_cast<int32_t>(uid), chars,
            isAllow == JNI_TRUE, isSelfHealed == JNI_TRUE
        );
        env->ReleaseStringUTFChars(domain, chars);
    }
}

JNIEXPORT void JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeAddStagingAppMeta(
    JNIEnv* env,
    jobject /*thiz*/,
    jint uid,
    jint entityId,
    jint pkgFlags,
    jstring pkgName
) {
    if (pkgName == nullptr) return;
    const char* chars = env->GetStringUTFChars(pkgName, nullptr);
    if (chars != nullptr) {
        gEngine.addStagingAppMeta(
            static_cast<int32_t>(uid),
            static_cast<uint16_t>(entityId & 0xFFFF),
            static_cast<uint8_t>(pkgFlags & 0xFF),
            chars
        );
        env->ReleaseStringUTFChars(pkgName, chars);
    }
}

JNIEXPORT void JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeSetStagingAppRules(
    JNIEnv* env,
    jobject /*thiz*/,
    jintArray uids,
    jbyteArray flags
) {
    if (uids == nullptr || flags == nullptr) return;
    const jsize n = env->GetArrayLength(uids);
    if (n <= 0 || env->GetArrayLength(flags) != n) return;
    jint* uidPtr = env->GetIntArrayElements(uids, nullptr);
    jbyte* flagPtr = env->GetByteArrayElements(flags, nullptr);
    if (uidPtr && flagPtr) {
        gEngine.setStagingAppRules(
            reinterpret_cast<const int32_t*>(uidPtr),
            reinterpret_cast<const uint8_t*>(flagPtr),
            static_cast<size_t>(n)
        );
    }
    if (uidPtr) env->ReleaseIntArrayElements(uids, uidPtr, JNI_ABORT);
    if (flagPtr) env->ReleaseByteArrayElements(flags, flagPtr, JNI_ABORT);
}

JNIEXPORT jint JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeCommitRules(JNIEnv*, jobject /*thiz*/) {
    return static_cast<jint>(gEngine.commitStagingRules());
}

JNIEXPORT void JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeUpdateAppRulesLive(
    JNIEnv* env,
    jobject /*thiz*/,
    jintArray uids,
    jbyteArray flags
) {
    if (uids == nullptr || flags == nullptr) return;
    const jsize n = env->GetArrayLength(uids);
    if (env->GetArrayLength(flags) != n) return;
    if (n == 0) {
        gEngine.updateAppRulesLive(nullptr, nullptr, 0);
        return;
    }
    jint* uidPtr = env->GetIntArrayElements(uids, nullptr);
    jbyte* flagPtr = env->GetByteArrayElements(flags, nullptr);
    if (uidPtr && flagPtr) {
        gEngine.updateAppRulesLive(
            reinterpret_cast<const int32_t*>(uidPtr),
            reinterpret_cast<const uint8_t*>(flagPtr),
            static_cast<size_t>(n)
        );
    }
    if (uidPtr) env->ReleaseIntArrayElements(uids, uidPtr, JNI_ABORT);
    if (flagPtr) env->ReleaseByteArrayElements(flags, flagPtr, JNI_ABORT);
}

JNIEXPORT jint JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeDrainEventsInto(
    JNIEnv* env,
    jobject /*thiz*/,
    jobject directBuffer
) {
    if (directBuffer == nullptr) return 0;
    auto* addr = static_cast<uint8_t*>(env->GetDirectBufferAddress(directBuffer));
    const jlong cap = env->GetDirectBufferCapacity(directBuffer);
    if (addr == nullptr || cap <= 0) return 0;
    return static_cast<jint>(gEngine.drainEventsInto(addr, static_cast<size_t>(cap)));
}

JNIEXPORT jint JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeDrainAlertsInto(
    JNIEnv* env,
    jobject /*thiz*/,
    jobject directBuffer
) {
    if (directBuffer == nullptr) return 0;
    auto* addr = static_cast<uint8_t*>(env->GetDirectBufferAddress(directBuffer));
    const jlong cap = env->GetDirectBufferCapacity(directBuffer);
    if (addr == nullptr || cap <= 0) return 0;
    return static_cast<jint>(gEngine.drainAlertsInto(addr, static_cast<size_t>(cap)));
}

JNIEXPORT void JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeGetStats(
    JNIEnv* env,
    jobject /*thiz*/,
    jlongArray outStats
) {
    if (outStats == nullptr || env->GetArrayLength(outStats) < 16) return;
    const netpulse::EngineStats s = gEngine.getStats();
    jlong vals[16] = {
        static_cast<jlong>(s.packetsIn),
        static_cast<jlong>(s.packetsOut),
        static_cast<jlong>(s.bytesAllowed),
        static_cast<jlong>(s.bytesBlocked),
        static_cast<jlong>(s.allowedFlows),
        static_cast<jlong>(s.blockedFlows),
        static_cast<jlong>(s.ghostPings),
        static_cast<jlong>(s.dnsBlocked),
        static_cast<jlong>(s.sniBlocked),
        static_cast<jlong>(s.droppedEvents),
        static_cast<jlong>(s.activeTcp),
        static_cast<jlong>(s.activeUdp),
        static_cast<jlong>(s.firstPartyAllowed),
        static_cast<jlong>(s.tier0Allowed),
        static_cast<jlong>(s.dgaFlagged),
        static_cast<jlong>(s.beaconsDetected),
    };
    env->SetLongArrayRegion(outStats, 0, 16, vals);
}

JNIEXPORT jintArray JNICALL
Java_com_netpulse_guard_engine_NativeEngine_nativeGetBrainCounts(
    JNIEnv* env,
    jobject /*thiz*/
) {
    const auto& r = gEngine.tieredRules();
    jint vals[6] = {
        static_cast<jint>(r.tier0Count()),
        static_cast<jint>(r.tier1Count()),
        static_cast<jint>(r.tier2Count()),
        static_cast<jint>(r.tier3Count()),
        static_cast<jint>(r.cdnSkipCount()),
        static_cast<jint>(gEngine.asnMap().v4Count() + gEngine.asnMap().v6Count()),
    };
    jintArray arr = env->NewIntArray(6);
    if (arr != nullptr) env->SetIntArrayRegion(arr, 0, 6, vals);
    return arr;
}

} // extern "C"

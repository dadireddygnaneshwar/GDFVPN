#include "breakage_detector.hpp"

#include "anomaly_engine.hpp"
#include "common_types.hpp"

namespace netpulse {

void BreakageDetector::reset() noexcept {
    fgUid_ = -1;
    for (auto& r : retries_) r = RetrySlot{};
    for (auto& c : cooldowns_) c = CooldownSlot{};
    stall_ = StallWatch{};
}

void BreakageDetector::setForegroundUid(int32_t uid, uint64_t /*nowMs*/) noexcept {
    if (uid != fgUid_) {
        fgUid_ = uid;
        stall_.active = false;
    }
}

void BreakageDetector::onAllowedBytes(int32_t uid, uint64_t bytes) noexcept {
    if (stall_.active && stall_.uid == uid) {
        stall_.allowedBytesAccum += bytes;
    }
}

bool BreakageDetector::isInCooldown(int32_t uid, uint64_t nowMs) const noexcept {
    for (const auto& c : cooldowns_) {
        if (c.inUse && c.uid == uid) {
            if (nowMs >= c.lastAlertMs && (nowMs - c.lastAlertMs) < kCooldownMs) {
                return true;
            }
            return false;
        }
    }
    return false;
}

void BreakageDetector::markCooldown(int32_t uid, uint64_t nowMs) noexcept {
    size_t freeIdx = kCooldownSlots;
    size_t oldestIdx = 0;
    uint64_t oldestMs = UINT64_MAX;
    for (size_t i = 0; i < kCooldownSlots; ++i) {
        if (cooldowns_[i].inUse && cooldowns_[i].uid == uid) {
            cooldowns_[i].lastAlertMs = nowMs;
            return;
        }
        if (!cooldowns_[i].inUse && freeIdx == kCooldownSlots) freeIdx = i;
        if (cooldowns_[i].inUse && cooldowns_[i].lastAlertMs < oldestMs) {
            oldestMs = cooldowns_[i].lastAlertMs;
            oldestIdx = i;
        }
    }
    const size_t idx = (freeIdx < kCooldownSlots) ? freeIdx : oldestIdx;
    cooldowns_[idx].inUse = true;
    cooldowns_[idx].uid = uid;
    cooldowns_[idx].lastAlertMs = nowMs;
}

bool BreakageDetector::onBlockedDomain(
    int32_t uid,
    std::string_view domain,
    uint8_t reasonCode,
    uint64_t nowMs,
    uint64_t epochMs,
    BreakageAlert& outAlert
) noexcept {
    if (uid < 10000 || domain.empty()) return false;
    // Only monitor active foreground app (or fallback when fgUid not yet set)
    if (fgUid_ >= 10000 && uid != fgUid_) return false;
    if (isInCooldown(uid, nowMs)) return false;

    const uint64_t h = AnomalyEngine::fnv1a64(domain);
    size_t slotIdx = kRetrySlots;
    size_t freeIdx = kRetrySlots;
    size_t oldestIdx = 0;
    uint64_t oldestMs = UINT64_MAX;

    for (size_t i = 0; i < kRetrySlots; ++i) {
        if (retries_[i].inUse && retries_[i].uid == uid && retries_[i].domainHash == h) {
            slotIdx = i;
            break;
        }
        if (!retries_[i].inUse && freeIdx == kRetrySlots) freeIdx = i;
        if (retries_[i].inUse && retries_[i].ts[0] < oldestMs) {
            oldestMs = retries_[i].ts[0];
            oldestIdx = i;
        }
    }

    if (slotIdx == kRetrySlots) {
        slotIdx = (freeIdx < kRetrySlots) ? freeIdx : oldestIdx;
        retries_[slotIdx] = RetrySlot{};
        retries_[slotIdx].inUse = true;
        retries_[slotIdx].uid = uid;
        retries_[slotIdx].domainHash = h;
        copyCStr(retries_[slotIdx].domain, sizeof(retries_[slotIdx].domain), domain.data(), domain.size());
    }

    RetrySlot& r = retries_[slotIdx];
    // Prune timestamps older than kRetryWindowMs
    uint8_t keep = 0;
    for (uint8_t i = 0; i < r.count && i < 8; ++i) {
        if (nowMs >= r.ts[i] && (nowMs - r.ts[i]) <= kRetryWindowMs) {
            r.ts[keep++] = r.ts[i];
        }
    }
    if (keep < 8) {
        r.ts[keep++] = nowMs;
    } else {
        for (int i = 0; i < 7; ++i) r.ts[i] = r.ts[i + 1];
        r.ts[7] = nowMs;
    }
    r.count = keep;

    // Arm zero-payload stall watch if not already watching this UID
    if (!stall_.active || stall_.uid != uid) {
        stall_.active = true;
        stall_.uid = uid;
        stall_.reasonCode = reasonCode;
        stall_.watchUntilMs = nowMs + kStallWindowMs;
        stall_.allowedBytesAccum = 0;
        copyCStr(stall_.domain, sizeof(stall_.domain), domain.data(), domain.size());
    }

    // Retry Storm signature: >= 4 hits to same blocked domain within 4 seconds
    if (r.count >= kRetryThreshold) {
        outAlert = BreakageAlert{};
        outAlert.timestampMs = epochMs;
        outAlert.uid = uid;
        outAlert.metric = r.count;
        outAlert.kind = ALERT_RETRY_STORM;
        outAlert.reasonCode = reasonCode;
        copyCStr(outAlert.domain, sizeof(outAlert.domain), r.domain, std::strlen(r.domain));
        r.count = 0;
        stall_.active = false;
        markCooldown(uid, nowMs);
        return true;
    }
    return false;
}

bool BreakageDetector::checkStall(uint64_t nowMs, uint64_t epochMs, BreakageAlert& outAlert) noexcept {
    if (!stall_.active || nowMs < stall_.watchUntilMs) return false;
    const StallWatch w = stall_;
    stall_.active = false;

    if (fgUid_ >= 10000 && w.uid != fgUid_) return false;
    if (isInCooldown(w.uid, nowMs)) return false;

    if (w.allowedBytesAccum < kStallMaxAllowedBytes) {
        outAlert = BreakageAlert{};
        outAlert.timestampMs = epochMs;
        outAlert.uid = w.uid;
        outAlert.metric = static_cast<uint32_t>(w.allowedBytesAccum);
        outAlert.kind = ALERT_ZERO_PAYLOAD_STALL;
        outAlert.reasonCode = w.reasonCode;
        copyCStr(outAlert.domain, sizeof(outAlert.domain), w.domain, std::strlen(w.domain));
        markCooldown(w.uid, nowMs);
        return true;
    }
    return false;
}

} // namespace netpulse

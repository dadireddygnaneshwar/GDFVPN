#include "anomaly_engine.hpp"

#include <cmath>
#include <cstring>

namespace netpulse {

namespace {

inline char toLowerAscii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

inline bool isVowel(char c) noexcept {
    return c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u';
}

inline bool isConsonant(char c) noexcept {
    return (c >= 'a' && c <= 'z') && !isVowel(c);
}

inline bool isSuspiciousTld(std::string_view tld) noexcept {
    static constexpr std::string_view kBad[] = {
        "top", "xyz", "cfd", "sbs", "icu", "buzz", "click", "gq", "tk", "ml", "cf", "ga", "zip", "mov", "rest", "cyou", "bond"
    };
    for (auto b : kBad) {
        if (tld == b) return true;
    }
    return false;
}

} // namespace

uint64_t AnomalyEngine::fnv1a64(std::string_view s) noexcept {
    uint64_t h = 14695981039346656037ull;
    for (char c : s) {
        h ^= static_cast<uint8_t>(toLowerAscii(c));
        h *= 1099511628211ull;
    }
    return h;
}

void AnomalyEngine::reset() noexcept {
    for (auto& b : beacons_) b = BeaconEntry{};
    for (auto& u : uploads_) u = UploadEntry{};
}

void AnomalyEngine::resetScreenOffUploads() noexcept {
    for (auto& u : uploads_) u = UploadEntry{};
}

uint8_t AnomalyEngine::scoreDga(std::string_view domain) noexcept {
    if (domain.empty()) return 0;

    // Strip trailing dot
    while (!domain.empty() && domain.back() == '.') domain.remove_suffix(1);
    const size_t lastDot = domain.rfind('.');
    if (lastDot == std::string_view::npos) return 0;

    char tldBuf[32]{};
    const std::string_view tldRaw = domain.substr(lastDot + 1);
    const size_t tldLen = tldRaw.size() < 31 ? tldRaw.size() : 31;
    for (size_t i = 0; i < tldLen; ++i) tldBuf[i] = toLowerAscii(tldRaw[i]);
    const std::string_view tld(tldBuf, tldLen);

    // Pick the longest informative label before the TLD
    std::string_view bestLabel{};
    size_t pos = 0;
    while (pos < lastDot) {
        size_t next = domain.find('.', pos);
        if (next == std::string_view::npos || next > lastDot) next = lastDot;
        const std::string_view lbl = domain.substr(pos, next - pos);
        if (lbl.size() > bestLabel.size() && lbl != "www" && lbl != "api" && lbl != "cdn" && lbl != "static") {
            bestLabel = lbl;
        }
        pos = next + 1;
    }
    if (bestLabel.size() < 8) return 0;

    uint32_t freq[36]{};
    uint32_t digits = 0;
    uint32_t alphas = 0;
    uint32_t vowels = 0;
    uint32_t curCons = 0;
    uint32_t maxCons = 0;
    uint32_t transitions = 0;
    int prevKind = -1; // 0=alpha, 1=digit, 2=hyphen
    size_t len = 0;

    for (char raw : bestLabel) {
        const char c = toLowerAscii(raw);
        if (c >= 'a' && c <= 'z') {
            freq[c - 'a']++;
            ++alphas;
            if (isVowel(c)) {
                ++vowels;
                curCons = 0;
            } else if (isConsonant(c)) {
                ++curCons;
                if (curCons > maxCons) maxCons = curCons;
            }
            if (prevKind == 1) ++transitions;
            prevKind = 0;
            ++len;
        } else if (c >= '0' && c <= '9') {
            freq[26 + (c - '0')]++;
            ++digits;
            curCons = 0;
            if (prevKind == 0) ++transitions;
            prevKind = 1;
            ++len;
        } else if (c == '-') {
            curCons = 0;
            prevKind = 2;
        }
    }
    if (len < 8) return 0;

    // Shannon entropy (bits per symbol)
    double entropy = 0.0;
    for (uint32_t f : freq) {
        if (f == 0) continue;
        const double p = static_cast<double>(f) / static_cast<double>(len);
        entropy -= p * std::log2(p);
    }

    const double digitRatio = static_cast<double>(digits) / static_cast<double>(len);
    const double vowelRatio = (alphas > 0) ? (static_cast<double>(vowels) / static_cast<double>(alphas)) : 0.0;

    double score = 0.0;
    if (entropy >= 3.25) score += 28.0;
    else if (entropy >= 2.95) score += 16.0;
    if (entropy >= 3.65) score += 12.0;

    if (maxCons >= 5) score += 25.0;
    else if (maxCons >= 4) score += 14.0;

    if (digitRatio >= 0.25) score += 20.0;
    else if (digitRatio >= 0.15) score += 10.0;

    if (transitions >= 4) score += 15.0;
    else if (transitions >= 3) score += 8.0;

    if (vowelRatio < 0.18 && alphas >= 6) score += 14.0;
    if (len >= 12) score += 8.0;
    if (len >= 18) score += 6.0;
    if (isSuspiciousTld(tld)) score += 12.0;

    if (score > 100.0) score = 100.0;
    return static_cast<uint8_t>(score);
}

bool AnomalyEngine::recordScreenOffPing(
    int32_t uid,
    std::string_view host,
    uint64_t nowMs,
    uint16_t& outPeriodSec
) noexcept {
    outPeriodSec = 0;
    if (uid < 10000 || host.empty()) return false;

    const uint64_t h = fnv1a64(host) ^ (static_cast<uint64_t>(static_cast<uint32_t>(uid)) * 0x9E3779B97F4A7C15ull);
    const size_t mask = kBeaconSlots - 1;
    size_t idx = static_cast<size_t>(h) & mask;
    size_t victim = idx;
    uint64_t oldest = UINT64_MAX;

    for (size_t probe = 0; probe < 8; ++probe) {
        const size_t slot = (idx + probe) & mask;
        BeaconEntry& e = beacons_[slot];
        if (!e.inUse) {
            e = BeaconEntry{};
            e.inUse = true;
            e.uid = uid;
            e.hostHash = h;
            e.lastSeenMs = nowMs;
            e.timestamps[0] = nowMs;
            e.count = 1;
            e.head = 1;
            return false;
        }
        if (e.uid == uid && e.hostHash == h) {
            // Avoid double-counting burst packets (< 2s apart) as separate beacon ticks
            const uint8_t prevIdx = static_cast<uint8_t>((e.head + 7) & 7);
            if (nowMs >= e.timestamps[prevIdx] && (nowMs - e.timestamps[prevIdx]) < 2000) {
                return false;
            }
            e.timestamps[e.head] = nowMs;
            e.head = static_cast<uint8_t>((e.head + 1) & 7);
            if (e.count < 8) ++e.count;
            e.lastSeenMs = nowMs;

            if (e.count < 5) return false;

            // Compute intervals in chronological order
            double intervals[7]{};
            size_t nInt = 0;
            const size_t start = (e.count == 8) ? e.head : 0;
            double sum = 0.0;
            for (size_t i = 1; i < e.count; ++i) {
                const uint64_t t0 = e.timestamps[(start + i - 1) & 7];
                const uint64_t t1 = e.timestamps[(start + i) & 7];
                if (t1 <= t0) continue;
                const double dt = static_cast<double>(t1 - t0) / 1000.0;
                intervals[nInt++] = dt;
                sum += dt;
            }
            if (nInt < 4) return false;

            const double mean = sum / static_cast<double>(nInt);
            if (mean < 15.0) return false; // Ignore high-frequency active traffic

            double var = 0.0;
            for (size_t i = 0; i < nInt; ++i) {
                const double d = intervals[i] - mean;
                var += d * d;
            }
            const double stddev = std::sqrt(var / static_cast<double>(nInt));
            const double cv = stddev / mean;

            if (cv < 0.12) {
                outPeriodSec = static_cast<uint16_t>(mean > 65535.0 ? 65535.0 : mean + 0.5);
                e.flagged = 1;
                return true;
            }
            return false;
        }
        if (e.lastSeenMs < oldest) {
            oldest = e.lastSeenMs;
            victim = slot;
        }
    }

    BeaconEntry& e = beacons_[victim];
    e = BeaconEntry{};
    e.inUse = true;
    e.uid = uid;
    e.hostHash = h;
    e.lastSeenMs = nowMs;
    e.timestamps[0] = nowMs;
    e.count = 1;
    e.head = 1;
    return false;
}

bool AnomalyEngine::recordScreenOffTraffic(
    int32_t uid,
    uint32_t txBytes,
    uint32_t rxBytes,
    bool isCloudBackupApp,
    uint32_t& outTxKb
) noexcept {
    outTxKb = 0;
    if (uid < 10000 || isCloudBackupApp) return false;

    const size_t mask = kUploadSlots - 1;
    const size_t idx = (static_cast<size_t>(uid) * 2654435761u) & mask;
    UploadEntry* target = nullptr;
    for (size_t p = 0; p < 8; ++p) {
        UploadEntry& e = uploads_[(idx + p) & mask];
        if (!e.inUse) {
            e = UploadEntry{};
            e.inUse = true;
            e.uid = uid;
            target = &e;
            break;
        }
        if (e.uid == uid) {
            target = &e;
            break;
        }
    }
    if (target == nullptr) return false;

    target->txBytes += txBytes;
    target->rxBytes += rxBytes;
    if (!target->alerted && target->txBytes > kHighUploadBytes) {
        const double ratio = static_cast<double>(target->txBytes) / static_cast<double>(target->rxBytes + 1ull);
        if (ratio > 4.0) {
            target->alerted = true;
            outTxKb = static_cast<uint32_t>(target->txBytes / 1024ull);
            return true;
        }
    }
    return false;
}

} // namespace netpulse

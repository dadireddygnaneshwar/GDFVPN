#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace netpulse {

// Zero-alloc on-device anomaly engine:
// 1. DGA & Shannon entropy domain scorer
// 2. Metronomic screen-off beacon detector (CV < 0.12 over >= 5 pings)
// 3. Silent background exfiltration detector (> 512 KB upload, tx/(rx+1) > 4.0)
class AnomalyEngine {
public:
    static constexpr size_t kBeaconSlots = 512;
    static constexpr size_t kUploadSlots = 128;
    static constexpr uint64_t kHighUploadBytes = 512ull * 1024ull;

    AnomalyEngine() = default;
    void reset() noexcept;
    void resetScreenOffUploads() noexcept;

    // Scores an unknown/unlisted domain for algorithmic randomness (0..100).
    // Returns >= 72 when suspiciously algorithmic (DGA-like).
    static uint8_t scoreDga(std::string_view domain) noexcept;

    // Records a screen-off flow attempt to a non-TIER_0/non-OS-push endpoint.
    // Returns true and sets outPeriodSec if a low-jitter metronomic beacon is detected.
    bool recordScreenOffPing(
        int32_t uid,
        std::string_view host,
        uint64_t nowMs,
        uint16_t& outPeriodSec
    ) noexcept;

    // Accumulates screen-off tx/rx bytes for non-cloud, non-USER_INITIATED_TRANSFER flows.
    // Returns true once per screen-off cycle when exfiltration threshold is crossed.
    bool recordScreenOffTraffic(
        int32_t uid,
        uint32_t txBytes,
        uint32_t rxBytes,
        bool isCloudBackupApp,
        uint32_t& outTxKb
    ) noexcept;

    static uint64_t fnv1a64(std::string_view s) noexcept;

private:
    struct BeaconEntry {
        bool inUse = false;
        uint8_t count = 0;
        uint8_t head = 0;
        uint8_t flagged = 0;
        int32_t uid = -1;
        uint64_t hostHash = 0;
        uint64_t lastSeenMs = 0;
        uint64_t timestamps[8]{};
    };

    struct UploadEntry {
        bool inUse = false;
        bool alerted = false;
        int32_t uid = -1;
        uint64_t txBytes = 0;
        uint64_t rxBytes = 0;
    };

    BeaconEntry beacons_[kBeaconSlots]{};
    UploadEntry uploads_[kUploadSlots]{};
};

} // namespace netpulse

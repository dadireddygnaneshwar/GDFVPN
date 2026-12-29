#pragma once

#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>
#include "common_types.hpp"
#include "domain_trie.hpp"
#include "offline_brain.hpp"

namespace netpulse {

struct AppDomainOverride {
    int32_t uid;
    std::string domain;
    bool isAllow;
    bool isSelfHealed; // Scoped self-heal allow rule
};

struct AppMetaEntry {
    int32_t uid = -1;
    uint16_t entityId = 0;
    uint8_t pkgFlags = 0; // PKG_FLAG_CRITICAL, PKG_FLAG_CLOUD_BACKUP, PKG_FLAG_MEDIA_COMMS
    std::string packageName;
};

// Context-aware decision result computed with zero heap allocations
struct DomainDecision {
    bool isBlocked = false;
    bool isAppOverride = false;
    bool isCdnSkip = false;
    bool isOsPush = false;
    bool isFirstParty = false;
    bool isSelfHealed = false;
    uint8_t tier = 0xFFu; // 0..3 or 0xFF unlisted
    uint8_t effectiveCategory = CAT_NONE;
    uint8_t reasonCode = REASON_ALLOWED_NORMAL;
    uint8_t anomalyFlags = ANOM_NONE;
    uint8_t dgaScore = 0;
    uint16_t callerEntityId = 0;
    uint16_t domainEntityId = 0;
};

// Immutable rule snapshot swapped into the engine thread on wake eventfd.
// Zero locking and zero refcount atomics on the hot packet forwarding path.
struct RuleSnapshot {
    DomainTrie globalTrie; // Dynamic user/imported blocklists + global allowlist
    std::unordered_map<int32_t, DomainTrie> perAppTries;
    std::unordered_map<int32_t, DomainTrie> perAppSelfHealTries;
    std::vector<std::pair<int32_t, uint8_t>> appFlagsSorted;
    std::vector<AppMetaEntry> appMetaSorted;

    uint8_t getAppFlags(int32_t uid) const noexcept {
        if (uid < 0 || appFlagsSorted.empty()) return RULE_NONE;
        auto it = std::lower_bound(
            appFlagsSorted.begin(),
            appFlagsSorted.end(),
            uid,
            [](const std::pair<int32_t, uint8_t>& item, int32_t target) {
                return item.first < target;
            }
        );
        if (it != appFlagsSorted.end() && it->first == uid) {
            return it->second;
        }
        return RULE_NONE;
    }

    const AppMetaEntry* getAppMeta(int32_t uid) const noexcept {
        if (uid < 0 || appMetaSorted.empty()) return nullptr;
        auto it = std::lower_bound(
            appMetaSorted.begin(),
            appMetaSorted.end(),
            uid,
            [](const AppMetaEntry& item, int32_t target) {
                return item.uid < target;
            }
        );
        if (it != appMetaSorted.end() && it->uid == uid) {
            return &(*it);
        }
        return nullptr;
    }

    // Legacy compatibility helper for direct user trie checks
    TrieMatch matchDomain(int32_t uid, std::string_view domain, uint8_t activeShieldMask, bool& isAppOverride) const noexcept {
        isAppOverride = false;
        if (uid >= 0 && !perAppTries.empty()) {
            auto it = perAppTries.find(uid);
            if (it != perAppTries.end()) {
                TrieMatch appMatch = it->second.match(domain, 0);
                if (appMatch.isExplicitAllow || appMatch.isExplicitBlock) {
                    isAppOverride = true;
                    return appMatch;
                }
            }
        }
        return globalTrie.match(domain, activeShieldMask);
    }
};

} // namespace netpulse

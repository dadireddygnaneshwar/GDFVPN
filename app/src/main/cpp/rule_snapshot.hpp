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

namespace netpulse {

struct AppDomainOverride {
    int32_t uid;
    std::string domain;
    bool isAllow;
};

// Immutable rule snapshot swapped into the engine thread on wake eventfd.
// Zero locking and zero refcount atomics on the hot packet forwarding path.
struct RuleSnapshot {
    DomainTrie globalTrie;
    std::unordered_map<int32_t, DomainTrie> perAppTries;
    std::vector<std::pair<int32_t, uint8_t>> appFlagsSorted;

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

    // Evaluates per-app domain override first, then global domain trie.
    // Sets isAppOverride=true when blocked or allowed specifically for this UID.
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

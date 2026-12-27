#include "domain_trie.hpp"

#include <algorithm>
#include <cstring>

namespace netpulse {

namespace {

inline char toLowerAscii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c + 32);
    return c;
}

inline bool isHostChar(char c) noexcept {
    return (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '-' || c == '_' || c == '.';
}

inline bool isWhitespace(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

inline bool looksLikeIpv4Literal(std::string_view s) noexcept {
    if (s.empty()) return false;
    bool hasAlpha = false;
    int dots = 0;
    for (char c : s) {
        if (c == '.') {
            ++dots;
        } else if (c >= '0' && c <= '9') {
            continue;
        } else {
            hasAlpha = true;
            break;
        }
    }
    return !hasAlpha && dots == 3;
}

inline void reverseInto(const char* src, size_t len, char* dst) noexcept {
    for (size_t i = 0; i < len; ++i) {
        dst[i] = src[len - 1 - i];
    }
}

} // namespace

bool DomainTrie::normalizeDomain(std::string_view raw, char out[256], size_t& outLen) noexcept {
    while (!raw.empty() && isWhitespace(raw.front())) raw.remove_prefix(1);
    while (!raw.empty() && isWhitespace(raw.back())) raw.remove_suffix(1);
    // Strip trailing dots
    while (!raw.empty() && raw.back() == '.') raw.remove_suffix(1);
    // Strip optional leading dot or wildcard "*."
    if (raw.size() >= 2 && raw[0] == '*' && raw[1] == '.') {
        raw.remove_prefix(2);
    }
    while (!raw.empty() && raw.front() == '.') raw.remove_prefix(1);

    if (raw.empty() || raw.size() > 253) return false;

    size_t pos = 0;
    size_t labelLen = 0;
    bool hasDot = false;
    for (size_t i = 0; i < raw.size(); ++i) {
        char c = toLowerAscii(raw[i]);
        if (!isHostChar(c)) return false;
        if (c == '.') {
            if (labelLen == 0 || labelLen > 63) return false;
            labelLen = 0;
            hasDot = true;
        } else {
            ++labelLen;
            if (labelLen > 63) return false;
        }
        out[pos++] = c;
    }
    if (!hasDot || labelLen == 0) return false;

    std::string_view normalized(out, pos);
    if (looksLikeIpv4Literal(normalized)) return false;
    if (normalized == "localhost.localdomain" || normalized == "ip6-localhost" ||
        normalized == "broadcasthost" || normalized == "local") {
        return false;
    }

    out[pos] = '\0';
    outLen = pos;
    return true;
}

bool DomainTrie::parseHostsLine(std::string_view line, char out[256], size_t& outLen) noexcept {
    while (!line.empty() && isWhitespace(line.front())) line.remove_prefix(1);
    if (line.empty()) return false;

    // Skip comments and metadata lines
    if (line[0] == '#' || line[0] == '!' || line[0] == '[' || line[0] == ';') return false;

    // Strip inline '#' comment
    size_t commentPos = line.find('#');
    if (commentPos != std::string_view::npos) {
        line = line.substr(0, commentPos);
    }
    while (!line.empty() && isWhitespace(line.back())) line.remove_suffix(1);
    if (line.empty()) return false;

    // Adblock rule format: ||domain.com^... or @@||domain.com^
    if (line.size() >= 2 && line[0] == '|' && line[1] == '|') {
        line.remove_prefix(2);
        size_t endPos = line.find_first_of("^/$*? ");
        if (endPos != std::string_view::npos) {
            line = line.substr(0, endPos);
        }
        return normalizeDomain(line, out, outLen);
    }
    if (line.size() >= 2 && line[0] == '@' && line[1] == '@') {
        return false; // Skip allow rules inside blocklist files
    }

    // Split whitespace tokens: handles "0.0.0.0 domain.com" / "127.0.0.1 domain.com" / ":: domain.com"
    size_t sp = line.find_first_of(" \t");
    if (sp != std::string_view::npos) {
        std::string_view first = line.substr(0, sp);
        if (first == "0.0.0.0" || first == "127.0.0.1" || first == "::" || first == "::1") {
            std::string_view rest = line.substr(sp + 1);
            while (!rest.empty() && isWhitespace(rest.front())) rest.remove_prefix(1);
            size_t endToken = rest.find_first_of(" \t");
            if (endToken != std::string_view::npos) {
                rest = rest.substr(0, endToken);
            }
            return normalizeDomain(rest, out, outLen);
        }
        // Take first token if space-separated
        line = first;
    }

    return normalizeDomain(line, out, outLen);
}

void DomainTrie::ensureBuildRoot() noexcept {
    if (buildNodes_.empty()) {
        buildNodes_.emplace_back();
    }
}

uint32_t DomainTrie::splitBuildEdge(uint32_t /*parentIdx*/, uint32_t childIdx, uint32_t splitPos) noexcept {
    const BuildNode orig = buildNodes_[childIdx];
    const uint32_t newMidIdx = static_cast<uint32_t>(buildNodes_.size());
    buildNodes_.emplace_back();

    BuildNode& mid = buildNodes_[newMidIdx];
    mid.edgeOffset = orig.edgeOffset;
    mid.edgeLen = static_cast<uint16_t>(splitPos);
    mid.catMask = 0;
    mid.isEnd = 0;
    mid.nextSiblingEdge = orig.nextSiblingEdge;
    mid.firstChildEdge = childIdx;

    BuildNode& lower = buildNodes_[childIdx];
    lower.edgeOffset = orig.edgeOffset + splitPos;
    lower.edgeLen = static_cast<uint16_t>(orig.edgeLen - splitPos);
    lower.nextSiblingEdge = UINT32_MAX;

    return newMidIdx;
}

bool DomainTrie::insert(std::string_view domain, uint8_t categoryBit) noexcept {
    if (finalized_) return false;
    char norm[256];
    size_t normLen = 0;
    if (!normalizeDomain(domain, norm, normLen)) return false;

    char rev[256];
    reverseInto(norm, normLen, rev);

    ensureBuildRoot();
    uint32_t cur = 0;
    size_t pos = 0;

    while (pos < normLen) {
        const char ch = rev[pos];
        uint32_t prevSib = UINT32_MAX;
        uint32_t child = buildNodes_[cur].firstChildEdge;
        bool foundChild = false;

        while (child != UINT32_MAX) {
            const uint32_t eOff = buildNodes_[child].edgeOffset;
            const uint16_t eLen = buildNodes_[child].edgeLen;
            if (eLen > 0 && buildEdges_[eOff] == ch) {
                foundChild = true;
                break;
            }
            prevSib = child;
            child = buildNodes_[child].nextSiblingEdge;
        }

        if (!foundChild) {
            // Append new leaf node
            const uint32_t newOff = static_cast<uint32_t>(buildEdges_.size());
            const uint16_t rem = static_cast<uint16_t>(normLen - pos);
            buildEdges_.insert(buildEdges_.end(), rev + pos, rev + normLen);

            const uint32_t leafIdx = static_cast<uint32_t>(buildNodes_.size());
            BuildNode leaf;
            leaf.edgeOffset = newOff;
            leaf.edgeLen = rem;
            leaf.catMask = categoryBit;
            leaf.isEnd = 1;
            leaf.firstChildEdge = UINT32_MAX;
            leaf.nextSiblingEdge = buildNodes_[cur].firstChildEdge;
            buildNodes_.push_back(leaf);
            buildNodes_[cur].firstChildEdge = leafIdx;
            ++domainCount_;
            return true;
        }

        // Compare remaining characters along matched edge
        const uint32_t eOff = buildNodes_[child].edgeOffset;
        const uint16_t eLen = buildNodes_[child].edgeLen;
        uint32_t k = 1;
        while (k < eLen && (pos + k) < normLen && buildEdges_[eOff + k] == rev[pos + k]) {
            ++k;
        }

        if (k < eLen) {
            // Split existing edge at k
            const uint32_t midIdx = splitBuildEdge(cur, child, k);
            if (prevSib == UINT32_MAX) {
                buildNodes_[cur].firstChildEdge = midIdx;
            } else {
                buildNodes_[prevSib].nextSiblingEdge = midIdx;
            }

            pos += k;
            if (pos == normLen) {
                buildNodes_[midIdx].isEnd = 1;
                buildNodes_[midIdx].catMask |= categoryBit;
                ++domainCount_;
                return true;
            }

            // Attach new branch under midIdx
            const uint32_t newOff = static_cast<uint32_t>(buildEdges_.size());
            const uint16_t rem = static_cast<uint16_t>(normLen - pos);
            buildEdges_.insert(buildEdges_.end(), rev + pos, rev + normLen);

            const uint32_t leafIdx = static_cast<uint32_t>(buildNodes_.size());
            BuildNode leaf;
            leaf.edgeOffset = newOff;
            leaf.edgeLen = rem;
            leaf.catMask = categoryBit;
            leaf.isEnd = 1;
            leaf.firstChildEdge = UINT32_MAX;
            leaf.nextSiblingEdge = buildNodes_[midIdx].firstChildEdge;
            buildNodes_.push_back(leaf);
            buildNodes_[midIdx].firstChildEdge = leafIdx;
            ++domainCount_;
            return true;
        }

        // Consumed entire edge; continue deeper
        pos += eLen;
        cur = child;
    }

    if (!buildNodes_[cur].isEnd) {
        buildNodes_[cur].isEnd = 1;
        ++domainCount_;
    }
    buildNodes_[cur].catMask |= categoryBit;
    return true;
}

bool DomainTrie::insertRawLine(std::string_view line, uint8_t categoryBit) noexcept {
    if (finalized_) return false;
    char norm[256];
    size_t normLen = 0;
    if (!parseHostsLine(line, norm, normLen)) return false;
    return insert(std::string_view(norm, normLen), categoryBit);
}

size_t DomainTrie::loadTextBuffer(const char* data, size_t len, uint8_t categoryBit) noexcept {
    if (finalized_ || data == nullptr || len == 0) return 0;
    size_t added = 0;
    size_t lineStart = 0;
    for (size_t i = 0; i <= len; ++i) {
        if (i == len || data[i] == '\n') {
            std::string_view line(data + lineStart, i - lineStart);
            if (insertRawLine(line, categoryBit)) {
                ++added;
            }
            lineStart = i + 1;
        }
    }
    return added;
}

void DomainTrie::finalize() noexcept {
    if (finalized_) return;
    finalized_ = true;

    if (buildNodes_.empty()) {
        return;
    }

    frozenNodes_.reserve(buildNodes_.size());
    frozenEdges_ = buildEdges_;
    frozenNodes_.resize(buildNodes_.size());
    frozenChildren_.reserve(buildNodes_.size());

    // BFS remap so sibling slices in frozenChildren_ are contiguous and sorted by firstByte
    std::vector<uint32_t> tempChildren;
    for (size_t i = 0; i < buildNodes_.size(); ++i) {
        const BuildNode& bn = buildNodes_[i];
        FrozenNode& fn = frozenNodes_[i];
        fn.edgeOffset = bn.edgeOffset;
        fn.edgeLen = bn.edgeLen;
        fn.catMask = bn.catMask;
        fn.flags = bn.isEnd ? 1u : 0u;
        fn.firstByte = (bn.edgeLen > 0) ? static_cast<uint8_t>(frozenEdges_[bn.edgeOffset]) : 0u;

        tempChildren.clear();
        uint32_t c = bn.firstChildEdge;
        while (c != UINT32_MAX) {
            tempChildren.push_back(c);
            c = buildNodes_[c].nextSiblingEdge;
        }

        if (!tempChildren.empty()) {
            std::sort(tempChildren.begin(), tempChildren.end(), [this](uint32_t a, uint32_t b) {
                return static_cast<uint8_t>(frozenEdges_[buildNodes_[a].edgeOffset]) <
                       static_cast<uint8_t>(frozenEdges_[buildNodes_[b].edgeOffset]);
            });
            fn.firstChild = static_cast<uint32_t>(frozenChildren_.size());
            fn.childCount = static_cast<uint16_t>(tempChildren.size());
            frozenChildren_.insert(frozenChildren_.end(), tempChildren.begin(), tempChildren.end());
        } else {
            fn.firstChild = 0;
            fn.childCount = 0;
        }
    }

    // Free mutable build memory completely
    std::vector<BuildNode>().swap(buildNodes_);
    std::vector<char>().swap(buildEdges_);
    frozenNodes_.shrink_to_fit();
    frozenEdges_.shrink_to_fit();
    frozenChildren_.shrink_to_fit();
}

TrieMatch DomainTrie::match(std::string_view queryDomain, uint8_t activeShieldMask) const noexcept {
    TrieMatch result;
    if (!finalized_ || frozenNodes_.empty()) return result;

    // Trim trailing dot and lowercase into stack buffer
    while (!queryDomain.empty() && queryDomain.back() == '.') queryDomain.remove_suffix(1);
    if (queryDomain.empty() || queryDomain.size() > 253) return result;

    const size_t qLen = queryDomain.size();
    char rev[256];
    for (size_t i = 0; i < qLen; ++i) {
        rev[i] = toLowerAscii(queryDomain[qLen - 1 - i]);
    }

    uint32_t cur = 0;
    size_t pos = 0;

    uint8_t deepestOverrideCat = 0;
    size_t deepestOverrideDepth = 0;
    bool hasOverride = false;
    uint8_t shieldHitMask = 0;

    while (pos < qLen) {
        const FrozenNode& node = frozenNodes_[cur];
        if (node.childCount == 0) break;

        const uint8_t target = static_cast<uint8_t>(rev[pos]);
        // Binary search children sorted by firstByte
        uint32_t lo = 0;
        uint32_t hi = node.childCount;
        uint32_t matchedChild = UINT32_MAX;

        while (lo < hi) {
            const uint32_t mid = lo + ((hi - lo) >> 1);
            const uint32_t candIdx = frozenChildren_[node.firstChild + mid];
            const uint8_t fb = frozenNodes_[candIdx].firstByte;
            if (fb < target) {
                lo = mid + 1;
            } else if (fb > target) {
                hi = mid;
            } else {
                matchedChild = candIdx;
                break;
            }
        }

        if (matchedChild == UINT32_MAX) break;

        const FrozenNode& child = frozenNodes_[matchedChild];
        if (pos + child.edgeLen > qLen) break;

        const char* edgePtr = frozenEdges_.data() + child.edgeOffset;
        bool edgeMatch = true;
        for (uint16_t k = 1; k < child.edgeLen; ++k) {
            if (edgePtr[k] != rev[pos + k]) {
                edgeMatch = false;
                break;
            }
        }
        if (!edgeMatch) break;

        pos += child.edgeLen;
        cur = matchedChild;

        // Label-boundary guard: match only on exact end OR '.' boundary
        if ((child.flags & 1u) != 0 && (pos == qLen || rev[pos] == '.')) {
            const uint8_t m = child.catMask;
            if ((m & CAT_USER_ALLOW) != 0) {
                hasOverride = true;
                deepestOverrideCat = CAT_USER_ALLOW;
                deepestOverrideDepth = pos;
            } else if ((m & CAT_USER_BLOCK) != 0) {
                hasOverride = true;
                deepestOverrideCat = CAT_USER_BLOCK;
                deepestOverrideDepth = pos;
            }
            shieldHitMask |= static_cast<uint8_t>(m & SHIELD_ALL_MASK);
        }
    }

    (void)deepestOverrideDepth;
    result.matchedShieldMask = shieldHitMask;

    if (hasOverride) {
        if (deepestOverrideCat == CAT_USER_ALLOW) {
            result.isExplicitAllow = true;
            result.isBlocked = false;
            result.effectiveCategory = CAT_USER_ALLOW;
            return result;
        }
        result.isExplicitBlock = true;
        result.isBlocked = true;
        result.effectiveCategory = CAT_USER_BLOCK;
        return result;
    }

    const uint8_t activeHit = static_cast<uint8_t>(shieldHitMask & activeShieldMask);
    if (activeHit != 0) {
        result.isBlocked = true;
        // Pick highest-priority shield category for display
        if (activeHit & CAT_MALWARE) result.effectiveCategory = CAT_MALWARE;
        else if (activeHit & CAT_SOCIAL) result.effectiveCategory = CAT_SOCIAL;
        else if (activeHit & CAT_ADS) result.effectiveCategory = CAT_ADS;
        else if (activeHit & CAT_TRACKERS) result.effectiveCategory = CAT_TRACKERS;
        else if (activeHit & CAT_OEM) result.effectiveCategory = CAT_OEM;
    }
    return result;
}

} // namespace netpulse

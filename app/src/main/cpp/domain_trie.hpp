#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>
#include "common_types.hpp"

namespace netpulse {

struct TrieMatch {
    uint8_t matchedShieldMask = 0; // OR of matched shield categories (bits 0..3)
    uint8_t effectiveCategory = 0;
    bool isBlocked = false;
    bool isExplicitAllow = false;
    bool isExplicitBlock = false;
};

// Reverse-domain compressed radix trie stored in a flat memory arena.
// Build phase inserts into mutable compact nodes; finalize() freezes into a
// dense read-only CSR-like layout (~16 bytes/node, zero pointers).
class DomainTrie {
public:
    DomainTrie() = default;

    // Inserts a normalized domain (or raw line like "0.0.0.0 ads.example.com" via insertRawLine).
    bool insert(std::string_view domain, uint8_t categoryBit) noexcept;
    bool insertRawLine(std::string_view line, uint8_t categoryBit) noexcept;

    // Loads plain text lines (hosts / Adblock / bare domain format).
    size_t loadTextBuffer(const char* data, size_t len, uint8_t categoryBit) noexcept;

    // Compacts mutable tree into immutable lookup arena. Must be called before match().
    void finalize() noexcept;

    // Matches queryDomain against active shieldMask + user allow/block overrides.
    // Thread-safe after finalize(), zero heap allocation.
    TrieMatch match(std::string_view queryDomain, uint8_t activeShieldMask) const noexcept;

    size_t domainCount() const noexcept { return domainCount_; }
    size_t nodeCount() const noexcept { return frozenNodes_.size(); }
    size_t memoryBytes() const noexcept {
        return frozenNodes_.capacity() * sizeof(FrozenNode) +
               frozenEdges_.capacity() * sizeof(char) +
               frozenChildren_.capacity() * sizeof(uint32_t);
    }

    // Normalizes a hostname or hosts-file line into lowercase ASCII without trailing dot.
    // Returns false if invalid, empty, IP literal, or localhost.
    static bool normalizeDomain(std::string_view raw, char out[256], size_t& outLen) noexcept;
    static bool parseHostsLine(std::string_view line, char out[256], size_t& outLen) noexcept;

private:
    struct BuildNode {
        uint32_t edgeOffset = 0;
        uint16_t edgeLen = 0;
        uint8_t catMask = 0;
        uint8_t isEnd = 0;
        uint32_t firstChildEdge = UINT32_MAX;
        uint32_t nextSiblingEdge = UINT32_MAX;
    };

    struct FrozenNode {
        uint32_t edgeOffset = 0;
        uint32_t firstChild = 0;
        uint16_t edgeLen = 0;
        uint16_t childCount = 0;
        uint8_t catMask = 0;
        uint8_t firstByte = 0;
        uint8_t flags = 0; // bit 0: isEnd
        uint8_t pad = 0;
    };

    static_assert(sizeof(FrozenNode) == 16, "FrozenNode must stay 16 bytes");

    void ensureBuildRoot() noexcept;
    uint32_t splitBuildEdge(uint32_t parentIdx, uint32_t childEdgeIdx, uint32_t splitPos) noexcept;

    std::vector<BuildNode> buildNodes_;
    std::vector<char> buildEdges_;

    std::vector<FrozenNode> frozenNodes_;
    std::vector<char> frozenEdges_;
    std::vector<uint32_t> frozenChildren_;

    size_t domainCount_ = 0;
    bool finalized_ = false;
};

} // namespace netpulse

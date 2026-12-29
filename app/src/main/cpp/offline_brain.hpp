#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>
#include "mmap_file.hpp"

namespace netpulse {

// Bit flags stored in FrozenNode::tierFlags inside rules_tiered.bin (NPR2)
static constexpr uint8_t TIER_BIT_0_ALLOW = 1u << 0;
static constexpr uint8_t TIER_BIT_1_BLOCK = 1u << 1;
static constexpr uint8_t TIER_BIT_2_TRACKER = 1u << 2;
static constexpr uint8_t TIER_BIT_3_AGGRESSIVE = 1u << 3;
static constexpr uint8_t TIER_BIT_CDN_SKIP = 1u << 4;
static constexpr uint8_t TIER_BIT_OS_PUSH = 1u << 5;
static constexpr uint8_t TIER_BIT_IS_END = 1u << 6;
static constexpr uint8_t TIER_BIT_OCSP_CRL = 1u << 7;

// Package metadata flags packed into bits 12..15 of EntityPkgEntry::entityAndFlags
static constexpr uint8_t PKG_FLAG_PREFIX = 1u << 0;
static constexpr uint8_t PKG_FLAG_CRITICAL = 1u << 1;
static constexpr uint8_t PKG_FLAG_CLOUD_BACKUP = 1u << 2;
static constexpr uint8_t PKG_FLAG_MEDIA_COMMS = 1u << 3;

// ASN organization category IDs in asn_ip.bin (NPA2)
enum AsnOrgCategory : uint8_t {
    ASN_CAT_UNKNOWN = 0,
    ASN_CAT_CLOUD_CDN = 1,
    ASN_CAT_BIG_TECH = 2,
    ASN_CAT_AD_NETWORK = 3,
    ASN_CAT_ISP_MOBILE = 4,
    ASN_CAT_HOSTING_VPS = 5,
    ASN_CAT_TRACKER = 6,
    ASN_CAT_PAYMENTS = 7,
    ASN_CAT_SOCIAL = 8,
    ASN_CAT_MESSAGING = 9,
};

struct TieredMatch {
    uint8_t tierFlags = 0;
    uint8_t catMask = 0;

    bool isTier0Allow() const noexcept { return (tierFlags & (TIER_BIT_0_ALLOW | TIER_BIT_OCSP_CRL)) != 0; }
    bool isTier1Block() const noexcept { return (tierFlags & TIER_BIT_1_BLOCK) != 0; }
    bool isTier2Tracker() const noexcept { return (tierFlags & TIER_BIT_2_TRACKER) != 0; }
    bool isTier3Aggressive() const noexcept { return (tierFlags & TIER_BIT_3_AGGRESSIVE) != 0; }
    bool isCdnSkip() const noexcept { return (tierFlags & TIER_BIT_CDN_SKIP) != 0; }
    bool isOsPush() const noexcept { return (tierFlags & TIER_BIT_OS_PUSH) != 0; }
    bool isOcsp() const noexcept { return (tierFlags & TIER_BIT_OCSP_CRL) != 0; }

    // Highest priority tier code (0..3) or 0xFF if unlisted
    uint8_t highestTier() const noexcept {
        if (isTier0Allow()) return 0;
        if (isTier1Block()) return 1;
        if (isTier2Tracker()) return 2;
        if (isTier3Aggressive()) return 3;
        return 0xFFu;
    }
};

struct PkgEntityInfo {
    uint16_t entityId = 0;
    uint8_t flags = 0;
    bool isCritical() const noexcept { return (flags & PKG_FLAG_CRITICAL) != 0; }
    bool isCloudBackup() const noexcept { return (flags & PKG_FLAG_CLOUD_BACKUP) != 0; }
    bool isMediaOrComms() const noexcept { return (flags & PKG_FLAG_MEDIA_COMMS) != 0; }
};

struct AsnInfo {
    uint16_t orgIdx = 0;
    uint32_t asn = 0;
    uint8_t orgCat = ASN_CAT_UNKNOWN;
    const char* name = "Unknown Network";
};

class TieredRulesMap {
public:
    bool mapFd(int fd, int64_t off, int64_t len) noexcept;
    bool mapPath(const char* path) noexcept;
    void unmap() noexcept;

    bool isLoaded() const noexcept { return loaded_; }
    uint32_t totalDomains() const noexcept { return totalDomains_; }
    uint32_t nodeCount() const noexcept { return nodeCount_; }
    uint32_t tier0Count() const noexcept { return tier0Count_; }
    uint32_t tier1Count() const noexcept { return tier1Count_; }
    uint32_t tier2Count() const noexcept { return tier2Count_; }
    uint32_t tier3Count() const noexcept { return tier3Count_; }
    uint32_t cdnSkipCount() const noexcept { return cdnSkipCount_; }
    size_t mappedBytes() const noexcept { return file_.size(); }

    // Zero-alloc O(k) reverse-domain radix trie match
    TieredMatch match(std::string_view domain) const noexcept;

private:
    struct __attribute__((packed)) FrozenNode {
        uint32_t edgeOffset;
        uint32_t firstChild;
        uint16_t edgeLen;
        uint16_t childCount;
        uint8_t catMask;
        uint8_t firstByte;
        uint8_t tierFlags;
        uint8_t pad;
    };
    static_assert(sizeof(FrozenNode) == 16, "FrozenNode must be 16 bytes");

    bool initFromMapped() noexcept;

    MmapFile file_;
    bool loaded_ = false;
    const FrozenNode* nodes_ = nullptr;
    const char* edges_ = nullptr;
    const uint32_t* children_ = nullptr;
    uint32_t totalDomains_ = 0;
    uint32_t nodeCount_ = 0;
    uint32_t edgesSize_ = 0;
    uint32_t childrenCount_ = 0;
    uint32_t tier0Count_ = 0;
    uint32_t tier1Count_ = 0;
    uint32_t tier2Count_ = 0;
    uint32_t tier3Count_ = 0;
    uint32_t cdnSkipCount_ = 0;
};

class EntityGraphMap {
public:
    bool mapFd(int fd, int64_t off, int64_t len) noexcept;
    bool mapPath(const char* path) noexcept;
    void unmap() noexcept;

    bool isLoaded() const noexcept { return loaded_; }
    uint32_t entityCount() const noexcept { return entityCount_; }
    uint32_t domainCount() const noexcept { return domainCount_; }
    size_t mappedBytes() const noexcept { return file_.size(); }

    const char* entityName(uint16_t entityId) const noexcept;
    void extractEtld1(std::string_view domain, char out[256], size_t& outLen) const noexcept;
    uint16_t lookupDomainEntity(std::string_view domain) const noexcept;
    PkgEntityInfo lookupPackage(std::string_view pkgName) const noexcept;

    // Checks curated entity ownership AND dynamic reversed-package heuristic matching
    bool isFirstParty(
        uint16_t callerEntity,
        std::string_view callerPkg,
        std::string_view domain,
        uint16_t& outDomainEntity
    ) const noexcept;

    static bool isFirstPartyHeuristic(std::string_view callerPkg, std::string_view etld1) noexcept;

private:
    struct __attribute__((packed)) HashEntry {
        uint64_t hash64;
        uint32_t strOff;
        uint16_t strLen;
        uint16_t val16;
    };
    static_assert(sizeof(HashEntry) == 16, "HashEntry must be 16 bytes");

    bool initFromMapped() noexcept;
    bool hasPsl(std::string_view suffix) const noexcept;
    const HashEntry* findByHash(const HashEntry* arr, uint32_t count, std::string_view key) const noexcept;
    std::string_view poolStr(uint32_t off, uint16_t len) const noexcept;

    MmapFile file_;
    bool loaded_ = false;
    const uint32_t* entityNameOffs_ = nullptr;
    const HashEntry* psl_ = nullptr;
    const HashEntry* domains_ = nullptr;
    const HashEntry* exactPkgs_ = nullptr;
    const HashEntry* prefixPkgs_ = nullptr;
    const char* strPool_ = nullptr;
    uint32_t entityCount_ = 0;
    uint32_t pslCount_ = 0;
    uint32_t domainCount_ = 0;
    uint32_t exactPkgCount_ = 0;
    uint32_t prefixPkgCount_ = 0;
    uint32_t strPoolSize_ = 0;
};

class AsnIpMap {
public:
    bool mapFd(int fd, int64_t off, int64_t len) noexcept;
    bool mapPath(const char* path) noexcept;
    void unmap() noexcept;

    bool isLoaded() const noexcept { return loaded_; }
    uint32_t orgCount() const noexcept { return orgCount_; }
    uint32_t v4Count() const noexcept { return v4Count_; }
    uint32_t v6Count() const noexcept { return v6Count_; }
    size_t mappedBytes() const noexcept { return file_.size(); }

    AsnInfo lookup(const uint8_t rawIp[16], bool isIpv6) const noexcept;
    AsnInfo getOrg(uint16_t orgIdx) const noexcept;

private:
    struct __attribute__((packed)) AsnOrg {
        uint32_t asn;
        uint32_t nameOff;
        uint16_t nameLen;
        uint8_t orgCat;
        uint8_t pad;
    };
    static_assert(sizeof(AsnOrg) == 12, "AsnOrg must be 12 bytes");

    struct __attribute__((packed)) AsnV4Range {
        uint32_t startBe;
        uint32_t endBe;
        uint32_t orgIdx;
        uint32_t pad;
    };
    static_assert(sizeof(AsnV4Range) == 16, "AsnV4Range must be 16 bytes");

    struct __attribute__((packed)) AsnV6Range {
        uint8_t start[16];
        uint8_t end[16];
        uint32_t orgIdx;
        uint32_t pad;
    };
    static_assert(sizeof(AsnV6Range) == 40, "AsnV6Range must be 40 bytes");

    bool initFromMapped() noexcept;

    MmapFile file_;
    bool loaded_ = false;
    const AsnOrg* orgs_ = nullptr;
    const AsnV4Range* v4_ = nullptr;
    const AsnV6Range* v6_ = nullptr;
    const char* strPool_ = nullptr;
    uint32_t orgCount_ = 0;
    uint32_t v4Count_ = 0;
    uint32_t v6Count_ = 0;
    uint32_t strPoolSize_ = 0;
};

} // namespace netpulse

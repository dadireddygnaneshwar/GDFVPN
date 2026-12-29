#include "offline_brain.hpp"

#include <algorithm>
#include <cstring>

namespace netpulse {

namespace {

constexpr uint32_t kMagicRules = 0x3252504Eu;  // "NPR2" LE
constexpr uint32_t kMagicEntity = 0x3245504Eu; // "NPE2" LE
constexpr uint32_t kMagicAsn = 0x3241504Eu;    // "NPA2" LE

inline uint32_t readU32Le(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint32_t readU32BeLocal(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline char toLowerAscii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

inline uint64_t hashExactFnv1a64(std::string_view s) noexcept {
    uint64_t h = 14695981039346656037ull;
    for (char c : s) {
        h ^= static_cast<uint8_t>(c);
        h *= 1099511628211ull;
    }
    return h;
}

inline bool iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (toLowerAscii(a[i]) != toLowerAscii(b[i])) return false;
    }
    return true;
}

inline bool isGenericToken(std::string_view t) noexcept {
    static constexpr std::string_view kStop[] = {
        "com", "org", "net", "app", "dev", "www", "api", "cdn", "ind", "gov",
        "edu", "mil", "int", "android", "mobile", "client", "official", "lite",
        "beta", "pro", "free", "plus", "music", "news", "india", "global", "prod",
        "release", "core", "service", "services", "media", "video", "photo",
        "photos", "wallet", "money", "bank", "shop", "store", "home", "chat",
        "mail", "cloud", "drive", "maps", "search", "login", "auth", "live",
        "play", "game", "games", "apps", "user", "main", "data", "tech", "soft",
        "info", "online", "digital", "smart", "secure", "payments", "payment"
    };
    for (auto s : kStop) {
        if (iequals(t, s)) return true;
    }
    return false;
}

inline size_t normalizeDomainLocal(std::string_view raw, char out[256]) noexcept {
    while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t' || raw.front() == '\r' || raw.front() == '\n')) {
        raw.remove_prefix(1);
    }
    while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t' || raw.back() == '\r' || raw.back() == '\n' || raw.back() == '.')) {
        raw.remove_suffix(1);
    }
    if (raw.empty() || raw.size() > 253) return 0;
    for (size_t i = 0; i < raw.size(); ++i) {
        out[i] = toLowerAscii(raw[i]);
    }
    out[raw.size()] = '\0';
    return raw.size();
}

} // namespace

// ==================== TieredRulesMap (NPR2) ====================

bool TieredRulesMap::mapFd(int fd, int64_t off, int64_t len) noexcept {
    unmap();
    if (!file_.mapFdRange(fd, off, len)) return false;
    if (!initFromMapped()) {
        unmap();
        return false;
    }
    return true;
}

bool TieredRulesMap::mapPath(const char* path) noexcept {
    unmap();
    if (!file_.mapFilePath(path)) return false;
    if (!initFromMapped()) {
        unmap();
        return false;
    }
    return true;
}

void TieredRulesMap::unmap() noexcept {
    file_.unmap();
    loaded_ = false;
    nodes_ = nullptr;
    edges_ = nullptr;
    children_ = nullptr;
    totalDomains_ = nodeCount_ = edgesSize_ = childrenCount_ = 0;
    tier0Count_ = tier1Count_ = tier2Count_ = tier3Count_ = cdnSkipCount_ = 0;
}

bool TieredRulesMap::initFromMapped() noexcept {
    const uint8_t* base = file_.data();
    const size_t sz = file_.size();
    if (sz < 64) return false;
    if (readU32Le(base) != kMagicRules || readU32Le(base + 4) != 2u) return false;

    totalDomains_ = readU32Le(base + 8);
    nodeCount_ = readU32Le(base + 12);
    const uint32_t nodesOff = readU32Le(base + 16);
    const uint32_t edgesOff = readU32Le(base + 20);
    edgesSize_ = readU32Le(base + 24);
    const uint32_t childrenOff = readU32Le(base + 28);
    childrenCount_ = readU32Le(base + 32);
    tier0Count_ = readU32Le(base + 36);
    tier1Count_ = readU32Le(base + 40);
    tier2Count_ = readU32Le(base + 44);
    tier3Count_ = readU32Le(base + 48);
    cdnSkipCount_ = readU32Le(base + 52);
    const uint32_t totalSize = readU32Le(base + 60);

    if (totalSize > sz || nodeCount_ == 0) return false;
    if (uint64_t(nodesOff) + uint64_t(nodeCount_) * sizeof(FrozenNode) > sz) return false;
    if (uint64_t(edgesOff) + uint64_t(edgesSize_) > sz) return false;
    if (uint64_t(childrenOff) + uint64_t(childrenCount_) * sizeof(uint32_t) > sz) return false;

    nodes_ = reinterpret_cast<const FrozenNode*>(base + nodesOff);
    edges_ = reinterpret_cast<const char*>(base + edgesOff);
    children_ = reinterpret_cast<const uint32_t*>(base + childrenOff);
    loaded_ = true;
    return true;
}

TieredMatch TieredRulesMap::match(std::string_view domain) const noexcept {
    TieredMatch out{};
    if (!loaded_ || domain.empty()) return out;

    char norm[256];
    const size_t normLen = normalizeDomainLocal(domain, norm);
    if (normLen == 0) return out;

    char rev[256];
    for (size_t i = 0; i < normLen; ++i) {
        rev[i] = norm[normLen - 1 - i];
    }

    uint32_t cur = 0;
    size_t pos = 0;
    while (pos < normLen) {
        const FrozenNode& node = nodes_[cur];
        if (node.childCount == 0) break;
        if (uint64_t(node.firstChild) + uint64_t(node.childCount) > childrenCount_) break;

        const uint8_t target = static_cast<uint8_t>(rev[pos]);
        int lo = 0;
        int hi = static_cast<int>(node.childCount) - 1;
        uint32_t foundIdx = UINT32_MAX;
        while (lo <= hi) {
            const int mid = lo + ((hi - lo) >> 1);
            const uint32_t childNodeIdx = children_[node.firstChild + static_cast<uint32_t>(mid)];
            if (childNodeIdx >= nodeCount_) break;
            const uint8_t fb = nodes_[childNodeIdx].firstByte;
            if (fb == target) {
                foundIdx = childNodeIdx;
                break;
            }
            if (fb < target) lo = mid + 1;
            else hi = mid - 1;
        }
        if (foundIdx == UINT32_MAX) break;

        const FrozenNode& child = nodes_[foundIdx];
        if (uint64_t(child.edgeOffset) + uint64_t(child.edgeLen) > edgesSize_) break;
        if (pos + child.edgeLen > normLen) break;
        if (std::memcmp(edges_ + child.edgeOffset, rev + pos, child.edgeLen) != 0) break;

        pos += child.edgeLen;
        cur = foundIdx;
        if ((child.tierFlags & TIER_BIT_IS_END) != 0) {
            if (pos == normLen || rev[pos] == '.') {
                out.tierFlags |= child.tierFlags;
                out.catMask |= child.catMask;
            }
        }
    }
    return out;
}

// ==================== EntityGraphMap (NPE2) ====================

bool EntityGraphMap::mapFd(int fd, int64_t off, int64_t len) noexcept {
    unmap();
    if (!file_.mapFdRange(fd, off, len)) return false;
    if (!initFromMapped()) {
        unmap();
        return false;
    }
    return true;
}

bool EntityGraphMap::mapPath(const char* path) noexcept {
    unmap();
    if (!file_.mapFilePath(path)) return false;
    if (!initFromMapped()) {
        unmap();
        return false;
    }
    return true;
}

void EntityGraphMap::unmap() noexcept {
    file_.unmap();
    loaded_ = false;
    entityNameOffs_ = nullptr;
    psl_ = domains_ = exactPkgs_ = prefixPkgs_ = nullptr;
    strPool_ = nullptr;
    entityCount_ = pslCount_ = domainCount_ = exactPkgCount_ = prefixPkgCount_ = strPoolSize_ = 0;
}

bool EntityGraphMap::initFromMapped() noexcept {
    const uint8_t* base = file_.data();
    const size_t sz = file_.size();
    if (sz < 64) return false;
    if (readU32Le(base) != kMagicEntity || readU32Le(base + 4) != 2u) return false;

    entityCount_ = readU32Le(base + 8);
    const uint32_t entNamesOff = readU32Le(base + 12);
    pslCount_ = readU32Le(base + 16);
    const uint32_t pslOff = readU32Le(base + 20);
    domainCount_ = readU32Le(base + 24);
    const uint32_t domOff = readU32Le(base + 28);
    exactPkgCount_ = readU32Le(base + 32);
    const uint32_t exactPkgOff = readU32Le(base + 36);
    prefixPkgCount_ = readU32Le(base + 40);
    const uint32_t prefixPkgOff = readU32Le(base + 44);
    const uint32_t poolOff = readU32Le(base + 48);
    strPoolSize_ = readU32Le(base + 52);
    const uint32_t totalSize = readU32Le(base + 60);

    if (totalSize > sz) return false;
    if (uint64_t(entNamesOff) + uint64_t(entityCount_) * sizeof(uint32_t) > sz) return false;
    if (uint64_t(pslOff) + uint64_t(pslCount_) * sizeof(HashEntry) > sz) return false;
    if (uint64_t(domOff) + uint64_t(domainCount_) * sizeof(HashEntry) > sz) return false;
    if (uint64_t(exactPkgOff) + uint64_t(exactPkgCount_) * sizeof(HashEntry) > sz) return false;
    if (uint64_t(prefixPkgOff) + uint64_t(prefixPkgCount_) * sizeof(HashEntry) > sz) return false;
    if (uint64_t(poolOff) + uint64_t(strPoolSize_) > sz) return false;

    entityNameOffs_ = reinterpret_cast<const uint32_t*>(base + entNamesOff);
    psl_ = reinterpret_cast<const HashEntry*>(base + pslOff);
    domains_ = reinterpret_cast<const HashEntry*>(base + domOff);
    exactPkgs_ = reinterpret_cast<const HashEntry*>(base + exactPkgOff);
    prefixPkgs_ = reinterpret_cast<const HashEntry*>(base + prefixPkgOff);
    strPool_ = reinterpret_cast<const char*>(base + poolOff);
    loaded_ = true;
    return true;
}

std::string_view EntityGraphMap::poolStr(uint32_t off, uint16_t len) const noexcept {
    if (strPool_ == nullptr || uint64_t(off) + uint64_t(len) > strPoolSize_) return {};
    return std::string_view(strPool_ + off, len);
}

const char* EntityGraphMap::entityName(uint16_t entityId) const noexcept {
    if (!loaded_ || entityId >= entityCount_) return "Unknown";
    const uint32_t off = entityNameOffs_[entityId];
    if (off >= strPoolSize_) return "Unknown";
    return strPool_ + off;
}

const EntityGraphMap::HashEntry* EntityGraphMap::findByHash(
    const HashEntry* arr,
    uint32_t count,
    std::string_view key
) const noexcept {
    if (arr == nullptr || count == 0 || key.empty()) return nullptr;
    const uint64_t h = hashExactFnv1a64(key);
    uint32_t lo = 0;
    uint32_t hi = count;
    while (lo < hi) {
        const uint32_t mid = lo + ((hi - lo) >> 1);
        if (arr[mid].hash64 < h) lo = mid + 1;
        else hi = mid;
    }
    for (uint32_t i = lo; i < count && arr[i].hash64 == h; ++i) {
        if (poolStr(arr[i].strOff, arr[i].strLen) == key) {
            return &arr[i];
        }
    }
    return nullptr;
}

bool EntityGraphMap::hasPsl(std::string_view suffix) const noexcept {
    if (!loaded_) return false;
    return findByHash(psl_, pslCount_, suffix) != nullptr;
}

void EntityGraphMap::extractEtld1(std::string_view domain, char out[256], size_t& outLen) const noexcept {
    char norm[256];
    const size_t n = normalizeDomainLocal(domain, norm);
    if (n == 0) {
        out[0] = '\0';
        outLen = 0;
        return;
    }

    // Collect dot positions from right to left (max 4 labels needed for multi-label PSL)
    size_t labelStarts[6]{};
    size_t labelCount = 0;
    size_t end = n;
    for (size_t i = n; i > 0; --i) {
        if (norm[i - 1] == '.') {
            if (labelCount < 6) labelStarts[labelCount++] = i;
            end = i - 1;
        }
    }
    (void)end;
    if (labelCount == 0) {
        std::memcpy(out, norm, n + 1);
        outLen = n;
        return;
    }
    // Single-dot domain: already eTLD+1
    if (labelCount == 1) {
        std::memcpy(out, norm, n + 1);
        outLen = n;
        return;
    }

    // Check longest multi-label public suffix (3-label then 2-label)
    size_t startIdx = labelStarts[1]; // default: 2-label eTLD+1
    if (labelCount >= 3) {
        const std::string_view last3(norm + labelStarts[2], n - labelStarts[2]);
        if (hasPsl(last3)) {
            startIdx = (labelCount >= 4) ? labelStarts[3] : 0;
            const size_t len = n - startIdx;
            std::memcpy(out, norm + startIdx, len);
            out[len] = '\0';
            outLen = len;
            return;
        }
    }
    const std::string_view last2(norm + labelStarts[1], n - labelStarts[1]);
    if (hasPsl(last2)) {
        startIdx = (labelCount >= 3) ? labelStarts[2] : 0;
    }
    const size_t len = n - startIdx;
    std::memcpy(out, norm + startIdx, len);
    out[len] = '\0';
    outLen = len;
}

uint16_t EntityGraphMap::lookupDomainEntity(std::string_view domain) const noexcept {
    if (!loaded_ || domain.empty()) return 0;
    char norm[256];
    const size_t normLen = normalizeDomainLocal(domain, norm);
    if (normLen == 0) return 0;

    // 1. Exact domain check (handles entries like digilocker.gov.in if longer)
    if (const auto* e = findByHash(domains_, domainCount_, std::string_view(norm, normLen))) {
        return e->val16;
    }

    // 2. eTLD+1 check via PSL
    char etld1[256];
    size_t etldLen = 0;
    extractEtld1(std::string_view(norm, normLen), etld1, etldLen);
    if (etldLen > 0) {
        if (const auto* e = findByHash(domains_, domainCount_, std::string_view(etld1, etldLen))) {
            return e->val16;
        }
    }

    // 3. Fallback: walk parent labels
    std::string_view cur(norm, normLen);
    while (true) {
        const size_t dot = cur.find('.');
        if (dot == std::string_view::npos) break;
        cur.remove_prefix(dot + 1);
        if (cur.find('.') == std::string_view::npos) break;
        if (const auto* e = findByHash(domains_, domainCount_, cur)) {
            return e->val16;
        }
    }
    return 0;
}

PkgEntityInfo EntityGraphMap::lookupPackage(std::string_view pkgName) const noexcept {
    PkgEntityInfo info{};
    if (!loaded_ || pkgName.empty()) return info;

    if (const auto* e = findByHash(exactPkgs_, exactPkgCount_, pkgName)) {
        info.entityId = static_cast<uint16_t>(e->val16 & 0x0FFFu);
        info.flags = static_cast<uint8_t>((e->val16 >> 12) & 0x0Fu);
        return info;
    }

    for (uint32_t i = 0; i < prefixPkgCount_; ++i) {
        const std::string_view pref = poolStr(prefixPkgs_[i].strOff, prefixPkgs_[i].strLen);
        if (!pref.empty() && pkgName.size() >= pref.size() && pkgName.substr(0, pref.size()) == pref) {
            info.entityId = static_cast<uint16_t>(prefixPkgs_[i].val16 & 0x0FFFu);
            info.flags = static_cast<uint8_t>((prefixPkgs_[i].val16 >> 12) & 0x0Fu);
            return info;
        }
    }
    return info;
}

bool EntityGraphMap::isFirstPartyHeuristic(std::string_view callerPkg, std::string_view etld1) noexcept {
    if (callerPkg.empty() || etld1.empty()) return false;
    // Extract SLD label from etld1 (e.g. "swiggy" from "swiggy.in" or "spotify" from "spotify.com")
    const size_t dot = etld1.find('.');
    if (dot == std::string_view::npos) return false;
    const std::string_view sld = etld1.substr(0, dot);
    if (sld.size() < 4 || isGenericToken(sld)) return false;

    // Walk dot-separated tokens of callerPkg (e.g., "in", "swiggy", "android")
    size_t pos = 0;
    while (pos < callerPkg.size()) {
        size_t next = callerPkg.find('.', pos);
        if (next == std::string_view::npos) next = callerPkg.size();
        const std::string_view tok = callerPkg.substr(pos, next - pos);
        if (tok.size() >= 4 && !isGenericToken(tok) && iequals(tok, sld)) {
            return true;
        }
        pos = next + 1;
    }
    return false;
}

bool EntityGraphMap::isFirstParty(
    uint16_t callerEntity,
    std::string_view callerPkg,
    std::string_view domain,
    uint16_t& outDomainEntity
) const noexcept {
    outDomainEntity = lookupDomainEntity(domain);
    if (callerEntity != 0 && outDomainEntity != 0 && callerEntity == outDomainEntity) {
        return true;
    }
    if (!callerPkg.empty()) {
        char etld1[256];
        size_t etldLen = 0;
        extractEtld1(domain, etld1, etldLen);
        if (etldLen > 0 && isFirstPartyHeuristic(callerPkg, std::string_view(etld1, etldLen))) {
            return true;
        }
    }
    return false;
}

// ==================== AsnIpMap (NPA2) ====================

bool AsnIpMap::mapFd(int fd, int64_t off, int64_t len) noexcept {
    unmap();
    if (!file_.mapFdRange(fd, off, len)) return false;
    if (!initFromMapped()) {
        unmap();
        return false;
    }
    return true;
}

bool AsnIpMap::mapPath(const char* path) noexcept {
    unmap();
    if (!file_.mapFilePath(path)) return false;
    if (!initFromMapped()) {
        unmap();
        return false;
    }
    return true;
}

void AsnIpMap::unmap() noexcept {
    file_.unmap();
    loaded_ = false;
    orgs_ = nullptr;
    v4_ = nullptr;
    v6_ = nullptr;
    strPool_ = nullptr;
    orgCount_ = v4Count_ = v6Count_ = strPoolSize_ = 0;
}

bool AsnIpMap::initFromMapped() noexcept {
    const uint8_t* base = file_.data();
    const size_t sz = file_.size();
    if (sz < 64) return false;
    if (readU32Le(base) != kMagicAsn || readU32Le(base + 4) != 2u) return false;

    orgCount_ = readU32Le(base + 8);
    const uint32_t orgsOff = readU32Le(base + 12);
    v4Count_ = readU32Le(base + 16);
    const uint32_t v4Off = readU32Le(base + 20);
    v6Count_ = readU32Le(base + 24);
    const uint32_t v6Off = readU32Le(base + 28);
    const uint32_t poolOff = readU32Le(base + 32);
    strPoolSize_ = readU32Le(base + 36);
    const uint32_t totalSize = readU32Le(base + 60);

    if (totalSize > sz) return false;
    if (uint64_t(orgsOff) + uint64_t(orgCount_) * sizeof(AsnOrg) > sz) return false;
    if (uint64_t(v4Off) + uint64_t(v4Count_) * sizeof(AsnV4Range) > sz) return false;
    if (uint64_t(v6Off) + uint64_t(v6Count_) * sizeof(AsnV6Range) > sz) return false;
    if (uint64_t(poolOff) + uint64_t(strPoolSize_) > sz) return false;

    orgs_ = reinterpret_cast<const AsnOrg*>(base + orgsOff);
    v4_ = reinterpret_cast<const AsnV4Range*>(base + v4Off);
    v6_ = reinterpret_cast<const AsnV6Range*>(base + v6Off);
    strPool_ = reinterpret_cast<const char*>(base + poolOff);
    loaded_ = true;
    return true;
}

AsnInfo AsnIpMap::getOrg(uint16_t orgIdx) const noexcept {
    AsnInfo out{};
    if (!loaded_ || orgIdx >= orgCount_) return out;
    const AsnOrg& o = orgs_[orgIdx];
    out.orgIdx = orgIdx;
    out.asn = o.asn;
    out.orgCat = o.orgCat;
    out.name = (o.nameOff < strPoolSize_) ? (strPool_ + o.nameOff) : "Unknown Network";
    return out;
}

AsnInfo AsnIpMap::lookup(const uint8_t rawIp[16], bool isIpv6) const noexcept {
    AsnInfo out{};
    if (!loaded_) return out;

    // Normalize IPv4-mapped IPv6 (::ffff:x.x.x.x)
    bool mapped = isIpv6;
    if (mapped) {
        for (int i = 0; i < 10; ++i) {
            if (rawIp[i] != 0) {
                mapped = false;
                break;
            }
        }
        mapped = mapped && rawIp[10] == 0xFFu && rawIp[11] == 0xFFu;
    }

    if (!isIpv6 || mapped) {
        const uint8_t* p = mapped ? (rawIp + 12) : rawIp;
        const uint32_t ipVal = readU32BeLocal(p);
        uint32_t lo = 0;
        uint32_t hi = v4Count_;
        while (lo < hi) {
            const uint32_t mid = lo + ((hi - lo) >> 1);
            if (v4_[mid].startBe <= ipVal) lo = mid + 1;
            else hi = mid;
        }
        if (lo > 0) {
            const AsnV4Range& r = v4_[lo - 1];
            if (ipVal >= r.startBe && ipVal <= r.endBe) {
                return getOrg(static_cast<uint16_t>(r.orgIdx));
            }
        }
        return out;
    }

    uint32_t lo = 0;
    uint32_t hi = v6Count_;
    while (lo < hi) {
        const uint32_t mid = lo + ((hi - lo) >> 1);
        if (std::memcmp(v6_[mid].start, rawIp, 16) <= 0) lo = mid + 1;
        else hi = mid;
    }
    if (lo > 0) {
        const AsnV6Range& r = v6_[lo - 1];
        if (std::memcmp(rawIp, r.start, 16) >= 0 && std::memcmp(rawIp, r.end, 16) <= 0) {
            return getOrg(static_cast<uint16_t>(r.orgIdx));
        }
    }
    return out;
}

} // namespace netpulse

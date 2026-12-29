import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.zip.GZIPInputStream;

/**
 * Deterministic Offline Brain Compiler for NetPulse Guard v2.
 * Compiles curated text/TSV datasets + default_blocklist.gz into pointer-free,
 * 8-byte aligned, little-endian binary tables designed for zero-copy POSIX mmap():
 *   - rules_tiered.bin  (magic NPR2)
 *   - entity_graph.bin  (magic NPE2)
 *   - asn_ip.bin        (magic NPA2)
 */
public final class BrainGenerator {
    static final int CAT_ADS = 1 << 0;
    static final int CAT_TRACKERS = 1 << 1;
    static final int CAT_OEM = 1 << 2;
    static final int CAT_MALWARE = 1 << 3;
    static final int CAT_SOCIAL = 1 << 4;

    static final int TIER0_ALLOW = 1 << 0;
    static final int TIER1_BLOCK = 1 << 1;
    static final int TIER2_TRACKER = 1 << 2;
    static final int TIER3_AGGRESSIVE = 1 << 3;
    static final int BIT_CDN_SKIP = 1 << 4;
    static final int BIT_OS_PUSH = 1 << 5;
    static final int BIT_IS_END = 1 << 6;
    static final int BIT_OCSP_CRL = 1 << 7;

    static final class RNode {
        String edge;
        int tierFlags;
        int catMask;
        final TreeMap<Character, RNode> children = new TreeMap<>();
        RNode(String edge, int tierFlags, int catMask) {
            this.edge = edge;
            this.tierFlags = tierFlags;
            this.catMask = catMask;
        }
    }

    static final class FlatNode {
        final int edgeOff, firstChild, edgeLen, childCount, catMask, firstByte, tierFlags;
        FlatNode(int edgeOff, int firstChild, int edgeLen, int childCount, int catMask, int firstByte, int tierFlags) {
            this.edgeOff = edgeOff;
            this.firstChild = firstChild;
            this.edgeLen = edgeLen;
            this.childCount = childCount;
            this.catMask = catMask;
            this.firstByte = firstByte;
            this.tierFlags = tierFlags;
        }
    }

    static final class HashStrEntry {
        final long hash;
        final String str;
        final int off;
        final int val16;
        HashStrEntry(long hash, String str, int off, int val16) {
            this.hash = hash;
            this.str = str;
            this.off = off;
            this.val16 = val16;
        }
    }

    static final class AsnOrgRow {
        final int orgId, asn, catId, nameOff, nameLen;
        AsnOrgRow(int orgId, int asn, int catId, int nameOff, int nameLen) {
            this.orgId = orgId;
            this.asn = asn;
            this.catId = catId;
            this.nameOff = nameOff;
            this.nameLen = nameLen;
        }
    }

    static final class CidrRange {
        final BigInteger start, end;
        final int prefixLen, orgId, order;
        CidrRange(BigInteger start, BigInteger end, int prefixLen, int orgId, int order) {
            this.start = start;
            this.end = end;
            this.prefixLen = prefixLen;
            this.orgId = orgId;
            this.order = order;
        }
    }

    static final class FlatRange {
        final BigInteger start, end;
        final int orgId;
        FlatRange(BigInteger start, BigInteger end, int orgId) {
            this.start = start;
            this.end = end;
            this.orgId = orgId;
        }
    }

    static int align8(int v) {
        return (v + 7) & ~7;
    }

    static long fnv1a64(String s) {
        long h = 0xcbf29ce484222325L;
        long prime = 0x100000001b3L;
        byte[] bytes = s.getBytes(StandardCharsets.US_ASCII);
        for (byte b : bytes) {
            h ^= (b & 0xFFL);
            h *= prime;
        }
        return h;
    }

    static String normDomain(String raw) {
        String s = raw.trim().toLowerCase();
        while (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        if (s.startsWith("*.")) s = s.substring(2);
        while (s.startsWith(".")) s = s.substring(1);
        if (s.isEmpty() || s.length() > 253 || s.indexOf('.') < 0) return null;
        int labelLen = 0;
        boolean allDigitsDots = true;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
            if (!ok) return null;
            if (!((c >= '0' && c <= '9') || c == '.')) allDigitsDots = false;
            if (c == '.') {
                if (labelLen == 0 || labelLen > 63) return null;
                labelLen = 0;
            } else {
                labelLen++;
                if (labelLen > 63) return null;
            }
        }
        if (labelLen == 0 || allDigitsDots) return null;
        return s;
    }

    static void putLeU32(ByteArrayOutputStream out, int v) {
        out.write(v & 0xFF);
        out.write((v >>> 8) & 0xFF);
        out.write((v >>> 16) & 0xFF);
        out.write((v >>> 24) & 0xFF);
    }

    static void putLeU16(ByteArrayOutputStream out, int v) {
        out.write(v & 0xFF);
        out.write((v >>> 8) & 0xFF);
    }

    static void putLeU64(ByteArrayOutputStream out, long v) {
        for (int sh = 0; sh < 64; sh += 8) out.write((int) ((v >>> sh) & 0xFFL));
    }

    static void padTo8(ByteArrayOutputStream out) {
        int rem = out.size() & 7;
        if (rem != 0) {
            for (int i = 0; i < 8 - rem; i++) out.write(0);
        }
    }

    static void writeMagic(ByteArrayOutputStream out, String magic) {
        byte[] b = magic.getBytes(StandardCharsets.US_ASCII);
        out.write(b, 0, b.length);
    }

    static void writeFile(File f, byte[] data) throws Exception {
        f.getParentFile().mkdirs();
        try (FileOutputStream fos = new FileOutputStream(f)) {
            fos.write(data);
        }
    }

    static void mergeRule(Map<String, int[]> map, String raw, int tierBit, int catBit) {
        String d = normDomain(raw);
        if (d == null) return;
        int[] arr = map.computeIfAbsent(d, k -> new int[2]);
        arr[0] |= tierBit | BIT_IS_END;
        arr[1] |= catBit;
    }

    static void buildRules(File dataDir, File blocklistGz, File outFile) throws Exception {
        Map<String, int[]> domainMeta = new LinkedHashMap<>(65536);

        try (BufferedReader br = new BufferedReader(
            new InputStreamReader(new GZIPInputStream(new FileInputStream(blocklistGz)), StandardCharsets.US_ASCII)
        )) {
            String section = "";
            String raw;
            while ((raw = br.readLine()) != null) {
                String line = raw.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                if (line.startsWith("[") && line.endsWith("]")) {
                    section = line;
                    continue;
                }
                switch (section) {
                    case "[ads]" -> mergeRule(domainMeta, line, TIER1_BLOCK, CAT_ADS);
                    case "[malware]" -> mergeRule(domainMeta, line, TIER1_BLOCK, CAT_MALWARE);
                    case "[trackers]" -> mergeRule(domainMeta, line, TIER2_TRACKER, CAT_TRACKERS);
                    case "[oem]" -> mergeRule(domainMeta, line, TIER2_TRACKER, CAT_OEM);
                    case "[social]" -> mergeRule(domainMeta, line, TIER2_TRACKER, CAT_SOCIAL);
                    default -> {}
                }
            }
        }

        for (String raw : Files.readAllLines(new File(dataDir, "tier1_pure_ads_leaves.txt").toPath(), StandardCharsets.UTF_8)) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] p = line.split("\t");
            int cat = CAT_ADS;
            if (p.length >= 2) {
                cat = switch (p[1].trim()) {
                    case "trackers" -> CAT_TRACKERS;
                    case "oem" -> CAT_OEM;
                    case "malware" -> CAT_MALWARE;
                    default -> CAT_ADS;
                };
            }
            String d = normDomain(p[0]);
            if (d != null) {
                int[] arr = domainMeta.computeIfAbsent(d, k -> new int[2]);
                arr[0] = (arr[0] & ~TIER2_TRACKER) | TIER1_BLOCK | BIT_IS_END;
                arr[1] |= cat;
            }
        }

        for (String raw : Files.readAllLines(new File(dataDir, "tier3_aggressive.txt").toPath(), StandardCharsets.UTF_8)) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String d = normDomain(line);
            if (d != null) {
                int[] arr = domainMeta.computeIfAbsent(d, k -> new int[2]);
                arr[0] = (arr[0] & ~(TIER1_BLOCK | TIER2_TRACKER)) | TIER3_AGGRESSIVE | BIT_IS_END;
                if (arr[1] == 0) arr[1] = CAT_TRACKERS;
            }
        }

        for (String raw : Files.readAllLines(new File(dataDir, "cdn_skiplist.txt").toPath(), StandardCharsets.UTF_8)) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            mergeRule(domainMeta, line, BIT_CDN_SKIP, 0);
        }

        for (String raw : Files.readAllLines(new File(dataDir, "tier0_allow.txt").toPath(), StandardCharsets.UTF_8)) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] p = line.split("\t");
            int bits = TIER0_ALLOW;
            if (p.length >= 2) {
                String tag = p[1].trim();
                if ("push".equals(tag)) bits |= BIT_OS_PUSH;
                else if ("ocsp".equals(tag)) bits |= BIT_OCSP_CRL;
            }
            mergeRule(domainMeta, p[0], bits, 0);
        }

        RNode root = new RNode("", 0, 0);
        int t0 = 0, t1 = 0, t2 = 0, t3 = 0, cdn = 0, push = 0;
        for (Map.Entry<String, int[]> entry : domainMeta.entrySet()) {
            String dom = entry.getKey();
            int[] meta = entry.getValue();
            if ((meta[0] & TIER0_ALLOW) != 0) t0++;
            else if ((meta[0] & TIER1_BLOCK) != 0) t1++;
            else if ((meta[0] & TIER2_TRACKER) != 0) t2++;
            else if ((meta[0] & TIER3_AGGRESSIVE) != 0) t3++;
            if ((meta[0] & BIT_CDN_SKIP) != 0) cdn++;
            if ((meta[0] & BIT_OS_PUSH) != 0) push++;

            String rev = new StringBuilder(dom).reverse().toString();
            RNode cur = root;
            int pos = 0;
            while (pos < rev.length()) {
                char ch = rev.charAt(pos);
                RNode child = cur.children.get(ch);
                if (child == null) {
                    cur.children.put(ch, new RNode(rev.substring(pos), meta[0], meta[1]));
                    break;
                }
                String edge = child.edge;
                int k = 1;
                while (k < edge.length() && pos + k < rev.length() && edge.charAt(k) == rev.charAt(pos + k)) {
                    k++;
                }
                if (k < edge.length()) {
                    RNode mid = new RNode(edge.substring(0, k), 0, 0);
                    child.edge = edge.substring(k);
                    mid.children.put(child.edge.charAt(0), child);
                    cur.children.put(ch, mid);
                    pos += k;
                    if (pos == rev.length()) {
                        mid.tierFlags |= meta[0];
                        mid.catMask |= meta[1];
                        break;
                    }
                    RNode leaf = new RNode(rev.substring(pos), meta[0], meta[1]);
                    mid.children.put(leaf.edge.charAt(0), leaf);
                    break;
                }
                pos += k;
                if (pos == rev.length()) {
                    child.tierFlags |= meta[0];
                    child.catMask |= meta[1];
                    break;
                }
                cur = child;
            }
        }

        List<FlatNode> flatNodes = new ArrayList<>(80000);
        ByteArrayOutputStream edgeBytes = new ByteArrayOutputStream(1024 * 1024);
        List<Integer> childIndices = new ArrayList<>(80000);
        List<RNode> bfs = new ArrayList<>(80000);
        bfs.add(root);
        int head = 0;
        while (head < bfs.size()) {
            RNode n = bfs.get(head++);
            int eOff = edgeBytes.size();
            byte[] eb = n.edge.getBytes(StandardCharsets.US_ASCII);
            edgeBytes.write(eb, 0, eb.length);
            int fc = childIndices.size();
            for (RNode c : n.children.values()) {
                childIndices.add(bfs.size());
                bfs.add(c);
            }
            int fb = eb.length > 0 ? (eb[0] & 0xFF) : 0;
            flatNodes.add(new FlatNode(eOff, fc, eb.length, n.children.size(), n.catMask, fb, n.tierFlags));
        }

        byte[] edgeArr = edgeBytes.toByteArray();
        int nodesOff = 64;
        int edgesOff = align8(nodesOff + flatNodes.size() * 16);
        int childrenOff = align8(edgesOff + edgeArr.length);
        int totalSize = align8(childrenOff + childIndices.size() * 4);

        ByteArrayOutputStream out = new ByteArrayOutputStream(totalSize);
        writeMagic(out, "NPR2");
        putLeU32(out, 2);
        putLeU32(out, domainMeta.size());
        putLeU32(out, flatNodes.size());
        putLeU32(out, nodesOff);
        putLeU32(out, edgesOff);
        putLeU32(out, edgeArr.length);
        putLeU32(out, childrenOff);
        putLeU32(out, childIndices.size());
        putLeU32(out, t0);
        putLeU32(out, t1);
        putLeU32(out, t2);
        putLeU32(out, t3);
        putLeU32(out, cdn);
        putLeU32(out, push);
        putLeU32(out, totalSize);
        for (FlatNode fn : flatNodes) {
            putLeU32(out, fn.edgeOff);
            putLeU32(out, fn.firstChild);
            putLeU16(out, fn.edgeLen);
            putLeU16(out, fn.childCount);
            out.write(fn.catMask & 0xFF);
            out.write(fn.firstByte & 0xFF);
            out.write(fn.tierFlags & 0xFF);
            out.write(0);
        }
        padTo8(out);
        out.write(edgeArr, 0, edgeArr.length);
        padTo8(out);
        for (int ci : childIndices) putLeU32(out, ci);
        padTo8(out);
        writeFile(outFile, out.toByteArray());
        System.out.printf(
            "rules_tiered.bin: %d bytes (%d domains, %d nodes; T0=%d T1=%d T2=%d T3=%d CDN=%d Push=%d)%n",
            out.size(), domainMeta.size(), flatNodes.size(), t0, t1, t2, t3, cdn, push
        );
    }

    static int intern(ByteArrayOutputStream pool, Map<String, Integer> map, String s) {
        return map.computeIfAbsent(s, k -> {
            int off = pool.size();
            byte[] b = k.getBytes(StandardCharsets.US_ASCII);
            pool.write(b, 0, b.length);
            pool.write(0);
            return off;
        });
    }

    static void buildEntities(File dataDir, File outFile) throws Exception {
        ByteArrayOutputStream pool = new ByteArrayOutputStream(32768);
        Map<String, Integer> strMap = new HashMap<>();

        TreeMap<Integer, String> entityNames = new TreeMap<>();
        for (String raw : Files.readAllLines(new File(dataDir, "entities.tsv").toPath(), StandardCharsets.UTF_8)) {
            String l = raw.trim();
            if (l.isEmpty() || l.startsWith("#")) continue;
            String[] p = l.split("\t");
            if (p.length >= 2) entityNames.put(Integer.parseInt(p[0].trim()), p[1].trim());
        }
        int entityCount = entityNames.isEmpty() ? 1 : (entityNames.lastKey() + 1);
        int[] nameOffs = new int[entityCount];
        for (int i = 0; i < entityCount; i++) {
            nameOffs[i] = intern(pool, strMap, entityNames.getOrDefault(i, "Entity " + i));
        }

        List<HashStrEntry> psl = new ArrayList<>();
        for (String raw : Files.readAllLines(new File(dataDir, "psl.txt").toPath(), StandardCharsets.UTF_8)) {
            String l = raw.trim().toLowerCase();
            if (l.isEmpty() || l.startsWith("#")) continue;
            psl.add(new HashStrEntry(fnv1a64(l), l, intern(pool, strMap, l), 0));
        }
        psl.sort((a, b) -> {
            int c = Long.compareUnsigned(a.hash, b.hash);
            return c != 0 ? c : a.str.compareTo(b.str);
        });

        List<HashStrEntry> doms = new ArrayList<>();
        for (String raw : Files.readAllLines(new File(dataDir, "entity_domains.tsv").toPath(), StandardCharsets.UTF_8)) {
            String l = raw.trim();
            if (l.isEmpty() || l.startsWith("#")) continue;
            String[] p = l.split("\t");
            if (p.length >= 2) {
                String d = p[0].trim().toLowerCase();
                int eid = Integer.parseInt(p[1].trim());
                doms.add(new HashStrEntry(fnv1a64(d), d, intern(pool, strMap, d), eid));
            }
        }
        doms.sort((a, b) -> {
            int c = Long.compareUnsigned(a.hash, b.hash);
            return c != 0 ? c : a.str.compareTo(b.str);
        });

        List<HashStrEntry> exactPkgs = new ArrayList<>();
        List<HashStrEntry> prefixPkgs = new ArrayList<>();
        for (String raw : Files.readAllLines(new File(dataDir, "entity_packages.tsv").toPath(), StandardCharsets.UTF_8)) {
            String l = raw.trim();
            if (l.isEmpty() || l.startsWith("#")) continue;
            String[] p = l.split("\t");
            if (p.length < 2) continue;
            String pkg = p[0].trim();
            int eid = Integer.parseInt(p[1].trim()) & 0x0FFF;
            Set<String> tokens = new HashSet<>();
            if (p.length >= 3) {
                for (String t : p[2].trim().toLowerCase().split(",")) {
                    if (!t.trim().isEmpty()) tokens.add(t.trim());
                }
            }
            int fl = 0;
            boolean isPrefix = tokens.contains("prefix");
            if (isPrefix) fl |= 1;
            if (tokens.contains("critical")) fl |= 2;
            if (tokens.contains("cloud")) fl |= 4;
            if (tokens.contains("media")) fl |= 8;
            int packed = eid | (fl << 12);
            HashStrEntry e = new HashStrEntry(fnv1a64(pkg), pkg, intern(pool, strMap, pkg), packed);
            if (isPrefix) prefixPkgs.add(e);
            else exactPkgs.add(e);
        }
        exactPkgs.sort((a, b) -> {
            int c = Long.compareUnsigned(a.hash, b.hash);
            return c != 0 ? c : a.str.compareTo(b.str);
        });
        prefixPkgs.sort((a, b) -> {
            int c = Integer.compare(b.str.length(), a.str.length());
            return c != 0 ? c : a.str.compareTo(b.str);
        });

        byte[] poolArr = pool.toByteArray();
        int entNamesOff = 64;
        int pslOff = align8(entNamesOff + entityCount * 4);
        int domOff = align8(pslOff + psl.size() * 16);
        int exactOff = align8(domOff + doms.size() * 16);
        int prefixOff = align8(exactOff + exactPkgs.size() * 16);
        int poolOff = align8(prefixOff + prefixPkgs.size() * 16);
        int totalSize = align8(poolOff + poolArr.length);

        ByteArrayOutputStream out = new ByteArrayOutputStream(totalSize);
        writeMagic(out, "NPE2");
        putLeU32(out, 2);
        putLeU32(out, entityCount);
        putLeU32(out, entNamesOff);
        putLeU32(out, psl.size());
        putLeU32(out, pslOff);
        putLeU32(out, doms.size());
        putLeU32(out, domOff);
        putLeU32(out, exactPkgs.size());
        putLeU32(out, exactOff);
        putLeU32(out, prefixPkgs.size());
        putLeU32(out, prefixOff);
        putLeU32(out, poolOff);
        putLeU32(out, poolArr.length);
        putLeU32(out, 0);
        putLeU32(out, totalSize);
        for (int off : nameOffs) putLeU32(out, off);
        padTo8(out);
        List<List<HashStrEntry>> lists = List.of(psl, doms, exactPkgs, prefixPkgs);
        for (List<HashStrEntry> list : lists) {
            for (HashStrEntry e : list) {
                putLeU64(out, e.hash);
                putLeU32(out, e.off);
                putLeU16(out, e.str.length());
                putLeU16(out, e.val16);
            }
            padTo8(out);
        }
        out.write(poolArr, 0, poolArr.length);
        padTo8(out);
        writeFile(outFile, out.toByteArray());
        System.out.printf(
            "entity_graph.bin: %d bytes (%d entities, %d PSL, %d domains, %d exact + %d prefix pkgs)%n",
            out.size(), entityCount, psl.size(), doms.size(), exactPkgs.size(), prefixPkgs.size()
        );
    }

    static List<FlatRange> flattenRanges(List<CidrRange> input, BigInteger maxVal) {
        TreeSet<BigInteger> pts = new TreeSet<>();
        for (CidrRange r : input) {
            pts.add(r.start);
            if (r.end.compareTo(maxVal) < 0) pts.add(r.end.add(BigInteger.ONE));
        }
        List<BigInteger> sorted = new ArrayList<>(pts);
        List<FlatRange> out = new ArrayList<>();
        for (int i = 0; i < sorted.size(); i++) {
            BigInteger s = sorted.get(i);
            BigInteger e = (i + 1 < sorted.size()) ? sorted.get(i + 1).subtract(BigInteger.ONE) : maxVal;
            CidrRange best = null;
            for (CidrRange r : input) {
                if (r.start.compareTo(s) <= 0 && r.end.compareTo(e) >= 0) {
                    if (best == null || r.prefixLen > best.prefixLen || (r.prefixLen == best.prefixLen && r.order < best.order)) {
                        best = r;
                    }
                }
            }
            if (best != null) {
                if (!out.isEmpty()) {
                    FlatRange last = out.get(out.size() - 1);
                    if (last.orgId == best.orgId && last.end.add(BigInteger.ONE).equals(s)) {
                        out.set(out.size() - 1, new FlatRange(last.start, e, last.orgId));
                        continue;
                    }
                }
                out.add(new FlatRange(s, e, best.orgId));
            }
        }
        return out;
    }

    static byte[] bigToBeBytes(BigInteger v, int len) {
        byte[] out = new byte[len];
        byte[] raw = v.toByteArray();
        int srcOff = Math.max(0, raw.length - len);
        int copyLen = raw.length - srcOff;
        System.arraycopy(raw, srcOff, out, len - copyLen, copyLen);
        return out;
    }

    static void buildAsn(File dataDir, File outFile) throws Exception {
        ByteArrayOutputStream pool = new ByteArrayOutputStream(8192);
        TreeMap<Integer, AsnOrgRow> orgs = new TreeMap<>();
        for (String raw : Files.readAllLines(new File(dataDir, "asn_orgs.tsv").toPath(), StandardCharsets.UTF_8)) {
            String l = raw.trim();
            if (l.isEmpty() || l.startsWith("#")) continue;
            String[] p = l.split("\t");
            if (p.length >= 4) {
                int oid = Integer.parseInt(p[0].trim());
                byte[] nb = p[3].trim().getBytes(StandardCharsets.US_ASCII);
                int off = pool.size();
                pool.write(nb, 0, nb.length);
                pool.write(0);
                orgs.put(oid, new AsnOrgRow(oid, Integer.parseInt(p[1].trim()), Integer.parseInt(p[2].trim()), off, nb.length));
            }
        }
        int orgCount = orgs.isEmpty() ? 1 : (orgs.lastKey() + 1);
        AsnOrgRow[] dense = new AsnOrgRow[orgCount];
        for (int i = 0; i < orgCount; i++) {
            dense[i] = orgs.getOrDefault(i, new AsnOrgRow(i, 0, 0, 0, 0));
        }

        BigInteger maxV4 = BigInteger.ONE.shiftLeft(32).subtract(BigInteger.ONE);
        BigInteger maxV6 = BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE);
        List<CidrRange> v4Raw = new ArrayList<>();
        List<CidrRange> v6Raw = new ArrayList<>();
        int order = 0;
        for (String raw : Files.readAllLines(new File(dataDir, "asn_prefixes.tsv").toPath(), StandardCharsets.UTF_8)) {
            String l = raw.trim();
            if (l.isEmpty() || l.startsWith("#")) continue;
            String[] p = l.split("\t");
            if (p.length < 2) continue;
            String cidr = p[0].trim();
            int oid = Integer.parseInt(p[1].trim());
            int slash = cidr.indexOf('/');
            if (slash <= 0) continue;
            byte[] addr = InetAddress.getByName(cidr.substring(0, slash)).getAddress();
            int pref = Integer.parseInt(cidr.substring(slash + 1));
            int bits = addr.length * 8;
            int hostBits = bits - pref;
            BigInteger val = new BigInteger(1, addr);
            BigInteger mask = (pref == 0) ? BigInteger.ZERO : (bits == 32 ? maxV4 : maxV6).shiftRight(hostBits).shiftLeft(hostBits);
            BigInteger start = val.and(mask);
            BigInteger end = start.add(BigInteger.ONE.shiftLeft(hostBits).subtract(BigInteger.ONE));
            if (bits == 32) v4Raw.add(new CidrRange(start, end, pref, oid, order++));
            else v6Raw.add(new CidrRange(start, end, pref, oid, order++));
        }

        List<FlatRange> v4Flat = flattenRanges(v4Raw, maxV4);
        List<FlatRange> v6Flat = flattenRanges(v6Raw, maxV6);
        byte[] poolArr = pool.toByteArray();

        int orgsOff = 64;
        int v4Off = align8(orgsOff + orgCount * 12);
        int v6Off = align8(v4Off + v4Flat.size() * 16);
        int poolOff = align8(v6Off + v6Flat.size() * 40);
        int totalSize = align8(poolOff + poolArr.length);

        ByteArrayOutputStream out = new ByteArrayOutputStream(totalSize);
        writeMagic(out, "NPA2");
        putLeU32(out, 2);
        putLeU32(out, orgCount);
        putLeU32(out, orgsOff);
        putLeU32(out, v4Flat.size());
        putLeU32(out, v4Off);
        putLeU32(out, v6Flat.size());
        putLeU32(out, v6Off);
        putLeU32(out, poolOff);
        putLeU32(out, poolArr.length);
        for (int i = 0; i < 5; i++) putLeU32(out, 0);
        putLeU32(out, totalSize);
        for (AsnOrgRow o : dense) {
            putLeU32(out, o.asn);
            putLeU32(out, o.nameOff);
            putLeU16(out, o.nameLen);
            out.write(o.catId & 0xFF);
            out.write(0);
        }
        padTo8(out);
        for (FlatRange r : v4Flat) {
            putLeU32(out, (int) r.start.longValue());
            putLeU32(out, (int) r.end.longValue());
            putLeU32(out, r.orgId);
            putLeU32(out, 0);
        }
        padTo8(out);
        for (FlatRange r : v6Flat) {
            byte[] sb = bigToBeBytes(r.start, 16);
            byte[] eb = bigToBeBytes(r.end, 16);
            out.write(sb, 0, 16);
            out.write(eb, 0, 16);
            putLeU32(out, r.orgId);
            putLeU32(out, 0);
        }
        padTo8(out);
        out.write(poolArr, 0, poolArr.length);
        padTo8(out);
        writeFile(outFile, out.toByteArray());
        System.out.printf(
            "asn_ip.bin: %d bytes (%d orgs, %d IPv4 ranges, %d IPv6 ranges)%n",
            out.size(), orgCount, v4Flat.size(), v6Flat.size()
        );
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("Usage: BrainGenerator <dataDir> <blocklistGz> <outAssetsDir>");
            System.exit(1);
        }
        File dataDir = new File(args[0]);
        File blocklistGz = new File(args[1]);
        File outDir = new File(args[2]);
        buildRules(dataDir, blocklistGz, new File(outDir, "rules_tiered.bin"));
        buildEntities(dataDir, new File(outDir, "entity_graph.bin"));
        buildAsn(dataDir, new File(outDir, "asn_ip.bin"));
    }
}

package drift;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.Files.*;
import static drift.DriftViewChecks.badArg;
import static drift.DriftViewChecks.badState;
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

final class DriftInternal {
    private static final Map<Path, Map<String, Path>> TOML_DIR_CACHE = new ConcurrentHashMap<>();
    private static final Map<Path, Long> PROFILE_MTIME_CACHE = new ConcurrentHashMap<>();
    private static final Set<Path> BATCH_WARMED_DIRS = ConcurrentHashMap.newKeySet();
    static final Map<String, Map<String, Object>> AUTO_BATCH_CACHE = new ConcurrentHashMap<>();
    static final Map<String, Optional<Map<String, Object>>> PLAN_CACHE = new ConcurrentHashMap<>();
    private static final Map<Path, Map<String, UpstreamMatch>> UPSTREAM_CACHE = new ConcurrentHashMap<>();
    private static volatile String cachedCliKey;
    private static volatile String cachedCli;

    private DriftInternal() {}

    static String sessionProperty(String key, boolean requireLiveAuthority) {
        Path sf = Path.of(System.getProperty("drift.session", "target/drift/session.json"));
        if (!isRegularFile(sf)) return null;
        try {
            if (!(Json.read(sf) instanceof Map<?, ?> m) || !"drift.jvm-session/1".equals(m.get("schema"))) return null;
            if (!isLiveSession(m) && requireLiveAuthority) return null;
            return m.get(key) instanceof String s && !s.isBlank() ? s : null;
        } catch (IOException | RuntimeException ignored) {
            return null;
        }
    }

    private static boolean isLiveSession(Map<?, ?> m) {
        String propNonce = System.getProperty("drift.nonce", "");
        if (!propNonce.isBlank() && propNonce.equals(m.get("nonce"))) return true;
        long wantPid = m.get("maven_pid") instanceof Number n ? n.longValue() : -1L;
        long wantStart = m.get("maven_start_ms") instanceof Number n ? n.longValue() : -1L;
        if (wantPid <= 0) return false;
        for (ProcessHandle ph = ProcessHandle.current(); ph != null; ph = ph.parent().orElse(null)) {
            if (ph.pid() == wantPid) {
                long gotStart = ph.info().startInstant().map(java.time.Instant::toEpochMilli).orElse(-1L);
                return wantStart <= 0 || gotStart <= 0 || gotStart == wantStart;
            }
        }
        return false;
    }

    private static boolean validPlan(Map<?, ?> pm, Map<String, Object> v) {
        return pm != null && v != null && "drift.bridge-plan/2".equals(pm.get("schema"))
                && pm.get("digest") instanceof String d && !d.isBlank()
                && (d.equals(v.get("digest")) || d.equals(v.get("ref")));
    }

    static void cacheBatchPlans(Path plansDir) {
        if (!isDirectory(plansDir)) return;
        try (Stream<Path> ps = list(plansDir)) {
            ps.filter(p -> p.getFileName().toString().endsWith(".plan.json")).forEach(p -> {
                String fn = p.getFileName().toString(), cid = fn.substring(0, fn.length() - 10);
                try {
                    if (Json.read(p) instanceof Map<?, ?> pm && validPlan(pm, AUTO_BATCH_CACHE.get(cid))) {
                        PLAN_CACHE.put("\u0000" + cid, Optional.of(map(pm, p.toString())));
                    }
                } catch (IOException | RuntimeException ignored) {}
            });
        } catch (IOException ignored) {}
    }

    static Map<String, Object> loadPlan(String contract) {
        String d = Drift.resolvedDir();
        try {
            return loadPlan(contract, d == null || d.isBlank() ? AUTO_BATCH_CACHE.get(contract) : Drift.view(contract));
        } catch (RuntimeException ignored) { return null; }
    }

    static Map<String, Object> loadPlan(String contract, Map<String, Object> view) {
        if (view == null) return null;
        String d = Drift.resolvedDir();
        Map<String, Object> plan = d == null || d.isBlank()
                ? PLAN_CACHE.getOrDefault("\u0000" + contract, Optional.empty()).orElse(null)
                : PLAN_CACHE.computeIfAbsent(d + "\u0000" + contract, k -> {
                    Path p = Path.of(d, ".plans", contract + ".plan.json");
                    try {
                        if (isRegularFile(p) && Json.read(p) instanceof Map<?, ?> m && "drift.bridge-plan/2".equals(m.get("schema")))
                            return Optional.of(map(m, p.toString()));
                    } catch (IOException | RuntimeException ignored) {}
                    return Optional.empty();
                }).orElse(null);
        return validPlan(plan, view) ? plan : null;
    }

    static String fileSignature(Path abs) {
        try {
            long sz = size(abs);
            return (sz > 65536 ? "L:" : "S:") + getLastModifiedTime(abs).toMillis() + ":" + sz;
        } catch (IOException e) { throw new UncheckedIOException("cannot stat input file " + abs, e); }
    }

    static String sha256File(Path abs) {
        try {
            return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(normalizeBytes(readAllBytes(abs))));
        } catch (IOException e) { throw new UncheckedIOException("cannot hash input file " + abs, e);
        } catch (NoSuchAlgorithmException e) { throw badState(e); }
    }

    private static byte[] normalizeBytes(byte[] raw) {
        boolean crlf = false;
        for (int i = 0; i < raw.length; i++) {
            if (raw[i] == 0) return raw;
            if (raw[i] == '\r' && i + 1 < raw.length && raw[i + 1] == '\n') crlf = true;
        }
        if (!crlf) return raw;
        byte[] tmp = new byte[raw.length];
        int pos = 0;
        for (int i = 0; i < raw.length; i++) {
            if (raw[i] == '\r' && i + 1 < raw.length && raw[i + 1] == '\n') { tmp[pos++] = '\n'; i++; }
            else tmp[pos++] = raw[i];
        }
        return Arrays.copyOf(tmp, pos);
    }

    record MutationOverride(
            String contract, String caseId, String path, Object value, boolean isWhen, String[] segments, Map<String, Object> rel) {
        static MutationOverride of(String contract, String caseId, String path, Object value) {
            return of(contract, caseId, path, value, null);
        }

        static MutationOverride of(String contract, String caseId, String path, Object value, Map<String, Object> rel) {
            String esc = caseId.replace("~", "~0").replace("/", "~1");
            String wp = "/cases/" + esc + "/when/";
            boolean isWhen = path.startsWith(wp);
            String sec = isWhen ? "when" : "then", pfx = isWhen ? wp : "/cases/" + esc + "/then/";
            if (!path.startsWith(pfx)) throw badArg("mutation path " + path + " is outside " + contract + "." + caseId + "." + sec);
            String[] segs = path.substring(pfx.length()).split("/", -1);
            if (segs.length == 0 || segs[0].isEmpty()) throw badArg("mutation path " + path + " has no " + sec + " leaf");
            for (int i = 0; i < segs.length; i++) segs[i] = segs[i].replace("~1", "/").replace("~0", "~");
            return new MutationOverride(contract, caseId, path, value, isWhen, segs, rel);
        }

        Map<String, Object> apply(Map<String, Object> then) { return replace(then, segments, 0); }

        Map<String, Object> applyWhen(Map<String, Object> when) { return replace(when, segments, 0); }

        private Map<String, Object> replace(Map<String, Object> table, String[] segs, int index) {
            String key = segs[index];
            if (!table.containsKey(key)) throw badArg("mutation path has no predicate " + key);
            Map<String, Object> copy = new HashMap<>(table);
            if (index == segs.length - 1) { copy.put(key, value); return copy; }
            if (index == 0 && segs.length == 2 && value instanceof Map<?, ?> sw
                    && table.containsKey(segs[1]) && sw.containsKey(key) && sw.containsKey(segs[1])) {
                copy.put(key, sw.get(key));
                copy.put(segs[1], sw.get(segs[1]));
                return copy;
            }
            if (!(table.get(key) instanceof Map<?, ?> raw)) throw badArg("mutation path crosses a non-table value at " + key);
            Map<String, Object> child = new HashMap<>();
            for (Map.Entry<?, ?> e : raw.entrySet()) {
                if (!(e.getKey() instanceof String ck)) throw badArg("mutation path crosses a table with a non-string key");
                child.put(ck, e.getValue());
            }
            copy.put(key, replace(child, segs, index + 1));
            return copy;
        }
    }


    static void clearCache() {
        TOML_DIR_CACHE.clear();
        PROFILE_MTIME_CACHE.clear();
        BATCH_WARMED_DIRS.clear();
        AUTO_BATCH_CACHE.clear();
        PLAN_CACHE.clear();
        UPSTREAM_CACHE.clear();
    }

    private static long maxSourceMtime(Path cur, Path tomlFile) {
        long max = 0L;
        try {
            if (tomlFile != null && isRegularFile(tomlFile)) max = getLastModifiedTime(tomlFile).toMillis();
            long profMax = PROFILE_MTIME_CACHE.computeIfAbsent(cur.resolve(".drift").resolve("profiles"), dir -> {
                long m = 0L;
                if (isDirectory(dir)) {
                    try (Stream<Path> s = list(dir)) {
                        for (Path pf : s.filter(p -> p.getFileName().toString().endsWith(".toml")).toList())
                            m = Math.max(m, getLastModifiedTime(pf).toMillis());
                    } catch (IOException ignored) {}
                }
                return m;
            });
            max = Math.max(max, profMax);
        } catch (IOException ignored) {}
        return max;
    }

    static Map<String, Object> autoResolve(String contract) {
        return autoResolveTarget(contract, null);
    }

    static Map<String, Object> autoResolveTarget(String contract, Path targetJson) {
        if (targetJson == null) {
            Map<String, Object> batchHit = AUTO_BATCH_CACHE.get(contract);
            if (batchHit != null) {
                return batchHit;
            }
        }
        Path cur = (targetJson != null ? targetJson.toAbsolutePath().normalize().getParent() : Path.of("").toAbsolutePath().normalize());
        String home = System.getProperty("user.home", ""), localBin = home.isBlank() ? "" : Path.of(home, ".local", "bin", "drift").toString();
        String app = System.getenv("LOCALAPPDATA");
        if ((app == null || app.isBlank()) && !home.isBlank()) app = Path.of(home, "AppData", "Local").toString();
        String winBin = app == null || app.isBlank() ? "" : Path.of(app, "Programs", "drift", "bin", "drift.exe").toString();
        while (cur != null) {
            Path rc = null;
            if (targetJson != null) {
                if (isRegularFile(targetJson)) rc = targetJson;
            } else {
                for (Path rel : List.of(Path.of(".drift", "resolved", contract + ".json"), Path.of(".drift", "views", contract + ".json"),
                        Path.of(".drift-work", "resolved", contract + ".json"), Path.of("target", "drift", "resolved", contract + ".json"))) {
                    Path c = cur.resolve(rel);
                    if (isRegularFile(c)) { rc = c; break; }
                }
            }
            Path tf = null, cd = cur.resolve(".drift").resolve("contracts");
            if (isDirectory(cd)) {
                Path direct = cd.resolve(contract + ".toml");
                if (isRegularFile(direct)) tf = direct;
                else {
                    Path m = TOML_DIR_CACHE.computeIfAbsent(cd, dir -> {
                        Map<String, Path> map = new HashMap<>();
                        try (Stream<Path> w = walk(dir)) {
                            w.filter(Files::isRegularFile).filter(p -> p.getFileName().toString().endsWith(".toml")).sorted().forEach(p -> {
                                String fn = p.getFileName().toString();
                                map.putIfAbsent(fn.substring(0, fn.length() - 5), p);
                            });
                        } catch (IOException ignored) {}
                        return Collections.unmodifiableMap(map);
                    }).get(contract);
                    if (m != null && isRegularFile(m)) tf = m;
                }
            }
            if (targetJson != null && tf == null) {
                if (exists(cur.resolve(".drift")) || exists(cur.resolve(".git"))) return null;
                cur = cur.getParent();
                continue;
            }
            boolean fresh = false;
            if (rc != null) {
                if (tf == null) fresh = true;
                else try { fresh = getLastModifiedTime(rc).toMillis() >= maxSourceMtime(cur, tf); } catch (IOException ignored) { fresh = true; }
            }
            if (fresh) return readView(rc);
            if (tf != null) {
                String env = System.getenv("DRIFT_CLI"), et = env == null ? "" : env.trim(), ck = et + "\u0000" + cur;
                Set<String> clis = new LinkedHashSet<>();
                if (ck.equals(cachedCliKey) && cachedCli != null) clis.add(cachedCli);
                if (!et.isEmpty()) clis.add(et);
                Path bc = cur.resolve(".build").resolve("drift");
                if (isRegularFile(bc)) clis.add(bc.toString());
                clis.add("drift");
                for (String pc : List.of(localBin, winBin)) if (!pc.isBlank() && isRegularFile(Path.of(pc))) clis.add(pc);
                boolean batch = targetJson == null && !BATCH_WARMED_DIRS.add(cd);
                for (String cli : clis) {
                    if (batch) {
                        Path tmp = null;
                        try {
                            tmp = createTempDirectory("drift-resolved-");
                            Process bp = new ProcessBuilder(cli, "show", cd.toString(), "--out", tmp.toString()).directory(cur.toFile()).start();
                            bp.getInputStream().readAllBytes();
                            bp.waitFor();
                            try (Stream<Path> s = list(tmp)) {
                                s.filter(p -> p.getFileName().toString().endsWith(".json")).forEach(p -> {
                                    String fn = p.getFileName().toString();
                                    try { AUTO_BATCH_CACHE.put(fn.substring(0, fn.length() - 5), map(Json.read(p), p.toString())); } catch (IOException ignored) {}
                                });
                            }
                            cacheBatchPlans(tmp.resolve(".plans"));
                            Map<String, Object> w = AUTO_BATCH_CACHE.get(contract);
                            if (w != null) { cachedCliKey = ck; cachedCli = cli; return w; }
                        } catch (IOException | InterruptedException ignored) {
                        } finally {
                            if (tmp != null) try (Stream<Path> s = walk(tmp)) { s.sorted(Comparator.reverseOrder()).forEach(p -> { try { deleteIfExists(p); } catch (IOException ignored) {} }); } catch (IOException ignored) {}
                        }
                    }
                    try {
                        Process p = new ProcessBuilder(cli, "show", tf.toString(), "--as", "json").directory(cur.toFile()).start();
                        String out = new String(p.getInputStream().readAllBytes(), UTF_8);
                        if (p.waitFor() == 0 && !out.isBlank()) {
                            cachedCliKey = ck; cachedCli = cli;
                            Map<String, Object> parsed = map(Json.parse(out), tf.toString());
                            Path rDir = cur.resolve(".drift").resolve("resolved"), vDir = cur.resolve(".drift").resolve("views");
                            Path ct = targetJson != null ? targetJson : (rc != null ? rc : (isDirectory(rDir) ? rDir.resolve(contract + ".json") : (isDirectory(vDir) ? vDir.resolve(contract + ".json") : null)));
                            if (ct != null) try { createDirectories(ct.getParent()); writeString(ct, out, UTF_8); } catch (IOException ignored) {}
                            return parsed;
                        }
                    } catch (IOException | InterruptedException ignored) {}
                }
            }
            if (rc != null) return readView(rc);
            if (targetJson != null && (exists(cur.resolve(".drift")) || exists(cur.resolve(".git")))) return null;
            cur = cur.getParent();
        }
        if (targetJson != null) return null;
        UpstreamMatch up = findUpstreamContract(contract);
        if (up != null) return up.view();
        throw badState("system property " + Drift.RESOLVED + " is not set");
    }

    record UpstreamMatch(Map<String, Object> view, Path file) {}

    static UpstreamMatch findUpstreamContract(String idOrRes) {
        Path cur = Path.of("").toAbsolutePath().normalize();
        Path foundDir = null;
        while (cur != null) {
            Path cand = cur.resolve(".drift").resolve("upstream");
            if (isDirectory(cand)) {
                foundDir = cand;
                break;
            }
            cur = cur.getParent();
        }
        if (foundDir == null) return null;
        Map<String, UpstreamMatch> idx = UPSTREAM_CACHE.computeIfAbsent(foundDir, upDir -> {
            Map<String, UpstreamMatch> map = new HashMap<>();
            try (Stream<Path> list = list(upDir)) {
                for (Path fp : list.filter(p -> p.getFileName().toString().endsWith(".json")).sorted().toList()) {
                    try {
                        if (!(Json.read(fp) instanceof Map<?, ?> doc)) continue;
                        String area = doc.get("area") instanceof String a ? a : "";
                        List<?> cts = "boundary".equals(doc.get("kind")) && doc.get("contracts") instanceof List<?> l
                                ? l : (doc.get("id") instanceof String ? List.of(doc) : List.of());
                        for (Object item : cts) {
                            if (!(item instanceof Map<?, ?> cm)) continue;
                            UpstreamMatch hit = new UpstreamMatch(map(cm, fp.toString()), fp);
                            String cid = cm.get("id") instanceof String s ? s : "";
                            if (!cid.isEmpty()) {
                                map.putIfAbsent(cid, hit);
                                if (!area.isEmpty()) map.putIfAbsent(area + ":" + cid, hit);
                            }
                            if (cm.get("scope") instanceof Map<?, ?> sc) {
                                for (String sk : List.of("out", "writes", "reads")) {
                                    if (sc.get(sk) instanceof List<?> sl) {
                                        for (Object r : sl) {
                                            String rs = String.valueOf(r), base = rs.split("#", 2)[0];
                                            map.putIfAbsent(rs, hit);
                                            if (!base.isEmpty()) map.putIfAbsent(base, hit);
                                        }
                                    }
                                }
                            }
                        }
                    } catch (IOException | RuntimeException ignored) {}
                }
            } catch (IOException ignored) {
            }
            return Collections.unmodifiableMap(map);
        });
        UpstreamMatch direct = idx.get(idOrRes);
        return direct != null ? direct : idx.get(idOrRes.split("#", 2)[0]);
    }

    private static Map<String, Object> readView(Path file) {
        try {
            return map(Json.read(file), file.toString());
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read the resolved view " + file, e);
        }
    }

    static Map<String, Object> load(String contract, String dir) {
        Path file = Path.of(dir, contract + ".json");
        Map<String, Object> synced = autoResolveTarget(contract, file.toAbsolutePath().normalize());
        return synced != null && contract.equals(synced.get("id")) ? synced : readView(file);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Object o, String where) {
        if (o instanceof Map<?, ?> m) {
            return (Map<String, Object>) m;
        }
        throw badState(where + " is not a JSON object");
    }

    private static boolean sameKind(Object a, Object b) {
        return (a instanceof Map<?, ?> && b instanceof Map<?, ?>) || (a instanceof List<?> && b instanceof List<?>);
    }

    @SuppressWarnings("unchecked")
    static Object applyWitnessAtPtr(Object dest, Object src, String ptr) {
        if (ptr == null || !ptr.startsWith("/")) return ptr != null && ptr.isEmpty() ? Json.cloneJsonValue(src) : dest;
        if (!sameKind(dest, src)) return Json.cloneJsonValue(src);
        String[] segs = ptr.substring(1).split("/", -1);
        Object curD = dest, curS = src;
        for (int i = 0; i < segs.length; i++) {
            String seg = Json.unescapePointer(segs[i]);
            boolean last = i == segs.length - 1;
            if (curS instanceof Map<?, ?> sm) {
                if (!sm.containsKey(seg)) return dest;
                Object sn = sm.get(seg);
                Map<String, Object> dm = (Map<String, Object>) curD;
                if (last || !dm.containsKey(seg) || !sameKind(dm.get(seg), sn)) { dm.put(seg, Json.cloneJsonValue(sn)); return dest; }
                curD = dm.get(seg); curS = sn;
            } else if (curS instanceof List<?> sl && Json.isArrayIndexSegment(seg)) {
                int idx = Integer.parseInt(seg);
                if (idx < 0 || idx >= sl.size()) return dest;
                Object sn = sl.get(idx);
                List<Object> dl = (List<Object>) curD;
                boolean added = dl.size() <= idx;
                while (dl.size() <= idx) dl.add(Json.cloneJsonValue(sl.get(dl.size())));
                if (added) return dest;
                if (last || !sameKind(dl.get(idx), sn)) { dl.set(idx, Json.cloneJsonValue(sn)); return dest; }
                curD = dl.get(idx); curS = sn;
            } else return dest;
        }
        return dest;
    }

    static List<Map<String, Object>> cartesianDomain(Map<String, ? extends List<?>> domains) {
        return DriftSelect.cartesianDomain(domains);
    }
}

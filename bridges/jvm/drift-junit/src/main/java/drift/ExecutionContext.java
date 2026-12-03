package drift;

import static drift.DriftViewChecks.badState;
import static drift.Json.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/** Optional execution context of the inventory sidecar: execution_ref (version 2), pack_ref and touched paths. */
final class ExecutionContext {
    private ExecutionContext() {
    }

    /** The validated execution reference, or null when none is configured. */
    static String executionRef() {
        String ref = DriftListener.propOrEnv(DriftListener.EXECUTION_REF, "DRIFT_EXECUTION_REF");
        if (ref != null && !ref.matches("sha256:[0-9a-f]{64}")) throw badState("invalid drift.executionRef / DRIFT_EXECUTION_REF");
        return ref;
    }

    /** Appends pack_ref and touched after the snapshot; touched is always written with an execution reference. */
    static void appendTail(StringBuilder json, String executionRef) {
        String pr = DriftListener.propOrEnv(DriftListener.PACK_REF, "DRIFT_PACK_REF");
        if (pr != null) {
            if (!validPackRef(pr)) throw badState("invalid drift.packRef / DRIFT_PACK_REF");
            field(json.append(','), "pack_ref", pr);
        }
        TreeSet<String> touched = new TreeSet<>();
        String raw = DriftListener.propOrEnv(DriftListener.TOUCHED, "DRIFT_TOUCHED");
        for (String v : raw == null ? new String[0] : raw.split("[\\n,]+")) {
            String p = v.trim();
            if (p.isEmpty()) continue;
            if (!safePath(p)) throw badState("invalid touched path: " + p);
            touched.add(p);
        }
        if (!touched.isEmpty() || executionRef != null) field(json.append(','), "touched", new ArrayList<>(touched));
    }

    /** Rejects a prior sidecar whose version, execution_ref, pack_ref or touched paths are malformed. */
    static void checkHead(Path sidecar, Map<String, Object> inv) {
        Object ver = inv.get("version");
        boolean v2 = Long.valueOf(2).equals(ver);
        if (!(v2 || Long.valueOf(1).equals(ver))
                || (v2 ? !(inv.get("execution_ref") instanceof String ref && ref.matches("sha256:[0-9a-f]{64}"))
                        : inv.containsKey("execution_ref"))) {
            throw badState(sidecar + " has an invalid inventory shape");
        }
        if (inv.containsKey("pack_ref") && !(inv.get("pack_ref") instanceof String pr && validPackRef(pr))) {
            throw badState(sidecar + " has an invalid pack_ref");
        }
        if (!inv.containsKey("touched")) return;
        if (!(inv.get("touched") instanceof List<?> list) || !list.stream().allMatch(String.class::isInstance)) {
            throw badState(sidecar + " has invalid touched paths");
        }
        List<String> ps = list.stream().map(String.class::cast).toList();
        if (!ps.stream().allMatch(ExecutionContext::safePath)) throw badState(sidecar + " has an invalid touched path");
        if (!ps.equals(ps.stream().distinct().sorted().toList())) throw badState(sidecar + " touched paths are not sorted and unique");
    }

    private static boolean validPackRef(String v) { return v.matches("dr(?:1|2b):[0-9a-f]{12}"); }

    private static boolean safePath(String p) {
        return !p.startsWith("/") && !p.contains("\\")
                && List.of(p.split("/", -1)).stream().noneMatch(s -> s.isEmpty() || s.equals(".") || s.equals(".."));
    }

    static boolean inputsUnchanged(Map<Path, String> inputPaths) {
        for (var e : inputPaths.entrySet()) {
            try {
                Path abs = e.getKey();
                if (!Files.isRegularFile(abs)) return false;
                String v = e.getValue();
                int sep = v.indexOf('|');
                String sig = v.substring(0, sep), dig = v.substring(sep + 1);
                if (sig.startsWith("L:") ? !DriftInternal.fileSignature(abs).equals(sig) : !DriftInternal.sha256File(abs).equals(dig)) {
                    return false;
                }
            } catch (RuntimeException ex) { return false; }
        }
        return true;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> buildInput(Map<String, Object> when, Map<String, String> wp, Map<String, Object> base, boolean bare) {
        Object out = cloneJsonValue(base == null ? Map.of() : base);
        for (var e : when.entrySet()) {
            String k = e.getKey();
            if (wp.containsKey(k)) out = writeJsonPointer(out, wp.get(k), e.getValue(), bare);
            else if (out instanceof Map<?, ?> m) ((Map<String, Object>) m).put(k, cloneJsonValue(e.getValue()));
        }
        return out instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
    }

    static Number maxNum(Number a, Number b) { return a == null ? b : (b == null || a.doubleValue() >= b.doubleValue() ? a : b); }
    static Number minNum(Number a, Number b) { return a == null ? b : (b == null || a.doubleValue() <= b.doubleValue() ? a : b); }

    static int relPeerRank(Object v) {
        if (!isRelationalMap(v) || !(v instanceof Map<?, ?> m)) return 0;
        return m.get("sum_fields") instanceof List<?> sf ? 2 + sf.size()
                : (m.containsKey("eq_field") || m.containsKey("ge_field") || m.containsKey("le_field") ? 1 : 0);
    }

    static PointerLookup resolveStubPeer(Object rawRef, Object base, Map<String, Object> idx, Map<String, String> wp, Map<String, String> tp) {
        if (!(rawRef instanceof String ref) || ref.isBlank()) return new PointerLookup(false, null);
        String s = ref.trim(), bare = s.replaceFirst("^/+", "");
        if (s.startsWith("/")) {
            PointerLookup r = readJsonPointer(base, s);
            if (r.found() && !isRelationalMap(r.value())) return r;
        } else {
            if (base instanceof Map<?, ?> bm && bm.containsKey(s) && !isRelationalMap(bm.get(s))) return new PointerLookup(true, bm.get(s));
            for (var pm : List.of(tp == null ? Map.<String, String>of() : tp, wp == null ? Map.<String, String>of() : wp)) {
                if (pm.containsKey(s)) {
                    PointerLookup r = readJsonPointer(base, pm.get(s));
                    if (r.found() && !isRelationalMap(r.value())) return r;
                }
            }
            PointerLookup r = readJsonPointer(base, "/" + bare);
            if (r.found() && !isRelationalMap(r.value())) return r;
        }
        String rawTgt = s.startsWith("/") ? s : (tp != null && tp.containsKey(s) ? tp.get(s) : (wp != null && wp.containsKey(s) ? wp.get(s) : "/" + bare));
        String tgt = splitResourcePointer(rawTgt)[1];
        if (idx != null) for (String c : List.of(s, bare, tgt)) if (!c.isEmpty() && idx.containsKey(c)) return new PointerLookup(true, idx.get(c));
        return new PointerLookup(false, null);
    }

    private static void putIdx(Map<String, Object> idx, String k, Object v, Map<String, String> proj) {
        idx.put(k, v);
        String p = proj == null ? "" : splitResourcePointer(proj.getOrDefault(k, ""))[1];
        if (p.startsWith("/")) idx.put(p, v);
    }

    static Map<String, Object> buildPeerIndex(Map<String, Object> wm, Map<String, Object> tm, Map<String, String> wp, Map<String, String> tp) {
        Map<String, Object> idx = new LinkedHashMap<>();
        if (wm != null) for (var e : wm.entrySet()) if (!isRelationalMap(e.getValue())) putIdx(idx, e.getKey(), e.getValue(), wp);
        List<Map.Entry<String, Object>> rels = new ArrayList<>();
        if (tm != null) for (var e : tm.entrySet()) {
            if (isRelationalMap(e.getValue())) rels.add(e);
            else putIdx(idx, e.getKey(), e.getValue(), tp);
        }
        if (!rels.isEmpty()) {
            rels.sort((a, b) -> relPeerRank(a.getValue()) != relPeerRank(b.getValue())
                    ? Integer.compare(relPeerRank(a.getValue()), relPeerRank(b.getValue())) : a.getKey().compareTo(b.getKey()));
            for (int pass = 0; pass < 8; pass++) {
                boolean progress = false;
                for (var e : rels) {
                    if (idx.containsKey(e.getKey()) || !(e.getValue() instanceof Map<?, ?> m)) continue;
                    boolean miss = false;
                    for (String fk : List.of("eq_field", "ge_field", "le_field")) {
                        if (m.containsKey(fk) && !resolveStubPeer(m.get(fk), Map.of(), idx, wp, tp).found()) { miss = true; break; }
                    }
                    if (miss || (m.get("sum_fields") instanceof List<?> sf && sf.stream().anyMatch(x -> !resolveStubPeer(x, Map.of(), idx, wp, tp).found()))) continue;
                    putIdx(idx, e.getKey(), DriftStubs.witnessVariants(e.getValue(), Map.of(), idx, wp, tp).get(0), tp);
                    progress = true;
                }
                if (!progress) break;
            }
        }
        return idx;
    }
}

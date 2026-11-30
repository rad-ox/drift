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
        if (ref != null && !ref.matches("sha256:[0-9a-f]{64}")) {
            throw badState("invalid drift.executionRef / DRIFT_EXECUTION_REF");
        }
        return ref;
    }

    /** Appends pack_ref and touched after the snapshot; touched is always written with an execution reference. */
    static void appendTail(StringBuilder json, String executionRef) {
        String packRef = DriftListener.propOrEnv(DriftListener.PACK_REF, "DRIFT_PACK_REF");
        if (packRef != null) {
            if (!validPackRef(packRef)) {
                throw badState("invalid drift.packRef / DRIFT_PACK_REF");
            }
            Json.field(json.append(','), "pack_ref", packRef);
        }
        TreeSet<String> touched = new TreeSet<>();
        String raw = DriftListener.propOrEnv(DriftListener.TOUCHED, "DRIFT_TOUCHED");
        for (String value : raw == null ? new String[0] : raw.split("[\\n,]+")) {
            String path = value.trim();
            if (path.isEmpty()) {
                continue;
            }
            if (!safePath(path)) {
                throw badState("invalid touched path: " + path);
            }
            touched.add(path);
        }
        if (!touched.isEmpty() || executionRef != null) {
            Json.field(json.append(','), "touched", new ArrayList<>(touched));
        }
    }

    /** Rejects a prior sidecar whose version, execution_ref, pack_ref or touched paths are malformed. */
    static void checkHead(Path sidecar, Map<String, Object> inventory) {
        Object version = inventory.get("version");
        boolean v2 = Long.valueOf(2).equals(version);
        if (!(v2 || Long.valueOf(1).equals(version))
                || (v2 ? !(inventory.get("execution_ref") instanceof String ref && ref.matches("sha256:[0-9a-f]{64}"))
                        : inventory.containsKey("execution_ref"))) {
            throw badState(sidecar + " has an invalid inventory shape");
        }
        if (inventory.containsKey("pack_ref")
                && !(inventory.get("pack_ref") instanceof String packRef && validPackRef(packRef))) {
            throw badState(sidecar + " has an invalid pack_ref");
        }
        if (!inventory.containsKey("touched")) {
            return;
        }
        if (!(inventory.get("touched") instanceof List<?> list) || !list.stream().allMatch(String.class::isInstance)) {
            throw badState(sidecar + " has invalid touched paths");
        }
        List<String> paths = list.stream().map(String.class::cast).toList();
        if (!paths.stream().allMatch(ExecutionContext::safePath)) {
            throw badState(sidecar + " has an invalid touched path");
        }
        if (!paths.equals(paths.stream().distinct().sorted().toList())) {
            throw badState(sidecar + " touched paths are not sorted and unique");
        }
    }

    private static boolean validPackRef(String value) {
        return value.matches("dr(?:1|2b):[0-9a-f]{12}");
    }

    private static boolean safePath(String path) {
        return !path.startsWith("/") && !path.contains("\\") && List.of(path.split("/", -1)).stream()
                .noneMatch(s -> s.isEmpty() || s.equals(".") || s.equals(".."));
    }

    static boolean inputsUnchanged(Map<Path, String> inputPaths) {
        for (Map.Entry<Path, String> e : inputPaths.entrySet()) {
            try {
                Path abs = e.getKey();
                if (!Files.isRegularFile(abs)) return false;
                String v = e.getValue();
                int sep = v.indexOf('|');
                String sig = v.substring(0, sep);
                String dig = v.substring(sep + 1);
                if (sig.startsWith("L:")
                        ? !DriftInternal.fileSignature(abs).equals(sig)
                        : !DriftInternal.sha256File(abs).equals(dig)) {
                    return false;
                }
            } catch (RuntimeException ex) {
                return false;
            }
        }
        return true;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> buildInput(Map<String, Object> when, Map<String, String> whenProj, Map<String, Object> base, boolean bare) {
        Object out = cloneJsonValue(base == null ? Map.of() : base);
        for (Map.Entry<String, Object> e : when.entrySet()) {
            String key = e.getKey();
            Object val = e.getValue();
            if (whenProj.containsKey(key)) {
                out = writeJsonPointer(out, whenProj.get(key), val, bare);
            } else if (out instanceof Map<?, ?> m) {
                ((Map<String, Object>) m).put(key, cloneJsonValue(val));
            }
        }
        return out instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
    }

    static Number maxNum(Number a, Number b) { return a == null ? b : (b == null || a.doubleValue() >= b.doubleValue() ? a : b); }
    static Number minNum(Number a, Number b) { return a == null ? b : (b == null || a.doubleValue() <= b.doubleValue() ? a : b); }

    static int relPeerRank(Object val) {
        if (!isRelationalMap(val) || !(val instanceof Map<?, ?> m)) return 0;
        return m.get("sum_fields") instanceof List<?> sf ? 2 + sf.size() : (m.containsKey("eq_field") || m.containsKey("ge_field") || m.containsKey("le_field") ? 1 : 0);
    }

    static PointerLookup resolveStubPeer(Object rawRef, Object base, Map<String, Object> peerIdx, Map<String, String> whenProjections, Map<String, String> thenProjections) {
        if (!(rawRef instanceof String ref) || ref.isBlank()) return new PointerLookup(false, null);
        String s = ref.trim();
        String bare = s.replaceFirst("^/+", "");
        if (s.startsWith("/")) {
            PointerLookup r = readJsonPointer(base, s);
            if (r.found() && !isRelationalMap(r.value())) return r;
        } else {
            if (base instanceof Map<?, ?> bm && bm.containsKey(s) && !isRelationalMap(bm.get(s))) {
                return new PointerLookup(true, bm.get(s));
            }
            for (Map<String, String> pm : List.of(thenProjections == null ? Map.<String, String>of() : thenProjections, whenProjections == null ? Map.<String, String>of() : whenProjections)) {
                if (pm.containsKey(s)) {
                    PointerLookup r = readJsonPointer(base, pm.get(s));
                    if (r.found() && !isRelationalMap(r.value())) return r;
                }
            }
            PointerLookup r = readJsonPointer(base, "/" + bare);
            if (r.found() && !isRelationalMap(r.value())) return r;
        }
        String rawTgt = s.startsWith("/") ? s : (thenProjections != null && thenProjections.containsKey(s) ? thenProjections.get(s) : (whenProjections != null && whenProjections.containsKey(s) ? whenProjections.get(s) : ("/" + bare)));
        String tgt = splitResourcePointer(rawTgt)[1];
        if (peerIdx != null) {
            for (String cand : List.of(s, bare, tgt)) {
                if (!cand.isEmpty() && peerIdx.containsKey(cand)) {
                    return new PointerLookup(true, peerIdx.get(cand));
                }
            }
        }
        return new PointerLookup(false, null);
    }

    static Map<String, Object> buildPeerIndex(Map<String, Object> whenMap, Map<String, Object> thenMap, Map<String, String> whenProjections, Map<String, String> thenProjections) {
        Map<String, Object> idx = new LinkedHashMap<>();
        if (whenMap != null) {
            for (Map.Entry<String, Object> e : whenMap.entrySet()) {
                if (isRelationalMap(e.getValue())) continue;
                idx.put(e.getKey(), e.getValue());
                String wp = whenProjections == null ? "" : splitResourcePointer(whenProjections.getOrDefault(e.getKey(), ""))[1];
                if (wp.startsWith("/")) idx.put(wp, e.getValue());
            }
        }
        List<Map.Entry<String, Object>> relEntries = new ArrayList<>();
        if (thenMap != null) {
            for (Map.Entry<String, Object> e : thenMap.entrySet()) {
                if (isRelationalMap(e.getValue())) {
                    relEntries.add(e);
                    continue;
                }
                idx.put(e.getKey(), e.getValue());
                String tp = thenProjections == null ? "" : splitResourcePointer(thenProjections.getOrDefault(e.getKey(), ""))[1];
                if (tp.startsWith("/")) idx.put(tp, e.getValue());
            }
        }
        if (!relEntries.isEmpty()) {
            relEntries.sort((a, b) -> relPeerRank(a.getValue()) != relPeerRank(b.getValue()) ? Integer.compare(relPeerRank(a.getValue()), relPeerRank(b.getValue())) : a.getKey().compareTo(b.getKey()));
            for (int pass = 0; pass < 8; pass++) {
                boolean progress = false;
                for (Map.Entry<String, Object> e : relEntries) {
                    if (idx.containsKey(e.getKey()) || !(e.getValue() instanceof Map<?, ?> m)) continue;
                    if ((m.containsKey("eq_field") && !resolveStubPeer(m.get("eq_field"), Map.of(), idx, whenProjections, thenProjections).found())
                            || (m.containsKey("ge_field") && !resolveStubPeer(m.get("ge_field"), Map.of(), idx, whenProjections, thenProjections).found())
                            || (m.containsKey("le_field") && !resolveStubPeer(m.get("le_field"), Map.of(), idx, whenProjections, thenProjections).found())
                            || (m.get("sum_fields") instanceof List<?> sfList && sfList.stream().anyMatch(sf -> !resolveStubPeer(sf, Map.of(), idx, whenProjections, thenProjections).found()))) {
                        continue;
                    }
                    Object w = DriftStubs.witnessVariants(e.getValue(), Map.of(), idx, whenProjections, thenProjections).get(0);
                    idx.put(e.getKey(), w);
                    String tp = thenProjections == null ? "" : splitResourcePointer(thenProjections.getOrDefault(e.getKey(), ""))[1];
                    if (tp.startsWith("/")) idx.put(tp, w);
                    progress = true;
                }
                if (!progress) break;
            }
        }
        return idx;
    }
}

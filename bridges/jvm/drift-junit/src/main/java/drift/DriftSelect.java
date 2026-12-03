package drift;

import static drift.DriftViewChecks.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;
import org.junit.platform.engine.*;
import org.junit.platform.engine.support.descriptor.MethodSource;
import org.junit.platform.launcher.PostDiscoveryFilter;

/**
 * Keeps only the tests chosen by {@code drift select --json}, read from the file named by the
 * system property {@code drift.select}; several files may be joined with the path separator.
 * Without the property, or when any selection widens, every test runs.
 */
public final class DriftSelect implements PostDiscoveryFilter {
    public static final String SELECT = "drift.select";

    private final Map<String, Set<String>> casesByContract;
    private final Set<String> methods;
    private final Set<String> codeHitContracts;
    private final boolean all;

    public DriftSelect() {
        DriftListener.validateConfig();
        boolean mut = Drift.mutationRun();
        String files = mut ? null : DriftListener.propOrEnv(SELECT, "DRIFT_SELECT");
        if (files == null && !mut) files = DriftInternal.sessionProperty("select", true);
        String cProp = mut ? null : DriftListener.propOrEnv("drift.contracts", "DRIFT_CONTRACTS");
        Map<String, Set<String>> byC = new HashMap<>();
        Set<String> selM = new HashSet<>(), hits = new HashSet<>();
        if (cProp != null && !cProp.isBlank()) for (String cid : cProp.split(",")) if (!cid.isBlank()) hits.add(cid.trim());
        boolean every = (files == null || files.isBlank()) && hits.isEmpty();
        if (files != null && !files.isBlank()) {
            for (String f : files.split(File.pathSeparator)) {
                if (f.isBlank()) continue;
                Map<String, Object> m = obj(read(Path.of(f)), f);
                if (Boolean.TRUE.equals(m.get("all"))) { every = true; break; }
                List<?> items = m.containsKey("contracts") ? list(m.get("contracts"), f + ".contracts") : List.of(m);
                for (Object item : items) {
                    Map<String, Object> cm = obj(item, f);
                    if (Boolean.TRUE.equals(cm.get("all"))) { every = true; break; }
                    String c = (String) cm.get("contract");
                    if (c != null) {
                        List<?> rep = list(cm.get("replayed_cases"), f + ".replayed_cases");
                        if (Boolean.TRUE.equals(cm.get("code_hit")) || (Boolean.TRUE.equals(cm.get("resource_hit")) && rep.isEmpty())) hits.add(c);
                        Set<String> cs = byC.computeIfAbsent(c, k -> new HashSet<>());
                        for (Object o : list(cm.get("cases"), f + ".cases")) cs.add((String) obj(o, f + ".cases").get("case"));
                        for (Object o : rep) cs.add((String) o);
                    }
                    for (Object o : list(cm.get("tests"), f + ".tests")) addMethod(selM, (String) o);
                }
                if (every) break;
            }
        }
        this.all = every;
        this.casesByContract = Map.copyOf(byC);
        this.methods = Set.copyOf(selM);
        this.codeHitContracts = Set.copyOf(hits);
    }

    private static void addMethod(Set<String> out, String test) {
        out.add(test);
        int h = test.indexOf('#');
        if (h > 0) {
            int i = h + 1;
            while (i < test.length() && Character.isJavaIdentifierPart(test.charAt(i))) i++;
            out.add(test.substring(0, i));
        }
    }

    private static FilterResult inc(String why) { return FilterResult.included("drift: " + why); }

    @Override
    public FilterResult apply(TestDescriptor d) {
        DriftListener.discovered(d);
        if (all || d.getSource().isEmpty() || !(d.getSource().get() instanceof MethodSource ms)) return inc("not narrowed");
        DriftCase tag;
        try { tag = ms.getJavaMethod().getAnnotation(DriftCase.class); }
        catch (RuntimeException e) { return inc("method not resolvable"); }
        if (tag != null) {
            if (codeHitContracts.contains(tag.contract())) return inc("code hit for contract " + tag.contract());
            Set<String> cs = casesByContract.get(tag.contract());
            if (cs != null && !cs.isEmpty()) {
                if (tag.cases().length == 0) return inc("dynamic contract " + tag.contract());
                for (String id : tag.cases()) if (cs.contains(id)) return inc("tagged with changed case " + id);
            }
        }
        String key = ms.getClassName() + "#" + ms.getMethodName();
        return methods.contains(key) ? inc("selected test " + key) : FilterResult.excluded("drift: not selected");
    }

    private static Object read(Path file) {
        try { return Json.read(file); }
        catch (IOException e) { throw new UncheckedIOException("cannot read the selection " + file, e); }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> obj(Object o, String where) {
        if (o instanceof Map<?, ?> m) return (Map<String, Object>) m;
        throw badState(where + " is not a JSON object");
    }

    private static List<?> list(Object o, String where) {
        if (o == null) return List.of();
        if (o instanceof List<?> l) return l;
        throw badState(where + " is not a JSON array");
    }

    static List<Long> intDomain(long min, long max) {
        if (min > max) throw badArg("invalid int domain [" + min + ", " + max + "]");
        long mid = (min / 2) + (max / 2) + ((min % 2 + max % 2) / 2);
        LinkedHashSet<Long> pts = new LinkedHashSet<>();
        if (min < 0 && max > 0) pts.add(0L);
        pts.add(min);
        if (min < max) pts.add(min + 1);
        pts.add(mid);
        if (max > min) pts.add(max - 1);
        pts.add(max);
        return List.copyOf(pts);
    }

    static List<String> enumDomain(String... values) {
        if (values == null || values.length == 0) throw badArg("enum domain must not be empty");
        return List.copyOf(new LinkedHashSet<>(List.of(values)));
    }

    static List<Boolean> boolDomain() { return List.of(Boolean.FALSE, Boolean.TRUE); }

    private static void writeJsonVal(StringBuilder b, Object v) {
        if (v == null) b.append("null");
        else if (v instanceof Boolean || v instanceof Number) b.append(v);
        else if (v instanceof String s) Json.quote(b, s);
        else if (v instanceof List<?> l) {
            b.append('[');
            for (int i = 0; i < l.size(); i++) {
                if (i > 0) b.append(',');
                writeJsonVal(b, l.get(i));
            }
            b.append(']');
        } else if (v instanceof Map<?, ?> m) {
            b.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!first) b.append(',');
                first = false;
                Json.quote(b, String.valueOf(e.getKey())).append(':');
                writeJsonVal(b, e.getValue());
            }
            b.append('}');
        } else Json.quote(b, String.valueOf(v));
    }

    static boolean observe(String contract, String caseId, String test, Map<String, Object> when, Map<String, Object> then) {
        String tgt = DriftListener.propOrEnv("drift.observe", "DRIFT_OBSERVE");
        if (tgt == null || then == null || then.isEmpty()) return false;
        Path out = tgt.endsWith(".jsonl") ? Path.of(tgt) : Path.of(tgt, "trace-" + ProcessHandle.current().pid() + ".jsonl");
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("kind", "trace");
        row.put("version", 1L);
        if (contract != null && !contract.isEmpty()) row.put("contract", contract);
        if (caseId != null && !caseId.isEmpty()) row.put("case", caseId);
        if (test != null && !test.isEmpty()) row.put("test", test);
        row.put("when", when == null ? Map.of() : when);
        row.put("then", then);
        StringBuilder sb = new StringBuilder();
        writeJsonVal(sb, row);
        try {
            if (out.getParent() != null) Files.createDirectories(out.getParent());
            Files.writeString(out, sb.append('\n').toString(), StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            return true;
        } catch (IOException e) { throw new UncheckedIOException(e); }
    }

    @SuppressWarnings("unchecked")
    public static List<String> precheckTestLiterals(String javaSource, Map<String, Map<String, Object>> views) {
        if (javaSource == null || views == null) return List.of();
        List<String> out = new ArrayList<>();
        for (Matcher m = Pattern.compile("@DriftCase\\s*\\(([^)]*)\\)").matcher(javaSource); m.find(); ) {
            String args = m.group(1);
            Matcher cm = Pattern.compile("contract\\s*=\\s*\"([^\"]+)\"").matcher(args);
            if (!cm.find()) continue;
            String cid = cm.group(1);
            Map<String, Object> v = views.get(cid);
            if (v == null) { out.add("test.unknown_contract: " + cid); continue; }
            Map<String, Object> cs = v.get("cases") instanceof Map<?, ?> map ? (Map<String, Object>) map : Map.of();
            Matcher csm = Pattern.compile("cases\\s*=\\s*(?:\\{([^}]*)\\}|\"([^\"]+)\")").matcher(args);
            if (csm.find()) {
                String body = csm.group(1) != null ? csm.group(1) : "\"" + csm.group(2) + "\"";
                for (Matcher lm = Pattern.compile("\"([^\"]+)\"").matcher(body); lm.find(); ) {
                    if (!cs.containsKey(lm.group(1))) out.add("test.unknown_case: " + cid + "." + lm.group(1));
                }
            }
        }
        return List.copyOf(out);
    }

    static List<Map<String, Object>> cartesianDomain(Map<String, ? extends List<?>> domains) {
        if (domains == null || domains.isEmpty()) throw badArg("Cartesian domain map must not be empty");
        List<String> keys = domains.keySet().stream().sorted().toList();
        int d = keys.size();
        List<List<?>> valsByKey = new ArrayList<>(d);
        Map<String, Object> cur = new LinkedHashMap<>(d);
        long prod = 1L;
        for (String k : keys) {
            List<?> vals = domains.get(k);
            if (vals == null || vals.isEmpty()) throw badArg("domain for key " + k + " must not be empty");
            valsByKey.add(vals);
            cur.put(k, vals.get(0));
            if (prod <= 16L) prod *= vals.size();
        }
        List<Map<String, Object>> out = new ArrayList<>();
        collectTuples(keys, valsByKey, 0, 0, prod <= 16L ? d : (d >= 3 ? 2 : d), cur, out);
        return List.copyOf(out);
    }

    private static void collectTuples(List<String> keys, List<List<?>> valsByKey, int pos, int exc,
            int maxExc, Map<String, Object> cur, List<Map<String, Object>> out) {
        if (pos == keys.size() || exc >= maxExc) { out.add(Collections.unmodifiableMap(new LinkedHashMap<>(cur))); return; }
        collectTuples(keys, valsByKey, pos + 1, exc, maxExc, cur, out);
        List<?> vals = valsByKey.get(pos);
        String key = keys.get(pos);
        for (int i = 1; i < vals.size(); i++) {
            cur.put(key, vals.get(i));
            collectTuples(keys, valsByKey, pos + 1, exc + 1, maxExc, cur, out);
        }
        cur.put(key, vals.get(0));
    }

    @SuppressWarnings("unchecked")
    static List<Object> profileSingleDomain(String contract, Map<String, Object> specs, String param) {
        if (param == null || param.isBlank()) throw badArg("profile parameter name must not be blank");
        Object raw = specs.get(param);
        if (raw == null) throw badArg("contract " + contract + " has no bounded param_specs." + param);
        Map<String, Object> spec = DriftInternal.map(raw, contract + ".param_specs." + param);
        String type = spec.get("type") instanceof String s ? s : "";
        if ("int".equals(type)) {
            if (!(spec.get("min") instanceof Number lo) || !(spec.get("max") instanceof Number hi))
                throw badArg("param_specs." + param + " requires numeric min and max");
            return (List<Object>) (List<?>) intDomain(lo.longValue(), hi.longValue());
        }
        if ("string".equals(type) && spec.get("enum") instanceof List<?> rawEnum && !rawEnum.isEmpty()) {
            return (List<Object>) (List<?>) enumDomain(rawEnum.stream().map(String::valueOf).toArray(String[]::new));
        }
        if ("bool".equals(type)) return (List<Object>) (List<?>) boolDomain();
        throw badArg("unsupported param_specs." + param + " type: " + type);
    }

    static List<Object> profileDomain(String contract, String param) {
        return profileSingleDomain(contract, DriftInternal.map(Drift.view(contract).getOrDefault("param_specs", Map.of()), contract + ".param_specs"), param);
    }

    static List<Map<String, Object>> profileDomain(String contract, Collection<String> params) {
        if (params == null || params.isEmpty()) throw badArg("profile parameter collection must not be empty");
        Map<String, Object> specs = DriftInternal.map(Drift.view(contract).getOrDefault("param_specs", Map.of()), contract + ".param_specs");
        Map<String, List<Object>> domains = new LinkedHashMap<>(params.size());
        for (String p : params) domains.put(p, profileSingleDomain(contract, specs, p));
        return cartesianDomain(domains);
    }
}

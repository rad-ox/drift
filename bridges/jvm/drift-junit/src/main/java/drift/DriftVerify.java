package drift;

import static drift.DriftViewChecks.badArg;
import static drift.DriftViewChecks.badState;
import static drift.Json.*;
import static drift.DriftViewChecks.fail;

import java.io.IOException;
import java.lang.annotation.Annotation;
import java.lang.reflect.*;
import java.nio.file.*;
import java.util.*;
import java.util.function.*;

/**
 * Supports closure-based JVM suites (such as Scala 3 MUnit {@code FunSuite}) and tuple, map,
 * iterable, record or Scala {@code Product} verification without external runtime dependencies.
 */
final class DriftVerify {
    private static final ThreadLocal<String> STANDALONE_TEST_ID = new ThreadLocal<>();
    private static final ThreadLocal<String> STANDALONE_LEVEL = new ThreadLocal<>();
    private static final ThreadLocal<Boolean> IN_ADVERSE = new ThreadLocal<>();

    private DriftVerify() {}

    record DynamicDriftCase(String contract, String[] cases, String level, boolean strictWhen) implements DriftCase {
        @Override public Class<? extends Annotation> annotationType() { return DriftCase.class; }
    }

    static boolean isDynamicTag(DriftCase tag) {
        return tag instanceof DynamicDriftCase && !tag.contract().isEmpty();
    }

    static DriftCase closureSlot() {
        return new DynamicDriftCase("", new String[0], "", false);
    }

    static void preCheckExpect(
            boolean inTest, DriftCase existing, String contract, String caseId, String level) {
        if (!inTest) return;
        if (existing == null) {
            if (level == null || level.isBlank()) {
                throw badState("the running test has no @DriftCase and cannot read " + contract + "." + caseId);
            }
            return;
        }
        if (!(existing instanceof DynamicDriftCase)) {
            if (!existing.contract().equals(contract)
                    || (existing.cases().length > 0 && !List.of(existing.cases()).contains(caseId))) {
                throw badState("the running test is tagged " + existing.contract() + " "
                        + List.of(existing.cases()) + " and cannot read " + contract + "." + caseId);
            }
        } else if (!existing.contract().isEmpty()
                && (!existing.contract().equals(contract)
                || (level != null && !level.isBlank() && !existing.level().equals(level.trim())))) {
            throw badState("bound to " + existing.contract() + " (" + existing.level() + "), cannot rebind " + contract + "." + caseId);
        }
    }

    static String inferLevel(String explicitLevel, DriftCase currentTag, Map<String, Object> caseMap) {
        if (explicitLevel != null && !explicitLevel.isBlank()) {
            return explicitLevel.trim();
        }
        if (currentTag != null && currentTag.level() != null && !currentTag.level().isBlank()) {
            return currentTag.level();
        }
        if (caseMap.get("at") instanceof List<?> atList
                && !atList.isEmpty()
                && atList.get(0) instanceof String firstAt
                && !firstAt.isBlank()) {
            return firstAt;
        }
        return "unit";
    }

    static void bindExpect(
            boolean inTest,
            ThreadLocal<DriftCase> tagLocal,
            String contract,
            String caseId,
            String level,
            Map<String, Object> caseMap) {
        DriftCase existing = tagLocal.get();
        if (inTest && existing != null && !(existing instanceof DynamicDriftCase) && existing.cases().length > 0) {
            return;
        }
        if (!inTest) {
            if (STANDALONE_TEST_ID.get() != null) {
                Drift.resetStandalone();
            }
            String effLevel = inferLevel(level, null, caseMap);
            tagLocal.set(new DynamicDriftCase(contract, new String[] {caseId}, effLevel, false));
            STANDALONE_LEVEL.set(effLevel);
            STANDALONE_TEST_ID.set(resolveCallerTestId(caseId));
            return;
        }
        String effLevel = inferLevel(level, existing, caseMap);
        boolean strict = existing != null && existing.strictWhen();
        if (existing instanceof DynamicDriftCase dyn && dyn.contract().equals(contract)) {
            Set<String> merged = new LinkedHashSet<>(Arrays.asList(dyn.cases()));
            merged.add(caseId);
            tagLocal.set(new DynamicDriftCase(contract, merged.toArray(String[]::new), effLevel, strict));
        } else {
            tagLocal.set(new DynamicDriftCase(contract, new String[] {caseId}, effLevel, strict));
        }
        STANDALONE_LEVEL.set(effLevel);
    }

    static void clearStandalone() {
        STANDALONE_TEST_ID.remove();
        STANDALONE_LEVEL.remove();
    }

    private static String resolveCallerTestId(String fallbackCaseId) {
        return StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE)
                .walk(frames -> frames
                        .filter(f -> !f.getClassName().startsWith("drift.")
                                && !f.getClassName().startsWith("java.")
                                && !f.getClassName().startsWith("jdk.")
                                && !f.getClassName().startsWith("org.junit."))
                        .findFirst()
                        .map(f -> {
                            String cls = f.getClassName();
                            if (cls.endsWith("$")) {
                                cls = cls.substring(0, cls.length() - 1);
                            }
                            String m = f.getMethodName();
                            if (m == null || m.isEmpty() || "<init>".equals(m)
                                    || m.contains("$anonfun") || m.contains("lambda$")) {
                                m = fallbackCaseId;
                            } else if (!m.endsWith("]")) {
                                m += "[" + fallbackCaseId + "]";
                            }
                            return cls + "#" + m;
                        })
                        .orElse("ScalaSuite#" + fallbackCaseId));
    }

    static void verify(Drift.Case c, Object... entries) {
        Map<String, Object> rawThen = c.thenRaw();
        Map<String, String> thenProj = c.projectionMap("then");
        boolean standalone = isStandalone();
        String testId = standalone ? activeStandaloneId(c.id()) : null;
        try {
            Map<String, Object> payload = toPayloadMap(entries);
            for (Map.Entry<String, Object> e : rawThen.entrySet()) {
                String key = e.getKey();
                Drift.mark(c.contract(), c.id(), key);
                boolean useProj = (thenProj.containsKey(key) && readJsonPointer(payload, thenProj.get(key)).found())
                        || !payload.containsKey(key);
                DriftViewChecks.checkProjectedLeaf(
                        c, key, e.getValue(), payload, useProj ? thenProj : Map.of(), useProj, "no check or projection for");
            }
            DriftObservations.recordPayload(c, payload, rawThen, thenProj);
            if (standalone && !DriftWhen.inRunCase()) {
                DriftWhen.checkStandalone(c);
                emitStandalone(testId, c, true, false);
            }
        } catch (Throwable err) {
            DriftObservations.clearCase(c.contract(), c.id());
            if (standalone && !DriftWhen.inRunCase()) emitStandalone(testId, c, false, false);
            throw err;
        }
    }

    static boolean isStandalone() {
        return !Boolean.TRUE.equals(Drift.inTest()) && !Drift.mutationRun();
    }

    static boolean inAdverse() {
        return Boolean.TRUE.equals(IN_ADVERSE.get());
    }

    static String activeStandaloneId(String caseId) {
        String id = STANDALONE_TEST_ID.get();
        return id != null ? id : resolveCallerTestId(caseId);
    }

    static void emitStandalone(String testId, Drift.Case c, boolean passed, boolean requireRead) {
        String level = STANDALONE_LEVEL.get() != null ? STANDALONE_LEVEL.get() : "unit";
        if (!passed) {
            DriftListener.recordStandaloneEvent(testId, c.contract(), List.of(c.id()), level, "failed", List.of());
            Drift.resetStandalone();
            return;
        }
        boolean isRead = Drift.read(c.contract(), c.id());
        if (requireRead && !isRead) return;
        DriftListener.recordStandaloneEvent(
                testId, c.contract(), List.of(c.id()), level, "passed", isRead ? List.of(c.id()) : List.of());
        if (isRead) Drift.resetStandalone();
    }

    static void emitStandaloneIfActive(Drift.Case c, boolean passed) {
        if (isStandalone() && !DriftWhen.inRunCase() && !inAdverse() && STANDALONE_TEST_ID.get() != null) {
            emitStandalone(STANDALONE_TEST_ID.get(), c, passed, false);
        }
    }

    static void recordStandaloneFrameOutcome(Drift.Case c, boolean passed) {
        if (isStandalone() && !DriftWhen.inRunCase()) {
            if (passed) DriftWhen.checkStandalone(c);
            emitStandalone(activeStandaloneId(c.id()), c, passed, true);
        }
    }

    static Map<String, Object> toPayloadMap(Object... entries) {
        if (entries == null || entries.length == 0) {
            return Map.of();
        }
        if (entries.length == 1 && !isPairLike(entries[0])) {
            Object single = normalizeValue(entries[0]);
            if (single instanceof Map<?, ?> m) {
                Map<String, Object> out = new LinkedHashMap<>();
                for (Map.Entry<?, ?> e : m.entrySet()) {
                    out.put(String.valueOf(e.getKey()), e.getValue());
                }
                return out;
            }
            throw badArg("verify expects key-value pairs, a Map, or a Product/Record");
        }
        boolean allPairs = true;
        for (Object item : entries) {
            if (!isPairLike(item)) {
                allPairs = false;
                break;
            }
        }
        if (allPairs) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Object item : entries) {
                Object[] kv = extractPair(item);
                out.put(String.valueOf(kv[0]), normalizeValue(kv[1]));
            }
            return out;
        }
        if (entries.length % 2 == 0) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (int i = 0; i < entries.length; i += 2) {
                out.put(String.valueOf(entries[i]), normalizeValue(entries[i + 1]));
            }
            return out;
        }
        throw badArg("verify expects (key -> value) tuples, a Map/Product, or even key/value arguments");
    }

    private static boolean isPairLike(Object obj) {
        if (obj == null) {
            return false;
        }
        if (obj instanceof Map.Entry<?, ?>) {
            return true;
        }
        Class<?> cls = obj.getClass();
        try {
            cls.getMethod("_1");
            cls.getMethod("_2");
            try {
                return "Tuple2".equals(cls.getMethod("productPrefix").invoke(obj));
            } catch (NoSuchMethodException e) {
                return true;
            }
        } catch (ReflectiveOperationException e) {
            return false;
        }
    }

    private static boolean isScalaMap(Class<?> c) {
        for (Class<?> cur = c; cur != null; cur = cur.getSuperclass()) {
            String n = cur.getName();
            if ("scala.collection.Map".equals(n) || "scala.collection.MapOps".equals(n)) return true;
            for (Class<?> iface : cur.getInterfaces()) {
                if (isScalaMap(iface)) return true;
            }
        }
        return false;
    }

    private static Object[] extractPair(Object obj) {
        if (obj instanceof Map.Entry<?, ?> e) {
            return new Object[] {e.getKey(), e.getValue()};
        }
        try {
            Class<?> cls = obj.getClass();
            Object k = cls.getMethod("_1").invoke(obj);
            Object v = cls.getMethod("_2").invoke(obj);
            return new Object[] {k, v};
        } catch (ReflectiveOperationException e) {
            throw badArg("cannot read tuple (_1, _2) from " + obj, e);
        }
    }

    static Object normalizeValue(Object val) {
        if (val == null || val instanceof String || val instanceof Number || val instanceof Boolean) {
            return val;
        }
        if (val instanceof Map<?, ?> m) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : m.entrySet()) {
                out.put(String.valueOf(e.getKey()), normalizeValue(e.getValue()));
            }
            return out;
        }
        if (val instanceof Iterable<?> it) {
            return normalizeIterator(it.iterator(), isScalaMap(val.getClass()));
        }
        Class<?> cls = val.getClass();
        if (cls.isRecord()) {
            Map<String, Object> out = new LinkedHashMap<>();
            try {
                for (RecordComponent rc : cls.getRecordComponents()) {
                    out.put(rc.getName(), normalizeValue(rc.getAccessor().invoke(val)));
                }
                return out;
            } catch (ReflectiveOperationException e) {
                throw badArg("cannot inspect record " + cls.getName(), e);
            }
        }
        boolean asMap = isScalaMap(cls);
        try {
            Method iterMethod = cls.getMethod("iterator");
            Object iterObj = iterMethod.invoke(val);
            if (iterObj instanceof Iterator<?> it) {
                return normalizeIterator(it, asMap);
            }
            if (iterObj != null) {
                Method hasNext = iterObj.getClass().getMethod("hasNext");
                Method next = iterObj.getClass().getMethod("next");
                List<Object> items = new ArrayList<>();
                while (Boolean.TRUE.equals(hasNext.invoke(iterObj))) {
                    items.add(next.invoke(iterObj));
                }
                return normalizeItems(items, asMap);
            }
        } catch (ReflectiveOperationException ignored) {
        }
        if (!isPairLike(val)) {
            try {
                Method arityM = cls.getMethod("productArity");
                Method nameM = cls.getMethod("productElementName", int.class);
                Method elemM = cls.getMethod("productElement", int.class);
                int n = (int) arityM.invoke(val);
                Map<String, Object> out = new LinkedHashMap<>();
                for (int i = 0; i < n; i++) {
                    String name = String.valueOf(nameM.invoke(val, i));
                    out.put(name, normalizeValue(elemM.invoke(val, i)));
                }
                return out;
            } catch (ReflectiveOperationException ignored) {
            }
        }
        return val;
    }

    private static Object normalizeIterator(Iterator<?> it, boolean asMap) {
        List<Object> items = new ArrayList<>();
        it.forEachRemaining(items::add);
        return normalizeItems(items, asMap);
    }

    private static Object normalizeItems(List<Object> items, boolean asMap) {
        if (items.isEmpty()) return asMap ? Map.of() : List.of();
        if (asMap || items.stream().allMatch(DriftVerify::isPairLike)) {
            Map<String, Object> map = new LinkedHashMap<>();
            for (Object item : items) { Object[] kv = extractPair(item); map.put(String.valueOf(kv[0]), normalizeValue(kv[1])); }
            return map;
        }
        return items.stream().map(DriftVerify::normalizeValue).toList();
    }

    static Map<String, String> projectionMap(String contract, String side) {
        Map<String, Object> view = Drift.view(contract);
        return view.get("projections") instanceof Map<?, ?> ? DriftStubs.extractProjectionMap(view, side) : Map.of();
    }

    static Map<String, String> planWhenPointers(Drift.Case c, Map<String, Object> effThen) {
        if (Drift.mutationRun() || !matchesStoredCase(c, effThen)) return null;
        Map<String, Object> p = DriftInternal.loadPlan(c.contract());
        if (p == null || !(p.get("cases") instanceof Map<?, ?> cs) || !(cs.get(c.id()) instanceof Map<?, ?> pc)
                || !(pc.get("when_pointers") instanceof Map<?, ?> wp) || wp.isEmpty()) return null;
        Map<String, String> out = new LinkedHashMap<>();
        wp.forEach((k, v) -> { if (k instanceof String ks && v instanceof String vs) out.put(ks, vs); });
        return out;
    }

    static boolean matchesStoredCase(Drift.Case c, Map<String, Object> effThen) {
        try {
            Map<String, Object> v = Drift.view(c.contract());
            if (!(v.get("cases") instanceof Map<?, ?> cs) || !(cs.get(c.id()) instanceof Map<?, ?> cm)) return false;
            Object st = cm.containsKey("then") ? cm.get("then") : Map.of(), sw = cm.containsKey("when") ? cm.get("when") : Map.of();
            return Objects.equals(effThen, st) && Objects.equals(c.whenRaw(), sw);
        } catch (RuntimeException ex) { return false; }
    }

    static Map<String, Object> buildOutput(Drift.Case c, Map<String, Object> base) {
        Drift.recordSelfStub(c.contract());
        if (!Drift.mutationRun() && matchesStoredCase(c, c.thenRaw()))
            return DriftStubs.buildStubForView(Drift.view(c.contract()), c.contract(), c.id(), base);
        Map<String, String> wp = c.projectionMap("when"), tp = c.projectionMap("then");
        return DriftStubs.synthesizeMap(c.thenRaw(), ExecutionContext.buildPeerIndex(c.whenRaw(), c.thenRaw(), wp, tp), wp, tp, base, true);
    }

    static <V> void checkAdverse(
            Drift.Case c,
            List<V> variants,
            Function<V, Object> execute,
            Map<String, ? extends Consumer<Object>> checks) {
        if (variants == null || variants.isEmpty() || execute == null) {
            throw badArg(
                    "checkAdverse for " + c.contract() + "." + c.id()
                            + " requires non-empty variants and an execute callback");
        }
        Map<String, String> pwp = planWhenPointers(c, c.thenRaw());
        Map<String, String> whenProj = pwp != null ? pwp : c.projectionMap("when");
        String pfx = c.contract() + "." + c.id();
        IN_ADVERSE.set(Boolean.TRUE);
        try {
            for (V variant : variants) {
                DriftProbes.checkBolaVariantPair(pfx, variant);
                if (variant instanceof Map<?, ?>) {
                    for (Map.Entry<String, Object> we : c.whenRaw().entrySet()) {
                        String wk = we.getKey();
                        String ptr = whenProj.getOrDefault(wk, "/" + wk.replace("~", "~0").replace("/", "~1"));
                        PointerLookup rd = readJsonPointer(variant, ptr, pwp != null);
                        if (rd.found() && !valuesEqual(rd.value(), we.getValue())) {
                            throw fail(c.contract() + "." + c.id() + ".when." + wk
                                    + " fixture mismatch: expected " + we.getValue() + ", got " + rd.value());
                        }
                    }
                }
                c.checkProjection(execute.apply(variant), checks);
            }
        } finally {
            IN_ADVERSE.remove();
        }
    }

    static boolean allFramesRead(Map<String, Object> view, String caseId, Set<String> seen) {
        for (String fr : DriftUiChecks.forbiddenWritesOf(view, caseId)) {
            if (!seen.contains("@frame:" + fr)) {
                return false;
            }
        }
        return true;
    }

    static boolean checkObjectKeysAndNotIn(String pfx, String key, Map<?, ?> exp, Object actual) {
        if (exp.containsKey("allowed_keys") || exp.containsKey("forbid_keys")) {
            if (!(actual instanceof Map<?, ?> actMap)) {
                throw fail(pfx + ": expected object for then." + key + ", got " + actual);
            }
            if (exp.containsKey("allowed_keys")) {
                if (!(exp.get("allowed_keys") instanceof List<?> allowedList)) {
                    throw fail(pfx + ": invalid allowed_keys on then." + key);
                }
                Set<String> allowedSet = new LinkedHashSet<>();
                for (Object item : allowedList) {
                    allowedSet.add(String.valueOf(item));
                }
                for (Object actKey : actMap.keySet()) {
                    String ak = String.valueOf(actKey);
                    if ("_frame".equals(ak) && actMap.get(actKey) instanceof Map<?, ?>) {
                        continue;
                    }
                    if (!allowedSet.contains(ak)) {
                        throw fail(pfx + ": unexpected key \"" + actKey + "\" outside allowed_keys " + allowedList);
                    }
                }
            }
            if (exp.containsKey("forbid_keys")) {
                Object fkObj = exp.get("forbid_keys");
                if (fkObj instanceof List<?> forbidList) {
                    for (Object fk : forbidList) {
                        if (DriftProbes.hasKeyRecursive(actMap, String.valueOf(fk), true)) {
                            throw fail(pfx + ": forbidden key \"" + fk + "\" present on then." + key);
                        }
                    }
                } else if (fkObj instanceof String fkStr) {
                    if (!DriftProbes.hasKeyRecursive(actMap, fkStr, true)) {
                        throw fail(pfx + ": drop-forbid-key mutant on then." + key + ".forbid_keys killed");
                    }
                } else {
                    throw fail(pfx + ": invalid forbid_keys on then." + key);
                }
            }
        }
        if (exp.containsKey("not_in")) {
            if (actual == null) throw fail(pfx + ": expected non-null value for then." + key + ".not_in");
            Object ni = exp.get("not_in");
            if (ni instanceof List<?> fl ? fl.stream().anyMatch(x -> valuesEqual(actual, x)) : !valuesEqual(actual, ni))
                throw fail(pfx + ": forbidden value " + actual + " in then." + key + ".not_in");
        }
        return false;
    }

    public static final Set<String> CAPABILITIES = Set.of(
            "allowed_keys",
            "case_frames",
            "counterexample_replay",
            "forbid_keys",
            "inventory_sidecar",
            "mutants",
            "not_in",
            "predicates",
            "projections",
            "relational_bounds",
            "stubs");

    public static Map<String, Object> bridgeCapabilities() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("bridge", "drift-junit");
        out.put("capabilities", new ArrayList<>(new TreeSet<>(CAPABILITIES)));
        out.put("runtime_baseline", "java-25-lts");
        out.put("schema", "drift.bridge-capabilities/1");
        out.put("version", "0.12.0");
        return out;
    }

    public static void requireCapabilities(Collection<String> required) {
        if (required == null) {
            throw badState("bridge.capability_unsupported:null");
        }
        for (String cap : required) {
            if (cap == null || cap.isBlank() || !CAPABILITIES.contains(cap.trim())) {
                throw badState("bridge.capability_unsupported:" + (cap == null ? "" : cap.trim()));
            }
        }
    }

    @SuppressWarnings("unchecked")
    public static int replayCounterexamples(
            Drift.Case c,
            Path cexDirOrFile,
            Function<Map<String, Object>, Object> sut) {
        if (cexDirOrFile == null || !Files.exists(cexDirOrFile)) {
            return 0;
        }
        List<Path> files = new ArrayList<>();
        if (Files.isDirectory(cexDirOrFile)) {
            try (var stream = Files.list(cexDirOrFile)) {
                stream.filter(p -> p.getFileName().toString().endsWith(".cex.json"))
                        .sorted()
                        .forEach(files::add);
            } catch (IOException e) {
                throw badState("cannot list counterexample directory " + cexDirOrFile, e);
            }
        } else if (cexDirOrFile.getFileName().toString().endsWith(".cex.json")) {
            files.add(cexDirOrFile);
        }
        int replayed = 0;
        for (java.nio.file.Path f : files) {
            final Object parsed;
            try {
                parsed = Json.read(f);
            } catch (java.io.IOException e) {
                throw new java.io.UncheckedIOException("cannot read counterexample fixture " + f, e);
            }
            if (!(parsed instanceof Map<?, ?> raw)) {
                throw badState("invalid counterexample fixture " + f);
            }
            Map<String, Object> doc = (Map<String, Object>) raw;
            if (!c.contract().equals(doc.get("contract"))) {
                continue;
            }
            String targetCase = doc.get("case") instanceof String s ? s : "";
            if (!targetCase.isEmpty() && !c.id().equals(targetCase)) {
                continue;
            }
            Object witObj = doc.get("witness");
            if (!(witObj instanceof Map<?, ?> witMap) || !(witMap.get("when") instanceof Map<?, ?> whenRaw)) {
                throw badState("counterexample fixture " + f + " is missing witness.when");
            }
            Drift.recordInput(f);
            Object actual = sut.apply((Map<String, Object>) whenRaw);
            c.checkProjection(actual);
            replayed++;
        }
        return replayed;
    }
}

package drift;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.Files.*;
import static drift.DriftViewChecks.*;
import static drift.Json.*;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import org.junit.platform.engine.*;
import org.junit.platform.engine.discovery.DiscoverySelectors;
import org.junit.platform.engine.support.descriptor.MethodSource;
import org.junit.platform.launcher.*;
import org.junit.platform.launcher.core.*;

/** Runs current then-value mutants in an isolated JUnit Platform pass. */
public final class MutationRunner {
    private static final long MUTATION_BUDGET_FACTOR = 3;
    static final long MIN_MUTANT_NANOS = 250_000_000L;

    private MutationRunner() {}

    /** Executes controls and mutants, writing version-bound results outside ordinary proof shards. */
    public static void run(Path manifestFile, Path resolved, Path eventsDirectory, Path resultsDirectory,
            List<String> testClasspath) throws IOException {
        byte[] manifestBytes = readAllBytes(manifestFile);
        Map<String, Object> manifest = object(read(manifestFile), manifestFile.toString());
        if (!Long.valueOf(1).equals(manifest.get("version"))) throw badArg("mutation manifest version must be 1");
        String manifestId = "sha256:" + sha256(manifestBytes);
        List<Target> targets = targets(manifest);
        List<TestMethod> inventory = testInventory(eventsDirectory);
        List<CaseKey> cases = targets.stream().map(t -> new CaseKey(t.contract, t.caseId)).distinct()
                .sorted(Comparator.comparing(CaseKey::contract).thenComparing(CaseKey::caseId)).toList();

        ClassLoader prevLoader = Thread.currentThread().getContextClassLoader();
        createDirectories(resultsDirectory);
        Path resultFile = resultsDirectory.resolve("results.jsonl");
        deleteIfExists(resultFile);

        List<String> records = new ArrayList<>();
        try (URLClassLoader loader = classLoader(testClasspath, prevLoader)) {
            Map<String, List<TestMethod>> testsByCase = taggedTests(inventory, eventsDirectory, loader);
            Thread.currentThread().setContextClassLoader(loader);
            Drift.beginMutationRun(resolved);
            List<TestEngine> engines = new ArrayList<>();
            ServiceLoader.load(TestEngine.class, loader).forEach(engines::add);
            if (engines.isEmpty()) {
                throw new IOException("no JUnit TestEngine providers are visible; test classpath entries: "
                        + testClasspath.stream().filter(p -> p.contains("junit") || p.contains("test-classes")).toList());
            }
            LauncherConfig cfg = LauncherConfig.builder()
                    .enableTestEngineAutoRegistration(false)
                    .enableTestExecutionListenerAutoRegistration(false)
                    .addTestEngines(engines.toArray(TestEngine[]::new)).build();
            Map<CaseKey, LauncherDiscoveryRequest> reqs = new HashMap<>();
            Map<CaseKey, Control> controls = new HashMap<>();
            long controlNanos = 0;
            for (CaseKey key : cases) {
                List<TestMethod> tests = testsByCase.getOrDefault(key.toString(), List.of());
                if (tests.isEmpty()) { controls.put(key, new Control(false, 0)); continue; }
                LauncherDiscoveryRequest req = discoveryRequest(tests);
                reqs.put(key, req);
                Execution ctrl = execute(req, cfg);
                controls.put(key, new Control(ctrl.passed(tests), ctrl.elapsedNanos));
                controlNanos += ctrl.elapsedNanos;
            }

            long batchBasis = batchBudgetBasisNanos(controlNanos, cases.size(), targets.size());
            long start = System.nanoTime();
            Map<Integer, Target> quarantined = new LinkedHashMap<>();
            for (int i = 0; i < targets.size(); i++) {
                Target t = targets.get(i);
                CaseKey key = new CaseKey(t.contract, t.caseId);
                Control ctrl = controls.getOrDefault(key, new Control(false, 0));
                String outcome;
                if (!ctrl.passed || controlNanos <= 0) outcome = "inconclusive";
                else if (budgetExceeded(System.nanoTime() - start, batchBasis)) { outcome = "inconclusive"; quarantined.put(i, t); }
                else {
                    outcome = evalMutant(t, ctrl, testsByCase.getOrDefault(key.toString(), List.of()), reqs.get(key), cfg, quarantined, i);
                }
                records.add(eventLine(manifestId, t, outcome, ctrl.passed ? "passed" : "failed"));
            }
            for (var entry : quarantined.entrySet()) {
                Target t = entry.getValue();
                CaseKey key = new CaseKey(t.contract, t.caseId);
                Control ctrl = controls.getOrDefault(key, new Control(false, 0));
                if (!ctrl.passed) continue;
                String outcome = evalMutant(t, ctrl, testsByCase.getOrDefault(key.toString(), List.of()), reqs.get(key), cfg, null, -1);
                records.set(entry.getKey(), eventLine(manifestId, t, outcome, "passed"));
            }
        } finally {
            Drift.endMutationRun();
            Thread.currentThread().setContextClassLoader(prevLoader);
        }
        writeString(resultFile, String.join("\n", records) + (records.isEmpty() ? "" : "\n"), UTF_8);
    }

    private static String evalMutant(Target t, Control ctrl, List<TestMethod> tests, LauncherDiscoveryRequest req,
            LauncherConfig cfg, Map<Integer, Target> quarantine, int idx) {
        Drift.setMutation(t.contract, t.caseId, t.path, t.after, t.rel);
        Execution ex;
        try { ex = execute(req, cfg); } finally { Drift.clearMutation(); }
        if (mutantBudgetExceeded(ex.elapsedNanos, ctrl.elapsedNanos)) {
            if (quarantine != null) quarantine.put(idx, t);
            return "inconclusive";
        }
        if (ex.hasOtherFailure()) return "inconclusive";
        if (ex.hasAssertionFailure()) return "killed";
        return ex.passed(tests) ? "survived" : "inconclusive";
    }

    private static List<Target> targets(Map<String, Object> manifest) {
        List<Target> out = new ArrayList<>();
        for (Object cv : arr(manifest.get("contracts"), "contracts")) {
            Map<String, Object> c = object(cv, "contracts[]");
            String id = string(c.get("id"), "contracts[].id"), dig = string(c.get("digest"), "contracts[].digest");
            for (Object mv : arr(c.get("mutants"), "mutants")) {
                Map<String, Object> m = object(mv, "mutants[]");
                Map<String, Object> rel = m.get("rel") instanceof Map<?, ?> ? object(m.get("rel"), "mutants[].rel") : null;
                out.add(new Target(string(m.get("id"), "mutants[].id"), id, dig,
                        string(m.get("case"), "mutants[].case"), string(m.get("path"), "mutants[].path"), m.get("after"), rel));
            }
        }
        out.sort(Comparator.comparing(Target::contract).thenComparing(Target::id));
        return List.copyOf(out);
    }

    private static String[] splitTestId(String val) {
        int h = val.indexOf('#');
        if (h <= 0 || h + 1 >= val.length()) return null;
        String m = val.substring(h + 1);
        int inv = m.indexOf('[');
        return new String[] {val.substring(0, h), inv >= 0 ? m.substring(0, inv) : m};
    }

    private static List<TestMethod> testInventory(Path eventsDir) throws IOException {
        if (!isDirectory(eventsDir)) return List.of();
        List<Path> sidecars;
        try (var ps = list(eventsDir)) { sidecars = ps.filter(p -> p.getFileName().toString().endsWith(".meta.json")).sorted().toList(); }
        Map<String, TestMethod> methods = new TreeMap<>();
        for (Path sc : sidecars) {
            Map<String, Object> inv = object(read(sc), sc.toString());
            for (Object entry : arr(inv.get("tests"), sc + ".tests")) {
                String v = string(entry, sc + ".tests[]");
                String[] parts = splitTestId(v);
                if (parts == null) throw badArg(sc + " has an invalid tagged test " + v);
                methods.put(parts[0] + "#" + parts[1], new TestMethod(parts[0], parts[1], true));
            }
        }
        return List.copyOf(methods.values());
    }

    private static Map<String, List<TestMethod>> taggedTests(List<TestMethod> inv, Path eventsDir, ClassLoader loader)
            throws IOException {
        Map<String, List<TestMethod>> out = new HashMap<>();
        Map<String, Class<?>> loaded = new HashMap<>();
        for (TestMethod t : inv) {
            Class<?> cls = loaded.get(t.className);
            if (cls == null) {
                try { cls = Class.forName(t.className, false, loader); loaded.put(t.className, cls); }
                catch (ClassNotFoundException e) { throw new IOException("tagged test class is missing from the test classpath: " + t.className, e); }
            }
            Method m = findMethod(cls, t.methodName);
            DriftCase tag = m.getAnnotation(DriftCase.class);
            if (tag == null) continue;
            TestMethod res = new TestMethod(t.className, t.methodName, m.getParameterCount() == 0);
            for (String cid : tag.cases()) out.computeIfAbsent(new CaseKey(tag.contract(), cid).toString(), k -> new ArrayList<>()).add(res);
        }
        if (isDirectory(eventsDir)) {
            try (var ps = list(eventsDir)) {
                for (Path f : ps.filter(p -> p.getFileName().toString().endsWith(".jsonl")).sorted().toList()) {
                    for (String line : readAllLines(f, UTF_8)) {
                        String tr = line.trim();
                        if (tr.isEmpty()) continue;
                        try {
                            Map<String, Object> ev = object(parse(tr), f.toString());
                            if (!(ev.get("contract") instanceof String cid) || !(ev.get("test") instanceof String tid)) continue;
                            String[] parts = splitTestId(tid);
                            if (parts == null) continue;
                            Class<?> cls = loaded.get(parts[0]);
                            if (cls == null) { cls = Class.forName(parts[0], false, loader); loaded.put(parts[0], cls); }
                            TestMethod tm = new TestMethod(parts[0], parts[1], hasZeroArgMethod(cls, parts[1]));
                            if (ev.get("cases") instanceof List<?> cs) {
                                for (Object c : cs) if (c instanceof String s && !s.isBlank()) {
                                    out.computeIfAbsent(new CaseKey(cid, s).toString(), k -> new ArrayList<>()).add(tm);
                                }
                            }
                        } catch (RuntimeException | ClassNotFoundException ignored) {}
                    }
                }
            }
        }
        out.replaceAll((k, ms) -> ms.stream().distinct().sorted(Comparator.comparing(TestMethod::id)).toList());
        return out;
    }

    private static boolean hasZeroArgMethod(Class<?> cls, String name) {
        for (Class<?> c = cls; c != null; c = c.getSuperclass()) {
            for (Method m : c.getDeclaredMethods()) if (m.getName().equals(name) && m.getParameterCount() == 0) return true;
        }
        return false;
    }

    private static Method findMethod(Class<?> cls, String name) throws IOException {
        for (Class<?> c = cls; c != null; c = c.getSuperclass()) {
            for (Method m : c.getDeclaredMethods()) if (m.getName().equals(name) && m.getAnnotation(DriftCase.class) != null) return m;
        }
        throw new IOException("tagged test method is missing or untagged: " + cls.getName() + "#" + name);
    }

    private static LauncherDiscoveryRequest discoveryRequest(List<TestMethod> tests) {
        List<DiscoverySelector> sels = new ArrayList<>(tests.size());
        for (TestMethod t : tests) {
            sels.add(t.zeroArg ? DiscoverySelectors.selectMethod(t.className, t.methodName) : DiscoverySelectors.selectClass(t.className));
        }
        return LauncherDiscoveryRequestBuilder.request().selectors(sels)
                .configurationParameter("junit.jupiter.execution.parallel.enabled", "false").build();
    }

    private static Execution execute(LauncherDiscoveryRequest req, LauncherConfig cfg) {
        if (req == null) return new Execution(Map.of(), 0);
        long start = System.nanoTime();
        ResultListener rl = new ResultListener();
        try { LauncherFactory.create(cfg).execute(req, new DriftListener(), rl); } finally { Drift.clearMutation(); }
        return new Execution(rl.results, System.nanoTime() - start);
    }

    private static URLClassLoader classLoader(List<String> cp, ClassLoader parent) throws IOException {
        List<URL> urls = new ArrayList<>(cp.size());
        for (String p : cp) urls.add(Path.of(p).toAbsolutePath().normalize().toUri().toURL());
        return new URLClassLoader(urls.toArray(URL[]::new), parent);
    }

    private static String eventLine(String manifest, Target t, String outcome, String control) {
        StringBuilder b = new StringBuilder("{");
        field(b, "manifest", manifest).append(',');
        field(b, "contract", t.contract).append(',');
        field(b, "digest", t.digest).append(',');
        field(b, "mutant", t.id).append(',');
        field(b, "case", t.caseId).append(',');
        field(b, "outcome", outcome).append(',');
        return field(b, "control", control).append('}').toString();
    }

    private static String sha256(byte[] bytes) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)); }
        catch (NoSuchAlgorithmException e) { throw badState("SHA-256 is unavailable", e); }
    }

    static boolean budgetExceeded(long mutNs, long ctrlNs) {
        if (mutNs < 0 || ctrlNs <= 0) return true;
        return mutNs >= (ctrlNs > Long.MAX_VALUE / MUTATION_BUDGET_FACTOR ? Long.MAX_VALUE : ctrlNs * MUTATION_BUDGET_FACTOR);
    }

    static boolean mutantBudgetExceeded(long mutNs, long ctrlNs) {
        if (mutNs < 0 || ctrlNs <= 0) return true;
        long scaled = ctrlNs > Long.MAX_VALUE / MUTATION_BUDGET_FACTOR ? Long.MAX_VALUE : ctrlNs * MUTATION_BUDGET_FACTOR;
        return mutNs >= Math.max(MIN_MUTANT_NANOS, scaled);
    }

    static long batchBudgetBasisNanos(long totalCtrlNs, int cases, int mutants) {
        if (totalCtrlNs <= 0) return 0;
        long mean = cases > 0 ? Math.max(1L, totalCtrlNs / cases) : totalCtrlNs;
        long scaled = mutants > 0 && mean > Long.MAX_VALUE / mutants ? Long.MAX_VALUE : mean * Math.max(1, mutants);
        long minBasis = mutants > 0 ? (MIN_MUTANT_NANOS / MUTATION_BUDGET_FACTOR) * mutants : totalCtrlNs;
        return Math.max(totalCtrlNs, Math.max(scaled, minBasis));
    }

    private static Map<String, Object> object(Object v, String where) {
        if (v instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (var e : map.entrySet()) {
                if (!(e.getKey() instanceof String k)) throw badArg(where + " has a non-string key");
                out.put(k, e.getValue());
            }
            return out;
        }
        throw badArg(where + " is not a JSON object");
    }

    private static List<?> arr(Object v, String where) {
        if (v instanceof List<?> l) return l;
        throw badArg(where + " is not a JSON array");
    }

    private static String string(Object v, String where) {
        if (v instanceof String s && !s.isBlank()) return s;
        throw badArg(where + " is not a non-empty string");
    }

    private record Target(String id, String contract, String digest, String caseId, String path, Object after, Map<String, Object> rel) {}
    private record TestMethod(String className, String methodName, boolean zeroArg) { String id() { return className + "#" + methodName; } }
    private record CaseKey(String contract, String caseId) { public String toString() { return contract + "\0" + caseId; } }
    private record Control(boolean passed, long elapsedNanos) {}

    private record Execution(Map<String, List<TestExecutionResult>> results, long elapsedNanos) {
        private static boolean isAssertionFail(TestExecutionResult r) {
            return r.getStatus() == TestExecutionResult.Status.FAILED && r.getThrowable().orElse(null) instanceof AssertionError;
        }

        boolean passed(List<TestMethod> tests) {
            for (TestMethod t : tests) {
                var os = results.get(t.id());
                if (os == null || os.isEmpty() || os.stream().anyMatch(r -> r.getStatus() != TestExecutionResult.Status.SUCCESSFUL)) return false;
            }
            return true;
        }

        boolean hasAssertionFailure() { return results.values().stream().flatMap(List::stream).anyMatch(Execution::isAssertionFail); }
        boolean hasOtherFailure() {
            return results.values().stream().flatMap(List::stream)
                    .anyMatch(r -> r.getStatus() != TestExecutionResult.Status.SUCCESSFUL && !isAssertionFail(r));
        }
    }

    private static final class ResultListener implements TestExecutionListener {
        private TestPlan plan;
        private final Map<String, List<TestExecutionResult>> results = new TreeMap<>();

        @Override public void testPlanExecutionStarted(TestPlan plan) { this.plan = plan; }
        @Override public void executionSkipped(TestIdentifier id, String reason) {
            if (id.isTest()) add(id, TestExecutionResult.aborted(new IllegalStateException("test skipped: " + reason)));
        }
        @Override public void executionFinished(TestIdentifier id, TestExecutionResult r) { if (id.isTest()) add(id, r); }

        private void add(TestIdentifier id, TestExecutionResult r) {
            for (TestIdentifier cur = id; cur != null; cur = plan.getParent(cur).orElse(null)) {
                if (cur.getSource().orElse(null) instanceof MethodSource ms) {
                    results.computeIfAbsent(ms.getClassName() + "#" + ms.getMethodName(), k -> new ArrayList<>()).add(r);
                    return;
                }
            }
        }
    }
}

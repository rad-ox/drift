package drift;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

class DriftPlanHardeningTest {
    @TempDir
    Path dir;

    private String savedResolved;

    @BeforeEach
    void setUp() {
        Drift.clearViews();
        savedResolved = System.getProperty(Drift.RESOLVED);
        System.clearProperty(Drift.RESOLVED);
    }

    @AfterEach
    void tearDown() {
        if (savedResolved == null) System.clearProperty(Drift.RESOLVED);
        else System.setProperty(Drift.RESOLVED, savedResolved);
        Drift.clearViews();
    }

    @Test
    void loadPlanRejectsWrongSchemaAndMismatchedDigestAndFallsBackToView() throws Exception {
        Path res = dir.resolve("plan-res");
        Path plans = res.resolve(".plans");
        Files.createDirectories(plans);
        Files.writeString(res.resolve("p-dig.json"),
                "{\"id\":\"p-dig\",\"digest\":\"sha256:aaa\",\"cases\":{\"ok\":{\"when\":{},\"then\":{\"v\":7}}}}");
        Files.writeString(res.resolve("p-ref.json"),
                "{\"id\":\"p-ref\",\"ref\":\"sha256:bbb\",\"cases\":{\"ok\":{\"when\":{},\"then\":{\"v\":9}}}}");
        System.setProperty(Drift.RESOLVED, res.toString());

        Path pDig = plans.resolve("p-dig.plan.json");
        Path pRef = plans.resolve("p-ref.plan.json");
        Files.writeString(pDig, "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:aaa\",\"cases\":{\"ok\":{\"stub_output\":{\"v\":77}}}}");
        Files.writeString(pRef, "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:bbb\",\"cases\":{\"ok\":{\"stub_output\":{\"v\":99}}}}");
        assertNotNull(DriftInternal.loadPlan("p-dig"));
        assertNotNull(DriftInternal.loadPlan("p-ref"));
        assertEquals(77L, DriftStubs.buildStub("p-dig", "ok", Map.of(), false).get("v"));

        for (String bad : List.of(
                "{\"schema\":\"drift.bridge-plan/1\",\"digest\":\"sha256:aaa\",\"cases\":{\"ok\":{\"stub_output\":{\"v\":999}}}}",
                "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:stale\",\"cases\":{\"ok\":{\"stub_output\":{\"v\":999}}}}",
                "{\"schema\":\"drift.bridge-plan/2\",\"cases\":{\"ok\":{\"stub_output\":{\"v\":999}}}}",
                "{\"schema\":\"drift.bridge-plan/999\",\"digest\":\"sha256:aaa\",\"cases\":{\"ok\":{\"stub_output\":{\"v\":999}}}}",
                "{\"digest\":\"sha256:aaa\",\"cases\":{\"ok\":{\"stub_output\":{\"v\":999}}}}")) {
            Drift.clearViews();
            Files.writeString(pDig, bad);
            assertNull(DriftInternal.loadPlan("p-dig"), bad);
            assertEquals(7L, DriftStubs.buildStub("p-dig", "ok", Map.of(), false).get("v"), bad);
        }
    }

    @SuppressWarnings("unchecked")
    private static void assertTracePreservesWitness(Map<String, Object> base0, Map<String, Object> withTrace, String label) {
        Map<String, Object> expected = new LinkedHashMap<>(base0);
        expected.put("trace", "keep");
        if (!expected.equals(withTrace)) {
            throw new AssertionError(label + ": expected " + expected + ", got " + withTrace);
        }
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        Map<String, Object> trace = Map.of("trace", "keep");
        Map<String, Object> objBase = Map.of("body", Map.of("label", "keep"));
        Map<String, Object> wantNest = Map.of("id", 7L, "region", "EU");

        if ("explicit".equals(args[0])) {
            if (DriftInternal.loadPlan("p") == null) throw new AssertionError("expected local plan cached");
            Object v = Drift.stub("up:p", "ok").get("v");
            if (!Long.valueOf(11L).equals(v)) throw new AssertionError("expected upstream v=11, got " + v);
            if (DriftInternal.loadPlan("p", Map.of("id", "p", "digest", "sha256:up")) != null)
                throw new AssertionError("expected mismatched view digest to reject cached plan");
            if (DriftInternal.loadPlan("p") == null) throw new AssertionError("expected local view to still match cached plan");

            // Exact object leaf /body replaces whole object.
            Map<String, Object> objRes = (Map<String, Object>) Drift.stub("c-obj", "ok", objBase).get("body");
            if (!Map.of("id", 7L).equals(objRes)) throw new AssertionError("explicit object leaf leaked sibling: " + objRes);

            // Overlapping parent /body + child /body/id retains parent fields and passes verifyStub.
            Map<String, Object> n0 = Drift.stub("c-nest", "ok"), nT = Drift.stub("c-nest", "ok", trace), nR = Drift.stub("c-nest", "ok", objBase);
            assertTracePreservesWitness(n0, nT, "explicit c-nest stub");
            if (!wantNest.equals(n0.get("body")) || !wantNest.equals(nR.get("body"))) throw new AssertionError("explicit nest wrong: " + List.of(n0, nR));
            Drift.verifyStub("c-nest", "ok", nT);
            Drift.verifyStub("c-nest", "ok", nR);
            Map<String, Object> nv0 = Drift.stubVariants("c-nest", "ok").get(0), nvT = Drift.stubVariants("c-nest", "ok", trace).get(0);
            assertTracePreservesWitness(nv0, nvT, "explicit c-nest variant");
            Drift.verifyStub("c-nest", "ok", nvT);

            // Resource-qualified colon key OUT:/key:/id (bare clause pointer /key:/id) preserves witness.
            Map<String, Object> c0 = Drift.stub("c-colon", "ok"), cT = Drift.stub("c-colon", "ok", trace);
            assertTracePreservesWitness(c0, cT, "explicit c-colon stub");
            if (!Map.of("id", 7L).equals(c0.get("key:"))) throw new AssertionError("explicit colon missing key: " + c0);
            Map<String, Object> cv0 = Drift.stubVariants("c-colon", "ok").get(0), cvT = Drift.stubVariants("c-colon", "ok", trace).get(0);
            assertTracePreservesWitness(cv0, cvT, "explicit c-colon variant");

            // Numeric object key /items/0/0 + /items/0/label, sparse /items/2/id, and invariant-only /res/body.
            checkR7Shapes("explicit", trace);
            // No-plan fallback with nonempty base preserves base and synthesizes projected leaves.
            Map<String, Object> np = Drift.stub("c-noplan", "ok", trace);
            if (!"keep".equals(np.get("trace")) || !Map.of("id", 7L).equals(np.get("body")))
                throw new AssertionError("no-plan fallback wrong: " + np);
            return;
        }

        // Clean-env auto-batch mode (DRIFT_RESOLVED unset, no live session).
        Path batchPlans = Path.of(args[1]);
        Map<String, Object> arrBase = Map.of("items", List.of(Map.of("label", "keep"), Map.of("other", 2L)));

        // 1. Cold auto-resolve shape checks.
        for (Map<String, Object> out : List.of(Drift.stub("c-proj", "ok", objBase), Drift.stubVariants("c-proj", "ok", objBase).get(0))) {
            Map<String, Object> b = (Map<String, Object>) out.get("body");
            if (!"keep".equals(b.get("label")) || !Long.valueOf(7L).equals(b.get("id"))) throw new AssertionError("cold scalar lost sibling: " + b);
        }
        for (Map<String, Object> out : List.of(Drift.stub("c-obj", "ok", objBase), Drift.stubVariants("c-obj", "ok", objBase).get(0))) {
            if (!Map.of("id", 7L).equals(out.get("body"))) throw new AssertionError("cold object leaf kept sibling: " + out.get("body"));
        }
        for (Map<String, Object> out : List.of(Drift.stub("c-arr", "ok", arrBase), Drift.stubVariants("c-arr", "ok", arrBase).get(0))) {
            List<?> items = (List<?>) out.get("items");
            if (items.size() != 2 || !Map.of("label", "keep", "id", 7L).equals(items.get(0)) || !Map.of("other", 2L).equals(items.get(1)))
                throw new AssertionError("cold array leaf corrupted: " + items);
        }

        // 2. Batch plan cache guard: only matching schema + digest enters PLAN_CACHE and is returned by loadPlan.
        Drift.clearViews();
        for (String id : List.of("c-proj", "c-obj", "c-arr", "c-str", "c-nest", "c-colon", "c-numkey", "c-pad", "c-inv")) {
            DriftInternal.AUTO_BATCH_CACHE.put(id, (Map<String, Object>) Json.read(Path.of(".drift", "resolved", id + ".json")));
        }
        DriftInternal.AUTO_BATCH_CACHE.put("good", Map.of("id", "good", "digest", "sha256:g1"));
        DriftInternal.AUTO_BATCH_CACHE.put("bad-schema", Map.of("id", "bad-schema", "digest", "sha256:s1"));
        DriftInternal.AUTO_BATCH_CACHE.put("bad-digest", Map.of("id", "bad-digest", "digest", "sha256:d1"));
        DriftInternal.cacheBatchPlans(batchPlans);
        if (!DriftInternal.PLAN_CACHE.containsKey("\u0000good")) throw new AssertionError("expected good in PLAN_CACHE");
        if (DriftInternal.PLAN_CACHE.containsKey("\u0000bad-schema")) throw new AssertionError("bad-schema cached");
        if (DriftInternal.PLAN_CACHE.containsKey("\u0000bad-digest")) throw new AssertionError("bad-digest cached");
        if (DriftInternal.loadPlan("good") == null) throw new AssertionError("expected loadPlan(good) != null");
        if (DriftInternal.loadPlan("bad-schema") != null) throw new AssertionError("expected loadPlan(bad-schema) == null");
        if (DriftInternal.loadPlan("bad-digest") != null) throw new AssertionError("expected loadPlan(bad-digest) == null");

        // 3. Warmed auto-batch public API returns compiled string witnesses for empty & nonempty bases.
        Map<String, Object> str0 = Drift.stub("c-str", "ok"), strT = Drift.stub("c-str", "ok", trace);
        if (!"okx".equals(str0.get("label"))) throw new AssertionError("warmed stub ignored plan string: " + str0);
        assertTracePreservesWitness(str0, strT, "warm c-str stub");
        List<Map<String, Object>> sv0 = Drift.stubVariants("c-str", "ok"), svT = Drift.stubVariants("c-str", "ok", trace);
        if (sv0.size() != 2 || !"okx".equals(sv0.get(0).get("label")) || !"okxx".equals(sv0.get(1).get("label")))
            throw new AssertionError("warmed stubVariants ignored plan strings: " + sv0);
        assertTracePreservesWitness(sv0.get(0), svT.get(0), "warm c-str variant 0");
        assertTracePreservesWitness(sv0.get(1), svT.get(1), "warm c-str variant 1");

        // 4. Warmed auto-batch projection-aware merge preserves siblings / replaces exact leaves / preserves array entries.
        for (Map<String, Object> out : List.of(Drift.stub("c-proj", "ok", objBase), Drift.stubVariants("c-proj", "ok", objBase).get(0))) {
            Map<String, Object> b = (Map<String, Object>) out.get("body");
            if (!"keep".equals(b.get("label")) || !Long.valueOf(7L).equals(b.get("id"))) throw new AssertionError("warm scalar lost sibling: " + b);
        }
        for (Map<String, Object> out : List.of(Drift.stub("c-obj", "ok", objBase), Drift.stubVariants("c-obj", "ok", objBase).get(0))) {
            if (!Map.of("id", 7L).equals(out.get("body"))) throw new AssertionError("warm object leaf kept sibling: " + out.get("body"));
        }
        for (Map<String, Object> out : List.of(Drift.stub("c-arr", "ok", arrBase), Drift.stubVariants("c-arr", "ok", arrBase).get(0))) {
            List<?> items = (List<?>) out.get("items");
            if (items.size() != 2 || !Map.of("label", "keep", "id", 7L).equals(items.get(0)) || !Map.of("other", 2L).equals(items.get(1)))
                throw new AssertionError("warm array leaf corrupted: " + items);
        }

        // 5. Warmed auto-batch overlapping parent /body + child /body/id and colon key OUT:/key:/id.
        Map<String, Object> wn0 = Drift.stub("c-nest", "ok"), wnT = Drift.stub("c-nest", "ok", trace), wnR = Drift.stub("c-nest", "ok", objBase);
        assertTracePreservesWitness(wn0, wnT, "warm c-nest stub");
        if (!wantNest.equals(wn0.get("body")) || !wantNest.equals(wnR.get("body"))) throw new AssertionError("warm nest wrong: " + List.of(wn0, wnR));
        Drift.verifyStub("c-nest", "ok", wnT);
        Drift.verifyStub("c-nest", "ok", wnR);
        Map<String, Object> wnv0 = Drift.stubVariants("c-nest", "ok").get(0), wnvT = Drift.stubVariants("c-nest", "ok", trace).get(0);
        assertTracePreservesWitness(wnv0, wnvT, "warm c-nest variant");
        Drift.verifyStub("c-nest", "ok", wnvT);

        Map<String, Object> wc0 = Drift.stub("c-colon", "ok"), wcT = Drift.stub("c-colon", "ok", trace);
        assertTracePreservesWitness(wc0, wcT, "warm c-colon stub");
        if (!Map.of("id", 7L).equals(wc0.get("key:"))) throw new AssertionError("warm colon missing key: " + wc0);
        Map<String, Object> wcv0 = Drift.stubVariants("c-colon", "ok").get(0), wcvT = Drift.stubVariants("c-colon", "ok", trace).get(0);
        assertTracePreservesWitness(wcv0, wcvT, "warm c-colon variant");
        checkR7Shapes("warm", trace);
    }

    @SuppressWarnings("unchecked")
    private static void checkR7Shapes(String mode, Map<String, Object> trace) {
        // 1. Numeric object key /items/0/0 + /items/0/label preserves Map type and both keys.
        Map<String, Object> nk0 = Drift.stub("c-numkey", "ok"), nkT = Drift.stub("c-numkey", "ok", trace);
        assertTracePreservesWitness(nk0, nkT, mode + " c-numkey stub");
        Drift.verifyStub("c-numkey", "ok", nkT);
        Map<String, Object> nkv0 = Drift.stubVariants("c-numkey", "ok").get(0), nkvT = Drift.stubVariants("c-numkey", "ok", trace).get(0);
        assertTracePreservesWitness(nkv0, nkvT, mode + " c-numkey variant");
        Drift.verifyStub("c-numkey", "ok", nkvT);
        Map<String, Object> nkBase = Map.of("items", List.of(Map.of("extra", "keep"), Map.of("second", 2L)));
        Map<String, Object> nkM = Drift.stub("c-numkey", "ok", nkBase);
        List<?> nkItems = (List<?>) nkM.get("items");
        if (nkItems.size() != 2 || !Map.of("extra", "keep", "0", 7L, "label", "ready").equals(nkItems.get(0)) || !Map.of("second", 2L).equals(nkItems.get(1)))
            throw new AssertionError(mode + " c-numkey base merge wrong: " + nkM);

        // 2. Sparse array /items/2/id preserves emitted {} padding entries (not null) with both disjoint and shorter-list bases.
        Map<String, Object> pad0 = Drift.stub("c-pad", "ok"), padT = Drift.stub("c-pad", "ok", trace);
        assertTracePreservesWitness(pad0, padT, mode + " c-pad stub");
        if (!List.of(Map.of(), Map.of(), Map.of("id", 7L)).equals(padT.get("items")))
            throw new AssertionError(mode + " c-pad padding wrong: " + padT);
        Map<String, Object> padV0 = Drift.stubVariants("c-pad", "ok").get(0), padVT = Drift.stubVariants("c-pad", "ok", trace).get(0);
        assertTracePreservesWitness(padV0, padVT, mode + " c-pad variant");
        Map<String, Object> padShort = Drift.stub("c-pad", "ok", Map.of("items", List.of(Map.of("keep", 1L))));
        if (!List.of(Map.of("keep", 1L), Map.of(), Map.of("id", 7L)).equals(padShort.get("items")))
            throw new AssertionError(mode + " c-pad short-base wrong: " + padShort);

        // 3. Invariant-only projection /res/body (not duplicated in case.then) is written alongside then.status.
        Map<String, Object> inv0 = Drift.stub("c-inv", "ok"), invT = Drift.stub("c-inv", "ok", trace);
        assertTracePreservesWitness(inv0, invT, mode + " c-inv stub");
        if (!Map.of("body", Map.of(), "status", 200L).equals(invT.get("res")))
            throw new AssertionError(mode + " c-inv missing invariant body: " + invT);
        Map<String, Object> invV0 = Drift.stubVariants("c-inv", "ok").get(0), invVT = Drift.stubVariants("c-inv", "ok", trace).get(0);
        assertTracePreservesWitness(invV0, invVT, mode + " c-inv variant");
        Map<String, Object> invSib = Drift.stub("c-inv", "ok", Map.of("res", Map.of("extra", 1L)));
        if (!Map.of("extra", 1L, "body", Map.of(), "status", 200L).equals(invSib.get("res")))
            throw new AssertionError(mode + " c-inv sibling merge wrong: " + invSib);
    }

    @Test
    void upstreamExplicitAndCleanEnvAutoBatchPlanHardening() throws Exception {
        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String objView = "{\"id\":\"c-obj\",\"digest\":\"sha256:o1\",\"projections\":{\"then\":{\"body\":\"/body\"}},\"cases\":{\"ok\":{\"when\":{},\"then\":{\"body\":{\"eq\":{\"id\":7}}}}}}";
        String objPlan = "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:o1\",\"cases\":{\"ok\":{\"then_pointers\":{\"body\":\"/body\"},\"clauses\":[{\"clause\":\"then.body\",\"pred\":\"body\",\"pointer\":\"/body\",\"conv\":1,\"rel\":{\"eq\":{\"id\":7}},\"constraint\":{\"eq\":{\"id\":7}}}],\"stub_output\":{\"body\":{\"id\":7}},\"stub_variants\":[{\"body\":{\"id\":7}}]}}}";
        String nestView = "{\"id\":\"c-nest\",\"digest\":\"sha256:n1\",\"projections\":{\"then\":{\"body\":\"/body\",\"id\":\"/body/id\"}},\"cases\":{\"ok\":{\"when\":{},\"then\":{\"body\":{\"eq\":{\"id\":7,\"region\":\"EU\"}},\"id\":7}}}}";
        String nestPlan = "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:n1\",\"cases\":{\"ok\":{\"then_pointers\":{\"body\":\"/body\",\"id\":\"/body/id\"},\"clauses\":[{\"clause\":\"then.body\",\"pred\":\"body\",\"pointer\":\"/body\",\"conv\":1,\"rel\":{\"eq\":{\"id\":7,\"region\":\"EU\"}},\"constraint\":{\"eq\":{\"id\":7,\"region\":\"EU\"}}},{\"clause\":\"then.id\",\"pred\":\"id\",\"pointer\":\"/body/id\",\"conv\":1,\"rel\":{\"eq\":7},\"constraint\":{\"eq\":7}}],\"stub_output\":{\"body\":{\"id\":7,\"region\":\"EU\"}},\"stub_variants\":[{\"body\":{\"id\":7,\"region\":\"EU\"}}]}}}";
        String colView = "{\"id\":\"c-colon\",\"digest\":\"sha256:k1\",\"projections\":{\"then\":{\"id\":\"OUT:/key:/id\"}},\"cases\":{\"ok\":{\"when\":{},\"then\":{\"id\":7}}}}";
        String colPlan = "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:k1\",\"cases\":{\"ok\":{\"then_pointers\":{\"id\":\"/key:/id\"},\"clauses\":[{\"clause\":\"then.id\",\"pred\":\"id\",\"pointer\":\"/key:/id\",\"conv\":1,\"rel\":{\"eq\":7},\"constraint\":{\"eq\":7}}],\"stub_output\":{\"key:\":{\"id\":7}},\"stub_variants\":[{\"key:\":{\"id\":7}}]}}}";
        String numView = "{\"id\":\"c-numkey\",\"digest\":\"sha256:nk1\",\"projections\":{\"then\":{\"n\":\"/items/0/0\",\"label\":\"/items/0/label\"}},\"cases\":{\"ok\":{\"when\":{},\"then\":{\"n\":7,\"label\":\"ready\"}}}}";
        String numPlan = "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:nk1\",\"cases\":{\"ok\":{\"then_pointers\":{\"n\":\"/items/0/0\",\"label\":\"/items/0/label\"},\"clauses\":[{\"clause\":\"then.n\",\"pred\":\"n\",\"pointer\":\"/items/0/0\",\"conv\":1,\"rel\":{\"eq\":7},\"constraint\":{\"eq\":7}},{\"clause\":\"then.label\",\"pred\":\"label\",\"pointer\":\"/items/0/label\",\"conv\":1,\"rel\":{\"eq\":\"ready\"},\"constraint\":{\"eq\":\"ready\"}}],\"stub_output\":{\"items\":[{\"0\":7,\"label\":\"ready\"}]},\"stub_variants\":[{\"items\":[{\"0\":7,\"label\":\"ready\"}]}]}}}";
        String padView = "{\"id\":\"c-pad\",\"digest\":\"sha256:pad1\",\"projections\":{\"then\":{\"id\":\"/items/2/id\"}},\"cases\":{\"ok\":{\"when\":{},\"then\":{\"id\":7}}}}";
        String padPlan = "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:pad1\",\"cases\":{\"ok\":{\"then_pointers\":{\"id\":\"/items/2/id\"},\"clauses\":[{\"clause\":\"then.id\",\"pred\":\"id\",\"pointer\":\"/items/2/id\",\"conv\":1,\"rel\":{\"eq\":7},\"constraint\":{\"eq\":7}}],\"stub_output\":{\"items\":[{},{},{\"id\":7}]},\"stub_variants\":[{\"items\":[{},{},{\"id\":7}]}]}}}";
        String invView = "{\"id\":\"c-inv\",\"digest\":\"sha256:inv1\",\"projections\":{\"then\":{\"body\":\"/res/body\",\"status\":\"/res/status\"}},\"invariants\":{\"body\":{\"forbid_keys\":[\"secret\"]}},\"cases\":{\"ok\":{\"when\":{},\"then\":{\"status\":200}}}}";
        String invPlan = "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:inv1\",\"cases\":{\"ok\":{\"then_pointers\":{\"status\":\"/res/status\"},\"clauses\":[{\"clause\":\"invariants.body\",\"pred\":\"body\",\"pointer\":\"/res/body\",\"conv\":1,\"rel\":{\"forbid_keys\":[\"secret\"]},\"constraint\":{\"keys\":{\"forbid\":[\"secret\"]}}},{\"clause\":\"then.status\",\"pred\":\"status\",\"pointer\":\"/res/status\",\"conv\":1,\"rel\":{\"eq\":200},\"constraint\":{\"eq\":200}}],\"stub_output\":{\"res\":{\"body\":{},\"status\":200}},\"stub_variants\":[{\"res\":{\"body\":{},\"status\":200}}]}}}";

        Path work = dir.resolve("up-work"), res = work.resolve("res"), plans = res.resolve(".plans"), up = work.resolve(".drift").resolve("upstream");
        Files.createDirectories(plans);
        Files.createDirectories(up);
        Files.writeString(res.resolve("p.json"), "{\"id\":\"p\",\"digest\":\"sha256:local\",\"cases\":{\"ok\":{\"when\":{},\"then\":{\"v\":10}}}}");
        Files.writeString(plans.resolve("p.plan.json"), "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:local\",\"cases\":{\"ok\":{\"then_pointers\":{\"v\":\"/v\"},\"stub_output\":{\"v\":22}}}}");
        Files.writeString(up.resolve("up.json"), "{\"kind\":\"boundary\",\"area\":\"up\",\"contracts\":[{\"id\":\"p\",\"digest\":\"sha256:up\",\"cases\":{\"ok\":{\"when\":{},\"then\":{\"v\":11}}}}]}");
        Files.writeString(res.resolve("c-obj.json"), objView);
        Files.writeString(plans.resolve("c-obj.plan.json"), objPlan);
        Files.writeString(res.resolve("c-nest.json"), nestView);
        Files.writeString(plans.resolve("c-nest.plan.json"), nestPlan);
        Files.writeString(res.resolve("c-colon.json"), colView);
        Files.writeString(plans.resolve("c-colon.plan.json"), colPlan);
        Files.writeString(res.resolve("c-numkey.json"), numView);
        Files.writeString(plans.resolve("c-numkey.plan.json"), numPlan);
        Files.writeString(res.resolve("c-pad.json"), padView);
        Files.writeString(plans.resolve("c-pad.plan.json"), padPlan);
        Files.writeString(res.resolve("c-inv.json"), invView);
        Files.writeString(plans.resolve("c-inv.plan.json"), invPlan);
        Files.writeString(res.resolve("c-noplan.json"), "{\"id\":\"c-noplan\",\"digest\":\"sha256:np1\",\"projections\":{\"then\":{\"id\":\"/body/id\"}},\"cases\":{\"ok\":{\"when\":{},\"then\":{\"id\":7}}}}");

        ProcessBuilder pb = new ProcessBuilder(javaBin, "-D" + Drift.RESOLVED + "=" + res,
                "-Ddrift.session=" + work.resolve("no-session.json"), "-cp", System.getProperty("java.class.path"),
                DriftPlanHardeningTest.class.getName(), "explicit");
        pb.directory(work.toFile());
        pb.environment().remove("DRIFT_RESOLVED");
        pb.redirectErrorStream(true);
        Process p1 = pb.start();
        String out1 = new String(p1.getInputStream().readAllBytes());
        assertEquals(0, p1.waitFor(), out1);

        Path bWork = dir.resolve("batch-work"), bRes = bWork.resolve(".drift").resolve("resolved"), bPlans = bWork.resolve("batch-plans");
        Files.createDirectories(bRes);
        Files.createDirectories(bPlans);
        Files.writeString(bRes.resolve("c-proj.json"), "{\"id\":\"c-proj\",\"digest\":\"sha256:p1\",\"projections\":{\"then\":{\"id\":\"/body/id\"}},\"cases\":{\"ok\":{\"when\":{},\"then\":{\"id\":7}}}}");
        Files.writeString(bPlans.resolve("c-proj.plan.json"), "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:p1\",\"cases\":{\"ok\":{\"then_pointers\":{\"id\":\"/body/id\"},\"clauses\":[{\"clause\":\"then.id\",\"pred\":\"id\",\"pointer\":\"/body/id\",\"conv\":1,\"rel\":{\"eq\":7},\"constraint\":{\"eq\":7}}],\"stub_output\":{\"body\":{\"id\":7}},\"stub_variants\":[{\"body\":{\"id\":7}}]}}}");
        Files.writeString(bRes.resolve("c-obj.json"), objView);
        Files.writeString(bPlans.resolve("c-obj.plan.json"), objPlan);
        Files.writeString(bRes.resolve("c-arr.json"), "{\"id\":\"c-arr\",\"digest\":\"sha256:a1\",\"projections\":{\"then\":{\"id\":\"/items/0/id\"}},\"cases\":{\"ok\":{\"when\":{},\"then\":{\"id\":7}}}}");
        Files.writeString(bPlans.resolve("c-arr.plan.json"), "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:a1\",\"cases\":{\"ok\":{\"then_pointers\":{\"id\":\"/items/0/id\"},\"clauses\":[{\"clause\":\"then.id\",\"pred\":\"id\",\"pointer\":\"/items/0/id\",\"conv\":1,\"rel\":{\"eq\":7},\"constraint\":{\"eq\":7}}],\"stub_output\":{\"items\":[{\"id\":7}]},\"stub_variants\":[{\"items\":[{\"id\":7}]}]}}}");
        Files.writeString(bRes.resolve("c-str.json"), "{\"id\":\"c-str\",\"digest\":\"sha256:str1\",\"projections\":{\"then\":{\"label\":\"/label\"}},\"cases\":{\"ok\":{\"when\":{},\"then\":{\"label\":{\"len\":{\"min\":3,\"max\":4}}}}}}");
        Files.writeString(bPlans.resolve("c-str.plan.json"), "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:str1\",\"cases\":{\"ok\":{\"then_pointers\":{\"label\":\"/label\"},\"clauses\":[{\"clause\":\"then.label\",\"pred\":\"label\",\"pointer\":\"/label\",\"conv\":1,\"rel\":{\"min_len\":3,\"max_len\":4},\"constraint\":{\"len\":{\"min\":3,\"max\":4}}}],\"stub_output\":{\"label\":\"okx\"},\"stub_variants\":[{\"label\":\"okx\"},{\"label\":\"okxx\"}]}}}");
        Files.writeString(bRes.resolve("c-nest.json"), nestView);
        Files.writeString(bPlans.resolve("c-nest.plan.json"), nestPlan);
        Files.writeString(bRes.resolve("c-colon.json"), colView);
        Files.writeString(bPlans.resolve("c-colon.plan.json"), colPlan);
        Files.writeString(bRes.resolve("c-numkey.json"), numView);
        Files.writeString(bPlans.resolve("c-numkey.plan.json"), numPlan);
        Files.writeString(bRes.resolve("c-pad.json"), padView);
        Files.writeString(bPlans.resolve("c-pad.plan.json"), padPlan);
        Files.writeString(bRes.resolve("c-inv.json"), invView);
        Files.writeString(bPlans.resolve("c-inv.plan.json"), invPlan);
        Files.writeString(bPlans.resolve("good.plan.json"), "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:g1\",\"cases\":{}}");
        Files.writeString(bPlans.resolve("bad-schema.plan.json"), "{\"schema\":\"drift.bridge-plan/1\",\"digest\":\"sha256:s1\",\"cases\":{}}");
        Files.writeString(bPlans.resolve("bad-digest.plan.json"), "{\"schema\":\"drift.bridge-plan/2\",\"digest\":\"sha256:stale\",\"cases\":{}}");

        ProcessBuilder pb2 = new ProcessBuilder(javaBin, "-Ddrift.session=" + bWork.resolve("no-session.json"),
                "-cp", System.getProperty("java.class.path"), DriftPlanHardeningTest.class.getName(), "batch", bPlans.toString());
        pb2.directory(bWork.toFile());
        pb2.environment().remove("DRIFT_RESOLVED");
        pb2.environment().remove("DRIFT_EVENTS");
        pb2.redirectErrorStream(true);
        Process p2 = pb2.start();
        String out2 = new String(p2.getInputStream().readAllBytes());
        assertEquals(0, p2.waitFor(), out2);
    }
}

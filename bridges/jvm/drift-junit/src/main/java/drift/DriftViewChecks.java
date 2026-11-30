package drift;

import static java.util.Collections.*;
import java.util.*;
import java.util.function.*;
import static drift.Json.*;

final class DriftViewChecks {
    private static final java.util.regex.Pattern COMPARATIVE_BASELINE_PATTERN =
            java.util.regex.Pattern.compile("^(?:invariato|unchanged|same|nessuna variazione|[+-]\\s*\\d).*");
    private static final Set<String> NON_VERIFIED_OP_STATES = Set.of(
            "prepared", "accepted", "queued", "running", "in_progress",
            "partial_failure", "cancellation_requested", "unknown");
    private static final Set<String> TERMINAL_UI_CLAIMS = Set.of(
            "completed", "complete", "verified", "done", "fulfilled",
            "available", "sent", "paid", "approved");
    private static final Set<String> RELATIONAL_KEYS = Set.of(
            "min", "max", "min_len", "max_len", "non_empty",
            "le_field", "ge_field", "eq_field", "in", "not_in",
            "sum_fields", "contains", "prefix", "suffix", "allowed_keys", "forbid_keys",
            "monotonic", "sum_total", "step_max_delta", "approx", "abs_tol", "rel_tol",
            "balance_fields", "unit", "unit_conversion",
            "eq", "len", "keys", "peer", "series", "tol", "convert_from");

    private DriftViewChecks() {}

    static AssertionError fail(String msg) { return new AssertionError(msg); }
    static IllegalArgumentException badArg(String msg) { return new IllegalArgumentException(msg); }
    static IllegalArgumentException badArg(String msg, Throwable e) { return new IllegalArgumentException(msg, e); }
    static IllegalStateException badState(String msg) { return new IllegalStateException(msg); }
    static IllegalStateException badState(String msg, Throwable e) { return new IllegalStateException(msg, e); }
    static IllegalStateException badState(Throwable e) { return new IllegalStateException(e); }
    private static boolean isT(Object v) { return Boolean.TRUE.equals(v); }
    private static boolean isF(Object v) { return Boolean.FALSE.equals(v); }

    private static int lengthOfValue(Object v) {
        if (v instanceof String s) {
            return s.codePointCount(0, s.length());
        }
        if (v instanceof List<?> l) {
            return l.size();
        }
        if (v instanceof Map<?, ?> m) {
            return m.size();
        }
        return -1;
    }

    static Json.PointerLookup resolvePeer(Object payload, Map<String, String> proj, Object rawRef) {
        return resolvePeer(null, payload, proj, rawRef);
    }

    static Json.PointerLookup resolvePeer(Drift.Case c, Object payload, Map<String, String> proj, Object rawRef) {
        return resolvePeer(c, payload, proj, rawRef, false);
    }

    static Json.PointerLookup resolvePeer(Drift.Case c, Object payload, Map<String, String> proj, Object rawRef, boolean barePeer) {
        if (!(rawRef instanceof String rawStr) || rawStr.isBlank()) {
            return new Json.PointerLookup(false, null);
        }
        String ref = rawStr.trim();
        if (ref.startsWith("when.")) {
            String wk = ref.substring(5);
            if (wk.isEmpty()) return new Json.PointerLookup(false, null);
            if (payload instanceof Map<?, ?> pm) {
                if (pm.containsKey(ref)) return new Json.PointerLookup(true, pm.get(ref));
                if (pm.get("when") instanceof Map<?, ?> wm) {
                    return wm.containsKey(wk) ? new Json.PointerLookup(true, wm.get(wk)) : new Json.PointerLookup(false, null);
                }
                if (pm.get("before") instanceof Map<?, ?> bm) {
                    return bm.containsKey(wk) ? new Json.PointerLookup(true, bm.get(wk)) : new Json.PointerLookup(false, null);
                }
            }
            if (c != null) {
                Object wv = c.whenRaw().get(wk);
                if (wv instanceof Map<?, ?> wm) {
                    if (wm.containsKey("eq") && !wm.containsKey("peer") && !wm.containsKey("eq_field")) {
                        return new Json.PointerLookup(true, wm.get("eq"));
                    }
                } else if (wv != null) {
                    return new Json.PointerLookup(true, wv);
                }
            }
            return new Json.PointerLookup(false, null);
        }
        String effRef = ref.startsWith("then.") ? ref.substring(5) : ref;
        if (effRef.isEmpty()) return new Json.PointerLookup(false, null);
        if (effRef.startsWith("/")) {
            return readJsonPointer(payload, effRef, barePeer);
        }
        if (proj != null && proj.containsKey(effRef)) {
            return readJsonPointer(payload, proj.get(effRef), barePeer);
        }
        if (payload instanceof Map<?, ?> m) {
            if (m.containsKey(effRef)) return new Json.PointerLookup(true, m.get(effRef));
            if (m.containsKey(ref)) return new Json.PointerLookup(true, m.get(ref));
        }
        return new Json.PointerLookup(false, null);
    }

    static boolean checkRelationalConstraint(
            Drift.Case c,
            String key,
            Object expected,
            Object actual,
            Object payload,
            Map<String, String> proj) {
        if (!(expected instanceof Map<?, ?> rawExp) || rawExp.isEmpty()) {
            return false;
        }
        for (Object rk : rawExp.keySet()) {
            if (!(rk instanceof String s) || !RELATIONAL_KEYS.contains(s)) {
                return false;
            }
        }
        Map<String, Object> exp = Json.desugar03Rel(rawExp);
        if (rawExp.containsKey("convert_from")) {
            Map<?, ?> context = payload instanceof Map<?, ?> pm && pm.containsKey("units") ? pm : Drift.view(c.contract());
            Json.scaleConstraint03(exp, rawExp.get("convert_from"), context, key);
        }
        return checkDesugaredRel(c, key, exp, actual, payload, proj, false);
    }

    static boolean evalPlanCase(Drift.Case c, Map<?, ?> pc, Object payload, Map<String, String> thenProj) {
        return evalPlanCase(c, pc, payload, thenProj, null, null);
    }

    static boolean evalPlanCase(Drift.Case c, Map<?, ?> pc, Object payload, Map<String, String> thenProj, Map<String, ? extends java.util.function.Consumer<Object>> checks, Map<String, Object> mutRel) {
        if (!(pc.get("clauses") instanceof List<?> clauses)) return false;
        String pfx = c.contract() + "." + c.id();
        for (Object item : clauses) {
            if (!(item instanceof Map<?, ?> cl)) continue;
            String pred = cl.get("pred") instanceof String s ? s : "";
            String clName = cl.get("clause") instanceof String s ? s : "";
            Object rawRel = mutRel != null && mutRel.containsKey(clName) ? mutRel.get(clName) : cl.get("rel");
            if (!(rawRel instanceof Map<?, ?> exp))
                throw fail(pfx + ": missing precompiled rel in drift.bridge-plan/2 clause \"" + pred + "\"");
            java.util.function.Consumer<Object> custom = checks == null ? null : checks.get(pred);
            if (custom != null && clName.startsWith("then.")) {
                Drift.mark(c.contract(), c.id(), pred);
                custom.accept(exp.size() == 1 && exp.containsKey("eq") ? exp.get("eq") : exp);
                continue;
            }
            String defPtr = "/" + pred.replace("~", "~0").replace("/", "~1");
            String ptr = cl.get("pointer") instanceof String ps && !ps.isEmpty() ? ps : defPtr;
            Map<String, String> pPtrs = new LinkedHashMap<>();
            if (cl.get("peer_pointers") instanceof Map<?, ?> pp) {
                for (Map.Entry<?, ?> pe : pp.entrySet()) {
                    String pk = String.valueOf(pe.getKey()), pv = String.valueOf(pe.getValue());
                    pPtrs.put(pk, pv);
                    if (pk.startsWith("then.")) pPtrs.put(pk.substring(5), pv);
                }
            }
            Object actual;
            if ((exp.containsKey("allowed_keys") || exp.containsKey("forbid_keys")) && !thenProj.containsKey(pred) && ptr.equals(defPtr)) {
                actual = payload instanceof Map<?, ?> pm && pm.containsKey(pred) ? pm.get(pred) : payload;
            } else {
                Json.PointerLookup rd = readJsonPointer(payload, ptr, true);
                if (!rd.found()) throw fail(pfx + ": missing projected path \"" + ptr + "\" for then." + pred);
                actual = rd.value();
            }
            checkDesugaredRel(c, pred, exp, actual, payload, pPtrs, true);
            if (cl.get("clause") instanceof String cn && cn.startsWith("then.")) Drift.mark(c.contract(), c.id(), pred);
        }
        return true;
    }

    private static boolean checkDesugaredRel(
            Drift.Case c,
            String key,
            Map<?, ?> exp,
            Object actual,
            Object payload,
            Map<String, String> proj,
            boolean barePeer) {
        String pfx = c.contract() + "." + c.id();
        if (exp.containsKey("eq")) {
            boolean eqOk = Drift.isSchema03(c.contract()) && !exp.containsKey("abs_tol") && !exp.containsKey("rel_tol")
                    ? Json.valuesEqualExact(actual, exp.get("eq"))
                    : valuesEqual(actual, exp.get("eq"));
            if (!eqOk) {
                throw fail(pfx + ": expected then." + key + "=" + exp.get("eq") + ", got " + actual);
            }
            if (exp.size() == 1) {
                return true;
            }
        }
        DriftVerify.checkObjectKeysAndNotIn(pfx, key, exp, actual);
        if (!exp.containsKey("monotonic") && !exp.containsKey("step_max_delta") && !exp.containsKey("sum_total")) {
            if (exp.containsKey("min") && (!isFiniteNumber(actual) || !isFiniteNumber(exp.get("min")) || ((Number) actual).doubleValue() + 1e-9 < ((Number) exp.get("min")).doubleValue()))
                throw fail(pfx + ": expected then." + key + ">=" + exp.get("min") + ", got " + actual);
            if (exp.containsKey("max") && (!isFiniteNumber(actual) || !isFiniteNumber(exp.get("max")) || ((Number) actual).doubleValue() - 1e-9 > ((Number) exp.get("max")).doubleValue()))
                throw fail(pfx + ": expected then." + key + "<=" + exp.get("max") + ", got " + actual);
        }
        int len = (exp.containsKey("min_len") || exp.containsKey("max_len") || exp.containsKey("non_empty")) ? lengthOfValue(actual) : 0;
        if (exp.containsKey("min_len") && (len < 0 || len < (exp.get("min_len") instanceof Number n ? n.intValue() : Integer.MAX_VALUE)))
            throw fail(pfx + ": expected len(then." + key + ")>=" + exp.get("min_len") + ", got " + len);
        if (exp.containsKey("max_len") && (len < 0 || len > (exp.get("max_len") instanceof Number n ? n.intValue() : -1)))
            throw fail(pfx + ": expected len(then." + key + ")<=" + exp.get("max_len") + ", got " + len);
        if (exp.containsKey("non_empty") && (len < 0 || (isT(exp.get("non_empty")) ? len <= 0 : len != 0)))
            throw fail(pfx + ": expected then." + key + ".non_empty=" + isT(exp.get("non_empty")) + ", got len=" + len);
        for (String[] fkOp : new String[][] {{"le_field", "<="}, {"ge_field", ">="}, {"eq_field", "=="}}) {
            if (!exp.containsKey(fkOp[0])) continue;
            Json.PointerLookup peer = resolvePeer(c, payload, proj, exp.get(fkOp[0]), barePeer);
            if (!peer.found()) throw fail(pfx + ": missing peer \"" + exp.get(fkOp[0]) + "\" for then." + key + "." + fkOp[0]);
            boolean ok = "==".equals(fkOp[1]) ? valuesEqual(actual, peer.value())
                    : (isFiniteNumber(actual) && isFiniteNumber(peer.value()) && ("<=".equals(fkOp[1])
                        ? ((Number) actual).doubleValue() - 1e-9 <= ((Number) peer.value()).doubleValue()
                        : ((Number) actual).doubleValue() + 1e-9 >= ((Number) peer.value()).doubleValue()));
            if (!ok) throw fail(pfx + ": expected then." + key + " " + fkOp[1] + " " + exp.get(fkOp[0]) + " (" + peer.value() + "), got " + actual);
        }
        if (exp.containsKey("in") && (!(exp.get("in") instanceof List<?> al) || al.stream().noneMatch(item -> valuesEqual(actual, item))))
            throw fail(pfx + ": expected then." + key + " in " + exp.get("in") + ", got " + actual);
        if (exp.containsKey("contains")) {
            List<?> reqs = exp.get("contains") instanceof List<?> l ? l : singletonList(exp.get("contains"));
            boolean ok = actual instanceof String s ? reqs.stream().allMatch(r -> r instanceof String sub && s.contains(sub))
                    : actual instanceof List<?> al && reqs.stream().allMatch(r -> al.stream().anyMatch(x -> valuesEqual(x, r)));
            if (!ok) throw fail(pfx + ": expected then." + key + " to contain " + exp.get("contains") + ", got " + actual);
        }
        if (exp.containsKey("prefix") && (!(actual instanceof String s) || !s.startsWith(String.valueOf(exp.get("prefix")))))
            throw fail(pfx + ": expected then." + key + " to start with \"" + exp.get("prefix") + "\", got " + actual);
        if (exp.containsKey("suffix") && (!(actual instanceof String s) || !s.endsWith(String.valueOf(exp.get("suffix")))))
            throw fail(pfx + ": expected then." + key + " to end with \"" + exp.get("suffix") + "\", got " + actual);
        checkNumericAndTuningClauses(c, pfx, key, exp, actual, payload, proj, RELATIONAL_KEYS, barePeer);
        return true;
    }

    static void checkProjectedLeaf(
            Drift.Case c,
            String key,
            Object expected,
            Object payload,
            Map<String, String> thenProj,
            boolean withAt,
            String missMsg) {
        String pfx = c.contract() + "." + c.id();
        boolean isUiObs = payload instanceof Map<?, ?> pm
                && ("drift.ui-observation/1".equals(pm.get("schema")) || pm.get("evidence") instanceof Map<?, ?>);
        String ptr = thenProj.get(key);
        Object actual;
        if (ptr != null) {
            Json.PointerLookup lu = readJsonPointer(payload, ptr);
            if (!lu.found()) throw fail(pfx + ": missing projected path \"" + ptr + "\" for then." + key);
            actual = lu.value();
        } else if (payload instanceof Map<?, ?> m && m.containsKey(key)) {
            actual = m.get(key);
        } else if (expected instanceof Map<?, ?> em && (em.containsKey("allowed_keys") || em.containsKey("forbid_keys") || em.containsKey("keys"))) {
            if (checkRelationalConstraint(c, key, expected, payload, payload, thenProj)) return;
            throw fail(pfx + ": " + missMsg + " then." + key);
        } else {
            throw fail(pfx + ": " + missMsg + " then." + key);
        }
        if (isUiObs && expected != null && actual == null)
            throw fail(pfx + ": unverifiable then." + key + ": unmeasured value" + (ptr != null ? " at \"" + ptr + "\"" : ""));
        if (checkRelationalConstraint(c, key, expected, actual, payload, thenProj)) return;
        if (!valuesEqual(actual, expected))
            throw fail(pfx + ": expected then." + key + "=" + expected + (ptr != null && withAt ? " at \"" + ptr + "\"" : "") + ", got " + actual);
    }

    public static boolean isElementUnintentionallyClipped(Map<?, ?> el) {
        return DriftUiChecks.isElementUnintentionallyClipped(el);
    }

    @SuppressWarnings("unchecked")
    static void checkView(
            Drift.Case c,
            Map<String, Object> view,
            Map<String, ? extends BiConsumer<Object, Map<String, Object>>> checks) {
        String contract = c.contract();
        String id = c.id();
        Map<String, Object> then = c.thenRaw();
            Map<String, Object> v = view == null ? Map.of() : view;
        String pfx = contract + "." + id;
        if (isF(v.get("surfaceFound")) || isF(v.get("surface_found"))
                || ("drift.ui-observation/1".equals(v.get("schema")) && !isT(v.get("surface_found")) && !isT(v.get("surfaceFound"))))
            throw fail(pfx + ": surface.missing");
        if ((v.get("collector") instanceof Map<?, ?> coll && isT(coll.get("settle_timed_out")))
                || (v.get("evidence") instanceof Map<?, ?> ev && ev.get("unverifiable_reasons") instanceof List<?> ur && ur.contains("ui.settle_timeout")))
            throw fail(pfx + ": ui.settle_timeout");
        Map<String, String> thenProj = null;
        for (Map.Entry<String, Object> e : then.entrySet()) {
            String key = e.getKey();
            Object expected = (e.getValue() instanceof Map<?, ?> m03 && m03.size() == 1 && m03.containsKey("eq")) ? m03.get("eq") : e.getValue();
            Drift.mark(contract, id, key);
            BiConsumer<Object, Map<String, Object>> custom = checks == null ? null : checks.get(key);
            if (custom != null) { custom.accept(expected, v); continue; }
            if (v.get("adapter") instanceof Map<?, ?>) {
                if (thenProj == null) thenProj = c.projectionMap("then");
                DriftUiChecks.checkAdapterCapability(contract, id, key, v, thenProj);
            }
            if (DriftUiChecks.checkSurfaceKey(c, key, expected, v, then, thenProj)) continue;
            switch (key) {
                case "baseline_state" -> {
                    boolean hb = v.containsKey("hasBaseline") ? isT(v.get("hasBaseline")) : v.get("baseline") != null;
                    String lbl = String.valueOf(v.getOrDefault("baselineLabel", v.getOrDefault("deltaLabel", ""))).trim().toLowerCase();
                    if (!hb && COMPARATIVE_BASELINE_PATTERN.matcher(lbl).matches())
                        throw fail(pfx + ": comparative baseline label \"" + lbl + "\" without baseline");
                    String act = v.get("baseline_state") instanceof String s ? s : (hb ? "compared" : "first_observation");
                    if (!act.equals(expected)) throw fail(pfx + ": expected baseline_state=" + expected + ", got " + act);
                }
                case "duplicate_figures" -> {
                    List<String> figs = new ArrayList<>();
                    if (v.get("figures") instanceof List<?> rf) rf.forEach(f -> figs.add(String.valueOf(f)));
                    else if (v.get("metrics") instanceof List<?> rm) for (Object it : rm) if (it instanceof Map<?, ?> m) {
                        Object lbl = m.containsKey("label") ? m.get("label") : m.get("metric");
                        figs.add((lbl == null ? "" : lbl) + ":" + m.get("value"));
                    }
                    long dups = figs.size() - new HashSet<>(figs).size();
                    if (dups != (expected instanceof Number n ? n.longValue() : -1L))
                        throw fail(pfx + ": expected duplicate_figures=" + expected + ", got " + dups);
                }
                case "preserved_input_on_error" -> {
                    boolean act = !v.containsKey(key) || isT(v.get(key));
                    boolean hasErr = isT(v.get("error")) || (v.get("error") instanceof String s && !s.isBlank()) || isT(v.get("hasError"));
                    if (hasErr && v.get("dirtyInputs") instanceof Map<?, ?> dirty) {
                        Map<?, ?> cur = (v.containsKey("currentInputs") ? v.get("currentInputs") : v.get("inputs")) instanceof Map<?, ?> m ? m : Map.of();
                        act = dirty.entrySet().stream().allMatch(de -> Objects.equals(cur.get(de.getKey()), de.getValue()));
                    }
                    if (!Boolean.valueOf(act).equals(expected)) throw fail(pfx + ": expected " + key + "=" + expected + ", got " + act);
                }
                case "claim_matches_evidence" -> {
                    String opS = String.valueOf(v.getOrDefault("operationState", v.getOrDefault("evidenceState", ""))).trim().toLowerCase();
                    String uiC = String.valueOf(v.getOrDefault("uiClaim", v.getOrDefault("statusLabel", v.getOrDefault("completionState", "")))).trim().toLowerCase();
                    boolean act = (!opS.isEmpty() && NON_VERIFIED_OP_STATES.contains(opS) && (isT(v.get("claimedComplete")) || TERMINAL_UI_CLAIMS.contains(uiC)))
                            ? false : (!v.containsKey(key) || isT(v.get(key)));
                    if (!Boolean.valueOf(act).equals(expected)) throw fail(pfx + ": expected " + key + "=" + expected + ", got " + act);
                }
                case "unobserved_controls" -> {
                    if (thenProj == null) thenProj = c.projectionMap("then");
                    TreeSet<String> ctrls = new TreeSet<>();
                    if (v.get("controls") instanceof Map<?, ?> cm) cm.keySet().forEach(ck -> { if (ck instanceof String s) ctrls.add(s); });
                    Set<String> obs = new HashSet<>();
                    for (String tk : then.keySet()) {
                        if (key.equals(tk)) continue;
                        if (ctrls.contains(tk)) obs.add(tk);
                        for (String seg : thenProj.getOrDefault(tk, "").split("/")) if (ctrls.contains(seg)) obs.add(seg);
                    }
                    List<String> unobs = ctrls.stream().filter(x -> !obs.contains(x)).toList();
                    Object actU = expected instanceof List<?> ? unobs : Long.valueOf(unobs.size());
                    if (!valuesEqual(actU, expected)) throw fail(pfx + ": expected " + key + "=" + expected + ", got " + actU + " (" + unobs + ")");
                }
                default -> {
                    if (thenProj == null) thenProj = c.projectionMap("then");
                    checkProjectedLeaf(c, key, expected, v, thenProj, false, "no check for");
                }
            }
        }
    }

    static final class ThenView extends AbstractMap<String, Object> {
        private final Map<String, Object> v;
        private final Consumer<String> rd;
        ThenView(Map<String, Object> v, Consumer<String> rd) { this.v = v; this.rd = rd; }
        private void all() { v.keySet().forEach(rd); }
        @Override public Object get(Object k) { if (k instanceof String s && v.containsKey(s)) rd.accept(s); return v.get(k); }
        @Override public Object getOrDefault(Object k, Object fb) { Object x = get(k); return x == null ? fb : x; }
        @Override public boolean containsKey(Object k) { return v.containsKey(k); }
        @Override public int size() { return v.size(); }
        @Override public Set<String> keySet() { return unmodifiableSet(v.keySet()); }
        @Override public Collection<Object> values() { all(); return unmodifiableCollection(v.values()); }
        @Override public Set<Map.Entry<String, Object>> entrySet() { all(); return unmodifiableMap(v).entrySet(); }
        @Override public void forEach(BiConsumer<? super String, ? super Object> a) { all(); v.forEach(a); }
        @Override public boolean equals(Object o) { all(); return v.equals(o); }
        @Override public int hashCode() { all(); return v.hashCode(); }
        @Override public String toString() { return v.toString(); }
    }

}


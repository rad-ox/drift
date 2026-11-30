package drift;

import java.util.*;
import static drift.DriftInternal.map;
import static drift.ExecutionContext.*;
import static drift.Json.*;

final class DriftStubs {
    private DriftStubs() {}

    private static double r12(double v) { return Math.round(v * 1e12) / 1e12; }

    static List<Object> witnessVariants(Object val, Object base, Map<String, Object> peerIdx, Map<String, String> wp, Map<String, String> tp) {
        if (val instanceof Map<?, ?> eqm && eqm.size() == 1 && eqm.containsKey("eq")) return List.of(cloneJsonValue(eqm.get("eq")));
        if (isRelationalMap(val) && val instanceof Map<?, ?> m) {
            if (m.containsKey("eq_field")) {
                Json.PointerLookup pr = resolveStubPeer(m.get("eq_field"), base, peerIdx, wp, tp);
                if (pr.found()) return List.of(cloneJsonValue(pr.value()));
            }
            Number lo = m.get("min") instanceof Number n ? n : null, hi = m.get("max") instanceof Number n ? n : null;
            if (m.containsKey("ge_field")) {
                Json.PointerLookup pr = resolveStubPeer(m.get("ge_field"), base, peerIdx, wp, tp);
                if (pr.found() && pr.value() instanceof Number n) lo = maxNum(lo, n);
            }
            if (m.containsKey("le_field")) {
                Json.PointerLookup pr = resolveStubPeer(m.get("le_field"), base, peerIdx, wp, tp);
                if (pr.found() && pr.value() instanceof Number n) hi = minNum(hi, n);
            }
            if (m.get("sum_fields") instanceof List<?> sfList && sfList.size() >= 2) {
                boolean allInt = true, ok = true;
                long iSum = 0L; double dSum = 0.0;
                for (Object sf : sfList) {
                    Json.PointerLookup pr = resolveStubPeer(sf, base, peerIdx, wp, tp);
                    if (!pr.found() || !(pr.value() instanceof Number n)) { ok = false; break; }
                    if (n instanceof Long || n instanceof Integer) iSum += n.longValue(); else allInt = false;
                    dSum += n.doubleValue();
                }
                if (ok) {
                    Number sn = allInt ? (Number) Long.valueOf(iSum) : Double.valueOf(r12(dSum));
                    lo = maxNum(lo, sn); hi = minNum(hi, sn);
                }
            }
            if (m.get("in") instanceof List<?> inL && !inL.isEmpty()) {
                List<Object> out = new ArrayList<>(inL.size());
                for (Object x : inL)
                    if ((lo == null || (x instanceof Number nx && nx.doubleValue() >= lo.doubleValue()))
                            && (hi == null || (x instanceof Number nx2 && nx2.doubleValue() <= hi.doubleValue()))) out.add(cloneJsonValue(x));
                if (!out.isEmpty()) return out;
                for (Object x : inL) out.add(cloneJsonValue(x));
                return out;
            }
            if (m.get("approx") instanceof Number n) { lo = maxNum(lo, n); hi = minNum(hi, n); }
            if (lo != null && hi != null) return valuesEqual(lo, hi) ? List.of(lo) : List.of(lo, hi);
            if (lo != null) return List.of(lo);
            if (hi != null) return List.of(hi);
            if (m.get("contains") instanceof List<?> contList && !contList.isEmpty()) {
                List<Object> out = new ArrayList<>(contList.size());
                for (Object item : contList) out.add(cloneJsonValue(item));
                int minL = Math.max(Boolean.TRUE.equals(m.get("non_empty")) ? 1 : 0,
                        m.get("min_len") instanceof Number mn ? mn.intValue() : 0);
                while (out.size() < minL) out.add(cloneJsonValue(contList.get(0)));
                return List.of(out);
            }
            if (m.get("prefix") instanceof String || m.get("suffix") instanceof String
                    || m.get("min_len") instanceof Number || m.get("max_len") instanceof Number || Boolean.TRUE.equals(m.get("non_empty"))) {
                String pfx = m.get("prefix") instanceof String ps ? ps : "";
                String sfx = m.get("suffix") instanceof String ss ? ss : "";
                int llo = Math.max(Math.max(Boolean.TRUE.equals(m.get("non_empty")) ? 1 : 0,
                        m.get("min_len") instanceof Number mn ? mn.intValue() : 0), pfx.length() + sfx.length());
                int lhi = m.get("max_len") instanceof Number mx ? mx.intValue() : llo;
                String wLo = pfx + "x".repeat(Math.max(0, llo - pfx.length() - sfx.length())) + sfx;
                String wHi = pfx + "x".repeat(Math.max(0, lhi - pfx.length() - sfx.length())) + sfx;
                return lhi > llo ? List.of(wLo, wHi) : List.of(wLo);
            }
            if (m.containsKey("sum_total") || m.containsKey("monotonic") || m.containsKey("step_max_delta")) {
                Object st = m.get("sum_total");
                double tgt = 1.0;
                if (st instanceof Number n) tgt = n.doubleValue();
                else if (st instanceof Map<?, ?> sm) {
                    if (sm.get("eq") instanceof Number n) tgt = n.doubleValue();
                    else if (sm.get("min") instanceof Number mn && sm.get("max") instanceof Number mx) tgt = (mn.doubleValue() + mx.doubleValue()) / 2;
                    else if (sm.get("min") instanceof Number n) tgt = n.doubleValue();
                    else if (sm.get("max") instanceof Number n) tgt = n.doubleValue();
                }
                double eps = m.get("step_max_delta") instanceof Number dn && dn.doubleValue() > 0 ? Math.min(0.2, dn.doubleValue() / 2) : 0.2;
                String mode = m.get("monotonic") instanceof String ms ? ms : "";
                boolean dec = "strictly_decreasing".equals(mode) || "non_increasing".equals(mode);
                if (dec || "strictly_increasing".equals(mode) || "non_decreasing".equals(mode)) {
                    double a = r12(tgt / 2 + (dec ? eps : -eps) / 2), b = r12(1 + eps);
                    return List.of(m.containsKey("sum_total") ? List.of(a, r12(tgt - a)) : (dec ? List.of(b, 1.0) : List.of(1.0, b)));
                }
                return List.of(List.of(tgt / 2, tgt - tgt / 2));
            }
            return List.of("");
        }
        return List.of(cloneJsonValue(val));
    }

    static Map<String, Object> resolveStubView(String contractOrResource, boolean inTest) {
        DriftInternal.UpstreamMatch up = DriftInternal.findUpstreamContract(contractOrResource);
        DriftCase tag = Drift.tag();
        if (up != null) {
            if (inTest && !Drift.mutationRun() && up.file() != null && (tag == null || !tag.contract().equals(contractOrResource))) {
                Drift.recordInput(up.file());
            }
            if (tag != null && tag.contract().equals(contractOrResource)) Drift.recordSelfStub(tag.contract());
            return up.view();
        }
        Map<String, Object> v = Drift.view(contractOrResource);
        if (tag != null && (tag.contract().equals(contractOrResource) || tag.contract().equals(v.get("id")))) Drift.recordSelfStub(tag.contract());
        return v;
    }

    static Map<String, String> extractProjectionMap(Map<String, Object> v, String side) {
        Map<String, String> out = new LinkedHashMap<>();
        if (v.get("projections") instanceof Map<?, ?> pr) {
            for (Map.Entry<?, ?> e : pr.entrySet())
                if (e.getKey() instanceof String k && !"when".equals(k) && !"then".equals(k) && e.getValue() instanceof String s) out.put(k, s);
            if (pr.get(side) instanceof Map<?, ?> tp)
                for (Map.Entry<?, ?> e : tp.entrySet()) if (e.getKey() instanceof String k && e.getValue() instanceof String s) out.put(k, s);
        }
        return out;
    }

    private static final Set<String> HOMOLOGS = Set.of("1:2", "a:b", "x:y", "left:right", "src:dst", "source:target", "from:to", "primary:secondary", "first:second");

    private static boolean isHomologousKey(String a, String b) {
        if (a.equals(b)) return false;
        String la = a.toLowerCase(), lb = b.toLowerCase();
        String[] ta = la.split("_"), tb = lb.split("_");
        if (ta.length == tb.length && ta.length >= 2) {
            int diff = 0;
            boolean ok = true;
            for (int i = 0; i < ta.length; i++) {
                if (ta[i].equals(tb[i])) continue;
                if (++diff > 1 || (!HOMOLOGS.contains(ta[i] + ":" + tb[i]) && !HOMOLOGS.contains(tb[i] + ":" + ta[i]))) { ok = false; break; }
            }
            if (ok && diff == 1) return true;
        }
        int n = la.length();
        return n == lb.length() && n >= 2 && la.regionMatches(0, lb, 0, n - 1) && "12abxy".indexOf(la.charAt(n - 1)) >= 0 && "12abxy".indexOf(lb.charAt(n - 1)) >= 0;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> synthesizeMap(Map<String, Object> thenMap, Map<String, Object> peerIdx, Map<String, String> whenProjections, Map<String, String> thenProjections, Map<String, Object> base, boolean useWitness) {
        Object out = cloneJsonValue(base == null ? Map.of() : base);
        List<Map.Entry<String, Object>> entries = new ArrayList<>(thenMap.entrySet());
        if (useWitness && entries.size() > 1) {
            entries.sort((a, b) -> relPeerRank(a.getValue()) != relPeerRank(b.getValue()) ? Integer.compare(relPeerRank(a.getValue()), relPeerRank(b.getValue())) : a.getKey().compareTo(b.getKey()));
        }
        Map<String, Object> resolved = new LinkedHashMap<>(thenMap.size());
        for (Map.Entry<String, Object> e : entries) {
            List<Object> vars = useWitness ? witnessVariants(e.getValue(), out, peerIdx, whenProjections, thenProjections) : List.of(e.getValue());
            Object w = vars.get(0);
            if (useWitness && vars.size() > 1 && !(e.getValue() instanceof Map<?, ?> rm && rm.containsKey("eq_field"))) {
                for (Map.Entry<String, Object> prev : resolved.entrySet()) {
                    if (isHomologousKey(prev.getKey(), e.getKey()) && valuesEqual(prev.getValue(), w)) {
                        for (int vi = 1; vi < vars.size(); vi++) {
                            if (!valuesEqual(prev.getValue(), vars.get(vi))) {
                                w = vars.get(vi);
                                break;
                            }
                        }
                        break;
                    }
                }
            }
            resolved.put(e.getKey(), w);
            if (useWitness && peerIdx != null) {
                peerIdx.put(e.getKey(), w);
                String tp = thenProjections == null ? "" : splitResourcePointer(thenProjections.getOrDefault(e.getKey(), ""))[1];
                if (tp.startsWith("/")) peerIdx.put(tp, w);
            }
            if (thenProjections.containsKey(e.getKey())) out = writeJsonPointer(out, thenProjections.get(e.getKey()), w);
            else if (out instanceof Map<?, ?> m) ((Map<String, Object>) m).put(e.getKey(), w);
        }
        for (String k : thenMap.keySet()) {
            if (!thenProjections.containsKey(k) && out instanceof Map<?, ?> m) ((Map<String, Object>) m).put(k, resolved.get(k));
        }
        return out instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
    }

    static Json.PointerLookup lookupWhenInput(Map<String, Object> wi, String wk, Map<String, String> wp) {
        if (wi == null) return new Json.PointerLookup(false, null);
        if (wi.containsKey(wk)) return new Json.PointerLookup(true, wi.get(wk));
        String rp = wp == null ? "" : wp.getOrDefault(wk, ""), bp = splitResourcePointer(rp)[1];
        for (String p : List.of(rp, bp, "/" + wk)) {
            if (p == null || p.isEmpty()) continue;
            if (wi.containsKey(p)) return new Json.PointerLookup(true, wi.get(p));
            Json.PointerLookup r = readJsonPointer(wi, p);
            if (r.found()) return r;
        }
        return new Json.PointerLookup(false, null);
    }

    static String resolveStubCaseByWhen(Map<String, Object> v, String cr, Map<String, Object> wi, Map<String, Object> base) {
        Map<String, Object> cases = map(v.get("cases"), cr + ".cases");
        Map<String, String> wp = extractProjectionMap(v, "when"), tp = extractProjectionMap(v, "then");
        int best = 0;
        List<String> bestC = new ArrayList<>();
        for (String id : new TreeMap<>(cases).keySet()) {
            Map<String, Object> cm = map(cases.get(id), cr + ".cases." + id);
            if (cm.containsKey("status")) continue;
            int m = 0; boolean ok = true;
            for (Map.Entry<String, Object> e : map(cm.getOrDefault("when", Map.of()), "when").entrySet()) {
                Json.PointerLookup h = lookupWhenInput(wi, e.getKey(), wp);
                if (!h.found()) continue;
                if (!valuesEqual(h.value(), e.getValue())) { ok = false; break; }
                m++;
            }
            if (ok && m > 0) {
                if (m > best) { best = m; bestC = new ArrayList<>(List.of(id)); }
                else if (m == best) bestC.add(id);
            }
        }
        if (bestC.isEmpty()) throw new IllegalStateException("DRIFT: contract \"" + cr + "\" has no case matching when input");
        if (bestC.size() >= 2) {
            List<Map<String, List<Object>>> vbc = new ArrayList<>(bestC.size());
            for (String c : bestC) {
                Map<String, List<Object>> m = new LinkedHashMap<>();
                Map<String, Object> pcm = (base == null || base.isEmpty()) ? planCase(v, cr, c) : null;
                if (pcm != null && pcm.get("stub_variants") instanceof List<?> pv && !pv.isEmpty()
                        && pcm.get("then_pointers") instanceof Map<?, ?> tpm) {
                    for (Map.Entry<?, ?> pe : new TreeMap<>((Map<String, Object>) tpm).entrySet()) {
                        String ptr = String.valueOf(pe.getValue());
                        List<Object> vals = new ArrayList<>();
                        for (Object item : pv) {
                            Json.PointerLookup rd = readJsonPointer(item, ptr, true);
                            if (rd.found() && vals.stream().noneMatch(x -> valuesEqual(x, rd.value()))) vals.add(rd.value());
                        }
                        m.putIfAbsent(ptr, vals);
                    }
                } else {
                    Map<String, Object> cm = map(cases.get(c), cr + ".cases." + c);
                    Map<String, Object> wt = map(cm.getOrDefault("when", Map.of()), "when"), tt = map(cm.getOrDefault("then", Map.of()), "then");
                    Map<String, Object> pIdx = buildPeerIndex(wt, tt, wp, tp);
                    for (String tk : new TreeMap<>(tt).keySet()) {
                        String ptr = splitResourcePointer(tp.getOrDefault(tk, ""))[1];
                        m.putIfAbsent(ptr.isEmpty() ? tk : ptr, witnessVariants(tt.get(tk), base, pIdx, wp, tp));
                    }
                }
                vbc.add(m);
            }
            for (int i = 0; i < bestC.size(); i++)
                for (int j = i + 1; j < bestC.size(); j++)
                    for (Map.Entry<String, List<Object>> e : vbc.get(i).entrySet())
                        if (vbc.get(j).containsKey(e.getKey()) && !valuesEqual(e.getValue(), vbc.get(j).get(e.getKey())))
                            throw new IllegalStateException("DRIFT: ambiguous boundary projection on \"" + cr + "\" (" + e.getKey() + ") across " + bestC.get(i) + ", " + bestC.get(j));
        }
        return bestC.get(0);
    }

    static Map<String, Object> buildStubByWhen(String cr, Map<String, Object> w, Map<String, Object> base, boolean inTest) {
        return buildStub(cr, resolveStubCaseByWhen(resolveStubView(cr, inTest), cr, w, base), base, inTest);
    }

    static List<Map<String, Object>> buildStubVariantsByWhen(String cr, Map<String, Object> w, Map<String, Object> base, boolean inTest) {
        return buildStubVariants(cr, resolveStubCaseByWhen(resolveStubView(cr, inTest), cr, w, base), base, inTest);
    }

    static boolean verifyStubByWhen(String cr, Map<String, Object> w, Object payload, boolean inTest) {
        return verifyStub(cr, resolveStubCaseByWhen(resolveStubView(cr, inTest), cr, w, Map.of()), payload, inTest);
    }

    static Map<String, Object> requireActiveCase(Map<String, Object> v, String cr, String caseId) {
        Map<String, Object> cm = map(map(v.get("cases"), cr + ".cases").get(caseId), cr + ".cases." + caseId);
        if (cm.containsKey("status")) throw new IllegalStateException("DRIFT: case \"" + caseId + "\" of contract \"" + cr + "\" is " + cm.get("status") + " and cannot be stubbed");
        return cm;
    }

    private static void recordSeamIfExternal(Map<String, Object> v, String cr, String caseId, boolean inTest) {
        DriftCase tag = inTest ? Drift.tag() : null;
        if (tag == null) return;
        String id = v.get("id") instanceof String s ? s : cr;
        if (tag.contract().equals(cr) || tag.contract().equals(id)) return;
        String ref = v.get("ref") instanceof String r ? r : (v.get("digest") instanceof String d ? d : "sha256:seam-stub");
        Drift.recordSeamStub(id, caseId, ref);
    }

    private static final class PW extends AbstractMap<String, Object> {
        final Map<?, ?> d; final Map<String, Object> v; final String c; final Map<?, ?> cm; final List<String>[] box;
        PW(Map<?, ?> d, Map<String, Object> v, String c, Map<?, ?> cm, List<String>[] box) { this.d = d; this.v = v; this.c = c; this.cm = cm; this.box = box; }
        List<String> ptrs() { if (box[0] == null) box[0] = planLeafPtrs(v, c, cm); return box[0]; }
        @Override @SuppressWarnings("unchecked") public Set<Entry<String, Object>> entrySet() { return ((Map<String, Object>) d).entrySet(); }
    }

    private static List<String> planLeafPtrs(Map<String, Object> v, String caseId, Map<?, ?> cm) {
        Set<String> raw = new LinkedHashSet<>();
        if (cm.get("then_pointers") instanceof Map<?, ?> tp && !tp.isEmpty()) {
            for (Object pv : tp.values()) if (pv instanceof String ps) raw.add(ps);
        }
        if (cm.get("clauses") instanceof List<?> cls) {
            for (Object o : cls) if (o instanceof Map<?, ?> cl && cl.get("clause") instanceof String c
                    && c.startsWith("invariants.") && cl.get("pointer") instanceof String p) raw.add(p);
        }
        List<String> out = new ArrayList<>(raw);
        out.sort(Comparator.comparingInt(String::length));
        return out;
    }

    private static Map<String, Object> mergeOntoBase(Map<String, Object> base, Object pre) {
        Map<?, ?> pm = pre instanceof PW pw ? pw.d : (pre instanceof Map<?, ?> m ? m : null);
        if (base == null || base.isEmpty()) return pm != null ? map(cloneJsonValue(pm), "stub") : new LinkedHashMap<>();
        if (pre instanceof PW pw) {
            List<String> ptrs = pw.ptrs();
            if (!ptrs.isEmpty()) {
                Object out = cloneJsonValue(base);
                for (String p : ptrs) out = DriftInternal.applyWitnessAtPtr(out, pw.d, p);
                return map(out, "stub");
            }
        }
        Map<String, Object> out = map(cloneJsonValue(base), "stub");
        if (pm != null) for (Map.Entry<?, ?> e : pm.entrySet()) out.put(String.valueOf(e.getKey()), cloneJsonValue(e.getValue()));
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> planCase(Map<String, Object> v, String contractOrResource, String caseId) {
        String cid = v.get("id") instanceof String s ? s : contractOrResource;
        if (Drift.mutationRun()) return null;
        Map<String, Object> plan = DriftInternal.loadPlan(cid, v);
        if (plan == null || !(plan.get("cases") instanceof Map<?, ?> cs) || !(cs.get(caseId) instanceof Map<?, ?> cm)) return null;
        List<String>[] box = new List[1];
        Map<String, Object> res = new HashMap<>(4);
        if (cm.get("stub_output") instanceof Map<?, ?> so) res.put("stub_output", new PW(so, v, caseId, cm, box));
        if (cm.get("stub_variants") instanceof List<?> pv) {
            List<Object> ws = new ArrayList<>(pv.size());
            for (Object it : pv) ws.add(it instanceof Map<?, ?> m ? new PW(m, v, caseId, cm, box) : it);
            res.put("stub_variants", ws);
        }
        return res;
    }

    static Map<String, Object> buildStub(String contractOrResource, String caseId, Map<String, Object> base, boolean inTest) {
        Map<String, Object> v = resolveStubView(contractOrResource, inTest);
        requireActiveCase(v, contractOrResource, caseId);
        recordSeamIfExternal(v, contractOrResource, caseId, inTest);
        return buildStubForView(v, contractOrResource, caseId, base);
    }

    static Map<String, Object> buildStubForView(Map<String, Object> v, String contractOrResource, String caseId, Map<String, Object> base) {
        Map<String, Object> cm = requireActiveCase(v, contractOrResource, caseId);
        Map<String, Object> pcm = planCase(v, contractOrResource, caseId);
        if (pcm != null && pcm.get("stub_output") instanceof Map<?, ?>) {
            return mergeOntoBase(base, pcm.get("stub_output"));
        }
        Map<String, String> wp = extractProjectionMap(v, "when"), tp = extractProjectionMap(v, "then");
        Map<String, Object> wm = map(cm.getOrDefault("when", Map.of()), "when");
        Map<String, Object> tm = map(cm.getOrDefault("then", Map.of()), "then");
        return synthesizeMap(tm, buildPeerIndex(wm, tm, wp, tp), wp, tp, base, true);
    }

    static List<Map<String, Object>> buildStubVariants(String contractOrResource, String caseId, Map<String, Object> base, boolean inTest) {
        Map<String, Object> v = resolveStubView(contractOrResource, inTest);
        Map<String, Object> cm = requireActiveCase(v, contractOrResource, caseId);
        recordSeamIfExternal(v, contractOrResource, caseId, inTest);
        Map<String, Object> pcm = planCase(v, contractOrResource, caseId);
        if (pcm != null && pcm.get("stub_variants") instanceof List<?> pv && !pv.isEmpty()) {
            List<Map<String, Object>> res = new ArrayList<>(pv.size());
            for (Object item : pv) res.add(mergeOntoBase(base, item));
            return res;
        }
        Map<String, String> wp = extractProjectionMap(v, "when"), tp = extractProjectionMap(v, "then");
        Map<String, Object> wm = map(cm.getOrDefault("when", Map.of()), "when");
        Map<String, Object> tm = map(cm.getOrDefault("then", Map.of()), "then");
        Map<String, Object> peerIdx = buildPeerIndex(wm, tm, wp, tp);
        List<String> keys = new ArrayList<>(new TreeMap<>(tm).keySet());
        List<List<Object>> varsByKey = new ArrayList<>(keys.size());
        Map<String, Object> cur = new LinkedHashMap<>(keys.size());
        for (String k : keys) {
            List<Object> vars = witnessVariants(tm.get(k), base, peerIdx, wp, tp);
            varsByKey.add(vars);
            cur.put(k, vars.get(0));
        }
        List<Map<String, Object>> outList = new ArrayList<>();
        collectStubVariants(keys, varsByKey, 0, 0, keys.size() >= 3 ? 2 : keys.size(), cur, wm, tm, wp, tp, base, outList);
        return outList;
    }

    private static void collectStubVariants(List<String> keys, List<List<Object>> vbk, int pos, int exc, int maxExc, Map<String, Object> cur, Map<String, Object> wm, Map<String, Object> spec, Map<String, String> wp, Map<String, String> tp, Map<String, Object> base, List<Map<String, Object>> out) {
        if (pos == keys.size() || exc >= maxExc) {
            Map<String, Object> eff = new LinkedHashMap<>(cur);
            for (int i = 0; i < keys.size(); i++) {
                String k = keys.get(i);
                if (relPeerRank(spec.get(k)) > 0 && valuesEqual(eff.get(k), vbk.get(i).get(0))) eff.put(k, spec.get(k));
            }
            out.add(synthesizeMap(eff, buildPeerIndex(wm, eff, wp, tp), wp, tp, base, true));
            return;
        }
        collectStubVariants(keys, vbk, pos + 1, exc, maxExc, cur, wm, spec, wp, tp, base, out);
        List<Object> vs = vbk.get(pos); String k = keys.get(pos);
        for (int i = 1; i < vs.size(); i++) {
            cur.put(k, vs.get(i));
            collectStubVariants(keys, vbk, pos + 1, exc + 1, maxExc, cur, wm, spec, wp, tp, base, out);
        }
        cur.put(k, vs.get(0));
    }

    static boolean verifyStub(String cr, String caseId, Object payload, boolean inTest) {
        Map<String, Object> v = resolveStubView(cr, inTest), cm = map(map(v.get("cases"), cr + ".cases").get(caseId), cr + ".cases." + caseId);
        Map<String, Object> tm = map(cm.getOrDefault("then", Map.of()), "then");
        Map<String, String> tp = extractProjectionMap(v, "then");
        Drift.Case sc = new Drift.Case(v.get("id") instanceof String s ? s : cr, caseId, Map.of(), tm);
        for (Map.Entry<String, Object> e : tm.entrySet()) DriftViewChecks.checkProjectedLeaf(sc, e.getKey(), e.getValue(), payload, tp, true, "no projection for");
        return true;
    }
}

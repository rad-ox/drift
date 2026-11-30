package drift;

import static drift.DriftViewChecks.fail;

import java.util.*;

/**
 * Fail-closed UI surface, WCAG 2.2 category contrast, multi-point focus obscuration,
 * and cross-platform adapter capability checks for the DRIFT JUnit bridge.
 */
final class DriftUiChecks {
    private static final Map<String, String> PREDICATE_CAPABILITY = buildCapMap();
    private static Map<String, String> buildCapMap() {
        Map<String, String> m = new HashMap<>();
        String[][] g = {
            {"wcag22_contrast", "min_contrast_ratio", "min_contrast_wcag22", "min_contrast_text_normal", "min_contrast_text_large", "min_contrast_ui_component", "contrast_violations_count"},
            {"assistive_focus", "assistive_announcement", "active_assistive_focus"},
            {"observed_transition", "observed_transition_ms", "max_transition_ms"},
            {"scroll_state", "scroll_context_preserved"},
            {"geometry", "horizontal_overflow_px", "min_target_px", "clipped_elements", "unintentional_clipped_count", "obscured_focus_elements", "fully_obscured_focus_count", "partially_obscured_focus_count", "notice_precedes_detail"},
            {"input_focus", "after_focus_role", "active_focus", "trigger_restored", "unexpected_focus_steals"},
        };
        for (String[] row : g) for (int i = 1; i < row.length; i++) m.put(row[i], row[0]);
        return m;
    }

    private DriftUiChecks() {}
    private static boolean isT(Object v) { return Boolean.TRUE.equals(v); }
    private static boolean isF(Object v) { return Boolean.FALSE.equals(v); }

    private static Object mapOr(Map<?, ?> m, String k, Object def) {
        Object v = m == null ? null : m.get(k);
        return v != null ? v : def;
    }

    private static double numberOr(Object value, double fallback) {
        return value instanceof Number n ? n.doubleValue() : fallback;
    }

    private static void checkCount(String contract, String id, String key, Object expected, long count) {
        long want = expected instanceof Number n ? n.longValue() : -1L;
        if (count != want) {
            throw fail(contract + "." + id + ": expected " + key + "=" + expected + ", got " + count);
        }
    }

    static boolean isElementHidden(Map<?, ?> el) {
        if (el == null) return false;
        String pres = String.valueOf(el.containsKey("presence") ? el.get("presence") : mapOr(el, "state", "")).trim().toLowerCase();
        if (Set.of("hidden", "absent", "collapsed").contains(pres) || isT(el.get("hidden")) || isT(el.get("ariaHidden")) || "true".equals(String.valueOf(el.get("aria-hidden")))) return true;
        return "none".equals(String.valueOf(mapOr(el, "display", "")).trim().toLowerCase()) || Set.of("hidden", "collapse").contains(String.valueOf(mapOr(el, "visibility", "")).trim().toLowerCase());
    }

    static boolean isElementScrollable(Map<?, ?> el, String axis) {
        if (el == null || isF(el.get("scrollable"))) return false;
        if (isT(el.get("scrollable"))) return true;
        String ox = String.valueOf(mapOr(el, "overflowX", mapOr(el, "overflow", ""))).trim().toLowerCase(), oy = String.valueOf(mapOr(el, "overflowY", mapOr(el, "overflow", ""))).trim().toLowerCase();
        boolean sx = "auto".equals(ox) || "scroll".equals(ox) || isT(el.get("horizontallyScrollable")), sy = "auto".equals(oy) || "scroll".equals(oy) || isT(el.get("verticallyScrollable"));
        return "x".equals(axis) ? sx : ("y".equals(axis) ? sy : (sx || sy));
    }

    static boolean isElementUnintentionallyClipped(Map<?, ?> el) {
        return el != null && !isElementHidden(el)
                && ((numberOr(el.get("scrollWidth"), 0.0) > numberOr(el.get("clientWidth"), 0.0) && !isElementScrollable(el, "x"))
                || (numberOr(el.get("scrollHeight"), 0.0) > numberOr(el.get("clientHeight"), 0.0) && !isElementScrollable(el, "y")));
    }

    static void checkAdapterCapability(String contract, String id, String key, Map<String, Object> v, Map<String, String> proj) {
        if (!(v.get("adapter") instanceof Map<?, ?> adapter) || !(adapter.get("capabilities") instanceof List<?> caps)) return;
        String ptr = proj != null ? proj.getOrDefault(key, "") : "", leaf = "";
        if (ptr != null && !ptr.isEmpty()) {
            String[] segs = ptr.split("/");
            for (int i = segs.length - 1; i >= 0; i--) if (!segs[i].isEmpty()) { leaf = segs[i]; break; }
        }
        String reqCap = PREDICATE_CAPABILITY.getOrDefault(key, PREDICATE_CAPABILITY.get(leaf));
        if (reqCap != null && !caps.contains(reqCap)) throw fail(contract + "." + id + ": ui.capability_unverifiable:" + reqCap + " for then." + key);
    }

    static boolean checkSurfaceKey(
            Drift.Case c,
            String key,
            Object expected,
            Map<String, Object> v,
            Map<String, Object> then,
            Map<String, String> thenProj) {
        String contract = c.contract();
        String id = c.id();
        List<?> rawEls = v.get("elements") instanceof List<?> l ? l : List.of();
        boolean hasSurfaceEvidence = isT(v.get("surfaceFound"))
                || isT(v.get("surface_found"))
                || !rawEls.isEmpty();
        Map<?, ?> presMap = v.get("presentation") instanceof Map<?, ?> pm ? pm : Map.of();

        if ("clipped_elements".equals(key) || "unintentional_clipped_count".equals(key)) {
            Map<?, ?> clipSub = presMap.get("clipping") instanceof Map<?, ?> cm ? cm : Map.of();
            Object expClipObj = v.containsKey(key) ? v.get(key) : clipSub.get("unintentional_clipped_count");
            if (rawEls.isEmpty() && !(expClipObj instanceof Number)) {
                throw fail(contract + "." + id + ": unverifiable then." + key + ": empty surface view");
            }
            long clipped = 0L;
            if (expClipObj instanceof Number n && rawEls.isEmpty()) {
                clipped = n.longValue();
            } else {
                for (Object item : rawEls) {
                    if (item instanceof Map<?, ?> el && isElementUnintentionallyClipped(el)) {
                        clipped++;
                    }
                }
            }
            checkCount(contract, id, key, expected, clipped);
            return true;
        }
        if ("horizontal_overflow_px".equals(key)) {
            Object eo = v.containsKey(key) ? v.get(key) : presMap.get(key);
            double vpW = numberOr(v.get("viewportWidth"), 0.0);
            boolean hasVp = vpW > 0.0 && v.get("documentWidth") instanceof Number;
            if (!hasVp && !(eo instanceof Number)) throw fail(contract + "." + id + ": unverifiable then." + key + ": missing viewportWidth");
            double ov = (eo instanceof Number n && !hasVp) ? n.doubleValue() : Math.max(0.0, numberOr(v.get("documentWidth"), 0.0) - vpW);
            if (ov > numberOr(expected, -1.0)) throw fail(contract + "." + id + ": expected " + key + "<=" + expected + ", got " + ov);
            return true;
        }
        if (key.startsWith("min_contrast_") && ("wcag22_contrast".equals(PREDICATE_CAPABILITY.get(key)))) {
            String needCat = key.equals("min_contrast_text_normal") ? "text_normal" : (key.equals("min_contrast_text_large") ? "text_large" : (key.equals("min_contrast_ui_component") ? "ui_component" : null));
            double minR = Double.POSITIVE_INFINITY;
            long unv = 0L;
            for (Object item : rawEls) if (item instanceof Map<?, ?> el && !isElementHidden(el)) {
                if (isT(el.get("contrastUnverifiable")) || isT(el.get("backgroundUnverifiable"))) { unv++; continue; }
                if (el.get("contrastRatio") instanceof Number n) {
                    String cat = String.valueOf(mapOr(el, "contrastCategory", mapOr(el, "category", "text_normal"))).trim().toLowerCase();
                    if (needCat == null || needCat.equals(cat)) minR = Math.min(minR, n.doubleValue());
                }
            }
            if (unv > 0 && !then.containsKey("contrast_unverifiable_count") && !then.containsKey("unverifiable_checks"))
                throw fail(contract + "." + id + ": unverifiable then." + key + ": " + unv + " element(s) have indeterminate background");
            if (Double.isInfinite(minR)) {
                Map<?, ?> cw = presMap.get("contrast_wcag22") instanceof Map<?, ?> m ? m : Map.of();
                Object fb = v.get(key);
                if (fb == null) fb = needCat != null ? cw.get(needCat + "_min") : v.get("min_contrast_ratio");
                if (!(fb instanceof Number n)) throw fail(contract + "." + id + ": unverifiable then." + key + ": no measured elements");
                minR = n.doubleValue();
            }
            if (expected instanceof Map<?, ?> rm && (rm.containsKey("min") || rm.containsKey("max"))) {
                DriftViewChecks.checkRelationalConstraint(c, key, rm, minR, v, thenProj == null ? Map.of() : thenProj);
            } else if (minR < numberOr(expected, 21.0)) {
                throw fail(contract + "." + id + ": expected " + key + ">=" + expected + ", got " + minR);
            }
            return true;
        }
        if ("min_target_px".equals(key)) {
            double minPx = Double.POSITIVE_INFINITY;
            for (Object item : rawEls) {
                if (item instanceof Map<?, ?> el
                        && !isElementHidden(el)
                        && el.get("width") instanceof Number w
                        && el.get("height") instanceof Number h
                        && w.doubleValue() > 0.0
                        && h.doubleValue() > 0.0
                        && !isT(el.get("spacingException"))) {
                    minPx = Math.min(minPx, Math.min(w.doubleValue(), h.doubleValue()));
                }
            }
            if (Double.isInfinite(minPx)) {
                Map<?, ?> tsSub = presMap.get("target_size") instanceof Map<?, ?> m ? m : Map.of();
                Object expTarget = v.containsKey("min_target_px") ? v.get("min_target_px") : tsSub.get("min_target_size");
                if (!(expTarget instanceof Number n)) {
                    throw fail(contract + "." + id + ": unverifiable then.min_target_px: no measured elements");
                }
                minPx = n.doubleValue();
            }
            double want = numberOr(expected, 24.0);
            if (minPx < want) {
                throw fail(contract + "." + id + ": expected min_target_px>=" + expected + ", got " + minPx);
            }
            return true;
        }
        if ("obscured_focus_elements".equals(key)
                || "fully_obscured_focus_count".equals(key)
                || "partially_obscured_focus_count".equals(key)) {
            long obs = 0L;
            boolean hasF = false, cp = "partially_obscured_focus_count".equals(key);
            for (Object item : rawEls) if (item instanceof Map<?, ?> el && !isElementHidden(el) && (!el.containsKey("focusable") || isT(el.get("focusable")))) {
                if (el.get("hitPoints") instanceof List<?> pts && !pts.isEmpty()) {
                    hasF = true;
                    long cov = pts.stream().filter(p -> isT(p) || (p instanceof Map<?, ?> pm && isT(pm.get("covered")))).count();
                    if (cp ? cov > 0 : cov == pts.size()) obs++;
                } else if (el.get("visualOverlays") instanceof List<?> ovs && !ovs.isEmpty()
                        && el.get("width") instanceof Number ew && el.get("height") instanceof Number eh && ew.doubleValue() > 0 && eh.doubleValue() > 0) {
                    hasF = true;
                    double w = ew.doubleValue(), h = eh.doubleValue(), l = numberOr(el.get("left"), numberOr(el.get("x"), 0.0)), t = numberOr(el.get("top"), numberOr(el.get("y"), 0.0)), ix = Math.min(2.0, w / 4.0), iy = Math.min(2.0, h / 4.0);
                    double[][] sps = {{l + w / 2, t + h / 2}, {l + ix, t + iy}, {l + w - ix, t + iy}, {l + ix, t + h - iy}, {l + w - ix, t + h - iy}};
                    long cov = 0L;
                    for (double[] pt : sps) for (Object oo : ovs) if (oo instanceof Map<?, ?> ov && !isElementHidden(ov) && numberOr(ov.get("opacity"), 1.0) > 0.0) {
                        double ol = numberOr(ov.get("left"), numberOr(ov.get("x"), 0.0)), ot = numberOr(ov.get("top"), numberOr(ov.get("y"), 0.0)), ow = numberOr(ov.get("width"), 0.0), oh = numberOr(ov.get("height"), 0.0);
                        if (ow > 0 && oh > 0 && pt[0] >= ol && pt[0] <= ol + ow && pt[1] >= ot && pt[1] <= ot + oh) { cov++; break; }
                    }
                    if (cp ? cov > 0 : cov == sps.length) obs++;
                } else if (el.containsKey("fullyObscured") || el.containsKey("partiallyObscured") || el.containsKey("obscured") || el.containsKey("focusObscured")) {
                    hasF = true;
                    boolean full = isT(el.get("fullyObscured")) || isT(el.get("obscured")) || isT(el.get("focusObscured"));
                    if (cp ? (isT(el.get("partiallyObscured")) || full) : full) obs++;
                }
            }
            Map<?, ?> fv = presMap.get("focus_visibility") instanceof Map<?, ?> m ? m : Map.of();
            Object ef = v.containsKey(key) ? v.get(key) : fv.get(cp ? "partially_obscured_count" : "fully_obscured_count");
            if (!hasF && !(ef instanceof Number)) throw fail(contract + "." + id + ": unverifiable then." + key + ": no measured elements");
            checkCount(contract, id, key, expected, hasF ? obs : ((Number) ef).longValue());
            return true;
        }
        if ("unverified_elements".equals(key) || "unverifiable_checks".equals(key)) {
            Map<?, ?> ev = v.get("evidence") instanceof Map<?, ?> m ? m : Map.of();
            Object ru = v.containsKey("unverified_elements") ? v.get("unverified_elements") : (v.containsKey("unverifiable_checks") ? v.get("unverifiable_checks") : ev.get("unverifiable_checks"));
            if (!(ru instanceof Number) && rawEls.isEmpty()) throw fail(contract + "." + id + ": unverifiable then." + key + ": empty surface view");
            checkCount(contract, id, key, expected, ru instanceof Number n ? n.longValue() : 0L);
            return true;
        }
        return false;
    }

    static List<Set<String>> allowedWriteSetsOf(Map<String, Object> view, String caseId) {
        List<?> swList = (view.get("scope") instanceof Map<?, ?> sm && sm.get("writes") instanceof List<?> sl) ? sl : List.of();
        List<?> cwList = (view.get("cases") instanceof Map<?, ?> cm0 && cm0.get(caseId) instanceof Map<?, ?> cm && cm.get("writes") instanceof List<?> cl) ? cl : null;
        Set<String> allowed = new LinkedHashSet<>(), allowedBases = new LinkedHashSet<>();
        for (Object item : (cwList != null ? cwList : swList)) {
            String w = String.valueOf(item);
            allowed.add(w);
            int h = w.indexOf('#');
            allowedBases.add(h >= 0 ? w.substring(0, h) : w);
        }
        return List.of(allowed, allowedBases);
    }

    static boolean isWriteResourceAllowed(String res, Set<String> allowed, Set<String> allowedBases) {
        int h = res.indexOf('#');
        String base = h >= 0 ? res.substring(0, h) : res;
        return allowed.contains(res) || allowed.contains(base) || (h < 0 && allowedBases.contains(res));
    }

    static List<String> forbiddenWritesOf(Map<String, Object> view, String caseId) {
        if (!(view.get("scope") instanceof Map<?, ?> sm) || !(sm.get("writes") instanceof List<?> swList)
                || !(view.get("cases") instanceof Map<?, ?> cm0) || !(cm0.get(caseId) instanceof Map<?, ?> cm)
                || !(cm.get("writes") instanceof List<?>)) return List.of();
        List<Set<String>> sets = allowedWriteSetsOf(view, caseId);
        List<String> out = new ArrayList<>();
        for (Object item : swList) {
            String r = String.valueOf(item);
            if (!isWriteResourceAllowed(r, sets.get(0), sets.get(1))) out.add(r);
        }
        return out;
    }

    private static boolean isNonNegInteger(Object v) {
        if (!Json.isFiniteNumber(v)) return false;
        double d = ((Number) v).doubleValue();
        return d >= 0.0 && d == Math.rint(d) && d <= 9007199254740991.0;
    }

    private static void verifySingleFrameObs(String pfx, String res, Object obs, boolean amb) {
        boolean chk = false;
        String wLbl = (amb ? "undeclared write on perimeter resource \"" : "frame violation on resource \"") + res + "\"";
        String sLbl = (amb ? "undeclared state mutation on perimeter resource \"" : "frame state mutation on resource \"") + res + "\"";
        if (isNonNegInteger(obs)) {
            chk = true;
            if (((Number) obs).longValue() > 0L) throw fail(pfx + ": " + wLbl + ": expected 0 writes, observed " + obs);
        } else if (obs instanceof Map<?, ?> om) {
            for (String wk : new String[] {"writes", "operations", "events"}) {
                if (!om.containsKey(wk)) continue;
                Object wv = om.get(wk);
                long cnt = isNonNegInteger(wv) ? ((Number) wv).longValue() : (wv instanceof Collection<?> col ? col.size() : -1L);
                if (cnt < 0L) throw fail(pfx + ": invalid frame " + wk + " for \"" + res + "\": expected non-negative integer, got " + wv);
                chk = true;
                if (cnt > 0L) throw fail(pfx + ": " + wLbl + ": expected 0 writes, observed " + cnt);
            }
            if (om.containsKey("before") && om.containsKey("after")) {
                chk = true;
                if (!Json.valuesEqual(om.get("before"), om.get("after"))) throw fail(pfx + ": " + sLbl + ": before and after snapshots differ");
            }
        }
        if (!chk) throw fail(pfx + ": frame observation for \"" + res + "\" must supply writes/operations/events or before/after snapshots");
    }

    private static boolean isUnobservedFrameEntry(Object obs) { return obs instanceof Map<?, ?> m && isF(m.get("observed")); }

    private static boolean hasFrameMetricsEntry(Object obs) {
        return obs instanceof Map<?, ?> m && (m.containsKey("writes") || m.containsKey("operations") || m.containsKey("events") || (m.containsKey("before") && m.containsKey("after")));
    }

    static void checkFrame(Drift.Case c, Map<String, Object> frameObs) { checkFrame(c, frameObs, true); }

    static void checkFrame(Drift.Case c, Map<String, Object> frameObs, boolean strict) {
        Map<String, Object> view = Drift.view(c.contract());
        List<String> forbidden = forbiddenWritesOf(view, c.id());
        String pfx = c.contract() + "." + c.id();
        Set<String> checked = new LinkedHashSet<>();
        boolean allObs = true;
        TreeSet<String> obsW = new TreeSet<>();
        try {
            for (String res : forbidden) {
                int h = res.indexOf('#');
                String base = h >= 0 ? res.substring(0, h) : res;
                checked.add(res); checked.add(base);
                Object obs = frameObs == null ? null : (frameObs.containsKey(res) ? frameObs.get(res) : frameObs.get(base));
                boolean hm = hasFrameMetricsEntry(obs);
                if (hm) verifySingleFrameObs(pfx, res, obs, false);
                if (obs == null || isUnobservedFrameEntry(obs)) {
                    allObs = false;
                    if (strict) throw fail(pfx + ": " + (obs == null ? "missing frame observation" : "frame.observer_missing") + " for forbidden write resource \"" + res + "\"");
                    continue;
                }
                if (!hm) verifySingleFrameObs(pfx, res, obs, false);
                Drift.mark(c.contract(), c.id(), "@frame:" + res);
            }
            if (frameObs != null) {
                List<Set<String>> sets = allowedWriteSetsOf(view, c.id());
                List<String> ks = new ArrayList<>(frameObs.keySet());
                Collections.sort(ks);
                for (String k : ks) {
                    Object ok = frameObs.get(k);
                    if (isUnobservedFrameEntry(ok)) allObs = false;
                    if (DriftObservations.entryWrote(ok)) obsW.add(k);
                    if (checked.contains(k) || isWriteResourceAllowed(k, sets.get(0), sets.get(1))) continue;
                    boolean hm = hasFrameMetricsEntry(ok);
                    if (hm) verifySingleFrameObs(pfx, k, ok, true);
                    if (isUnobservedFrameEntry(ok)) {
                        if (strict) throw fail(pfx + ": frame.observer_missing for perimeter resource \"" + k + "\"");
                        continue;
                    }
                    if (!hm) verifySingleFrameObs(pfx, k, ok, true);
                }
            }
            if (allObs && (!forbidden.isEmpty() || !obsW.isEmpty())) {
                DriftObservations.recordFrame(c, new ArrayList<>(obsW));
            } else {
                DriftObservations.clearFrame(c);
            }
            DriftVerify.recordStandaloneFrameOutcome(c, true);
        } catch (Throwable err) {
            DriftObservations.clearFrame(c);
            DriftVerify.recordStandaloneFrameOutcome(c, false);
            throw err;
        }
    }
}

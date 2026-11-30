package drift;

import static drift.DriftViewChecks.fail;

import java.io.IOException;
import java.nio.charset.*;
import java.nio.file.*;
import java.util.*;

/** The JSON subset DRIFT exchanges: objects, arrays, strings, numbers, booleans, null. */
final class Json {
    private static String qualifyPeer03(Object raw) {
        if (raw instanceof String s) {
            String t = s.trim();
            return (t.isEmpty() || t.startsWith("when.") || t.startsWith("then.") || t.startsWith("/")) ? t : ("then." + t);
        }
        return "";
    }

    static Map<String, Object> desugar03Rel(Map<?, ?> raw) {
        Map<String, Object> out = new java.util.LinkedHashMap<>();
        for (Map.Entry<?, ?> e : raw.entrySet()) {
            String k = String.valueOf(e.getKey());
            Object v = e.getValue();
            if (("tol".equals(k) || "len".equals(k) || "keys".equals(k)) && v instanceof Map<?, ?> m) {
                String[][] ps = "tol".equals(k) ? new String[][]{{"abs", "abs_tol"}, {"rel", "rel_tol"}}
                        : "len".equals(k) ? new String[][]{{"min", "min_len"}, {"max", "max_len"}}
                        : new String[][]{{"allow", "allowed_keys"}, {"forbid", "forbid_keys"}};
                for (String[] p : ps) if (m.containsKey(p[0])) out.put(p[1], m.get(p[0]));
            } else if ("peer".equals(k) && v instanceof Map<?, ?> m) {
                if (m.containsKey("le")) out.put("le_field", qualifyPeer03(m.get("le")));
                if (m.containsKey("ge")) out.put("ge_field", qualifyPeer03(m.get("ge")));
                if (m.containsKey("eq")) out.put("eq_field", qualifyPeer03(m.get("eq")));
                if (m.get("sum") instanceof List<?> sumList) {
                    out.put("sum_fields", sumList.stream().map(Json::qualifyPeer03).toList());
                }
                if (m.get("balance") instanceof Map<?, ?> bm) {
                    Map<String, Object> nb = new java.util.LinkedHashMap<>();
                    if (bm.get("add") instanceof List<?> addList) {
                        nb.put("add", addList.stream().map(Json::qualifyPeer03).toList());
                    }
                    if (bm.get("sub") instanceof List<?> subList) {
                        nb.put("sub", subList.stream().map(Json::qualifyPeer03).toList());
                    }
                    out.put("balance_fields", nb);
                }
            } else if ("series".equals(k) && v instanceof Map<?, ?> m) {
                for (Map.Entry<?, ?> se : m.entrySet()) {
                    String sk = String.valueOf(se.getKey());
                    Object sv = se.getValue();
                    if ("monotonic".equals(sk) && ("increasing".equals(sv) || "decreasing".equals(sv))) {
                        sv = "strictly_" + sv;
                    }
                    out.put(sk, sv);
                }
            } else if (!"convert_from".equals(k)) {
                out.put(k, v);
            }
        }
        if (out.containsKey("eq") && isFiniteNumber(out.get("eq")) && (out.containsKey("abs_tol") || out.containsKey("rel_tol"))) {
            out.put("approx", out.remove("eq"));
        }
        return out;
    }

    static void scaleConstraint03(Map<String, Object> out, Object from, Map<?, ?> contract, String key) {
        Map<?, ?> units = contract.get("units") instanceof Map<?, ?> m ? m : Map.of();
        Object target = out.get("unit");
        if (contract.get("schema") instanceof Map<?, ?> schema
                && schema.get("then") instanceof Map<?, ?> then
                && then.get(key) instanceof Map<?, ?> pred && pred.containsKey("unit")) {
            target = pred.get("unit");
        }
        Object ratio = null;
        if (from.equals(target)) ratio = 1.0;
        else if (target != null) ratio = units.get(from + "->" + target);
        else {
            List<?> matches = units.keySet().stream().filter(k -> String.valueOf(k).startsWith(from + "->")).toList();
            if (matches.size() == 1) ratio = units.get(matches.get(0));
        }
        if (!isFiniteNumber(ratio) || ((Number) ratio).doubleValue() <= 0) {
            throw fail("missing unit conversion from " + from + " to " + target);
        }
        scaleConstraint03ByRatio(out, ((Number) ratio).doubleValue());
    }

    static void scaleConstraint03ByRatio(Map<String, Object> out, double sc) {
        for (String k : List.of("eq", "approx", "min", "max", "abs_tol", "step_max_delta"))
            if (out.get(k) instanceof Number n) out.put(k, n.doubleValue() * sc);
        for (String k : List.of("in", "not_in"))
            if (out.get(k) instanceof List<?> l) out.put(k, l.stream().map(v -> v instanceof Number n ? n.doubleValue() * sc : v).toList());
        if (out.get("sum_total") instanceof Number n) out.put("sum_total", n.doubleValue() * sc);
        else if (out.get("sum_total") instanceof Map<?, ?> m) {
            Map<String, Object> o = new LinkedHashMap<>();
            m.forEach((k, v) -> o.put(String.valueOf(k), v instanceof Number n ? n.doubleValue() * sc : v));
            out.put("sum_total", o);
        }
    }

    private final String s;
    private int i;

    private Json(String s) { this.s = s; }

    static Object read(Path file) throws IOException {
        return parse(decode(Files.readAllBytes(file)));
    }

    static String decode(byte[] b) {
        int skip = 0;
        Charset cs = StandardCharsets.UTF_8;
        if (b.length >= 3 && (b[0] & 0xff) == 0xef && (b[1] & 0xff) == 0xbb && (b[2] & 0xff) == 0xbf) skip = 3;
        else if (b.length >= 2 && (b[0] & 0xff) == 0xff && (b[1] & 0xff) == 0xfe) { skip = 2; cs = StandardCharsets.UTF_16LE; }
        else if (b.length >= 2 && (b[0] & 0xff) == 0xfe && (b[1] & 0xff) == 0xff) { skip = 2; cs = StandardCharsets.UTF_16BE; }
        return new String(b, skip, b.length - skip, cs);
    }

    static Object parse(String text) {
        Json p = new Json(text);
        Object v = p.value();
        p.space();
        if (p.i != p.s.length()) throw p.error("trailing content");
        return v;
    }

    static StringBuilder field(StringBuilder b, String key, Object value) {
        quote(b, key).append(':');
        if (value instanceof List<?> l) {
            b.append('[');
            for (int k = 0; k < l.size(); k++) quote(k == 0 ? b : b.append(','), (String) l.get(k));
            return b.append(']');
        }
        return quote(b, (String) value);
    }

    static StringBuilder quote(StringBuilder b, String v) {
        b.append('"');
        for (char c : v.toCharArray()) {
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> b.append(c < 0x20 ? String.format("\\u%04x", (int) c) : String.valueOf(c));
            }
        }
        return b.append('"');
    }

    private Object value() {
        space();
        if (i >= s.length()) throw error("unexpected end");
        return switch (s.charAt(i)) {
            case '{' -> object();
            case '[' -> array();
            case '"' -> string();
            case 't' -> word("true", Boolean.TRUE);
            case 'f' -> word("false", Boolean.FALSE);
            case 'n' -> word("null", null);
            default -> number();
        };
    }

    private Map<String, Object> object() {
        Map<String, Object> m = new LinkedHashMap<>();
        i++;
        space();
        if (peek('}')) return m;
        do {
            space();
            if (i >= s.length() || s.charAt(i) != '"') throw error("expected a key");
            String k = string();
            space();
            expect(':');
            m.put(k, value());
            space();
        } while (peek(','));
        expect('}');
        return m;
    }

    private List<Object> array() {
        List<Object> l = new ArrayList<>();
        i++;
        space();
        if (peek(']')) return l;
        do {
            l.add(value());
            space();
        } while (peek(','));
        expect(']');
        return l;
    }

    private String string() {
        StringBuilder b = new StringBuilder();
        i++;
        while (i < s.length()) {
            char c = s.charAt(i++);
            if (c == '"') {
                return b.toString();
            }
            if (c != '\\') {
                b.append(c);
                continue;
            }
            if (i >= s.length()) {
                break;
            }
            char e = s.charAt(i++);
            switch (e) {
                case '"', '\\', '/' -> b.append(e);
                case 'b' -> b.append('\b');
                case 'f' -> b.append('\f');
                case 'n' -> b.append('\n');
                case 'r' -> b.append('\r');
                case 't' -> b.append('\t');
                case 'u' -> {
                    if (i + 4 > s.length()) {
                        throw error("short unicode escape");
                    }
                    b.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                    i += 4;
                }
                default -> throw error("bad escape");
            }
        }
        throw error("unterminated string");
    }

    private Object number() {
        int start = i;
        while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) {
            i++;
        }
        String n = s.substring(start, i);
        if (n.isEmpty()) {
            throw error("unexpected character");
        }
        try {
            return isInteger(n) ? (Object) Long.valueOf(n) : (Object) Double.valueOf(n);
        } catch (NumberFormatException e) {
            throw error("bad number " + n);
        }
    }

    private static boolean isInteger(String n) {
        int start = n.charAt(0) == '-' ? 1 : 0;
        if (start == n.length()) return false;
        for (int k = start; k < n.length(); k++) {
            char c = n.charAt(k);
            if (c < '0' || c > '9') return false;
        }
        return true;
    }

    private Object word(String w, Object v) {
        if (!s.startsWith(w, i)) throw error("unexpected word");
        i += w.length();
        return v;
    }

    private void space() {
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
    }

    private boolean peek(char c) {
        if (i < s.length() && s.charAt(i) == c) { i++; return true; }
        return false;
    }

    private void expect(char c) {
        if (!peek(c)) throw error("expected '" + c + "'");
    }

    private IllegalArgumentException error(String what) {
        return new IllegalArgumentException("JSON at " + i + ": " + what);
    }

    record PointerLookup(boolean found, Object value) {}

    static boolean isArrayIndexSegment(String seg) {
        if ("0".equals(seg)) return true;
        if (seg.isEmpty() || seg.charAt(0) < '1' || seg.charAt(0) > '9') return false;
        for (int i = 1; i < seg.length(); i++) {
            char c = seg.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        return true;
    }

    static String unescapePointer(String seg) {
        return seg.indexOf('~') < 0 ? seg : seg.replace("~1", "/").replace("~0", "~");
    }

    static String[] splitResourcePointer(String pointer) {
        if (pointer == null || pointer.isEmpty()) {
            return new String[] {"", pointer == null ? "" : pointer};
        }
        int start = pointer.charAt(0) == '/' ? 1 : 0;
        int col = pointer.indexOf(":/", start);
        if (col > start) {
            String res = pointer.substring(start, col);
            boolean ok = res.charAt(0) != '-' && res.charAt(0) != '.';
            for (int i = 0; ok && i < res.length(); i++) {
                char c = res.charAt(i);
                ok = Character.isLetterOrDigit(c) || c == '-' || c == '_' || c == '.';
            }
            if (ok) {
                return new String[] {res, pointer.substring(col + 1)};
            }
        }
        return new String[] {"", pointer};
    }

    static PointerLookup readJsonPointer(Object target, String rawPointer) {
        return readJsonPointer(target, rawPointer, false);
    }

    static PointerLookup readJsonPointer(Object target, String rawPointer, boolean bare) {
        if (rawPointer == null) {
            return new PointerLookup(false, null);
        }
        String[] split = bare ? new String[] {"", rawPointer} : splitResourcePointer(rawPointer);
        String res = split[0];
        String pointer = split[1];
        Object cur = (!res.isEmpty() && target instanceof Map<?, ?> m && m.containsKey(res))
                ? m.get(res)
                : target;
        if (pointer.isEmpty()) {
            return new PointerLookup(true, cur);
        }
        if (!pointer.startsWith("/")) {
            return new PointerLookup(false, null);
        }
        String[] rawSegs = pointer.substring(1).split("/", -1);
        for (String rawSeg : rawSegs) {
            String seg = unescapePointer(rawSeg);
            if (cur instanceof List<?> list) {
                if (!isArrayIndexSegment(seg)) {
                    return new PointerLookup(false, null);
                }
                int idx = Integer.parseInt(seg);
                if (idx < 0 || idx >= list.size()) {
                    return new PointerLookup(false, null);
                }
                cur = list.get(idx);
            } else if (cur instanceof Map<?, ?> map) {
                if (!map.containsKey(seg)) {
                    return new PointerLookup(false, null);
                }
                cur = map.get(seg);
            } else {
                return new PointerLookup(false, null);
            }
        }
        return new PointerLookup(true, cur);
    }

    @SuppressWarnings("unchecked")
    static Object cloneJsonValue(Object val) {
        if (val instanceof List<?> list) {
            List<Object> copy = new ArrayList<>(list.size());
            for (Object item : list) copy.add(cloneJsonValue(item));
            return copy;
        }
        if (val instanceof Map<?, ?> map) {
            Map<String, Object> copy = new LinkedHashMap<>(map.size());
            for (Map.Entry<?, ?> e : map.entrySet()) copy.put(String.valueOf(e.getKey()), cloneJsonValue(e.getValue()));
            return copy;
        }
        return val;
    }

    static Object writeJsonPointer(Object target, String rawPointer, Object value) {
        return writeJsonPointer(target, rawPointer, value, false);
    }

    @SuppressWarnings("unchecked")
    static Object writeJsonPointer(Object target, String rawPointer, Object value, boolean bare) {
        String pointer = rawPointer == null ? null : (bare ? rawPointer : splitResourcePointer(rawPointer)[1]);
        if (pointer == null || (!pointer.isEmpty() && !pointer.startsWith("/"))) {
            throw new IllegalArgumentException("invalid RFC 6901 JSON Pointer \"" + rawPointer + "\"");
        }
        if (pointer.isEmpty()) return cloneJsonValue(value);
        String[] rawSegs = pointer.substring(1).split("/", -1);
        String[] segs = new String[rawSegs.length];
        for (int i = 0; i < rawSegs.length; i++) segs[i] = unescapePointer(rawSegs[i]);
        return putAtPointer(target, segs, 0, value);
    }

    @SuppressWarnings("unchecked")
    private static Object putAtPointer(Object cur, String[] segs, int index, Object value) {
        String seg = segs[index];
        boolean isLast = index == segs.length - 1;
        boolean nextIsIdx = !isLast && isArrayIndexSegment(segs[index + 1]);
        if (isArrayIndexSegment(seg) && cur instanceof List<?> list) {
            int arrIdx = Integer.parseInt(seg);
            List<Object> copy = new ArrayList<>(list);
            while (copy.size() <= arrIdx) copy.add(null);
            if (isLast) {
                copy.set(arrIdx, cloneJsonValue(value));
            } else {
                Object existing = copy.get(arrIdx);
                Object child = (existing instanceof Map<?, ?> || existing instanceof List<?>)
                        ? existing : (nextIsIdx ? new ArrayList<>() : new LinkedHashMap<String, Object>());
                copy.set(arrIdx, putAtPointer(child, segs, index + 1, value));
            }
            return copy;
        }
        Map<String, Object> baseObj = new LinkedHashMap<>();
        if (cur instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) baseObj.put(String.valueOf(e.getKey()), e.getValue());
        }
        if (isLast) {
            baseObj.put(seg, cloneJsonValue(value));
            return baseObj;
        }
        Object existing = baseObj.get(seg);
        Object child = (existing instanceof Map<?, ?> || existing instanceof List<?>)
                ? existing : (nextIsIdx ? new ArrayList<>() : new LinkedHashMap<String, Object>());
        baseObj.put(seg, putAtPointer(child, segs, index + 1, value));
        return baseObj;
    }

    static boolean isFiniteNumber(Object v) { return v instanceof Number n && Double.isFinite(n.doubleValue()); }

    static boolean valuesEqualExact(Object a, Object b) { return valuesEqual(a, b, true); }
    static boolean valuesEqual(Object a, Object b) { return valuesEqual(a, b, false); }

    private static boolean valuesEqual(Object a, Object b, boolean exact) {
        if (a instanceof Number || b instanceof Number) {
            if (!isFiniteNumber(a) || !isFiniteNumber(b)) return false;
            if ((a instanceof Long || a instanceof Integer) && (b instanceof Long || b instanceof Integer)) {
                return ((Number) a).longValue() == ((Number) b).longValue();
            }
            double da = ((Number) a).doubleValue(), db = ((Number) b).doubleValue();
            return exact ? da == db : Math.abs(da - db) <= 1e-9;
        }
        if (a == b) return true;
        if (a == null || b == null) return false;
        if (a instanceof List<?> la && b instanceof List<?> lb) {
            if (la.size() != lb.size()) return false;
            for (int i = 0; i < la.size(); i++) if (!valuesEqual(la.get(i), lb.get(i), exact)) return false;
            return true;
        }
        if (a instanceof Map<?, ?> ma && b instanceof Map<?, ?> mb) {
            if (ma.size() != mb.size()) return false;
            for (Map.Entry<?, ?> e : ma.entrySet()) if (!mb.containsKey(e.getKey()) || !valuesEqual(e.getValue(), mb.get(e.getKey()), exact)) return false;
            return true;
        }
        return a.equals(b);
    }

    static boolean isRelationalMap(Object val) {
        if (!(val instanceof Map<?, ?> m) || m.isEmpty()) return false;
        for (Object k : m.keySet()) if (!(k instanceof String s) || !List.of("min", "max", "min_len", "max_len", "non_empty", "le_field", "ge_field", "eq_field", "in", "not_in", "sum_fields", "contains", "prefix", "suffix", "allowed_keys", "forbid_keys", "monotonic", "sum_total", "step_max_delta", "approx", "abs_tol", "rel_tol", "balance_fields", "unit", "unit_conversion").contains(s)) return false;
        return true;
    }

    static void checkNumericAndTuningClauses(
            Drift.Case c, String pfx, String key, Map<?, ?> exp, Object actual, Object payload, Map<String, String> proj, java.util.Set<String> relKeys, boolean barePeer) {
        double tol = (isFiniteNumber(exp.get("abs_tol")) && ((Number) exp.get("abs_tol")).doubleValue() >= 0.0)
                ? ((Number) exp.get("abs_tol")).doubleValue() : 1e-9;
        if (exp.containsKey("approx")) {
            double at = exp.containsKey("abs_tol") && isFiniteNumber(exp.get("abs_tol")) ? ((Number) exp.get("abs_tol")).doubleValue() : 0.0;
            double rt = exp.containsKey("rel_tol") && isFiniteNumber(exp.get("rel_tol")) ? ((Number) exp.get("rel_tol")).doubleValue() : 0.0;
            if (!isFiniteNumber(actual) || !isFiniteNumber(exp.get("approx"))
                    || (!exp.containsKey("abs_tol") && !exp.containsKey("rel_tol")) || at < 0.0 || rt < 0.0) {
                throw fail(pfx + ": invalid approx on then." + key);
            }
            double ap = ((Number) exp.get("approx")).doubleValue();
            double rad = at + rt * Math.abs(ap);
            if (!Double.isFinite(rad) || Math.abs(((Number) actual).doubleValue() - ap) > rad) {
                throw fail(pfx + ": expected then." + key + " approx " + ap + " (+/- " + rad + "), got " + actual);
            }
        }
        for (String op : new String[] {"balance_fields", "sum_fields"}) {
            if (!exp.containsKey(op)) continue;
            boolean isSum = "sum_fields".equals(op);
            Object ex = exp.get(op);
            if (isSum ? (!(ex instanceof List<?> l) || l.size() < 2) : !(ex instanceof Map<?, ?>))
                throw fail(pfx + ": invalid " + op + " on then." + key);
            double sum = 0.0, mag = 0.0;
            List<?> adds = isSum ? (List<?>) ex : (((Map<?, ?>) ex).get("add") instanceof List<?> l ? l : List.of());
            List<?> subs = isSum ? List.of() : (((Map<?, ?>) ex).get("sub") instanceof List<?> l ? l : List.of());
            for (int si = 0; si < 2; si++) {
                double sgn = si == 0 ? 1.0 : -1.0;
                for (Object ref : si == 0 ? adds : subs) {
                    PointerLookup pr = DriftViewChecks.resolvePeer(c, payload, proj, ref, barePeer);
                    if (!pr.found() || !isFiniteNumber(pr.value()))
                        throw fail(pfx + ": missing numeric peer \"" + ref + "\" for then." + key + "." + op);
                    double pv = ((Number) pr.value()).doubleValue();
                    sum += sgn * pv; mag += Math.abs(pv);
                }
            }
            double pTol = (exp.containsKey("abs_tol") || exp.containsKey("rel_tol"))
                    ? ((isFiniteNumber(exp.get("abs_tol")) ? ((Number) exp.get("abs_tol")).doubleValue() : 0.0)
                    + (isFiniteNumber(exp.get("rel_tol")) ? ((Number) exp.get("rel_tol")).doubleValue() : 0.0) * mag) : 1e-9;
            if (!isFiniteNumber(actual) || !Double.isFinite(sum) || Math.abs(((Number) actual).doubleValue() - sum) > pTol)
                throw fail(pfx + ": expected then." + key + " == " + op + " (" + sum + "), got " + actual);
        }
        if ((exp.containsKey("monotonic") || exp.containsKey("step_max_delta") || exp.containsKey("sum_total"))
                && actual instanceof List<?> seqList && (exp.containsKey("min") || exp.containsKey("max"))) {
            for (Object v : seqList) {
                if (!isFiniteNumber(v)
                        || (exp.containsKey("min") && ((Number) v).doubleValue() + tol < ((Number) exp.get("min")).doubleValue())
                        || (exp.containsKey("max") && ((Number) v).doubleValue() - tol > ((Number) exp.get("max")).doubleValue())) {
                    throw fail(pfx + ": sequence element " + v + " outside [min, max] on then." + key);
                }
            }
        }
        if (exp.containsKey("monotonic") || exp.containsKey("step_max_delta")) {
            String mode = exp.containsKey("monotonic") ? String.valueOf(exp.get("monotonic")) : null;
            Double delta = exp.containsKey("step_max_delta") ? (isFiniteNumber(exp.get("step_max_delta")) ? ((Number) exp.get("step_max_delta")).doubleValue() : -1.0) : null;
            if (!(actual instanceof List<?> al) || al.isEmpty() || !al.stream().allMatch(Json::isFiniteNumber) || (delta != null && delta <= 0.0))
                throw fail(pfx + ": invalid numeric sequence on then." + key);
            for (int i = 1; i < al.size(); i++) {
                double p = ((Number) al.get(i - 1)).doubleValue(), cur = ((Number) al.get(i)).doubleValue();
                if (mode != null && !switch (mode) {
                    case "non_decreasing" -> p - tol <= cur;
                    case "strictly_increasing" -> p + tol < cur;
                    case "non_increasing" -> p + tol >= cur;
                    case "strictly_decreasing" -> p - tol > cur;
                    default -> false;
                }) throw fail(pfx + ": monotonic=" + mode + " violated at " + i);
                if (delta != null && Math.abs(cur - p) > delta + tol) throw fail(pfx + ": step_max_delta<=" + delta + " exceeded at " + i);
            }
        }
        if (exp.containsKey("sum_total")) {
            if (actual instanceof Map<?, ?> am && !am.isEmpty() && am.keySet().stream().allMatch(relKeys::contains)) {
                throw fail(pfx + ": literal relational table cannot satisfy then." + key + ".sum_total");
            }
            java.util.Collection<?> vals = actual instanceof List<?> l ? l : (actual instanceof Map<?, ?> m ? m.values() : List.of());
            if (vals.isEmpty() || !vals.stream().allMatch(Json::isFiniteNumber)) {
                throw fail(pfx + ": expected non-empty numeric list or map for then." + key + ".sum_total");
            }
            double total = vals.stream().mapToDouble(v -> ((Number) v).doubleValue()).sum();
            Object st = exp.get("sum_total");
            if (isFiniteNumber(st)) {
                if (Math.abs(total - ((Number) st).doubleValue()) > tol) throw fail(pfx + ": sum_total mismatch on then." + key);
            } else if (st instanceof Map<?, ?> stMap) {
                if ((stMap.containsKey("eq") && (!isFiniteNumber(stMap.get("eq")) || Math.abs(total - ((Number) stMap.get("eq")).doubleValue()) > tol))
                        || (stMap.containsKey("min") && (!isFiniteNumber(stMap.get("min")) || total + tol < ((Number) stMap.get("min")).doubleValue()))
                        || (stMap.containsKey("max") && (!isFiniteNumber(stMap.get("max")) || total - tol > ((Number) stMap.get("max")).doubleValue()))) {
                    throw fail(pfx + ": sum_total outside bounds on then." + key);
                }
            } else {
                throw fail(pfx + ": invalid sum_total on then." + key);
            }
        }
    }
}

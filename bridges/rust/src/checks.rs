// RFC 6901 JSON Pointer, cross-bridge equality, relational bounds, and stub synthesis.

use crate::json::JsonValue;
use std::collections::BTreeMap;

const REL_KEYS: &[&str] = &[
    "min",
    "max",
    "min_len",
    "max_len",
    "non_empty",
    "le_field",
    "ge_field",
    "eq_field",
    "in",
    "not_in",
    "contains",
    "prefix",
    "suffix",
    "sum_fields",
    "allowed_keys",
    "forbid_keys",
    "monotonic",
    "sum_total",
    "step_max_delta",
    "approx",
    "abs_tol",
    "rel_tol",
    "balance_fields",
    "unit",
    "unit_conversion",
    "eq",
    "len",
    "keys",
    "peer",
    "series",
    "tol",
    "convert_from",
];

fn qualify_peer_03(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() || t.starts_with("when.") || t.starts_with("then.") || t.starts_with('/') {
        t.to_string()
    } else {
        format!("then.{t}")
    }
}

fn peer_refs(items: &[JsonValue]) -> JsonValue {
    JsonValue::Array(
        items
            .iter()
            .filter_map(|x| x.as_str().map(|s| JsonValue::Str(qualify_peer_03(s))))
            .collect(),
    )
}

fn desugar_03_rel(raw: &BTreeMap<String, JsonValue>) -> BTreeMap<String, JsonValue> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        match k.as_str() {
            "tol" | "len" | "keys" => {
                let pairs = match k.as_str() {
                    "tol" => [("abs", "abs_tol"), ("rel", "rel_tol")],
                    "len" => [("min", "min_len"), ("max", "max_len")],
                    _ => [("allow", "allowed_keys"), ("forbid", "forbid_keys")],
                };
                if let Some(m) = v.as_object() {
                    for (src, dst) in pairs {
                        if let Some(val) = m.get(src) {
                            out.insert(dst.to_string(), val.clone());
                        }
                    }
                }
            }
            "peer" => {
                if let Some(m) = v.as_object() {
                    for pk in ["le", "ge", "eq"] {
                        if let Some(ps) = m.get(pk).and_then(|x| x.as_str()) {
                            out.insert(format!("{pk}_field"), JsonValue::Str(qualify_peer_03(ps)));
                        }
                    }
                    if let Some(arr) = m.get("sum").and_then(|x| x.as_array()) {
                        out.insert("sum_fields".to_string(), peer_refs(arr));
                    }
                    if let Some(bm) = m.get("balance").and_then(|x| x.as_object()) {
                        let mut nb = BTreeMap::new();
                        for side in ["add", "sub"] {
                            if let Some(arr) = bm.get(side).and_then(|x| x.as_array()) {
                                nb.insert(side.to_string(), peer_refs(arr));
                            }
                        }
                        out.insert("balance_fields".to_string(), JsonValue::Object(nb));
                    }
                }
            }
            "series" => {
                if let Some(m) = v.as_object() {
                    for (sk, sv) in m {
                        if sk == "monotonic" {
                            if let Some(ms) = sv.as_str() {
                                if ms == "increasing" || ms == "decreasing" {
                                    out.insert(sk.clone(), JsonValue::Str(format!("strictly_{ms}")));
                                    continue;
                                }
                            }
                        }
                        out.insert(sk.clone(), sv.clone());
                    }
                }
            }
            "convert_from" => {}
            _ => {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    if out.get("eq").and_then(JsonValue::as_f64).is_some()
        && (out.contains_key("abs_tol") || out.contains_key("rel_tol"))
    {
        if let Some(eq_v) = out.remove("eq") {
            out.insert("approx".to_string(), eq_v);
        }
    }
    out
}

#[path = "constraint_units.rs"]
mod constraint_units;
pub(crate) use constraint_units::{
    eval_compiled_plan_case_impl, load_contract_plan_case, load_contract_plan_stub,
    normalize_constraint_03,
};

pub fn escape_pointer(seg: &str) -> String {
    seg.replace('~', "~0").replace('/', "~1")
}

pub fn unescape_pointer(seg: &str) -> String {
    seg.replace("~1", "/").replace("~0", "~")
}

pub fn normalize_pointer(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if raw.starts_with('/') {
        if let Some(colon) = raw.find(':') {
            if colon > 1 && raw.as_bytes().get(colon + 1) == Some(&b'/') {
                return raw[colon + 1..].to_string();
            }
        }
        return raw.to_string();
    }
    if let Some(colon) = raw.find(':') {
        if colon > 0 && raw.as_bytes().get(colon + 1) == Some(&b'/') {
            return raw[colon + 1..].to_string();
        }
    }
    format!("/{}", escape_pointer(raw))
}

pub fn resolve_pointer<'a>(root: &'a JsonValue, ptr: &str) -> Option<&'a JsonValue> {
    resolve_bare_pointer(root, &normalize_pointer(ptr))
}

pub(crate) fn resolve_bare_pointer<'a>(root: &'a JsonValue, norm: &str) -> Option<&'a JsonValue> {
    if norm.is_empty() {
        return Some(root);
    }
    if !norm.starts_with('/') {
        return None;
    }
    let mut cur = root;
    for raw_seg in norm[1..].split('/') {
        let seg = unescape_pointer(raw_seg);
        match cur {
            JsonValue::Object(map) => {
                cur = map.get(&seg)?;
            }
            JsonValue::Array(arr) => {
                let idx: usize = seg.parse().ok()?;
                if seg != idx.to_string() || idx >= arr.len() {
                    return None;
                }
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

pub fn write_pointer(root: &mut BTreeMap<String, JsonValue>, ptr: &str, val: JsonValue) {
    let norm = normalize_pointer(ptr);
    if !norm.starts_with('/') || norm == "/" {
        return;
    }
    let segs: Vec<String> = norm[1..].split('/').map(unescape_pointer).collect();
    write_pointer_segs(root, &segs, val);
}

fn write_pointer_segs(cur: &mut BTreeMap<String, JsonValue>, segs: &[String], val: JsonValue) {
    let Some((head, tail)) = segs.split_first() else {
        return;
    };
    if tail.is_empty() {
        cur.insert(head.clone(), val);
        return;
    }
    let mut child = match cur.get(head) {
        Some(JsonValue::Object(existing)) => existing.clone(),
        _ => BTreeMap::new(),
    };
    write_pointer_segs(&mut child, tail, val);
    cur.insert(head.clone(), JsonValue::Object(child));
}

fn is_unsafe_f64_int(n: f64) -> bool {
    n.is_finite() && n.fract() == 0.0 && n.abs() >= 9007199254740992.0
}

fn values_equal_mode(a: &JsonValue, b: &JsonValue, exact: bool) -> bool {
    match (a, b) {
        (JsonValue::Bool(ba), JsonValue::Bool(bb)) => ba == bb,
        (JsonValue::Bool(_), _) | (_, JsonValue::Bool(_)) => false,
        (JsonValue::Number(na), JsonValue::Number(nb)) => {
            na.is_finite()
                && nb.is_finite()
                && if exact {
                    !(is_unsafe_f64_int(*na) && is_unsafe_f64_int(*nb)) && na == nb
                } else {
                    (na - nb).abs() <= 1e-9
                }
        }
        (JsonValue::Null, JsonValue::Null) => true,
        (JsonValue::Null, _) | (_, JsonValue::Null) => false,
        (JsonValue::Str(sa), JsonValue::Str(sb)) => sa == sb,
        (JsonValue::Array(aa), JsonValue::Array(ab)) => {
            aa.len() == ab.len()
                && aa
                    .iter()
                    .zip(ab.iter())
                    .all(|(va, vb)| values_equal_mode(va, vb, exact))
        }
        (JsonValue::Object(ma), JsonValue::Object(mb)) => {
            ma.len() == mb.len()
                && ma
                    .iter()
                    .all(|(k, va)| mb.get(k).is_some_and(|vb| values_equal_mode(va, vb, exact)))
        }
        _ => false,
    }
}

pub fn values_equal(a: &JsonValue, b: &JsonValue) -> bool {
    values_equal_mode(a, b, false)
}

pub fn values_equal_exact(a: &JsonValue, b: &JsonValue) -> bool {
    values_equal_mode(a, b, true)
}

pub fn is_relational_table(v: &JsonValue) -> bool {
    let Some(map) = v.as_object() else {
        return false;
    };
    !map.is_empty() && map.keys().all(|k| REL_KEYS.contains(&k.as_str()))
}

#[cfg(test)]
#[path = "constraint_parity_test.rs"]
mod constraint_parity_tests;

pub(crate) fn resolve_peer_target_mode<'a>(
    doc: &'a JsonValue,
    proj_then: &BTreeMap<String, String>,
    reference: &str,
    bare: bool,
) -> Option<&'a JsonValue> {
    if let Some(wk) = reference.strip_prefix("when.") {
        if wk.is_empty() {
            return None;
        }
        let obj = doc.as_object()?;
        if let Some(v) = obj.get(reference) {
            return Some(v);
        }
        for sub_k in ["when", "before", "_when_env"] {
            if let Some(sub) = obj.get(sub_k).and_then(|v| v.as_object()) {
                return sub.get(wk);
            }
        }
        return None;
    }
    let eff_ref = reference.strip_prefix("then.").unwrap_or(reference);
    if eff_ref.is_empty() {
        return None;
    }
    let ptr = if eff_ref.starts_with('/') {
        eff_ref.to_string()
    } else if let Some(mapped) = proj_then.get(eff_ref) {
        mapped.clone()
    } else {
        format!("/{}", escape_pointer(eff_ref))
    };
    if bare { resolve_bare_pointer(doc, &ptr) } else { resolve_pointer(doc, &ptr) }
}

pub fn check_relational_leaf(
    doc: &JsonValue,
    actual: &JsonValue,
    raw_rel: &BTreeMap<String, JsonValue>,
    proj_then: &BTreeMap<String, String>,
    pred: &str,
) -> Result<(), String> {
    let rel = normalize_constraint_03(raw_rel, doc.as_object(), pred)?;
    check_desugared_rel_mode(doc, actual, &rel, proj_then, pred, false)
}

pub(crate) fn check_desugared_rel_mode(
    doc: &JsonValue,
    actual: &JsonValue,
    rel: &BTreeMap<String, JsonValue>,
    proj_then: &BTreeMap<String, String>,
    pred: &str,
    bare: bool,
) -> Result<(), String> {
    if let Some(eq_v) = rel.get("eq") {
        let has_tol = rel.contains_key("abs_tol") || rel.contains_key("rel_tol");
        if !has_tol
            && matches!((actual, eq_v), (JsonValue::Number(na), JsonValue::Number(nb)) if is_unsafe_f64_int(*na) && is_unsafe_f64_int(*nb))
        {
            return Err(format!(
                "{}: integer >= 2^53 cannot be compared losslessly as f64; use {{\"$t\":\"i64\"|\"u64\"}}",
                pred
            ));
        }
        let eq_ok = if has_tol {
            values_equal(actual, eq_v)
        } else {
            values_equal_exact(actual, eq_v)
        };
        if !eq_ok {
            return Err(format!(
                "{}: mismatch on eq: got {}, expected {}",
                pred,
                actual.to_json_string(),
                eq_v.to_json_string()
            ));
        }
        if rel.len() == 1 {
            return Ok(());
        }
    }
    if rel.contains_key("allowed_keys") || rel.contains_key("forbid_keys") {
        let act_obj = actual
            .as_object()
            .ok_or_else(|| format!("{pred}: expected JSON object for allowed_keys/forbid_keys"))?;
        if let Some(ak_v) = rel.get("allowed_keys") {
            let arr = ak_v
                .as_array()
                .ok_or_else(|| format!("{pred}: invalid allowed_keys"))?;
            let allowed: std::collections::BTreeSet<&str> =
                arr.iter().filter_map(|v| v.as_str()).collect();
            for (act_k, act_v) in act_obj {
                if (act_k == "_frame" || act_k == "_when_env") && act_v.as_object().is_some() {
                    continue;
                }
                if !allowed.contains(act_k.as_str()) {
                    return Err(format!("{pred}: unexpected key \"{act_k}\" outside allowed_keys"));
                }
            }
        }
        if let Some(fk_v) = rel.get("forbid_keys") {
            let is_root_t = std::ptr::eq(actual, doc);
            if let Some(arr) = fk_v.as_array() {
                for fk in arr.iter().filter_map(|v| v.as_str()) {
                    if crate::probes::scan_key(actual, fk, is_root_t, 0)? {
                        return Err(format!("{pred}: forbidden key \"{fk}\" present on {pred}"));
                    }
                }
            } else if let Some(fk_s) = fk_v.as_str() {
                if !crate::probes::scan_key(actual, fk_s, is_root_t, 0)? {
                    return Err(format!("{pred}: drop-forbid-key mutant on forbid_keys killed"));
                }
            } else {
                return Err(format!("{pred}: invalid forbid_keys"));
            }
        }
    }
    if let Some(ni_v) = rel.get("not_in") {
        if matches!(actual, JsonValue::Null) {
            return Err(format!("{pred}: expected non-null value for not_in"));
        }
        if let Some(arr) = ni_v.as_array() {
            if arr.iter().any(|item| values_equal(actual, item)) {
                return Err(format!(
                    "{}: forbidden value {} in not_in",
                    pred,
                    actual.to_json_string()
                ));
            }
        } else if !values_equal(actual, ni_v) {
            return Err(format!("{pred}: pick-forbidden-value mutant on not_in killed"));
        }
    }
    let is_seq_tuning = rel.contains_key("monotonic")
        || rel.contains_key("step_max_delta")
        || rel.contains_key("sum_total");
    if !is_seq_tuning {
        for (bk, is_min) in [("min", true), ("max", false)] {
            if let Some(bv) = rel.get(bk) {
                let af = actual.as_f64().ok_or_else(|| format!("{pred}: expected finite number for {bk}"))?;
                let mf = bv.as_f64().ok_or_else(|| format!("{pred}: invalid {bk} bound"))?;
                if if is_min { af < mf - 1e-9 } else { af > mf + 1e-9 } { return Err(format!("{pred}: {af} violates {bk} {mf}")); }
            }
        }
    }
    crate::formal::check_tuning_and_numeric_rel_mode(doc, actual, rel, proj_then, pred, is_seq_tuning, bare)?;
    let act_len = match actual {
        JsonValue::Str(s) => Some(s.chars().count()),
        JsonValue::Array(a) => Some(a.len()),
        JsonValue::Object(m) => Some(m.len()),
        _ => None,
    };
    if let Some(ml_v) = rel.get("min_len") {
        let ml = ml_v.as_f64().ok_or_else(|| format!("{pred}: invalid min_len"))? as usize;
        let al = act_len.ok_or_else(|| format!("{pred}: expected string or array for min_len"))?;
        if al < ml { return Err(format!("{pred}: length {al} < min_len {ml}")); }
    }
    if let Some(xl_v) = rel.get("max_len") {
        let xl = xl_v.as_f64().ok_or_else(|| format!("{pred}: invalid max_len"))? as usize;
        let al = act_len.ok_or_else(|| format!("{pred}: expected string or array for max_len"))?;
        if al > xl { return Err(format!("{pred}: length {al} > max_len {xl}")); }
    }
    if let Some(ne_v) = rel.get("non_empty") {
        let want = ne_v.as_bool().ok_or_else(|| format!("{pred}: invalid non_empty"))?;
        let al = act_len.ok_or_else(|| format!("{pred}: expected string, array or map for non_empty"))?;
        if (al == 0) == want { return Err(format!("{pred}: non_empty={want} violated")); }
    }
    if let Some(in_v) = rel.get("in") {
        let arr = in_v
            .as_array()
            .ok_or_else(|| format!("{pred}: invalid in array"))?;
        if !arr.iter().any(|item| values_equal(actual, item)) {
            return Err(format!(
                "{}: {} not in allowed set",
                pred,
                actual.to_json_string()
            ));
        }
    }
    if let Some(c_v) = rel.get("contains") {
        match actual {
            JsonValue::Str(s) => {
                let reqs = c_v.as_array().unwrap_or_else(|| std::slice::from_ref(c_v));
                for req in reqs {
                    if !req.as_str().is_some_and(|needle| s.contains(needle)) {
                        return Err(format!("{pred}: string missing required substring"));
                    }
                }
            }
            JsonValue::Array(arr) => {
                let reqs = c_v.as_array().unwrap_or_else(|| std::slice::from_ref(c_v));
                if !reqs
                    .iter()
                    .all(|req| arr.iter().any(|item| values_equal(item, req)))
                {
                    return Err(format!("{pred}: array does not contain expected item"));
                }
            }
            _ => return Err(format!("{pred}: expected string or array for contains")),
        }
    }
    for (k, is_pfx) in [("prefix", true), ("suffix", false)] {
        if let Some(v) = rel.get(k) {
            let s = actual.as_str().ok_or_else(|| format!("{pred}: expected string for {k}"))?;
            let sub = v.as_str().ok_or_else(|| format!("{pred}: invalid {k}"))?;
            if !(if is_pfx { s.starts_with(sub) } else { s.ends_with(sub) }) {
                return Err(format!("{pred}: '{s}' fails {k} '{sub}'"));
            }
        }
    }
    for k in ["le_field", "ge_field", "eq_field"] {
        if let Some(v) = rel.get(k) {
            let rn = v.as_str().ok_or_else(|| format!("{pred}: invalid {k}"))?;
            let peer = resolve_peer_target_mode(doc, proj_then, rn, bare).ok_or_else(|| format!("{pred}: missing {k} target '{rn}'"))?;
            if k == "eq_field" {
                if !values_equal(actual, peer) { return Err(format!("{pred}: does not equal eq_field '{rn}'")); }
            } else {
                let af = actual.as_f64().ok_or_else(|| format!("{pred}: non-numeric value for {k}"))?;
                let pf = peer.as_f64().ok_or_else(|| format!("{pred}: non-numeric peer '{rn}' for {k}"))?;
                if (k == "le_field" && af > pf + 1e-9) || (k == "ge_field" && af < pf - 1e-9) {
                    return Err(format!("{pred}: {af} violates {k} {rn} ({pf})"));
                }
            }
        }
    }

    Ok(())
}

pub fn eval_compiled_plan_case(
    contract_id: &str,
    case_id: &str,
    plan_case: &BTreeMap<String, JsonValue>,
    doc: &JsonValue,
) -> Result<(bool, Vec<String>), String> {
    constraint_units::eval_compiled_plan_case_impl(contract_id, case_id, plan_case, doc, None, None)
}

use super::{check_desugared_rel_mode, desugar_03_rel, escape_pointer, resolve_bare_pointer};
use crate::json::{parse_json, JsonValue as J};
use std::{collections::BTreeMap, env, fs, path::Path};

pub(crate) fn load_contract_plan_case(cid: &str, rdir: &str, view: &BTreeMap<String, J>, case_id: &str) -> Option<BTreeMap<String, J>> {
    let dir: String = if !rdir.trim().is_empty() { rdir.trim().into() } else { env::var("DRIFT_RESOLVED").unwrap_or_default().trim().into() };
    if dir.is_empty() { return None; }
    let doc = parse_json(&fs::read_to_string(Path::new(&dir).join(".plans").join(format!("{cid}.plan.json"))).ok()?).ok()?;
    let pm = doc.as_object()?;
    if pm.get("schema").and_then(J::as_str) != Some("drift.bridge-plan/2") { return None; }
    let (pdig, vdig, vref) = (
        pm.get("digest").and_then(J::as_str).unwrap_or(""),
        view.get("digest").and_then(J::as_str).unwrap_or(""),
        view.get("ref").and_then(J::as_str).unwrap_or(""),
    );
    if pdig.is_empty() || (pdig != vdig && pdig != vref) { return None; }
    pm.get("cases")?.as_object()?.get(case_id)?.as_object().cloned()
}

pub(crate) fn load_contract_plan_stub(cid: &str, rdir: &str, view: &BTreeMap<String, J>, case_id: &str) -> Option<String> {
    let pc = load_contract_plan_case(cid, rdir, view, case_id)?;
    (pc.get("exempt").and_then(J::as_bool) != Some(true)).then(|| pc.get("stub_output").map(J::to_json_string)).flatten()
}

pub(crate) fn eval_compiled_plan_case_impl(
    cid: &str,
    case_id: &str,
    plan_case: &BTreeMap<String, J>,
    doc: &J,
    adapter_caps: Option<&[String]>,
    mut_rel: Option<&BTreeMap<String, J>>,
    mut need: Option<&mut BTreeMap<String, bool>>,
) -> Result<(bool, Vec<String>), String> {
    let Some(clauses) = plan_case.get("clauses").and_then(J::as_array) else { return Ok((false, Vec::new())); };
    let mut read_preds = Vec::new();
    for c_any in clauses {
        let Some(cm) = c_any.as_object() else { continue };
        let pred = cm.get("pred").and_then(J::as_str).unwrap_or("");
        let cl_name = cm.get("clause").and_then(J::as_str).unwrap_or("");
        let dp = format!("/{}", escape_pointer(pred));
        let ptr = cm.get("pointer").and_then(J::as_str).unwrap_or(&dp);
        if let Some(rc) = adapter_caps.and_then(|cs| crate::context::required_ui_capability_for(pred, ptr).filter(|r| !cs.iter().any(|c| c == r))) {
            return Err(format!("{cid}.{case_id}: ui.capability_unverifiable:{rc} for then.{pred}"));
        }
        let lowered = mut_rel.and_then(|mr| mr.get(cl_name)).and_then(J::as_object)
            .or_else(|| cm.get("rel").and_then(J::as_object))
            .ok_or_else(|| format!("{cid}.{case_id}: missing precompiled rel in drift.bridge-plan/2 clause '{pred}'"))?;
        let mut peer_ptrs = BTreeMap::new();
        if let Some(pp) = cm.get("peer_pointers").and_then(J::as_object) {
            for (k, v) in pp {
                if let Some(s) = v.as_str() {
                    peer_ptrs.insert(k.clone(), s.into());
                    if let Some(r) = k.strip_prefix("then.") { peer_ptrs.insert(r.into(), s.into()); }
                }
            }
        }
        let rk = (lowered.contains_key("allowed_keys") || lowered.contains_key("forbid_keys")) && ptr == dp;
        let actual = if rk {
            doc.as_object().and_then(|o| o.get(pred)).unwrap_or(doc)
        } else {
            resolve_bare_pointer(doc, ptr).ok_or_else(|| format!("{cid}.{case_id}: missing pointer '{ptr}' for predicate '{pred}'"))?
        };
        check_desugared_rel_mode(doc, actual, lowered, &peer_ptrs, pred, true)?;
        if let Some(n) = need.as_deref_mut() {
            crate::obs_clause_paths(n, doc, &peer_ptrs, ptr, Some(lowered), rk, true);
        }
        if cl_name.starts_with("then.") && !read_preds.iter().any(|p| p == pred) { read_preds.push(pred.into()); }
    }
    Ok((true, read_preds))
}

pub(crate) fn normalize_constraint_03(raw: &BTreeMap<String, J>, ctx: Option<&BTreeMap<String, J>>, pred: &str) -> Result<BTreeMap<String, J>, String> {
    let out = desugar_03_rel(raw);
    let Some(from) = raw.get("convert_from").and_then(J::as_str) else { return Ok(out); };
    let units = ctx.and_then(|m| m.get("units")).and_then(J::as_object).or_else(|| raw.get("unit_conversion").and_then(J::as_object));
    let target = ctx.and_then(|m| m.get("schema")).and_then(J::as_object)
        .and_then(|m| m.get("then")).and_then(J::as_object)
        .and_then(|m| m.get(pred)).and_then(J::as_object)
        .and_then(|m| m.get("unit")).and_then(J::as_str)
        .or_else(|| raw.get("unit").and_then(J::as_str));
    let ratio = if target == Some(from) {
        Some(1.0)
    } else if let Some(t) = target {
        units.and_then(|m| m.get(&format!("{from}->{t}"))).and_then(J::as_f64)
    } else {
        let pfx = format!("{from}->");
        let ms: Vec<_> = units.into_iter().flat_map(|m| m.iter()).filter(|(k, _)| k.starts_with(&pfx)).collect();
        (ms.len() == 1).then(|| ms[0].1.as_f64()).flatten()
    }
    .filter(|r| r.is_finite() && *r > 0.0)
    .ok_or_else(|| format!("{pred}: missing unit conversion from {from}"))?;
    Ok(scale_constraint_03(out, ratio))
}

fn scale_constraint_03(mut out: BTreeMap<String, J>, ratio: f64) -> BTreeMap<String, J> {
    let sc = |v: &mut J| { if let J::Number(n) = v { *n *= ratio; } };
    for k in ["eq", "approx", "min", "max", "abs_tol", "step_max_delta"] { if let Some(v) = out.get_mut(k) { sc(v); } }
    for k in ["in", "not_in"] { if let Some(J::Array(a)) = out.get_mut(k) { for v in a { sc(v); } } }
    if let Some(st) = out.get_mut("sum_total") {
        if let J::Object(m) = st { for v in m.values_mut() { sc(v); } } else { sc(st); }
    }
    out
}

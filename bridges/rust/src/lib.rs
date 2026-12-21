// Zero-dependency compile-once Rust test bridge for DRIFT.
#![forbid(unsafe_code)]

pub mod checks;
mod context;
pub mod formal;
pub mod json;
mod mutants;
pub mod probes;

use checks::{
    check_relational_leaf, desugar_03_rel, escape_pointer, is_relational_table, normalize_pointer,
    peer_pointer, resolve_bare_pointer, resolve_pointer, unescape_pointer, values_equal,
};
use context::*;
use json::{hash_fixture_bytes, parse_json, sha256_hex, JsonValue as J, JsonValue};
use mutants::*;
use std::{
    any::Any, cell::{Cell, RefCell}, collections::{BTreeMap, BTreeSet}, env,
    fs::{self, OpenOptions}, io::Write, panic::{self, AssertUnwindSafe},
    path::Path, process::{self, Command}, sync::{Mutex, OnceLock},
};

pub const ADAPTER_ID: &str = "drift_rust@0.18.0";
pub const BRIDGE_VERSION: &str = "0.18.0";

const ENV_KEYS: &[&str] = &[
    "adapter",
    "config",
    "deps",
    "drift",
    "policy",
    "runner",
    "toolchain",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MutantMode {
    Auto,
    InProcess,
    Subprocess,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestError {
    Assertion(String),
    Harness(String),
}

impl TestError {
    pub fn assertion(msg: impl Into<String>) -> Self { TestError::Assertion(msg.into()) }
    pub fn harness(msg: impl Into<String>) -> Self { TestError::Harness(msg.into()) }
    pub fn message(&self) -> &str { match self { TestError::Assertion(s) | TestError::Harness(s) => s.as_str() } }
}

impl std::fmt::Display for TestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self { TestError::Assertion(s) => write!(f, "{}", s), TestError::Harness(s) => write!(f, "harness error: {}", s) }
    }
}

impl From<String> for TestError { fn from(s: String) -> Self { TestError::Assertion(s) } }
impl From<&str> for TestError { fn from(s: &str) -> Self { TestError::Assertion(s.to_string()) } }

#[derive(Clone, Debug)]
pub struct RunOptions {
    pub contract: String,
    pub test: String,
    pub cases: Vec<String>,
    pub level: String,
    pub resolved_dir: String,
    pub events_dir: String,
    pub mutation_events_dir: String,
    pub mutant_mode: MutantMode,
    pub cargo_test_filter: String,
    pub strict_when: bool,
    pub allow_unread_when: bool,
}

impl Default for RunOptions {
    fn default() -> Self {
        let e = String::new;
        Self { contract: e(), test: e(), cases: Vec::new(), level: "unit".into(), resolved_dir: e(), events_dir: e(), mutation_events_dir: e(), mutant_mode: MutantMode::Auto, cargo_test_filter: e(), strict_when: false, allow_unread_when: false }
    }
}

pub struct DriftContext {
    pub contract_id: String,
    pub test_id: String,
    pub canonical_test: String,
    pub cases: Vec<String>,
    pub level: String,
    pub view: BTreeMap<String, JsonValue>,
    pub read_keys: BTreeMap<String, BTreeSet<String>>,
    pub inputs: BTreeMap<String, String>,
    pub self_stubbed: bool,
    pub in_mutation: bool,
    pub resolved_dir: String,
    pub(crate) accessed_view: Cell<bool>,
    pub(crate) when_reads: RefCell<BTreeMap<String, BTreeSet<String>>>,
    pub(crate) observations: BTreeMap<String, JsonValue>,
    pub(crate) obs_frames: BTreeMap<String, Vec<String>>,
    pub(crate) mutant_rel: Option<(String, BTreeMap<String, JsonValue>)>,
}

impl DriftContext {
    pub(crate) fn new(o: &RunOptions, canon: String, view: JMap, in_mutation: bool) -> Self {
        let (read_keys, inputs, accessed_view, when_reads, observations, obs_frames) = Default::default();
        Self {
            contract_id: o.contract.clone(), test_id: o.test.clone(), canonical_test: canon,
            cases: o.cases.clone(), level: if o.level.is_empty() { "unit".into() } else { o.level.clone() },
            view, read_keys, inputs, self_stubbed: false, in_mutation,
            resolved_dir: o.resolved_dir.clone(), accessed_view, when_reads, observations, obs_frames, mutant_rel: None,
        }
    }
}

type ObsNeed = BTreeMap<String, bool>;
type JMap = BTreeMap<String, J>;

pub(crate) fn add_obs_path(need: &mut ObsNeed, doc: &J, ptr: &str, bare: bool) {
    let mut p = if bare { ptr.into() } else { normalize_pointer(ptr) };
    if resolve_bare_pointer(doc, &p).is_none() { return; }
    need.insert(p.clone(), true);
    while let Some(i) = p.rfind('/') {
        p.truncate(i);
        if need.contains_key(&p) { break; }
        need.insert(p.clone(), false);
    }
}

fn add_obs_peers(need: &mut ObsNeed, doc: &J, proj: &BTreeMap<String, String>, v: &J, bare: bool) {
    match v {
        J::Str(s) if !s.starts_with("when.") => if let Some(p) = peer_pointer(proj, s) { add_obs_path(need, doc, &p, bare); },
        J::Array(a) => for x in a { add_obs_peers(need, doc, proj, x, bare); },
        J::Object(m) => for k in ["add", "sub"] { if let Some(x) = m.get(k) { add_obs_peers(need, doc, proj, x, bare); } }
        _ => {}
    }
}

pub(crate) fn obs_clause_paths(need: &mut ObsNeed, doc: &J, proj: &BTreeMap<String, String>, ptr: &str, rel: Option<&JMap>, rk: bool, bare: bool) {
    if need.is_empty() || need.get("") == Some(&true) { return; }
    let miss = if bare { resolve_bare_pointer(doc, ptr) } else { resolve_pointer(doc, ptr) }.is_none();
    if rk && miss { need.insert(String::new(), true); } else { add_obs_path(need, doc, ptr, bare); }
    if let Some(rm) = rel {
        for k in ["eq_field", "le_field", "ge_field", "sum_fields", "balance_fields"] {
            if let Some(v) = rm.get(k) { add_obs_peers(need, doc, proj, v, bare); }
        }
    }
}

pub(crate) fn sanitize_obs_value(v: &J, d: usize, need: &ObsNeed, path: &str, full: bool) -> Result<J, &'static str> {
    if d > 16 { return Err("depth >16"); }
    let all = full || need.get(path) == Some(&true);
    match v {
        J::Null | J::Bool(_) => Ok(v.clone()),
        J::Number(n) if n.is_finite() => Ok(J::Number(*n)),
        J::Number(_) => Err("non-finite number"),
        J::Str(s) if s.chars().count() <= 1024 => Ok(J::Str(s.clone())),
        J::Str(_) => Err("string >1024 chars"),
        J::Array(a) => {
            let mut o = Vec::with_capacity(a.len().min(64));
            for (i, x) in a.iter().enumerate() {
                let c = if all { String::new() } else { format!("{path}/{i}") };
                if !all && !need.contains_key(&c) { continue; }
                if i >= 64 { return Err("array >64"); }
                while o.len() < i { o.push(J::Null); }
                o.push(sanitize_obs_value(x, d + 1, need, &c, all)?);
            }
            Ok(J::Array(o))
        }
        J::Object(m) => {
            let mut o = BTreeMap::new();
            for (k, val) in m {
                if d == 0 && (k == "_when_env" || k == "_frame") { continue; }
                let c = if all { String::new() } else { format!("{path}/{}", escape_pointer(k)) };
                if !all && !need.contains_key(&c) { continue; }
                if o.len() == 64 { return Err("object >64"); }
                o.insert(if k.starts_with('$') { format!("${k}") } else { k.clone() }, sanitize_obs_value(val, d + 1, need, &c, all)?);
            }
            Ok(J::Object(o))
        }
    }
}

fn warn_obs_omitted(cid: &str, tag: &str, detail: &str) {
    static WARNED: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());
    if WARNED.lock().is_ok_and(|mut s| s.insert((cid.into(), tag.into()))) {
        let _ = writeln!(std::io::stderr(), "drift: obs {detail} omitted ({cid})");
    }
}

pub(crate) fn herr(m: impl Into<String>) -> TestError { TestError::Harness(m.into()) }
pub(crate) fn aerr(m: impl Into<String>) -> TestError { TestError::Assertion(m.into()) }
pub(crate) fn ctx_err<E: std::fmt::Display>(ctx: &str) -> impl FnOnce(E) -> TestError + '_ {
    move |e| herr(format!("{ctx}: {e}"))
}

pub use probes::{
    canonical_rust_test_id, canonical_test_id, discover_binary_tests, parse_list_terse_output,
};
pub(crate) use probes::load_contract_view;

fn resolve_env_map() -> Result<BTreeMap<String, String>, TestError> {
    let (raw, pk) = (env_trim("DRIFT_ENV"), env_trim("DRIFT_PROOF_KEY"));
    if raw.is_empty() && pk != "1" && pk != "true" { return Ok(BTreeMap::new()); }
    let mut base: BTreeMap<String, String> = [
        ("adapter", ADAPTER_ID), ("config", "default"), ("deps", "none"),
        ("drift", BRIDGE_VERSION), ("policy", "core@1"), ("runner", "cargo-test"), ("toolchain", "rustc"),
    ].into_iter().map(|(k, v)| (k.into(), v.into())).collect();
    if !raw.is_empty() {
        let doc = parse_json(&raw).map_err(|_| herr("DRIFT_ENV must be valid JSON"))?;
        let obj = doc.as_object().ok_or_else(|| herr("DRIFT_ENV must be a JSON object"))?;
        for (k, v) in obj {
            let s = v.as_str().map(str::trim).filter(|s| !s.is_empty() && ENV_KEYS.contains(&k.as_str()))
                .ok_or_else(|| herr(format!("invalid DRIFT_ENV key '{k}'")))?;
            base.insert(k.clone(), s.into());
        }
    }
    Ok(base)
}

impl DriftContext {
    pub fn check_projection(&mut self, case_id: &str, payload_json: &str) -> Result<(), TestError> {
        self.observations.remove(case_id);
        let (when_map, then_map) = {
            let cm = self.case_map(case_id)?;
            let wm = cm.get("when").and_then(J::as_object).cloned().unwrap_or_default();
            let tm = cm.get("then").and_then(J::as_object).cloned()
                .ok_or_else(|| aerr(format!("case '{case_id}' has no then table")))?;
            (wm, tm)
        };
        let mut doc = parse_json(payload_json).map_err(|e| aerr(format!("payload is not valid JSON: {e}")))?;
        if let J::Object(ref mut obj) = doc {
            if !obj.contains_key("when") && !obj.contains_key("before") {
                let mut w_env = BTreeMap::new();
                for (wk, wv) in &when_map {
                    if let Some(wm) = wv.as_object() {
                        if let Some(eq_v) = wm.get("eq") {
                            if !wm.contains_key("peer") && !wm.contains_key("eq_field") { w_env.insert(wk.clone(), eq_v.clone()); }
                        }
                    } else { w_env.insert(wk.clone(), wv.clone()); }
                }
                obj.insert("_when_env".into(), J::Object(w_env));
            }
        }
        let (mut is_ui_obs, mut adapter_caps) = (false, None);
        if let Some(obj) = doc.as_object() {
            is_ui_obs = obj.get("schema").and_then(J::as_str) == Some("drift.ui-observation/1");
            let sf = obj.get("surface_found").or_else(|| obj.get("surfaceFound")).and_then(J::as_bool);
            if sf == Some(false) || (is_ui_obs && sf != Some(true)) {
                return Err(aerr(format!("{}.{case_id}: surface.missing", self.contract_id)));
            }
            let sto = obj.get("collector").and_then(J::as_object).and_then(|c| c.get("settle_timed_out")).and_then(J::as_bool) == Some(true)
                || obj.get("evidence").and_then(J::as_object).and_then(|e| e.get("unverifiable_reasons")).and_then(J::as_array).is_some_and(|a| a.iter().any(|x| x.as_str() == Some("ui.settle_timeout")));
            if sto { return Err(aerr(format!("{}.{case_id}: ui.settle_timeout", self.contract_id))); }
            adapter_caps = obj.get("adapter").and_then(J::as_object).and_then(|a| a.get("capabilities")).and_then(J::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect::<Vec<_>>());
        }
        let proj_then = extract_then_projections(&self.view);
        let mut need = ObsNeed::new();
        let track_obs = !self.in_mutation && !self.self_stubbed && !is_ui_obs && !then_map.is_empty()
            && self.view.get("drift").and_then(J::as_str) == Some("0.3");
        if track_obs { need.insert(String::new(), false); }
        let mut used_plan = false;
        let case_mrel = self.mutant_rel.as_ref().filter(|(mc, _)| mc == case_id).map(|(_, mr)| mr);
        if (!self.in_mutation || self.mutant_rel.as_ref().is_some_and(|(mc, _)| mc != case_id || case_mrel.is_some())) && !is_ui_obs {
            if let Some(pc) = checks::load_contract_plan_case(&self.contract_id, &self.resolved_dir, &self.view, case_id) {
                let (ok, preds) = checks::eval_compiled_plan_case_impl(
                    &self.contract_id, case_id, &pc, &doc, adapter_caps.as_deref(), case_mrel,
                    track_obs.then_some(&mut need),
                ).map_err(aerr)?;
                if ok { for p in preds { self.mark_read(case_id, &p); } used_plan = true; }
            }
        }
        if !used_plan {
            let is_kg = |m: &JMap| m.contains_key("allowed_keys") || m.contains_key("forbid_keys");
            for (pred, expected) in &then_map {
                let lowered;
                let expected = if let Some(raw) = expected.as_object().filter(|_| is_relational_table(expected)) {
                    lowered = J::Object(checks::normalize_constraint_03(raw, Some(&self.view), pred).map_err(aerr)?);
                    &lowered
                } else { expected };
                self.mark_read(case_id, pred);
                let dp = format!("/{}", escape_pointer(pred));
                let ptr = proj_then.get(pred).unwrap_or(&dp);
                if let Some(rc) = adapter_caps.as_ref().and_then(|cs| required_ui_capability_for(pred, ptr).filter(|r| !cs.iter().any(|c| c == r))) {
                    return Err(aerr(format!("{}.{case_id}: ui.capability_unverifiable:{rc} for then.{pred}", self.contract_id)));
                }
                let rel = expected.as_object().filter(|_| is_relational_table(expected));
                let rk = rel.is_some_and(is_kg) && !proj_then.contains_key(pred);
                let actual = if rk {
                    doc.as_object().and_then(|o| o.get(pred)).unwrap_or(&doc)
                } else {
                    resolve_pointer(&doc, ptr).ok_or_else(|| aerr(format!("missing pointer '{ptr}' for predicate '{pred}'")))?
                };
                if !rk && is_ui_obs && !matches!(expected, J::Null) && matches!(actual, J::Null) {
                    return Err(aerr(format!("{}.{case_id}: unverifiable then.{pred}: unmeasured value at \"{ptr}\"", self.contract_id)));
                }
                if let Some(rm) = rel {
                    check_relational_leaf(&doc, actual, rm, &proj_then, pred).map_err(aerr)?;
                } else if !values_equal(actual, expected) {
                    return Err(aerr(format!("mismatch on '{pred}' ({ptr}): got {}, expected {}", actual.to_json_string(), expected.to_json_string())));
                }
                obs_clause_paths(&mut need, &doc, &proj_then, ptr, rel, rk, false);
            }
            if track_obs {
                if let Some(invs) = self.view.get("invariants").and_then(J::as_object) {
                    for (pred, raw) in invs {
                        let rel = raw.as_object().map(desugar_03_rel);
                        let dp = format!("/{}", escape_pointer(pred));
                        let ptr = proj_then.get(pred).unwrap_or(&dp);
                        let rk = rel.as_ref().is_some_and(is_kg) && !proj_then.contains_key(pred);
                        obs_clause_paths(&mut need, &doc, &proj_then, ptr, rel.as_ref(), rk, false);
                    }
                }
            }
        }
        if let Some(fr_obj) = doc.as_object().and_then(|m| m.get("_frame")) {
            if let Some(fmap) = fr_obj.as_object() {
                let strict = !fmap.values().any(probes::is_unobserved_frame_entry);
                self.check_frame_with_mode(case_id, &fr_obj.to_json_string(), strict)?;
            }
        }
        if track_obs && need.values().any(|&v| v) {
            match sanitize_obs_value(&doc, 0, &need, "", false) {
                Ok(clean) => {
                    let n = clean.to_json_string().len();
                    if n <= 4096 {
                        self.observations.insert(case_id.into(), clean);
                        return Ok(());
                    }
                    warn_obs_omitted(case_id, "size", &format!(">4096B ({n}B)"));
                }
                Err(r) => warn_obs_omitted(case_id, r, r),
            }
            if matches!(env_trim("DRIFT_STRICT_OBS").as_str(), "1" | "true") {
                return Err(aerr(format!("bridge.observation_too_large:{}.{case_id}", self.contract_id)));
            }
        }
        Ok(())
    }
}

pub fn run_drift_case<F: Fn(&mut DriftContext) -> Result<(), TestError>>(opts: RunOptions, cb: F) -> Result<String, TestError> {
    run_drift_case_with_fixture(opts, || Ok(()), |ctx, ()| cb(ctx))
}

pub fn run_drift_case_with_fixture<T, S: Fn() -> Result<T, TestError>, F: Fn(&mut DriftContext, T) -> Result<(), TestError>>(
    opts: RunOptions, setup: S, cb: F,
) -> Result<String, TestError> {
    if opts.contract.trim().is_empty() || opts.cases.is_empty() {
        return Err(herr("contract and cases are required"));
    }
    let (cls, mth, canon_test) = canonical_test_id(&opts.test)?;
    let base_view = load_contract_view(&opts.contract, &opts.resolved_dir)?;

    // Isolated subprocess single-mutant execution (DRIFT_SINGLE_MUTANT):
    let single_mid = env_trim("DRIFT_SINGLE_MUTANT");
    if !single_mid.is_empty() {
        let abort = |msg: &str| -> ! {
            write_single_mutant_outcome(&single_mid, "harness_error", msg);
            eprintln!("harness error: {msg}");
            process::exit(99);
        };
        let found = find_single_mutant_in_manifest(&opts.contract, &single_mid).unwrap_or_else(|e| abort(e.message()));
        let Some((mcase, mpath, mafter, mrel)) = found else { return Ok("skipped".into()); };
        if !opts.cases.iter().any(|c| c == &mcase) { return Ok("skipped".into()); }
        let mut_view = apply_mutant_to_view(&base_view, &mcase, &mpath, &mafter).unwrap_or_else(|e| abort(e.message()));
        let mut mut_ctx = DriftContext::new(&opts, canon_test, mut_view, true);
        if !mpath.starts_with(&format!("/cases/{}/when/", escape_pointer(&mcase))) {
            mut_ctx.mutant_rel = mrel.map(|r| (mcase, r));
        }
        return match execute_callback_with_fixture(&mut mut_ctx, &setup, &cb) {
            Ok(()) => { write_single_mutant_outcome(&single_mid, "survived", ""); Ok("survived".into()) }
            Err(TestError::Assertion(msg)) => { write_single_mutant_outcome(&single_mid, "killed", &msg); Err(aerr(msg)) }
            Err(TestError::Harness(msg)) => abort(&msg),
        };
    }

    let digest = base_view.get("digest").and_then(J::as_str).unwrap_or_default().to_string();
    let ev_raw = if !opts.events_dir.trim().is_empty() { opts.events_dir.trim().into() } else { env_trim("DRIFT_EVENTS") };
    let ev_dir = if !ev_raw.is_empty() {
        ev_raw
    } else {
        let er = env_trim("DRIFT_EVENTS_ROOT");
        let cwd = env::current_dir().ok();
        let base = if !er.is_empty() {
            Some(std::path::PathBuf::from(er))
        } else if opts.resolved_dir.trim().is_empty() && env_trim("DRIFT_RESOLVED").is_empty() {
            cwd.as_deref().map(probes::resolve_state_root).transpose()?.flatten()
                .map(|sd| { let d1 = sd.join(".drift/events"); if d1.is_dir() { d1 } else { sd.join(".drift-work/events") } })
        } else { None };
        base.map(|b| {
            let sr = env_trim("DRIFT_SOURCE_ROOT");
            let wt = if !sr.is_empty() { std::path::PathBuf::from(sr) } else { cwd.unwrap_or_else(|| std::path::PathBuf::from(".")) };
            probes::v2_session_events_dir(&b, &wt)
        }).unwrap_or_default()
    };

    if opts.strict_when && opts.allow_unread_when {
        return Err(herr("strict_when and allow_unread_when cannot both be true"));
    }
    let mut ctx = DriftContext::new(&opts, canon_test.clone(), base_view.clone(), false);

    let mut res = execute_callback_with_fixture(&mut ctx, &setup, &cb);
    let enforce_when = !opts.allow_unread_when && (opts.strict_when || matches!(env::var("DRIFT_STRICT_WHEN").as_deref(), Ok("1" | "true")));
    if res.is_ok() && enforce_when {
        for cid in &ctx.cases {
            if let Ok(u) = ctx.unread_when(cid) {
                if !u.is_empty() {
                    let ks = u.iter().map(|k| format!("when.{k}")).collect::<Vec<_>>().join(", ");
                    res = Err(aerr(format!("{}.{cid}: unread {ks}", opts.contract)));
                    break;
                }
            }
        }
    }
    if let Err(TestError::Harness(msg)) = &res { return Err(herr(msg.clone())); }
    let outcome = if res.is_ok() { "passed" } else { "failed" };
    if res.is_ok() { run_mutants(&opts, &base_view, &cls, &canon_test, &mth, &setup, &cb)?; }

    if !ev_dir.is_empty() {
        let jstr = |s: &str| J::Str(s.into());
        let jarr = |xs: &[String]| J::Array(xs.iter().map(|s| jstr(s)).collect());
        let mut ev = BTreeMap::from([
            ("cases".into(), jarr(&opts.cases)), ("contract".into(), jstr(&opts.contract)),
            ("level".into(), jstr(&ctx.level)), ("outcome".into(), jstr(outcome)),
            ("test".into(), jstr(&opts.test)),
        ]);
        if !digest.is_empty() { ev.insert("digest".into(), J::Str(digest)); }
        let read_list = if outcome == "passed" { ctx.fully_read_cases() } else { Vec::new() };
        if !read_list.is_empty() { ev.insert("read".into(), jarr(&read_list)); }
        if base_view.get("drift").and_then(J::as_str) == Some("0.3") {
            const S03: &[&str] = &["rel-keys-guard/1", "rel-linear-balance/1", "rel-peer-sum/1", "rel-series/1", "rel-tol/1", "unit-conversion/1"];
            if let Some(ra) = base_view.get("required_capabilities").and_then(J::as_array) {
                for s in ra.iter().filter_map(J::as_str) {
                    if !S03.contains(&s) { return Err(herr(format!("bridge.capability_unsupported:{s}"))); }
                }
            }
            ev.insert("schema".into(), jstr("0.3"));
            ev.insert("capabilities".into(), J::Array(S03.iter().map(|s| jstr(s)).collect()));
            if outcome == "passed" && !ctx.self_stubbed && !read_list.is_empty() {
                let mut obs_out = BTreeMap::new();
                for cid in &read_list {
                    let Some(pay) = ctx.observations.get(cid) else { continue };
                    let fw = ctx.obs_frames.get(cid);
                    if !forbidden_writes_of(&base_view, cid).is_empty() && fw.is_none() { continue; }
                    let mut eo = BTreeMap::from([("schema".into(), jstr("drift.observation/1")), ("outcome".into(), jstr("returned")), ("payload".into(), pay.clone())]);
                    if let Some(ws) = fw { eo.insert("frame".into(), J::Object(BTreeMap::from([("writes".into(), jarr(ws))]))); }
                    obs_out.insert(cid.clone(), J::Object(eo));
                }
                if !obs_out.is_empty() { ev.insert("observations".into(), J::Object(obs_out)); }
            }
        }
        update_shard_and_meta(&ev_dir, &J::Object(ev).to_json_string(), &cls, &canon_test, &ctx.inputs, ctx.self_stubbed)?;
    }
    res?;
    Ok(outcome.into())
}

pub const BRIDGE_RUNTIME_BASELINE: &str = "rust-2024";

pub const BRIDGE_CAPABILITIES: &[&str] = &[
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
    "stubs",
];

pub fn require_capabilities(required: &[&str]) -> Result<(), TestError> {
    for cap in required {
        let k = cap.trim();
        if k.is_empty() || !BRIDGE_CAPABILITIES.contains(&k) {
            return Err(herr(format!("bridge.capability_unsupported:{k}")));
        }
    }
    Ok(())
}


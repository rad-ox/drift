// Reusable observable behavioral probes for the DRIFT Rust bridge.

use crate::checks::values_equal;
use crate::context::{
    allowed_write_sets_of, env_trim, forbidden_writes_of, is_write_resource_allowed,
    record_discovered_inventory, verify_single_frame_obs,
};
use crate::json::{parse_json, JsonValue};
use crate::{DriftContext, TestError};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

const DEFAULT_VOLATILE_KEYS: &[&str] = &["request_id", "timestamp", "trace_id", "audit_id"];
const DEFAULT_ALLOWED_SECOND_WRITES: &[&str] = &["AUDIT_LOG", "audit_log", "METRICS", "metrics"];

pub(crate) fn is_unobserved_frame_entry(obs: &JsonValue) -> bool {
    obs.as_object().and_then(|m| m.get("observed")).and_then(|v| v.as_bool()) == Some(false)
}

fn has_frame_metrics_entry(obs: &JsonValue) -> bool {
    obs.as_object().is_some_and(|m| m.contains_key("writes") || m.contains_key("operations") || m.contains_key("events") || (m.contains_key("before") && m.contains_key("after")))
}

fn is_frame_metadata_envelope(val: &JsonValue) -> bool {
    val.as_object().is_some_and(|frame| frame.values().all(|entry| {
        as_non_neg_int(entry).is_some() || entry.as_object().is_some_and(|fields| {
            fields.keys().all(|k| matches!(k.as_str(), "writes" | "operations" | "events" | "before" | "after" | "observed"))
        })
    }))
}

pub fn has_key_recursive(val: &JsonValue, fk: &str, is_root: bool) -> bool {
    scan_key(val, fk, is_root, 0).unwrap_or(true)
}

pub(crate) fn scan_key(val: &JsonValue, fk: &str, is_root: bool, depth: usize) -> Result<bool, String> {
    if depth > 64 {
        return Err("observation.incomplete: max_depth_exceeded (> 64)".into());
    }
    match val {
        JsonValue::Array(arr) => {
            for item in arr {
                if scan_key(item, fk, false, depth + 1)? { return Ok(true); }
            }
        }
        JsonValue::Object(map) => {
            if ["_truncated", "__truncated__"].iter().any(|k| map.get(*k).and_then(JsonValue::as_bool) == Some(true)) {
                return Err("observation.incomplete: truncated_capture".into());
            }
            if map.contains_key(fk) { return Ok(true); }
            for (k, v) in map {
                if is_root && k == "_frame" && is_frame_metadata_envelope(v) { continue; }
                if scan_key(v, fk, false, depth + 1)? { return Ok(true); }
            }
        }
        _ => {}
    }
    Ok(false)
}

fn as_non_neg_int(v: &JsonValue) -> Option<i64> {
    v.as_f64().filter(|n| n.is_finite() && *n >= 0.0 && n.fract() == 0.0).map(|n| n as i64)
}

pub fn check_bola_variant_pair(pfx: &str, v_doc: &JsonValue) -> Result<bool, TestError> {
    let Some(vm) = v_doc.as_object() else { return Ok(false) };
    let b = vm.get("bola").and_then(|v| v.as_object()).unwrap_or(vm);
    if !b.contains_key("actor_owner") && !b.contains_key("resource_owner") { return Ok(false); }
    let a = b.get("actor_owner").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    let o = b.get("resource_owner").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    if a.is_empty() || o.is_empty() || a == o { return Err(TestError::assertion(format!("{pfx}: bola.invalid_fixture"))); }
    Ok(true)
}

fn contains_str_leaf(val: &JsonValue, needle: &str) -> bool {
    match val {
        JsonValue::Str(s) => s.contains(needle),
        JsonValue::Array(arr) => arr.iter().any(|x| contains_str_leaf(x, needle)),
        JsonValue::Object(map) => map.values().any(|v| contains_str_leaf(v, needle)),
        _ => false,
    }
}

fn frame_entry_wrote(obs: &JsonValue) -> bool {
    if as_non_neg_int(obs).is_some_and(|n| n > 0) {
        return true;
    }
    let Some(om) = obs.as_object() else { return false };
    for wk in ["writes", "operations", "events"] {
        if let Some(wv) = om.get(wk) {
            if as_non_neg_int(wv).is_some_and(|n| n > 0) || wv.as_array().is_some_and(|a| !a.is_empty()) {
                return true;
            }
        }
    }
    om.get("before").zip(om.get("after")).is_some_and(|(b, a)| !values_equal(b, a))
}

impl DriftContext {
    pub fn check_frame(&mut self, case_id: &str, frame_json: &str) -> Result<(), TestError> {
        self.check_frame_with_mode(case_id, frame_json, true)
    }

    pub fn check_frame_with_mode(&mut self, cid: &str, fjson: &str, strict: bool) -> Result<(), TestError> {
        let _ = self.case_map(cid)?;
        let forb = forbidden_writes_of(&self.view, cid);
        let doc = parse_json(fjson).map_err(|e| TestError::assertion(format!("bad frame_json: {e}")))?;
        let fm = doc.as_object().ok_or_else(|| TestError::assertion("frame_json must be object"))?;
        let (mut chk, mut a_obs, mut ow) = (BTreeSet::new(), true, Vec::new());
        let pfx = format!("{}.{cid}", self.contract_id);
        for res in &forb {
            let base = res.split('#').next().unwrap_or(res);
            chk.insert(res.as_str()); chk.insert(base);
            let Some(o) = fm.get(res).or_else(|| fm.get(base)) else {
                a_obs = false;
                if strict { return Err(TestError::assertion(format!("{pfx}: missing frame for '{res}'"))); }
                continue;
            };
            let hm = has_frame_metrics_entry(o);
            if hm { verify_single_frame_obs(&self.contract_id, cid, res, o, false)?; }
            if is_unobserved_frame_entry(o) {
                a_obs = false;
                if strict { return Err(TestError::assertion(format!("{pfx}: frame.observer_missing '{res}'"))); }
                continue;
            }
            if !hm { verify_single_frame_obs(&self.contract_id, cid, res, o, false)?; }
            self.mark_read(cid, &format!("@frame:{res}"));
        }
        let ex: Vec<(String, JsonValue)> = {
            let (al, ab, _) = allowed_write_sets_of(&self.view, cid);
            fm.iter().filter(|(k, o)| {
                if is_unobserved_frame_entry(o) { a_obs = false; }
                if frame_entry_wrote(o) { ow.push((*k).clone()); }
                !chk.contains(k.as_str()) && !is_write_resource_allowed(k, &al, &ab)
            }).map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        for (k, o) in &ex {
            let hm = has_frame_metrics_entry(o);
            if hm { verify_single_frame_obs(&self.contract_id, cid, k, o, true)?; }
            if is_unobserved_frame_entry(o) {
                a_obs = false;
                if strict { return Err(TestError::assertion(format!("{pfx}: frame.observer_missing '{k}'"))); }
                continue;
            }
            if !hm { verify_single_frame_obs(&self.contract_id, cid, k, o, true)?; }
        }
        if !self.in_mutation && a_obs && (!forb.is_empty() || !ow.is_empty()) { self.obs_frames.insert(cid.into(), ow); }
        else { self.obs_frames.remove(cid); }
        Ok(())
    }

    fn unverified_or_err(&mut self, case_id: &str, strict: bool, reason: &str, detail: &str) -> Result<bool, TestError> {
        self.read_keys.remove(case_id);
        if strict { Err(TestError::assertion(format!("{}.{}: {}: {}", self.contract_id, case_id, reason, detail))) } else { Ok(false) }
    }

    fn parse_probe_obs(&mut self, case_id: &str, obs_json: &str, code: &str, msg: &str) -> Result<Option<(BTreeMap<String, JsonValue>, bool)>, TestError> {
        let _ = self.case_map(case_id)?;
        let doc = parse_json(obs_json).map_err(|e| TestError::assertion(format!("bad obs_json: {e}")))?;
        let Some(m) = doc.as_object() else { self.unverified_or_err(case_id, true, code, "object")?; return Ok(None); };
        let strict = m.get("strict").and_then(|v| v.as_bool()) != Some(false);
        if m.get("observed").and_then(|v| v.as_bool()) == Some(false) { self.unverified_or_err(case_id, strict, code, msg)?; return Ok(None); }
        Ok(Some((m.clone(), strict)))
    }

    pub fn check_idempotency(&mut self, case_id: &str, obs_json: &str) -> Result<bool, TestError> {
        let Some((m, strict)) = self.parse_probe_obs(case_id, obs_json, "idempotency.unobserved", "unobserved")? else { return Ok(false) };
        let (s1, s2) = (m.get("stateAfterFirst").or_else(|| m.get("state_after_first")), m.get("stateAfterSecond").or_else(|| m.get("state_after_second")));
        let has_s = s1.is_some_and(|v| !matches!(v, JsonValue::Null)) && s2.is_some_and(|v| !matches!(v, JsonValue::Null));
        let sw = m.get("secondWrites").or_else(|| m.get("second_writes")).and_then(|v| v.as_object());
        if !has_s && sw.is_none() { return self.unverified_or_err(case_id, strict, "idempotency.unobserved", "unobserved"); }
        if let Some(fv) = m.get("first").filter(|v| !matches!(v, JsonValue::Null)) { self.check_projection(case_id, &fv.to_json_string())?; }
        let pfx = format!("{}.{}", self.contract_id, case_id);
        if let (Some(v1), Some(v2)) = (s1, s2) { if has_s && !values_equal(v1, v2) { return Err(TestError::assertion(format!("{pfx}: idempotency.domain_state_mutated"))); } }
        if let Some(swm) = sw {
            let a2: BTreeSet<&str> = m.get("allowedSecondWrites").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_else(|| DEFAULT_ALLOWED_SECOND_WRITES.iter().copied().collect());
            for (res, wv) in swm {
                if a2.contains(res.as_str()) || a2.contains(res.split('#').next().unwrap_or(res.as_str())) { continue; }
                let cnt = wv.as_array().map(|a| a.len() as i64).or_else(|| as_non_neg_int(wv)).unwrap_or(-1);
                if cnt != 0 { return Err(TestError::assertion(format!("{pfx}: idempotency.duplicate_write '{res}'"))); }
            }
        }
        if let (Some(fm), Some(sm)) = (m.get("first").and_then(|v| v.as_object()), m.get("second").and_then(|v| v.as_object())) {
            for (k, v1) in fm {
                if !DEFAULT_VOLATILE_KEYS.contains(&k.as_str()) && k != "_frame" && sm.get(k).is_some_and(|v2| !values_equal(v1, v2)) {
                    return Err(TestError::assertion(format!("{pfx}: idempotency.response_diverged '{k}'")));
                }
            }
        }
        Ok(true)
    }

    pub fn check_seam_probe(&mut self, case_id: &str, obs_json: &str) -> Result<bool, TestError> {
        let Some((m, strict)) = self.parse_probe_obs(case_id, obs_json, "seam.unobserved", "unobserved")? else { return Ok(false) };
        let has_r = m.contains_key("retryable") || m.contains_key("maxAttempts") || m.contains_key("max_attempts");
        let has_t = m.get("timedOut").or_else(|| m.get("timed_out")).and_then(|v| v.as_bool()) == Some(true);
        let has_q = m.contains_key("maxQueries") || m.contains_key("max_queries");
        if !has_r && !has_t && !has_q { return self.unverified_or_err(case_id, strict, "seam.unobserved", "unobserved"); }
        let pfx = format!("{}.{}", self.contract_id, case_id);
        if has_r {
            let att = m.get("attempts").and_then(as_non_neg_int).unwrap_or(-1);
            if att <= 0 { return self.unverified_or_err(case_id, strict, "seam.unobserved", "unobserved"); }
            if m.get("retryable").and_then(|v| v.as_bool()) == Some(false) && att > 1 { return Err(TestError::assertion(format!("{pfx}: seam.non_retryable_retried"))); }
            if m.get("retryable").and_then(|v| v.as_bool()) == Some(true) && att < 2 { return Err(TestError::assertion(format!("{pfx}: seam.retry_missing"))); }
            if let Some(ma_v) = m.get("maxAttempts").or_else(|| m.get("max_attempts")) {
                let ma = as_non_neg_int(ma_v).unwrap_or(-1);
                if ma < 0 || att > ma { return Err(TestError::assertion(format!("{pfx}: seam.max_attempts_exceeded"))); }
            }
        }
        if has_t {
            let lw = m.get("lateWrites").or_else(|| m.get("late_writes")).and_then(as_non_neg_int).unwrap_or(-1);
            if lw < 0 { return self.unverified_or_err(case_id, strict, "seam.unobserved", "unobserved"); }
            if lw > 0 { return Err(TestError::assertion(format!("{pfx}: seam.timeout_late_write"))); }
        }
        if has_q {
            let q = m.get("queries").and_then(as_non_neg_int).unwrap_or(-1);
            let mq = m.get("maxQueries").or_else(|| m.get("max_queries")).and_then(as_non_neg_int).unwrap_or(-1);
            if q < 0 || mq < 0 { return self.unverified_or_err(case_id, strict, "queries.unobserved", "unobserved"); }
            if q > mq { return Err(TestError::assertion(format!("{pfx}: seam.query_budget_exceeded"))); }
        }
        Ok(true)
    }

    pub fn check_rollback(&mut self, case_id: &str, obs_json: &str) -> Result<bool, TestError> {
        let Some((m, strict)) = self.parse_probe_obs(case_id, obs_json, "rollback.unobserved", "unobserved")? else { return Ok(false) };
        let (Some(bef), Some(aft)) = (m.get("before"), m.get("after")) else { return self.unverified_or_err(case_id, strict, "rollback.unobserved", "unobserved"); };
        if matches!(bef, JsonValue::Null) || matches!(aft, JsonValue::Null) { return self.unverified_or_err(case_id, strict, "rollback.unobserved", "unobserved"); }
        let comp = m.get("compensated").and_then(|v| v.as_bool()) == Some(true);
        let res = m.get("resource").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("primary");
        if !values_equal(bef, aft) && !comp { return Err(TestError::assertion(format!("{}.{}: rollback.dirty_partial_write '{}'", self.contract_id, case_id, res))); }
        Ok(true)
    }

    pub fn check_log_sink(&mut self, case_id: &str, obs_json: &str) -> Result<bool, TestError> {
        let Some((m, strict)) = self.parse_probe_obs(case_id, obs_json, "log_sink.unobserved", "unobserved")? else { return Ok(false) };
        let sec: Vec<&str> = m.get("secretValues").or_else(|| m.get("secret_values")).and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().filter(|s| !s.trim().is_empty())).collect()).unwrap_or_default();
        let logs = m.get("logLines").or_else(|| m.get("log_lines"));
        let hl = logs.is_some_and(|v| v.as_str().is_some() || v.as_array().is_some());
        let p = m.get("payload");
        let hp = p.is_some_and(|v| !matches!(v, JsonValue::Null));
        if sec.is_empty() || (!hl && !hp) { return self.unverified_or_err(case_id, strict, "log_sink.unobserved", "unobserved"); }
        for s in sec {
            if logs.is_some_and(|l| contains_str_leaf(l, s)) || p.is_some_and(|x| contains_str_leaf(x, s)) {
                return Err(TestError::assertion(format!("{}.{}: log_sink.secret_leaked", self.contract_id, case_id)));
            }
        }
        Ok(true)
    }
}

pub fn canonical_rust_test_id(c: &str, m: &str, f: &str) -> String {
    let (cc, cm, cf) = (c.trim().replace('-', "_"), m.trim().trim_matches(':'), f.trim());
    if cm.is_empty() || cm == cc { format!("{cc}#{cf}") }
    else if cm.starts_with(&format!("{cc}::")) { format!("{cm}#{cf}") }
    else { format!("{cc}::{cm}#{cf}") }
}

pub fn canonical_test_id(test: &str) -> Result<(String, String, String), TestError> {
    let t = test.trim();
    let Some(h) = t.find('#') else { return Err(TestError::harness(format!("bad test id '{}'", test))); };
    if h == 0 || h + 1 >= t.len() { return Err(TestError::harness(format!("bad test id '{}'", test))); }
    let cls = &t[..h];
    let mut mth = &t[h + 1..];
    for ch in ['(', '['] {
        if let Some(idx) = mth.find(ch) { mth = &mth[..idx]; }
    }
    let mth = mth.trim();
    if cls.is_empty() || mth.is_empty() || cls.contains('#') || mth.contains('#') {
        return Err(TestError::harness(format!("invalid test id '{test}'")));
    }
    Ok((cls.to_string(), mth.to_string(), format!("{cls}#{mth}")))
}

pub fn parse_list_terse_output(crate_name: &str, out: &str) -> (Vec<String>, Vec<String>) {
    let cc = crate_name.trim().replace('-', "_");
    let (mut cs, mut ts) = (BTreeSet::new(), BTreeSet::new());
    for ln in out.lines() {
        let Some(tp) = ln.trim().strip_suffix(": test").map(str::trim).filter(|s| !s.is_empty()) else { continue };
        let (mp, fp) = match tp.rfind("::") { Some(i) if i > 0 && i + 2 < tp.len() => (&tp[..i], &tp[i + 2..]), _ => ("", tp) };
        let c = if mp.is_empty() { cc.clone() } else if cc.is_empty() { mp.into() } else { format!("{cc}::{mp}") };
        ts.insert(format!("{c}#{fp}")); cs.insert(c);
    }
    (cs.into_iter().collect(), ts.into_iter().collect())
}

fn run_list_terse(exe: &Path, extra: Option<&str>) -> Result<String, TestError> {
    let mut cmd = Command::new(exe);
    if let Some(a) = extra { cmd.arg(a); }
    let out = cmd.args(["--list", "--format=terse"]).env("DRIFT_IN_LIST_DISCOVERY", "1").output().map_err(crate::ctx_err("failed --list discovery"))?;
    if !out.status.success() { return Err(crate::herr(format!("--list discovery exited {}", out.status))); }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn discover_binary_tests(cn: &str, ev: &str) -> Result<(Vec<String>, Vec<String>), TestError> {
    if env::var("DRIFT_IN_LIST_DISCOVERY").as_deref() == Ok("1") { return Ok((Vec::new(), Vec::new())); }
    let (exe, args) = (env::current_exe().map_err(crate::ctx_err("current_exe"))?, env::args().collect::<Vec<_>>());
    let (ii, oi) = (args.iter().any(|a| a == "--include-ignored"), args.iter().any(|a| a == "--ignored"));
    let all_o = run_list_terse(&exe, None)?;
    let (cs, all_t) = parse_list_terse_output(cn, &all_o);
    let ts = if ii { all_t } else {
        let io = run_list_terse(&exe, Some("--ignored"))?;
        if oi { parse_list_terse_output(cn, &io).1 } else {
            let ig: BTreeSet<&str> = io.lines().map(str::trim).filter(|l| l.ends_with(": test")).collect();
            let act: String = all_o.lines().filter(|l| !ig.contains(l.trim())).collect::<Vec<_>>().join("\n");
            parse_list_terse_output(cn, &act).1
        }
    };
    let ed = if !ev.trim().is_empty() { ev.trim().into() } else { env_trim("DRIFT_EVENTS") };
    if !ed.is_empty() && (!cs.is_empty() || !ts.is_empty()) { record_discovered_inventory(&ed, &cs, &ts)?; }
    Ok((cs, ts))
}

fn find_drift_cli() -> String {
    let c = env_trim("DRIFT_CLI");
    if !c.is_empty() { return c; }
    if let Ok(mut d) = env::current_dir() {
        loop {
            let f = d.join(".build").join("drift");
            if f.is_file() { return f.to_string_lossy().into_owned(); }
            if !d.pop() { break; }
        }
    }
    "drift".into()
}

pub fn v2_session_events_dir(base: &Path, wt_root: &Path) -> String {
    let nm = |p: &Path| { let s = fs::canonicalize(p).unwrap_or_else(|_| p.into()).to_string_lossy().replace('\\', "/"); if s == "/" { s } else { s.trim_end_matches('/').into() } };
    let (ca, mut cur, mut gd) = (nm(wt_root), fs::canonicalize(wt_root).unwrap_or_else(|_| wt_root.into()), String::new());
    loop {
        let d = cur.join(".git");
        if d.is_dir() { gd = nm(&d); break; }
        if d.is_file() {
            let t = fs::read_to_string(&d).ok().and_then(|s| s.lines().find_map(|l| l.trim().strip_prefix("gitdir:").map(|r| cur.join(r.trim()))));
            gd = nm(t.as_deref().unwrap_or(&d)); break;
        }
        if !cur.pop() { break; }
    }
    let wt = format!("wt-{}", &crate::json::sha256_hex(format!("drift.worktree/2\0{ca}\0{gd}").as_bytes())[..16]);
    let tk = |r: &str, fb: &str| { let s: String = r.trim().chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' }).collect(); let t = s.trim_matches(['.', '_']); if t.is_empty() { fb.into() } else { t.into() } };
    let (re, we) = (env_trim("DRIFT_RUN_ID"), env_trim("DRIFT_WORKER_ID"));
    let (run, wk) = (if re.is_empty() { "local".into() } else { tk(&re, "local") }, if !we.is_empty() { tk(&we, "w0") } else if !re.is_empty() { format!("w-{}", std::process::id()) } else { "w0".into() });
    base.join("v2").join(wt).join(run).join(wk).to_string_lossy().into_owned()
}

fn fallback_view_cache() -> &'static Mutex<BTreeMap<String, BTreeMap<String, JsonValue>>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, BTreeMap<String, JsonValue>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn resolve_state_root(cwd: &Path) -> Result<Option<PathBuf>, TestError> {
    let raw = env_trim("DRIFT_STATE_DIR");
    if raw.is_empty() { return Ok(None); }
    let p = PathBuf::from(&raw);
    let sd = fs::canonicalize(&p).unwrap_or_else(|_| if p.is_absolute() { p } else { cwd.join(p) });
    let rc = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let mf = sd.join("shadow.toml");
    if let Ok(md) = fs::symlink_metadata(&mf) {
        if md.file_type().is_symlink() || !md.is_file() { return Err(crate::herr("bad shadow.toml")); }
        let txt = fs::read_to_string(&mf).map_err(crate::ctx_err("shadow.toml"))?;
        let mut sr = crate::context::env_trim("DRIFT_SOURCE_ROOT");
        if sr.is_empty() {
            for ln in txt.lines() {
                let s = ln.trim();
                if s.starts_with("source_root") {
                    if let (Some(a), Some(b)) = (s.find('"'), s.rfind('"')) { if b > a { sr = s[a + 1..b].into(); } }
                }
            }
        }
        let rs = fs::canonicalize(sd.join(&sr)).unwrap_or_else(|_| sd.join(&sr));
        if !txt.contains("\"drift.shadow-area/1\"") || sr.is_empty() || sd.starts_with(&rs) || !rc.starts_with(&rs) {
            return Err(crate::herr("state_dir mismatch"));
        }
    }
    Ok(Some(sd))
}

pub(crate) fn load_contract_view(cid: &str, rdir_in: &str) -> Result<BTreeMap<String, JsonValue>, TestError> {
    let cwd = env::current_dir().map_err(crate::ctx_err("current_dir"))?;
    let sr = resolve_state_root(&cwd)?;
    let rd = if !rdir_in.trim().is_empty() { rdir_in.trim().into() } else { env_trim("DRIFT_RESOLVED") };
    if !rd.is_empty() {
        let p = Path::new(&rd).join(format!("{cid}.json"));
        let t = fs::read_to_string(&p).map_err(crate::ctx_err("cannot read resolved view"))?;
        return match parse_json(&t).map_err(crate::ctx_err("invalid resolved JSON"))? {
            JsonValue::Object(m) => Ok(m),
            _ => Err(crate::herr(format!("resolved view '{}' is not a JSON object", p.display()))),
        };
    }
    if sr.is_none() { if let Ok(g) = fallback_view_cache().lock() { if let Some(c) = g.get(cid) { return Ok(c.clone()); } } }
    let (mut dir, mut tp) = (sr.clone().unwrap_or(cwd), None);
    loop {
        let c = dir.join(".drift").join("contracts").join(format!("{cid}.toml"));
        if c.is_file() { tp = Some(c); break; }
        if sr.is_some() || !dir.pop() { break; }
    }
    let tp = tp.ok_or_else(|| crate::herr(format!("cannot locate contract '{cid}.toml' and DRIFT_RESOLVED is not set (use #[ignore] + --include-ignored)")))?;
    let mut cmd = Command::new(find_drift_cli());
    cmd.arg("show").arg(&tp);
    if let Some(ref sd) = sr { cmd.arg("--state-dir").arg(sd); }
    let out = cmd.args(["--as", "json"]).output().map_err(crate::ctx_err("failed to invoke drift"))?;
    if !out.status.success() { return Err(crate::herr(format!("drift show failed for '{}': {}", tp.display(), String::from_utf8_lossy(&out.stderr)))); }
    let JsonValue::Object(m) = parse_json(&String::from_utf8_lossy(&out.stdout)).map_err(crate::ctx_err("invalid drift show JSON"))? else {
        return Err(crate::herr("drift show output is not a JSON object"));
    };
    if let Ok(mut g) = fallback_view_cache().lock() { g.insert(cid.into(), m.clone()); }
    Ok(m)
}

#[cfg(test)]
#[path = "probes_test.rs"]
mod tests;

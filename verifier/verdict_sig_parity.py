#!/usr/bin/env python3
"""Owner-approval detached signature release parity checks for verdict_receipt_parity.py (MIT License)."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from functools import partial
from pathlib import Path

from verdict_hardening_parity import first_divergence, run_verifier

H1, H2, SNAP = "sha256:" + "1" * 64, "sha256:" + "2" * 64, "a" * 40
DG, RL, P = "digest", "release", "passed"
_wj = lambda p, o: p.write_text(json.dumps(o), "utf-8")
_wt = lambda p, s: p.write_text(s, "utf-8")
_verify = partial(run_verifier, subprocess.run, capture_output=True, text=True)

def _sdoc(cid, dig, outc=P, cov=None, tool="semgrep", **kw):
  return {"kind": "security_check", "category": "sast", "tool": tool, "tool_ref": H1, "ruleset_ref": H2, "contract": cid, DG: dig, "code_snapshot": SNAP, "covered_scope": cov or ["src/**"], "cases": ["c1"], "outcome": outc, **kw}


def _mdoc(cid, dig, mid, sub, inc, outc=P, compat=None, res="db#orders", act=None):
  return {"schema": "drift.migration-receipt/1", "contract": cid, DG: dig, "resource": res, "migration_id": mid, "phase": "expand", "tool": "flyway", "tool_ref": H1, "subject_ref": sub, "code_snapshot": SNAP, "epoch_manifest_ref": H1, "covered_scope": ["src/**"], "cases": ["c1"], "epoch_compatibility": {"active_epochs": act or ["v1"], "compatible_epochs": ([] if inc else ["v1"]) if compat is None else compat, "incompatible_epochs": inc}, "data_correctness": {"invariants_checked": [], "rows_verified": 10, "violations": 0}, "operational_safety": {"lock_mode": "none", "max_lock_ms": 5, "lock_budget_ms": 50, "duration_ms": 20, "duration_budget_ms": 500, "context_ref": H1}, "outcome": outc}


def _fdoc(cid, dig, fid, rref, sub, comp="exhausted_within_bounds", **kw):
  return {"schema": "drift.formal-receipt/1", "contract": cid, DG: dig, "formal_id": fid, "requirement_ref": rref, "verifier": "cbmc", "verifier_ref": H1, "subject_ref": sub, "subject_identity": "pinned", "execution_determinism": "bitwise", "code_snapshot": SNAP, "covered_scope": ["src/**"], "cases": ["c1"], "verified_properties": ["safe_bound"], "evidence_kind": "bounded_exhaustive", "completion": comp, "linkage": "declared_model", "outcome": P, **kw}


def _idoc(cid, dig, sid, sub, plats=None, **kw):
  return {"schema": "drift.sim-receipt/1", "contract": cid, DG: dig, "simulation_id": sid, "runner": "replay", "runner_ref": H1, "subject_ref": sub, "code_snapshot": SNAP, "covered_scope": ["src/**"], "cases": ["c1"], "outcome": P, "tick_determinism": {"seed_corpus_ref": H1, "input_stream_ref": H1, "trajectory_digest": H1, "ticks_executed": 1, "platforms_compared": plats or ["linux"]}, "rollback_invariance": {"windows_tested": 1, "max_rollback_frames": 1, "resim_mismatches": 0, "leaked_ambient_mutations": 0}, "save_epoch_compatibility": {"active_save_epochs": ["v1"], "compatible_epochs": ["v1"]}, **kw}



def _check_owner_sig_control_context_parity(ctx):
  from verdict_receipt_parity import _setup, _wrun
  dbin, tp, dv, prof, seal, cfg, approve = ctx
  root = tp / "owner-ctrl-ctx"
  area = root / "area"
  cd, pd, pp, cp = _setup(area, prof, seal, cfg)
  _wt(cp, 'drift = "0.3"\nkind = "config"\n\n[area]\nowner = "alice"\n\n[policy]\npack = "core@1"\napprovers = ["alice"]\nproof = "bound"\nrequire_signed_approval = true\n')
  vc = {k: H1 for k in ("context_ref", "intended_use_ref", "population_ref", "environment_ref", "assumptions_ref")}
  arch = {"report_ref": H1, "report_uri": "vault://rep/1", "retention_class": "10y", "adapter_version": "0.3.4", "verifier_version": "0.3.4"}
  ctrl_blk = f'[assurance.risks.r1]\nsummary = "R."\ncontrols = ["c1"]\n[assurance.controls.c1]\nkind = "interface"\nmitigates = ["r1"]\ncases = ["c1"]\neffectiveness_evidence = ["study:st-ok"]\ncontext_ref = "{H1}"\nenforce = "release"\n'
  raw_c = f'drift = "0.3"\nid = "own-ctx"\nintent = "Parity own-ctx."\n\n[use]\nprofile = "fuzz@1"\n\n[scope]\nsurface = "ext"\nwrites = ["db#orders"]\nreads = ["db#orders"]\nindirect = "none"\n\n[bind]\ncode = ["src/**"]\n\n[cases.c1]\nat = ["unit"]\nwhen.op = "run"\nwhen.base_amt = 100\nthen.status = 200\nthen.tag = "ok"\n\n{ctrl_blk}'
  _wt(cd / "own-ctx.toml", raw_c)
  kdir = root / "keys"
  kdir.mkdir()
  kp = kdir / "alice_ed25519"
  keygen = shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"
  kg = subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(kp)], capture_output=True, text=True)
  if kg.returncode != 0:
    return {"kind": "owner_ctx_keygen", "stderr": kg.stderr}
  trp = kdir / "allowed_signers"
  _wt(trp, f"owner:alice {(kdir / 'alice_ed25519.pub').read_text('utf-8').strip()}\n")
  sigs_ok = root / "sigs-ok"
  dbin_abs = str(Path(dbin).resolve())
  ap = subprocess.run([dbin_abs, "approve", str(cp), str(cd / "own-ctx.toml"), "--by", "alice", "--at", "2026-11-20T09:00:00Z", "--ssh-sign", str(kp), "--sig-out", str(sigs_ok)], cwd=str(area), capture_output=True, text=True)
  if ap.returncode != 0:
    return {"kind": "owner_ctx_approve", "rc": ap.returncode, "stderr": ap.stderr}
  parsed = [dv.verify_contract_toml(cd / "own-ctx.toml", pd)]
  dig = parsed[0]["digest"]
  ev = area / "ev"
  ev.mkdir()
  _wrun(ev, {"own-ctx": dig}, SNAP)
  _wj(ev / "st-ok.study.json", {"schema": "drift.study-receipt/1", "contract": "own-ctx", DG: dig, "study_id": "st-ok", "subject_ref": H1, "protocol_ref": H1, "user_groups": ["ops"], "environment_ref": H1, "validity_context": vc, "critical_tasks": [{"task_id": "t1", "cases": ["c1"], "participants": 10, "completed": 10, "use_errors": 0, "hazards_observed": 0, "outcome": "supported"}], "limitations": ["lab"], "archival": arch, "outcome": "supported"})
  env_ok = json.loads((sigs_ok / "own-ctx.owner.sig.json").read_text("utf-8"))
  sigs_bad = root / "sigs-bad"
  sigs_bad.mkdir()
  bad_pl = dict(env_ok["payload"])
  bad_pl["context_ref"] = H1
  tmp_pl = root / "bad_payload.json"
  _wt(tmp_pl, dv.canonical_json(bad_pl))
  sg = subprocess.run([keygen, "-Y", "sign", "-q", "-f", str(kp), "-n", "drift-signature@v1", str(tmp_pl)], capture_output=True, text=True)
  if sg.returncode != 0:
    return {"kind": "owner_ctx_sign_bad", "stderr": sg.stderr}
  _wj(sigs_bad / "own-ctx.owner.sig.json", {"schema": "drift.signature-envelope/1", "payload": bad_pl, "signature": (root / "bad_payload.json.sig").read_text("utf-8").strip()})
  dv_script = Path(__file__).resolve().parent / "drift_verify.py"
  ver_r = subprocess.run([dbin_abs, "version", "--json"], cwd=str(area), capture_output=True, text=True)
  has_ent = ver_r.returncode == 0 and ver_r.stdout.strip() != "" and json.loads(ver_r.stdout).get("effective_edition") == "enterprise"
  for tag, sdir, want_rc in (("positive", sigs_ok, 0), ("mismatch", sigs_bad, 1)):
    g = subprocess.run([dbin_abs, "gate", str(cd), "--config", str(cp), "--events", str(ev), "--phase", RL, "--trust-root", str(trp), "--signatures", str(sdir), "--as", "json"], cwd=str(area), capture_output=True, text=True)
    if not has_ent:
      if g.returncode != 2 or "DRIFT Enterprise" not in g.stderr:
        return {"kind": f"owner_ctx_parity_{tag}_free", "cli_rc": g.returncode, "cli_err": g.stderr}
      py_g = _verify(dv_script, [str(cd), "--config", str(cp), "--profiles", str(pd), "--events", str(ev), "--phase", RL, "--trust-root", str(trp), "--signatures", str(sdir), "--json"], cwd=str(area))
      if py_g.returncode != want_rc:
        return {"kind": f"owner_ctx_parity_{tag}", "py_rc": py_g.returncode, "py_out": py_g.stdout, "py_err": py_g.stderr}
      if want_rc == 1 and "signature.target_mismatch" not in py_g.stdout:
        return {"kind": f"owner_ctx_parity_{tag}_reason", "py_out": py_g.stdout}
      continue
    cli_path = root / f"cli-{tag}.json"
    _wt(cli_path, g.stdout)
    py_g = _verify(dv_script, [str(cd), "--config", str(cp), "--profiles", str(pd), "--events", str(ev), "--phase", RL, "--trust-root", str(trp), "--signatures", str(sdir), "--compare-gate", str(cli_path), "--json"], cwd=str(area))
    if g.returncode != want_rc or py_g.returncode != want_rc:
      return {"kind": f"owner_ctx_parity_{tag}", "cli_rc": g.returncode, "py_rc": py_g.returncode, "cli_out": g.stdout, "py_out": py_g.stdout, "py_err": py_g.stderr}
    if want_rc == 1 and "signature.target_mismatch" not in py_g.stdout:
      return {"kind": f"owner_ctx_parity_{tag}_reason", "py_out": py_g.stdout}
  return None


def check_d503_obs_default_parity(drift_bin, root, dv, profile_toml, seal_cfg, cfg_fn, approve_fn):
  """Verify V <-> MIT gate parity for D503 require_observations defaults across bound/verified/killed."""
  import hashlib
  import os
  c_dir, p_dir, ev_dir, mut_dir = root / ".drift/contracts", root / ".drift/profiles", root / "events", root / "mut-ev"
  for d in (c_dir, p_dir, ev_dir, mut_dir):
    d.mkdir(parents=True, exist_ok=True)
  prof = p_dir / "fuzz@1.toml"
  _wt(prof, profile_toml)
  raw = 'drift = "0.3"\nid = "probe"\nintent = "D503 parity."\n\n[use]\nprofile = "fuzz@1"\n\n[scope]\nsurface = "fuzz"\nwrites = []\nreads = ["s"]\nindirect = "none"\n\n[cases.c1]\nat = ["unit"]\nwhen.op = "run"\nwhen.base_amt = 100\nthen.status = 200\n'
  sealed, dig = approve_fn(raw, prof)
  _wt(c_dir / "probe.toml", sealed)
  _wj(ev_dir / "probe.meta.json", {"version": 1, "classes": ["Suite"], "tests": ["Suite#run"]})
  base_ev = {"schema": "0.3", "digest": dig, "contract": "probe", "level": "unit", "test": "Suite#run", "cases": ["c1"], "read": ["c1"], "outcome": "passed"}
  obs_ok = {"c1": {"schema": "drift.observation/1", "outcome": "returned", "payload": {"status": 200}}}
  verifier = Path(__file__).resolve().parent / "drift_verify.py"
  cfg_p = root / ".drift/config.toml"
  env_free = {**os.environ, "DRIFT_EDITION": "free", "DRIFT_NO_OPS_LOG": "1"}
  meta_txt = (ev_dir / "probe.meta.json").read_text("utf-8")

  def run_free(idx, proof_mode, req_opt, with_obs, want_rc):
    ci = root / f".drift/cfg-f{idx}.toml"
    ei = root / f"ev-f{idx}"
    ei.mkdir()
    _wt(ci, seal_cfg(cfg_fn(proof_mode, req_opt)))
    _wt(ei / "probe.meta.json", meta_txt)
    _wt(ei / "probe.jsonl", json.dumps(base_ev | ({"observations": obs_ok} if with_obs else {})) + "\n")
    args = [str(c_dir), "--config", str(ci), "--events", str(ei), "--json"]
    cli = subprocess.run([str(drift_bin), "gate", *args], env=env_free, capture_output=True, text=True)
    py = _verify(verifier, args, env_free)
    if cli.returncode != want_rc or py.returncode != want_rc:
      return {"vector": f"d503:{proof_mode}:{req_opt}:{with_obs}", "want": want_rc, "cli": cli.returncode, "py": py.returncode}
    if diffs := dv.compare_gate_parity(json.loads(cli.stdout), json.loads(py.stdout)["contracts"], json.loads(py.stdout)["ok"]):
      return {"vector": f"d503:{proof_mode}:{req_opt}:{with_obs}", "mismatches": diffs}
    return None

  env_ent = {k: v for k, v in env_free.items() if k != "DRIFT_EDITION"}
  ver_r = subprocess.run([str(drift_bin), "version", "--json"], env=env_ent, capture_output=True, text=True)
  has_ent = ver_r.returncode == 0 and ver_r.stdout.strip() != "" and json.loads(ver_r.stdout).get("effective_edition") == "enterprise"
  m_doc = {"version": 1, "contracts": [{"id": "probe", "digest": dig, "mutants": [{"id": "c1:/cases/c1/then/status", "case": "c1", "path": "/cases/c1/then/status", "operator": "add-one", "before": 200, "after": 201, "rel": {"then.status": {"eq": 201}}}]}]}
  m_txt = json.dumps(m_doc, separators=(",", ":")) + "\n"
  m_file = root / "mut.json"
  _wt(m_file, m_txt)
  m_sha = "sha256:" + hashlib.sha256(m_txt.encode("utf-8")).hexdigest()
  _wt(mut_dir / "r.jsonl", json.dumps({"manifest": m_sha, "contract": "probe", "digest": dig, "mutant": "c1:/cases/c1/then/status", "case": "c1", "outcome": "killed", "control": "passed"}) + "\n")

  def run_killed(tag, req_opt, with_obs, want_rc):
    ci = root / f".drift/cfg-{tag}.toml"
    ei = root / f"ev-{tag}"
    ei.mkdir()
    _wt(ci, seal_cfg(cfg_fn("killed", req_opt)))
    _wt(ei / "probe.meta.json", meta_txt)
    _wt(ei / "probe.jsonl", json.dumps(base_ev | ({"observations": obs_ok} if with_obs else {})) + "\n")
    m_args = [str(c_dir), "--config", str(ci), "--events", str(ei), "--mutants", str(m_file), "--mutation-events", str(mut_dir), "--json"]
    py = _verify(verifier, m_args, env_ent)
    if py.returncode != want_rc:
      return {"vector": f"d503:{tag}", "want": want_rc, "py": py.returncode}
    if has_ent:
      cli = subprocess.run([str(drift_bin), "gate", *m_args], env=env_ent, capture_output=True, text=True)
      if cli.returncode != want_rc:
        return {"vector": f"d503:{tag}", "want": want_rc, "cli": cli.returncode}
      if diffs := dv.compare_gate_parity(json.loads(cli.stdout), json.loads(py.stdout)["contracts"], json.loads(py.stdout)["ok"]):
        return {"vector": f"d503:{tag}", "mismatches": diffs}
    return None

  from verdict_wave1_parity import check_wave1_parity
  return first_divergence(
    *(partial(run_free, i, *v) for i, v in enumerate((("bound", None, False, 0), ("verified", None, False, 1), ("verified", None, True, 0), ("verified", False, False, 0)))),
    *(partial(run_killed, *v) for v in (("killed-default-ro", None, False, 1), ("killed-default-obs", None, True, 0), ("killed-optout-ro", False, False, 0))),
    partial(check_d505_erosion_default_parity, drift_bin, root / "d505", dv, profile_toml, seal_cfg, approve_fn),
    partial(check_wave1_parity, drift_bin, root / "wave1", dv, profile_toml, seal_cfg, cfg_fn, approve_fn),
    partial(check_f3_fence_seq_parity, drift_bin, root / "f3", dv, profile_toml, seal_cfg, cfg_fn, approve_fn),
  )


def check_f3_fence_seq_parity(drift_bin, root, dv, profile_toml, seal_cfg, cfg_fn, approve_fn):
  """Verify CLI <-> MIT parity on shard-bundle fence_seq (exact non-negative safe int, reject floats/bools/overflow)."""
  import hashlib, os
  c_dir, p_dir = root / ".drift/contracts", root / ".drift/profiles"
  for d in (c_dir, p_dir):
    d.mkdir(parents=True)
  prof = p_dir / "fuzz@1.toml"
  _wt(prof, profile_toml)
  cfg_p = root / ".drift/config.toml"
  _wt(cfg_p, seal_cfg(cfg_fn("bound", False)))
  raw_c = 'drift = "0.3"\nid = "sb"\nintent = "F3 fence_seq parity."\n[use]\nprofile = "fuzz@1"\n[scope]\nsurface = "sb"\nwrites = []\nreads = ["s"]\nindirect = "none"\n[cases.c1]\nat = ["unit"]\nwhen.op = "run"\nthen.status = 200\n'
  sc, dig = approve_fn(raw_c, prof)
  _wt(c_dir / "sb.toml", sc)
  j_bytes = (json.dumps({"schema": "0.3", "digest": dig, "contract": "sb", "level": "unit", "test": "S#t1", "cases": ["c1"], "read": ["c1"], "outcome": "passed"}) + "\n").encode("utf-8")
  m_bytes = (json.dumps({"version": 1, "classes": ["S"], "tests": ["S#t1"], "snapshot": SNAP}) + "\n").encode("utf-8")
  j_sha, m_sha = "sha256:" + hashlib.sha256(j_bytes).hexdigest(), "sha256:" + hashlib.sha256(m_bytes).hexdigest()
  verifier = Path(__file__).resolve().parent / "drift_verify.py"
  env = {**os.environ, "DRIFT_EDITION": "free", "DRIFT_NO_OPS_LOG": "1"}
  base_b = {"schema": "drift.shard-bundle/1", "attempt_id": "att-1", "candidate_snapshot": SNAP, "execution_ref": H1, "pack_ref": "dr1:" + "0" * 12, "shards": {"s1": {"jsonl_sha256": j_sha, "meta_sha256": m_sha}}}

  def run_f3(tag, raw_fseq, want_rc):
    ei = root / f"ev-{tag}"
    ei.mkdir()
    (ei / "s1.jsonl").write_bytes(j_bytes)
    (ei / "s1.meta.json").write_bytes(m_bytes)
    if want_rc == 0:
      uns = {**base_b, "fence_seq": int(raw_fseq)}
      bdig = "dr2s:sha256:" + hashlib.sha256(b"drift.shard-bundle/2\x00" + dv.canonical_json(uns).encode("utf-8")).hexdigest()
      btxt = dv.canonical_json({**uns, "digest": bdig}) + "\n"
    else:
      bdig = "dr2s:sha256:" + "0" * 64
      btxt = json.dumps({**base_b, "digest": bdig})[:-1] + f',"fence_seq":{raw_fseq}}}\n'
    _wt(ei / "b.bundle.json", btxt)
    args = [str(c_dir), "--config", str(cfg_p), "--events", str(ei), "--json"]
    cli = subprocess.run([str(drift_bin), "gate", *args], env=env, capture_output=True, text=True)
    py = _verify(verifier, args, env)
    if want_rc == 0:
      if cli.returncode != 0 or py.returncode != 0:
        return {"vector": tag, "want": 0, "cli": cli.returncode, "py": py.returncode, "cli_out": cli.stdout + cli.stderr, "py_out": py.stdout + py.stderr}
      py_doc = json.loads(py.stdout)
      if diffs := dv.compare_gate_parity(json.loads(cli.stdout), py_doc["contracts"], py_doc["ok"]):
        return {"vector": tag, "mismatches": diffs}
    else:
      if cli.returncode == 0 or py.returncode != 1 or "events.invalid" not in json.loads(py.stdout)["contracts"][0]["reasons"]:
        return {"vector": tag, "want": "reject", "cli": cli.returncode, "py": py.returncode, "cli_out": cli.stdout + cli.stderr, "py_out": py.stdout + py.stderr}
    return None

  return first_divergence(*(partial(run_f3, *v) for v in (
    ("f3-zero-ok", "0", 0), ("f3-int-ok", "42", 0), ("f3-float-rej", "1.0", 1),
    ("f3-exp-rej", "1e2", 1), ("f3-bool-rej", "true", 1), ("f3-neg-rej", "-1", 1),
    ("f3-unsafe-i64-rej", str(1 << 53), 1),
  )))


def check_d505_erosion_default_parity(drift_bin, root, dv, profile_toml, seal_cfg, approve_fn):
  """Verify D505 block_redundancy_erosion defaults + V<->MIT --base and --baseline-verdict parity."""
  import os
  b_dir, c_dir, p_dir, ev_dir = root / "base/.drift/contracts", root / ".drift/contracts", root / ".drift/profiles", root / "events"
  for d in (b_dir, c_dir, p_dir, ev_dir):
    d.mkdir(parents=True, exist_ok=True)
  prof = p_dir / "fuzz@1.toml"
  _wt(prof, profile_toml)
  base_raw = 'drift = "0.3"\nid = "erode"\nintent = "D505."\n\n[use]\nprofile = "fuzz@1"\n\n[scope]\nsurface = "s"\nwrites = []\nreads = ["s"]\nindirect = "none"\n\n[cases.keep]\nat = ["unit"]\nwhen.op = "keep"\nwhen.base_amt = 100\nthen.status = 200\n\n[cases.chg]\nat = ["unit"]\nwhen.op = "chg"\nwhen.base_amt = 100\nthen.status = 200\n'
  curr_raw = base_raw.replace('when.op = "chg"\nwhen.base_amt = 100\nthen.status = 200', 'when.op = "chg"\nwhen.base_amt = 100\nthen.status = 201')
  b_sealed, b_dig = approve_fn(base_raw, prof)
  c_sealed, c_dig = approve_fn(curr_raw, prof)
  _wt(b_dir / "erode.toml", b_sealed)
  _wt(c_dir / "erode.toml", c_sealed)
  verifier = Path(__file__).resolve().parent / "drift_verify.py"
  cfg_p = root / ".drift/config.toml"
  env_ent = {k: v for k, v in os.environ.items() if k != "DRIFT_EDITION"}
  env_ent["DRIFT_NO_OPS_LOG"] = "1"
  ver_r = subprocess.run([str(drift_bin), "version", "--json"], env=env_ent, capture_output=True, text=True)
  has_pro = ver_r.returncode == 0 and ver_r.stdout.strip() != "" and json.loads(ver_r.stdout).get("effective_edition") in ("pro", "enterprise")

  def mk_ev(tid, dig, case_id, st):
    return {"schema": "0.3", "digest": dig, "contract": "erode", "level": "unit", "test": tid, "cases": [case_id], "read": [case_id], "outcome": "passed", "observations": {case_id: {"schema": "drift.observation/1", "outcome": "returned", "payload": {"status": st}}}}

  def write_evs(ev_d, rows):
    ev_d.mkdir(parents=True, exist_ok=True)
    _wt(ev_d / "e.jsonl", "\n".join(json.dumps(r) for r in rows) + "\n")
    tests = sorted({r["test"] for r in rows})
    cls = sorted({t.split("#", 1)[0] for t in tests})
    _wj(ev_d / "e.meta.json", {"version": 1, "classes": cls, "tests": tests})

  drop_rows = [mk_ev("S#k1", b_dig, "keep", 200), mk_ev("S#k2", b_dig, "keep", 200), mk_ev("S#chg", b_dig, "chg", 200), mk_ev("S#k1", c_dig, "keep", 200), mk_ev("S#chg", c_dig, "chg", 201)]
  ren_rows = [mk_ev("S#k1", b_dig, "keep", 200), mk_ev("S#k2", b_dig, "keep", 200), mk_ev("S#chg", b_dig, "chg", 200), mk_ev("S#k1r", c_dig, "keep", 200), mk_ev("S#k2r", c_dig, "keep", 200), mk_ev("S#chg", c_dig, "chg", 201)]

  def mk_cfg(proof_m, bre):
    ex = "" if bre is None else f"\nblock_redundancy_erosion = {'true' if bre else 'false'}"
    return seal_cfg(f'drift = "0.3"\nkind = "config"\n[area]\nowner = "fuzz-owner"\n[policy]\npack = "core@1"\napprovers = ["fuzz-owner"]\nproof = "{proof_m}"{ex}\n')

  def run_base(tag, proof_m, bre, rows, want_rc, want_eroded):
    ci = root / f".drift/cfg-{tag}.toml"
    ei = root / f"ev-{tag}"
    _wt(ci, mk_cfg(proof_m, bre))
    write_evs(ei, rows)
    args = [str(c_dir), "--config", str(ci), "--profiles", str(p_dir), "--base", str(b_dir), "--changed-none", "--events", str(ei), "--json"]
    py = _verify(verifier, args, env_ent)
    if py.returncode != want_rc:
      return {"vector": f"d505:{tag}", "want": want_rc, "py": py.returncode, "py_out": py.stdout, "py_err": py.stderr}
    py_doc = json.loads(py.stdout)
    py_c = py_doc["contracts"][0]
    if ("proof.redundancy_eroded" in py_c["reasons"]) != want_eroded:
      return {"vector": f"d505:{tag}:reason", "py": py_c}
    if has_pro:
      cli = subprocess.run([str(drift_bin), "gate", *args], env=env_ent, capture_output=True, text=True)
      if cli.returncode != want_rc:
        return {"vector": f"d505:{tag}", "want": want_rc, "cli": cli.returncode, "cli_out": cli.stdout}
      if diffs := dv.compare_gate_parity(json.loads(cli.stdout), py_doc["contracts"], py_doc["ok"]):
        return {"vector": f"d505:{tag}", "mismatches": diffs}
    return None

  # Standalone MIT --baseline-verdict (A14b on unchanged contract digest + malformed fail-closed).
  ev_b2, ev_d1, ev_r2 = root / "ev-b2", root / "ev-d1", root / "ev-r2"
  write_evs(ev_b2, [mk_ev("S#k1", c_dig, "keep", 200), mk_ev("S#k2", c_dig, "keep", 200), mk_ev("S#chg", c_dig, "chg", 201)])
  write_evs(ev_d1, [mk_ev("S#k1", c_dig, "keep", 200), mk_ev("S#chg", c_dig, "chg", 201)])
  write_evs(ev_r2, [mk_ev("S#k1r", c_dig, "keep", 200), mk_ev("S#k2r", c_dig, "keep", 200), mk_ev("S#chg", c_dig, "chg", 201)])
  _wt(cfg_p, mk_cfg("verified", None))
  base_v = _verify(verifier, [str(c_dir), "--config", str(cfg_p), "--profiles", str(p_dir), "--events", str(ev_b2), "--json"], env_ent)
  if base_v.returncode != 0:
    return {"vector": "d505:baseline-setup", "py": base_v.returncode, "out": base_v.stdout}
  bv_file = root / "baseline.json"
  _wt(bv_file, base_v.stdout)
  bad_bv = root / "bad-baseline.json"
  _wt(bad_bv, "{not-json")

  def run_bv(tag, bre, ev_use, want_rc, want_eroded):
    ci = root / f".drift/cfg-{tag}.toml"
    _wt(ci, mk_cfg("verified", bre))
    r_bv = _verify(verifier, [str(c_dir), "--config", str(ci), "--profiles", str(p_dir), "--events", str(ev_use), "--baseline-verdict", str(bv_file), "--json"], env_ent)
    if r_bv.returncode != want_rc:
      return {"vector": f"d505:{tag}", "want": want_rc, "py": r_bv.returncode, "out": r_bv.stdout}
    c0 = json.loads(r_bv.stdout)["contracts"][0]
    if ("proof.redundancy_eroded" in c0["reasons"]) != want_eroded:
      return {"vector": f"d505:{tag}:reason", "c0": c0}
    return None

  def run_bad_bv():
    r_bad = _verify(verifier, [str(c_dir), "--config", str(cfg_p), "--profiles", str(p_dir), "--events", str(ev_d1), "--baseline-verdict", str(bad_bv), "--json"], env_ent)
    return {"vector": "d505:bad-baseline", "want": 2, "got": r_bad.returncode} if r_bad.returncode != 2 else None

  return first_divergence(
    *(partial(run_base, *v) for v in (
      ("base-verified-default-drop", "verified", None, drop_rows, 1, True),
      ("base-verified-optout-drop", "verified", False, drop_rows, 0, False),
      ("base-bound-default-drop", "bound", None, drop_rows, 0, False),
      ("base-verified-rename-ok", "verified", None, ren_rows, 0, False),
    )),
    *(partial(run_bv, *v) for v in (("bv-default-a14b", None, ev_d1, 1, True), ("bv-optout-a14b", False, ev_d1, 0, False), ("bv-rename-ok", None, ev_r2, 0, False))),
    run_bad_bv,
  )


def run_event_validation_trials(root, ev_dir, event, compare):
  trials = []

  def queue(vector, record, expected, malformed=False):
    sub = root / f"ev-{len(trials)}"
    sub.mkdir()
    shutil.copyfile(ev_dir / "probe.meta.json", sub / "probe.meta.json")
    trials.append(partial(compare, vector, record, expected, malformed, events=sub))

  for patch in ({}, {"contract": "probe\n"}, {"cases": ["c1\n"]}, {"level": "unit\n"},
                {"digest": ""}, {"schema": ""}, {"cases": ["c1", "c1"]}, {"read": ["c1", "c1"]}):
    record = event | patch
    queue("validation", record, int(bool(patch)), bool(patch))
    if ["c1", "c1"] in patch.values():
      no_schema = {k: v for k, v in record.items() if k != "schema"}
      queue("schema-last duplicates", no_schema | {"schema": record["schema"]}, 1, True)
      queue("schema-less duplicates", no_schema, 1)
  queue("digest absent", {k: v for k, v in event.items() if k != "digest"}, 1)
  queue("foreign digest", event | {"digest": "dr2b:000000000000"}, 1)
  return first_divergence(*trials)


def check_mutant_manifest_order_parity(drift_bin, verifier, dv, root, c_dir, config, ev_dir,
                                      _mut_dir, m_dig, env_ent, cli_supports_mutants, run_fn):
  def mutant(key, operator, before, after):
    path = f"/cases/c1/then/meta/keys/{key}"
    return {"id": f"c1:{path}", "case": "c1", "path": path, "operator": operator,
            "before": before, "after": after}

  allow = mutant("allow", "drop-last", ["ok"], [])
  forbid = mutant("forbid", "drop-forbid-key", ["secret"], "secret")

  def trial(tag, mutants, ordered):
    sub = root / tag
    sub.mkdir()
    m_file = sub / "mutants.json"
    manifest = {"version": 1, "contracts": [{"id": "probe", "digest": m_dig, "mutants": mutants}]}
    encoded = json.dumps(manifest, separators=(",", ":")) + "\n"
    _wt(m_file, encoded)
    m_sha = "sha256:" + hashlib.sha256(encoded.encode()).hexdigest()
    events = [{"manifest": m_sha, "contract": "probe", "digest": m_dig, "mutant": m["id"],
               "case": "c1", "outcome": "killed", "control": "passed"} for m in mutants]
    _wt(sub / "r.jsonl", "".join(json.dumps(ev) + "\n" for ev in events))

    args = [str(c_dir), "--config", str(config), "--events", str(ev_dir),
            "--mutants", str(m_file), "--mutation-events", str(sub), "--json"]
    cli = run_fn([str(drift_bin), "gate", *args], env_ent)
    py = run_verifier(run_fn, verifier, args, env_ent)
    cli_want = 0 if ordered and cli_supports_mutants else 2
    py_want = 0 if ordered else 1
    if cli.returncode != cli_want or py.returncode != py_want:
      return {"vector": tag, "cli_rc": cli.returncode, "py_rc": py.returncode,
              "cli_out": cli.stdout + cli.stderr, "py_out": py.stdout + py.stderr}
    if not cli_supports_mutants and "DRIFT Enterprise" not in cli.stderr:
      return {"vector": tag, "cli_err": cli.stderr}
    py_doc = json.loads(py.stdout)
    if not ordered:
      # The CLI rejects the manifest envelope; the offline gate denies its proof.
      if (cli_supports_mutants and "sorted" not in cli.stderr.lower()) or py_doc["ok"] or (
          py_doc["contracts"][0]["reasons"] != ["proof.not_green"]):
        return {"vector": tag, "cli_err": cli.stderr, "py_out": py_doc}
      return None
    if cli_supports_mutants:
      if diffs := dv.compare_gate_parity(json.loads(cli.stdout), py_doc["contracts"], py_doc["ok"]):
        return {"vector": tag, "mismatches": diffs}
    return None

  return first_divergence(
    partial(trial, "mut-keys-sorted-allow-forbid", [allow, forbid], True),
    partial(trial, "mut-keys-unsorted-forbid-allow", [forbid, allow], False),
  )

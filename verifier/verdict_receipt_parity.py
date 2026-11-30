#!/usr/bin/env python3
"""CLI <-> MIT verifier parity matrix for external & regulated receipts."""

from __future__ import annotations

import hashlib
import itertools
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

H1, H2, SNAP, SNAP2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64, "a" * 40, "b" * 40
EO, RP, DG, RS, CS, EX, RL, SC, FC, IC, MC, P, V = "effective_outcome", "reproducer", "digest", "reason", "covered_scope", "execution", "release", "security_checks", "formal_checks", "simulation_checks", "migration_checks", "passed", "violated"
_wj = lambda p, o: p.write_text(json.dumps(o), "utf-8")
_rt = lambda p: p.read_text("utf-8")
_wt = lambda p, s: p.write_text(s, "utf-8")
_err = lambda k, g, e, **kw: {"kind": k, "cli_rc": g.returncode, "cli_stderr": g.stderr, "python_errors": e, **kw}
_fblk = lambda fid, enf="execution": f'[assurance.formal.{fid}]\ncases = ["c1"]\nverifier = "cbmc"\nproperty = "safe_bound"\nmin_evidence = "bounded_exhaustive"\nlinkage = "declared_model"\nenforce = "{enf}"\n'


def _setup(root, prof, seal, cfg):
  cd, pd = root / ".drift/contracts", root / ".drift/profiles"
  cd.mkdir(parents=True)
  pd.mkdir(parents=True)
  pp, cp = pd / "fuzz@1.toml", root / ".drift/config.toml"
  _wt(pp, prof)
  _wt(cp, seal(cfg("verified", False)))
  return cd, pd, pp, cp


def _mk_c(cd, pp, approve, cid, extra, code="src/**", w='["db#orders"]', r='["db#orders"]', amt="100"):
  bind = f'\n[bind]\ncode = ["{code}"]\n' if code else ""
  raw = f'drift = "0.3"\nid = "{cid}"\nintent = "Parity {cid}."\n\n[use]\nprofile = "fuzz@1"\n\n[scope]\nsurface = "ext"\nwrites = {w}\nreads = {r}\nindirect = "none"\n{bind}\n[cases.c1]\nat = ["unit"]\nwhen.op = "run"\nwhen.base_amt = {amt}\nthen.status = 200\nthen.tag = "ok"\n\n{extra}'
  sealed, dig = approve(raw, pp)
  _wt(cd / f"{cid}.toml", sealed)
  return dig


def _wrun(ev, digs, snap=""):
  evs = [{"test": f"T#{c}", "contract": c, "cases": ["c1"], "level": "unit", "outcome": "passed", "read": ["c1"], "digest": digs[c], "schema": "0.3", "capabilities": []} for c in sorted(digs)]
  _wt(ev / "run.jsonl", "\n".join(json.dumps(e, separators=(",", ":")) for e in evs) + "\n")
  _wj(ev / "run.meta.json", {"version": 1, "classes": ["T"], "tests": sorted(e["test"] for e in evs), **({"snapshot": snap} if snap else {})})


def _by_c(events):
  out: dict[str, list[Any]] = {}
  for e in events:
    out.setdefault(e["contract"], []).append(e)
  return out


def _sdoc(cid, dig, outc=P, cov=None, tool="semgrep", **kw):
  return {"kind": "security_check", "category": "sast", "tool": tool, "tool_ref": H1, "ruleset_ref": H2, "contract": cid, DG: dig, "code_snapshot": SNAP, "covered_scope": cov or ["src/**"], "cases": ["c1"], "outcome": outc, **kw}


def _mdoc(cid, dig, mid, sub, inc, outc=P, compat=None, res="db#orders", act=None):
  return {"schema": "drift.migration-receipt/1", "contract": cid, DG: dig, "resource": res, "migration_id": mid, "phase": "expand", "tool": "flyway", "tool_ref": H1, "subject_ref": sub, "code_snapshot": SNAP, "epoch_manifest_ref": H1, "covered_scope": ["src/**"], "cases": ["c1"], "epoch_compatibility": {"active_epochs": act or ["v1"], "compatible_epochs": ([] if inc else ["v1"]) if compat is None else compat, "incompatible_epochs": inc}, "data_correctness": {"invariants_checked": [], "rows_verified": 10, "violations": 0}, "operational_safety": {"lock_mode": "none", "max_lock_ms": 5, "lock_budget_ms": 50, "duration_ms": 20, "duration_budget_ms": 500, "context_ref": H1}, "outcome": outc}


def _fdoc(cid, dig, fid, rref, sub, comp="exhausted_within_bounds", **kw):
  return {"schema": "drift.formal-receipt/1", "contract": cid, DG: dig, "formal_id": fid, "requirement_ref": rref, "verifier": "cbmc", "verifier_ref": H1, "subject_ref": sub, "subject_identity": "pinned", "execution_determinism": "bitwise", "code_snapshot": SNAP, "covered_scope": ["src/**"], "cases": ["c1"], "verified_properties": ["safe_bound"], "evidence_kind": "bounded_exhaustive", "completion": comp, "linkage": "declared_model", "outcome": P, **kw}


def _idoc(cid, dig, sid, sub, plats=None, **kw):
  return {"schema": "drift.sim-receipt/1", "contract": cid, DG: dig, "simulation_id": sid, "runner": "replay", "runner_ref": H1, "subject_ref": sub, "code_snapshot": SNAP, "covered_scope": ["src/**"], "cases": ["c1"], "outcome": P, "tick_determinism": {"seed_corpus_ref": H1, "input_stream_ref": H1, "trajectory_digest": H1, "ticks_executed": 1, "platforms_compared": plats or ["linux"]}, "rollback_invariance": {"windows_tested": 1, "max_rollback_frames": 1, "resim_mismatches": 0, "leaked_ambient_mutations": 0}, "save_epoch_compatibility": {"active_save_epochs": ["v1"], "compatible_epochs": ["v1"]}, **kw}


def _gate(dbin, tgt, cp, ev, ph, exp=False, sp=None):
  cmd = [str(dbin), "gate", str(tgt), "--config", str(cp), "--events", str(ev), "--phase", ph, "--as", "json"]
  if exp:
    cmd.insert(-2, "--explain")
  if sp is not None:
    cmd[5:5] = ["--subject", str(sp)]
  return subprocess.run(cmd, capture_output=True, text=True)


def _eval(dv, parsed, cp, ev, ph, ra=False, esub=None, msrc=None):
  cs, _, pol = dv.verify_config_toml(cp)
  evs, gone, inc, errs, sr, fr, pr, mr, shs, esn, *_, ir = dv.load_proof_events([ev], include_sim=True)
  rr, re_ = dv.load_ra_receipts_core([ev], dv._decode_no_dup_keys) if ra else (None, [])
  bc = _by_c(evs)
  return [dv.evaluate_contract(ct, cs, bc.get(ct["id"], []), gone.get(ct["id"], 0), inc, errs + re_, policy=pol, min_proof="verified", phase=ph, sec_receipts=sr, expected_snapshot=esn, expected_subject=esub, formal_receipts=fr, shard_subject_refs=shs, manifest_sources=msrc, parity_receipts=pr, mig_receipts=mr, ra_receipts=rr, sim_receipts=ir) for ct in parsed]


def _check_telemetry_control_parity(ctx):
  dbin, tp, dv, prof, seal, cfg, approve = ctx
  root = tp / "ra-tel"
  cd, pd, pp, cp = _setup(root, prof, seal, cfg)
  sub, att, snap = "sha256:" + "a" * 64, "sha256:" + "b" * 64, "c" * 40
  ex = '[assurance.risks.r1]\nsummary = "T."\ncontrols = ["c1"]\n[assurance.controls.c1]\nkind = "software"\nmitigates = ["r1"]\ncases = ["c1"]\nimplementation_evidence = ["case_verified"]\neffectiveness_evidence = ["telemetry:sig-t"]\nenforce = "release"\n'
  digs = {c: _mk_c(cd, pp, approve, c, ex, "", "[]", '["s"]') for c in ("ra-tel-ok", "ra-tel-wrong", "ra-tel-absent", "ra-tel-unver")}
  ev = root / "ev"
  ev.mkdir()
  _wrun(ev, digs)
  otel = {"service.name": "svc", "service.version": "1.0", "service.instance.id": "i1", "deployment.environment": "prod"}
  _wj(ev / "dep.deployment.json", {"schema": "drift.deployment-receipt/1", "deployment_id": "d1", "attestation_ref": att, "subject_ref": sub, "code_snapshot": snap, "otel_resource": otel})
  for fn, cid, dep, sig in (("ok.signal.json", "ra-tel-ok", "d1", "sig-t"), ("w.signal.json", "ra-tel-wrong", "d1", "sig-o"), ("u.signal.json", "ra-tel-unver", "d0", "sig-t")):
    _wj(ev / fn, {"schema": "drift.production-signal/1", "signal_id": sig, "deployment_id": dep, "subject_ref": sub, "otel_resource": otel, "contract": cid, DG: digs[cid], "kind": "aggregate_anomaly", "summary": "obs", "target_kind": "case", "target_id": "c1", "metric": "err", "observed_summary": "0.0%"})
  parsed = [dv.verify_contract_toml(cd / f"{c}.toml", pd) for c in sorted(digs)]
  for ph in (EX, RL):
    cli = json.loads(_gate(dbin, cd, cp, ev, ph).stdout)
    vs = _eval(dv, parsed, cp, ev, ph, True)
    if mm := dv.compare_gate_parity(cli, vs, all(v["ok"] for v in vs)):
      return {"kind": "telemetry_control_parity", "phase": ph, "mismatches": mm}
    if ph == RL and any(bool(v["ok"]) != (v["id"] == "ra-tel-ok") for v in vs):
      return {"kind": "telemetry_control_parity", "phase": ph, "verdicts": vs}
  return None


def _check_external_receipt_parity(ctx):
  dbin, tp, dv, prof, seal, cfg, approve = ctx
  root = tp / "ext-rp"
  cd, pd, pp, cp = _setup(root, prof, seal, cfg)
  ev = root / "ev"
  ev.mkdir()
  vc = {k: H1 for k in ("context_ref", "intended_use_ref", "population_ref", "environment_ref", "assumptions_ref")}
  arch = {"report_ref": H1, "report_uri": "vault://rep/1", "retention_class": "10y", "adapter_version": "0.3.4", "verifier_version": "0.3.4"}
  ctrl = lambda k, b: f'[assurance.risks.r1]\nsummary = "R."\ncontrols = ["c1"]\n[assurance.controls.c1]\nkind = "{k}"\nmitigates = ["r1"]\ncases = ["c1"]\n{b}enforce = "release"\n'
  ie = lambda e: f'implementation_evidence = ["{e}"]\n'
  ee_ = lambda e: f'effectiveness_evidence = ["{e}"]\ncontext_ref = "{H1}"\n'
  sc = ctrl("software", ie("security:sast"))
  specs = [
    ("rx-study-ok", ctrl("interface", ee_("study:st-ok")), True),
    ("rx-study-viol", ctrl("interface", ee_("study:st-bad")), False),
    ("rx-eval-ok", ctrl("software", f'{ie("case_verified")}{ee_("evaluation:ev-ok")}criteria_ref = "{H1}"\n'), True),
    ("rx-eval-viol", ctrl("software", f'{ie("case_verified")}{ee_("evaluation:ev-bad")}criteria_ref = "{H1}"\n'), False),
    ("rx-sec-ok", sc, True), ("rx-sec-viol", sc, False),
    ("rx-mig-ok", ctrl("software", ie("migration:m-ok")), True),
    ("rx-mig-viol", ctrl("software", ie("migration:m-bad")), False),
    ("rx-form-ok", _fblk("f1", "release") + ctrl("software", ie("formal:f1")), True),
    ("rx-form-trunc", _fblk("f1", "release") + ctrl("software", ie("formal:f1")), False),
    ("rx-sim-ok", "", True), ("rx-sim-viol", "", False),
  ]
  digs = {c: _mk_c(cd, pp, approve, c, ex) for c, ex, _ in specs}
  exp_rel = {c: ok for c, _, ok in specs}
  digs["rx-anch-ok"] = _mk_c(cd, pp, approve, "rx-anch-ok", sc, "src/svc.py#run")
  exp_rel["rx-anch-ok"] = True
  parsed = [dv.verify_contract_toml(cd / f"{c}.toml", pd) for c in sorted(digs)]
  by_id = {c["id"]: c for c in parsed}
  _wrun(ev, digs, SNAP)

  for fn, cid, sid, t in (("st-ok.study.json", "rx-study-ok", "st-ok", "supported"), ("st-bad.study.json", "rx-study-viol", "st-bad", "violated")):
    _wj(ev / fn, {"schema": "drift.study-receipt/1", "contract": cid, DG: digs[cid], "study_id": sid, "subject_ref": H1, "protocol_ref": H1, "user_groups": ["ops"], "environment_ref": H1, "validity_context": vc, "critical_tasks": [{"task_id": "t1", "cases": ["c1"], "participants": 10, "completed": 10, "use_errors": 0, "hazards_observed": 0, "outcome": t}], "limitations": ["lab"], "archival": arch, "outcome": t})
  ev_r = {k: H1 for k in ("subject_ref", "config_ref", "corpus_ref", "protocol_ref", "preprocessing_ref", "reference_labels_ref", "criteria_ref")}
  for fn, cid, eid, sg in (("ev-ok.evaluation.json", "rx-eval-ok", "ev-ok", 0.95), ("ev-bad.evaluation.json", "rx-eval-viol", "ev-bad", 0.70)):
    _wj(ev / fn, {"schema": "drift.evaluation-receipt/1", "contract": cid, DG: digs[cid], "evaluation_id": eid, **ev_r, "criteria": {"min_metrics": {"acc": 0.9}, "max_metrics": {}, "required_subgroups": ["g1"]}, "aggregate": {"sample_size": 100, "metrics": {"acc": 0.96}, "ci_lower": {"acc": 0.93}, "ci_upper": {"acc": 0.99}}, "subgroups": [{"id": "g1", "sample_size": 40, "min_sample_size": 30, "metrics": {"acc": sg}, "ci_lower": {"acc": sg - 0.02}, "ci_upper": {"acc": sg + 0.02}, "outcome": "supported"}], "validity_context": vc, "archival": arch, "outcome": "supported"})
  SF, MF, FF, AF = "sec-ok.security.json", "mig-ok.migration.json", "form-ok.formal.json", "anch-ok.security.json"
  for fn, cid, outc, cov in ((SF, "rx-sec-ok", P, ["src/**"]), ("sec-bad.security.json", "rx-sec-viol", V, ["src/**"]), (AF, "rx-anch-ok", P, ["src/svc.py#ru*"])):
    _wj(ev / fn, _sdoc(cid, digs[cid], outc, cov))
  for fn, cid, mid, inc in ((MF, "rx-mig-ok", "m-ok", []), ("mig-bad.migration.json", "rx-mig-viol", "m-bad", [{"epoch": "v1", "operation": "DROP COLUMN", "detail": "v1 reads col"}])):
    _wj(ev / fn, _mdoc(cid, digs[cid], mid, H1, inc))
  for fn, cid, comp in ((FF, "rx-form-ok", "exhausted_within_bounds"), ("form-bad.formal.json", "rx-form-trunc", "truncated_timeout")):
    _wj(ev / fn, _fdoc(cid, digs[cid], "f1", by_id[cid]["formal"]["f1"]["requirement_ref"], H1, comp))
  sf = ev / "sim-ok.sim.json"
  sok = _idoc("rx-sim-ok", digs["rx-sim-ok"], "s1", H1)
  _wj(sf, sok)
  _wj(ev / "sim-bad.sim.json", {**_idoc("rx-sim-viol", digs["rx-sim-viol"], "s-bad", H1), "tick_determinism": {**sok["tick_determinism"], "divergent_ticks": [{"tick": 4, "case": "c1", "expected_hash": H1, "observed_hash": H2}]}})

  def _probe(cid, inc_sim=False):
    g = _gate(dbin, cd / f"{cid}.toml", cp, ev, RL)
    r = dv.load_proof_events([ev], include_sim=inc_sim)
    sr = r[13] if inc_sim else []
    cs, _, pol = dv.verify_config_toml(cp)
    v = dv.evaluate_contract(by_id[cid], cs, [e for e in r[0] if e["contract"] == cid], r[1].get(cid, 0), r[2], r[3], policy=pol, phase=RL, **({"sim_receipts": sr} if inc_sim else {}))
    return g, r[3], v, sr

  def _bad_ok(g, errs, v, name, et="", pt="", exact1=False):
    hits = [e for e in errs if e.startswith(f"{name}:") and pt in e]
    return g.returncode == 2 and not g.stdout.strip() and name in g.stderr and et in g.stderr and (len(hits) == 1 if exact1 else bool(hits)) and not v["ok"] and "events.invalid" in v["reasons"]

  # Invalid witness numbers, reproducer:null, and lone UTF-16 surrogate parity.
  wit, big = {"when": {"op": "run"}, "then": {"value": ["__n__"]}}, "1" + "0" * 400
  bads = {**dict.fromkeys(("1e400", "-1e400", big, "-" + big), ("non-finite float", RP)), **dict.fromkeys(("NaN", "Infinity", "-Infinity"), ("JSON", "invalid JSON constant"))}
  for name, cid, flds in ((FF, "rx-form-ok", {"kind": "counterexample_witness", "command": "replay"}), (SF, "rx-sec-ok", {"case": "c1"})):
    rp = ev / name
    doc = json.loads(_rt(rp))
    doc[RP] = None
    _wj(rp, doc)
    g, errs, v, _ = _probe(cid)
    if not _bad_ok(g, errs, v, name):
      return _err("reproducer_null_parity", g, errs, contract=cid)
    doc[RP] = {**flds, "witness": wit}
    tmpl = json.dumps(doc)
    for tok, (ee, pe) in bads.items():
      _wt(rp, tmpl.replace('"__n__"', tok))
      g, errs, v, _ = _probe(cid)
      if not _bad_ok(g, errs, v, name, ee, pe):
        return _err("receipt_witness_parity", g, errs, contract=cid, number=tok)
    _wt(rp, tmpl.replace('"__n__"', "1.25"))

  fp = ev / FF
  fo = _rt(fp)
  _wt(fp, fo[:-1] + ',"assumptions":["\\ud800"]}')
  g, errs, v, _ = _probe("rx-form-ok")
  if not _bad_ok(g, errs, v, FF):
    return _err("lone_surrogate_parity", g, errs)
  _wt(fp, fo)

  # D2-A NUL covered_scope rejection parity.
  tgts = {SF: "rx-sec-ok", MF: "rx-mig-ok", FF: "rx-form-ok", sf.name: "rx-sim-ok"}
  n1, n2 = ["dir/x*a\x00*b*y"], ["src/a\x00b.v"]
  for name, cid in tgts.items():
    rp = ev / name
    orig = _rt(rp)
    doc = json.loads(orig)
    doc[CS] = n1 if name in (SF, MF) else n2
    _wj(rp, doc)
    g, errs, v, _ = _probe(cid)
    if not _bad_ok(g, errs, v, name, CS, "mig_tables" if name == MF else CS, True):
      return _err("glob_nul_parity", g, errs, contract=cid, file=name)
    _wt(rp, orig)

  orig_s = _rt(sf)
  bs = json.loads(orig_s)
  bs["tick_determinism"]["ticks_executed"] = -1
  _wj(sf, bs)
  gs, se, vs, srs = _probe("rx-sim-ok", True)
  if not _bad_ok(gs, se, vs, sf.name, "", "tick_determinism", True) or len(srs) != 1 or srs[0]["simulation_id"] != "s-bad":
    return _err("sim_malformed_parity", gs, se)
  _wt(sf, orig_s)

  U, N = ["other/unrelated.py"], ["src/*"]
  # D1-A +/-, disjoint, empty, anchor (§37.1(b)), and ASCII-ws scope parity.
  for lbl, cov_ok, ov in (("full", True, {}), ("narrow", False, {SF: N, FF: N, sf.name: N, MF: U, AF: ["src/svc.py#r*n"]}), ("disjoint_empty", False, {SF: U, FF: U, sf.name: U, MF: [], AF: ["src/svc.py#\u00a0run"]})):
    for name, sv in ov.items():
      doc = json.loads(_rt(ev / name))
      doc[CS] = sv
      _wj(ev / name, doc)
    for ph in (EX, RL):
      g = _gate(dbin, cd, cp, ev, ph, True)
      vs = _eval(dv, parsed, cp, ev, ph, True)
      erc = 0 if all(v["ok"] for v in vs) else 1
      if g.returncode != erc or not g.stdout.strip():
        return {"kind": "external_receipt_parity", "phase": ph, "pass": lbl, "expected_rc": erc, "cli_rc": g.returncode, "cli_stderr": g.stderr}
      cli = json.loads(g.stdout)
      if mm := dv.compare_gate_parity(cli, vs, all(v["ok"] for v in vs)):
        return {"kind": "external_receipt_parity", "phase": ph, "mismatches": mm}
      sides = (("cli", cli["contracts"], "contract"), ("python", vs, "id"))
      if lbl in ("full", "narrow"):
        if ph == RL and _gate(dbin, cd / "rx-sec-ok.toml", cp, ev, RL).returncode != (0 if cov_ok else 1):
          return {"kind": "glob_scope_exit_parity", "pass": lbl}
        for cid, fld, rsn in (("rx-sec-ok", SC, "security.incomplete_scope"), ("rx-form-ok", FC, "formal.incomplete_scope"), ("rx-sim-ok", IC, "sim.incomplete_scope")):
          for src, rl, ik in sides:
            ch = next(v for v in rl if v[ik] == cid).get(fld, [])
            if not (any(r.get(EO) == P for r in ch) if cov_ok else any(r.get(RS) == rsn for r in ch)):
              return {"kind": "glob_scope_parity", "source": src, "contract": cid, "checks": ch}
        if any(not any(r.get(EO) == V and r.get(RS) == "sim.desync_detected" for r in next(v for v in rl if v[ik] == "rx-sim-viol").get(IC, [])) for _, rl, ik in sides):
          return {"kind": "sim_violated_parity"}
      if lbl == "disjoint_empty" and any(not any(r.get(EO) == "inconclusive" and r.get(RS) == "migration.incomplete_scope" for r in next(v for v in rl if v[ik] == "rx-mig-ok").get(MC, [])) for _, rl, ik in sides):
        return {"kind": "external_receipt_parity", "pass": lbl}
      if ph == RL and any(bool(v["ok"]) != (exp_rel[v["id"]] and (cov_ok or v["id"] not in (*tgts.values(), "rx-anch-ok"))) for v in vs):
        return {"kind": "external_receipt_parity", "phase": ph}
  return None


def _check_d492_perm(ctx):
  dbin, tp, dv, prof, seal, cfg, approve = ctx
  root = tp / "d492"
  cd, pd, pp, cp = _setup(root, prof, seal, cfg)
  (root / "src").mkdir()
  mp = root / "src/mod.v"
  _wt(mp, "module mod\n")
  ch, dh = "sha256:" + hashlib.sha256(mp.read_bytes()).hexdigest(), "sha256:" + "d" * 64
  sdoc = {"schema": "drift.subject-manifest/1", "sources": {"src/mod.v": ch}, "lockfile_ref": H1, "toolchain": "v", "target": "linux", "features": [], "flags": [], "harness": "src/mod.v#h", "verifier_ref": H1}
  sref = "sha256:" + hashlib.sha256(dv.canonical_json(sdoc).encode()).hexdigest()
  sp = root / "subject.json"
  _wj(sp, {**sdoc, "subject_ref": sref})

  f_obs = "".join(_fblk(f"f{i}") for i in range(1, 8))
  digs = {c: (d := _mk_c(cd, pp, approve, c, ex, w=wr, r=wr, amt=amt), dv.dr1_ref(d)) for c, ex, wr, amt in (("d-sec", "", '["db#orders"]', "{ min = 100 }"), ("d-form", f_obs, '["db#orders"]', "100"), ("d-sim", "", '["db#orders"]', "100"), ("d-mig", "", '["db"]', "100"))}
  parsed = [dv.verify_contract_toml(cd / f"{c}.toml", pd) for c in sorted(digs)]
  by_id = {c["id"]: c for c in parsed}

  fr = lambda cmd: {"kind": "counterexample_witness", "command": cmd, "witness": {"when": {"op": "run"}, "then": {"status": 500}}}
  sr = lambda tag, amt=100, n=200: {"case": "c1", "witness": {"when": {"op": "run", "base_amt": amt}, "then": {"status": n, "tag": tag}}}
  fa, fb_, sa, sb = fr("cmd-a"), fr("cmd-b"), sr("a"), sr("b")
  (fd, f12), (sd, s12), (id_, i12), (md, m12) = digs["d-form"], digs["d-sec"], digs["d-sim"], digs["d-mig"]
  fb = lambda fid, d, am="", eqv=None, rp=None, **kw: _fdoc("d-form", d, fid, by_id["d-form"]["formal"][fid]["requirement_ref"], sref, **({"arithmetic_model": am} if am else {}), **({"equivalence": eqv} if eqv else {}), **({RP: rp} if rp else {}), **kw)
  sd_ = lambda d, out="passed", cov=None, tool="semgrep", rp=None: _sdoc("d-sec", d, out, cov, tool, **({RP: rp} if rp else {}))
  id__ = lambda s, d, pl=None, **kw: _idoc("d-sim", d, s, sref, pl, **kw)
  md_ = lambda d, mid, inc, *a: _mdoc("d-mig", d, mid, sref, inc, *a)
  ib = lambda sid, d, v: id__(sid, d, trajectory_stability={"horizon": 10.0, "max_abs_drift": v, "max_allowed_drift": 0.1, "non_finite_count": 0, "subnormal_count": 0, "forbid_subnormals": False})
  oc = lambda hz: {"grid_steps": [0.5, 0.25], "errors": [0.1, 0.025], "norm": "L2", "reference_kind": "exact_analytic", "roundoff_floor": 1e-12, "min_expected_order": 1.5, "horizon": hz}
  eq = lambda rel, tol, mt=None: {"reference_artifact_ref": H1, "compiled_artifact_ref": H2, "relation": rel, "method": "decision_diagram", "numerical_tolerance": tol, **({} if mt is None else {"max_allowed_tolerance": mt})}
  UWT, UE, AM64, AM32, MAT = "unitary_within_tolerance", "unitary_exact", "ieee754_binary64", "ieee754_binary32", "max_allowed_tolerance"
  SX, FX, IX, MX = ".security.json", ".formal.json", ".sim.json", ".migration.json"
  ie_ = lambda e, o: [{"epoch": e, "operation": o, "detail": "x,y"}]
  opq = {"code_snapshot": SNAP2, "subject_identity": "opaque_external"}

  st = lambda d, t, rp=None: sd_(d, tool=t, rp=rp)
  V1, EQ = ["v1"], "equivalence"
  triples = [
    ("s-dup", SX, [sd_(sd), sd_(sd, rp=sb), sd_(s12, rp=sa)]),
    ("s-mix", SX, [sd_(s12, V, ["src/a,b.v", "src/c.v"], "trivy"), sd_(sd, V, ["src/a,b.v", "src/c.v"], "trivy", sa), sd_(sd, P, ["src/a.v", "src/b,c.v"], "trivy")]),
    ("s-num", SX, [st(sd, "codeql", sr("a", 100, 18014398509481984)), st(sd, "codeql", sr("a", 100.0, 2**53 + 1)), st(sd, "codeql", sr("a", 100.0, 2**60))]),
    ("s-f24", SX, [st(sd, "bandit"), st(s12, "bandit", sr("a", 99, 2**-24)), st(sd, "bandit", sr("a", 100, 5.960464477539063))]),
    ("s-e7", SX, [st(sd, "gosec"), st(sd, "gosec", sr("a", 100, 5e-7)), st(s12, "gosec", sr("a", 100, 1e-7))]),
    ("f1", FX, [fb("f1", fd, AM64, domain_bounds={"loop_unwind": 2}), fb("f1", f12, AM64, rp=fb_, domain_bounds={"loop_unwind": 10}), fb("f1", fd, AM64, rp=fa, domain_bounds={"loop_unwind": 10})]),
    ("f2", FX, [fb("f2", fd, AM64), fb("f2", f12, AM32), fb("f2", fd, AM32)]),
    ("f3", FX, [fb("f3", fd, eqv=eq(UWT, 0.001, 0.01)), fb("f3", f12, eqv=eq(UWT, 0.0)), fb("f3", fd, eqv=eq(UWT, 0.0, 0.0))]),
    ("f4", FX, [fb("f4", fd, eqv=eq(UE, 0.0)), fb("f4", fd, eqv=eq(UE, 0.0, 0.0)), fb("f4", f12, eqv=eq(UE, 0.0))]),
    ("f5", FX, [fb("f5", fd, code_snapshot=SNAP2), fb("f5", f12, **opq), fb("f5", fd, **opq)]),
    ("f7", FX, [fb("f7", fd, source_digests={"src/mod.v": dh}), fb("f7", f12, source_digests={"src/mod.v": ch}, outcome=V), fb("f7", fd, rp=fa, source_digests={"src/mod.v": ch}, outcome=V)]),
    ("i1", IX, [ib("s1", id_, 0.01), ib("s1", i12, 0.02), ib("s1", id_, 0.02)]),
    ("i2", IX, [id__("s2", id_, ["os"], observed_convergence=oc(1.0)), id__("s2", id_, ["os\u001f"], observed_convergence=oc(1.0)), id__("s2", id_, ["os"], observed_convergence=oc(2.0))]),
    ("m1", MX, [md_(md, "m1", ie_("v1:a", "op"), V, V1), md_(m12, "m1", ie_("v1", "a:op"), V, V1), md_(md, "m1", ie_("v1", "a:op"), V, V1)]),
    ("m2", MX, [md_(md, "a\x00b", [], P, V1, "db#x", V1), md_(m12, "a\x00b", [], P, [" v1 "], "db#x", [" v1 "]), md_(md, "b", [], P, V1, "db#x\x00a", V1)]),
  ]
  flds = (("d-sec", SC), ("d-form", FC), ("d-sim", IC), ("d-mig", MC))
  fdigs, esub = {c: d[0] for c, d in digs.items()}, {"subject_ref": sref, "artifact_ref": sref, "sources": sdoc["sources"], "has_manifest": True}
  base = None
  for pi, perm in enumerate(itertools.permutations((0, 1, 2))):
    ev = root / f"ev-{pi}"
    ev.mkdir()
    _wrun(ev, fdigs, SNAP)
    _wj(ev / "f6.formal.json", fb("f6", fd, **opq))
    for tag, sfx, recs in triples:
      for slot, ri in enumerate(perm):
        _wj(ev / f"{tag}-{slot}{sfx}", recs[ri])
    g = _gate(dbin, cd, cp, ev, EX, True, sp)
    if g.returncode not in (0, 1) or not g.stdout.strip():
      return {"kind": "d492_perm_cli_error", "perm": perm, "cli_rc": g.returncode, "cli_stderr": g.stderr}
    cli = json.loads(g.stdout)
    vs = _eval(dv, parsed, cp, ev, EX, esub=esub, msrc=sdoc["sources"])
    if mm := dv.compare_gate_parity(cli, vs, all(v["ok"] for v in vs)):
      return {"kind": "d492_perm_gate_parity", "perm": perm, "mismatches": mm}
    cb, pb = {c["contract"]: c for c in cli["contracts"]}, {v["id"]: v for v in vs}
    cur = {}
    for cid, fld in flds:
      cr, pr = cb[cid].get(fld, []), json.loads(dv.canonical_json(pb[cid].get(fld, [])))
      if cr != pr:
        return {"kind": "d492_row_parity", "perm": perm, "contract": cid, "cli_rows": cr, "py_rows": pr}
      cur[cid] = cr
    if base is None:
      base = cur
    elif cur != base:
      return {"kind": "d492_perm_invariant", "perm": perm}

  assert base is not None
  RD = "reproducer_disposition"
  s0, s1, s2, s3, s4 = [[r for r in base["d-sec"] if r["tool"] == t] for t in ("semgrep", "trivy", "codeql", "bandit", "gosec")]
  f1, f2, f3, f4, f5, f6, f7 = [[r for r in base["d-form"] if r["formal_id"] == f"f{i}"] for i in range(1, 8)]
  i1, i2 = [[r for r in base["d-sim"] if r["simulation_id"] == s] for s in ("s1", "s2")]
  m0, m1, m2 = [[r for r in base["d-mig"] if r["resource"] == x] for x in ("db#orders", "db#x", "db#x\x00a")]
  for ok, tag in (
    (len(s0) == 1 and s0[0][DG] == s12 and s0[0][RP] == sa, "s-dup"),
    (len(s1) == 2 and s1[1].get(RP) == sa and s1[1][DG] == sd, "s-mix"),
    (len(s2) == 1 and s2[0].get(RD) == "bound_cex", "s-num"),
    (len(s3) == 1 and s3[0][DG] == sd and s3[0].get(RD) == "bound_cex", "s-f24"),
    (len(s4) == 1 and s4[0][DG] == s12, "s-e7"),
    (len(f1) == 2 and all("arithmetic_model" not in r for r in f1) and f1[1][DG] == fd and f1[1][RP] == fa, "f1"),
    (len(f2) == 2 and f2[0][DG] == fd, "f2"),
    (len(f3) == 2 and all(MAT in r[EQ] for r in f3), "f3"),
    (len(f4) == 1 and MAT not in f4[0][EQ] and f4[0][DG] == fd, "f4"),
    (len(f5) == 2 and {r["provenance"] for r in f5} == {"measured", "reused_subject"} and all(r[RS] == "formal.conflicting_receipts" for r in f5), "f5"),
    (len(f6) == 1 and f6[0][RS] == "subject.mismatch", "f6"),
    (len(f7) == 2 and any(r[EO] == V and r.get(RP) == fa for r in f7), "f7"),
    (len(i1) == 2 and i1[1][DG] == id_, "i1"),
    (len(i2) == 3 and all(r[RS] == "sim.conflicting_receipts" for r in i2), "i2"),
    (len(m0) == 2 and m0[0][DG] == md, "m1"),
    (len(m1) == 1 and m1[0][EO] == P and m1[0][DG] == md and len(m2) == 1 and m2[0][EO] == P, "m2"),
  ):
    if not ok:
      return {"kind": "d492_assert", "tag": tag, "rows": base}

  sh_s, sh_a = tp / "sh-s", tp / "sh-a"
  (sh_s / "src").mkdir(parents=True)
  _wt(sh_s / "src/mod.v", "module mod\n")
  scd, spd, spp, scp = _setup(sh_a, prof, seal, cfg)
  _wt(sh_a / "shadow.toml", f'schema = "drift.shadow-area/1"\nsource_root = "{sh_s}"\n')
  sdig = _mk_c(scd, spp, approve, "sh-d", _fblk("f1"))
  sp_ct = dv.verify_contract_toml(scd / "sh-d.toml", spd)
  sev = sh_a / "ev"
  sev.mkdir()
  _wrun(sev, {"sh-d": sdig}, SNAP)
  _wj(sev / "sh.formal.json", _fdoc("sh-d", sdig, "f1", sp_ct["formal"]["f1"]["requirement_ref"], H1, source_digests={"src/mod.v": dh}))
  sg = _gate(dbin, scd, scp, sev, EX, True)
  scli, svs = json.loads(sg.stdout), _eval(dv, [sp_ct], scp, sev, EX)
  if (mm := dv.compare_gate_parity(scli, svs, all(v["ok"] for v in svs))) or sg.returncode != 1 or "subject.candidate_mismatch" not in svs[0]["reasons"]:
    return {"kind": "shadow_dirty_parity", "cli_rc": sg.returncode, "mismatches": mm}
  return None


def run_receipt_parity_matrix(dbin, tp, dv, prof, seal, cfg, approve):
  ctx = (dbin, tp, dv, prof, seal, cfg, approve)
  for fn in (_check_telemetry_control_parity, _check_external_receipt_parity, _check_d492_perm):
    if (div := fn(ctx)) is not None:
      return div
  return None


if __name__ == "__main__":
  sd = Path(__file__).resolve().parent
  sys.path.insert(0, str(sd))
  import drift_verify as dvm
  import verdict_diff_fuzz as vdf

  with tempfile.TemporaryDirectory(prefix="drp-") as td:
    div = run_receipt_parity_matrix(sd.parent / ".build/drift", Path(td), dvm, vdf.PROFILE_TOML, vdf._seal_config, vdf._config_toml, vdf._approve_in_memory)
  if div is not None:
    print(json.dumps({"ok": False, "divergence": div}))
    sys.exit(1)
  print('{"ok": true, "suite": "verdict_receipt_parity"}')

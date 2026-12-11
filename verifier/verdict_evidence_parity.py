#!/usr/bin/env python3
"""CLI <-> MIT verifier parity matrix for open evidence/1 receipts and exports (D526)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
ROOT = SCRIPTS_DIR.parent
VECTORS_PATH = ROOT / "conformance" / "evidence" / "1" / "vectors.json"


def _run(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, env=env, capture_output=True, text=True)


def _setup_area(root: Path, prof: str, seal: Any, cfg: Any, approve: Any, *, green: bool = True) -> tuple[Path, Path, Path]:
    cd, pd, ev = root / ".drift/contracts", root / ".drift/profiles", root / "ev"
    for d in (cd, pd, ev):
        d.mkdir(parents=True, exist_ok=True)
    pp, cp = pd / "fuzz@1.toml", root / ".drift/config.toml"
    pp.write_text(prof, encoding="utf-8")
    cp.write_text(seal(cfg("verified", False)), encoding="utf-8")
    raw = (
        'drift = "0.3"\nid = "ev-probe"\nintent = "Evidence parity."\n\n'
        '[use]\nprofile = "fuzz@1"\n\n'
        '[scope]\nsurface = "ev"\nwrites = []\nreads = ["s"]\nindirect = "none"\n\n'
        '[cases.c1]\nat = ["unit"]\nwhen.op = "run"\nwhen.base_amt = 100\n'
        'then.status = 200\nthen.tag = "ok"\n'
    )
    sealed, dig = approve(raw, pp)
    (cd / "ev-probe.toml").write_text(sealed, encoding="utf-8")
    if green:
        rec = {
            "test": "T#ev", "contract": "ev-probe", "cases": ["c1"], "level": "unit",
            "outcome": "passed", "read": ["c1"], "digest": dig, "schema": "0.3", "capabilities": [],
        }
        (ev / "run.jsonl").write_text(json.dumps(rec, separators=(",", ":")) + "\n", encoding="utf-8")
        (ev / "run.meta.json").write_text(json.dumps({"version": 1, "classes": ["T"], "tests": ["T#ev"]}) + "\n", encoding="utf-8")
    else:
        (ev / "run.jsonl").write_text("", encoding="utf-8")
        (ev / "run.meta.json").write_text(json.dumps({"version": 1, "classes": [], "tests": []}) + "\n", encoding="utf-8")
    return cd, cp, ev


def _stage_vector_inputs(stage: Path, vdoc: dict[str, Any], inputs: list[dict[str, Any]]) -> tuple[list[Path], Path | None]:
    stage.mkdir(parents=True, exist_ok=True)
    receipts_meta = vdoc["receipts"]
    sshsigs = vdoc["sshsigs"]
    trust_roots = vdoc["trust_roots"]
    ev_files: list[Path] = []
    trust_path: Path | None = None
    for idx, inp in enumerate(inputs):
        rname = inp["receipt"]
        src = VECTORS_PATH.parent / receipts_meta[rname]["fixture"]
        dst = stage / f"{idx:02d}-{rname}.json"
        dst.write_bytes(src.read_bytes())
        ev_files.append(dst)
        sig_id = inp.get("signature_id")
        if sig_id:
            (stage / f"{idx:02d}-{rname}.json.sshsig").write_text(sshsigs[sig_id], encoding="utf-8")
        tr_label = inp.get("trust_root")
        if tr_label:
            trust_path = stage / f"trust-{tr_label}.signers"
            trust_path.write_text(trust_roots[tr_label], encoding="utf-8")
    return ev_files, trust_path


def run_evidence_v1_parity_matrix(
    drift_bin: Path,
    tp: Path,
    dv: Any,
    prof: str,
    seal: Any,
    cfg: Any,
    approve: Any,
) -> dict[str, Any] | None:
    if not VECTORS_PATH.is_file():
        return None
    vdoc = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    verifier = SCRIPTS_DIR / "drift_verify.py"
    free_env = {**os.environ, "DRIFT_EDITION": "free", "DRIFT_NO_OPS_LOG": "1", "DRIFT_NO_CACHE": "1"}

    cd, cp, ev = _setup_area(tp / "green-area", prof, seal, cfg, approve, green=True)
    base_args = [str(cd), "--config", str(cp), "--events", str(ev), "--json"]

    # 1. Legacy invariance: without --evidence-in/--evidence-out, no "evidence" key is emitted.
    c_leg = _run([str(drift_bin), "gate", *base_args], free_env)
    p_leg = _run([sys.executable, "-B", str(verifier), *base_args], free_env)
    if c_leg.returncode != 0 or p_leg.returncode != 0:
        return {"kind": "evidence_legacy_rc", "cli": c_leg.returncode, "py": p_leg.returncode, "stderr": c_leg.stderr + p_leg.stderr}
    cj_leg, pj_leg = json.loads(c_leg.stdout), json.loads(p_leg.stdout)
    if "evidence" in cj_leg or "evidence" in pj_leg:
        return {"kind": "evidence_legacy_leaked_key", "cli_keys": sorted(cj_leg), "py_keys": sorted(pj_leg)}
    if mm := dv.compare_gate_parity(cj_leg, pj_leg["contracts"], pj_leg["ok"]):
        return {"kind": "evidence_legacy_parity", "mismatches": mm}

    # 2. All positive/negative conformance vectors (excluding synthetic graph_only seam).
    for vec in vdoc["vectors"]:
        vname = vec["name"]
        for ridx, run in enumerate(vec["runs"]):
            if run.get("stage") == "graph_only":
                continue
            ev_files, trust_p = _stage_vector_inputs(tp / f"v-{vname}-{ridx}", vdoc, run["inputs"])
            extra: list[str] = []
            for ef in ev_files:
                extra += ["--evidence-in", str(ef)]
            if trust_p is not None:
                extra += ["--trust-root", str(trust_p)]
            if run.get("verify_time"):
                extra += ["--verify-time", str(run["verify_time"])]
            c_res = _run([str(drift_bin), "gate", *base_args, *extra], free_env)
            p_res = _run([sys.executable, "-B", str(verifier), *base_args, *extra], free_env)
            if c_res.returncode != 0 or p_res.returncode != 0:
                return {"kind": "evidence_vector_rc", "vector": vname, "run": ridx, "cli": c_res.returncode, "py": p_res.returncode, "cli_err": c_res.stderr, "py_err": p_res.stderr}
            cj, pj = json.loads(c_res.stdout), json.loads(p_res.stdout)
            if mm := dv.compare_gate_parity(cj, pj["contracts"], pj["ok"], evidence_doc=pj.get("evidence")):
                return {"kind": "evidence_vector_parity", "vector": vname, "run": ridx, "mismatches": mm}
            if cj.get("evidence") != pj.get("evidence"):
                return {"kind": "evidence_vector_exact", "vector": vname, "run": ridx, "cli": cj.get("evidence"), "py": pj.get("evidence")}

    # 3. Missing --evidence-in fails closed with exit 2 on both engines.
    miss = tp / "does-not-exist.json"
    c_miss = _run([str(drift_bin), "gate", *base_args, "--evidence-in", str(miss)], free_env)
    p_miss = _run([sys.executable, "-B", str(verifier), *base_args, "--evidence-in", str(miss)], free_env)
    if c_miss.returncode != 2 or p_miss.returncode != 2:
        return {"kind": "evidence_missing_input_rc", "cli": c_miss.returncode, "py": p_miss.returncode}

    # 4. --evidence-out produces byte-identical drift.gate@1 JSONL and re-ingests as unsigned advisory.
    out_c, out_p = tp / "out-cli.jsonl", tp / "out-py.jsonl"
    vt = "2026-12-08T12:00:00Z"
    c_exp = _run([str(drift_bin), "gate", *base_args, "--evidence-out", str(out_c), "--verify-time", vt], free_env)
    p_exp = _run([sys.executable, "-B", str(verifier), *base_args, "--evidence-out", str(out_p), "--verify-time", vt], free_env)
    if c_exp.returncode != 0 or p_exp.returncode != 0:
        return {"kind": "evidence_export_rc", "cli": c_exp.returncode, "py": p_exp.returncode, "cli_err": c_exp.stderr, "py_err": p_exp.stderr}
    if out_c.read_bytes() != out_p.read_bytes():
        return {"kind": "evidence_export_bytes", "cli": out_c.read_text("utf-8"), "py": out_p.read_text("utf-8")}
    c_re = _run([str(drift_bin), "gate", *base_args, "--evidence-in", str(out_c)], free_env)
    p_re = _run([sys.executable, "-B", str(verifier), *base_args, "--evidence-in", str(out_p)], free_env)
    if c_re.returncode != 0 or p_re.returncode != 0:
        return {"kind": "evidence_reingest_rc", "cli": c_re.returncode, "py": p_re.returncode}
    cj_re, pj_re = json.loads(c_re.stdout), json.loads(p_re.stdout)
    if cj_re.get("evidence") != pj_re.get("evidence") or cj_re["evidence"]["advisory"] != 1:
        return {"kind": "evidence_reingest_parity", "cli": cj_re.get("evidence"), "py": pj_re.get("evidence")}

    # 5. Red native gate + admissible signed evidence/1 MUST remain red (never promotes proof).
    rcd, rcp, rev = _setup_area(tp / "red-area", prof, seal, cfg, approve, green=False)
    red_args = [str(rcd), "--config", str(rcp), "--events", str(rev), "--json"]
    ev_ok, tr_ok = _stage_vector_inputs(tp / "v-red-admissible", vdoc, vdoc["vectors"][0]["runs"][1]["inputs"])
    c_red = _run([str(drift_bin), "gate", *red_args, "--evidence-in", str(ev_ok[0]), "--trust-root", str(tr_ok)], free_env)
    p_red = _run([sys.executable, "-B", str(verifier), *red_args, "--evidence-in", str(ev_ok[0]), "--trust-root", str(tr_ok)], free_env)
    if c_red.returncode != 1 or p_red.returncode != 1:
        return {"kind": "evidence_red_non_promotion_rc", "cli": c_red.returncode, "py": p_red.returncode}
    cj_red, pj_red = json.loads(c_red.stdout), json.loads(p_red.stdout)
    if cj_red.get("ok") is not False or pj_red.get("ok") is not False:
        return {"kind": "evidence_red_promoted", "cli": cj_red.get("ok"), "py": pj_red.get("ok")}
    if mm := dv.compare_gate_parity(cj_red, pj_red["contracts"], pj_red["ok"], evidence_doc=pj_red.get("evidence")):
        return {"kind": "evidence_red_parity", "mismatches": mm}

    # 6. Countergreen alignment parity: non-positive unresolved_policy vs rejected universal quantifier.
    cg_base = json.loads((VECTORS_PATH.parent / "fixtures/valid_countergreen_replay.json").read_text("utf-8"))
    cg_np = json.loads(json.dumps(cg_base))
    cg_np["result"].update(replay_status="baseline_stable", semantic_status="unresolved_policy")
    cg_bad = json.loads(json.dumps(cg_base))
    cg_bad["subject"]["scope"]["quantifier"] = "universal"
    cg_batch = tp / "cg-align-parity.jsonl"
    cg_batch.write_text(json.dumps(cg_np) + "\n" + json.dumps(cg_bad) + "\n", encoding="utf-8")
    c_cg = _run([str(drift_bin), "gate", *base_args, "--evidence-in", str(cg_batch)], free_env)
    p_cg = _run([sys.executable, "-B", str(verifier), *base_args, "--evidence-in", str(cg_batch)], free_env)
    if c_cg.returncode != 0 or p_cg.returncode != 0:
        return {"kind": "evidence_cg_align_rc", "cli": c_cg.returncode, "py": p_cg.returncode}
    cj_cg, pj_cg = json.loads(c_cg.stdout), json.loads(p_cg.stdout)
    if cj_cg.get("evidence") != pj_cg.get("evidence") or cj_cg["evidence"]["advisory"] != 1 or cj_cg["evidence"]["rejected"] != 1:
        return {"kind": "evidence_cg_align_parity", "cli": cj_cg.get("evidence"), "py": pj_cg.get("evidence")}

    # 7. drift.challenge@1 (D528) signed admissible + aborted + red-gate non-promotion parity.
    chg_dir = ROOT / "conformance" / "challenge" / "fixtures"
    if (chg_dir / "receipt_valid.json").is_file():
        chg_tr = chg_dir / "trust_independent.signers"
        for label, g_args, want_rc, rec_name, want_disp in (
            ("chg_valid", base_args, 0, "receipt_valid.json", "admissible"),
            ("chg_aborted", base_args, 0, "receipt_aborted.json", "advisory"),
            ("chg_red_non_promote", red_args, 1, "receipt_valid.json", "admissible"),
        ):
            rec_p = chg_dir / rec_name
            c_ch = _run([str(drift_bin), "gate", *g_args, "--evidence-in", str(rec_p), "--trust-root", str(chg_tr)], free_env)
            p_ch = _run([sys.executable, "-B", str(verifier), *g_args, "--evidence-in", str(rec_p), "--trust-root", str(chg_tr)], free_env)
            if c_ch.returncode != want_rc or p_ch.returncode != want_rc:
                return {"kind": f"{label}_rc", "cli": c_ch.returncode, "py": p_ch.returncode}
            cj_ch, pj_ch = json.loads(c_ch.stdout), json.loads(p_ch.stdout)
            if cj_ch.get("evidence") != pj_ch.get("evidence") or cj_ch["evidence"]["receipts"][0]["disposition"] != want_disp:
                return {"kind": f"{label}_parity", "cli": cj_ch.get("evidence"), "py": pj_ch.get("evidence")}
            if mm := dv.compare_gate_parity(cj_ch, pj_ch["contracts"], pj_ch["ok"], evidence_doc=pj_ch.get("evidence")):
                return {"kind": f"{label}_gate_parity", "mismatches": mm}
        # Integral JSON float (105.0) vs non-integral float (105.5) V<->MIT parity probe
        raw_v = (chg_dir / "receipt_valid.json").read_text("utf-8")
        fi_batch = tp / "chg-float-int.jsonl"
        fi_batch.write_text(
            raw_v.replace('"round":105', '"round":105.0')
            + raw_v.replace('"round":105', '"round":105.5')
            + raw_v.replace('"round":105', '"round":true'),
            encoding="utf-8",
        )
        c_fi = _run([str(drift_bin), "gate", *base_args, "--evidence-in", str(fi_batch)], free_env)
        p_fi = _run([sys.executable, "-B", str(verifier), *base_args, "--evidence-in", str(fi_batch)], free_env)
        if c_fi.returncode != 0 or p_fi.returncode != 0:
            return {"kind": "chg_float_int_rc", "cli": c_fi.returncode, "py": p_fi.returncode}
        cj_fi, pj_fi = json.loads(c_fi.stdout), json.loads(p_fi.stdout)
        if cj_fi.get("evidence") != pj_fi.get("evidence") or cj_fi["evidence"]["advisory"] != 1 or cj_fi["evidence"]["rejected"] != 2:
            return {"kind": "chg_float_int_parity", "cli": cj_fi.get("evidence"), "py": pj_fi.get("evidence")}

    # 8. drift.tombstone@1 (D531) signed compliant + advisory shared-auth + rollback violation + universal rejection + float-int parity.
    tomb_dir = ROOT / "conformance" / "tombstone"
    if (tomb_dir / "receipt_compliant.json").is_file():
        tomb_tr = tomb_dir / "trust_root.allowed_signers"
        for label, g_args, want_rc, rec_name, want_disp in (
            ("tomb_compliant", base_args, 0, "receipt_compliant.json", "admissible"),
            ("tomb_advisory_shared", base_args, 0, "receipt_advisory_shared_auth.json", "advisory"),
            ("tomb_rollback_violated", base_args, 0, "receipt_rollback_violated.json", "advisory"),
            ("tomb_universal_invalid", base_args, 0, "receipt_universal_invalid.json", "rejected"),
            ("tomb_red_non_promote", red_args, 1, "receipt_compliant.json", "admissible"),
        ):
            rec_p = tomb_dir / rec_name
            c_tb = _run([str(drift_bin), "gate", *g_args, "--evidence-in", str(rec_p), "--trust-root", str(tomb_tr), "--verify-time", "20261210010500Z"], free_env)
            p_tb = _run([sys.executable, "-B", str(verifier), *g_args, "--evidence-in", str(rec_p), "--trust-root", str(tomb_tr), "--verify-time", "20261210010500Z"], free_env)
            if c_tb.returncode != want_rc or p_tb.returncode != want_rc:
                return {"kind": f"{label}_rc", "cli": c_tb.returncode, "py": p_tb.returncode}
            cj_tb, pj_tb = json.loads(c_tb.stdout), json.loads(p_tb.stdout)
            if cj_tb.get("evidence") != pj_tb.get("evidence") or cj_tb["evidence"]["receipts"][0]["disposition"] != want_disp:
                return {"kind": f"{label}_parity", "cli": cj_tb.get("evidence"), "py": pj_tb.get("evidence")}
            if mm := dv.compare_gate_parity(cj_tb, pj_tb["contracts"], pj_tb["ok"], evidence_doc=pj_tb.get("evidence")):
                return {"kind": f"{label}_gate_parity", "mismatches": mm}
        raw_t = json.dumps(json.loads((tomb_dir / "receipt_compliant.json").read_text("utf-8")), separators=(",", ":"))
        tfi = tp / "tomb-float-int.jsonl"
        tfi.write_text(
            raw_t.replace('"list_epoch":2', '"list_epoch":2.0') + "\n"
            + raw_t.replace('"list_epoch":2', '"list_epoch":2.5') + "\n"
            + raw_t.replace('"list_epoch":2', '"list_epoch":true') + "\n",
            encoding="utf-8",
        )
        c_tf = _run([str(drift_bin), "gate", *base_args, "--evidence-in", str(tfi), "--verify-time", "20261210010500Z"], free_env)
        p_tf = _run([sys.executable, "-B", str(verifier), *base_args, "--evidence-in", str(tfi), "--verify-time", "20261210010500Z"], free_env)
        if c_tf.returncode != 0 or p_tf.returncode != 0:
            return {"kind": "tomb_float_int_rc", "cli": c_tf.returncode, "py": p_tf.returncode}
        cj_tf, pj_tf = json.loads(c_tf.stdout), json.loads(p_tf.stdout)
        if cj_tf.get("evidence") != pj_tf.get("evidence") or cj_tf["evidence"]["advisory"] != 1 or cj_tf["evidence"]["rejected"] != 2:
            return {"kind": "tomb_float_int_parity", "cli": cj_tf.get("evidence"), "py": pj_tf.get("evidence")}

    # 9. drift.effect@1 (D534) signed verified + denied/shared/out-of-order/loss + universal rejection + red-gate non-promotion + float-int parity.
    wit_dir = ROOT / "conformance" / "witness"
    if (wit_dir / "receipt_verified.json").is_file():
        wit_tr = wit_dir / "trust_root.allowed_signers"
        for label, g_args, want_rc, rec_name, want_disp in (
            ("wit_verified", base_args, 0, "receipt_verified.json", "admissible"),
            ("wit_denied", base_args, 0, "receipt_sink_denied.json", "advisory"),
            ("wit_origin_shared", base_args, 0, "receipt_origin_shared.json", "advisory"),
            ("wit_out_of_order", base_args, 0, "receipt_out_of_order.json", "advisory"),
            ("wit_obs_lost", base_args, 0, "receipt_observability_lost.json", "advisory"),
            ("wit_universal_invalid", base_args, 0, "receipt_universal_invalid.json", "rejected"),
            ("wit_red_non_promote", red_args, 1, "receipt_verified.json", "admissible"),
        ):
            rec_p = wit_dir / rec_name
            c_wt = _run([str(drift_bin), "gate", *g_args, "--evidence-in", str(rec_p), "--trust-root", str(wit_tr), "--verify-time", "20261210020500Z"], free_env)
            p_wt = _run([sys.executable, "-B", str(verifier), *g_args, "--evidence-in", str(rec_p), "--trust-root", str(wit_tr), "--verify-time", "20261210020500Z"], free_env)
            if c_wt.returncode != want_rc or p_wt.returncode != want_rc:
                return {"kind": f"{label}_rc", "cli": c_wt.returncode, "py": p_wt.returncode}
            cj_wt, pj_wt = json.loads(c_wt.stdout), json.loads(p_wt.stdout)
            if cj_wt.get("evidence") != pj_wt.get("evidence") or cj_wt["evidence"]["receipts"][0]["disposition"] != want_disp:
                return {"kind": f"{label}_parity", "cli": cj_wt.get("evidence"), "py": pj_wt.get("evidence")}
            if mm := dv.compare_gate_parity(cj_wt, pj_wt["contracts"], pj_wt["ok"], evidence_doc=pj_wt.get("evidence")):
                return {"kind": f"{label}_gate_parity", "mismatches": mm}
        raw_w = json.dumps(json.loads((wit_dir / "receipt_verified.json").read_text("utf-8")), separators=(",", ":"))
        wfi = tp / "wit-float-int.jsonl"
        wfi.write_text(
            raw_w.replace('"epoch":2', '"epoch":2.0') + "\n"
            + raw_w.replace('"epoch":2', '"epoch":2.5') + "\n"
            + raw_w.replace('"epoch":2', '"epoch":true') + "\n",
            encoding="utf-8",
        )
        c_wf = _run([str(drift_bin), "gate", *base_args, "--evidence-in", str(wfi), "--verify-time", "20261210020500Z"], free_env)
        p_wf = _run([sys.executable, "-B", str(verifier), *base_args, "--evidence-in", str(wfi), "--verify-time", "20261210020500Z"], free_env)
        if c_wf.returncode != 0 or p_wf.returncode != 0:
            return {"kind": "wit_float_int_rc", "cli": c_wf.returncode, "py": p_wf.returncode}
        cj_wf, pj_wf = json.loads(c_wf.stdout), json.loads(p_wf.stdout)
        if cj_wf.get("evidence") != pj_wf.get("evidence") or cj_wf["evidence"]["advisory"] != 1 or cj_wf["evidence"]["rejected"] != 2:
            return {"kind": "wit_float_int_parity", "cli": cj_wf.get("evidence"), "py": pj_wf.get("evidence")}

    # 10. drift.conservation@1 (D535) signed balanced vs unsigned/imbalanced/sketch advisory + universal rejection + red-gate non-promotion + float-int parity.
    cons_dir = ROOT / "conformance" / "conservation"
    if (cons_dir / "receipt_balanced.json").is_file():
        cons_tr = cons_dir / "trust_root.allowed_signers"
        for label, g_args, want_rc, rec_name, want_disp in (
            ("cons_balanced", base_args, 0, "receipt_balanced.json", "admissible"),
            ("cons_unsigned", base_args, 0, "receipt_balanced_unsigned.json", "advisory"),
            ("cons_retry", base_args, 0, "receipt_retry_balanced.json", "admissible"),
            ("cons_comp", base_args, 0, "receipt_compensated_balanced.json", "admissible"),
            ("cons_missing", base_args, 0, "receipt_missing_item.json", "advisory"),
            ("cons_unit", base_args, 0, "receipt_unit_mismatch.json", "advisory"),
            ("cons_epoch", base_args, 0, "receipt_epoch_mismatch.json", "advisory"),
            ("cons_counterparty", base_args, 0, "receipt_counterparty_mismatch.json", "advisory"),
            ("cons_sketch", base_args, 0, "receipt_sketch_unverified.json", "advisory"),
            ("cons_universal", base_args, 0, "receipt_universal_invalid.json", "rejected"),
            ("cons_red_non_promote", red_args, 1, "receipt_balanced.json", "admissible"),
        ):
            rec_p = cons_dir / rec_name
            c_cs = _run([str(drift_bin), "gate", *g_args, "--evidence-in", str(rec_p), "--trust-root", str(cons_tr), "--verify-time", "20261210030000Z"], free_env)
            p_cs = _run([sys.executable, "-B", str(verifier), *g_args, "--evidence-in", str(rec_p), "--trust-root", str(cons_tr), "--verify-time", "20261210030000Z"], free_env)
            if c_cs.returncode != want_rc or p_cs.returncode != want_rc:
                return {"kind": f"{label}_rc", "cli": c_cs.returncode, "py": p_cs.returncode}
            cj_cs, pj_cs = json.loads(c_cs.stdout), json.loads(p_cs.stdout)
            if cj_cs.get("evidence") != pj_cs.get("evidence") or cj_cs["evidence"]["receipts"][0]["disposition"] != want_disp:
                return {"kind": f"{label}_parity", "cli": cj_cs.get("evidence"), "py": pj_cs.get("evidence")}
            if mm := dv.compare_gate_parity(cj_cs, pj_cs["contracts"], pj_cs["ok"], evidence_doc=pj_cs.get("evidence")):
                return {"kind": f"{label}_gate_parity", "mismatches": mm}
        raw_c = json.dumps(json.loads((cons_dir / "receipt_balanced.json").read_text("utf-8")), separators=(",", ":"))
        cfi = tp / "cons-float-int.jsonl"
        cfi.write_text(
            raw_c.replace('"epoch":2', '"epoch":2.0') + "\n"
            + raw_c.replace('"epoch":2', '"epoch":2.5') + "\n"
            + raw_c.replace('"epoch":2', '"epoch":true') + "\n",
            encoding="utf-8",
        )
        c_cf = _run([str(drift_bin), "gate", *base_args, "--evidence-in", str(cfi), "--verify-time", "20261210030000Z"], free_env)
        p_cf = _run([sys.executable, "-B", str(verifier), *base_args, "--evidence-in", str(cfi), "--verify-time", "20261210030000Z"], free_env)
        if c_cf.returncode != 0 or p_cf.returncode != 0:
            return {"kind": "cons_float_int_rc", "cli": c_cf.returncode, "py": p_cf.returncode}
        cj_cf, pj_cf = json.loads(c_cf.stdout), json.loads(p_cf.stdout)
        if cj_cf.get("evidence") != pj_cf.get("evidence") or cj_cf["evidence"]["advisory"] != 1 or cj_cf["evidence"]["rejected"] != 2:
            return {"kind": "cons_float_int_parity", "cli": cj_cf.get("evidence"), "py": pj_cf.get("evidence")}

    # 11. drift.recovery@1 (D536) signed recovered + false_ack/interrupted/uncovered/shared advisory + universal rejection + red-gate non-promotion + float-int parity.
    blk_dir = ROOT / "conformance" / "blackout"
    if (blk_dir / "receipt_recovered.json").is_file():
        blk_tr = blk_dir / "trust_root.allowed_signers"
        for label, g_args, want_rc, rec_name, want_disp in (
            ("blk_recovered", base_args, 0, "receipt_recovered.json", "admissible"),
            ("blk_false_ack", base_args, 0, "receipt_false_ack.json", "advisory"),
            ("blk_interrupted", base_args, 0, "receipt_interrupted.json", "advisory"),
            ("blk_uncovered", base_args, 0, "receipt_uncovered_domain.json", "advisory"),
            ("blk_shared_oracle", base_args, 0, "receipt_shared_oracle.json", "advisory"),
            ("blk_universal", base_args, 0, "receipt_universal_invalid.json", "rejected"),
            ("blk_red_non_promote", red_args, 1, "receipt_recovered.json", "admissible"),
        ):
            rec_p = blk_dir / rec_name
            c_bk = _run([str(drift_bin), "gate", *g_args, "--evidence-in", str(rec_p), "--trust-root", str(blk_tr), "--verify-time", "20261210040500Z"], free_env)
            p_bk = _run([sys.executable, "-B", str(verifier), *g_args, "--evidence-in", str(rec_p), "--trust-root", str(blk_tr), "--verify-time", "20261210040500Z"], free_env)
            if c_bk.returncode != want_rc or p_bk.returncode != want_rc:
                return {"kind": f"{label}_rc", "cli": c_bk.returncode, "py": p_bk.returncode}
            cj_bk, pj_bk = json.loads(c_bk.stdout), json.loads(p_bk.stdout)
            if cj_bk.get("evidence") != pj_bk.get("evidence") or cj_bk["evidence"]["receipts"][0]["disposition"] != want_disp:
                return {"kind": f"{label}_parity", "cli": cj_bk.get("evidence"), "py": pj_bk.get("evidence")}
            if mm := dv.compare_gate_parity(cj_bk, pj_bk["contracts"], pj_bk["ok"], evidence_doc=pj_bk.get("evidence")):
                return {"kind": f"{label}_gate_parity", "mismatches": mm}
        raw_b = json.dumps(json.loads((blk_dir / "receipt_recovered.json").read_text("utf-8")), separators=(",", ":"))
        bfi = tp / "blk-float-int.jsonl"
        bfi.write_text(
            raw_b.replace('"acked_count":3', '"acked_count":3.0') + "\n"
            + raw_b.replace('"acked_count":3', '"acked_count":3.5') + "\n"
            + raw_b.replace('"acked_count":3', '"acked_count":true') + "\n",
            encoding="utf-8",
        )
        c_bf = _run([str(drift_bin), "gate", *base_args, "--evidence-in", str(bfi), "--verify-time", "20261210040500Z"], free_env)
        p_bf = _run([sys.executable, "-B", str(verifier), *base_args, "--evidence-in", str(bfi), "--verify-time", "20261210040500Z"], free_env)
        if c_bf.returncode != 0 or p_bf.returncode != 0:
            return {"kind": "blk_float_int_rc", "cli": c_bf.returncode, "py": p_bf.returncode}
        cj_bf, pj_bf = json.loads(c_bf.stdout), json.loads(p_bf.stdout)
        if cj_bf.get("evidence") != pj_bf.get("evidence") or cj_bf["evidence"]["advisory"] != 1 or cj_bf["evidence"]["rejected"] != 2:
            return {"kind": "blk_float_int_parity", "cli": cj_bf.get("evidence"), "py": pj_bf.get("evidence")}
    return None

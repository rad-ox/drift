#!/usr/bin/env python3
"""Formal verification obligations ([formal.<id>], drift.formal-receipt/1, QCEC, Gappa)."""

from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path
from typing import Any, Callable

from drift_verify_base import (
    DIGEST_RE,
    ID_RE,
    SHA256_REF_RE,
    SNAPSHOT_RE,
    _check_receipt_scope_cases,
    _cov_matches,
    _finite_json,
    _req_str,
    _valid_rel_scope,
    collect_receipt_files,
    reduce_receipt_groups,
)
from drift_verify_sim import _check_utf8, _lp, _lpf, _lpm, _lps, _norm_repro, _put_best

SEC_OUTCOMES = frozenset(("passed", "violated", "inconclusive"))
FORMAL_VERIFIERS = frozenset(("kani", "loom", "tlc", "cbmc", "alloy", "spin", "shuttle", "stateright", "dafny", "qcec", "gappa"))
FORMAL_EVIDENCES = {"sampled_exploration": 1, "bounded_exhaustive": 2, "deductive": 3}
FORMAL_COMPLETIONS = frozenset(("proven", "exhausted_within_bounds", "sampled_budget_met", "truncated_unwind", "truncated_oom", "truncated_timeout"))
FORMAL_LINKAGES = frozenset(("in_code_harness", "conformance_traced", "declared_model"))
FORMAL_BOUND_KEYS = frozenset(("loop_unwind", "max_preemptions", "max_steps", "max_threads", "input_bytes", "qubits", "ansatz_layers", "circuit_depth"))
FORMAL_KEYS = frozenset((
    "schema", "contract", "digest", "formal_id", "requirement_ref", "verifier", "verifier_ref",
    "subject_ref", "subject_identity", "execution_determinism", "code_snapshot", "covered_scope",
    "cases", "verified_properties", "evidence_kind", "completion", "linkage", "harness",
    "domain_bounds", "cover_checks", "fairness", "assumptions", "source_digests",
    "arithmetic_model", "equivalence", "reproducer", "outcome",
))


_norm_eq = lambda eq: {"compiled_artifact_ref": eq["compiled_artifact_ref"], "method": eq["method"], "numerical_tolerance": float(eq["numerical_tolerance"]), "reference_artifact_ref": eq["reference_artifact_ref"], "relation": eq["relation"], **({"max_allowed_tolerance": float(eq.get("max_allowed_tolerance", 0.0))} if (float(eq.get("max_allowed_tolerance", 0.0)) > 0.0 or eq["relation"] == "unitary_within_tolerance") else {})}


def _formal_identity_key(r: dict[str, Any]) -> str:
    eq = r.get("equivalence")
    return "".join((
        _lp(r["formal_id"]), _lp(r["requirement_ref"]), _lp(r["verifier"]), _lp(r["verifier_ref"]), _lp(r["subject_ref"]), _lp(r["subject_identity"]), _lp(r["execution_determinism"]), _lp(r["code_snapshot"]),
        _lps(r["covered_scope"]), _lps(r["cases"]), _lps(r["verified_properties"]), _lp(r["evidence_kind"]), _lp(r["completion"]), _lp(r["linkage"]), _lp(r.get("harness", "")),
        _lpm(r.get("domain_bounds") or {}), _lpm(r.get("cover_checks") or {}), _lp(r.get("fairness", "")), _lps(r.get("assumptions") or ()), _lpm(r.get("source_digests") or {}), _lp(r.get("arithmetic_model", "")),
        ("1" + _lp(eq["reference_artifact_ref"]) + _lp(eq["compiled_artifact_ref"]) + _lp(eq["relation"]) + _lp(eq["method"]) + _lpf(eq["numerical_tolerance"]) + _lpf(eq.get("max_allowed_tolerance", 0.0))) if isinstance(eq, dict) else "0",
        _lp(r["outcome"]),
    ))


def load_formal_receipts_impl(events_paths: list[Path], decode_fn: Callable[[str], Any]) -> tuple[list[dict[str, Any]], list[str]]:
    out, errs = [], []
    for ff in collect_receipt_files(events_paths, ".formal.json"):
        try:
            doc = decode_fn(ff.read_text(encoding="utf-8"))
            if _check_utf8(doc) or not isinstance(doc, dict) or any(k not in FORMAL_KEYS for k in doc) or doc.get("schema") != "drift.formal-receipt/1":
                raise ValueError("formal_keys")
            cid, dig, fid, rref = _req_str(doc, "contract"), _req_str(doc, "digest"), _req_str(doc, "formal_id"), _req_str(doc, "requirement_ref")
            ver, vref, sref = _req_str(doc, "verifier"), _req_str(doc, "verifier_ref"), _req_str(doc, "subject_ref")
            sid, edet, csnap = _req_str(doc, "subject_identity"), _req_str(doc, "execution_determinism"), _req_str(doc, "code_snapshot")
            evk, comp, lnk, outc = _req_str(doc, "evidence_kind"), _req_str(doc, "completion"), _req_str(doc, "linkage"), _req_str(doc, "outcome")
            if not ID_RE.match(cid) or not DIGEST_RE.match(dig) or not ID_RE.match(fid) or not re.fullmatch(r"(?:dr1|dr2r):sha256:[0-9a-f]{64}", rref) or ver not in FORMAL_VERIFIERS or not SHA256_REF_RE.match(vref) or not SHA256_REF_RE.match(sref) or sid not in ("pinned", "opaque_external") or edet not in ("bitwise", "statistical") or not SNAPSHOT_RE.match(csnap) or evk not in FORMAL_EVIDENCES or comp not in FORMAL_COMPLETIONS or lnk not in FORMAL_LINKAGES or outc not in SEC_OUTCOMES:
                raise ValueError("formal_fields")
            cov, cs, vps = doc.get("covered_scope"), doc.get("cases"), doc.get("verified_properties")
            _check_receipt_scope_cases(cov, cs)
            if not isinstance(vps, list) or not vps or not all(isinstance(x, str) and bool(re.fullmatch(r"[a-z][a-z0-9_-]*", x)) for x in vps):
                raise ValueError("verified_properties")
            harn = _req_str(doc, "harness") if "harness" in doc else ""
            if harn and (not _valid_rel_scope(harn) or "#" not in harn):
                raise ValueError("harness")
            db, cc = doc.get("domain_bounds") or {}, doc.get("cover_checks") or {}
            if "domain_bounds" in doc and (not isinstance(db, dict) or not db or any(k not in FORMAL_BOUND_KEYS or not isinstance(v, int) or isinstance(v, bool) or v < 1 for k, v in db.items())):
                raise ValueError("domain_bounds")
            if "cover_checks" in doc and (not isinstance(cc, dict) or not cc or any(not isinstance(k, str) or not k.strip() or v not in ("satisfied", "unsatisfied", "unreachable") for k, v in cc.items())):
                raise ValueError("cover_checks")
            fair = _req_str(doc, "fairness") if "fairness" in doc else ""
            if fair and fair not in ("none", "weak", "strong"):
                raise ValueError("fairness")
            amod = _req_str(doc, "arithmetic_model") if "arithmetic_model" in doc else ""
            if amod and amod not in ("ieee754_binary64", "ieee754_binary32", "int_bounded", "real_exact"):
                raise ValueError("arithmetic_model")
            assump, sdigs = doc.get("assumptions") or [], doc.get("source_digests") or {}
            if "assumptions" in doc and (not isinstance(assump, list) or not all(isinstance(x, str) and x.strip() for x in assump)):
                raise ValueError("assumptions")
            if "source_digests" in doc and (not isinstance(sdigs, dict) or not sdigs or any(not _valid_rel_scope(sp) or "#" in sp or not isinstance(sh, str) or not SHA256_REF_RE.match(sh) for sp, sh in sdigs.items())):
                raise ValueError("source_digests")
            eq_m = doc.get("equivalence")
            if "equivalence" in doc:
                if not isinstance(eq_m, dict) or any(k not in ("reference_artifact_ref", "compiled_artifact_ref", "relation", "method", "numerical_tolerance", "max_allowed_tolerance") for k in eq_m) or not SHA256_REF_RE.match(str(eq_m.get("reference_artifact_ref", ""))) or not SHA256_REF_RE.match(str(eq_m.get("compiled_artifact_ref", ""))) or eq_m.get("relation") not in ("unitary_exact", "unitary_up_to_global_phase", "unitary_within_tolerance") or eq_m.get("method") not in ("decision_diagram", "zx_calculus", "stabilizer", "random_simulation") or isinstance(eq_m.get("numerical_tolerance"), bool) or not isinstance(eq_m.get("numerical_tolerance"), (int, float)) or not math.isfinite(float(eq_m["numerical_tolerance"])) or float(eq_m["numerical_tolerance"]) < 0.0 or ("max_allowed_tolerance" in eq_m and (isinstance(eq_m.get("max_allowed_tolerance"), bool) or not isinstance(eq_m.get("max_allowed_tolerance"), (int, float)) or not math.isfinite(float(eq_m["max_allowed_tolerance"])) or float(eq_m["max_allowed_tolerance"]) < 0.0)):
                    raise ValueError("equivalence")
            if "reproducer" in doc and (not isinstance(raw_r := doc["reproducer"], dict) or any(k not in ("kind", "command", "witness", "artifact_path") for k in raw_r) or raw_r.get("kind") != "counterexample_witness" or not isinstance(raw_r.get("command"), str) or not raw_r["command"].strip() or not isinstance(w := raw_r.get("witness"), dict) or set(w) != {"when", "then"} or not isinstance(w.get("when"), dict) or not isinstance(w.get("then"), dict)):
                raise ValueError("reproducer")
            repro = _norm_repro(doc["reproducer"]) if "reproducer" in doc else None
            out.append({"schema": "drift.formal-receipt/1", "contract": cid, "digest": dig, "formal_id": fid, "requirement_ref": rref, "verifier": ver, "verifier_ref": vref, "subject_ref": sref, "subject_identity": sid, "execution_determinism": edet, "code_snapshot": csnap, "covered_scope": sorted(set(cov)), "cases": sorted(set(cs)), "verified_properties": sorted(set(vps)), "evidence_kind": evk, "completion": comp, "linkage": lnk, "harness": harn, "domain_bounds": dict(db), "cover_checks": dict(cc), "fairness": fair, "assumptions": sorted(set(assump)), "source_digests": dict(sdigs), **({"arithmetic_model": amod} if amod else {}), **({"equivalence": _norm_eq(eq_m)} if eq_m else {}), "reproducer": repro, "outcome": outc})
        except Exception as exc:
            errs.append(f"{ff.name}: {exc}")
    return out, errs


def validate_formal_equivalence_core(rec: dict[str, Any], ob_ver: str, ob_pkind: str, ob_minev: str, raw_cases: dict[str, Any]) -> str:
    db = rec.get("domain_bounds") or {}
    for cid in rec.get("cases", ()):
        wm = (raw_cases.get(cid) or {}).get("when") if isinstance(raw_cases.get(cid), dict) else None
        if isinstance(wm, dict):
            for bk in FORMAL_BOUND_KEYS:
                wv = wm.get(bk)
                if isinstance(wv, dict) and "eq" in wv:
                    wv = wv["eq"]
                if isinstance(wv, int) and not isinstance(wv, bool) and wv >= 1 and int(db.get(bk, 0)) < wv:
                    return "formal.bound_insufficient"
    if ob_ver == "gappa" and rec.get("arithmetic_model") not in ("ieee754_binary64", "ieee754_binary32"):
        return "formal.arithmetic_model_mismatch"
    eq = rec.get("equivalence")
    if not (ob_ver == "qcec" or ob_pkind == "unitary_equivalence" or eq):
        return ""
    if not isinstance(eq, dict):
        return "formal.property_mismatch"
    if eq.get("method") == "random_simulation" and (rec["evidence_kind"] in ("deductive", "bounded_exhaustive") or ob_minev in ("deductive", "bounded_exhaustive")):
        return "formal.exploration_incomplete"
    tol, max_t = float(eq.get("numerical_tolerance", 0.0)), float(eq.get("max_allowed_tolerance", 0.0))
    if eq.get("relation") in ("unitary_exact", "unitary_up_to_global_phase") and tol > 0.0:
        return "formal.tolerance_incompatible"
    if eq.get("relation") == "unitary_within_tolerance" and (max_t <= 0.0 or tol > max_t):
        return "formal.tolerance_incompatible"
    return ""


def evaluate_contract_formal_core(
    contract: dict[str, Any],
    formal_receipts: list[dict[str, Any]],
    phase: str,
    expected_subject_ref: str,
    expected_snapshot: str,
    shard_subject_refs: set[str],
    area_root: Path | None,
    manifest_sources: dict[str, str] | None,
    digest_matches_fn: Callable[[str, str], bool],
) -> tuple[list[str], list[str], list[dict[str, Any]]]:
    formal_tbl = contract.get("formal") or {}
    scope_code = contract.get("scope_code") or []
    raw_cases = contract.get("cases") or {}
    active_cases = {cid for cid, cm in raw_cases.items() if isinstance(cm, dict) and "status" not in cm}
    by_fid: dict[str, dict[str, dict[str, Any]]] = {}
    for r in formal_receipts:
        if r["contract"] == contract["id"] and digest_matches_fn(r["digest"], contract["digest"]):
            _put_best(by_fid.setdefault(r["formal_id"], {}), _formal_identity_key(r), r)
    if not formal_tbl and not by_fid:
        return [], [], []
    man_dirty = False
    if area_root and manifest_sources:
        for rp, eh in manifest_sources.items():
            cp = area_root / rp
            if cp.is_file() and ("sha256:" + hashlib.sha256(cp.read_bytes()).hexdigest()) != eh:
                man_dirty = True
                break
    eval_list, pending = [], []
    has_cand_mismatch = has_violated = has_inconclusive = has_missing = False
    for fid in sorted(formal_tbl):
        fm = formal_tbl[fid]
        ob_cases = [str(x) for x in (fm.get("cases") or [])]
        ob_ver, ob_prop = str(fm.get("verifier", "")), str(fm.get("property", ""))
        ob_pkind, ob_minev = str(fm.get("property_kind", "safety")), str(fm.get("min_evidence", ""))
        ob_lnk, ob_harn = str(fm.get("linkage", "")), str(fm.get("harness", ""))
        ob_fair, ob_enf = str(fm.get("fairness", "")), str(fm.get("enforce", "release"))
        ob_rref, ob_bnds = str(fm.get("requirement_ref", "")), (fm.get("domain_bounds") or {})
        enforced_now = ob_enf == "execution" or phase == "release"
        bucket = by_fid.get(fid, {})
        if not bucket:
            if enforced_now:
                has_missing = True
            else:
                pending.append(fid)
            continue
        def _eval_rec(rec: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
            nonlocal has_cand_mismatch
            eff, rsn, prov = rec["outcome"], "", "measured"
            c_dirty = man_dirty or bool(area_root and any((area_root / sp).is_file() and ("sha256:" + hashlib.sha256((area_root / sp).read_bytes()).hexdigest()) != sh for sp, sh in (rec.get("source_digests") or {}).items()))
            sh_agrees = rec["subject_ref"] in shard_subject_refs
            if c_dirty or (expected_subject_ref and rec["subject_ref"] != expected_subject_ref and sh_agrees):
                eff, rsn, has_cand_mismatch = "inconclusive", "subject.candidate_mismatch", True
            elif (expected_subject_ref and rec["subject_ref"] != expected_subject_ref) or (not expected_subject_ref and expected_snapshot and rec["code_snapshot"] != expected_snapshot) or (rec["subject_identity"] == "opaque_external" and (not expected_snapshot or rec["code_snapshot"] != expected_snapshot)):
                eff, rsn = "inconclusive", "subject.mismatch"
            elif rec["requirement_ref"] != ob_rref or rec["verifier"] != ob_ver or ob_prop not in rec["verified_properties"] or rec["linkage"] != ob_lnk or (ob_harn and rec.get("harness", "") != ob_harn):
                eff, rsn = "inconclusive", "formal.property_mismatch"
            elif not scope_code or not all(any(_cov_matches(c, sc) for c in rec["covered_scope"]) for sc in scope_code) or not rec["cases"] or not all(c in active_cases for c in rec["cases"]) or not all(c not in active_cases or c in rec["cases"] for c in ob_cases):
                eff, rsn = "inconclusive", "formal.incomplete_scope"
            else:
                if expected_snapshot and rec["code_snapshot"] != expected_snapshot and rec["subject_identity"] == "pinned" and expected_subject_ref and rec["subject_ref"] == expected_subject_ref:
                    prov = "reused_subject"
                if rec["outcome"] == "violated":
                    eff, rsn = "violated", "formal.violated"
                elif rec["outcome"] == "inconclusive":
                    eff, rsn = "inconclusive", ("formal.exploration_incomplete" if rec["completion"].startswith("truncated_") else "formal.inconclusive")
                else:
                    cc = rec.get("cover_checks") or {}
                    bad_cov = (ob_lnk == "in_code_harness" and not cc) or any(v != "satisfied" for v in cc.values())
                    comp_ok = (rec["evidence_kind"] == "deductive" and rec["completion"] == "proven") or (rec["evidence_kind"] == "bounded_exhaustive" and rec["completion"] in ("proven", "exhausted_within_bounds")) or (rec["evidence_kind"] == "sampled_exploration" and rec["completion"] in ("proven", "exhausted_within_bounds", "sampled_budget_met"))
                    if rec["completion"].startswith("truncated_") or FORMAL_EVIDENCES.get(rec["evidence_kind"], 0) < FORMAL_EVIDENCES.get(ob_minev, 0) or not comp_ok:
                        eff, rsn = "inconclusive", "formal.exploration_incomplete"
                    elif any(rec.get("domain_bounds", {}).get(bk, 0) < int(bv) for bk, bv in ob_bnds.items()):
                        eff, rsn = "inconclusive", "formal.bound_insufficient"
                    elif bad_cov:
                        eff, rsn = "inconclusive", "formal.vacuous_cover"
                    elif ob_pkind == "liveness" and (not rec.get("fairness") or rec.get("fairness") != ob_fair):
                        eff, rsn = "inconclusive", "formal.missing_fairness_assumption"
                    elif eq_r := validate_formal_equivalence_core(rec, ob_ver, ob_pkind, ob_minev, raw_cases):
                        eff, rsn = "inconclusive", eq_r
            base = {k: (_norm_eq(v) if k == "equivalence" and isinstance(v, dict) else v) for k, v in rec.items() if k not in ("harness", "domain_bounds", "cover_checks", "fairness", "assumptions", "source_digests", "arithmetic_model", "reproducer") or (k in ("harness", "fairness", "domain_bounds", "cover_checks", "assumptions") and v) or (k == "reproducer" and v is not None)}
            base["provenance"] = prov
            return eff, rsn, base
        grp_rsns, grp_evals = reduce_receipt_groups({fid: bucket}, _eval_rec, "formal", downgrade=True)
        eval_list.extend(grp_evals)
        if enforced_now:
            if "formal.violated" in grp_rsns:
                has_violated = True
            elif "formal.inconclusive" in grp_rsns:
                has_inconclusive = True
    reasons = [*(['subject.candidate_mismatch'] if has_cand_mismatch else []), *(['formal.violated'] if has_violated else []), *(['formal.inconclusive'] if has_inconclusive else []), *(['formal.missing'] if has_missing else [])]
    return reasons, pending, eval_list

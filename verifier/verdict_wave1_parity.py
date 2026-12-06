#!/usr/bin/env python3
"""Wave-1 deterministic CLI <-> MIT verifier parity vectors (MIT License)."""

from __future__ import annotations

import json
import os
import subprocess
from functools import partial
from pathlib import Path
from typing import Any

from verdict_hardening_parity import check_pact_trust_root_parity, first_divergence, run_verifier

SCRIPTS_DIR = Path(__file__).resolve().parent


def _run(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)


def _compare(
    drift_bin: Path,
    dv: Any,
    c_dir: Path,
    cfg_p: Path,
    ev_dir: Path,
    env: dict[str, str],
    vector: str,
    want_rc: int,
    want_reason: str = "",
) -> dict[str, Any] | None:
    verifier = SCRIPTS_DIR / "drift_verify.py"
    args = [str(c_dir), "--config", str(cfg_p), "--events", str(ev_dir), "--json"]
    cli = _run([str(drift_bin), "gate", *args], env)
    py = run_verifier(_run, verifier, args, env)
    if cli.returncode != want_rc or py.returncode != want_rc:
        return {
            "vector": vector,
            "expected_rc": want_rc,
            "cli_rc": cli.returncode,
            "py_rc": py.returncode,
            "cli_out": cli.stdout + cli.stderr,
            "py_out": py.stdout + py.stderr,
        }
    cli_doc, py_doc = json.loads(cli.stdout), json.loads(py.stdout)
    diffs = dv.compare_gate_parity(cli_doc, py_doc["contracts"], py_doc["ok"])
    if want_reason and want_reason not in py_doc["contracts"][0]["reasons"]:
        diffs.append(f"missing expected reason {want_reason} (got {py_doc['contracts'][0]['reasons']})")
    return {"vector": vector, "mismatches": diffs} if diffs else None


def check_wave1_parity(
    drift_bin: Path,
    root: Path,
    dv: Any,
    profile_toml: str,
    seal_cfg: Any,
    cfg_toml_fn: Any,
    approve_fn: Any,
) -> dict[str, Any] | None:
    """Verify CLI <-> MIT parity for Wave 1 regression vectors."""
    c_dir, p_dir, ev_dir = root / ".drift/contracts", root / ".drift/profiles", root / "events"
    for d in (c_dir, p_dir, ev_dir):
        d.mkdir(parents=True)
    prof = p_dir / "fuzz@1.toml"
    prof.write_text(profile_toml, encoding="utf-8")
    raw_c = (
        'drift = "0.3"\nid = "w1"\nintent = "Wave 1 parity."\n\n'
        '[use]\nprofile = "fuzz@1"\n\n'
        '[scope]\nsurface = "w1"\nwrites = []\nreads = ["s"]\nindirect = "none"\n\n'
        '[cases.c1]\nat = ["unit"]\nwhen.op = "run"\nthen.status = 200\n'
    )
    sealed_c, dig_c = approve_fn(raw_c, prof)
    (c_dir / "w1.toml").write_text(sealed_c, encoding="utf-8")
    (ev_dir / "w1.meta.json").write_text(
        json.dumps({"version": 1, "classes": ["S"], "tests": ["S#t1"]}) + "\n", encoding="utf-8"
    )
    ok_ev = json.dumps({
        "schema": "0.3", "digest": dig_c, "contract": "w1", "level": "unit",
        "test": "S#t1", "cases": ["c1"], "read": ["c1"], "outcome": "passed",
    })
    (ev_dir / "w1.jsonl").write_text(ok_ev + "\n", encoding="utf-8")
    env = {**os.environ, "DRIFT_EDITION": "free", "DRIFT_NO_OPS_LOG": "1"}
    cfg_p = root / ".drift/config.toml"

    # Compute valid digest/ref for approval-shape tests.
    base_cfg = cfg_toml_fn("verified", False)
    cfg_p.write_text(base_cfg, encoding="utf-8")
    _, cfg_dig, _ = dv.verify_config_toml(cfg_p)
    cfg_ref = dv.dr1_ref(cfg_dig)

    def _seal_raw(body: str) -> str:
        import tomllib
        d = dv.dr1_digest(tomllib.loads(body))
        return body + f'\n[approval]\nref = "{dv.dr1_ref(d)}"\nby = "fuzz-owner"\nat = 2026-11-21T00:00:00Z\n'

    cfg_vectors: list[tuple[str, str, int, str]] = [
        ("1a-cfg-valid", seal_cfg(base_cfg), 0, ""),
        ("1a-cfg-missing-kind", _seal_raw('drift = "0.3"\n[policy]\npack = "core@1"\napprovers = ["fuzz-owner"]\nproof = "verified"\n'), 1, "config.findings"),
        ("1a-cfg-missing-approvers", _seal_raw('drift = "0.3"\nkind = "config"\n[policy]\npack = "core@1"\nproof = "verified"\n'), 1, "config.findings"),
        ("1a-cfg-missing-proof", _seal_raw('drift = "0.3"\nkind = "config"\n[policy]\npack = "core@1"\napprovers = ["fuzz-owner"]\n'), 1, "config.findings"),
        ("1a-cfg-unknown-pol-key", _seal_raw('drift = "0.3"\nkind = "config"\n[policy]\npack = "core@1"\napprovers = ["fuzz-owner"]\nproof = "verified"\nbogus = true\n'), 1, "config.findings"),
        ("1a-cfg-unapproved-invalid", 'drift = "0.3"\nkind = "config"\n[policy]\npack = "core@1"\nproof = "verified"\n', 1, "config.approval.absent"),
        ("1a-cfg-appr-no-by", base_cfg + f'\n[approval]\nref = "{cfg_ref}"\nat = 2026-11-21T00:00:00Z\n', 1, "config.approval.invalid"),
        ("1a-cfg-appr-no-at", base_cfg + f'\n[approval]\nref = "{cfg_ref}"\nby = "fuzz-owner"\n', 1, "config.approval.invalid"),
        ("1a-cfg-appr-extra-key", base_cfg + f'\n[approval]\nref = "{cfg_ref}"\nby = "fuzz-owner"\nat = 2026-11-21T00:00:00Z\nextra = 1\n', 1, "config.approval.invalid"),
        ("1a-cfg-appr-ref-and-digest", base_cfg + f'\n[approval]\nref = "{cfg_ref}"\ndigest = "{cfg_dig}"\nby = "fuzz-owner"\nat = 2026-11-21T00:00:00Z\n', 1, "config.approval.invalid"),
        ("1a-cfg-appr-full-digest-ok", base_cfg + f'\n[approval]\ndigest = "{cfg_dig}"\nby = "fuzz-owner"\nat = 2026-11-21T00:00:00Z\n', 0, ""),
    ]
    cfg_p.write_text(seal_cfg(base_cfg), encoding="utf-8")
    trials = []
    for idx, (name, body, rc, rsn) in enumerate(cfg_vectors):
        ci = root / f".drift/cfg-{idx}.toml"
        ci.write_text(body, encoding="utf-8")
        trials.append(partial(_compare, drift_bin, dv, c_dir, ci, ev_dir, env, name, rc, rsn))

    # Bad UTF-8 byte in an event shard must yield events.invalid without crashing.
    ev_bad = root / "ev-bad"
    ev_bad.mkdir()
    (ev_bad / "w1.meta.json").write_text((ev_dir / "w1.meta.json").read_text("utf-8"), encoding="utf-8")
    (ev_bad / "w1.jsonl").write_bytes(ok_ev.encode("utf-8") + b"\n\xff\xfe\n")
    trials.append(partial(_compare, drift_bin, dv, c_dir, cfg_p, ev_bad, env, "1a-bad-utf8-shard", 1, "events.invalid"))
    trials.append(partial(check_pact_trust_root_parity, drift_bin, root, dv, {**env, "DRIFT_EDITION": "enterprise"}, _run, _sign_env, _cmp_args))

    # Wave 1B: D327 numeric bounds, typed peer.eq/sum, and scope.out frame parity.
    obs_prof = profile_toml + 'a = { type = "any" }\nb = { type = "any" }\nc = { type = "any" }\n'
    obs_cfg = seal_cfg(cfg_toml_fn("verified", True))
    caps = ["rel-keys-guard/1", "rel-linear-balance/1", "rel-peer-sum/1", "rel-series/1", "rel-tol/1", "unit-conversion/1"]
    meta_txt = (ev_dir / "w1.meta.json").read_text("utf-8")

    def _obs_vec(sub: Path, name: str, body: str, payload: dict[str, Any], frame: dict[str, Any] | None, rc: int, rsn: str = "") -> dict[str, Any] | None:
        oc, op, oe = sub / ".drift/contracts", sub / ".drift/profiles", sub / "events"
        for d in (oc, op, oe):
            d.mkdir(parents=True)
        op_f = op / "fuzz@1.toml"
        op_f.write_text(obs_prof, encoding="utf-8")
        ocfg = sub / ".drift/config.toml"
        ocfg.write_text(obs_cfg, encoding="utf-8")
        sc, dg = approve_fn(body, op_f)
        (oc / "w1.toml").write_text(sc, encoding="utf-8")
        obs_e: dict[str, Any] = {"schema": "drift.observation/1", "outcome": "returned", "payload": payload}
        if frame is not None:
            obs_e["frame"] = frame
        ev_line = json.dumps({
            "schema": "0.3", "digest": dg, "contract": "w1", "level": "unit", "test": "S#t1",
            "cases": ["c1"], "read": ["c1"], "outcome": "passed", "capabilities": caps, "observations": {"c1": obs_e},
        })
        (oe / "w1.meta.json").write_text(meta_txt, encoding="utf-8")
        (oe / "w1.jsonl").write_text(ev_line + "\n", encoding="utf-8")
        return _compare(drift_bin, dv, oc, ocfg, oe, env, name, rc, rsn)

    base_obs_c = (
        'drift = "0.3"\nid = "w1"\nintent = "Wave 1B obs parity."\n\n'
        '[use]\nprofile = "fuzz@1"\n\n'
        '[scope]\nsurface = "w1"\nwrites = []\nreads = ["s"]\nindirect = "none"\n\n'
        '[cases.c1]\nat = ["unit"]\nwhen.op = "run"\n'
    )
    c_min0 = base_obs_c + "then.a = { min = 0 }\n"
    c_peq = base_obs_c + 'then.a = { not_in = ["__never__"] }\nthen.b = { peer = { eq = "then.a" } }\n'
    c_psum = base_obs_c + 'then.a = { min = 0 }\nthen.c = { min = 0 }\nthen.b = { peer = { sum = ["then.a", "then.c"] } }\n'
    c_out = (
        'drift = "0.3"\nid = "w1"\nintent = "Wave 1B frame out."\n\n'
        '[use]\nprofile = "fuzz@1"\n\n'
        '[scope]\nsurface = "w1"\nwrites = ["DB"]\nout = ["OUT"]\nreads = ["s"]\nindirect = "none"\n\n'
        '[cases.c1]\nat = ["unit"]\nwhen.op = "run"\nthen.status = 200\n'
    )
    c_out_restrict = c_out.replace('at = ["unit"]\n', 'at = ["unit"]\nwrites = []\n')

    for i, vec in enumerate((
        ("1b-raw-i64-max-ok", c_min0, {"a": (1 << 63) - 1}, None, 0, ""),
        ("1b-raw-i64-overflow", c_min0, {"a": 1 << 63}, None, 1, "events.invalid"),
        ("1b-tagged-u64-ok", c_min0, {"a": {"$t": "u64", "v": str((1 << 64) - 1)}}, None, 0, ""),
        ("1b-dec-coeff-overflow", c_min0, {"a": {"$t": "dec", "v": "9223372036854775808.0"}}, None, 1, "events.invalid"),
        ("1b-peq-bool-vs-int", c_peq, {"a": 0, "b": False}, None, 1, "proof.not_green"),
        ("1b-peq-pos-neg-zero", c_peq, {"a": {"$t": "f64", "v": "0.0"}, "b": {"$t": "f64", "v": "-0.0"}}, None, 1, "proof.not_green"),
        ("1b-peq-i64-vs-u64", c_peq, {"a": {"$t": "i64", "v": "5"}, "b": {"$t": "u64", "v": "5"}}, None, 1, "proof.not_green"),
        ("1b-peq-f32-vs-f64", c_peq, {"a": {"$t": "f32", "v": "1.0"}, "b": {"$t": "f64", "v": "1.0"}}, None, 1, "proof.not_green"),
        ("1b-peq-u64-eq-u64", c_peq, {"a": {"$t": "u64", "v": "5"}, "b": {"$t": "u64", "v": "5"}}, None, 0, ""),
        ("1b-peq-f32-eq-f32", c_peq, {"a": {"$t": "f32", "v": "1.0"}, "b": {"$t": "f32", "v": "1.0"}}, None, 0, ""),
        ("1b-psum-u64-ok", c_psum, {"a": {"$t": "u64", "v": "1"}, "c": {"$t": "u64", "v": "2"}, "b": {"$t": "u64", "v": "3"}}, None, 0, ""),
        ("1b-psum-u64-mixed-i64", c_psum, {"a": {"$t": "i64", "v": "1"}, "c": {"$t": "u64", "v": "2"}, "b": {"$t": "u64", "v": "3"}}, None, 1, "proof.not_green"),
        ("1b-frame-out-allowed", c_out, {"status": 200}, {"writes": ["OUT"]}, 0, ""),
        ("1b-frame-out-forbidden", c_out, {"status": 200}, {"writes": ["OTHER"]}, 1, "proof.not_green"),
        ("1b-frame-d467-missing", c_out_restrict, {"status": 200}, None, 1, "proof.not_green"),
    )):
        trials.append(partial(_obs_vec, root / f"obs-{i}", *vec))

    # Wave 1F & 1C: break-glass guard posture + grant/signature parity.
    trials.append(partial(_check_break_glass_1f_parity, drift_bin, root / "bg1f", dv, profile_toml, seal_cfg, cfg_toml_fn, approve_fn))
    trials.append(partial(_check_grant_sig_1c_parity, drift_bin, root / "g1c", dv, profile_toml, seal_cfg, cfg_toml_fn, approve_fn))
    return first_divergence(*trials)


def _check_break_glass_1f_parity(
    drift_bin: Path,
    bg_root: Path,
    dv: Any,
    profile_toml: str,
    seal_cfg: Any,
    cfg_toml_fn: Any,
    approve_fn: Any,
) -> dict[str, Any] | None:
    import hashlib
    import shutil

    keygen = shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"
    if not Path(keygen).is_file():
        return None
    env_ent = {k: v for k, v in os.environ.items() if k != "DRIFT_EDITION"}
    env_ent["DRIFT_NO_OPS_LOG"] = "1"
    ver_r = _run([str(drift_bin), "version", "--json"], env_ent)
    if ver_r.returncode != 0 or json.loads(ver_r.stdout).get("effective_edition") != "enterprise":
        return None

    b_dir, bp_dir, c_dir, p_dir, ev_dir = (
        bg_root / "base/.drift/contracts", bg_root / "base/.drift/profiles", bg_root / ".drift/contracts",
        bg_root / ".drift/profiles", bg_root / "events",
    )
    k_dir = bg_root / "keys"
    for d in (b_dir, bp_dir, c_dir, p_dir, ev_dir, k_dir):
        d.mkdir(parents=True)
    prof = p_dir / "fuzz@1.toml"
    prof.write_text(profile_toml, encoding="utf-8")
    (bp_dir / "fuzz@1.toml").write_text(profile_toml, encoding="utf-8")
    cfg_p = bg_root / ".drift/config.toml"
    cfg_txt = seal_cfg(cfg_toml_fn("bound", False))
    cfg_p.write_text(cfg_txt, encoding="utf-8")
    _, cfg_dig, _ = dv.verify_config_toml(cfg_p)

    # Base contract has forbid_touched guard; target removes it (weakening posture) with stale approval.
    base_raw = (
        'drift = "0.3"\nid = "bg"\nintent = "Break-glass base guard."\n\n'
        '[use]\nprofile = "fuzz@1"\n\n'
        '[scope]\nsurface = "bg"\nwrites = []\nreads = ["s"]\nindirect = "none"\n\n'
        '[assurance.guards]\ntarget = ["src/**"]\nforbid_touched = ["src/secret.v#leak"]\n\n'
        '[cases.c1]\nat = ["unit"]\nwhen.op = "run"\nthen.status = 200\n'
    )
    base_sealed, _ = approve_fn(base_raw, prof)
    (b_dir / "bg.toml").write_text(base_sealed, encoding="utf-8")

    # Target keeps base [approval] (stale!) while removing [assurance.guards] -> weakened posture!
    appr_block = base_sealed[base_sealed.index("[approval]"):]
    tgt_weak = base_raw.replace('[assurance.guards]\ntarget = ["src/**"]\nforbid_touched = ["src/secret.v#leak"]\n\n', "") + "\n" + appr_block
    (c_dir / "bg.toml").write_text(tgt_weak, encoding="utf-8")
    tgt_dig = dv.verify_contract_toml(c_dir / "bg.toml", p_dir)["digest"]

    # Production deployment + signal receipts.
    sub_ref = "sha256:" + "1" * 64
    otel_res = {"deployment.environment": "production", "service.instance.id": "p1", "service.name": "bg", "service.version": "1.0.0"}
    (ev_dir / "dep.deployment.json").write_text(json.dumps({
        "schema": "drift.deployment-receipt/1", "deployment_id": "dep-1", "attestation_ref": sub_ref,
        "subject_ref": sub_ref, "code_snapshot": "a" * 40, "otel_resource": otel_res,
    }), encoding="utf-8")
    base_dig = dv.verify_contract_toml(b_dir / "bg.toml", p_dir)["digest"]
    sig_raw = json.dumps({
        "schema": "drift.production-signal/1", "signal_id": "sig-1", "deployment_id": "dep-1",
        "subject_ref": sub_ref, "contract": "bg", "digest": base_dig, "kind": "unspecified_behavior",
        "otel_resource": otel_res, "observed_when": {"op": "run"}, "observed_output": {"status": 502},
        "suggested_case_id": "hotfix", "summary": "03:00 incident",
    }).encode("utf-8")
    (ev_dir / "p.signal.json").write_bytes(sig_raw)
    sig_ref = "sha256:" + hashlib.sha256(sig_raw).hexdigest()

    (ev_dir / "bg.meta.json").write_text(json.dumps({"version": 1, "classes": ["S"], "tests": ["S#t1"]}) + "\n", encoding="utf-8")
    (ev_dir / "bg.jsonl").write_text(json.dumps({
        "schema": "0.3", "digest": tgt_dig, "contract": "bg", "level": "unit", "test": "S#t1",
        "cases": ["c1"], "read": ["c1"], "outcome": "passed",
    }) + "\n", encoding="utf-8")

    kp = k_dir / "em_ed25519"
    if _run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(kp)], env_ent).returncode != 0:
        return None
    pub = (k_dir / "em_ed25519.pub").read_text("utf-8").strip()
    tr_ok = k_dir / "allowed_ok"
    tr_ok.write_text(f'emergency:oncall valid-before="20261201000000Z" {pub}\n', encoding="utf-8")
    tr_spoof = k_dir / "allowed_spoof"
    tr_spoof.write_text(f'emergency:oncall {pub} valid-before="20261201000000Z"\n', encoding="utf-8")

    pl = {
        "schema": "drift.signature-payload/1", "target_kind": "contract", "target_ref": tgt_dig,
        "meaning": "break_glass", "signer": "emergency:oncall", "signed_at": "2026-11-20T02:00:00Z",
        "policy_ref": cfg_dig, "context_ref": sig_ref,
    }
    pl_file = k_dir / "bg_pl.json"
    pl_file.write_text(dv.canonical_json(pl), encoding="utf-8")
    if _run([keygen, "-Y", "sign", "-q", "-f", str(kp), "-n", "drift-signature@v1", str(pl_file)], env_ent).returncode != 0:
        return None
    sig_env_p = k_dir / "bg.sig.json"
    sig_env_p.write_text(json.dumps({
        "schema": "drift.signature-envelope/1", "payload": pl,
        "signature": (k_dir / "bg_pl.json.sig").read_text("utf-8").strip(),
    }), encoding="utf-8")

    verifier = SCRIPTS_DIR / "drift_verify.py"
    common = [
        str(c_dir), "--config", str(cfg_p), "--events", str(ev_dir), "--base", str(b_dir),
        "--changed", str(c_dir / "bg.toml"), "--allow-break-glass", "--signatures", str(sig_env_p),
        "--verify-time", "20261121000000Z", "--json",
    ]
    # 1. Weakened base guard must NOT be waived (both CLI and MIT stay red with contract.approval.stale).
    for tag, tr_p in (("1f-bg-weakened-guard", tr_ok), ("1f-bg-comment-spoof-vb", tr_spoof)):
        args = [*common, "--trust-root", str(tr_p)]
        cli = _run([str(drift_bin), "gate", *args], env_ent)
        py = run_verifier(_run, verifier, args, env_ent)
        if cli.returncode != 1 or py.returncode != 1:
            return {"vector": tag, "cli_rc": cli.returncode, "py_rc": py.returncode, "cli": cli.stdout + cli.stderr, "py": py.stdout + py.stderr}
        if diffs := dv.compare_gate_parity(json.loads(cli.stdout), json.loads(py.stdout)["contracts"], json.loads(py.stdout)["ok"]):
            return {"vector": tag, "mismatches": diffs}

    # 2. Positive control: target keeps guard intact (only intent changed) -> valid break-glass waives stale approval!
    tgt_ok = base_raw.replace("Break-glass base guard.", "Break-glass hotfix.") + "\n" + appr_block
    (c_dir / "bg.toml").write_text(tgt_ok, encoding="utf-8")
    ok_dig = dv.verify_contract_toml(c_dir / "bg.toml", p_dir)["digest"]
    (ev_dir / "bg.jsonl").write_text(json.dumps({
        "schema": "0.3", "digest": ok_dig, "contract": "bg", "level": "unit", "test": "S#t1",
        "cases": ["c1"], "read": ["c1"], "outcome": "passed",
    }) + "\n", encoding="utf-8")
    pl_ok = {**pl, "target_ref": ok_dig}
    pl_ok_file = k_dir / "bg_pl_ok.json"
    pl_ok_file.write_text(dv.canonical_json(pl_ok), encoding="utf-8")
    if _run([keygen, "-Y", "sign", "-q", "-f", str(kp), "-n", "drift-signature@v1", str(pl_ok_file)], env_ent).returncode != 0:
        return None
    sig_env_p.write_text(json.dumps({
        "schema": "drift.signature-envelope/1", "payload": pl_ok,
        "signature": (k_dir / "bg_pl_ok.json.sig").read_text("utf-8").strip(),
    }), encoding="utf-8")
    args_ok = [*common, "--trust-root", str(tr_ok)]
    cli = _run([str(drift_bin), "gate", *args_ok], env_ent)
    py = run_verifier(_run, verifier, args_ok, env_ent)
    if cli.returncode != 0 or py.returncode != 0:
        return {"vector": "1f-bg-intact-guard-ok", "cli_rc": cli.returncode, "py_rc": py.returncode, "cli": cli.stdout + cli.stderr, "py": py.stdout + py.stderr}
    if diffs := dv.compare_gate_parity(json.loads(cli.stdout), json.loads(py.stdout)["contracts"], json.loads(py.stdout)["ok"]):
        return {"vector": "1f-bg-intact-guard-ok", "mismatches": diffs}
    return None


def _sign_env(keygen: str, kp: Path, k_dir: Path, name: str, pl: dict[str, Any], dv: Any, env: dict[str, str]) -> Path | None:
    pl_f = k_dir / f"{name}.json"
    pl_f.write_text(dv.canonical_json(pl), encoding="utf-8")
    if _run([keygen, "-Y", "sign", "-q", "-f", str(kp), "-n", "drift-signature@v1", str(pl_f)], env).returncode != 0:
        return None
    out_p = k_dir / f"{name}.sig.json"
    out_p.write_text(json.dumps({"schema": "drift.signature-envelope/1", "payload": pl, "signature": (k_dir / f"{name}.json.sig").read_text("utf-8").strip()}), encoding="utf-8")
    return out_p


def _cmp_args(drift_bin: Path, dv: Any, args: list[str], env: dict[str, str], vector: str, want_rc: int, want_rsn: str = "") -> dict[str, Any] | None:
    verifier = SCRIPTS_DIR / "drift_verify.py"
    cli = _run([str(drift_bin), "gate", *args], env)
    py = run_verifier(_run, verifier, args, env)
    if cli.returncode != want_rc or py.returncode != want_rc:
        return {"vector": vector, "cli_rc": cli.returncode, "py_rc": py.returncode, "cli": cli.stdout + cli.stderr, "py": py.stdout + py.stderr}
    if want_rc == 2:
        return None
    py_doc = json.loads(py.stdout)
    diffs = dv.compare_gate_parity(json.loads(cli.stdout), py_doc["contracts"], py_doc["ok"])
    if py_doc["ok"] is not (want_rc == 0):
        diffs.append(f"expected ok={want_rc == 0}, got {py_doc['ok']}")
    if want_rsn and want_rsn not in py_doc["contracts"][0]["reasons"]:
        diffs.append(f"expected {want_rsn}, got {py_doc['contracts'][0]['reasons']}")
    return {"vector": vector, "mismatches": diffs} if diffs else None


def _check_grant_sig_1c_parity(
    drift_bin: Path,
    g_root: Path,
    dv: Any,
    profile_toml: str,
    seal_cfg: Any,
    cfg_toml_fn: Any,
    approve_fn: Any,
) -> dict[str, Any] | None:
    import hashlib
    import shutil
    import tomllib

    keygen = shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"
    if not Path(keygen).is_file():
        return None
    env_ent = {k: v for k, v in os.environ.items() if k != "DRIFT_EDITION"}
    env_ent["DRIFT_NO_OPS_LOG"] = "1"
    ver_r = _run([str(drift_bin), "version", "--json"], env_ent)
    if ver_r.returncode != 0 or json.loads(ver_r.stdout).get("effective_edition") != "enterprise":
        return None

    c_dir, p_dir, ev_dir, k_dir = g_root / ".drift/contracts", g_root / ".drift/profiles", g_root / "events", g_root / "keys"
    for d in (c_dir, p_dir, ev_dir, k_dir):
        d.mkdir(parents=True)
    prof = p_dir / "fuzz@1.toml"
    prof.write_text(profile_toml, encoding="utf-8")
    raw_c = 'drift = "0.3"\nid = "gr1c"\nintent = "Grant 1C parity."\n\n[use]\nprofile = "fuzz@1"\n\n[scope]\nsurface = "g"\nwrites = []\nreads = ["s"]\nindirect = "none"\n\n[cases.c1]\nat = ["unit"]\nwhen.op = "run"\nthen.status = 200\n'
    sealed_c, dig_c = approve_fn(raw_c, prof)
    (c_dir / "gr1c.toml").write_text(sealed_c, encoding="utf-8")
    (ev_dir / "g.meta.json").write_text(json.dumps({"version": 1, "classes": ["S"], "tests": ["S#t1"]}) + "\n", encoding="utf-8")
    (ev_dir / "g.jsonl").write_text(json.dumps({"schema": "0.3", "digest": dig_c, "contract": "gr1c", "level": "unit", "test": "S#t1", "cases": ["c1"], "read": ["c1"], "outcome": "passed"}) + "\n", encoding="utf-8")

    unsigned_lock = {"schema": "drift.grant-lock/1", "grant_id": "g1c", "revision": 1, "contracts": {"gr1c": {"behavior_digest": dig_c, "obligations": {}, "requires": {}}}, "sources": {}}
    lock_dig = "dr2g:sha256:" + hashlib.sha256(b"drift.grant-lock/2\x00" + dv.canonical_json(unsigned_lock).encode("utf-8")).hexdigest()
    lock_p = g_root / ".drift/grant.lock.json"
    lock_p.write_text(dv.canonical_json({**unsigned_lock, "digest": lock_dig}) + "\n", encoding="utf-8")

    cfg_p = g_root / ".drift/config.toml"
    cfg_p.write_text(seal_cfg(cfg_toml_fn("bound", False) + f'grant_lock = "{lock_dig}"\n'), encoding="utf-8")

    kp = k_dir / "grantor_ed25519"
    if _run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(kp)], env_ent).returncode != 0:
        return None
    pub = (k_dir / "grantor_ed25519.pub").read_text("utf-8").strip()
    tr_p = k_dir / "allowed_signers"
    tr_p.write_text(f"grantor {pub}\n", encoding="utf-8")
    base_args = [str(c_dir), "--config", str(cfg_p), "--events", str(ev_dir), "--json"]

    # 1C: stripped .sig on implicit lock fails closed; signed implicit lock passes.
    if div := _cmp_args(drift_bin, dv, [*base_args, "--trust-root", str(tr_p)], env_ent, "1c-implicit-grant-missing-sig", 1, "grant.signature_invalid"):
        return div
    if _run([keygen, "-Y", "sign", "-q", "-f", str(kp), "-n", "drift-grant@v1", str(lock_p)], env_ent).returncode != 0:
        return None
    if div := _cmp_args(drift_bin, dv, [*base_args, "--trust-root", str(tr_p)], env_ent, "1c-implicit-grant-signed-ok", 0):
        return div

    # 1D-1: signed payload refs must be full 64-hex digests.
    tr_own = k_dir / "allowed_owner"
    tr_own.write_text(f"owner:fuzz-owner {pub}\n", encoding="utf-8")
    short_env = _sign_env(keygen, kp, k_dir, "short", {
        "schema": "drift.signature-payload/1", "target_kind": "contract", "target_ref": "dr2b:" + dig_c.split(":")[-1][:12],
        "meaning": "owner_approval", "signer": "owner:fuzz-owner", "signed_at": "2026-11-20T02:00:00Z",
        "policy_ref": dv.dr1_ref(dv.verify_config_toml(cfg_p)[1]), "context_ref": "none",
    }, dv, env_ent)
    if short_env is None:
        return None
    cfg_p.write_text(seal_cfg(cfg_toml_fn("bound", False) + "require_signed_approval = true\n"), encoding="utf-8")
    lock_p.unlink()
    (g_root / ".drift/grant.lock.json.sig").unlink()
    if div := _cmp_args(drift_bin, dv, [*base_args, "--trust-root", str(tr_own), "--signatures", str(short_env)], env_ent, "1d-short-signed-ref-rejected", 1):
        return div

    # 1E: [policy.signatures] shape, --signature-policy conflict, and v1 agent owner_approval.
    bad_sp = cfg_toml_fn("bound", False) + '[policy.signatures]\nmin_signers = "2"\n'
    cfg_p.write_text(bad_sp + f'\n[approval]\nref = "{dv.dr1_ref(dv.dr1_digest(tomllib.loads(bad_sp)))}"\nby = "fuzz-owner"\nat = 2026-11-21T00:00:00Z\n', encoding="utf-8")
    if div := _cmp_args(drift_bin, dv, base_args, env_ent, "1e-invalid-policy-signatures", 1):
        return div
    cfg_p.write_text(seal_cfg(cfg_toml_fn("bound", False) + '[policy.signatures]\nrequired_meanings = ["owner_approval"]\nmin_signers = 2\nenforce = "execution"\n'), encoding="utf-8")
    conflict_pol = k_dir / "conflict.policy.json"
    conflict_pol.write_text(json.dumps({"schema": "drift.signature-policy/1", "required_meanings": ["owner_approval"], "min_signers": 1, "enforce": "execution"}), encoding="utf-8")
    if div := _cmp_args(drift_bin, dv, [*base_args, "--signature-policy", str(conflict_pol)], env_ent, "1e-sig-policy-conflict", 2):
        return div
    _, cfg_1e_dig, _ = dv.verify_config_toml(cfg_p)
    tr_ag = k_dir / "allowed_agent"
    tr_ag.write_text(f"agent:bot {pub}\n", encoding="utf-8")
    ag_env = _sign_env(keygen, kp, k_dir, "agent", {
        "schema": "drift.signature-payload/1", "target_kind": "contract", "target_ref": dig_c,
        "meaning": "owner_approval", "signer": "agent:bot", "signed_at": "2026-11-20T02:00:00Z",
        "policy_ref": cfg_1e_dig, "context_ref": "none",
    }, dv, env_ent)
    if ag_env is None:
        return None
    if div := _cmp_args(drift_bin, dv, [*base_args, "--trust-root", str(tr_ag), "--signatures", str(ag_env)], env_ent, "1e-v1-agent-owner-approval", 1, "signature.unauthorized_role"):
        return div

    # F2: v2 signature payload surface_tier must be strict non-bool int 0..2 on both CLI and MIT.
    h1 = "sha256:" + "1" * 64
    for tag, bad_tier in (("f2-tier-str", "2"), ("f2-tier-bool", True), ("f2-tier-float", 2.0), ("f2-tier-oob", 3)):
        bad_v2 = k_dir / f"{tag}.sig.json"
        bad_v2.write_text(json.dumps({
            "schema": "drift.signature-envelope/1",
            "payload": {
                "schema": "drift.signature-payload/2", "signer": "owner:fuzz-owner", "meaning": "owner_approval",
                "signed_at": "2026-11-20T02:00:00Z", "target_kind": "review_snapshot", "target_ref": h1,
                "policy_ref": cfg_1e_dig, "context_ref": "none", "class": "C2", "packet_ref": h1, "surface_tier": bad_tier,
            },
            "signature": "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----",
        }), encoding="utf-8")
        if div := _cmp_args(drift_bin, dv, [*base_args, "--trust-root", str(tr_own), "--signatures", str(bad_v2)], env_ent, tag, 2):
            return div
    return None

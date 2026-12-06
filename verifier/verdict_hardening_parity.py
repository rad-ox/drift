#!/usr/bin/env python3
"""CLI <-> MIT verifier vectors for roots, mutation floors and performance attestations."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from typing import Any


def first_divergence(*probes):
    """Run isolated trials concurrently, reporting the first failure in vector order."""
    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as pool:
        for result in pool.map(lambda probe: probe(), probes):
            if result is not None:
                return result
    return None


def run_verifier(run, verifier, args, env=None, **kwargs):
    env = dict(os.environ if env is None else env)
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    env["PYTHONPYCACHEPREFIX"] = str(Path(__file__).resolve().parents[1] / ".build/pycache")
    return run([sys.executable, str(verifier), *args], env=env, **kwargs)


def _pact_fixture(dv: Any, area_id: str) -> dict[str, Any]:
    policy_ref = "sha256:" + "1" * 64
    when = {"/op": {"kind": "enum_set", "in": ["run"]}}
    clause = {
        "id": "cl-" + hashlib.sha256(dv.canonical_json(when).encode("utf-8")).hexdigest()[:12],
        "when": when,
        "then": {"/status": {"kind": "int_range", "min": 200, "max": 200}},
        "presence": ["/status"],
        "outcome_class": "ok",
        "writes": [],
    }
    party = {
        "attested_max_direct_slices": 1,
        "authorized_keys": [],
        "requires_security": [],
        "requires_proof": "verified",
    }
    lock = {
        "schema": "drift.pact-lock/1",
        "pact_id": "w1-pact",
        "revision": 1,
        "deploy_order": "initial",
        "policy_ref": policy_ref,
        "obligations": {},
        "seam_metrics": {},
        "producer": {**party, "area_id": area_id, "role": "producer"},
        "consumer": {**party, "area_id": "pact-peer", "role": "consumer"},
        "seams": [{
            "kind": "behavior.request",
            "resource": "urn:seam:w1",
            "operation": "w1",
            "schema": {"/op": {"type": "string"}, "/status": {"type": "int"}},
            "clauses": [clause],
            "duties": {},
            "operations": {
                "deadline": {"attempt_timeout_ns": 0, "backoff_total_ns": 0, "caller_deadline_ns": 0, "max_attempts": 1, "wire_reserve_ns": 0},
                "capacity": {"burst": 0, "max_concurrency": 0, "sustained_rps": 0},
                "size": {"max_items": 0, "max_request_bytes": 0, "max_response_bytes": 0},
                "trust": {"propagate_principal": False, "redact_logs": False, "security": []},
                "delivery": {"idempotency_retention_ns": 0, "max_retry_horizon_ns": 0},
            },
        }],
    }
    return {**lock, "digest": _lock_digest(dv, lock, "p")}


def _lock_digest(dv: Any, lock: dict[str, Any], family: str) -> str:
    domain = {"p": b"drift.pact-lock/2\x00", "g": b"drift.grant-lock/2\x00"}[family]
    return f"dr2{family}:sha256:" + hashlib.sha256(domain + dv.canonical_json(lock).encode()).hexdigest()


def _sign_pact_fixture(lock_p: Path, lock: dict[str, Any], root: Path, dv: Any, env: dict[str, str], run_fn: Any, sign_env_fn: Any) -> list[str]:
    keygen = shutil.which("ssh-keygen")
    if keygen is None:
        raise RuntimeError("ssh-keygen not found")
    signers = []
    for role in ("producer", "consumer"):
        key = root / f"{role}_ed25519"
        signer = f"{role}@w1"
        generated = run_fn([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], env)
        if generated.returncode:
            raise RuntimeError(generated.stderr)
        pub = key.with_suffix(".pub").read_text("utf-8").strip()
        signers.append(f'{signer} namespaces="drift-signature@v1" {pub}\n')
        payload = {
            "schema": "drift.signature-payload/1",
            "target_kind": "pact_lock",
            "target_ref": lock["digest"],
            "policy_ref": lock["policy_ref"],
            "context_ref": "none",
            "meaning": f"pact.{role}",
            "signer": signer,
            "signed_at": "2026-11-20T02:00:00Z",
        }
        if sign_env_fn(keygen, key, lock_p.parent, f"{lock_p.name}.{role}", payload, dv, env) is None:
            raise RuntimeError(f"could not sign as {signer}")
    return signers


def check_pact_trust_root_parity(
    drift_bin: Path,
    root: Path,
    dv: Any,
    env: dict[str, str],
    run_fn: Any,
    sign_env_fn: Any,
    cmp_args_fn: Any,
) -> dict[str, Any] | None:
    if divergence := run_hardening_parity(drift_bin, Path(dv.__file__).resolve().parent):
        return divergence
    drift_dir = root / ".drift"
    cfg_p = drift_dir / "config.toml"
    area_id = tomllib.loads(cfg_p.read_text("utf-8"))["area"]["owner"]
    lock = _pact_fixture(dv, area_id)
    lock_p = root / "w1.lock.json"
    lock_p.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    try:
        signers = _sign_pact_fixture(lock_p, lock, root, dv, env, run_fn, sign_env_fn)
    except RuntimeError as exc:
        return {"vector": "pact-trust-root-fixture", "error": str(exc)}

    trust = root / "allowed_signers"
    trust.write_text("".join(signers), encoding="utf-8")
    ver_r = run_fn([str(drift_bin), "version", "--json"], env)
    has_ent = (
        ver_r.returncode == 0
        and ver_r.stdout.strip() != ""
        and json.loads(ver_r.stdout).get("effective_edition") == "enterprise"
    )
    args = [
        str(drift_dir / "contracts"), "--config", str(cfg_p), "--events", str(root / "events"),
        "--pact-lock", str(lock_p), "--json", "--trust-root",
    ]
    if has_ent:
        if div := cmp_args_fn(drift_bin, dv, [*args, str(trust)], env, "pact-external-trust-root-ok", 0):
            return div
        trust.rename(drift_dir / trust.name)
        alias = root / "trust-dir"
        alias.symlink_to(drift_dir.resolve(), target_is_directory=True)
        return cmp_args_fn(
            drift_bin, dv, [*args, str(alias / trust.name)], env,
            "pact-parent-symlink-trust-root-rejected", 1, "trust.root_required",
        )

    dv_script = Path(dv.__file__).resolve()
    cli_free = run_fn([str(drift_bin), "gate", *args, str(trust)], env)
    if cli_free.returncode != 2 or "DRIFT Enterprise" not in cli_free.stderr:
        return {"vector": "pact-external-trust-root-ok", "cli_rc": cli_free.returncode, "cli_err": cli_free.stderr}
    py_ok = run_verifier(run_fn, dv_script, [*args, str(trust)], env)
    if py_ok.returncode != 0 or json.loads(py_ok.stdout).get("ok") is not True:
        return {"vector": "pact-external-trust-root-ok", "py_rc": py_ok.returncode, "py_out": py_ok.stdout + py_ok.stderr}
    trust.rename(drift_dir / trust.name)
    alias = root / "trust-dir"
    alias.symlink_to(drift_dir.resolve(), target_is_directory=True)
    py_bad = run_verifier(run_fn, dv_script, [*args, str(alias / trust.name)], env)
    py_doc = json.loads(py_bad.stdout) if py_bad.stdout.strip() else {}
    if py_bad.returncode != 1 or "trust.root_required" not in (py_doc.get("contracts") or [{}])[0].get("reasons", []):
        return {"vector": "pact-parent-symlink-trust-root-rejected", "py_rc": py_bad.returncode, "py_out": py_bad.stdout + py_bad.stderr}
    return None


def run_hardening_parity(drift_bin: Path, scripts_dir: Path) -> dict[str, Any] | None:
    return first_divergence(
        partial(check_root_separation_and_base_profiles_parity, drift_bin, scripts_dir),
        partial(check_strict_hex_parity, drift_bin, scripts_dir),
    )


def check_strict_hex_parity(drift_bin: Path, scripts_dir: Path) -> dict[str, Any] | None:
    return check_root_separation_and_base_profiles_parity(drift_bin, scripts_dir, strict_hex=True)


def check_root_separation_and_base_profiles_parity(
    drift_bin: Path, scripts_dir: Path, *, strict_hex: bool = False,
) -> dict[str, Any] | None:
    from verdict_wave1_parity import _run, _sign_env
    import drift_verify as dv

    scratch = Path(".build").resolve()
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="drift-root-parity-", dir=scratch) as td:
        root = Path(td)
        env = {**os.environ, "DRIFT_NO_OPS_LOG": "1", "TMPDIR": td}
        edition = json.loads(_run([str(drift_bin), "version", "--json"], env).stdout)["effective_edition"]
        return _root_separation_vectors(
            drift_bin, scripts_dir / "drift_verify.py", root, edition, env, dv, _run, _sign_env, strict_hex=strict_hex
        )


def _root_separation_vectors(drift_bin, verifier, root, edition, env, dv, run, sign_env, *, strict_hex=False):
    subject, authority, events = root / "subject", root / "authority", root / "evidence"
    head_dir = subject / ".drift"
    head_profiles = head_dir / "profiles"
    base_profiles, wrong_profiles = authority / "historical-profiles", authority / "wrong-profiles"
    head, base = head_dir / "contracts/probe.toml", authority / "contracts/probe.toml"
    lock_p = head_dir / "pacts/w1.lock.json"
    for path in (head_profiles, base_profiles, wrong_profiles, head.parent, base.parent, lock_p.parent, events):
        path.mkdir(parents=True, exist_ok=True)
    profile = '''drift = "0.3"
profile = "gate-root@1"
[schema.when]
op = { type = "string" }
[schema.then]
status = { type = "int" }
'''
    (base_profiles / "gate-root@1.toml").write_text(profile, encoding="utf-8")
    (head_profiles / "gate-root@1.toml").write_text(
        profile + 'tag = { type = "string" }\n', encoding="utf-8"
    )
    (wrong_profiles / "gate-root@1.toml").write_text(
        profile.replace('type = "int"', 'type = "int", max = 300'), encoding="utf-8"
    )
    contract = '''drift = "0.3"
id = "probe"
intent = "Exercise the appropriate profile closure."
[use]
profile = "gate-root@1"
[scope]
surface = "probe"
writes = []
reads = ["s"]
indirect = "none"
[cases.c1]
at = ["unit"]
when.op = "run"
then.status = 200
'''
    c2 = '\n[cases.c2]\nat = ["unit"]\nwhen.op = "other"\nthen.status = {}\n'

    def seal(path, text, profiles):
        path.write_text(text, encoding="utf-8")
        parsed = dv.verify_contract_toml(path, profiles)
        path.write_text(text + f'\n[approval]\nbehavior_ref = "{parsed["ref"]}"\n'
                        f'assurance_ref = "{parsed["assurance_ref"]}"\n'
                        'by = "root-owner"\nat = 2026-11-21T00:00:00Z\n', encoding="utf-8")
        return parsed["digest"]

    base_dig = seal(base, contract + c2.format(200), base_profiles)
    head_dig = seal(head, contract + c2.format(201), head_profiles)
    seal(head.with_name("w1.toml"), contract.replace('"probe"', '"w1"'), head_profiles)
    proof = subject / "source.txt"
    proof.write_bytes(b"subject source\n")
    grant = {
        "schema": "drift.grant-lock/1", "grant_id": "gate-root", "revision": 1,
        "contracts": {"probe": {"behavior_digest": head_dig, "requires": {}, "obligations": {}}},
        "sources": {"source.txt": "sha256:" + hashlib.sha256(proof.read_bytes()).hexdigest()},
    }
    grant_digest = _lock_digest(dv, grant, "g")
    grant_p = head_dir / "grant.lock.json"
    grant_p.write_text(json.dumps({**grant, "digest": grant_digest}) + "\n", encoding="utf-8")
    # The detached authority does not declare an area; the pact must use the subject's name.
    lock = _pact_fixture(dv, subject.name)
    lock_text = json.dumps(lock, indent=2, sort_keys=True) + "\n"
    lock_p.write_text(lock_text, encoding="utf-8")
    cfg = authority / "config.toml"
    cfg_body = (
        'drift = "0.3"\nkind = "config"\n[policy]\npack = "core@1"\n'
        'approvers = ["root-owner"]\nproof = "verified"\nrequire_observations = false\n'
        f'grant_lock = "{grant_digest}"\npact_locks = ["{lock["digest"]}"]\n'
    )
    def seal_config(body):
        cfg.write_text(body, encoding="utf-8")
        _, cfg_dig, _ = dv.verify_config_toml(cfg)
        cfg.write_text(body + f'\n[approval]\nref = "{dv.dr1_ref(cfg_dig)}"\n'
                       'by = "root-owner"\nat = 2026-11-21T00:00:00Z\n', encoding="utf-8")

    seal_config(cfg_body)
    # A candidate config must not change area identity or pinned lock policy.
    (head_dir / "config.toml").write_text(
        cfg_body.replace("[policy]", '[area]\nid = "wrong-subject"\n[policy]'), encoding="utf-8"
    )

    flags = ["--config", str(cfg), "--events", str(events), "--json"]
    if edition == "enterprise":
        trust = authority / "allowed_signers"
        try:
            signers = _sign_pact_fixture(lock_p, lock, authority, dv, env, run, sign_env)
        except RuntimeError as exc:
            return {"vector": "detached-root-signing", "error": str(exc)}
        keygen, key = shutil.which("ssh-keygen"), authority / "grant_ed25519"
        generated = run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], env)
        if generated.returncode:
            return {"vector": "detached-root-signing", "error": generated.stderr}
        signed = run([keygen, "-Y", "sign", "-q", "-n", "drift-grant@v1", "-f", str(key), str(grant_p)], env)
        if signed.returncode:
            return {"vector": "detached-root-signing", "error": signed.stderr}
        pub = key.with_suffix(".pub").read_text("utf-8").strip()
        trust.write_text("".join(signers) + f'grantor namespaces="drift-grant@v1" {pub}\n', encoding="utf-8")
        flags.extend(["--trust-root", str(trust)])

    def write_events(digest):
        (events / "proof.meta.json").write_text(
            json.dumps({"version": 1, "classes": ["S"], "tests": ["S#c1", "S#c2"]}) + "\n", encoding="utf-8"
        )
        (events / "proof.jsonl").write_text("".join(
            json.dumps({"schema": "0.3", "digest": dig, "contract": "probe", "level": "unit",
                        "test": f"S#{case}", "cases": [case], "read": [case], "outcome": "passed"}) + "\n"
            for case, dig in (("c1", digest), ("c2", head_dig))
        ), encoding="utf-8")

    def compare(vector, target, extra, reasons=()):
        args = [str(target), *flags, *extra]
        cli = run([str(drift_bin), "gate", *args], env)
        py = run_verifier(run, verifier, args, env)
        if cli.returncode != bool(reasons) or py.returncode != bool(reasons):
            return {"vector": vector, "expected_reasons": reasons, "cli_rc": cli.returncode, "py_rc": py.returncode,
                    "cli": cli.stdout + cli.stderr, "py": py.stdout + py.stderr}
        cli_doc, py_doc = json.loads(cli.stdout), json.loads(py.stdout)
        diffs = dv.compare_gate_parity(cli_doc, py_doc["contracts"], py_doc["ok"])
        if sorted(py_doc["contracts"][0]["reasons"]) != sorted(reasons):
            diffs.append(f"expected exactly {reasons}, got {py_doc['contracts'][0]['reasons']}")
        return {"vector": vector, "mismatches": diffs} if diffs else None

    write_events(head_dig)
    if strict_hex:
        approved = head.read_text(encoding="utf-8")
        digests = dv.verify_contract_toml(head, head_profiles)
        full = approved.replace(digests["ref"], head_dig).replace(
            digests["assurance_ref"], digests["assurance_digest"]
        )
        cases = (
            ("default-short", approved, cfg_body.replace(grant_digest, dv.dr1_ref(grant_digest)), [], ()),
            ("full", full, cfg_body, ["--strict-hex"], ()),
            ("short-behavior", full.replace(head_dig, digests["ref"]), cfg_body, ["--strict-hex"], ("strict",)),
            ("short-assurance", full.replace(digests["assurance_digest"], digests["assurance_ref"]),
             cfg_body, ["--strict-hex"], ("strict",)),
            ("short-grant", full, cfg_body.replace(grant_digest, dv.dr1_ref(grant_digest)), ["--strict-hex"], ("strict",)),
            ("short-pact", full, cfg_body.replace(lock["digest"], dv.dr1_ref(lock["digest"])), ["--strict-hex"], ("strict",)),
        )
        for name, body, settings, extra, rejected in cases:
            head.write_text(body, encoding="utf-8")
            seal_config(settings)
            if div := compare(f"strict-hex-{name}", head, extra, ("trust.strict_hex_required",) if rejected else ()):
                return div
        return None
    if div := compare("detached-config-auto-subject", head, []):
        return div
    relocated = authority / head.name
    shutil.copyfile(head, relocated)
    if div := compare("detached-config-explicit-subject", relocated, [f"--subject-root={subject}"]):
        return div
    proof.write_bytes(b"tampered\n")
    if div := compare("detached-config-tampered-grant-source", head, [], ("source.digest_mismatch",)):
        return div
    proof.write_bytes(b"subject source\n")
    lock_p.write_text("{}", encoding="utf-8")
    if div := compare("detached-config-invalid-pact", head, [], ("pact.lock_invalid",)):
        return div
    lock_p.write_text(lock_text, encoding="utf-8")
    if edition != "free":
        write_events(base_dig)
        reuse = ["--base", str(base), "--changed-none", "--profiles", str(head_profiles)]
        if div := compare("historical-base-profile-reuse", head, [*reuse, "--base-profiles", str(base_profiles)]):
            return div
        if div := compare("historical-base-profile-mismatch", head, [*reuse, f"--base-profiles={wrong_profiles}"],
                          ("proof.not_green",)):
            return div
    return None


def check_short_mutation_digest_parity(
    drift_bin: Path,
    verifier: Path,
    dv: Any,
    root: Path,
    c_dir: Path,
    config: Path,
    ev_dir: Path,
    mut_dir: Path,
    m_dig: str,
    env_ent: dict[str, str],
    cli_supports_mutants: bool,
    run_fn: Any,
) -> dict[str, Any] | None:
    short_digest = "dr2b:" + m_dig.rsplit(":", 1)[-1][:12]
    m_doc = {
        "version": 1,
        "contracts": [{
            "id": "probe",
            "digest": short_digest,
            "mutants": [{
                "id": "c1:/cases/c1/then/status",
                "case": "c1",
                "path": "/cases/c1/then/status",
                "operator": "add-one",
                "before": 200,
                "after": 201,
                "rel": {"then.status": {"eq": 201}},
            }],
        }],
    }
    m_txt = json.dumps(m_doc, separators=(",", ":")) + "\n"
    m_file = root / "mut-short-digest.json"
    m_file.write_text(m_txt, encoding="utf-8")
    m_sha = "sha256:" + hashlib.sha256(m_txt.encode("utf-8")).hexdigest()
    (mut_dir / "r.jsonl").write_text(
        json.dumps({
            "manifest": m_sha,
            "contract": "probe",
            "digest": short_digest,
            "mutant": "c1:/cases/c1/then/status",
            "case": "c1",
            "outcome": "killed",
            "control": "passed",
        }) + "\n",
        encoding="utf-8",
    )
    m_args = [
        "gate", str(c_dir), "--config", str(config), "--events", str(ev_dir),
        "--mutants", str(m_file), "--mutation-events", str(mut_dir), "--json",
    ]
    c_r = run_fn([str(drift_bin), *m_args], env_ent)
    p_r = run_verifier(run_fn, verifier, m_args[1:], env_ent)
    if not cli_supports_mutants:
        if c_r.returncode != 2 or "DRIFT Enterprise" not in c_r.stderr or p_r.returncode != 1:
            return {"vector": "mut-short-digest", "cli_rc": c_r.returncode, "py_rc": p_r.returncode}
        return None
    if c_r.returncode != 1 or p_r.returncode != 1:
        return {"vector": "mut-short-digest", "cli_rc": c_r.returncode, "py_rc": p_r.returncode, "cli_out": c_r.stdout + c_r.stderr, "py_out": p_r.stdout + p_r.stderr}
    c_j, p_j = json.loads(c_r.stdout), json.loads(p_r.stdout)
    if m_diffs := dv.compare_gate_parity(c_j, p_j["contracts"], p_j["ok"]):
        return {"vector": "mut-short-digest", "mismatches": m_diffs}
    verdict = p_j["contracts"][0]
    if p_j["ok"] or verdict["ok"] or verdict["reasons"] != ["proof.not_green"] or [
        (r["case"], r["level"], r["state"]) for r in verdict["results"]
    ] != [("c1", "unit", "verified")]:
        return {"vector": "mut-short-digest", "verifier_verdict": verdict, "verifier_ok": p_j["ok"]}
    return None


def check_reuse_mut(drift_bin: Path, verifier: Path, *args: Any) -> dict[str, Any] | None:
    from verdict_sig_parity import check_mutant_manifest_order_parity

    return first_divergence(
        partial(check_root_separation_and_base_profiles_parity, drift_bin, verifier.parent),
        partial(check_short_mutation_digest_parity, drift_bin, verifier, *args),
        partial(check_mutant_manifest_order_parity, drift_bin, verifier, *args),
    )


def check_signed_performance_attestation_parity(ctx: tuple[Any, ...], helpers: dict[str, Any]) -> dict[str, Any] | None:
    dbin, tp, dv, prof, seal, cfg, approve = ctx
    h1, h2, snap, rl = helpers["H1"], helpers["H2"], helpers["SNAP"], helpers["RL"]
    root = tp.resolve() / "signed-performance"
    area = root / "candidate"
    cd, pd, pp, cp = helpers["setup"](area, prof, seal, cfg)
    cid, bid = "signed-perf", "rss"
    bundle_path = area / "measurements"
    bundle_path.mkdir()

    def measurement_file(name: str, doc: dict[str, Any]) -> str:
        data = json.dumps(doc).encode("utf-8")
        (bundle_path / name).write_bytes(data)
        return "sha256:" + hashlib.sha256(data).hexdigest()

    protocol = measurement_file("protocol.json", {
        "schema": "drift.performance-protocol/1", "workload_ref": h1, "sampling_unit": "process",
        "warmup_runs": 0, "min_runs": 1, "min_samples": 1, "aggregation": "max_observed",
        "error_policy": "fail_run", "confidence_method": "direct_observed", "environment_keys": ["runner"],
        "adapter_ref": h2,
    })
    environment = measurement_file("env.json", {
        "schema": "drift.performance-environment/1", "attributes": {"runner": "parity"},
    })
    budget = f"""[assurance.budgets.{bid}]
case = "c1"
metric = "process_rss"
unit = "byte"
aggregation = "max_observed"
op = "le"
limit = 8192
evidence = "observed"
enforce = "release"
workload_ref = "{h1}"
protocol_ref = "{protocol}"
environment_ref = "{environment}"
"""
    digest = helpers["mk_c"](cd, pp, approve, cid, budget)
    contract = cd / f"{cid}.toml"
    parsed = dv.verify_contract_toml(contract, pd)
    requirement = {"budget": bid, "requirement_ref": parsed["budgets"][bid]["requirement_ref"]}
    subject = {"artifact_ref": h1, "source_tree": snap}
    run = {"run_id": "perf-parity", "subject": subject}
    receipt_digest = measurement_file("receipt.json", {
        **run, "schema": "drift.performance-receipt/1", "run_status": "passed", "contract": cid,
        "contract_ref": parsed["ref"], "workload_ref": h1, "protocol_ref": protocol,
        "environment_ref": environment, "environment_observed": {"runner": "parity"}, "adapter_ref": h2,
        "results": [{
            **requirement, "case": "c1", "metric": "process_rss", "unit": "byte",
            "aggregation": "max_observed", "evidence": "observed", "estimate": 4096,
            "sample_count": 1, "run_count": 1,
        }],
    })
    manifest = bundle_path / "run.json"
    helpers["wj"](manifest, {
        **run, "schema": "drift.performance-run/1",
        "expected_budgets": [{"contract": cid, **requirement}],
        "objects": {protocol: "protocol.json", environment: "env.json"},
        "receipts": [{"path": "receipt.json", "digest": receipt_digest}],
    })
    ev = area / "ev"
    ev.mkdir()
    helpers["wrun"](ev, {cid: digest}, snap)

    key, trust_root = root / "signer", root / "allowed_signers"
    keygen = shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"
    kg = subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], capture_output=True, text=True)
    if kg.returncode:
        return {"kind": "signed_performance_keygen", "stderr": kg.stderr}
    pubkey = " ".join(helpers["rt"](key.with_suffix(".pub")).split()[:2])
    namespace = "drift-attestation@v1"
    allowed_signer = f'perf@example.test namespaces="{namespace}" {pubkey}'
    helpers["wt"](trust_root, allowed_signer + "\n")
    trust_ref = "sha256:" + hashlib.sha256(allowed_signer.encode("utf-8")).hexdigest()
    att, sig = root / "att.json", root / "att.json.sig"
    args = [
        str(contract), "--config", str(cp), "--events", str(ev), "--phase", rl,
        "--measurements", str(manifest), "--subject-artifact", h1,
        "--attest", str(att), "--trust-root", str(trust_root), "--json",
    ]
    cli_cmd = [str(Path(dbin).resolve()), "gate", *args, "--explain"]
    ver_r = subprocess.run([str(Path(dbin).resolve()), "version", "--json"], cwd=area, capture_output=True, text=True)
    has_ent = (
        ver_r.returncode == 0
        and ver_r.stdout.strip() != ""
        and json.loads(ver_r.stdout).get("effective_edition") == "enterprise"
    )
    signed = subprocess.run([*cli_cmd, "--ssh-sign", str(key)], cwd=area, capture_output=True, text=True)
    if not has_ent:
        if signed.returncode != 2 or "DRIFT Enterprise" not in signed.stderr:
            return helpers["err"]("signed_performance_free_gate", signed, [], cli_stdout=signed.stdout)
        return None
    if signed.returncode or not att.is_file() or not sig.is_file():
        return helpers["err"]("signed_performance_emit", signed, [], cli_stdout=signed.stdout)
    att_bytes, sig_bytes = att.read_bytes(), sig.read_bytes()
    manifest_bytes = manifest.read_bytes()
    att_doc = json.loads(att_bytes)
    if att_doc.get("ok") is not True or att_doc.get("evidence", {}).get("performance_manifest") != "sha256:" + hashlib.sha256(manifest_bytes).hexdigest():
        return {"kind": "signed_performance_attestation", "attestation": att_doc}

    for case, reasons in (("original", []), ("manifest_whitespace", ["trust.subject_mismatch"])):
        if reasons:
            manifest.write_bytes(manifest_bytes + b"\n")
        cli = subprocess.run(cli_cmd, cwd=area, capture_output=True, text=True)
        py = run_verifier(subprocess.run, Path(dv.__file__).resolve(), [*args, "--profiles", str(pd)],
                          cwd=area, capture_output=True, text=True)
        ok = not reasons
        expected_rc = 0 if ok else 1
        if cli.returncode != expected_rc or py.returncode != expected_rc:
            return helpers["err"](
                "signed_performance_exit", cli, py.stderr, case=case,
                py_rc=py.returncode, cli_stdout=cli.stdout, py_stdout=py.stdout,
            )
        cli_doc, py_doc = json.loads(cli.stdout), json.loads(py.stdout)
        py_contract = py_doc["contracts"][0]
        mismatches = dv.compare_gate_parity(cli_doc, py_doc["contracts"], py_doc["ok"])
        expected_trust = {
            "namespace": namespace, "signature_valid": ok, "signer_authorized": ok,
            "human_intervention": "unattested_key_use", "trust_root_ref": trust_ref,
        }
        if (
            mismatches or cli_doc.get("ok") is not ok or py_doc.get("ok") is not ok
            or py_contract.get("reasons") != reasons
            or cli_doc.get("claim_scope", {}).get("trust_verification") != expected_trust
            or py_contract.get("trust_verification") != expected_trust
            or att.read_bytes() != att_bytes or sig.read_bytes() != sig_bytes
        ):
            return {"kind": "signed_performance_parity", "case": case, "mismatches": mismatches, "cli": cli_doc, "python": py_doc}
    return None


if __name__ == "__main__":
    failure = run_hardening_parity(Path(sys.argv[1]), Path(__file__).resolve().parent)
    if failure:
        print(json.dumps(failure, indent=2), file=sys.stderr)
        sys.exit(1)
    print("root separation and strict-hex parity: ok")

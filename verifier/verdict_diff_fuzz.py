#!/usr/bin/env python3
"""Seeded differential verdict fuzzer between `drift gate` and `drift_verify.py` (MIT License)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))
import drift_verify as dv  # noqa: E402
import drift_verify_obs as dvo  # noqa: E402
from redteam_false_green_fixtures import _config_toml as fixture_config_toml  # noqa: E402
from verdict_receipt_parity import run_receipt_parity_matrix  # noqa: E402

PROFILE_TOML = """drift = "0.3"
profile = "fuzz@1"

[schema.when]
op = { type = "string" }
base_amt = { type = "int" }

[schema.then]
status = { type = "int" }
tag = { type = "string" }
tags = { type = "array" }
price = { type = "string" }
nums = { type = "array" }
total = { type = "int" }
fee = { type = "int" }
"""

OPERATORS = ("eq", "contains_str", "contains_list", "dec_eq", "series", "peer_balance", "peer_tol", "frame_restricted", "frame_unrestricted")


def _config_toml(proof: str, req_obs: bool) -> str:
    return fixture_config_toml(proof, owner="fuzz-owner", require_observations=req_obs)


def _sealed_fixture_config(proof: str, req_obs: bool) -> str:
    return _seal_config(_config_toml(proof, req_obs))


def _make_contract_and_obs(cid: str, op_kind: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """Return (contract_toml, valid_payload, invalid_payload) for one case."""
    if op_kind == "contains_str":
        then_s = 'then.tag = { contains = "ok" }\n'
        good, bad = {"tag": "status-ok-1"}, {"tag": "status-err-1"}
    elif op_kind == "contains_list":
        then_s = 'then.tags = { contains = ["a", "b"] }\n'
        good, bad = {"tags": ["a", "b", "c"]}, {"tags": ["a", "c"]}
    elif op_kind == "dec_eq":
        then_s = 'then.price = "10.00"\n'
        good, bad = {"price": {"$t": "dec", "v": "10.00"}}, {"price": {"$t": "dec", "v": "10.01"}}
    elif op_kind == "series":
        then_s = 'then.nums = { series = { monotonic = "non_decreasing", sum_total = 10, step_max_delta = 4 } }\n'
        good, bad = {"nums": [2, 3, 5]}, {"nums": [2, 7, 1]}
    elif op_kind == "peer_balance":
        then_s = 'then.fee = 20\nthen.total = { peer = { balance = { add = ["when.base_amt"], sub = ["then.fee"] } } }\n'
        good, bad = {"fee": 20, "total": 80}, {"fee": 20, "total": 85}
    elif op_kind == "peer_tol":
        then_s = 'then.fee = 20\nthen.total = { peer = { balance = { add = ["when.base_amt"], sub = ["then.fee"] } }, tol = { abs = 2 } }\n'
        good, bad = {"fee": 20, "total": 82}, {"fee": 20, "total": 85}
    else:
        then_s = 'then.status = 200\nthen.tag = "lamp"\n'
        good, bad = {"status": 200, "tag": "lamp"}, {"status": 500, "tag": "lamp"}

    sc_w, case_w = "[]", ""
    if op_kind == "frame_restricted":
        sc_w, case_w = '["DB"]', "writes = []\n"
    elif op_kind == "frame_unrestricted":
        sc_w, case_w = '["DB"]', 'writes = ["DB"]\n'

    toml_s = (
        f'drift = "0.3"\nid = "{cid}"\nintent = "Fuzz contract {cid}."\n\n'
        '[use]\nprofile = "fuzz@1"\n\n'
        f'[scope]\nsurface = "fuzz"\nwrites = {sc_w}\nreads = ["s"]\nindirect = "none"\n\n'
        f'[cases.c1]\nat = ["unit"]\n{case_w}when.op = "run"\nwhen.base_amt = 100\n'
        f"{then_s}"
    )
    return toml_s, good, bad


def _approve_in_memory(toml_s: str, prof_path: Path) -> tuple[str, str]:
    """Compute dr2b/dr2a seals using the Python verifier so setup needs 0 subprocess spawns."""
    with tempfile.TemporaryDirectory(prefix="drift-vf-ap-") as td:
        p = Path(td) / "c.toml"
        p.write_text(toml_s, encoding="utf-8")
        res = dv.verify_contract_toml(p, prof_path.parent)
        b_ref = "dr2b:" + res["digest"].split(":")[-1][:12]
        a_ref = "dr2a:" + res["assurance_digest"].split(":")[-1][:12]
        sealed = (
            toml_s
            + f'\n[approval]\nbehavior_ref = "{b_ref}"\nassurance_ref = "{a_ref}"\n'
            + 'by = "fuzz-owner"\nat = 2026-11-21T00:00:00Z\n'
        )
        return sealed, res["digest"]


def _seal_config(cfg_toml: str) -> str:
    with tempfile.TemporaryDirectory(prefix="drift-vf-cfg-") as td:
        p = Path(td) / "config.toml"
        p.write_text(cfg_toml, encoding="utf-8")
        _, dig, _ = dv.verify_config_toml(p)
        ref = dv.dr1_ref(dig)
        return cfg_toml + f'\n[approval]\nref = "{ref}"\nby = "fuzz-owner"\nat = 2026-11-21T00:00:00Z\n'


CAPS_03 = ["rel-keys-guard/1", "rel-linear-balance/1", "rel-peer-sum/1", "rel-series/1", "rel-tol/1", "unit-conversion/1"]


def _gen_events_for_contract(
    rng: random.Random,
    cid: str,
    dig: str,
    good_pay: dict[str, Any],
    bad_pay: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Generate 1..4 events and surviving test IDs for one contract."""
    n = rng.randint(1, 3)
    events: list[dict[str, Any]] = []
    discovered: list[str] = []
    stale_dig = "dr2b:" + ("0" * 12)
    for i in range(n):
        tid = f"t_{cid}.py#m{i}"
        if rng.random() < 0.8:
            discovered.append(tid)
        # Optionally emit an earlier superseded event for the same test.
        if rng.random() < 0.25:
            events.append({
                "test": tid, "contract": cid, "cases": ["c1"], "level": "unit",
                "outcome": rng.choice(["passed", "failed"]), "read": [],
                "digest": dig, "schema": "0.3", "capabilities": CAPS_03,
            })
        outcome = rng.choices(["passed", "failed", "skipped"], weights=[75, 15, 10])[0]
        use_dig = stale_dig if rng.random() < 0.12 else dig
        cases = ["c1", "orphan"] if rng.random() < 0.08 else ["c1"]
        read = ["c1"] if rng.random() < 0.65 else []
        ev: dict[str, Any] = {
            "test": tid, "contract": cid, "cases": cases, "level": "unit",
            "outcome": outcome, "read": read, "digest": use_dig, "schema": "0.3", "capabilities": CAPS_03,
        }
        obs_roll = rng.random()
        if obs_roll < 0.65:
            obs_e: dict[str, Any] = {"schema": "drift.observation/1", "payload": good_pay if obs_roll < 0.45 else bad_pay}
            fr_mode = rng.choice(("absent", "empty_obj", "empty_writes", "db_write"))
            if fr_mode == "empty_obj":
                obs_e["frame"] = {}
            elif fr_mode == "empty_writes":
                obs_e["frame"] = {"writes": []}
            elif fr_mode == "db_write":
                obs_e["frame"] = {"writes": ["DB"]}
            ev["observations"] = {"c1": obs_e}
        events.append(ev)
    return events, sorted(set(discovered))


def _norm_verdict(c: dict[str, Any]) -> dict[str, Any]:
    res = c.get("results") if "results" in c else (c.get("summary") or {}).get("results") or []
    return {
        "ok": bool(c.get("ok")),
        "reasons": sorted(c.get("reasons") or []),
        "results": sorted(
            [{"case": r["case"], "level": r["level"], "state": r["state"]} for r in res],
            key=lambda x: (x["case"], x["level"]),
        ),
        "gone": int(c.get("gone", (c.get("summary") or {}).get("gone", 0))),
        "ignored": int(c.get("ignored", 0)),
        "superseded": int(c.get("superseded", (c.get("summary") or {}).get("superseded", 0))),
    }


def _run(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)


def _eval_bucket(
    drift_bin: Path,
    c_dir: Path,
    cfg_p: Path,
    ev_dir: Path,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    env = {**os.environ, "DRIFT_EDITION": "free", "DRIFT_NO_OPS_LOG": "1"}
    p = _run([str(drift_bin), "gate", str(c_dir), "--config", str(cfg_p), "--events", str(ev_dir), "--json"], env)
    if p.returncode not in (0, 1):
        raise RuntimeError(f"drift gate crashed (exit {p.returncode}): {p.stderr}")
    cli_doc = json.loads(p.stdout)
    cli_map = {c["contract"]: _norm_verdict(c) for c in cli_doc["contracts"]}

    cfg_st, _, pol = dv.verify_config_toml(cfg_p)
    events, gone, inc, ev_errs, *_ = dv.load_proof_events([ev_dir])
    min_proof = pol.get("proof", "bound") if pol.get("pack") == "core@1" else "bound"
    py_map: dict[str, dict[str, Any]] = {}
    for cp in sorted(c_dir.glob("*.toml")):
        ct = dv.verify_contract_toml(cp, c_dir.parent / "profiles")
        # Compute per-contract gone count matching CLI (events filtered to this contract).
        c_res = dv.evaluate_contract(
            ct, cfg_st, events, gone.get(ct["id"], 0) if isinstance(gone, dict) else gone, inc, ev_errs, policy=pol, min_proof=min_proof
        )
        py_map[ct["id"]] = _norm_verdict(c_res)
    return cli_map, py_map


def shrink_divergence(
    events: list[dict[str, Any]],
    tests: list[str],
    check_diverges: Any,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Delta-shrink an event list + inventory while preserving a divergence."""
    cur_ev = list(events)
    cur_t = list(tests)
    changed = True
    while changed and len(cur_ev) > 1:
        changed = False
        for i in range(len(cur_ev)):
            cand = cur_ev[:i] + cur_ev[i + 1:]
            if check_diverges(cand, cur_t):
                cur_ev = cand
                changed = True
                break
    return cur_ev, cur_t


def _event_validation_parity(drift_bin: Path, root: Path) -> dict[str, Any] | None:
    c_dir, p_dir, ev_dir = root / ".drift/contracts", root / ".drift/profiles", root / "events"
    for directory in (c_dir, p_dir, ev_dir):
        directory.mkdir(parents=True)
    profile = p_dir / "fuzz@1.toml"
    profile.write_text(PROFILE_TOML + '''
x = { type = "num" }
meters = { type = "num", unit = "m" }
units = { type = "num", unit = "u" }
peer_x = { type = "any" }
peer_y = { type = "any" }
peer_z = { type = "any" }

[units]
"dm->m" = 0.1
"k->u" = 1000
''', encoding="utf-8")
    config = root / ".drift/config.toml"
    config.write_text(_sealed_fixture_config("verified", False), encoding="utf-8")
    raw, _, _ = _make_contract_and_obs("probe", "eq")
    sealed, digest = _approve_in_memory(raw, profile)
    (c_dir / "probe.toml").write_text(sealed, encoding="utf-8")
    (ev_dir / "probe.meta.json").write_text(
        json.dumps({"version": 1, "classes": ["Suite"], "tests": ["Suite#run"]}), encoding="utf-8"
    )
    event = {"schema": "0.3", "digest": digest, "contract": "probe", "level": "unit",
             "test": "Suite#run", "cases": ["c1"], "read": ["c1"], "outcome": "passed"}
    verifier = SCRIPTS_DIR / "drift_verify.py"
    args = [str(c_dir), "--config", str(config), "--events", str(ev_dir), "--json"]
    env = {**os.environ, "DRIFT_EDITION": "free", "DRIFT_NO_OPS_LOG": "1"}
    def compare(vector: str, record: dict[str, Any], expected: int, malformed: bool = False) -> dict[str, Any] | None:
        (ev_dir / "probe.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
        cli = _run([str(drift_bin), "gate", *args], env)
        py = _run([sys.executable, "-B", str(verifier), *args], env)
        if cli.returncode != expected or py.returncode != expected:
            return {"vector": vector, "event": record, "expected_exit": expected, "cli": cli.returncode,
                    "verifier": py.returncode, "cli_output": cli.stdout + cli.stderr,
                    "verifier_output": py.stdout + py.stderr}
        cli_doc, py_doc = json.loads(cli.stdout), json.loads(py.stdout)
        verdicts = py_doc["contracts"]
        diffs = dv.compare_gate_parity(cli_doc, verdicts, py_doc["ok"])
        if malformed and "events.invalid" not in verdicts[0]["reasons"]:
            diffs.append("malformed event must report events.invalid")
        return {"vector": vector, "event": record, "mismatches": diffs} if diffs else None

    for patch in ({}, {"contract": "probe\n"}, {"cases": ["c1\n"]}, {"level": "unit\n"},
                  {"digest": ""}, {"schema": ""}, {"cases": ["c1", "c1"]}, {"read": ["c1", "c1"]}):
        record = event | patch
        if div := compare("validation", record, int(bool(patch)), bool(patch)):
            return div
        if ["c1", "c1"] in patch.values():
            schema = record.pop("schema")
            if div := compare("schema-last duplicates", record | {"schema": schema}, 1, True):
                return div
            # The raw parser accepts the line; the 0.3 gate ignores schema-less evidence.
            if div := compare("schema-less duplicates", record, 1):
                return div

    # Missing proof digest is accepted by the parser, but never by gate.
    if div := compare("digest absent", {k: v for k, v in event.items() if k != "digest"}, 1):
        return div
    # A foreign digest is ignored before handshake applicability.
    if div := compare("foreign digest", event | {"digest": "dr2b:000000000000"}, 1):
        return div
    handshake_raw, _, _ = _make_contract_and_obs("probe", "peer_balance")
    sealed, handshake_digest = _approve_in_memory(handshake_raw, profile)
    (c_dir / "probe.toml").write_text(sealed, encoding="utf-8")
    handshake_event = event | {"digest": handshake_digest}
    if div := compare("handshake accepted", handshake_event | {"capabilities": CAPS_03}, 0):
        return div
    if div := compare("handshake rejected", handshake_event, 1, True):
        return div

    config.write_text(_sealed_fixture_config("verified", True), encoding="utf-8")
    raw = raw.split("then.status", 1)[0]
    def compare_observation(clauses: str, payload: dict[str, Any], expected: int, presence: dict[str, str] | None = None, want: str | None = None) -> dict[str, Any] | None:
        sealed, digest = _approve_in_memory(raw + clauses, profile)
        p_path = c_dir / "probe.toml"
        p_path.write_text(sealed, encoding="utf-8")
        obs: dict[str, Any] = {"schema": "drift.observation/1", "outcome": "returned", "payload": payload, **({"presence": presence} if presence else {})}
        if div := compare(clauses, event | {"digest": digest, "capabilities": CAPS_03, "observations": {"c1": obs}}, expected):
            return div
        if want:
            o_file = root / "obs-eval.json"
            o_file.write_text(json.dumps(obs), encoding="utf-8")
            ev_r = _run([str(drift_bin), "eval", f"{p_path}#c1", "--observation", str(o_file), "--profiles", str(p_dir), "--json"], env)
            if ev_r.returncode not in (0, 1):
                return {"vector": f"eval:{clauses}", "cli": ev_r.returncode, "stderr": ev_r.stderr}
            v_out, py_out = json.loads(ev_r.stdout).get("outcome"), dvo._judge(dv.verify_contract_toml(p_path, p_dir), "c1", obs)
            if v_out != want or py_out != want:
                return {"vector": f"eval:{clauses}", "presence": presence, "want": want, "v": v_out, "py": py_out}
        return None

    for key, clause, value, expected in (
        ("x", "eq = 1.0, tol = { abs = 0.1 }", 1.1, 1),
        ("meters", 'eq = 3, convert_from = "dm"', 0.3, 1),
        ("meters", 'max = 3, convert_from = "dm"', 0.30000000000000004, 0),
        ("units", 'max = 9007199254740.992, convert_from = "k"', {"$t": "i64", "v": "9007199254740993"}, 0),
    ):
        if div := compare_observation(f"then.{key} = {{ {clause} }}\n", {key: value}, expected):
            return div

    sum_clause = 'then.peer_y = { peer = { sum = ["then.peer_x", "then.peer_z"] }, tol = { abs = 0 } }\n'
    for clauses, operands, expected in (
        ('then.peer_x = { min = 0 }\nthen.peer_z = 0\n' + sum_clause,
         (("i64", "9007199254740992"), ("i64", "9007199254740993"), ("i64", "0")), 1),
        ('then.peer_x = { min = 0 }\nthen.peer_z = 2\n' + sum_clause,
         (("i64", "1"), ("i64", "3"), ("i64", "2")), 0),
        ('then.peer_x = { min = 0 }\nthen.peer_z = 2\n' + sum_clause,
         (("i64", "1"), ("i64", "3"), ("f64", "2.0")), 1),
        ('then.peer_x = "0.1"\nthen.peer_z = "0.2"\n' + sum_clause,
         (("dec", "0.1"), ("dec", "0.3"), ("dec", "0.2")), 0),
        ('then.peer_x = "1.0"\nthen.peer_z = 2\n' + sum_clause,
         (("dec", "1.0"), ("dec", "3.0"), ("i64", "2")), 1),
        ('then.peer_x = "9007199254740992.5"\nthen.peer_y = { peer = { le = "then.peer_x" } }\n',
         (("dec", "9007199254740992.5"), ("i64", "9007199254740993")), 0),
    ):
        payload = {f"peer_{key}": {"$t": typ, "v": value} for key, (typ, value) in zip("xyz", operands)}
        if div := compare_observation(clauses, payload, expected):
            return div

    # D493: collapsed presence parity on not_in and keys (gate + 3-valued eval parity).
    ms = {"e": "exact", "n": "null_collapsed", "a": "absent_collapsed", "u": "unobservable"}
    os_ = {"p": "passed", "v": "violated", "i": "inconclusive"}
    nv, mb, mo = {"$t": "null"}, {"a": {"bad": 1}}, {"a": 1}
    for expr, val, spec in (
        ("not_in = [5]", nv, "ep ni ai ui"), ("not_in = [5]", 6, "np"), ("not_in = [5]", 5, "nv"),
        ("not_in = [5], len = { min = 1 }", nv, "ev ni ai"), ("min = 1, not_in = [5]", nv, "nv"),
        ("in = [6], not_in = [5]", nv, "nv"), ('keys = { allow = ["a"], forbid = ["bad"] }', mb, "ev ni ai ui"),
        ('keys = { forbid = ["bad"] }', mb, "nv"), ('keys = { forbid = ["bad"] }', mo, "ep ni"),
        ('keys = { allow = ["a"] }, peer = { eq = "when.op" }', mo, "ev ni"),
    ):
        for pr in spec.split():
            m, w = ms[pr[0]], os_[pr[1]]
            if div := compare_observation(f"then.peer_x = {{ {expr} }}\n", {"peer_x": val}, int(w != "passed"), {"/peer_x": m}, w):
                return div
    for nc, ov, spec in (({"not_in": [None, 5]}, None, "ev nv av ui"), ({"in": [None, 6], "not_in": [5]}, None, "ni ai"), ({"keys": {}}, mo, "ep np ap ui"), ({"keys": {}}, 1, "nv")):
        for pr in spec.split():
            m, w = ms[pr[0]], os_[pr[1]]
            got = dvo._cl(nc, ov, "/x", {"/x": m}, {}, "", lambda _: dvo._ABS)
            if got != w:
                return {"vector": "direct-cl", "norm": nc, "mode": m, "want": w, "got": got}

    # Verify CLI <-> MIT parity on precompiled mutant rel deltas in mutants.json (+ valid rel, - unknown key).
    config.write_text(_sealed_fixture_config("killed", False), encoding="utf-8")
    m_sealed, m_dig = _approve_in_memory(raw + "then.status = 200\n", profile)
    (c_dir / "probe.toml").write_text(m_sealed, encoding="utf-8")
    (ev_dir / "probe.jsonl").write_text(json.dumps(event | {"digest": m_dig, "capabilities": CAPS_03}) + "\n", encoding="utf-8")
    mut_dir = root / "mut-ev"
    mut_dir.mkdir(exist_ok=True)
    env_ent = {k: v for k, v in env.items() if k != "DRIFT_EDITION"}
    ver_r = _run([str(drift_bin), "version", "--json"], env_ent)
    has_ent_mutants = (
        ver_r.returncode == 0
        and ver_r.stdout.strip() != ""
        and json.loads(ver_r.stdout).get("effective_edition") == "enterprise"
    )
    for tag, extra_m, m_out, want_rc in (
        ("mut-rel-ok", {"rel": {"then.status": {"eq": 201}}}, "killed", 0),
        ("mut-rel-survived", {"rel": {"then.status": {"eq": 201}}}, "survived", 1),
        ("mut-rel-bad", {"rel_bad": 1}, "killed", -1),
    ):
        m_doc = {"version": 1, "contracts": [{"id": "probe", "digest": m_dig, "mutants": [{"id": "c1:/cases/c1/then/status", "case": "c1", "path": "/cases/c1/then/status", "operator": "add-one", "before": 200, "after": 201, **extra_m}]}]}
        m_txt = json.dumps(m_doc, separators=(",", ":")) + "\n"
        m_file = root / f"{tag}.json"
        m_file.write_text(m_txt, encoding="utf-8")
        m_sha = "sha256:" + hashlib.sha256(m_txt.encode("utf-8")).hexdigest()
        (mut_dir / "r.jsonl").write_text(json.dumps({"manifest": m_sha, "contract": "probe", "digest": m_dig, "mutant": "c1:/cases/c1/then/status", "case": "c1", "outcome": m_out, "control": "passed"}) + "\n", encoding="utf-8")
        m_args = ["gate", str(c_dir), "--config", str(config), "--events", str(ev_dir), "--mutants", str(m_file), "--mutation-events", str(mut_dir), "--json"]
        c_r = _run([str(drift_bin), *m_args], env_ent)
        p_r = _run([sys.executable, "-B", str(verifier), *m_args[1:]], env_ent)
        if not has_ent_mutants:
            if c_r.returncode != 2 or "DRIFT Enterprise" not in c_r.stderr:
                return {"vector": tag, "cli": c_r.returncode, "stderr": c_r.stderr, "expected": "exit 2 (DRIFT Enterprise)"}
            if want_rc < 0:
                if p_r.returncode == 0:
                    return {"vector": tag, "verifier": p_r.returncode}
                continue
            if p_r.returncode != want_rc or json.loads(p_r.stdout).get("ok") != (want_rc == 0):
                return {"vector": tag, "verifier": p_r.returncode, "stdout": p_r.stdout}
            continue
        if want_rc < 0:
            if c_r.returncode == 0 or p_r.returncode == 0:
                return {"vector": tag, "cli": c_r.returncode, "verifier": p_r.returncode}
            continue
        if c_r.returncode != want_rc or p_r.returncode != want_rc:
            return {"vector": tag, "cli": c_r.returncode, "verifier": p_r.returncode}
        c_j, p_j = json.loads(c_r.stdout), json.loads(p_r.stdout)
        if m_diffs := dv.compare_gate_parity(c_j, p_j["contracts"], p_j["ok"]):
            return {"vector": tag, "mismatches": m_diffs}
    return None


def run_fuzz(drift_bin: Path, cases: int, seed: int) -> dict[str, Any]:
    t0 = time.monotonic()
    rng = random.Random(seed)
    buckets = [
        ("bound", False),
        ("verified", False),
        ("bound", True),
        ("verified", True),
    ]
    per_bucket = max(1, (cases + len(buckets) - 1) // len(buckets))
    checked = 0

    with tempfile.TemporaryDirectory(prefix="drift-verdict-fuzz-") as td:
        tp = Path(td)
        for bi, (proof, req_obs) in enumerate(buckets):
            bdir = tp / f"b{bi}"
            c_dir, p_dir, ev_dir = bdir / ".drift/contracts", bdir / ".drift/profiles", bdir / "events"
            for d in (c_dir, p_dir, ev_dir):
                d.mkdir(parents=True)
            prof_p = p_dir / "fuzz@1.toml"
            prof_p.write_text(PROFILE_TOML, encoding="utf-8")
            cfg_p = bdir / ".drift/config.toml"
            cfg_p.write_text(_sealed_fixture_config(proof, req_obs), encoding="utf-8")

            specs: dict[str, tuple[str, list[dict[str, Any]], list[str]]] = {}
            for ci in range(per_bucket):
                if checked >= cases:
                    break
                cid = f"c{bi}-{ci:02d}"
                op_kind = OPERATORS[(bi * per_bucket + ci) % len(OPERATORS)]
                raw_toml, good_pay, bad_pay = _make_contract_and_obs(cid, op_kind)
                sealed, dig = _approve_in_memory(raw_toml, prof_p)
                (c_dir / f"{cid}.toml").write_text(sealed, encoding="utf-8")
                evs, disc = _gen_events_for_contract(rng, cid, dig, good_pay, bad_pay)
                specs[cid] = (sealed, evs, disc)
                checked += 1

            all_evs: list[dict[str, Any]] = []
            all_tests: list[str] = []
            all_classes: set[str] = set()
            for cid, (_, evs, disc) in specs.items():
                all_evs.extend(evs)
                all_tests.extend(disc)
                all_classes.update(t.split("#", 1)[0] for t in disc)
            (ev_dir / "batch.jsonl").write_text("\n".join(json.dumps(e, separators=(",", ":")) for e in all_evs) + "\n", encoding="utf-8")
            (ev_dir / "batch.meta.json").write_text(json.dumps({"version": 1, "classes": sorted(all_classes), "tests": sorted(set(all_tests))}) + "\n", encoding="utf-8")
            cli_map, py_map = _eval_bucket(drift_bin, c_dir, cfg_p, ev_dir)
            for cid in sorted(specs):
                cv, pv = cli_map[cid], py_map[cid]
                if {k: cv[k] for k in ("ok", "reasons", "results", "ignored", "superseded")} != {k: pv[k] for k in ("ok", "reasons", "results", "ignored", "superseded")}:
                    sealed, orig_evs, orig_disc = specs[cid]
                    def _still_div(evs_try: list[dict[str, Any]], tests_try: list[str]) -> bool:
                        sdir = tp / f"shrink-{cid}"
                        sc = sdir / ".drift/contracts"
                        sp = sdir / ".drift/profiles"
                        se = sdir / "events"
                        for d in (sc, sp, se):
                            d.mkdir(parents=True, exist_ok=True)
                        (sp / "fuzz@1.toml").write_text(PROFILE_TOML, encoding="utf-8")
                        scfg = sdir / ".drift/config.toml"
                        scfg.write_text(_sealed_fixture_config(proof, req_obs), encoding="utf-8")
                        (sc / f"{cid}.toml").write_text(sealed, encoding="utf-8")
                        (se / "s.jsonl").write_text("\n".join(json.dumps(e) for e in evs_try) + "\n", encoding="utf-8")
                        cls = sorted({t.split("#", 1)[0] for t in tests_try})
                        (se / "s.meta.json").write_text(json.dumps({"version": 1, "classes": cls, "tests": sorted(tests_try)}) + "\n", encoding="utf-8")
                        cm, pm = _eval_bucket(drift_bin, sc, scfg, se)
                        return cm[cid] != pm[cid]
                    min_evs, min_t = shrink_divergence(orig_evs, orig_disc, _still_div)
                    return {
                        "ok": False,
                        "checked": checked,
                        "seed": seed,
                        "elapsed_s": round(time.monotonic() - t0, 3),
                        "divergence": {"contract": cid, "proof": proof, "require_observations": req_obs, "cli": cv, "verifier": pv, "minimal_events": min_evs, "minimal_tests": min_t},
                    }

    return {"ok": True, "checked": checked, "seed": seed, "elapsed_s": round(time.monotonic() - t0, 3)}


def main() -> int:
    ap = argparse.ArgumentParser(description="Differential verdict fuzzer (drift gate vs drift_verify.py)")
    ap.add_argument("--drift", default=".build/drift", help="Path to drift CLI binary")
    ap.add_argument("--cases", type=int, default=60, help="Number of seeded contracts to evaluate")
    ap.add_argument("--seed", type=int, default=20261121, help="PRNG seed")
    ap.add_argument("--self-test-shrink", action="store_true", help="Verify shrinker minimizes an injected mismatch")
    ap.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = ap.parse_args()

    if args.self_test_shrink:
        evs = [{"id": i, "bad": (i == 3)} for i in range(6)]
        min_e, _ = shrink_divergence(evs, ["t#0"], lambda es, _: any(e["bad"] for e in es))
        assert len(min_e) == 1 and min_e[0]["id"] == 3, min_e
        print("verdict_diff_fuzz shrink self-test: ok")
        return 0

    drift_bin = Path(args.drift)
    rep = run_fuzz(drift_bin, args.cases, args.seed)
    # Keep fixed regression vectors separate from the seeded fuzz timing budget.
    if rep["ok"]:
        with tempfile.TemporaryDirectory(prefix="drift-event-parity-") as td:
            tp = Path(td)
            if divergence := _event_validation_parity(drift_bin, tp / "events"):
                rep.update(ok=False, divergence=divergence)
            elif receipt_div := run_receipt_parity_matrix(drift_bin, tp / "receipts", dv, PROFILE_TOML, _seal_config, _config_toml, _approve_in_memory):
                rep.update(ok=False, divergence=receipt_div)
    if args.json:
        print(json.dumps(rep, sort_keys=True))
    elif rep["ok"]:
        print(f"verdict_diff_fuzz: ok ({rep['checked']} seeded contracts, 0 divergences, seed={rep['seed']}, {rep['elapsed_s']:.2f}s)")
    else:
        print("verdict_diff_fuzz: FAIL", json.dumps(rep["divergence"], indent=2), file=sys.stderr)
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

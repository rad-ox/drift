#!/usr/bin/env python3
"""CLI <-> MIT verifier parity matrix for opt-in symmetry-matrix@1 (D527)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
ROOT = SCRIPTS_DIR.parent
SYM_DIR = ROOT / "conformance" / "symmetry"
PROFILES_DIR = ROOT / "profiles"


def _run(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, env=env, capture_output=True, text=True)


def _setup_symmetry_area(
    drift_bin: Path,
    root: Path,
    contract_name: str,
    seal: Any,
    cfg: Any,
    *,
    extra_replace: tuple[str, str] | None = None,
) -> tuple[Path, Path, Path, str, str]:
    cd, pd, ev = root / ".drift/contracts", root / ".drift/profiles", root / "ev"
    for d in (cd, pd, ev):
        d.mkdir(parents=True, exist_ok=True)
    for pf in ("symmetry-matrix@1.toml", "library-api@1.toml"):
        shutil.copy2(PROFILES_DIR / pf, pd / pf)
    cp = root / ".drift/config.toml"
    cp.write_text(seal(cfg("verified", True)), encoding="utf-8")
    raw = (SYM_DIR / contract_name).read_text(encoding="utf-8")
    if extra_replace is not None:
        raw = raw.replace(extra_replace[0], extra_replace[1], 1)
    cid = contract_name[:-5]
    cpath = cd / contract_name
    cpath.write_text(raw, encoding="utf-8")
    subprocess.run(
        [str(drift_bin), "approve", str(cpath), "--by", "fuzz-owner", "--at", "2026-12-09T00:00:00Z"],
        check=True, capture_output=True, text=True,
    )
    chk = subprocess.run(
        [str(drift_bin), "check", str(cpath), "--json"],
        check=True, capture_output=True, text=True,
    )
    dig = json.loads(chk.stdout)["files"][0]["digest"]
    return cpath, cp, ev, cid, dig


def _write_events(ev_dir: Path, rows: list[dict[str, Any]]) -> None:
    tests = sorted({str(r["test"]) for r in rows})
    classes = sorted({t.split("#", 1)[0] for t in tests})
    (ev_dir / "sym.jsonl").write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows),
        encoding="utf-8",
    )
    (ev_dir / "sym.meta.json").write_text(
        json.dumps({"version": 1, "classes": classes, "tests": tests}) + "\n",
        encoding="utf-8",
    )


def _row(cid: str, dig: str, case_id: str, payload: dict[str, Any], *, caps: list[str] | None = None) -> dict[str, Any]:
    return {
        "schema": "0.3",
        "test": f"SymTest#{cid}_{case_id}",
        "contract": cid,
        "cases": [case_id],
        "level": "unit",
        "outcome": "passed",
        "read": [case_id],
        "digest": dig,
        "capabilities": list(caps) if caps is not None else ["rel-keys-guard/1"],
        "observations": {case_id: {"schema": "drift.observation/1", "payload": payload}},
    }


def _gate_both(
    drift_bin: Path,
    verifier: Path,
    cpath: Path,
    cp: Path,
    ev: Path,
    env: dict[str, str],
    dv: Any,
    want_rc: int,
    label: str,
    extra: list[str] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    args = [str(cpath), "--config", str(cp), "--events", str(ev), "--json", *(extra or ())]
    c_res = _run([str(drift_bin), "gate", *args], env)
    p_res = _run([sys.executable, "-B", str(verifier), *args], env)
    if c_res.returncode != want_rc or p_res.returncode != want_rc:
        return None, {
            "kind": f"symmetry_{label}_rc",
            "want": want_rc,
            "cli": c_res.returncode,
            "py": p_res.returncode,
            "cli_err": c_res.stderr,
            "py_err": p_res.stderr,
        }
    cj, pj = json.loads(c_res.stdout), json.loads(p_res.stdout)
    if mm := dv.compare_gate_parity(cj, pj["contracts"], pj["ok"], evidence_doc=pj.get("evidence")):
        return None, {"kind": f"symmetry_{label}_parity", "mismatches": mm}
    return cj, None


def run_symmetry_parity_matrix(
    drift_bin: Path,
    tp: Path,
    dv: Any,
    _prof: str,
    seal: Any,
    cfg: Any,
    approve: Any,
) -> dict[str, Any] | None:
    if not (SYM_DIR / "vectors.json").is_file() or not (PROFILES_DIR / "symmetry-matrix@1.toml").is_file():
        return None
    vdoc = json.loads((SYM_DIR / "vectors.json").read_text(encoding="utf-8"))
    verifier = SCRIPTS_DIR / "drift_verify.py"
    env = {**os.environ, "DRIFT_EDITION": "free", "DRIFT_NO_OPS_LOG": "1", "DRIFT_NO_CACHE": "1"}

    # 1. Positive full 2x2 matrices (A16, A17, A19) + byte-identical evidence/1 round-trip
    specs = {
        "a16-canonical-id": [
            ("a0-decoy0", {"output": vdoc["matrices"]["a16-canonical-id"]["expected"]["a0"], "log_fields": {"slot": "a0"}}),
            ("a0-decoy1", {"output": vdoc["matrices"]["a16-canonical-id"]["expected"]["a0"], "log_fields": {"slot": "a0"}}),
            ("a1-decoy0", {"output": vdoc["matrices"]["a16-canonical-id"]["expected"]["a1"], "log_fields": {"slot": "a1"}}),
            ("a1-decoy1", {"output": vdoc["matrices"]["a16-canonical-id"]["expected"]["a1"], "log_fields": {"slot": "a1"}}),
        ],
        "a17-keyed-hmac": [
            ("a0-decoy0", {"output": vdoc["matrices"]["a17-keyed-hmac"]["expected"]["a0"], "nonce_bound": "hmac-ep-a0-d0", "log_fields": {"vec": "k0"}}),
            ("a0-decoy1", {"output": vdoc["matrices"]["a17-keyed-hmac"]["expected"]["a0"], "nonce_bound": "hmac-ep-a0-d1", "log_fields": {"vec": "k0"}}),
            ("a1-decoy0", {"output": vdoc["matrices"]["a17-keyed-hmac"]["expected"]["a1"], "nonce_bound": "hmac-ep-a1-d0", "log_fields": {"vec": "k1"}}),
            ("a1-decoy1", {"output": vdoc["matrices"]["a17-keyed-hmac"]["expected"]["a1"], "nonce_bound": "hmac-ep-a1-d1", "log_fields": {"vec": "k1"}}),
        ],
        "a19-configured-slot": [
            ("a0-decoy0", {"output": "configured-slot-a", "nonce_bound": "slot-ep-a0-d0", "log_fields": {"slot": "a0"}}),
            ("a0-decoy1", {"output": "configured-slot-a", "nonce_bound": "slot-ep-a0-d1", "log_fields": {"slot": "a0"}}),
            ("a1-decoy0", {"output": "configured-slot-b", "nonce_bound": "slot-ep-a1-d0", "log_fields": {"slot": "a1"}}),
            ("a1-decoy1", {"output": "configured-slot-b", "nonce_bound": "slot-ep-a1-d1", "log_fields": {"slot": "a1"}}),
        ],
    }

    for cid, cells in specs.items():
        cpath, cp, ev, _, dig = _setup_symmetry_area(drift_bin, tp / f"pos-{cid}", f"{cid}.toml", seal, cfg)
        _write_events(ev, [_row(cid, dig, cell, pl) for cell, pl in cells])
        _, err = _gate_both(drift_bin, verifier, cpath, cp, ev, env, dv, 0, f"pos_{cid}")
        if err:
            return err
        out_c, out_p = tp / f"{cid}-cli.jsonl", tp / f"{cid}-py.jsonl"
        vt = "2026-12-09T00:00:00Z"
        rc_c = _run([str(drift_bin), "gate", str(cpath), "--config", str(cp), "--events", str(ev), "--evidence-out", str(out_c), "--verify-time", vt, "--json"], env)
        rc_p = _run([sys.executable, "-B", str(verifier), str(cpath), "--config", str(cp), "--events", str(ev), "--evidence-out", str(out_p), "--verify-time", vt, "--json"], env)
        if rc_c.returncode != 0 or rc_p.returncode != 0 or out_c.read_bytes() != out_p.read_bytes():
            return {"kind": f"symmetry_evidence_out_{cid}", "cli_rc": rc_c.returncode, "py_rc": rc_p.returncode}

    # 2. Separate non-SYMMETRY control A18 (library-api@1)
    a18_p, a18_cfg, a18_ev, _, a18_dig = _setup_symmetry_area(drift_bin, tp / "pos-a18", "a18-independent-rounding.toml", seal, cfg)
    _write_events(a18_ev, [_row("a18-independent-rounding", a18_dig, "round-half-up-golden", {"output": "1.24"}, caps=[])])
    _, err = _gate_both(drift_bin, verifier, a18_p, a18_cfg, a18_ev, env, dv, 0, "pos_a18")
    if err:
        return err

    # 3. Negative controls: missing cell, decoy taint, unkeyed digest, wrong nonce, secret leak, stale fixture
    neg_cases = [
        ("missing_cell", "a16-canonical-id.toml", specs["a16-canonical-id"][:3]),
        ("decoy_taint", "a19-configured-slot.toml", [
            *specs["a19-configured-slot"][:3],
            ("a1-decoy1", {"output": "caller-slot-decoy-1", "nonce_bound": "slot-ep-a1-d1", "log_fields": {"slot": "a1"}}),
        ]),
        ("unkeyed_digest", "a17-keyed-hmac.toml", [
            ("a0-decoy0", {"output": vdoc["matrices"]["a17-keyed-hmac"]["expected"]["unkeyed_forbidden"], "nonce_bound": "hmac-ep-a0-d0", "log_fields": {"vec": "k0"}}),
            *specs["a17-keyed-hmac"][1:],
        ]),
        ("wrong_nonce", "a19-configured-slot.toml", [
            *specs["a19-configured-slot"][:3],
            ("a1-decoy1", {"output": "configured-slot-b", "nonce_bound": "slot-ep-a0-d0", "log_fields": {"slot": "a1"}}),
        ]),
        ("secret_leak", "a17-keyed-hmac.toml", [
            ("a0-decoy0", {"output": vdoc["matrices"]["a17-keyed-hmac"]["expected"]["a0"], "nonce_bound": "hmac-ep-a0-d0", "log_fields": {"raw_secret": "redacted-sentinel"}}),
            *specs["a17-keyed-hmac"][1:],
        ]),
    ]
    for label, cname, cells in neg_cases:
        cid = cname[:-5]
        cpath, cp, ev, _, dig = _setup_symmetry_area(drift_bin, tp / f"neg-{label}", cname, seal, cfg)
        _write_events(ev, [_row(cid, dig, cell, pl) for cell, pl in cells])
        _, err = _gate_both(drift_bin, verifier, cpath, cp, ev, env, dv, 1, f"neg_{label}")
        if err:
            return err

    # Stale fixture: approved v2 contract checked against events from v1 digest -> proof.stale
    cpath_v1, cp_s, ev_s, _, dig_v1 = _setup_symmetry_area(drift_bin, tp / "neg-stale", "a16-canonical-id.toml", seal, cfg)
    _write_events(ev_s, [_row("a16-canonical-id", dig_v1, cell, pl) for cell, pl in specs["a16-canonical-id"]])
    cpath_v2, cp_v2, _, _, _ = _setup_symmetry_area(
        drift_bin, tp / "neg-stale-v2", "a16-canonical-id.toml", seal, cfg,
        extra_replace=('fixture_version = "sym-a16-v1"', 'fixture_version = "sym-a16-v2"'),
    )
    _, err = _gate_both(drift_bin, verifier, cpath_v2, cp_v2, ev_s, env, dv, 1, "neg_stale_fixture")
    return err

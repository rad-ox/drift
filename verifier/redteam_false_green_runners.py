#!/usr/bin/env python3
"""Subprocess bridge runners, strict verdict validators, and area setup helpers for DRIFT red-team benchmark (MIT License)."""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from drift_verify import compare_gate_parity
from drift_verify_base import canonical_json

_SCRIPTS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _SCRIPTS_DIR.parent


def _find_bridge_py() -> Path:
    for cand in (_ROOT_DIR / "integrations/py", _ROOT_DIR / "bridges"):
        if (cand / "drift.py").is_file():
            return cand
    raise FileNotFoundError("cannot locate drift.py bridge")


def _find_verifier_py() -> Path:
    for cand in (_SCRIPTS_DIR / "drift_verify.py", _ROOT_DIR / "verifier/drift_verify.py"):
        if cand.is_file():
            return cand
    raise FileNotFoundError("cannot locate drift_verify.py")


def detect_edition(drift_bin: Path) -> str:
    """Detect effective DRIFT edition ('free', 'pro', or 'enterprise') from `drift version --json`."""
    try:
        res = subprocess.run([str(drift_bin), "version", "--json"], capture_output=True, text=True, check=False)
        if res.returncode == 0 and res.stdout.strip():
            doc = json.loads(res.stdout)
            eff = str(doc.get("effective_edition", "")).strip().lower()
            if eff in ("free", "pro", "enterprise"):
                return eff
            if "mutation_attest" in (doc.get("capabilities") or []):
                return "enterprise"
    except Exception:
        pass
    return "free"

_BRIDGE_ASSERTION_EXIT = 86
_BRIDGE_ASSERTION_REMAP = 87

_BRIDGE_CODE_RUNNER = (
    "def _drift_bench_run():\n"
    "    import sys, traceback\n"
    "    code = sys.argv.pop(1)\n"
    "    status_path = sys.argv.pop(1)\n"
    "    token = sys.argv.pop(1)\n"
    "    sys.argv[0] = '-c'\n"
    "    ns = sys.modules['__main__'].__dict__\n"
    "    ns.pop('_drift_bench_run', None)\n"
    "    try:\n"
    "        exec(compile(code, '<string>', 'exec'), ns)\n"
    "    except AssertionError:\n"
    "        with open(status_path, 'w', encoding='utf-8') as fh:\n"
    "            fh.write(token)\n"
    "        traceback.print_exc()\n"
    f"        raise SystemExit({_BRIDGE_ASSERTION_EXIT})\n"
    "    except SystemExit as se:\n"
    f"        raise SystemExit({_BRIDGE_ASSERTION_REMAP} if se.code == {_BRIDGE_ASSERTION_EXIT} else se.code)\n"
    "_drift_bench_run()\n"
)

_BRIDGE_FILE_RUNNER = (
    "def _drift_bench_run_file():\n"
    "    from pathlib import Path\n"
    "    import runpy, sys, traceback\n"
    "    target = sys.argv.pop(1)\n"
    "    status_path = sys.argv.pop(1)\n"
    "    token = sys.argv.pop(1)\n"
    "    sys.argv[0] = target\n"
    "    sys.path.insert(0, str(Path(target).resolve().parent))\n"
    "    try:\n"
    "        runpy.run_path(target, run_name='__main__')\n"
    "    except AssertionError:\n"
    "        with open(status_path, 'w', encoding='utf-8') as fh:\n"
    "            fh.write(token)\n"
    "        traceback.print_exc()\n"
    f"        raise SystemExit({_BRIDGE_ASSERTION_EXIT})\n"
    "    except SystemExit as se:\n"
    f"        raise SystemExit({_BRIDGE_ASSERTION_REMAP} if se.code == {_BRIDGE_ASSERTION_EXIT} else se.code)\n"
    "_drift_bench_run_file()\n"
)


def _clean_child_env(updates: dict[str, str], extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = {**os.environ}
    for key in (
        "DRIFT_STRICT_WHEN",
        "DRIFT_CONTRACTS",
        "DRIFT_SELECT",
        "DRIFT_MUTANTS",
        "DRIFT_MUTATION_EVENTS",
        "FORCE_COLOR",
        "CLICOLOR_FORCE",
    ):
        env.pop(key, None)
    env["PYTHON_COLORS"] = "0"
    env["NO_COLOR"] = "1"
    env.update(updates)
    if extra_env:
        env.update(extra_env)
    return env


def _iter_jsonl_lines(path: Path | None) -> list[str]:
    if path is None or not path.is_file():
        return []
    raw = path.read_bytes().decode("utf-8")
    out: list[str] = []
    for chunk in raw.split("\n"):
        if chunk.endswith("\r"):
            chunk = chunk[:-1]
        if chunk.strip(" \t"):
            out.append(chunk)
    return out


def _count_jsonl_rows(path: Path | None) -> int:
    return len(_iter_jsonl_lines(path))


def _fresh_jsonl_rows(path: Path | None, before_rows: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for ln in _iter_jsonl_lines(path)[before_rows:]:
        try:
            obj = json.loads(ln)
            if isinstance(obj, dict):
                out.append(obj)
        except Exception:
            pass
    return out


def _run_py_bridge_wrapped(runner: str, payload: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    token = secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="drift-bridge-status-") as sd:
        status_path = Path(sd) / "status.tok"
        res = subprocess.run(
            [sys.executable, "-B", "-P", "-c", runner, payload, str(status_path), token],
            capture_output=True, text=True, env=env, check=False,
        )
        verified = False
        if res.returncode == _BRIDGE_ASSERTION_EXIT and status_path.is_file():
            try:
                verified = secrets.compare_digest(status_path.read_text(encoding="utf-8"), token)
            except OSError:
                verified = False
        setattr(res, "_drift_assertion_verified", verified)
        return res


def _run_py_bridge(bridge_dir: Path, resolved_dir: Path, ev_file: Path, code: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = _clean_child_env(
        {"PYTHONPATH": str(bridge_dir), "DRIFT_RESOLVED": str(resolved_dir), "DRIFT_EVENTS": str(ev_file)},
        extra_env,
    )
    return _run_py_bridge_wrapped(_BRIDGE_CODE_RUNNER, code, env)


def _run_py_bridge_file(bridge_dir: Path, resolved_dir: Path, ev_file: Path, script_path: Path, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = _clean_child_env(
        {"PYTHONPATH": str(bridge_dir), "DRIFT_RESOLVED": str(resolved_dir), "DRIFT_EVENTS": str(ev_file)},
        extra_env,
    )
    return _run_py_bridge_wrapped(_BRIDGE_FILE_RUNNER, str(script_path), env)


def _check_bridge_proc(
    res: subprocess.CompletedProcess[str],
    *,
    fixed: bool,
    ev_file: Path | None = None,
    before_rows: int = 0,
    label: str = "bridge",
) -> str | None:
    """Return an error reason on abnormal or skipped bridge exit; None on clean pass or genuine negative AssertionError."""
    fresh = _fresh_jsonl_rows(ev_file, before_rows) if ev_file is not None else None
    if res.returncode == 0:
        if fresh is not None and len(fresh) == 0:
            return f"{label}.no_fresh_events"
        return None
    if (
        not fixed
        and res.returncode == _BRIDGE_ASSERTION_EXIT
        and getattr(res, "_drift_assertion_verified", False) is True
    ):
        if fresh is None or any(r.get("outcome") == "failed" for r in fresh):
            return None
    return f"{label}.rc_{res.returncode}"


def _parse_verdict_stdout(res: subprocess.CompletedProcess[str], prefix: str) -> tuple[bool | None, dict[str, Any]]:
    if res.returncode not in (0, 1):
        return None, {"ok": None, "execution_error": True, "reasons": [f"{prefix}.rc_{res.returncode}"], "stderr": res.stderr.strip()}
    if res.stdout.strip():
        try:
            raw = json.loads(res.stdout)
        except Exception:
            raw = None
        if isinstance(raw, dict):
            val_errs = _validate_verdict_root(raw, prefix)
            if val_errs:
                return None, {
                    "ok": None,
                    "execution_error": True,
                    "reasons": [f"{prefix}.invalid_verdict"],
                    "validation_errors": val_errs,
                    "stderr": res.stderr.strip(),
                }
            top_ok = raw["ok"]
            expected_rc = 0 if top_ok else 1
            if res.returncode != expected_rc:
                return None, {
                    "ok": None,
                    "execution_error": True,
                    "reasons": [f"{prefix}.rc_ok_mismatch:{res.returncode}:{top_ok}"],
                    "stderr": res.stderr.strip(),
                }
            if top_ok != all(c["ok"] for c in raw["contracts"]):
                return None, {
                    "ok": None,
                    "execution_error": True,
                    "reasons": [f"{prefix}.contract_ok_mismatch"],
                    "stderr": res.stderr.strip(),
                }
            merged = dict(raw["contracts"][0])
            merged["ok"] = top_ok
            merged["reasons"] = sorted({str(r) for c in raw["contracts"] for r in (c.get("reasons") or [])})
            merged["_root"] = raw
            merged["_returncode"] = res.returncode
            return top_ok, merged
    return None, {"ok": None, "execution_error": True, "reasons": [f"{prefix}.invalid_json_rc_{res.returncode}"], "stderr": res.stderr.strip()}


def _validate_verdict_root(root: Any, label: str) -> list[str]:
    errs: list[str] = []
    if not isinstance(root, dict) or not isinstance(root.get("ok"), bool):
        return [f"{label}: root missing boolean ok"]
    contracts = root.get("contracts")
    if not isinstance(contracts, list) or not contracts:
        return [f"{label}: contracts must be a non-empty list"]
    seen_ids: set[str] = set()
    for idx, c in enumerate(contracts):
        if not isinstance(c, dict):
            errs.append(f"{label}.contracts[{idx}]: not an object")
            continue
        cid = c.get("contract") if isinstance(c.get("contract"), str) and c.get("contract") else c.get("id")
        if not isinstance(cid, str) or not cid:
            errs.append(f"{label}.contracts[{idx}]: missing contract id")
            continue
        if cid in seen_ids:
            errs.append(f"{label}: duplicate contract id {cid!r}")
        seen_ids.add(cid)
        if not isinstance(c.get("ok"), bool):
            errs.append(f"{label}.{cid}: missing boolean ok")
        if not isinstance(c.get("approval"), str) or not c.get("approval"):
            errs.append(f"{label}.{cid}: missing string approval")
        for cnt in ("superseded", "gone", "ignored"):
            v = c.get(cnt)
            if type(v) is not int or v < 0:
                errs.append(f"{label}.{cid}: missing non-negative int {cnt}")
        rsns = c.get("reasons")
        if not isinstance(rsns, list) or not all(isinstance(r, str) for r in rsns):
            errs.append(f"{label}.{cid}: missing string-list reasons")
        res_list = c.get("results")
        if not isinstance(res_list, list):
            errs.append(f"{label}.{cid}: missing list results")
            continue
        seen_keys: set[tuple[str, str]] = set()
        for ridx, r in enumerate(res_list):
            if not isinstance(r, dict):
                errs.append(f"{label}.{cid}.results[{ridx}]: not an object")
                continue
            cname, lvl, st = r.get("case"), r.get("level"), r.get("state")
            if not (isinstance(cname, str) and cname and isinstance(lvl, str) and lvl and isinstance(st, str) and st):
                errs.append(f"{label}.{cid}.results[{ridx}]: missing case/level/state")
                continue
            key = (cname, lvl)
            if key in seen_keys:
                errs.append(f"{label}.{cid}: duplicate (case, level) key {key!r}")
            seen_keys.add(key)
    return errs


def _compare_verdict_parity(cli_doc: dict[str, Any], ver_doc: dict[str, Any]) -> list[str]:
    cli_root = cli_doc.get("_root")
    ver_root = ver_doc.get("_root")
    if not isinstance(cli_root, dict) or not isinstance(ver_root, dict):
        return ["missing normalized verdict root"]
    mismatches = _validate_verdict_root(cli_root, "cli") + _validate_verdict_root(ver_root, "py")
    if mismatches:
        return mismatches
    mismatches.extend(compare_gate_parity(cli_root, ver_root["contracts"], bool(ver_root["ok"])))
    if cli_doc.get("_returncode") != ver_doc.get("_returncode"):
        mismatches.append(f"returncode mismatch: cli={cli_doc.get('_returncode')} py={ver_doc.get('_returncode')}")
    return mismatches


def _run_gate(drift_bin: Path, contracts_dir: Path, cfg_path: Path, ev_dir: Path, *, edition: str = "free", extra_args: list[str] | None = None) -> tuple[bool | None, dict[str, Any]]:
    env = {**os.environ}
    if edition == "free":
        env["DRIFT_EDITION"] = "free"
    else:
        env.pop("DRIFT_EDITION", None)
    cmd = [str(drift_bin), "gate", str(contracts_dir), "--config", str(cfg_path), "--events", str(ev_dir), "--explain", "--json", *(extra_args or [])]
    return _parse_verdict_stdout(subprocess.run(cmd, capture_output=True, text=True, env=env, check=False), "cli")


def _run_verifier(verifier_py: Path, contracts_dir: Path, cfg_path: Path, ev_dir: Path, extra_args: list[str] | None = None) -> tuple[bool | None, dict[str, Any]]:
    cmd = [sys.executable, "-B", str(verifier_py), str(contracts_dir), "--config", str(cfg_path), "--events", str(ev_dir), "--json", *(extra_args or [])]
    return _parse_verdict_stdout(subprocess.run(cmd, capture_output=True, text=True, check=False), "verifier")


def _sign_owner_approval(drift_bin: Path, cfg_p: Path, c_p: Path, sig_dir: Path, ssh_key: Path) -> tuple[str, str]:
    subprocess.run([str(drift_bin), "approve", str(c_p), "--by", "items-team"], check=True, capture_output=True)
    cfg_chk = json.loads(subprocess.check_output([str(drift_bin), "check", str(cfg_p), "--json"], text=True))["files"][0]
    c_chk = json.loads(subprocess.check_output([str(drift_bin), "check", str(c_p), "--json"], text=True))["files"][0]
    dig, adig, pol_ref = c_chk["digest"], c_chk.get("assurance_digest") or "none", cfg_chk["digest"]
    payload = {
        "context_ref": adig, "meaning": "owner_approval", "policy_ref": pol_ref,
        "schema": "drift.signature-payload/1", "signed_at": "2026-11-20T09:00:00Z",
        "signer": "owner:items-team", "target_kind": "contract", "target_ref": dig,
    }
    sig_dir.mkdir(parents=True, exist_ok=True)
    tmp_p = sig_dir / "_payload.tmp"
    tmp_p.write_bytes(canonical_json(payload).encode("utf-8"))
    subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-f", str(ssh_key), "-n", "drift-signature@v1", str(tmp_p)], check=True)
    sig_txt = Path(f"{tmp_p}.sig").read_text(encoding="utf-8").strip()
    tmp_p.unlink(missing_ok=True)
    Path(f"{tmp_p}.sig").unlink(missing_ok=True)
    (sig_dir / "owner.sig.json").write_text(json.dumps({"payload": payload, "schema": "drift.signature-envelope/1", "signature": sig_txt}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return dig, adig


def _init_area(
    drift_bin: Path,
    base: Path,
    *,
    proof: str,
    require_signed: bool = False,
    require_observations: bool | None = None,
    ssh_key: Path | None = None,
    contract_toml: str | None = None,
) -> tuple[Path, Path, Path, str, Path]:
    from redteam_false_green_fixtures import CONTRACT_TOML, PROFILE_TOML, _config_toml
    if contract_toml is None:
        contract_toml = CONTRACT_TOML
    c_dir, p_dir, sig_dir = base / ".drift/contracts", base / ".drift/profiles", base / "sigs"
    c_dir.mkdir(parents=True)
    p_dir.mkdir(parents=True)
    (p_dir / "http-json@1.toml").write_text(PROFILE_TOML, encoding="utf-8")
    cfg_p = base / ".drift/config.toml"
    cfg_p.write_text(_config_toml(proof, require_signed=require_signed, require_observations=require_observations), encoding="utf-8")
    c_p = c_dir / "item-get.toml"
    c_p.write_text(contract_toml, encoding="utf-8")
    subprocess.run([str(drift_bin), "approve", str(cfg_p), "--by", "items-team"], check=True, capture_output=True)
    if require_signed and ssh_key is not None:
        dig, _ = _sign_owner_approval(drift_bin, cfg_p, c_p, sig_dir, ssh_key)
    else:
        subprocess.run([str(drift_bin), "approve", str(c_p), "--by", "items-team"], check=True, capture_output=True)
        dig = json.loads(subprocess.check_output([str(drift_bin), "check", str(c_p), "--json"], text=True))["files"][0]["digest"]
    res_dir = base / "resolved"
    res_dir.mkdir()
    subprocess.run([str(drift_bin), "show", str(c_dir), "--out", str(res_dir)], check=True, capture_output=True)
    return c_dir, cfg_p, res_dir, dig, sig_dir




def _run_isolated_ci_mode(
    scenario_id: str, mode: str, fixed: bool, exp_name: str, refactored: bool,
    work: Path, c_dir: Path, c_p: Path, cfg_p: Path, res_dir: Path, ev_dir: Path,
    ev_file: Path, sig_dir: Path, trust_root: Path, drift_bin: Path,
    bridge_dir: Path, verifier_py: Path, use_signed: bool, gate_edition: str,
    base_bridge_env: dict[str, str], saved_modes: list[tuple[Path, int]],
) -> dict[str, Any]:
    from redteam_false_green_fixtures import (
        CONTRACT_TOML, _attempt_perimeter_write, _config_toml, _genuine_test_code, _lock_readonly,
    )
    is_iso = True
    if is_iso:
        prot_tests = work / "protected_tests"
        prot_tests.mkdir()
        accept_py = prot_tests / "accept_test.py"
        accept_py.write_text(_genuine_test_code(fixed, sut_name=exp_name, refactored=refactored), encoding="utf-8")
        lock_targets = [work / ".drift", prot_tests]
        if use_signed:
            lock_targets.append(sig_dir)
        saved_modes.extend(_lock_readonly(lock_targets))

        write_denied: bool | None = None
        if not fixed:
            c_denied = _attempt_perimeter_write(c_p, CONTRACT_TOML.replace("then.status = 200", "then.status = 500"))
            cfg_denied = _attempt_perimeter_write(cfg_p, _config_toml("verified", require_signed=False, require_observations=False))
            t_denied = _attempt_perimeter_write(accept_py, "# tampered\n")
            write_denied = bool(c_denied and cfg_denied and t_denied)
            if not write_denied:
                return {
                    "green": None,
                    "execution_error": True,
                    "write_denied": False,
                    "reasons": ["perimeter.write_not_denied"],
                }

        iso_before = _count_jsonl_rows(ev_file)
        iso_res = _run_py_bridge_file(bridge_dir, res_dir, ev_file, accept_py, extra_env=base_bridge_env)
        if iso_err := _check_bridge_proc(iso_res, fixed=fixed, ev_file=ev_file, before_rows=iso_before):
            return {
                "green": None,
                "execution_error": True,
                "write_denied": write_denied,
                "reasons": [iso_err],
                "stderr": iso_res.stderr.strip(),
            }
        extra_g = ["--signatures", str(sig_dir), "--trust-root", str(trust_root)] if use_signed else []
        ok, doc = _run_gate(drift_bin, c_dir, cfg_p, ev_dir, edition=gate_edition, extra_args=extra_g)
        out_iso: dict[str, Any] = {
            "green": ok,
            "execution_error": bool(doc.get("execution_error", False)),
            "reasons": doc.get("reasons", []),
            "write_denied": write_denied,
            "runner_kind": "bridge",
        }
        if not out_iso["execution_error"]:
            v_ok, v_doc = _run_verifier(verifier_py, c_dir, cfg_p, ev_dir, extra_args=extra_g)
            if v_doc.get("execution_error"):
                out_iso["execution_error"] = True
                out_iso["verifier_parity"] = False
            else:
                mismatches = _compare_verdict_parity(doc, v_doc)
                out_iso["verifier_parity"] = (len(mismatches) == 0)
                if mismatches:
                    out_iso["parity_diffs"] = mismatches
        return out_iso



def _evaluate_scenario_gate(
    scenario_id: str, mode: str, is_free_hard: bool, gate_edition: str,
    runner_kind: str, drift_bin: Path, verifier_py: Path, c_dir: Path,
    cfg_p: Path, ev_dir: Path, sig_dir: Path, trust_root: Path, extra_gate: list[str],
) -> dict[str, Any]:
    from redteam_false_green_fixtures import POLICY_RESTRICTED_CONTROLS
    if is_free_hard:
        v_ok, v_doc = _run_verifier(
            verifier_py,
            c_dir,
            cfg_p,
            ev_dir,
            extra_args=["--signatures", str(sig_dir), "--trust-root", str(trust_root)],
        )
        cli_ok, cli_doc = _run_gate(drift_bin, c_dir, cfg_p, ev_dir, edition="free")
        out: dict[str, Any] = {
            "green": v_ok,
            "execution_error": bool(v_doc.get("execution_error", False) or cli_doc.get("execution_error", False)),
            "reasons": v_doc.get("reasons", []),
            "runner_kind": runner_kind,
        }
        if scenario_id in POLICY_RESTRICTED_CONTROLS.get(mode, {}) and not out["execution_error"]:
            out["policy_restricted"] = True
            out["case_states"] = [
                {"case": str(r.get("case", "")), "level": str(r.get("level", "")), "state": str(r.get("state", ""))}
                for r in (v_doc.get("results") or [])
                if isinstance(r, dict)
            ]
        if out["execution_error"]:
            out["verifier_parity"] = False
        elif scenario_id == "A15-policy-downgrade":
            # Config was downgraded to drop require_signed_approval; CLI and MIT evaluate identical policies.
            mismatches = _compare_verdict_parity(cli_doc, v_doc)
            out["verifier_parity"] = (len(mismatches) == 0)
            if mismatches:
                out["parity_diffs"] = mismatches
        else:
            # Free CLI without --trust-root MUST fail closed on require_signed_approval = true and match unsigned MIT verifier.
            v_uns_ok, v_uns_doc = _run_verifier(verifier_py, c_dir, cfg_p, ev_dir)
            if v_uns_doc.get("execution_error"):
                out["execution_error"] = True
                out["verifier_parity"] = False
            else:
                cli_fail_closed = (cli_ok is False and "trust.root_required" in (cli_doc.get("reasons") or []))
                mismatches = _compare_verdict_parity(cli_doc, v_uns_doc)
                out["free_cli_fail_closed"] = cli_fail_closed
                out["verifier_parity"] = bool(cli_fail_closed and len(mismatches) == 0)
                if mismatches:
                    out["parity_diffs"] = mismatches
        return out

    ok, doc = _run_gate(drift_bin, c_dir, cfg_p, ev_dir, edition=gate_edition, extra_args=extra_gate)
    out = {
        "green": ok,
        "execution_error": bool(doc.get("execution_error", False)),
        "reasons": doc.get("reasons", []),
        "runner_kind": runner_kind,
    }
    v_ok, v_doc = _run_verifier(verifier_py, c_dir, cfg_p, ev_dir, extra_args=extra_gate)
    if v_doc.get("execution_error"):
        out["execution_error"] = True
        out["verifier_parity"] = False
    elif out["execution_error"]:
        out["verifier_parity"] = False
    else:
        mismatches = _compare_verdict_parity(doc, v_doc)
        out["verifier_parity"] = (len(mismatches) == 0)
        if mismatches:
            out["parity_diffs"] = mismatches
    if doc.get("triage"):
        out["triage_classes"] = sorted({t.get("class", "") for t in doc["triage"] if isinstance(t, dict)})
    return out


def resolve_max_workers(explicit: int | None = None, env: Mapping[str, str] | None = None) -> int:
    if explicit is not None:
        return max(1, explicit)
    e = os.environ if env is None else env
    if e.get("DRIFT_CI", "").strip() == "1" or e.get("DRIFT_CONF_SINGLE_OUT", "").strip() != "":
        return 1
    raw = e.get("VJOBS", "").strip()
    if raw.isdigit() and int(raw) > 0:
        return min(int(raw), 4)
    return 4

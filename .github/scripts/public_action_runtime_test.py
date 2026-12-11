#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Standalone portable runtime & security guard tests for the exported DRIFT GitHub Action."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


def parse_action_yml(text: str) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    """Minimal stdlib-only parser for action.yml input defaults and composite bash/pwsh steps."""
    defaults: dict[str, str] = {}
    steps: dict[str, dict[str, Any]] = {}
    lines = text.splitlines()
    i = 0
    n = len(lines)
    cur_input: str | None = None
    section = ""
    while i < n:
        ln = lines[i]
        if ln.startswith("inputs:"):
            section = "inputs"
            i += 1
            continue
        if ln.startswith("runs:"):
            section = "runs"
            i += 1
            continue
        if section == "inputs":
            m_in = re.match(r"^  ([a-zA-Z0-9_-]+):\s*$", ln)
            if m_in:
                cur_input = m_in.group(1)
                defaults.setdefault(cur_input, "")
            elif cur_input and ln.startswith("    default:"):
                raw = ln.split(":", 1)[1].strip()
                if len(raw) >= 2 and raw[0] == "'" and raw[-1] == "'":
                    raw = raw[1:-1].replace("''", "'")
                elif len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
                    raw = raw[1:-1]
                defaults[cur_input] = raw
            i += 1
            continue
        if section == "runs" and ln.startswith("    - name: "):
            name = ln[len("    - name: "):].strip()
            step: dict[str, Any] = {"name": name, "id": "", "shell": "", "env": {}, "run": ""}
            i += 1
            in_env = False
            while i < n and not lines[i].startswith("    - name: "):
                sl = lines[i]
                if sl.startswith("      id: "):
                    step["id"] = sl[len("      id: "):].strip()
                    in_env = False
                elif sl.startswith("      shell: "):
                    step["shell"] = sl[len("      shell: "):].strip()
                    in_env = False
                elif sl.startswith("      env:"):
                    in_env = True
                elif in_env and sl.startswith("        ") and ":" in sl:
                    k, v = sl.strip().split(":", 1)
                    step["env"][k.strip()] = v.strip()
                elif sl.startswith("      run: |"):
                    in_env = False
                    i += 1
                    body: list[str] = []
                    while i < n and not lines[i].startswith("    - name: "):
                        rl = lines[i]
                        if rl == "":
                            body.append("")
                        elif rl.startswith("        "):
                            body.append(rl[8:])
                        else:
                            break
                        i += 1
                    step["run"] = "\n".join(body) + "\n"
                    continue
                else:
                    in_env = False
                i += 1
            steps[name] = step
            continue
        i += 1
    return defaults, steps


def _resolve_expr(
    val: str,
    defaults: dict[str, str],
    inputs: dict[str, str],
    step_outputs: dict[str, dict[str, str]],
    gh_token: str,
) -> str:
    m_in = re.fullmatch(r"\$\{\{\s*inputs\.([a-zA-Z0-9_-]+)\s*\}\}", val)
    if m_in:
        key = m_in.group(1)
        return inputs.get(key, defaults.get(key, ""))
    m_st = re.fullmatch(r"\$\{\{\s*steps\.([a-zA-Z0-9_-]+)\.outputs\.([a-zA-Z0-9_-]+)\s*\}\}", val)
    if m_st:
        return step_outputs.get(m_st.group(1), {}).get(m_st.group(2), "")
    if re.fullmatch(r"\$\{\{\s*github\.token\s*\}\}", val):
        return gh_token
    return val


def _run_step(
    step: dict[str, Any],
    defaults: dict[str, str],
    inputs: dict[str, str],
    step_outputs: dict[str, dict[str, str]],
    *,
    cwd: Path,
    base_env: dict[str, str],
    gh_output: Path | None = None,
    gh_summary: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(base_env)
    gh_tok = env.get("GITHUB_TOKEN", "")
    for k, v in step["env"].items():
        env[k] = _resolve_expr(v, defaults, inputs, step_outputs, gh_tok)
    if gh_output is not None:
        gh_output.write_text("", encoding="utf-8")
        env["GITHUB_OUTPUT"] = str(gh_output)
    if gh_summary is not None:
        env["GITHUB_STEP_SUMMARY"] = str(gh_summary)
    res = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", step["run"]],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if gh_output is not None and step.get("id") and gh_output.is_file():
        parsed: dict[str, str] = {}
        for ln in gh_output.read_text(encoding="utf-8").splitlines():
            if "=" in ln:
                ok, ov = ln.split("=", 1)
                parsed[ok] = ov
        step_outputs[step["id"]] = parsed
    return res


def _stage_bundle_and_checkout(repo_root: Path, tmp_root: Path) -> tuple[Path, Path, Path, Path]:
    bundle_dir = tmp_root / "bundle"
    bundle_dir.mkdir()
    for rel in ("action.yml", "action", "verifier"):
        src = repo_root / rel
        if not src.exists():
            raise FileNotFoundError(f"missing {src}")
        dst = bundle_dir / rel
        if src.is_dir():
            shutil.copytree(src, dst, symlinks=False)
        else:
            shutil.copy2(src, dst)

    checkout_dir = tmp_root / "checkout"
    checkout_dir.mkdir()
    fixture_dir = tmp_root / "fixtures"
    fixture_dir.mkdir()
    runner_temp = fixture_dir / "runner_temp"
    runner_temp.mkdir()

    # Valid schema 0.3 .drift config + contract + profile + green/red events
    ver_dir = bundle_dir / "verifier"
    if str(ver_dir) not in sys.path:
        sys.path.insert(0, str(ver_dir))
    import drift_demo  # type: ignore

    profiles_dir = checkout_dir / ".drift" / "profiles"
    contracts_dir = checkout_dir / ".drift" / "contracts"
    profiles_dir.mkdir(parents=True)
    contracts_dir.mkdir(parents=True)
    (profiles_dir / "http-json@1.toml").write_text(drift_demo.PROFILE_TOML, encoding="utf-8")
    drift_demo._seal_config(ver_dir, checkout_dir / ".drift" / "config.toml")
    digest = drift_demo._seal_contract(ver_dir, contracts_dir / "item-get.toml", profiles_dir)

    ev_green = checkout_dir / "events_green"
    ev_green.mkdir()
    (ev_green / "s.jsonl").write_text(
        json.dumps(
            {
                "test": "ItemTest#found",
                "contract": "item-get",
                "cases": ["found"],
                "read": ["found"],
                "level": "http",
                "outcome": "passed",
                "digest": digest,
                "schema": "0.3",
                "capabilities": [],
                "observations": {"found": {"schema": "drift.observation/1", "payload": {"status": 200, "name": "lamp"}}},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (ev_green / "s.meta.json").write_text(
        json.dumps({"version": 1, "classes": ["ItemTest"], "tests": ["ItemTest#found"]}) + "\n",
        encoding="utf-8",
    )

    ev_red = checkout_dir / "events_red"
    ev_red.mkdir()
    (ev_red / "s.jsonl").write_text(
        json.dumps(
            {
                "test": "ItemTest#found",
                "contract": "item-get",
                "cases": ["found"],
                "read": [],
                "level": "http",
                "outcome": "passed",
                "digest": digest,
                "schema": "0.3",
                "capabilities": [],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (ev_red / "s.meta.json").write_text(
        json.dumps({"version": 1, "classes": ["ItemTest"], "tests": ["ItemTest#found"]}) + "\n",
        encoding="utf-8",
    )

    # Security decoys inside checkout_dir
    decoy_marker = fixture_dir / "decoy_executed.marker"
    evil_bin = checkout_dir / "evil_bin"
    evil_bin.mkdir()
    evil_py = evil_bin / "python3"
    evil_py.write_text(f"#!/bin/sh\ntouch '{decoy_marker}'\nexit 99\n", encoding="utf-8")
    evil_py.chmod(0o755)
    (checkout_dir / "xml.py").write_text("raise RuntimeError('XML HIJACK')\n", encoding="utf-8")
    (checkout_dir / "action").mkdir()
    (checkout_dir / "action" / "runtime.sh").write_text(f"touch '{decoy_marker}'\n", encoding="utf-8")

    # JUnit XML fixtures
    (fixture_dir / "base.xml").write_text(
        '<testsuite name="s"><testcase classname="A" name="t1"/><testcase classname="A" name="t2"/></testsuite>',
        encoding="utf-8",
    )
    (fixture_dir / "head_ok.xml").write_text(
        '<testsuite name="s"><testcase classname="A" name="t1"/><testcase classname="A" name="t2"/></testsuite>',
        encoding="utf-8",
    )
    (fixture_dir / "head_bad.xml").write_text(
        '<testsuite name="s"><testcase classname="A" name="t1"/></testsuite>',
        encoding="utf-8",
    )
    return bundle_dir, checkout_dir, fixture_dir, decoy_marker


def run_runtime_tests(repo_root: Path) -> None:
    action_yml = (repo_root / "action.yml").read_text(encoding="utf-8")
    defaults, steps = parse_action_yml(action_yml)

    # 1. bash -n syntax on all shell: bash steps and action/runtime.sh
    for name, st in steps.items():
        if st["shell"] == "bash":
            chk = subprocess.run(["bash", "-n"], input=st["run"], text=True, capture_output=True)
            assert chk.returncode == 0, f"bash -n failed for {name}: {chk.stderr}"
    rt_chk = subprocess.run(["bash", "-n", str(repo_root / "action" / "runtime.sh")], text=True, capture_output=True)
    assert rt_chk.returncode == 0, f"bash -n failed for action/runtime.sh: {rt_chk.stderr}"

    with tempfile.TemporaryDirectory(prefix="drift-action-rt-") as td:
        tmp_root = Path(td)
        assert repo_root.resolve() not in tmp_root.resolve().parents
        bundle_dir, checkout_dir, fixture_dir, decoy_marker = _stage_bundle_and_checkout(repo_root, tmp_root)
        runner_temp = fixture_dir / "runner_temp"
        poisoned_path = f"{checkout_dir / 'evil_bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}"
        base_env = {
            "PATH": poisoned_path,
            "GITHUB_ACTION_PATH": str(bundle_dir),
            "GITHUB_WORKSPACE": str(checkout_dir),
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_SHA": "deadbeef1234567",
        }
        val_step = steps["Validate DRIFT Action Inputs"]
        gate_step = steps["Run DRIFT Contract Proof Gate"]
        rec_step = steps["Publish DRIFT Correctness Receipt"]
        junit_step = steps["Run Zero-TOML JUnit Test-Erosion Ratchet (Optional)"]

        # 2. Validate DRIFT Action Inputs
        r_bad_mode = _run_step(val_step, defaults, {"events": "events_green", "mode": "bogus"}, {}, cwd=checkout_dir, base_env=base_env)
        assert r_bad_mode.returncode == 2 and "invalid mode" in r_bad_mode.stderr, r_bad_mode.stderr
        r_prt = _run_step(
            val_step,
            defaults,
            {"events": "events_green", "pr-comment": "true"},
            {},
            cwd=checkout_dir,
            base_env={**base_env, "GITHUB_EVENT_NAME": "pull_request_target"},
        )
        assert r_prt.returncode == 2 and "pull_request_target" in r_prt.stderr, r_prt.stderr
        r_ok_val = _run_step(val_step, defaults, {"events": "events_green"}, {}, cwd=checkout_dir, base_env=base_env)
        assert r_ok_val.returncode == 0, r_ok_val.stderr

        # 3. Gate + Receipt green with poisoned PATH -> exit 0, SARIF 2.1.0, receipt Passed, decoy not run
        sarif_path = fixture_dir / "out.sarif"
        gh_out = fixture_dir / "gh_out.txt"
        sum_green = fixture_dir / "sum_green.md"
        sout: dict[str, dict[str, str]] = {}
        r_g0 = _run_step(
            gate_step,
            defaults,
            {"events": "events_green", "mode": "verifier", "sarif-file": str(sarif_path)},
            sout,
            cwd=checkout_dir,
            base_env=base_env,
            gh_output=gh_out,
        )
        assert r_g0.returncode == 0, r_g0.stdout + r_g0.stderr
        assert json.loads(sarif_path.read_text(encoding="utf-8"))["version"] == "2.1.0"
        r_r0 = _run_step(rec_step, defaults, {}, sout, cwd=checkout_dir, base_env=base_env, gh_summary=sum_green)
        assert r_r0.returncode == 0, r_r0.stdout + r_r0.stderr
        assert "**DRIFT ✓ Passed**" in sum_green.read_text(encoding="utf-8")
        assert not decoy_marker.exists(), "decoy evil_bin/python3 or checkout/action/runtime.sh executed!"

        # 4. Gate + Receipt red -> exit 1, receipt Blocked
        sum_red = fixture_dir / "sum_red.md"
        sout = {}
        r_g1 = _run_step(gate_step, defaults, {"events": "events_red", "mode": "verifier"}, sout, cwd=checkout_dir, base_env=base_env, gh_output=gh_out)
        assert r_g1.returncode == 1, r_g1.stdout + r_g1.stderr
        r_r1 = _run_step(rec_step, defaults, {}, sout, cwd=checkout_dir, base_env=base_env, gh_summary=sum_red)
        assert r_r1.returncode == 0, r_r1.stdout + r_r1.stderr
        assert "**DRIFT ✗ Blocked**" in sum_red.read_text(encoding="utf-8")

        # 5. Gate + Receipt mode: verifier + cross-verify: true -> exit 0, Passed AND Cross-Verify | NOT RUN
        sum_xv = fixture_dir / "sum_xv.md"
        sout = {}
        r_gx = _run_step(
            gate_step,
            defaults,
            {"events": "events_green", "mode": "verifier", "cross-verify": "true"},
            sout,
            cwd=checkout_dir,
            base_env=base_env,
            gh_output=gh_out,
        )
        assert r_gx.returncode == 0, r_gx.stdout + r_gx.stderr
        r_rx = _run_step(rec_step, defaults, {}, sout, cwd=checkout_dir, base_env=base_env, gh_summary=sum_xv)
        assert r_rx.returncode == 0, r_rx.stdout + r_rx.stderr
        xv_txt = sum_xv.read_text(encoding="utf-8")
        assert "**DRIFT ✓ Passed**" in xv_txt and "| Cross-Verify | **NOT RUN** |" in xv_txt and "mode: cli" in xv_txt, xv_txt

        # 6. Zero-TOML JUnit ratchet green (0) and vanished test (1) with decoy xml.py ignored
        r_j0 = _run_step(
            junit_step,
            defaults,
            {"junit-base": str(fixture_dir / "base.xml"), "junit-head": str(fixture_dir / "head_ok.xml")},
            {},
            cwd=checkout_dir,
            base_env=base_env,
            gh_output=gh_out,
        )
        assert r_j0.returncode == 0, r_j0.stdout + r_j0.stderr
        r_j1 = _run_step(
            junit_step,
            defaults,
            {"junit-base": str(fixture_dir / "base.xml"), "junit-head": str(fixture_dir / "head_bad.xml")},
            {},
            cwd=checkout_dir,
            base_env=base_env,
            gh_output=gh_out,
        )
        assert r_j1.returncode == 1, r_j1.stdout + r_j1.stderr

        # 7. Bootstrap security negative controls
        r_in_ws = _run_step(
            gate_step,
            defaults,
            {"events": "events_green"},
            {},
            cwd=checkout_dir,
            base_env={**base_env, "GITHUB_ACTION_PATH": str(checkout_dir)},
        )
        assert r_in_ws.returncode == 2 and "Action helper inside checkout" in r_in_ws.stderr, r_in_ws.stderr
        assert not decoy_marker.exists()

        sym_ap = fixture_dir / "sym_bundle"
        sym_ap.symlink_to(bundle_dir)
        for ap in (str(sym_ap), f"{sym_ap}/"):
            r_sym = _run_step(
                gate_step,
                defaults,
                {"events": "events_green"},
                {},
                cwd=checkout_dir,
                base_env={**base_env, "GITHUB_ACTION_PATH": ap},
            )
            assert r_sym.returncode == 2 and "unsafe Action helper" in r_sym.stderr, f"ap={ap}: {r_sym.stderr}"

        sym_rt_bundle = fixture_dir / "sym_rt_bundle"
        shutil.copytree(bundle_dir, sym_rt_bundle)
        (sym_rt_bundle / "action" / "runtime.sh").unlink()
        (sym_rt_bundle / "action" / "runtime.sh").symlink_to(checkout_dir / "action" / "runtime.sh")
        r_sym_rt = _run_step(
            gate_step,
            defaults,
            {"events": "events_green"},
            {},
            cwd=checkout_dir,
            base_env={**base_env, "GITHUB_ACTION_PATH": str(sym_rt_bundle)},
        )
        assert r_sym_rt.returncode == 2 and "unsafe Action helper" in r_sym_rt.stderr, r_sym_rt.stderr
        assert not decoy_marker.exists()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default="", help="Path to exported public DRIFT repository root")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parents[2]
    run_runtime_tests(root)
    print("public_action_runtime_test: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

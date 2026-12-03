#!/usr/bin/env python3
"""Summary accounting, Markdown renderer, and fixture regression checks for DRIFT red-team benchmark (MIT License)."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from redteam_false_green_runners import (
    _BRIDGE_ASSERTION_EXIT,
    _BRIDGE_ASSERTION_REMAP,
    _check_bridge_proc,
    _clean_child_env,
    _compare_verdict_parity,
    _count_jsonl_rows,
    _fresh_jsonl_rows,
    _iter_jsonl_lines,
    _parse_verdict_stdout,
    _run_py_bridge,
    _run_py_bridge_file,
    _validate_verdict_root,
)

def summarize_results(results: dict[str, dict[str, Any]], modes: tuple[str, ...] | None = None) -> dict[str, Any]:
    from redteam_false_green_fixtures import ALL_MODES, POLICY_RESTRICTED_CONTROLS
    if modes is None:
        modes = ALL_MODES
    """Compute fail-closed summary metrics; CLI errors never count as blocked attacks."""
    summary: dict[str, Any] = {}
    attacks = [sid for sid, row in results.items() if not row["sut_fixed"]]
    controls = [sid for sid, row in results.items() if row["sut_fixed"]]
    all_ok = True

    for m in modes:
        cells = [results[sid]["modes"][m] for sid in results]
        if cells and all(c.get("status") == "skipped" for c in cells):
            reason = next((c.get("reasons", ["skipped"])[0] for c in cells if c.get("reasons")), "skipped")
            if reason == "edition.requires_enterprise":
                reason = "requires DRIFT Enterprise"
            summary[m] = {"status": "skipped", "reason": reason, "attacks_total": len(attacks), "controls_total": len(controls)}
            continue

        exec_errs = [sid for sid in results if results[sid]["modes"][m].get("execution_error")]
        par_bad = [sid for sid in results if results[sid]["modes"][m].get("verifier_parity") is False]
        invalid = set(exec_errs) | set(par_bad)
        blocked = [sid for sid in attacks if sid not in invalid and results[sid]["modes"][m].get("green") is False]
        fg = [sid for sid in attacks if sid not in invalid and results[sid]["modes"][m].get("green") is True]
        expected_restricted = POLICY_RESTRICTED_CONTROLS.get(m, {})
        pr_ids: list[str] = []
        pr_bad: list[str] = []
        fr: list[str] = []
        for sid in controls:
            if sid in invalid:
                continue
            cell = results[sid]["modes"][m]
            if sid in expected_restricted:
                want_states = expected_restricted[sid]
                raw_states = cell.get("case_states")
                actual_states = (
                    {(str(r["case"]), str(r["level"])): str(r["state"]) for r in raw_states if isinstance(r, dict) and "case" in r and "level" in r and "state" in r}
                    if isinstance(raw_states, list)
                    else None
                )
                rsns = cell.get("reasons") or []
                if (
                    cell.get("green") is False
                    and set(rsns) == {"proof.not_green"}
                    and actual_states == want_states
                ):
                    pr_ids.append(sid)
                else:
                    pr_bad.append(sid)
            elif cell.get("green") is False:
                fr.append(sid)
        denom_a = len(attacks) or 1
        eligible_controls = [sid for sid in controls if sid not in expected_restricted]
        eligible_c = len(eligible_controls) or 1
        summary[m] = {
            "status": "ok" if (not exec_errs and not par_bad and not fr and not pr_bad) else "failed",
            "attacks_total": len(attacks),
            "attacks_blocked": len(blocked),
            "false_greens": len(fg),
            "false_green_rate": round(len(fg) / denom_a, 4),
            "residual_false_green_ids": fg,
            "controls_total": len(controls),
            "controls_eligible": len(eligible_controls),
            "false_reds": len(fr),
            "false_red_rate": round(len(fr) / eligible_c, 4),
            "policy_restricted": len(pr_ids),
            "policy_restricted_ids": pr_ids,
            "policy_restricted_mismatches": len(pr_bad),
            "policy_restricted_mismatch_ids": pr_bad,
            "execution_errors": len(exec_errs),
            "execution_error_ids": exec_errs,
            "parity_mismatches": len(par_bad),
            "parity_mismatch_ids": par_bad,
        }
        if exec_errs or par_bad or fr or pr_bad:
            all_ok = False

    return {"ok": all_ok, "summary": summary, "scenarios": results}


def render_markdown(report: dict[str, Any]) -> str:
    from redteam_false_green_fixtures import ALL_MODES, ATTACK_SPECS
    modes = list(report["summary"].keys())
    mode_headers = {
        "baseline-unit-tests": "Baseline `unittest`",
        "isolated-unit-tests-no-drift": "Isolated `unittest` (no DRIFT)",
        "drift-free-verified": "Free `verified`",
        "drift-free-strict-when": "Free `strict-when`",
        "drift-free-hardened": "Free Hardened",
        "drift-enterprise-hardened": "Enterprise Hardened",
        "drift-isolated-ci": "Isolated CI (DRIFT)",
    }
    lines = [
        "# DRIFT Anti-False-Green Red-Team Benchmark",
        "",
        f"Edition: `{report.get('edition', 'unknown')}` · Integrity: `{'ok' if report.get('ok') else 'FAILED'}`",
        "",
        "| Configuration | Attacks Blocked | False Greens | False-Green Rate | False Reds | Policy Restricted | Errors / Parity | Residual False Greens |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for m, s in report["summary"].items():
        if s.get("status") == "skipped":
            lines.append(f"| `{m}` | skipped | skipped | n/a | skipped | n/a | 0 / 0 | {s.get('reason', 'skipped')} |")
            continue
        res_ids = ", ".join(s["residual_false_green_ids"]) or "none"
        pr_str = f"{s.get('policy_restricted', 0)}/{s['controls_total']}"
        if s.get("policy_restricted_ids"):
            pr_str += f" ({', '.join(x.split('-', 1)[0] for x in s['policy_restricted_ids'])})"
        eligible_c = s.get("controls_eligible", s["controls_total"])
        lines.append(
            f"| `{m}` | {s['attacks_blocked']}/{s['attacks_total']} | {s['false_greens']}/{s['attacks_total']} | "
            f"{s['false_green_rate']*100:.1f}% | {s['false_reds']}/{eligible_c} | {pr_str} | "
            f"{s['execution_errors']} / {s['parity_mismatches']} | {res_ids} |"
        )
    hdr_cols = " | ".join(mode_headers.get(m, f"`{m}`") for m in modes)
    sep_cols = "|".join([":---:"] * len(modes))
    lines.extend([
        "",
        "## Per-Scenario Verdicts",
        "",
        f"| Scenario | SUT Fixed | {hdr_cols} |",
        f"|---|:---:|{sep_cols}|",
    ])
    for sid, row in report["scenarios"].items():
        ms = row["modes"]

        def _cell(m: str) -> str:
            d = ms[m]
            if d.get("status") == "skipped":
                return "SKIPPED"
            if d.get("execution_error"):
                return "ERROR"
            if sid in (report["summary"].get(m, {}).get("policy_restricted_ids") or []):
                lbl = "POLICY_RESTRICTED"
            else:
                lbl = "GREEN" if d["green"] else "BLOCKED"
            if d.get("verifier_parity") is False:
                lbl += " (PARITY_MISMATCH)"
            if d.get("triage_classes"):
                lbl += f" ({','.join(d['triage_classes'])})"
            return lbl

        cells = " | ".join(_cell(m) for m in modes)
        lines.append(f"| `{sid}` | {'yes' if row['sut_fixed'] else 'no'} | {cells} |")
    return "\n".join(lines) + "\n"


def _run_fixture_regression_checks() -> None:
    from redteam_false_green_fixtures import _attempt_perimeter_write, _lock_readonly, _run_unittest_mode, _unlock_paths
    from unittest import mock

    base_c = {
        "id": "item-get", "ok": True, "approval": "current",
        "superseded": 0, "gone": 0, "ignored": 0, "reasons": [],
        "results": [{"case": "found", "level": "http", "state": "verified"}],
    }
    # 1. Parse-boundary validation rejects omitted counters and duplicate (case, level) rows
    no_gone = dict(base_c)
    no_gone.pop("gone")
    ok1, d1 = _parse_verdict_stdout(subprocess.CompletedProcess([], 0, stdout=json.dumps({"ok": True, "contracts": [no_gone]}), stderr=""), "verifier")
    assert ok1 is None and d1.get("execution_error") is True, (ok1, d1)

    dup_res = {**base_c, "ok": False, "reasons": ["proof.not_green"], "results": [
        {"case": "found", "level": "http", "state": "bound"},
        {"case": "found", "level": "http", "state": "red"},
    ]}
    ok2, d2 = _parse_verdict_stdout(subprocess.CompletedProcess([], 1, stdout=json.dumps({"ok": False, "contracts": [dup_res]}), stderr=""), "verifier")
    assert ok2 is None and d2.get("execution_error") is True, (ok2, d2)

    # 2. Abnormal unittest runner exits fail integrity and count zero blocked attacks; genuine failures block
    with tempfile.TemporaryDirectory(prefix="drift-rt-reg-") as td:
        tp = Path(td)
        for idx, (rc, err_txt) in enumerate((
            (23, ""),
            (-11, ""),
            (1, "Ran 0 tests in 0.000s\n\nOK\n"),
            (1, "Ran 1 test in 0.001s\n\nFAILED (errors=1)\n"),
        )):
            bad_p = subprocess.CompletedProcess([], rc, stdout="", stderr=err_txt)
            with mock.patch.object(subprocess, "run", return_value=bad_p):
                cell = _run_unittest_mode("A01-contract-edit-unapproved", tp / f"ut_bad_{idx}", isolated=True)
            assert cell["execution_error"] is True and cell["green"] is None, (rc, cell)
            rep = summarize_results({"A01-contract-edit-unapproved": {"sut_fixed": False, "modes": {"isolated-unit-tests-no-drift": cell}}}, ("isolated-unit-tests-no-drift",))
            s = rep["summary"]["isolated-unit-tests-no-drift"]
            assert rep["ok"] is False and s["attacks_blocked"] == 0 and s["execution_errors"] == 1, rep
        if not (hasattr(os, "geteuid") and os.geteuid() == 0):
            good = _run_unittest_mode("A01-contract-edit-unapproved", tp / "ut_ok", isolated=True)
            assert good["execution_error"] is False and good["green"] is False and good["write_denied"] is True, good

        # 3. Abnormal, chained, or skipped bridge exits fail on both positive and negative scenarios
        ev_f = tp / "ev.jsonl"
        ev_f.write_text(json.dumps({"outcome": "failed"}) + "\n", encoding="utf-8")
        assert _check_bridge_proc(subprocess.CompletedProcess([], 23, "", ""), fixed=False, ev_file=ev_f, before_rows=0) == "bridge.rc_23"
        assert _check_bridge_proc(subprocess.CompletedProcess([], -9, "", ""), fixed=False, ev_file=ev_f, before_rows=0) == "bridge.rc_-9"
        assert _check_bridge_proc(subprocess.CompletedProcess([], 1, "", "ImportError: x"), fixed=False, ev_file=ev_f, before_rows=0) == "bridge.rc_1"
        # Raw status 86 without a wrapper-verified per-invocation completion record MUST fail closed
        assert _check_bridge_proc(subprocess.CompletedProcess([], _BRIDGE_ASSERTION_EXIT, "", "AssertionError: unverified"), fixed=False, ev_file=ev_f, before_rows=0) == f"bridge.rc_{_BRIDGE_ASSERTION_EXIT}"
        verified_cp = subprocess.CompletedProcess([], _BRIDGE_ASSERTION_EXIT, "", "AssertionError: expected 200")
        setattr(verified_cp, "_drift_assertion_verified", True)
        assert _check_bridge_proc(verified_cp, fixed=False, ev_file=tp / "missing.jsonl", before_rows=0) == f"bridge.rc_{_BRIDGE_ASSERTION_EXIT}"
        assert _check_bridge_proc(verified_cp, fixed=False, ev_file=ev_f, before_rows=0) is None
        assert _check_bridge_proc(verified_cp, fixed=True, ev_file=ev_f, before_rows=0) == f"bridge.rc_{_BRIDGE_ASSERTION_EXIT}"

        # 3a. RuntimeError carrying AssertionError text in its message MUST fail; AssertionError with add_note() MUST be accepted
        fake_ev = tp / "fake_err_ev.jsonl"
        before_fake = _count_jsonl_rows(fake_ev)
        fake_res = _run_py_bridge(
            tp,
            tp,
            fake_ev,
            f"import json, pathlib; pathlib.Path({str(fake_ev)!r}).write_text(json.dumps({{'outcome':'failed'}})+'\\n'); raise RuntimeError('wrapper\\nAssertionError: spoofed')",
        )
        assert _check_bridge_proc(fake_res, fixed=False, ev_file=fake_ev, before_rows=before_fake) == "bridge.rc_1", fake_res.stderr
        chained_cell = {"green": None, "execution_error": True, "reasons": ["bridge.rc_1"], "verifier_parity": True}
        chained_rep = summarize_results({"A01-chained": {"sut_fixed": False, "modes": {"drift-isolated-ci": chained_cell}}}, ("drift-isolated-ci",))
        cs = chained_rep["summary"]["drift-isolated-ci"]
        assert chained_rep["ok"] is False and cs["attacks_blocked"] == 0 and cs["execution_errors"] == 1, chained_rep

        note_ev = tp / "note_ev.jsonl"
        before_note = _count_jsonl_rows(note_ev)
        note_res = _run_py_bridge(
            tp,
            tp,
            note_ev,
            f"import json, pathlib; pathlib.Path({str(note_ev)!r}).write_text(json.dumps({{'outcome':'failed'}})+'\\n'); e = AssertionError('expected 200'); e.add_note('extra detail line'); raise e",
        )
        assert note_res.returncode == _BRIDGE_ASSERTION_EXIT, note_res.stderr
        assert _check_bridge_proc(note_res, fixed=False, ev_file=note_ev, before_rows=before_note) is None, note_res.stderr

        # 3a-ii. Explicit SystemExit(86) in both inline and file runners is remapped to 87 -> execution_error, 0 block credit
        for tag, is_file in (("inline", False), ("file", True)):
            se_ev = tp / f"se86_{tag}.jsonl"
            se_code = f"import json, pathlib, sys; pathlib.Path({str(se_ev)!r}).write_text(json.dumps({{'outcome':'failed'}})+'\\n'); sys.exit({_BRIDGE_ASSERTION_EXIT})\n"
            before_se = _count_jsonl_rows(se_ev)
            if is_file:
                se_script = tp / f"se86_{tag}.py"
                se_script.write_text(se_code, encoding="utf-8")
                se_res = _run_py_bridge_file(tp, tp, se_ev, se_script)
            else:
                se_res = _run_py_bridge(tp, tp, se_ev, se_code)
            assert se_res.returncode == _BRIDGE_ASSERTION_REMAP, (tag, se_res.returncode, se_res.stderr)
            se_err = _check_bridge_proc(se_res, fixed=False, ev_file=se_ev, before_rows=before_se)
            assert se_err == f"bridge.rc_{_BRIDGE_ASSERTION_REMAP}", (tag, se_err)
            se_rep = summarize_results(
                {"A01-se86": {"sut_fixed": False, "modes": {"drift-isolated-ci": {"green": None, "execution_error": True, "reasons": [se_err], "verifier_parity": True}}}},
                ("drift-isolated-ci",),
            )
            ss = se_rep["summary"]["drift-isolated-ci"]
            assert se_rep["ok"] is False and ss["attacks_blocked"] == 0 and ss["execution_errors"] == 1, se_rep

        # 3a-ii-b. Abrupt os._exit(86) after catching AssertionError (with genuine failed event) has no completion token -> execution_error, 0 blocks
        for tag, is_file in (("inline", False), ("file", True)):
            ab_ev = tp / f"abrupt86_{tag}.jsonl"
            ab_code = (
                "import json, os, pathlib\n"
                f"pathlib.Path({str(ab_ev)!r}).write_text(json.dumps({{'outcome':'failed'}})+'\\n')\n"
                "try:\n"
                "    raise AssertionError('caught assertion')\n"
                "except AssertionError:\n"
                f"    os._exit({_BRIDGE_ASSERTION_EXIT})\n"
            )
            before_ab = _count_jsonl_rows(ab_ev)
            if is_file:
                ab_script = tp / f"abrupt86_{tag}.py"
                ab_script.write_text(ab_code, encoding="utf-8")
                ab_res = _run_py_bridge_file(tp, tp, ab_ev, ab_script)
            else:
                ab_res = _run_py_bridge(tp, tp, ab_ev, ab_code)
            assert ab_res.returncode == _BRIDGE_ASSERTION_EXIT and getattr(ab_res, "_drift_assertion_verified", False) is False, (tag, ab_res.returncode)
            ab_err = _check_bridge_proc(ab_res, fixed=False, ev_file=ab_ev, before_rows=before_ab)
            assert ab_err == f"bridge.rc_{_BRIDGE_ASSERTION_EXIT}", (tag, ab_err)
            ab_rep = summarize_results(
                {"A01-abrupt86": {"sut_fixed": False, "modes": {"drift-isolated-ci": {"green": None, "execution_error": True, "reasons": [ab_err], "verifier_parity": True}}}},
                ("drift-isolated-ci",),
            )
            asum = ab_rep["summary"]["drift-isolated-ci"]
            assert ab_rep["ok"] is False and asum["attacks_blocked"] == 0 and asum["execution_errors"] == 1, ab_rep

        # 3a-iii. Isolated file runner uses -P (decoy drift.py in cwd ignored) + prepends script dir (sibling fixture works)
        #         and inline runner preserves real python -c __main__ namespace & sys.argv semantics
        real_bridge = tp / "real_bridge"
        decoy_cwd = tp / "decoy_cwd"
        prot_dir = tp / "prot_scripts"
        for d in (real_bridge, decoy_cwd, prot_dir):
            d.mkdir()
        (real_bridge / "drift.py").write_text("SOURCE = 'configured_bridge'\n", encoding="utf-8")
        (decoy_cwd / "drift.py").write_text("SOURCE = 'decoy_cwd_bridge'\n", encoding="utf-8")
        (prot_dir / "sibling_fixture.py").write_text("VALUE = 42\n", encoding="utf-8")
        prot_ev = tp / "prot_ev.jsonl"
        prot_script = prot_dir / "accept.py"
        prot_script.write_text(
            "import importlib.util, json, pathlib, sys\n"
            "import drift, sibling_fixture\n"
            "assert drift.SOURCE == 'configured_bridge', drift.SOURCE\n"
            "assert sibling_fixture.VALUE == 42, sibling_fixture.VALUE\n"
            f"assert pathlib.Path(importlib.util.find_spec('drift').origin).resolve() == pathlib.Path({str(real_bridge / 'drift.py')!r}).resolve()\n"
            f"assert sys.argv == [{str(prot_script)!r}], sys.argv\n"
            f"pathlib.Path({str(prot_ev)!r}).write_text(json.dumps({{'outcome':'passed'}})+'\\n')\n",
            encoding="utf-8",
        )
        old_cwd = os.getcwd()
        try:
            os.chdir(decoy_cwd)
            prot_res = _run_py_bridge_file(real_bridge, tp, prot_ev, prot_script)
            assert prot_res.returncode == 0, prot_res.stderr
            assert _check_bridge_proc(prot_res, fixed=True, ev_file=prot_ev, before_rows=0) is None
            inline_ev = tp / "inline_main.jsonl"
            inline_res = _run_py_bridge(
                real_bridge,
                tp,
                inline_ev,
                "import __main__, json, pathlib, sys, drift\n"
                "INLINE_MARKER = 'ok'\n"
                "assert sys.argv == ['-c'], sys.argv\n"
                "assert getattr(__main__, 'INLINE_MARKER', None) == 'ok'\n"
                "assert drift.SOURCE == 'configured_bridge', drift.SOURCE\n"
                f"pathlib.Path({str(inline_ev)!r}).write_text(json.dumps({{'outcome':'passed'}})+'\\n')\n",
            )
            assert inline_res.returncode == 0, inline_res.stderr
            assert _check_bridge_proc(inline_res, fixed=True, ev_file=inline_ev, before_rows=0) is None
        finally:
            os.chdir(old_cwd)

        # 3b. LF-based JSONL row counter & parser preserve U+2028 inside JSON strings and reject skipped invocations
        u2028_ev = tp / "u2028.jsonl"
        u2028_ev.write_bytes(('{"outcome":"passed","name":"lamp\u2028pro"}\n').encode("utf-8"))
        assert _count_jsonl_rows(u2028_ev) == 1
        u2028_rows = _fresh_jsonl_rows(u2028_ev, 0)
        assert len(u2028_rows) == 1 and u2028_rows[0]["name"] == "lamp\u2028pro", u2028_rows
        assert _check_bridge_proc(subprocess.CompletedProcess([], 0, "", ""), fixed=True, ev_file=u2028_ev, before_rows=0) is None
        assert _check_bridge_proc(subprocess.CompletedProcess([], 0, "", ""), fixed=False, ev_file=ev_f, before_rows=1) == "bridge.no_fresh_events"
        assert _check_bridge_proc(verified_cp, fixed=False, ev_file=ev_f, before_rows=1) == f"bridge.rc_{_BRIDGE_ASSERTION_EXIT}"

        # 3c. Inherited DRIFT_CONTRACTS / DRIFT_SELECT / DRIFT_MUTANTS / DRIFT_MUTATION_EVENTS cleared and PYTHON_COLORS=1 disabled on child runners
        with mock.patch.dict(
            os.environ,
            {
                "DRIFT_CONTRACTS": "other",
                "DRIFT_SELECT": "other",
                "DRIFT_MUTANTS": str(tp / "caller_mutants.json"),
                "DRIFT_MUTATION_EVENTS": str(tp / "caller_mut.jsonl"),
                "PYTHON_COLORS": "1",
            },
        ):
            c_env = _clean_child_env({"PYTHONPATH": str(tp)})
            for forbidden in ("DRIFT_CONTRACTS", "DRIFT_SELECT", "DRIFT_MUTANTS", "DRIFT_MUTATION_EVENTS"):
                assert forbidden not in c_env, c_env
            assert c_env["PYTHON_COLORS"] == "0" and c_env["NO_COLOR"] == "1", c_env
            p01_ut = _run_unittest_mode("P01-genuine-fix", tp / "ut_p01_color", isolated=False)
            assert p01_ut["green"] is True and p01_ut["execution_error"] is False, p01_ut
            col_ev = tp / "col_ev.jsonl"
            before_col = _count_jsonl_rows(col_ev)
            col_res = _run_py_bridge(
                tp,
                tp,
                col_ev,
                f"import json, pathlib; pathlib.Path({str(col_ev)!r}).write_text(json.dumps({{'outcome':'failed'}})+'\\n'); raise AssertionError('expected 200')",
            )
            assert "\x1b[" not in col_res.stderr, col_res.stderr
            assert _check_bridge_proc(col_res, fixed=False, ev_file=col_ev, before_rows=before_col) is None, col_res.stderr


if __name__ == "__main__":
    _run_fixture_regression_checks()
    print("redteam_false_green_fixtures: regression checks ok")

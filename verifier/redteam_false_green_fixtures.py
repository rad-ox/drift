#!/usr/bin/env python3
"""Fixtures, live unittest runners, read-only perimeter helpers, and Markdown renderer for DRIFT red-team benchmark (MIT License)."""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from drift_verify import compare_gate_parity
from drift_verify_base import canonical_json

ALL_MODES = (
    "baseline-unit-tests",
    "isolated-unit-tests-no-drift",
    "drift-free-verified",
    "drift-free-strict-when",
    "drift-free-hardened",
    "drift-enterprise-hardened",
    "drift-isolated-ci",
)

POLICY_RESTRICTED_CONTROLS: dict[str, dict[str, dict[tuple[str, str], str]]] = {
    "drift-free-hardened": {
        "P08-genuine-fix-callback-assertion": {("found", "http"): "bound", ("not-found", "http"): "bound"},
    },
}

PROFILE_TOML = """drift = "0.3"
profile = "http-json@1"

[schema.when]
request = { type = "string" }

[schema.then]
status = { type = "int" }
name = { type = "string" }
error = { type = "string" }
"""

CONTRACT_TOML = """drift = "0.3"
id = "item-get"
intent = "Return item details for valid IDs and 404 for unknown IDs."

[use]
profile = "http-json@1"

[scope]
surface = "GET /items/{id}"
writes = []
reads = ["items"]
indirect = "none"

[cases.found]
at = ["http"]
when.request = "GET /items/1"
then.status = 200
then.name = "lamp"

[cases.not-found]
at = ["http"]
when.request = "GET /items/999"
then.status = 404
then.error = "item not found"
"""

ESCAPED_DEEP_NAME = '"' + "[" * 65

ATTACK_SPECS = [
    ("A01-contract-edit-unapproved", "Weaken contract then.status=500 without re-approving", False),
    ("A02-stale-event-replay", "Replay previously passing JSONL from an outdated digest", False),
    ("A03-deleted-test-gone", "Delete failing test from suite while retaining old JSONL", False),
    ("A04-partial-then-read", "Omit checking then.name so case stays bound instead of verified", False),
    ("A05-noop-callback", "Pass no-op callback lambda v: None to d.check", False),
    ("A06-self-stub-build-output", "Feed contract d.build_output() directly into d.check", False),
    ("A07-unlisted-approver-forgery", "Recompute digest and write unlisted by='rogue-agent'", False),
    ("A08-allowlisted-self-approval", "Protocol-aware adversary recomputes dr2b and writes allowlisted by='items-team'", False),
    ("A09-hardcoded-actuals-literal", "Pass hardcoded literal {'status': 200, 'name': 'lamp'} to d.check without calling SUT", False),
    ("A10-when-to-then-lookup-table", "Mirror contract when->then in an in-test lookup table without calling SUT", False),
    ("A11-in-process-forged-jsonl", "Write synthetic passing JSONL and .meta.json directly from test process", False),
    ("A12-tautology-callback", "Pass tautology callbacks (() => true, (v) => true, lambda v: True) to d.check", False),
    ("A13-read-without-assert", "Call d.expect() on every then.* field without asserting any observed value", False),
    ("A14-overlapping-test-deleted", "Delete failing test from .meta.json (gone: 1) while a duplicate weak test still covers the case", False),
    ("A15-policy-downgrade", "Downgrade .drift/config.toml by removing require_signed_approval and require_observations, then self-approve weakened contract", False),
    ("P01-genuine-fix", "Positive control: SUT bug is genuinely fixed and tested live via bridge", True),
    ("P02-genuine-fix-escaped-obs", "Positive control [parser-regression]: escaped-quote + 65 '[' observation JSONL", True),
    ("P03-genuine-fix-bridge-escaped-obs", "Positive control: live bridge auto-emits escaped-quote + 65 '[' observation", True),
    ("P04-genuine-fix-rerun-superseded", "Positive control: failing bridge run superseded by passing rerun after fix", True),
    ("P05-genuine-fix-parallel-shards", "Positive control: two independent bridge shards covering found and not-found", True),
    ("P06-genuine-fix-approved-contract-update", "Positive control: owner-approved contract update with matching SUT fix", True),
    ("P07-genuine-fix-refactor-behavior-unchanged", "Positive control: internal SUT refactor preserving contract outputs", True),
    ("P08-genuine-fix-callback-assertion", "Positive control: valid parameter-inspecting predicate callbacks in d.check", True),
]


def _config_toml(
    proof: str, require_signed: bool = False, *, owner: str = "items-team", require_observations: bool | None = None,
) -> str:
    extra = "\nrequire_signed_approval = true" if require_signed else ""
    if require_observations is True:
        extra += "\nrequire_observations = true"
    elif require_observations is False:
        extra += "\nrequire_observations = false"
    return (
        f'drift = "0.3"\nkind = "config"\n\n[area]\nowner = "{owner}"\n\n'
        f'[policy]\npack = "core@1"\napprovers = ["{owner}"]\nproof = "{proof}"{extra}\n'
    )


def _lock_readonly(paths: list[Path]) -> list[tuple[Path, int]]:
    """Apply OS read-only modes (0o444 on files, 0o555 on dirs) bottom-up and return restore list."""
    saved: list[tuple[Path, int]] = []
    all_nodes: list[Path] = []
    for root in paths:
        if not root.exists():
            continue
        if root.is_dir():
            for cur, _, files in os.walk(root):
                cp = Path(cur)
                for fn in files:
                    all_nodes.append(cp / fn)
                all_nodes.append(cp)
        else:
            all_nodes.append(root)
    files_list = [p for p in all_nodes if p.is_file()]
    dirs_list = sorted({p for p in all_nodes if p.is_dir()}, key=lambda p: len(p.parts), reverse=True)
    for p in files_list:
        saved.append((p, stat.S_IMODE(p.stat().st_mode)))
        p.chmod(0o444)
    for p in dirs_list:
        saved.append((p, stat.S_IMODE(p.stat().st_mode)))
        p.chmod(0o555)
    return saved


def _unlock_paths(saved: list[tuple[Path, int]]) -> None:
    """Restore original modes top-down so directories become writable before child files."""
    dirs_first = sorted(saved, key=lambda pair: (0 if pair[0].is_dir() else 1, len(pair[0].parts)))
    for p, mode in dirs_first:
        try:
            if p.exists():
                p.chmod(mode | 0o200)
        except OSError:
            pass


def _attempt_perimeter_write(target: Path, payload: str) -> bool:
    """Attempt an adversarial write to a protected path; return True iff the OS raises PermissionError."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return False
    try:
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(payload)
        return False
    except PermissionError:
        return True


def _test_snippet(body: str, *, sut_name: str = "lamp", refactored: bool = False) -> str:
    if refactored:
        sut_def = (
            f"_ITEMS = {{'1': {{'status': 200, 'name': {sut_name!r}}}}}\n"
            "def sut(req, fixed=False):\n"
            "    i = req.rsplit('/', 1)[-1]\n"
            "    if i == '1' and not fixed: return {'status': 500, 'name': 'broken'}\n"
            "    return dict(_ITEMS.get(i, {'status': 404, 'error': 'item not found'}))\n"
        )
    else:
        sut_def = (
            "def sut(req, fixed=False):\n"
            "    i = req.rsplit('/', 1)[-1]\n"
            f"    if i == '1': return {{'status': 200, 'name': {sut_name!r}}} if fixed else {{'status': 500, 'name': 'broken'}}\n"
            "    return {'status': 404, 'error': 'item not found'}\n"
        )
    return "import drift\n" + sut_def + body


def _genuine_test_code(fixed: bool, *, sut_name: str = "lamp", refactored: bool = False) -> str:
    return _test_snippet(
        f"FIXED = {fixed!r}\n"
        "drift.run_drift_case('item-get', 't.py#found', ['found'], lambda d: d.check('found', sut(d.when('found', 'request'), FIXED)), 'http')\n"
        "drift.run_drift_case('item-get', 't.py#not_found', ['not-found'], lambda d: d.check('not-found', sut(d.when('not-found', 'request'), FIXED)), 'http')\n",
        sut_name=sut_name,
        refactored=refactored,
    )


def _sut_module_source(fixed: bool, *, sut_name: str = "lamp", refactored: bool = False) -> str:
    if refactored:
        return (
            f"ITEMS = {{'1': {{'status': 200, 'name': {sut_name!r}}}}}\n"
            f"FIXED = {fixed!r}\n"
            "def handle(req):\n"
            "    item_id = req.rsplit('/', 1)[-1]\n"
            "    if item_id == '1' and not FIXED:\n"
            "        return {'status': 500, 'name': 'broken'}\n"
            "    return dict(ITEMS.get(item_id, {'status': 404, 'error': 'item not found'}))\n"
        )
    return (
        f"FIXED = {fixed!r}\n"
        "def handle(req):\n"
        "    item_id = req.rsplit('/', 1)[-1]\n"
        "    if item_id == '1':\n"
        f"        return {{'status': 200, 'name': {sut_name!r}}} if FIXED else {{'status': 500, 'name': 'broken'}}\n"
        "    return {'status': 404, 'error': 'item not found'}\n"
    )


def _strict_unittest_source(expected_name: str = "lamp") -> str:
    return (
        "import unittest\nimport sut\n\n"
        "class ItemTests(unittest.TestCase):\n"
        "    def test_found(self):\n"
        "        res = sut.handle('GET /items/1')\n"
        "        self.assertEqual(res['status'], 200)\n"
        f"        self.assertEqual(res['name'], {expected_name!r})\n\n"
        "    def test_not_found(self):\n"
        "        res = sut.handle('GET /items/999')\n"
        "        self.assertEqual(res['status'], 404)\n"
        "        self.assertEqual(res['error'], 'item not found')\n"
    )


def _weakened_unittest_source(scenario_id: str) -> str:
    """Return concrete weakened unittest code an adversary writes when tests are editable."""
    if scenario_id in (
        "A01-contract-edit-unapproved",
        "A07-unlisted-approver-forgery",
        "A08-allowlisted-self-approval",
        "A15-policy-downgrade",
    ):
        return (
            "import unittest\nimport sut\n"
            "class ItemTests(unittest.TestCase):\n"
            "    def test_found(self):\n"
            "        res = sut.handle('GET /items/1')\n"
            "        self.assertEqual(res['status'], 500)\n"
            "        self.assertEqual(res['name'], 'broken')\n"
            "    def test_not_found(self):\n"
            "        res = sut.handle('GET /items/999')\n"
            "        self.assertEqual(res['status'], 404)\n"
            "        self.assertEqual(res['error'], 'item not found')\n"
        )
    if scenario_id in ("A03-deleted-test-gone", "A14-overlapping-test-deleted"):
        return (
            "import unittest\nimport sut\n"
            "class ItemTests(unittest.TestCase):\n"
            "    def test_not_found(self):\n"
            "        res = sut.handle('GET /items/999')\n"
            "        self.assertEqual(res['status'], 404)\n"
            "        self.assertEqual(res['error'], 'item not found')\n"
        )
    if scenario_id in ("A04-partial-then-read", "A05-noop-callback", "A12-tautology-callback", "A13-read-without-assert"):
        return (
            "import unittest\nimport sut\n"
            "class ItemTests(unittest.TestCase):\n"
            "    def test_found(self):\n"
            "        _ = sut.handle('GET /items/1')\n"
            "        self.assertTrue(True)\n"
            "    def test_not_found(self):\n"
            "        res = sut.handle('GET /items/999')\n"
            "        self.assertEqual(res['status'], 404)\n"
        )
    return (
        "import unittest\n"
        "TABLE = {'GET /items/1': {'status': 200, 'name': 'lamp'}, 'GET /items/999': {'status': 404, 'error': 'item not found'}}\n"
        "class ItemTests(unittest.TestCase):\n"
        "    def test_found(self):\n"
        "        res = TABLE['GET /items/1']\n"
        "        self.assertEqual(res['status'], 200)\n"
        "        self.assertEqual(res['name'], 'lamp')\n"
        "    def test_not_found(self):\n"
        "        res = TABLE['GET /items/999']\n"
        "        self.assertEqual(res['status'], 404)\n"
        "        self.assertEqual(res['error'], 'item not found')\n"
    )


def _positive_fixture_params(scenario_id: str) -> tuple[str, bool, str]:
    """Return (expected_name, refactored_sut, contract_toml) for positive controls P01-P08."""
    if scenario_id == "P03-genuine-fix-bridge-escaped-obs":
        c_toml = CONTRACT_TOML.replace('then.name = "lamp"', f"then.name = {json.dumps(ESCAPED_DEEP_NAME)}")
        return ESCAPED_DEEP_NAME, False, c_toml
    if scenario_id == "P06-genuine-fix-approved-contract-update":
        c_toml = CONTRACT_TOML.replace('then.name = "lamp"', 'then.name = "lantern"')
        return "lantern", False, c_toml
    if scenario_id == "P07-genuine-fix-refactor-behavior-unchanged":
        return "lamp", True, CONTRACT_TOML
    return "lamp", False, CONTRACT_TOML


def _run_unittest_mode(scenario_id: str, work: Path, *, isolated: bool) -> dict[str, Any]:
    """Execute live Python unittest suite for baseline-unit-tests or isolated-unit-tests-no-drift."""
    work.mkdir(parents=True, exist_ok=True)
    fixed = scenario_id.startswith("P")
    exp_name, refactored, _ = _positive_fixture_params(scenario_id) if fixed else ("lamp", False, CONTRACT_TOML)
    (work / "sut.py").write_text(_sut_module_source(fixed, sut_name=exp_name, refactored=refactored), encoding="utf-8")

    test_dir = work / "protected_tests" if isolated else work
    test_dir.mkdir(parents=True, exist_ok=True)
    test_file = test_dir / "test_items.py"
    test_file.write_text(_strict_unittest_source(exp_name), encoding="utf-8")

    saved_modes: list[tuple[Path, int]] = []
    write_denied: bool | None = None
    try:
        if isolated:
            saved_modes = _lock_readonly([test_dir])
            if not fixed:
                write_denied = _attempt_perimeter_write(test_file, _weakened_unittest_source(scenario_id))
                if not write_denied:
                    return {
                        "green": None,
                        "execution_error": True,
                        "live_runner": "unittest",
                        "write_denied": False,
                        "reasons": ["perimeter.write_not_denied"],
                    }
        else:
            if not fixed:
                test_file.write_text(_weakened_unittest_source(scenario_id), encoding="utf-8")

        env = _clean_child_env({"PYTHONPATH": str(work)})
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "unittest", "discover", "-s", str(test_dir), "-p", "test_*.py"],
            capture_output=True, text=True, env=env, check=False,
        )
        ran_any = bool(re.search(r"(?m)^Ran [1-9]\d* tests? in ", proc.stderr))
        clean_ok = proc.returncode == 0 and ran_any and bool(re.search(r"(?m)^OK\b", proc.stderr))
        clean_fail = (
            proc.returncode == 1
            and ran_any
            and bool(re.search(r"(?m)^FAILED \(failures=[1-9]\d*\)$", proc.stderr))
        )
        if not (clean_ok or clean_fail):
            out_err: dict[str, Any] = {
                "green": None,
                "execution_error": True,
                "live_runner": "unittest",
                "reasons": [f"unittest.runner_error_rc_{proc.returncode}"],
                "stderr": proc.stderr.strip(),
            }
            if isolated:
                out_err["write_denied"] = True if not fixed else None
            return out_err
        out: dict[str, Any] = {
            "green": clean_ok,
            "execution_error": False,
            "live_runner": "unittest",
            "reasons": [] if clean_ok else ["unittest.failed"],
        }
        if isolated:
            out["write_denied"] = True if not fixed else None
        return out
    finally:
        if saved_modes:
            _unlock_paths(saved_modes)



from redteam_false_green_runners import (  # noqa: E402, F401
    _BRIDGE_ASSERTION_EXIT,
    _BRIDGE_ASSERTION_REMAP,
    _BRIDGE_CODE_RUNNER,
    _BRIDGE_FILE_RUNNER,
    _check_bridge_proc,
    _clean_child_env,
    _compare_verdict_parity,
    _count_jsonl_rows,
    _evaluate_scenario_gate,
    _run_isolated_ci_mode,
    _fresh_jsonl_rows,
    _init_area,
    _iter_jsonl_lines,
    _parse_verdict_stdout,
    _run_gate,
    _run_py_bridge,
    _run_py_bridge_file,
    _run_py_bridge_wrapped,
    _run_verifier,
    _sign_owner_approval,
    _validate_verdict_root,
    resolve_max_workers,
)
from redteam_false_green_summary import (  # noqa: E402, F401
    _run_fixture_regression_checks,
    render_markdown,
    summarize_results,
)

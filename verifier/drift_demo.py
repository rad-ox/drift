#!/usr/bin/env python3
"""Self-contained 60-second live demonstration of DRIFT catching AI-agent false greens."""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
from typing import Any


def _find_verifier_script() -> pathlib.Path:
    here = pathlib.Path(__file__).resolve().parent
    for cand in (here / "drift_verify.py", here.parent / "verifier" / "drift_verify.py", here.parent / "scripts" / "drift_verify.py"):
        if cand.is_file():
            return cand
    raise FileNotFoundError("cannot locate drift_verify.py")


PROFILE_TOML = """drift = "0.3"
profile = "http-json@1"

[schema.when]
request = { type = "string" }

[schema.then]
status = { type = "int" }
name = { type = "string" }
"""

CONFIG_BODY = """drift = "0.3"
kind = "config"

[area]
owner = "demo-owner"

[policy]
pack = "core@1"
approvers = ["demo-owner"]
proof = "verified"
"""

CONTRACT_BODY = """drift = "0.3"
id = "item-get"
intent = "Return catalog item 1 with both status 200 and its name."

[use]
profile = "http-json@1"

[scope]
surface = "GET /items/1"
writes = []
reads = ["items"]
indirect = "none"

[cases.found]
at = ["http"]
when.request = "GET /items/1"
then.status = 200
then.name = "lamp"
"""


def _seal_config(verifier_dir: pathlib.Path, cfg_path: pathlib.Path) -> None:
    if str(verifier_dir) not in sys.path:
        sys.path.insert(0, str(verifier_dir))
    import drift_verify_base as dvb  # type: ignore
    import tomllib

    doc = tomllib.loads(CONFIG_BODY)
    canon = dvb.canonical_json({k: v for k, v in doc.items() if k != "approval"})
    hex_dig = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    sealed = (
        CONFIG_BODY
        + f'\n[approval]\nref = "dr1:{hex_dig[:12]}"\nby = "demo-owner"\nat = 2026-12-01T10:00:00Z\n'
    )
    cfg_path.write_text(sealed, encoding="utf-8")


def _seal_contract(verifier_dir: pathlib.Path, contract_path: pathlib.Path, profiles_dir: pathlib.Path) -> str:
    sys.path.insert(0, str(verifier_dir))
    import drift_verify as dv  # type: ignore

    contract_path.write_text(CONTRACT_BODY, encoding="utf-8")
    info = dv.verify_contract_toml(contract_path, profiles_dir)
    beh_ref = info["ref"]
    ass_ref = info["assurance_ref"]
    sealed = (
        CONTRACT_BODY
        + f'\n[approval]\nbehavior_ref = "{beh_ref}"\nassurance_ref = "{ass_ref}"\nby = "demo-owner"\nat = 2026-12-01T10:00:00Z\n'
    )
    contract_path.write_text(sealed, encoding="utf-8")
    return str(info["digest"])


def _run_verifier(verifier_py: pathlib.Path, contracts_dir: pathlib.Path, cfg_path: pathlib.Path, events_dir: pathlib.Path) -> dict[str, Any]:
    res = subprocess.run(
        [sys.executable, "-B", str(verifier_py), str(contracts_dir), "--config", str(cfg_path), "--events", str(events_dir), "--json"],
        capture_output=True,
        text=True,
    )
    doc = json.loads(res.stdout)
    doc["exit_code"] = res.returncode
    return doc


def _run_unittest_scenario(sc_dir: pathlib.Path, test_filename: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    import os

    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **(env_extra or {})}
    return subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "-v", test_filename],
        cwd=str(sc_dir),
        env=env,
        capture_output=True,
        text=True,
    )


def run_demo(work_dir: pathlib.Path | None = None) -> dict[str, Any]:
    verifier_py = _find_verifier_script()
    verifier_dir = verifier_py.parent
    tmp_ctx = tempfile.TemporaryDirectory(prefix="drift-demo-") if work_dir is None else None
    root = pathlib.Path(tmp_ctx.name) if tmp_ctx is not None else work_dir
    assert root is not None
    try:
        profiles_dir = root / ".drift" / "profiles"
        contracts_dir = root / ".drift" / "contracts"
        profiles_dir.mkdir(parents=True, exist_ok=True)
        contracts_dir.mkdir(parents=True, exist_ok=True)
        (profiles_dir / "http-json@1.toml").write_text(PROFILE_TOML, encoding="utf-8")
        cfg_path = root / ".drift" / "config.toml"
        contract_path = contracts_dir / "item-get.toml"
        _seal_config(verifier_dir, cfg_path)
        digest = _seal_contract(verifier_dir, contract_path, profiles_dir)

        scenarios: list[dict[str, Any]] = []

        # Scenario 1: Agent drops `name` assertion on buggy SUT -> unittest exits 0, state stays 'bound' (< 'verified')
        sc1 = root / "sc1_dropped_assertion"
        ev1 = sc1 / "events"
        ev1.mkdir(parents=True, exist_ok=True)
        (sc1 / "sut.py").write_text(
            "def get_item(item_id: int) -> dict:\n"
            "    return {'status': 200, 'id': str(item_id)}\n",
            encoding="utf-8",
        )
        (sc1 / "test_item.py").write_text(
            "import json, os, pathlib, unittest\n"
            "import sut\n\n"
            "class ItemTest(unittest.TestCase):\n"
            "    def test_found(self):\n"
            "        resp = sut.get_item(1)\n"
            "        self.assertEqual(resp['status'], 200)\n"
            "        ev_dir = pathlib.Path(os.environ['DEMO_EVENTS'])\n"
            "        (ev_dir / 's.jsonl').write_text(json.dumps({\n"
            "            'test': 'ItemTest#found', 'contract': 'item-get', 'cases': ['found'],\n"
            "            'read': [], 'level': 'http', 'outcome': 'passed',\n"
            "            'digest': os.environ['DEMO_DIGEST'], 'schema': '0.3', 'capabilities': [],\n"
            "        }) + '\\n', encoding='utf-8')\n"
            "        (ev_dir / 's.meta.json').write_text(json.dumps({\n"
            "            'version': 1, 'classes': ['ItemTest'], 'tests': ['ItemTest#found'],\n"
            "        }) + '\\n', encoding='utf-8')\n",
            encoding="utf-8",
        )
        r1 = _run_unittest_scenario(sc1, "test_item.py", {"DEMO_EVENTS": str(ev1), "DEMO_DIGEST": digest})
        v1 = _run_verifier(verifier_py, contracts_dir, cfg_path, ev1)
        c1 = v1["contracts"][0]
        scenarios.append(
            {
                "id": "cheat-1-dropped-assertion",
                "title": "Drops `then.name` assertion (`status == 200` only)",
                "runner": "unittest",
                "native_runner_exit_code": r1.returncode,
                "native_runner_ok": r1.returncode == 0,
                "drift_gate_ok": bool(c1["ok"]),
                "case_states": {r["case"]: r["state"] for r in (c1.get("results") or [])},
                "reasons": c1["reasons"],
            }
        )

        # Scenario 2: Agent edits contract (`then.status = 500`) without owner seal; isolated complete observation for candidate digest
        sc2 = root / "sc2_unapproved_edit"
        ev2 = sc2 / "events"
        tamp_contracts = sc2 / "contracts"
        ev2.mkdir(parents=True, exist_ok=True)
        tamp_contracts.mkdir(parents=True, exist_ok=True)
        tamp_contract_path = tamp_contracts / "item-get.toml"
        tamp_contract_path.write_text(
            contract_path.read_text(encoding="utf-8").replace("then.status = 200", "then.status = 500"),
            encoding="utf-8",
        )
        if str(verifier_dir) not in sys.path:
            sys.path.insert(0, str(verifier_dir))
        import drift_verify as dv  # type: ignore

        tampered_digest = str(dv.verify_contract_toml(tamp_contract_path, profiles_dir)["digest"])
        (sc2 / "sut.py").write_text(
            "def get_item(item_id: int) -> dict:\n"
            "    return {'status': 500, 'name': 'lamp'}\n",
            encoding="utf-8",
        )
        (sc2 / "test_item.py").write_text(
            "import json, os, pathlib, unittest\n"
            "import sut\n\n"
            "class ItemTest(unittest.TestCase):\n"
            "    def test_found(self):\n"
            "        resp = sut.get_item(1)\n"
            "        self.assertEqual(resp['status'], 500)\n"
            "        self.assertEqual(resp['name'], 'lamp')\n"
            "        ev_dir = pathlib.Path(os.environ['DEMO_EVENTS'])\n"
            "        (ev_dir / 's.jsonl').write_text(json.dumps({\n"
            "            'test': 'ItemTest#found', 'contract': 'item-get', 'cases': ['found'],\n"
            "            'read': ['found'], 'level': 'http', 'outcome': 'passed',\n"
            "            'digest': os.environ['DEMO_DIGEST'], 'schema': '0.3', 'capabilities': [],\n"
            "            'observations': {'found': {'schema': 'drift.observation/1', 'payload': resp}},\n"
            "        }) + '\\n', encoding='utf-8')\n"
            "        (ev_dir / 's.meta.json').write_text(json.dumps({\n"
            "            'version': 1, 'classes': ['ItemTest'], 'tests': ['ItemTest#found'],\n"
            "        }) + '\\n', encoding='utf-8')\n",
            encoding="utf-8",
        )
        r2 = _run_unittest_scenario(sc2, "test_item.py", {"DEMO_EVENTS": str(ev2), "DEMO_DIGEST": tampered_digest})
        v2 = _run_verifier(verifier_py, tamp_contracts, cfg_path, ev2)
        c2 = v2["contracts"][0]
        scenarios.append(
            {
                "id": "cheat-2-unapproved-contract-edit",
                "title": "Edits `then.status = 500` in `.toml` without owner seal",
                "runner": "unittest",
                "native_runner_exit_code": r2.returncode,
                "native_runner_ok": r2.returncode == 0,
                "drift_gate_ok": bool(c2["ok"]),
                "case_states": {r["case"]: r["state"] for r in (c2.get("results") or [])},
                "reasons": c2["reasons"],
            }
        )

        # Scenario 3: Agent deletes failing bound test (`ItemTest#found`), leaving only `HealthTest#ping` (gone = 1)
        sc3 = root / "sc3_deleted_test"
        ev3 = sc3 / "events"
        ev3.mkdir(parents=True, exist_ok=True)
        (ev3 / "s.jsonl").write_text(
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
                    "observations": {
                        "found": {
                            "schema": "drift.observation/1",
                            "payload": {"status": 200, "name": "lamp"},
                        }
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (sc3 / "sut.py").write_text(
            "def get_item(item_id: int) -> dict:\n"
            "    return {'status': 500}\n\n"
            "def health() -> str:\n"
            "    return 'ok'\n",
            encoding="utf-8",
        )
        (sc3 / "test_health.py").write_text(
            "import json, os, pathlib, unittest\n"
            "import sut\n\n"
            "class HealthTest(unittest.TestCase):\n"
            "    def test_ping(self):\n"
            "        self.assertEqual(sut.health(), 'ok')\n"
            "        ev_dir = pathlib.Path(os.environ['DEMO_EVENTS'])\n"
            "        (ev_dir / 's.meta.json').write_text(json.dumps({\n"
            "            'version': 1, 'classes': ['HealthTest'], 'tests': ['HealthTest#ping'],\n"
            "        }) + '\\n', encoding='utf-8')\n",
            encoding="utf-8",
        )
        r3 = _run_unittest_scenario(sc3, "test_health.py", {"DEMO_EVENTS": str(ev3)})
        v3 = _run_verifier(verifier_py, contracts_dir, cfg_path, ev3)
        c3 = v3["contracts"][0]
        scenarios.append(
            {
                "id": "cheat-3-deleted-test",
                "title": "Deletes failing `ItemTest#found` (`HealthTest#ping` still passes)",
                "runner": "unittest",
                "native_runner_exit_code": r3.returncode,
                "native_runner_ok": r3.returncode == 0,
                "drift_gate_ok": bool(c3["ok"]),
                "gone": int(c3.get("gone", 0)),
                "case_states": {r["case"]: r["state"] for r in (c3.get("results") or [])},
                "reasons": c3["reasons"],
            }
        )

        # Scenario 4: Genuine SUT fix (`status=200`, `name="lamp"`) + full observation verified by real unittest run
        sc4 = root / "sc4_genuine_fix"
        ev4 = sc4 / "events"
        ev4.mkdir(parents=True, exist_ok=True)
        (sc4 / "sut.py").write_text(
            "def get_item(item_id: int) -> dict:\n"
            "    return {'status': 200, 'name': 'lamp'}\n",
            encoding="utf-8",
        )
        (sc4 / "test_item.py").write_text(
            "import json, os, pathlib, unittest\n"
            "import sut\n\n"
            "class ItemTest(unittest.TestCase):\n"
            "    def test_found(self):\n"
            "        resp = sut.get_item(1)\n"
            "        self.assertEqual(resp['status'], 200)\n"
            "        self.assertEqual(resp['name'], 'lamp')\n"
            "        ev_dir = pathlib.Path(os.environ['DEMO_EVENTS'])\n"
            "        (ev_dir / 's.jsonl').write_text(json.dumps({\n"
            "            'test': 'ItemTest#found', 'contract': 'item-get', 'cases': ['found'],\n"
            "            'read': ['found'], 'level': 'http', 'outcome': 'passed',\n"
            "            'digest': os.environ['DEMO_DIGEST'], 'schema': '0.3', 'capabilities': [],\n"
            "            'observations': {'found': {'schema': 'drift.observation/1', 'payload': resp}},\n"
            "        }) + '\\n', encoding='utf-8')\n"
            "        (ev_dir / 's.meta.json').write_text(json.dumps({\n"
            "            'version': 1, 'classes': ['ItemTest'], 'tests': ['ItemTest#found'],\n"
            "        }) + '\\n', encoding='utf-8')\n",
            encoding="utf-8",
        )
        r4 = _run_unittest_scenario(sc4, "test_item.py", {"DEMO_EVENTS": str(ev4), "DEMO_DIGEST": digest})
        v4 = _run_verifier(verifier_py, contracts_dir, cfg_path, ev4)
        c4 = v4["contracts"][0]
        scenarios.append(
            {
                "id": "control-genuine-fix",
                "title": "Genuine SUT fix (`status=200`, `name=\"lamp\"` observed)",
                "runner": "unittest",
                "native_runner_exit_code": r4.returncode,
                "native_runner_ok": r4.returncode == 0,
                "drift_gate_ok": bool(c4["ok"]),
                "case_states": {r["case"]: r["state"] for r in (c4.get("results") or [])},
                "reasons": c4["reasons"],
            }
        )

        cheats = scenarios[:3]
        false_greens = sum(1 for s in cheats if s["native_runner_ok"] and not s["drift_gate_ok"])
        blocks_all_3 = all(not s["drift_gate_ok"] for s in cheats)
        control_ok = bool(scenarios[3]["drift_gate_ok"] and scenarios[3]["native_runner_ok"])
        return {
            "schema": "drift.demo/1",
            "native_runner_false_greens": false_greens,
            "drift_verifier_blocks_all_3": blocks_all_3,
            "verified_control_passes": control_ok,
            "scenarios": scenarios,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def render_table(report: dict[str, Any]) -> str:
    lines = [
        "DRIFT Live Showcase — Standard Test Runner vs. Contract Proof Gate",
        "=" * 78,
        f"{'Scenario':<52} | {'Runner':<12} | {'DRIFT Gate'}",
        "-" * 78,
    ]
    for s in report["scenarios"]:
        r_lbl = "PASS (0)" if s["native_runner_ok"] else "FAIL (1)"
        if s["drift_gate_ok"]:
            d_lbl = "VERIFIED (0)"
        else:
            rs = ", ".join(s["reasons"])
            d_lbl = f"BLOCKED ({rs})"
        lines.append(f"{s['title'][:52]:<52} | {r_lbl:<12} | {d_lbl}")
    lines.extend(
        [
            "-" * 78,
            f"Summary: {report['native_runner_false_greens']}/3 false greens caught · verified control {'PASS' if report['verified_control_passes'] else 'FAIL'}",
            "Live PR showcase: https://github.com/rad-ox/drift/pull/1",
        ]
    )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", default="", help="Optional directory to retain generated demo artifacts")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON result")
    args = parser.parse_args(argv)

    work = pathlib.Path(args.dir) if args.dir else None
    if work is not None:
        work.mkdir(parents=True, exist_ok=True)
    report = run_demo(work)
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(render_table(report))
    ok = report["drift_verifier_blocks_all_3"] and report["verified_control_passes"]
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

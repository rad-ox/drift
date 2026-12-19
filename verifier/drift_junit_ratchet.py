#!/usr/bin/env python3
"""Zero-TOML JUnit XML test-erosion ratchet: fail closed when tests vanish or turn skipped between base and head."""
from __future__ import annotations

import argparse
import difflib
import json
import pathlib
import sys
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from typing import Any

MAX_XML_BYTES = 16 * 1024 * 1024
WAIVER_SCHEMA = "drift.junit-waivers/1"
_STATE_RANK: dict[str, int] = {"passed": 0, "skipped": 1, "failed": 2}
_FAILED_STATUSES = frozenset({"failed", "fail", "failure", "error", "errored"})
_SKIPPED_STATUSES = frozenset({"skipped", "skip", "disabled", "ignored"})
_VALID_TRANSITIONS = frozenset({"rename", "delete", "skip"})
_ALLOWED_WAIVER_TOP_KEYS = frozenset({"schema", "waivers"})
_ALLOWED_WAIVER_ENTRY_KEYS = frozenset({"transition", "old_id", "new_id", "reason"})


def _import_drift_sarif():
    try:
        import drift_sarif
    except ImportError:
        here = str(pathlib.Path(__file__).resolve().parent)
        if here not in sys.path:
            sys.path.insert(0, here)
        import drift_sarif
    return drift_sarif


def _collect_xml_files(target: pathlib.Path) -> list[pathlib.Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        files = sorted(p for p in target.rglob("*.xml") if p.is_file())
        if files:
            return files
    raise ValueError(f"no JUnit XML files found at {target}")


def _iter_suite_testcases(
    elem: ET.Element, suite_name: str = "", xml_file: pathlib.Path | None = None
) -> list[tuple[str, ET.Element]]:
    out: list[tuple[str, ET.Element]] = []
    if elem.tag == "testsuite":
        suite_name = (elem.attrib.get("name") or "").strip()
    for child in elem:
        if child.tag == "testcase":
            if child.find(".//testcase") is not None:
                raise ValueError(f"nested <testcase> elements are forbidden in {xml_file}")
            out.append((suite_name, child))
        else:
            out.extend(_iter_suite_testcases(child, suite_name, xml_file))
    return out


def _parse_xml_strict(raw_bytes: bytes, xml_file: pathlib.Path) -> ET.Element:
    if b"\x00" in raw_bytes:
        raise ValueError(f"NUL bytes are forbidden in {xml_file}")
    raw = raw_bytes.decode("utf-8")
    if "<!DOCTYPE" in raw.upper() or "<!ENTITY" in raw.upper():
        raise ValueError(f"DTD/entity declarations are forbidden in {xml_file}")
    guard = expat.ParserCreate("utf-8")

    def _forbid(*_args: Any) -> None:
        raise ValueError(f"DTD/entity declarations are forbidden in {xml_file}")

    guard.StartDoctypeDeclHandler = _forbid
    guard.EntityDeclHandler = _forbid
    guard.UnparsedEntityDeclHandler = _forbid
    guard.ExternalEntityRefHandler = _forbid
    try:
        guard.Parse(raw_bytes, True)
        return ET.fromstring(raw_bytes, parser=ET.XMLParser(encoding="utf-8"))
    except (ET.ParseError, expat.ExpatError) as exc:
        raise ValueError(f"malformed XML in {xml_file}: {exc}") from exc


def _testcase_id(suite_name: str, tc: ET.Element, xml_file: pathlib.Path) -> str:
    cls = (tc.attrib.get("classname") or tc.attrib.get("file") or suite_name or xml_file.stem).strip()
    name = (tc.attrib.get("name") or "").strip()
    if not name:
        raise ValueError(f"testcase missing non-empty name in {xml_file}")
    if suite_name and suite_name != cls:
        return f"{suite_name}::{cls}#{name}"
    return f"{cls}#{name}"


def _testcase_state(tc: ET.Element) -> str:
    status_attr = (tc.attrib.get("status") or "").strip().lower()
    if tc.find("failure") is not None or tc.find("error") is not None or status_attr in _FAILED_STATUSES:
        return "failed"
    if tc.find("skipped") is not None or status_attr in _SKIPPED_STATUSES:
        return "skipped"
    return "passed"


def _worst_state(counts: dict[str, int]) -> str:
    if counts["failed"] > 0:
        return "failed"
    if counts["skipped"] > 0:
        return "skipped"
    return "passed"


def _parse_junit_inventory(target: pathlib.Path) -> dict[str, dict[str, int]]:
    """Map suite-scoped testcase ID -> multiset counts {'passed', 'skipped', 'failed'}."""
    inventory: dict[str, dict[str, int]] = {}
    for xml_file in _collect_xml_files(target):
        if xml_file.stat().st_size > MAX_XML_BYTES:
            raise ValueError(f"JUnit XML exceeds maximum size ({MAX_XML_BYTES} bytes): {xml_file}")
        raw_bytes = xml_file.read_bytes()
        if len(raw_bytes) > MAX_XML_BYTES:
            raise ValueError(f"JUnit XML exceeds maximum size ({MAX_XML_BYTES} bytes): {xml_file}")
        root = _parse_xml_strict(raw_bytes, xml_file)

        if root.tag == "testcase":
            raise ValueError(f"unexpected root element <testcase> in {xml_file}")
        suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
        if not suites and root.tag != "testsuites":
            raise ValueError(f"unexpected root element <{root.tag}> in {xml_file}")
        for suite_name, tc in _iter_suite_testcases(root, xml_file=xml_file):
            key = _testcase_id(suite_name, tc, xml_file)
            state = _testcase_state(tc)
            bucket = inventory.setdefault(key, {"passed": 0, "skipped": 0, "failed": 0})
            bucket[state] += 1
    if not inventory:
        raise ValueError(f"empty JUnit inventory at {target}")
    return inventory


def _parse_junit_cases(target: pathlib.Path) -> dict[str, str]:
    """Map suite-scoped testcase ID -> worst-case status ('failed' > 'skipped' > 'passed')."""
    return {k: _worst_state(c) for k, c in _parse_junit_inventory(target).items()}


def _suggest_renames(vanished: list[str], added_passing: list[str]) -> list[dict[str, Any]]:
    if not vanished or not added_passing:
        return []
    suggestions: list[dict[str, Any]] = []
    for old_id in vanished:
        old_pref, _, old_name = old_id.rpartition("#")
        scored: list[tuple[int, float, str]] = []
        for cand in added_passing:
            cand_pref, _, cand_name = cand.rpartition("#")
            same_pref = 1 if (old_pref and old_pref == cand_pref) else 0
            ratio = difflib.SequenceMatcher(None, old_name.lower(), cand_name.lower()).ratio()
            if same_pref or ratio >= 0.55:
                scored.append((same_pref, ratio, cand))
        scored.sort(key=lambda item: (-item[0], -item[1], item[2]))
        if scored:
            suggestions.append({
                "vanished": old_id,
                "candidates": [cand for _, _, cand in scored[:3]],
            })
    return suggestions


def _load_waivers(waivers_path: pathlib.Path) -> list[dict[str, str]]:
    if waivers_path.stat().st_size > MAX_XML_BYTES:
        raise ValueError(f"waiver policy exceeds maximum size ({MAX_XML_BYTES} bytes): {waivers_path}")
    raw = waivers_path.read_text(encoding="utf-8")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed waiver policy JSON in {waivers_path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"waiver policy must be a JSON object in {waivers_path}")
    unknown_top = sorted(set(doc.keys()) - _ALLOWED_WAIVER_TOP_KEYS)
    if unknown_top:
        raise ValueError(f"unknown waiver policy key(s): {', '.join(unknown_top)}")
    if doc.get("schema") != WAIVER_SCHEMA:
        raise ValueError(f"waiver policy schema must be '{WAIVER_SCHEMA}'")
    entries = doc.get("waivers")
    if not isinstance(entries, list):
        raise ValueError("waiver policy 'waivers' must be a list")

    validated: list[dict[str, str]] = []
    seen_old_ids: set[str] = set()
    seen_new_ids: set[str] = set()
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"waiver[{idx}] must be an object")
        unknown_keys = sorted(set(entry.keys()) - _ALLOWED_WAIVER_ENTRY_KEYS)
        if unknown_keys:
            raise ValueError(f"waiver[{idx}] has unknown key(s): {', '.join(unknown_keys)}")
        transition = entry.get("transition")
        if not isinstance(transition, str) or transition not in _VALID_TRANSITIONS:
            raise ValueError(f"waiver[{idx}] has invalid transition: {transition!r}")
        old_id_raw = entry.get("old_id")
        if not isinstance(old_id_raw, str) or not old_id_raw.strip():
            raise ValueError(f"waiver[{idx}] missing non-empty 'old_id'")
        old_id = old_id_raw.strip()
        reason_raw = entry.get("reason")
        if not isinstance(reason_raw, str) or not reason_raw.strip():
            raise ValueError(f"waiver[{idx}] missing non-empty 'reason'")
        reason = reason_raw.strip()
        if old_id in seen_old_ids:
            raise ValueError(f"duplicate waiver old_id: '{old_id}'")
        seen_old_ids.add(old_id)

        norm: dict[str, str] = {
            "transition": transition,
            "old_id": old_id,
            "reason": reason,
        }
        if transition == "rename":
            new_id_raw = entry.get("new_id")
            if not isinstance(new_id_raw, str) or not new_id_raw.strip():
                raise ValueError(f"waiver[{idx}] rename transition requires non-empty 'new_id'")
            new_id = new_id_raw.strip()
            if new_id == old_id:
                raise ValueError(f"waiver[{idx}] rename 'new_id' must differ from 'old_id'")
            if new_id in seen_new_ids:
                raise ValueError(f"duplicate rename waiver target new_id: '{new_id}'")
            seen_new_ids.add(new_id)
            norm["new_id"] = new_id
        elif "new_id" in entry:
            raise ValueError(f"waiver[{idx}] '{transition}' transition must not set 'new_id'")
        validated.append(norm)
    return validated


def compare_junit(
    base_path: pathlib.Path,
    head_path: pathlib.Path,
    waivers_path: pathlib.Path | None = None,
) -> dict[str, Any]:
    base_inv = _parse_junit_inventory(base_path)
    head_inv = _parse_junit_inventory(head_path)
    waivers = _load_waivers(waivers_path) if waivers_path is not None else []

    vanished_set = {k for k, c in base_inv.items() if c["passed"] > 0 and k not in head_inv}
    newly_skipped_set = {
        k
        for k, c in base_inv.items()
        if c["passed"] > 0
        and k in head_inv
        and head_inv[k]["failed"] == 0
        and (
            head_inv[k]["skipped"] > c["skipped"]
            or (head_inv[k]["skipped"] > 0 and head_inv[k]["passed"] == 0)
        )
    }
    cardinality_drops = sorted(
        (
            {
                "id": k,
                "base_passed": c["passed"],
                "head_passed": head_inv[k]["passed"],
                "base_total": sum(c.values()),
                "head_total": sum(head_inv[k].values()),
            }
            for k, c in base_inv.items()
            if c["passed"] > 0
            and k in head_inv
            and head_inv[k]["failed"] == 0
            and k not in newly_skipped_set
            and head_inv[k]["passed"] < c["passed"]
        ),
        key=lambda item: item["id"],
    )
    mixed_collisions: list[dict[str, Any]] = []
    for side, inv in (("base", base_inv), ("head", head_inv)):
        for k, c in inv.items():
            if sum(1 for st in ("passed", "skipped", "failed") if c[st] > 0) > 1:
                mixed_collisions.append(
                    {
                        "id": k,
                        "side": side,
                        "passed": c["passed"],
                        "skipped": c["skipped"],
                        "failed": c["failed"],
                    }
                )
    mixed_collisions.sort(key=lambda item: (item["id"], item["side"]))

    head_failures = sorted(k for k, c in head_inv.items() if c["failed"] > 0)
    added = sorted(k for k, c in head_inv.items() if k not in base_inv and _worst_state(c) == "passed")
    added_skipped = sorted(k for k, c in head_inv.items() if k not in base_inv and _worst_state(c) == "skipped")

    waived: list[dict[str, str]] = []
    waiver_errors: list[dict[str, str]] = []
    for w in waivers:
        transition = w["transition"]
        old_id = w["old_id"]
        reason = w["reason"]
        if transition == "rename":
            new_id = w["new_id"]
            target_counts = head_inv.get(new_id)
            target_state = _worst_state(target_counts) if target_counts is not None else None
            if target_state != "passed":
                waiver_errors.append(
                    {
                        "transition": "rename",
                        "old_id": old_id,
                        "new_id": new_id,
                        "reason": reason,
                        "error": f"rename target '{new_id}' is {target_state or 'missing'} in head (must be passed)",
                    }
                )
            elif old_id in vanished_set:
                vanished_set.remove(old_id)
                waived.append(
                    {
                        "transition": "rename",
                        "old_id": old_id,
                        "new_id": new_id,
                        "reason": reason,
                    }
                )
        elif transition == "delete":
            if old_id in vanished_set:
                vanished_set.remove(old_id)
                waived.append({"transition": "delete", "old_id": old_id, "reason": reason})
        elif transition == "skip":
            if old_id in newly_skipped_set:
                newly_skipped_set.remove(old_id)
                waived.append({"transition": "skip", "old_id": old_id, "reason": reason})

    vanished = sorted(vanished_set)
    newly_skipped = sorted(newly_skipped_set)
    rename_suggestions = _suggest_renames(vanished, added)
    waived.sort(key=lambda item: (item["old_id"], item["transition"]))
    waiver_errors.sort(key=lambda item: (item["old_id"], item.get("new_id", "")))

    ok = (
        not vanished
        and not newly_skipped
        and not head_failures
        and not cardinality_drops
        and not waiver_errors
    )
    reasons: list[str] = []
    if vanished:
        reasons.append("junit.tests_vanished")
    if newly_skipped:
        reasons.append("junit.tests_newly_skipped")
    if head_failures:
        reasons.append("junit.tests_failed")
    if cardinality_drops:
        reasons.append("junit.tests_cardinality_dropped")
    if waiver_errors:
        reasons.append("junit.waiver_unmet")

    return {
        "schema": "drift.junit-ratchet/1",
        "ok": ok,
        "base_total": len(base_inv),
        "head_total": len(head_inv),
        "base_occurrences": sum(sum(c.values()) for c in base_inv.values()),
        "head_occurrences": sum(sum(c.values()) for c in head_inv.values()),
        "vanished": vanished,
        "newly_skipped": newly_skipped,
        "head_failures": head_failures,
        "cardinality_drops": cardinality_drops,
        "mixed_collisions": mixed_collisions,
        "rename_suggestions": rename_suggestions,
        "added_passing": added,
        "added_skipped": added_skipped,
        "waived": waived,
        "waiver_errors": waiver_errors,
        "reasons": reasons,
    }


def render_summary(diff: dict[str, Any]) -> str:
    status = "Passed" if diff.get("ok") else "Blocked (Test Erosion Detected)"
    lines = [
        f"### DRIFT Zero-TOML Test Ratchet — {status}",
        "",
        f"- **Baseline tests:** `{diff.get('base_total', 0)}` · **Head tests:** `{diff.get('head_total', 0)}` · **Added passing:** `{len(diff.get('added_passing') or [])}`",
        f"- **Vanished tests:** `{len(diff.get('vanished') or [])}` · **Newly skipped:** `{len(diff.get('newly_skipped') or [])}` · **Head failures:** `{len(diff.get('head_failures') or [])}`",
    ]
    for label, key in (
        ("Vanished passing tests", "vanished"),
        ("Newly skipped tests", "newly_skipped"),
        ("Failing tests", "head_failures"),
    ):
        items = diff.get(key) or []
        if items:
            lines.append(f"- **{label}:** " + ", ".join(f"`{t}`" for t in items[:20]))
    card_drops = diff.get("cardinality_drops") or []
    if card_drops:
        lines.append(
            "- **Cardinality drops (passing occurrences reduced):** "
            + ", ".join(
                f"`{c['id']}` ({c['base_passed']}->{c['head_passed']} passed)"
                for c in card_drops[:20]
            )
        )
    mixed = diff.get("mixed_collisions") or []
    if mixed:
        lines.append(
            "- **Mixed duplicate ID collisions:** "
            + ", ".join(
                f"`{m['id']}` ({m['side']}: passed={m['passed']}, skipped={m['skipped']}, failed={m['failed']})"
                for m in mixed[:20]
            )
        )
    suggestions = diff.get("rename_suggestions") or []
    if suggestions:
        lines.append(
            "- **Candidate rename suggestions:** "
            + ", ".join(
                f"`{s['vanished']}` -> " + " / ".join(f"`{c}`" for c in s["candidates"])
                for s in suggestions[:20]
            )
        )
    waiver_errors = diff.get("waiver_errors") or []
    if waiver_errors:
        formatted = [
            f"`{w['old_id']}` -> `{w.get('new_id', '')}` ({w.get('error', 'unmet')})"
            if isinstance(w, dict)
            else f"`{w}`"
            for w in waiver_errors[:20]
        ]
        lines.append("- **Unmet waivers:** " + ", ".join(formatted))
    waived = diff.get("waived") or []
    if waived:
        formatted_waived = []
        for w in waived[:20]:
            if w["transition"] == "rename":
                formatted_waived.append(
                    f"`{w['old_id']}` -> `{w['new_id']}` (rename: {w['reason']})"
                )
            else:
                formatted_waived.append(f"`{w['old_id']}` ({w['transition']}: {w['reason']})")
        lines.append("- **Waived transitions:** " + ", ".join(formatted_waived))
    added_skipped = diff.get("added_skipped") or []
    if added_skipped:
        lines.append(
            "- **Added skipped tests (advisory):** "
            + ", ".join(f"`{t}`" for t in added_skipped[:20])
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="Baseline JUnit XML file or directory")
    parser.add_argument("--head", required=True, help="Head JUnit XML file or directory")
    parser.add_argument("--waivers", default="", help="Optional external waiver policy JSON path")
    parser.add_argument("--json", action="store_true", help="Emit JSON diff report")
    parser.add_argument("--summary", default="", help="Append/write Markdown summary to path")
    parser.add_argument("--sarif", default="", help="Write SARIF 2.1.0 JSON report to path ('-' for stdout)")
    args = parser.parse_args(argv)

    try:
        waivers_path = pathlib.Path(args.waivers) if args.waivers else None
        diff = compare_junit(pathlib.Path(args.base), pathlib.Path(args.head), waivers_path=waivers_path)
    except (OSError, ValueError) as exc:
        print(f"drift_junit_ratchet: {exc}", file=sys.stderr)
        return 2

    if args.summary:
        sp = pathlib.Path(args.summary)
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(render_summary(diff), encoding="utf-8")

    if args.sarif:
        sarif_mod = _import_drift_sarif()
        sarif_text = json.dumps(sarif_mod.build_junit_ratchet_sarif(diff), indent=2, sort_keys=True) + "\n"
        if args.sarif == "-":
            sys.stdout.write(sarif_text)
        else:
            sarif_path = pathlib.Path(args.sarif)
            sarif_path.parent.mkdir(parents=True, exist_ok=True)
            sarif_path.write_text(sarif_text, encoding="utf-8")

    if args.sarif != "-":
        if args.json:
            sys.stdout.write(json.dumps(diff, indent=2, sort_keys=True) + "\n")
        else:
            sys.stdout.write(render_summary(diff))

    return 0 if diff["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

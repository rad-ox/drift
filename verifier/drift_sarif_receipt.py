#!/usr/bin/env python3
"""Correctness receipt Markdown renderer extracted from drift_sarif.py (MIT, stdlib-only)."""
from __future__ import annotations

import json
from typing import Any, Callable


def format_witness_kv(mapping: Any) -> str:
    if not isinstance(mapping, dict) or not mapping:
        return "{}"
    return ", ".join(f"{k}={json.dumps(mapping[k], sort_keys=True)}" for k in sorted(mapping))


def extract_relaxation_witnesses(doc: dict[str, Any]) -> list[dict[str, str]]:
    entries: list[dict[str, Any]] = []
    if isinstance(doc.get("contracts"), list):
        entries.extend(c for c in doc["contracts"] if isinstance(c, dict))
    elif isinstance(doc.get("behavior_deltas"), list):
        entries.extend(c for c in doc["behavior_deltas"] if isinstance(c, dict))
    else:
        entries.append(doc)
    out: list[dict[str, str]] = []
    for entry in entries:
        raw_w = entry.get("relaxation_witnesses")
        if not isinstance(raw_w, list) or not raw_w:
            continue
        cm = entry.get("contract") if isinstance(entry.get("contract"), dict) else {}
        cid = str(cm.get("id") or entry.get("id") or entry.get("contract_id") or entry.get("file") or "contract")
        raw_owners = entry.get("notify_owners")
        owners = [str(o) for o in raw_owners if isinstance(o, str) and o.strip()] if isinstance(raw_owners, list) else []
        if not owners:
            own = str(entry.get("owner") or entry.get("approver") or "").strip()
            if own:
                owners = [own]
        for w in raw_w:
            if not isinstance(w, dict):
                continue
            case_id = str(w.get("case") or "case")
            kind = str(w.get("kind") or "")
            pred = str(w.get("predicate") or "")
            if kind in ("then.widened", "writes.widened"):
                when_s = format_witness_kv(w.get("when"))
                adm_s = json.dumps(w.get("admitted_after"), sort_keys=True)
                detail = f"when {when_s} now admits {adm_s}"
            elif kind in ("when.narrowed", "when.shifted"):
                uncov_s = format_witness_kv(w.get("uncovered_when"))
                detail = f"drops when {uncov_s}"
            else:
                detail = str(w.get("witness") or json.dumps(w, sort_keys=True))
            out.append({
                "contract": cid,
                "case": case_id,
                "predicate": pred,
                "kind": kind or "relaxed",
                "detail": detail,
                "owners": ", ".join(owners),
            })
    return out


def render_correctness_receipt(
    gate_report: dict[str, Any] | None = None,
    junit_report: dict[str, Any] | None = None,
    *,
    review_delta_report: dict[str, Any] | None = None,
    gate_error: str = "",
    parity_note: str = "",
    cross_verify_note: str = "",
    commit_sha: str = "",
    code_cell: Callable[[str], str],
    count_contract_proofs: Callable[[dict[str, Any]], tuple[int, int, int]],
    validate_junit_ratchet_report: Callable[[dict[str, Any]], bool],
    format_contract_row: Callable[[dict[str, Any]], str],
    render_junit_summary: Callable[[dict[str, Any]], str],
) -> str:
    if (
        gate_report is None
        and junit_report is None
        and review_delta_report is None
        and not gate_error
        and not parity_note
    ):
        raise ValueError("correctness receipt requires at least one report or error")

    contracts: list[dict[str, Any]] = []
    failed_contracts: list[dict[str, Any]] = []
    green_contracts: list[dict[str, Any]] = []
    ver_total = bnd_total = case_total = 0
    gate_ok = True
    if gate_report is not None:
        raw_c = gate_report.get("contracts")
        if not isinstance(raw_c, list):
            raise ValueError("gate JSON must contain a 'contracts' list")
        contracts = [c for c in raw_c if isinstance(c, dict)]
        failed_contracts = [c for c in contracts if not c.get("ok", False)]
        green_contracts = [c for c in contracts if c.get("ok", False)]
        for c in contracts:
            v, b, t = count_contract_proofs(c)
            ver_total += v
            bnd_total += b
            case_total += t
        gate_ok = len(failed_contracts) == 0 and bool(gate_report.get("ok", len(failed_contracts) == 0))

    junit_ok = True
    junit_vanished = junit_skipped = junit_failed = 0
    if junit_report is not None:
        junit_ok = validate_junit_ratchet_report(junit_report)
        junit_vanished = len(junit_report.get("vanished") or [])
        junit_skipped = len(junit_report.get("newly_skipped") or [])
        junit_failed = len(junit_report.get("head_failures") or [])

    witnesses = extract_relaxation_witnesses(review_delta_report) if review_delta_report is not None else []
    short_sha = commit_sha.strip()[:7] if commit_sha.strip() else ""
    sha_suffix = f" · {code_cell(short_sha)}" if short_sha else ""

    lines: list[str] = []
    if gate_error or parity_note:
        lines.append(f"**DRIFT ✗ Blocked** · verification error{sha_suffix}")
        if gate_error:
            lines.extend(["", f"> {code_cell(gate_error)}"])
        if parity_note:
            lines.extend(["", parity_note.strip()])
    elif not gate_ok or not junit_ok:
        parts: list[str] = []
        if gate_report is not None and not gate_ok:
            parts.append(f"{len(failed_contracts)}/{len(contracts)} contract(s) failing ({ver_total} verified, {bnd_total} bound)")
        if junit_report is not None and not junit_ok:
            parts.append(f"JUnit ratchet: {junit_vanished} vanished, {junit_skipped} newly skipped, {junit_failed} failed")
        lines.append(f"**DRIFT ✗ Blocked** · {' · '.join(parts)}{sha_suffix}")
    else:
        parts = []
        if gate_report is not None:
            parts.append(f"{len(contracts)} contract(s) green ({ver_total} verified, {bnd_total} bound)")
        if junit_report is not None:
            parts.append(f"0 tests vanished ({int(junit_report.get('head_total') or 0)} JUnit)")
        if witnesses:
            parts.append(f"{len(witnesses)} behaviour relaxation witness(es)")
        lines.append(f"**DRIFT ✓ Passed** · {' · '.join(parts)}{sha_suffix}")

    if witnesses:
        lines.extend(["", "**Behaviour Relaxations (`review --delta`):**"])
        for w in witnesses[:10]:
            rule = f"{w['case']}.{w['predicate']}" if w["predicate"] else w["case"]
            own_s = f" *(owner: {code_cell(w['owners'])})*" if w["owners"] else ""
            lines.append(
                f"- {code_cell(w['contract'])} · {code_cell(rule)} "
                f"({code_cell(w['kind'])}): {code_cell(w['detail'])}{own_s}"
            )

    if failed_contracts:
        lines.extend(
            [
                "",
                "| Contract | Verdict | Verified / Bound | Gone | Blocking Reasons |",
                "|---|---:|---:|---:|---|",
            ]
        )
        for c in failed_contracts:
            lines.append(format_contract_row(c))

    if junit_report is not None and not junit_ok:
        lines.extend(["", render_junit_summary(junit_report).strip()])

    summary_label = f"Receipt ({len(green_contracts)} green contract(s))" if green_contracts else "Receipt"
    lines.extend(["", "<details>", f"<summary>{summary_label}</summary>", "", "| Check | Status | Detail |", "|---|---|---|"])
    if gate_report is not None:
        g_st = "PASS" if gate_ok else "FAIL"
        lines.append(
            f"| Contracts | **{g_st}** | {len(green_contracts)}/{len(contracts)} green · {ver_total} verified · {bnd_total} bound · {case_total} total cases |"
        )
    if junit_report is not None:
        j_st = "PASS" if junit_ok else "FAIL"
        lines.append(
            f"| JUnit Ratchet | **{j_st}** | base={int(junit_report.get('base_total') or 0)} · head={int(junit_report.get('head_total') or 0)} · vanished={junit_vanished} · skipped={junit_skipped} |"
        )
    if review_delta_report is not None:
        w_st = "RELAXED" if witnesses else "PASS"
        lines.append(f"| Review Delta | **{w_st}** | {len(witnesses)} relaxation witness(es) |")
    if parity_note:
        lines.append(f"| Cross-Verify | **FAIL** | {code_cell(parity_note.strip())} |")
    if cross_verify_note and not parity_note:
        lines.append(f"| Cross-Verify | **NOT RUN** | {code_cell(cross_verify_note.strip())} |")

    if green_contracts:
        lines.extend(["", "| Contract | Verdict | Verified / Bound | Gone | Blocking Reasons |", "|---|---:|---:|---:|---|"])
        for c in green_contracts:
            lines.append(format_contract_row(c))

    lines.extend(["", "</details>"])

    if failed_contracts or not junit_ok:
        lines.extend(
            [
                "",
                "> Inspect error causes and fixes in [`docs/errors.md`](https://github.com/rad-ox/drift/blob/main/docs/errors.md) or run `drift explain <CODE>`.",
            ]
        )
    return "\n".join(lines) + "\n"

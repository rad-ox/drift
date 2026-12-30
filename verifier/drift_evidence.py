#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Evaluate open evidence/1 receipts without modifying native gate verdicts."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from drift_evidence_profiles import validate_extended_profile
from drift_verify_base import (
    _check_trust_verify_time,
    _valid_ext_trust_root_py,
    canonical_json,
    sha256_text,
    ssh_keygen_executable,
)

SCHEMA = "evidence/1"
MAX_INPUT_BYTES = 1024 * 1024
MAX_RECEIPTS = 256
GATE_PROFILE = "drift.gate@1"
REPLAY_PROFILE = "countergreen.replay@1"
CHALLENGE_PROFILE = "drift.challenge@1"
TOMBSTONE_PROFILE = "drift.tombstone@1"
ENVELOPE_KEYS = (
    "schema profile issuer subject context observed_at valid_until origins deps native result assumptions limitations"
)
GATE_KEYS = "gate proof behavior assurance requirement"
CHALLENGE_KEYS = (
    "behavior commit_id reveal_id beacon_id round committed_at_round generator_id generator_version "
    "generator_digest challenge_digest ledger_head attempts failed_attempts binding_verified status"
)
CHALLENGE_STATUSES = (
    "passed", "failed", "aborted", "beacon_unavailable", "round_future", "round_consumed",
    "replay_detected", "ledger_fork", "generator_drift", "authority_not_independent",
    "reveal_invalid", "commit_invalid",
)
TOMBSTONE_KEYS = (
    "authority_external checked_at constraints_checked environment inventory_epoch list_epoch list_head "
    "min_list_epoch must_cease_by_violations must_not_reappear_violations observed_window_end "
    "observed_window_start rollback_protected status target_snapshot"
)
TOMBSTONE_STATUSES = (
    "compliant", "advisory_no_external_authority", "must_cease_by_violated", "must_not_reappear_violated",
    "list_epoch_stale", "list_fork_or_tampered", "snapshot_mismatch", "inventory_stale",
    "inventory_missing", "receipt_reused",
)
DISCLOSURES = ("unverified_surface", "waivers", "warnings")
PROOF_STATES = ("missing", "red", "bound", "verified", "killed")
POSITIVE_REPLAY = ("candidate_assert_fails",)
CONCLUSIVE_SEMANTICS = ("gap_witness", "defect_witness")
REPLAY_STATUSES = (
    "baseline_stable", "variant_survives", "candidate_passes", "candidate_assert_fails", "inconclusive",
)
SEMANTIC_STATUSES = (
    *CONCLUSIVE_SEMANTICS, "behavioral_divergence", "unresolved_policy",
    "variant_already_caught", "candidate_non_discriminating", "invalid_oracle", "inconclusive",
)
COMPLETION_STATES = ("completed", "partial", "failed", "safely_aborted")
REPLAY_QUANTIFIERS = ("single", "tested_cases", "bounded")
RELATIONS = ("derived_from", "supports", "qualifies", "contradicts", "revokes", "supersedes")
REQUIRED_RELATIONS = ("derived_from", "supports")
QUANTIFIERS = ("single", "tested_cases", "bounded", "statistical", "universal")
SHA = r"sha256:[0-9a-f]{64}"
GIT = r"git:(?:sha1:[0-9a-f]{40}|sha256:[0-9a-f]{64})"
UTC = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
COMPACT_UTC = r"[0-9]{14}Z"
ZERO_HEX = "0" * 64


class DuplicateKeyError(ValueError):
    """A JSON object contains the same decoded key more than once."""


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise DuplicateKeyError(key)
        obj[key] = value
    return obj


def _invalid_constant(value: str):
    raise ValueError(f"{value} is not valid JSON")


def _parse_integer(value: str) -> int:
    # Values outside I-JSON's integer range need not become large Python objects.
    return int(value) if len(value) <= 17 else 1 << 53


def _decode(text: str, *, check_duplicates: bool = True):
    return json.loads(text, object_pairs_hook=_unique_pairs if check_duplicates else None,
                      parse_constant=_invalid_constant, parse_int=_parse_integer)


def _parse_record(text: str):
    duplicate = None
    try:
        receipt = _decode(text)
    except DuplicateKeyError as exc:
        # Ensure a complete JSON object precedes any duplicate-key diagnostic.
        receipt = _decode(text, check_duplicates=False)
        duplicate = exc
    if not isinstance(receipt, dict):
        raise ValueError("evidence receipt must be an object")
    nested = [(receipt, 0)]
    while nested:
        value, depth = nested.pop()
        if depth > 256:
            raise ValueError("evidence receipt exceeds JSON nesting limit")
        if isinstance(value, dict):
            nested.extend((child, depth + 1) for child in value.values())
        elif isinstance(value, list):
            nested.extend((child, depth + 1) for child in value)
    return duplicate or receipt


def receipt_id(receipt: object) -> str:
    canonical = canonical_json(receipt).encode("utf-8")
    return "sha256:" + hashlib.sha256(b"evidence/1\x00" + canonical).hexdigest()


def _matches(pattern: str, value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _nonempty(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def _strings(value: object) -> bool:
    return isinstance(value, list) and all(_nonempty(item) for item in value)


def _closed(value: object, required: str, optional=()) -> bool:
    keys = set(required.split())
    return isinstance(value, dict) and keys <= value.keys() <= keys.union(optional)


def _sorted_unique(keys) -> bool:
    keys = list(keys)
    return all(a < b for a, b in zip(keys, keys[1:], strict=False))


def _utf16(value: str) -> bytes:
    return value.encode("utf-16-be")


def _utc(value: object, *, compact: bool = False) -> str:
    if compact and _matches(COMPACT_UTC, value):
        value = f"{value[:4]}-{value[4:6]}-{value[6:8]}T{value[8:10]}:{value[10:12]}:{value[12:14]}Z"
    if not _matches(UTC, value):
        raise ValueError("expected UTC YYYY-MM-DDThh:mm:ssZ")
    datetime.fromisoformat(value)
    return value


def _compact(value: str) -> str:
    return value.replace("-", "").replace(":", "").replace("T", "")


def _valid_envelope(receipt: object) -> bool:
    if not _closed(receipt, ENVELOPE_KEYS) or receipt["schema"] != SCHEMA:
        return False
    if not _matches(r"[a-z0-9]+(?:[.-][a-z0-9]+)*@[1-9][0-9]*", receipt["profile"]):
        return False
    if not _nonempty(receipt["issuer"]) or not isinstance(receipt["result"], dict):
        return False
    subject, context = receipt["subject"], receipt["context"]
    if not _closed(subject, "id snapshot scope") or not _nonempty(subject["id"]):
        return False
    if not _matches(f"(?:{GIT}|{SHA})", subject["snapshot"]):
        return False
    scope = subject["scope"]
    if not _closed(scope, "domain environment quantifier") or not (
        _nonempty(scope["domain"]) and _nonempty(scope["environment"]) and scope["quantifier"] in QUANTIFIERS
    ):
        return False
    if not _closed(context, "policy execution") or not _matches(SHA, context["policy"]):
        return False
    if context["execution"] is not None and not _matches(rf"(?:dr2x:)?{SHA}", context["execution"]):
        return False
    if not all(_strings(receipt[key]) for key in ("origins", "assumptions", "limitations")):
        return False
    if not _sorted_unique(map(_utf16, receipt["origins"])):
        return False
    deps, native = receipt["deps"], receipt["native"]
    if not isinstance(deps, list) or not all(
        _closed(dep, "rel ref") and dep["rel"] in RELATIONS and _matches(SHA, dep["ref"])
        for dep in deps
    ):
        return False
    if not isinstance(native, list) or not all(
        _closed(item, "role media_type digest") and _nonempty(item["role"])
        and _nonempty(item["media_type"]) and _matches(SHA, item["digest"])
        for item in native
    ):
        return False
    return _sorted_unique((_utf16(d["rel"]), _utf16(d["ref"])) for d in deps) and _sorted_unique(
        (_utf16(item["role"]), _utf16(item["digest"])) for item in native
    )


def _safe_int(val: object) -> int | None:
    if type(val) is int and -9007199254740991 <= val <= 9007199254740991:
        return val
    if type(val) is float and math.isfinite(val) and val.is_integer() and -9007199254740991 <= val <= 9007199254740991:
        return int(val)
    return None


def _profile(receipt: dict) -> str:
    profile, result = receipt["profile"], receipt["result"]
    roles = {item["role"] for item in receipt["native"]}
    if profile == GATE_PROFILE:
        if not (
            _closed(result, GATE_KEYS, ("scope_restricted", *DISCLOSURES))
            and result["gate"] in ("green", "not_green") and result["proof"] in PROOF_STATES
            and _matches(rf"dr2b:{SHA}", result["behavior"])
            and _matches(rf"dr2a:{SHA}", result["assurance"])
            and _matches(rf"dr2[br]:{SHA}", result["requirement"])
            and isinstance(result.get("scope_restricted", False), bool)
            and all(_strings(result[key]) for key in DISCLOSURES if key in result)
            and "verdict" in roles
        ):
            return "schema_invalid"
        if result["gate"] != "green" or result["proof"] not in ("verified", "killed"):
            return "non_positive_status"
    elif profile == REPLAY_PROFILE:
        execution = receipt["context"]["execution"]
        if not (
            _closed(result, "base replay_status semantic_status completion_state")
            and _matches(GIT, result["base"])
            and receipt["subject"]["snapshot"].startswith(result["base"].rsplit(":", 1)[0] + ":")
            and receipt["subject"]["scope"]["quantifier"] in REPLAY_QUANTIFIERS
            and (execution is None or _matches(SHA, execution))
            and [item["role"] for item in receipt["native"]] == ["receipt", "record"]
            and all(item["media_type"] == "application/json" for item in receipt["native"])
            and result["replay_status"] in REPLAY_STATUSES
            and result["semantic_status"] in SEMANTIC_STATUSES
            and result["completion_state"] in COMPLETION_STATES
        ):
            return "schema_invalid"
        if not (
            execution is not None and result["completion_state"] == "completed"
            and result["replay_status"] in POSITIVE_REPLAY and result["semantic_status"] in CONCLUSIVE_SEMANTICS
        ):
            return "non_positive_status"
    elif profile == CHALLENGE_PROFILE:
        execution = receipt["context"]["execution"]
        iv = {k: _safe_int(result.get(k)) for k in ("round", "committed_at_round", "attempts", "failed_attempts")}
        if not (
            _closed(result, CHALLENGE_KEYS)
            and all(v is not None for v in iv.values())
            and isinstance(result["binding_verified"], bool)
            and _matches(rf"dr2b:{SHA}", result["behavior"])
            and all(_matches(SHA, result[k]) for k in ("commit_id", "reveal_id", "generator_digest", "challenge_digest", "ledger_head"))
            and all(_nonempty(result[k]) for k in ("beacon_id", "generator_id", "generator_version"))
            and iv["round"] >= 1 and 0 <= iv["committed_at_round"] < iv["round"]
            and 0 <= iv["failed_attempts"] <= iv["attempts"]
            and (execution is None or _matches(SHA, execution))
            and [item["role"] for item in receipt["native"]] == ["challenge", "commit", "ledger"]
            and all(item["media_type"] == "application/json" for item in receipt["native"])
            and result["status"] in CHALLENGE_STATUSES
        ):
            return "schema_invalid"
        if not (
            execution is not None and result["status"] == "passed" and result["binding_verified"] is True
            and iv["attempts"] == 1 and iv["failed_attempts"] == 0 and len(receipt["origins"]) >= 3
        ):
            return "non_positive_status"
    elif profile == TOMBSTONE_PROFILE:
        execution = receipt["context"]["execution"]
        iv = {k: _safe_int(result.get(k)) for k in ("constraints_checked", "inventory_epoch", "list_epoch", "min_list_epoch", "must_cease_by_violations", "must_not_reappear_violations")}
        try:
            ck_at = _utc(result.get("checked_at"))
            w_st = _utc(result.get("observed_window_start"))
            w_en = _utc(result.get("observed_window_end"))
        except ValueError:
            return "schema_invalid"
        if not (
            _closed(result, TOMBSTONE_KEYS)
            and all(v is not None for v in iv.values())
            and isinstance(result["authority_external"], bool)
            and isinstance(result["rollback_protected"], bool)
            and receipt["subject"]["scope"]["quantifier"] in REPLAY_QUANTIFIERS
            and _nonempty(result["environment"]) and result["environment"] == receipt["subject"]["scope"]["environment"]
            and _matches(f"(?:{GIT}|{SHA})", result["target_snapshot"])
            and _matches(SHA, result["list_head"])
            and w_st <= w_en <= ck_at
            and iv["constraints_checked"] >= 1 and iv["inventory_epoch"] >= 1
            and iv["list_epoch"] >= 1 and iv["min_list_epoch"] >= 1
            and iv["must_cease_by_violations"] >= 0 and iv["must_not_reappear_violations"] >= 0
            and (execution is None or _matches(SHA, execution))
            and [item["role"] for item in receipt["native"]] == ["inventory", "list", "verdict"]
            and all(item["media_type"] == "application/json" for item in receipt["native"])
            and result["status"] in TOMBSTONE_STATUSES
        ):
            return "schema_invalid"
        if not (
            execution is not None and result["status"] == "compliant"
            and result["authority_external"] is True and result["rollback_protected"] is True
            and iv["must_cease_by_violations"] == 0 and iv["must_not_reappear_violations"] == 0
            and iv["list_epoch"] >= iv["min_list_epoch"]
            and result["target_snapshot"] == receipt["subject"]["snapshot"]
            and len(receipt["origins"]) >= 2
        ):
            return "non_positive_status"
    else:
        return validate_extended_profile(receipt)
    return ""


def _signature_reason(path: Path, summary: dict, single: bool, trust_root: Path | None, verify_time: str) -> str:
    hex_id = summary["id"].split(":", 1)[1]
    bases = (path, path.parent / hex_id) if single else (path.parent / hex_id,)
    sig = next(
        (sidecar for base in bases for ext in (".sshsig", ".sig")
         if (sidecar := Path(f"{base}{ext}")).exists() or sidecar.is_symlink()),
        None,
    )
    if sig is None:
        return "unauthenticated"
    if not sig.is_file():
        return "signature_invalid"
    message = f"{SCHEMA}:{summary['id']}".encode("ascii")
    keygen = ssh_keygen_executable()
    common = ["-q", "-n", SCHEMA, "-s", str(sig)]
    try:
        result = subprocess.run([keygen, "-Y", "check-novalidate", *common], input=message, capture_output=True)
    except OSError:
        return "signature_invalid"
    if result.returncode:
        return "signature_invalid"
    if trust_root is None:
        return "unauthenticated"
    try:
        if not _valid_ext_trust_root_py(trust_root):
            return "signer_unauthorized"
        pinned, valid = _check_trust_verify_time(trust_root.read_text("utf-8"), _compact(verify_time))
        if not valid:
            return "signer_unauthorized"
        command = [keygen, "-Y", "verify", *common, "-f", str(trust_root), "-I", summary["issuer"]]
        if pinned:
            command += ["-O", f"verify-time={pinned}"]
        result = subprocess.run(command, input=message, capture_output=True)
    except (OSError, ValueError):
        return "signer_unauthorized"
    return "signer_unauthorized" if result.returncode else ""


_REJECTIONS = {
    "clock_invalid", "schema_invalid", "duplicate_key", "signature_invalid", "signer_unauthorized",
    "expired", "self_support", "dependency_cycle", "dep_unresolved", "revoked",
}


def _rejected(reasons) -> bool:
    return any(reason.removeprefix("evidence.") in _REJECTIONS for reason in reasons)


def _row(summary: dict, reasons) -> dict:
    reasons = sorted(set(reasons))
    advisory = any(reason != "evidence.origin_not_independent" for reason in reasons)
    return {
        **summary,
        "disposition": "rejected" if _rejected(reasons) else "advisory" if advisory else "admissible",
        "reasons": reasons,
    }


def evaluate_evidence_graph(nodes: list[dict]) -> dict[str, dict]:
    """Evaluate graph relations by ID, including isolated synthetic graph fixtures."""
    reasons = {node["id"]: set() for node in nodes}
    adjacency = {rid: set() for rid in reasons}
    for node in nodes:
        rid = node["id"]
        for dep in node.get("deps", ()):
            ref, rel = dep["ref"], dep["rel"]
            if rel not in REQUIRED_RELATIONS:
                continue
            if ref == rid:
                reasons[rid].add("evidence.self_support")
            elif ref not in adjacency:
                reasons[rid].add("evidence.dep_unresolved")
            else:
                adjacency[rid].add(ref)
    for rid, edges in adjacency.items():
        pending, seen = list(edges), set()
        while pending:
            ref = pending.pop()
            if ref == rid:
                reasons[rid].add("evidence.dependency_cycle")
                break
            if ref not in seen:
                seen.add(ref)
                pending.extend(adjacency[ref] - seen)
    current = [
        node for node in nodes
        if node.get("authenticated") and node.get("current", True)
        and not _rejected(reasons[node["id"]]) and not _rejected(node.get("reasons", ()))
    ]
    for node in current:
        for dep in node.get("deps", ()):
            rel, ref = dep["rel"], dep["ref"]
            if rel in ("revokes", "contradicts") and ref in adjacency:
                reasons[ref].add("evidence.revoked" if rel == "revokes" else "evidence.contested")
    return {rid: _row({"id": rid}, findings) for rid, findings in reasons.items()}


def _read_receipts(path: Path) -> list:
    if not path.is_file():
        raise OSError(f"{path}: evidence input is not a regular file")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError(f"{path}: evidence input exceeds {MAX_INPUT_BYTES} bytes")
    text = data.decode("utf-8")
    try:
        return [_parse_record(text)]
    except (ValueError, RecursionError):
        pass
    receipts = []
    for record in (line for line in text.split("\n") if line.strip(" \t\r")):
        try:
            receipts.append(_parse_record(record))
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"{path}: invalid evidence JSON: {exc}") from exc
        if len(receipts) > MAX_RECEIPTS:
            break
    if not receipts:
        raise ValueError(f"{path}: no evidence receipts")
    return receipts


def _evaluate(receipt: object, path: Path, single: bool, trust_root: Path | None, verify_time: str) -> tuple[dict, dict | None]:
    summary = {"authenticated": False, "id": "", "independent": False, "issuer": "", "profile": ""}
    if isinstance(receipt, DuplicateKeyError):
        return _row(summary, ["evidence.duplicate_key"]), None
    try:
        summary["id"] = receipt_id(receipt)
    except (ValueError, RecursionError):
        return _row(summary, ["evidence.schema_invalid"]), None
    if isinstance(receipt, dict):
        for key in ("issuer", "profile"):
            if isinstance(receipt.get(key), str):
                summary[key] = receipt[key]
    if not _valid_envelope(receipt):
        return _row(summary, ["evidence.schema_invalid"]), None
    status = _profile(receipt)
    if status == "schema_invalid":
        return _row(summary, ["evidence.schema_invalid"]), None
    try:
        observed = _utc(receipt["observed_at"])
        expiry = None if receipt["valid_until"] is None else _utc(receipt["valid_until"])
        if expiry and expiry <= observed:
            raise ValueError("expiry is not after observation")
    except ValueError:
        return _row(summary, ["evidence.clock_invalid"]), None
    if expiry and verify_time and verify_time >= expiry:
        return _row(summary, ["evidence.expired"]), None
    auth = _signature_reason(path, summary, single, trust_root, verify_time)
    summary["authenticated"] = not auth
    reasons = [f"evidence.{reason}" for reason in ((auth,) if _rejected((auth,)) else (status, auth)) if reason]
    node = {
        "id": summary["id"], "deps": receipt["deps"], "authenticated": summary["authenticated"],
        "current": not verify_time or observed <= verify_time, "reasons": reasons,
    }
    return _row(summary, reasons), node


def evaluate_evidence_inputs(paths: list[Path], trust_root: Path | None = None, verify_time: str = "") -> dict:
    """Classify a bounded set of receipts, in file and line order."""
    clock = _utc(verify_time, compact=True) if verify_time else ""
    inputs = []
    for path in paths:
        receipts = _read_receipts(path)
        if len(inputs) + len(receipts) > MAX_RECEIPTS:
            raise ValueError(f"evidence input exceeds {MAX_RECEIPTS} receipts")
        inputs.extend((receipt, path, len(receipts) == 1) for receipt in receipts)
    evaluated = [_evaluate(receipt, path, single, trust_root, clock) for receipt, path, single in inputs]
    origins = Counter(origin for (receipt, _, _), (_, node) in zip(inputs, evaluated, strict=True)
                      if node is not None for origin in receipt["origins"])
    graph = evaluate_evidence_graph([node for _, node in evaluated if node is not None])
    rows = []
    for (receipt, _, _), (summary, node) in zip(inputs, evaluated, strict=True):
        if node is not None:
            own_origins = receipt["origins"]
            summary["independent"] = bool(own_origins) and all(origins[origin] == 1 for origin in own_origins)
            reasons = set(summary["reasons"]) | set(graph[node["id"]]["reasons"])
            if not summary["independent"]:
                reasons.add("evidence.origin_not_independent")
            summary = _row(summary, reasons)
        rows.append(summary)
    counts = Counter(row["disposition"] for row in rows)
    return {
        "admissible": counts["admissible"], "advisory": counts["advisory"], "rejected": counts["rejected"],
        "mode": "advisory", "schema": SCHEMA, "total": len(rows), "receipts": rows,
    }


def evidence_summary(doc: dict) -> str:
    return (
        f"evidence/1 (advisory): {doc['total']} receipt(s) "
        f"({doc['admissible']} admissible, {doc['advisory']} advisory, {doc['rejected']} rejected)"
    )


def _digest_hex(digest: str) -> str:
    value = digest.rsplit(":", 1)[-1]
    return value if _matches(r"[0-9a-f]{64}", value) else ZERO_HEX


def _snapshot(tree: str) -> str:
    for alg, width in (("sha1", 40), ("sha256", 64)):
        if _matches(rf"[0-9a-f]{{{width}}}", tree):
            return f"git:{alg}:{tree}"
    return tree if _matches(GIT, tree) else ""


def _lowest_proof(verdict: dict) -> str:
    states = (result.get("state") for result in verdict.get("results", ()))
    ranks = (PROOF_STATES.index(state) if state in PROOF_STATES else 0 for state in states)
    return PROOF_STATES[min(ranks, default=0)]


def _gate_receipt(verdict: dict, cfg_hex: str, snapshot: str, observed: str, contract: dict) -> dict:
    cid = verdict["id"]
    behavior_hex = _digest_hex(verdict["digest"])
    behavior = f"dr2b:sha256:{behavior_hex}"
    assurance = "dr2a:sha256:" + _digest_hex(verdict.get("assurance_digest", ""))
    summary = {
        "approval": verdict["approval"], "contract": cid, "digest": behavior,
        "ok": bool(verdict["ok"]), "reasons": sorted(verdict["reasons"]),
    }
    digest = sha256_text(canonical_json(summary))
    result = {
        "assurance": assurance, "behavior": behavior, "gate": "green" if summary["ok"] else "not_green",
        "proof": _lowest_proof(verdict), "requirement": behavior,
    }
    if verdict.get("scope_restricted"):
        result["scope_restricted"] = True
    result.update({key: verdict[key] for key in DISCLOSURES if verdict.get(key)})
    unverified = set(result.get("unverified_surface", ()))
    unverified.update(case for case, meta in contract.get("cases", {}).items() if "status" in meta)
    unverified.update(row["case"] for row in verdict.get("results", ())
                      if row.get("case") and row["state"] not in ("verified", "killed"))
    if unverified:
        result["unverified_surface"] = sorted(unverified, key=_utf16)
    if not result.get("waivers") and contract.get("reuse_env"):
        waivers = json.loads(contract["reuse_env"]).get("waived", [])
        if waivers:
            result["waivers"] = sorted(waivers, key=_utf16)
    return {
        "schema": SCHEMA, "profile": GATE_PROFILE, "issuer": "drift.gate",
        "subject": {
            "id": cid, "snapshot": snapshot or f"sha256:{behavior_hex}",
            "scope": {"domain": cid, "environment": "local", "quantifier": "tested_cases"},
        },
        "context": {"execution": digest, "policy": f"sha256:{cfg_hex}"},
        "observed_at": observed, "valid_until": None, "origins": [], "deps": [],
        "native": [{"digest": digest, "media_type": "application/json", "role": "verdict"}],
        "result": result,
        "assumptions": ["unsigned local gate export\u003b not admissible as authenticated positive support"],
        "limitations": [
            "unsigned local gate export is not admissible as authenticated positive support and does not replace Enterprise --attest"
        ],
    }


def export_gate_evidence(
    path: Path, verdicts: list[dict], config_path: Path, subject_tree: str = "",
    verify_time: str = "", contracts: list[dict] | tuple[dict, ...] = (),
    contract_files: list[Path] | tuple[Path, ...] = (),
) -> None:
    """Write deterministic unsigned gate evidence in contract-ID order."""
    if path.exists():
        destination = path.resolve()
        if any(destination == source.resolve() for source in (config_path, *contract_files)):
            raise ValueError("--evidence-out must not overwrite an input contract or configuration")
    observed = _utc(verify_time, compact=True) if verify_time else "1970-01-01T00:00:00Z"
    snapshot = _snapshot(subject_tree) if subject_tree else ""
    cfg_hex = hashlib.sha256(config_path.read_bytes()).hexdigest() if config_path.is_file() else ZERO_HEX
    by_id = {contract["id"]: contract for contract in contracts}
    text = "".join(
        canonical_json(_gate_receipt(verdict, cfg_hex, snapshot, observed, by_id.get(verdict["id"], {}))) + "\n"
        for verdict in sorted(verdicts, key=lambda verdict: verdict["id"])
    )
    path.write_bytes(text.encode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", type=Path)
    parser.add_argument("--evidence-in", action="append", type=Path)
    parser.add_argument("--trust-root", type=Path)
    parser.add_argument("--verify-time", default="")
    parser.add_argument("--json", action="store_true", help="Print the advisory evidence object")
    args = parser.parse_args(argv)
    paths = args.files + (args.evidence_in or [])
    if not paths:
        parser.error("at least one evidence file is required")
    try:
        doc = evaluate_evidence_inputs(paths, args.trust_root, args.verify_time)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(canonical_json(doc) if args.json else evidence_summary(doc))
    return 0


if __name__ == "__main__":
    sys.exit(main())

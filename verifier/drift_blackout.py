#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline crash-recovery durability adapter emitting drift.recovery@1 (09 BLACKOUT, D536)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from drift_evidence import (
    DuplicateKeyError,
    SCHEMA as EVIDENCE_SCHEMA,
    _unique_pairs,
    _utc as normalize_clock,
    receipt_id as evidence_id,
)
from drift_evidence_profiles import RECOVERY_FAULT_MODELS, RECOVERY_PROFILE
from drift_verify_base import (
    _check_trust_verify_time,
    _valid_ext_trust_root_py,
    canonical_json,
    ssh_keygen_executable,
)

TRACE_SCHEMA = "drift.blackout-trace/1"
ORACLE_SCHEMA = "drift.blackout-oracle/1"
VERDICT_SCHEMA = "drift.blackout-verdict/1"
TRACE_NS = "drift-blackout-trace/1"
ORACLE_NS = "drift-blackout-oracle/1"
MAX_BYTES = 1024 * 1024
SHA_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
SNAP_RE = re.compile(r"^(?:git:sha1:[0-9a-f]{40}|git:sha256:[0-9a-f]{64}|sha256:[0-9a-f]{64})\Z")
ZERO_SHA = "sha256:" + "0" * 64
TRACE_KEYS = frozenset((
    "schema", "subject_id", "snapshot", "environment", "backend_id", "backend_authorized",
    "sacrificial_fixture", "fault_model", "covered_fault_models", "window_start",
    "window_end", "writes_attempted", "acked_write_ids", "unacked_write_ids",
    "recovery_completed", "issuer",
))
ORACLE_KEYS = frozenset((
    "schema", "subject_id", "snapshot", "environment", "backend_id", "window_start",
    "window_end", "persisted_write_ids", "integrity_ok", "corrupted_write_ids", "issuer",
))


def _sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def domain_id(schema: str, doc: dict) -> str:
    return _sha256_bytes(schema.encode("utf-8") + b"\x00" + canonical_json(doc).encode("utf-8"))


def _parse_json_obj(raw: str) -> dict:
    def _bad(val: str):
        raise ValueError(f"invalid JSON constant {val}")

    doc = json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_bad)
    if not isinstance(doc, dict):
        raise ValueError("JSON root must be an object")
    return doc


def _read_bounded(path: Path) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"input is missing or not a regular file: {path}")
    raw = path.read_bytes()
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError(f"input size out of bounds: {path}")
    return raw


def _nonempty(val: object) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _is_int(val: object) -> bool:
    return type(val) is int


def _str_list(val: object) -> list[str]:
    if not isinstance(val, list) or not all(_nonempty(item) for item in val):
        raise ValueError("expected list of non-empty strings")
    if len(set(val)) != len(val):
        raise ValueError("duplicate identifier in write or fault list")
    return val


def _parse_dt(ts: str) -> datetime:
    return datetime.strptime(normalize_clock(ts), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _compact_utc(ts: str) -> str:
    return normalize_clock(ts).replace("-", "").replace(":", "").replace("T", "")


def _parse_trust_root_keys(trust_root: Path) -> dict[str, set[str]]:
    by_principal: dict[str, set[str]] = {}
    for line in trust_root.read_text("utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 3:
            continue
        principals = parts[0].split(",")
        idx = 1
        while idx < len(parts) and parts[idx].startswith(("namespaces=", "valid-after=", "valid-before=", "cert-authority")):
            idx += 1
        if idx + 1 >= len(parts):
            continue
        key_tok = f"{parts[idx]} {parts[idx + 1]}"
        for p in principals:
            by_principal.setdefault(p, set()).add(key_tok)
    return by_principal


def _verify_ssh_sig(message: bytes, sig_text: str, namespace: str, principal: str, trust_root: Path, verify_time: str) -> bool:
    if not _nonempty(sig_text) or not _nonempty(principal) or not _valid_ext_trust_root_py(trust_root):
        return False
    pinned, ok_t = _check_trust_verify_time(trust_root.read_text("utf-8"), _compact_utc(verify_time))
    if not ok_t:
        return False
    keygen = ssh_keygen_executable()
    with tempfile.TemporaryDirectory(prefix="drift-blk-sig-") as td:
        sig_p = Path(td) / "item.sshsig"
        sig_p.write_text(sig_text, encoding="utf-8")
        cmd = [keygen, "-Y", "verify", "-q", "-n", namespace, "-s", str(sig_p), "-f", str(trust_root), "-I", principal]
        if pinned:
            cmd += ["-O", f"verify-time={pinned}"]
        try:
            res = subprocess.run(cmd, input=message, capture_output=True)
        except OSError:
            return False
        return res.returncode == 0


def sign_payload(schema: str, doc: dict, namespace: str, key_path: Path) -> str:
    pid = domain_id(schema, doc)
    msg = f"{schema}:{pid}".encode("ascii")
    keygen = ssh_keygen_executable()
    with tempfile.TemporaryDirectory(prefix="drift-blk-sign-") as td:
        msg_p = Path(td) / "msg"
        msg_p.write_bytes(msg)
        subprocess.run([keygen, "-Y", "sign", "-q", "-n", namespace, "-f", str(key_path), str(msg_p)], check=True)
        return Path(f"{msg_p}.sig").read_text("utf-8")


def _sign_evidence_file(rid: str, key_path: Path, out_sig: Path) -> None:
    msg = f"{EVIDENCE_SCHEMA}:{rid}".encode("ascii")
    keygen = ssh_keygen_executable()
    with tempfile.TemporaryDirectory(prefix="drift-blk-esig-") as td:
        msg_p = Path(td) / "msg"
        msg_p.write_bytes(msg)
        subprocess.run([keygen, "-Y", "sign", "-q", "-n", EVIDENCE_SCHEMA, "-f", str(key_path), str(msg_p)], check=True)
        out_sig.write_text(Path(f"{msg_p}.sig").read_text("utf-8"), encoding="utf-8")


def _verify_signed_doc(path: Path, schema: str, req_keys: frozenset[str], namespace: str, trust_root: Path, verify_time: str) -> tuple[dict, str, bool]:
    raw = _read_bounded(path)
    doc = _parse_json_obj(raw.decode("utf-8"))
    if set(doc.keys()) != req_keys or doc.get("schema") != schema:
        raise ValueError(f"{path}: invalid closed {schema} schema")
    issuer = doc.get("issuer")
    if not _nonempty(issuer):
        raise ValueError(f"{path}: missing issuer")
    sig_path = Path(f"{path}.sshsig")
    if not sig_path.is_file() or sig_path.is_symlink():
        return doc, _sha256_bytes(raw), False
    sig_text = sig_path.read_text("utf-8")
    pid = domain_id(schema, doc)
    msg = f"{schema}:{pid}".encode("ascii")
    ok = _verify_ssh_sig(msg, sig_text, namespace, issuer, trust_root, verify_time)
    return doc, _sha256_bytes(raw), ok


def _validate_trace(doc: dict, checked_at: str) -> tuple[str, str]:
    acked = _str_list(doc["acked_write_ids"])
    unacked = _str_list(doc["unacked_write_ids"])
    covered = _str_list(doc["covered_fault_models"])
    if not (
        _nonempty(doc["subject_id"])
        and isinstance(doc["snapshot"], str) and SNAP_RE.match(doc["snapshot"])
        and _nonempty(doc["environment"])
        and _nonempty(doc["backend_id"])
        and isinstance(doc["backend_authorized"], bool)
        and isinstance(doc["sacrificial_fixture"], bool)
        and doc["fault_model"] in RECOVERY_FAULT_MODELS
        and all(fm in RECOVERY_FAULT_MODELS for fm in covered)
        and _is_int(doc["writes_attempted"]) and doc["writes_attempted"] >= 0
        and isinstance(doc["recovery_completed"], bool)
    ):
        raise ValueError("invalid drift.blackout-trace/1 field types or bounds")
    if set(acked) & set(unacked):
        raise ValueError("acked_write_ids and unacked_write_ids must be disjoint")
    if len(acked) + len(unacked) > doc["writes_attempted"]:
        raise ValueError("acked + unacked writes exceed writes_attempted")
    w_st = normalize_clock(doc["window_start"])
    w_en = normalize_clock(doc["window_end"])
    if not (w_st <= w_en <= checked_at):
        raise ValueError("trace window_start <= window_end <= checked_at violated")
    return w_st, w_en


def _validate_oracle(doc: dict, checked_at: str) -> tuple[str, str]:
    _str_list(doc["persisted_write_ids"])
    _str_list(doc["corrupted_write_ids"])
    if not (
        _nonempty(doc["subject_id"])
        and isinstance(doc["snapshot"], str) and SNAP_RE.match(doc["snapshot"])
        and _nonempty(doc["environment"])
        and _nonempty(doc["backend_id"])
        and isinstance(doc["integrity_ok"], bool)
    ):
        raise ValueError("invalid drift.blackout-oracle/1 field types or bounds")
    w_st = normalize_clock(doc["window_start"])
    w_en = normalize_clock(doc["window_end"])
    if not (w_st <= w_en <= checked_at):
        raise ValueError("oracle window_start <= window_end <= checked_at violated")
    return w_st, w_en


def verify_blackout_authorities(trace_issuer: str, oracle_issuer: str, trust_root: Path, *, separate_oracle: bool = True) -> bool:
    """Return True iff crash harness and recovery oracle are cryptographically independent."""
    if not separate_oracle or not _nonempty(trace_issuer) or not _nonempty(oracle_issuer):
        return False
    if trace_issuer == oracle_issuer:
        return False
    keys = _parse_trust_root_keys(trust_root)
    t_keys = keys.get(trace_issuer, set())
    o_keys = keys.get(oracle_issuer, set())
    if not t_keys or not o_keys:
        return False
    return t_keys.isdisjoint(o_keys)


def evaluate_blackout(
    *,
    trace_path: Path | None,
    oracle_path: Path | None,
    trust_root: Path,
    target_snapshot: str,
    environment: str,
    subject_id: str,
    expected_fault_model: str,
    authorized_backends: tuple[str, ...],
    policy_digest: str,
    checked_at: str,
    issuer: str,
    separate_oracle: bool = True,
    valid_ttl_s: int = 86400,
) -> tuple[dict, dict]:
    """Verify signed external crash trace and independent recovery oracle into drift.recovery@1."""
    if not SNAP_RE.match(target_snapshot):
        raise ValueError("target_snapshot must be git:sha1:, git:sha256:, or sha256:")
    if not SHA_RE.match(policy_digest):
        raise ValueError("policy_digest must be sha256:<64 hex>")
    if expected_fault_model not in RECOVERY_FAULT_MODELS:
        raise ValueError(f"unsupported expected_fault_model: {expected_fault_model}")
    if not (_nonempty(environment) and _nonempty(subject_id) and _nonempty(issuer)):
        raise ValueError("environment, subject_id, and issuer are required")
    if not _valid_ext_trust_root_py(trust_root):
        raise ValueError(f"invalid trust root: {trust_root}")
    ck_at = normalize_clock(checked_at)
    valid_until = (_parse_dt(ck_at) + timedelta(seconds=valid_ttl_s)).strftime("%Y-%m-%dT%H:%M:%SZ")

    tr_doc: dict | None = None
    tr_digest = ZERO_SHA
    tr_sig_ok = False
    w_start = ck_at
    w_end = ck_at
    if trace_path is not None and (trace_path.exists() or trace_path.is_symlink()):
        tr_doc, tr_digest, tr_sig_ok = _verify_signed_doc(
            trace_path, TRACE_SCHEMA, TRACE_KEYS, TRACE_NS, trust_root, ck_at,
        )
        w_start, w_end = _validate_trace(tr_doc, ck_at)

    or_doc: dict | None = None
    or_digest = ZERO_SHA
    or_sig_ok = False
    if oracle_path is not None and (oracle_path.exists() or oracle_path.is_symlink()):
        or_doc, or_digest, or_sig_ok = _verify_signed_doc(
            oracle_path, ORACLE_SCHEMA, ORACLE_KEYS, ORACLE_NS, trust_root, ck_at,
        )
        ow_st, ow_en = _validate_oracle(or_doc, ck_at)
        if tr_doc is None:
            w_start, w_end = ow_st, ow_en

    details: list[str] = []
    backend_id = "missing"
    backend_auth = False
    sacrificial = False
    fault_model = expected_fault_model
    domain_cov = False
    rec_comp = False
    or_ind = False
    or_cons = False
    writes_att = 0
    acked_n = 0
    persisted_acked_n = 0
    false_ack_n = 0
    unacked_drop_n = 0

    if tr_doc is not None:
        backend_id = tr_doc["backend_id"]
        sacrificial = bool(tr_doc["sacrificial_fixture"])
        backend_auth = bool(tr_doc["backend_authorized"]) and (
            bool(authorized_backends) and backend_id in authorized_backends
        )
        fault_model = tr_doc["fault_model"]
        rec_comp = bool(tr_doc["recovery_completed"])
        writes_att = tr_doc["writes_attempted"]
        acked_n = len(tr_doc["acked_write_ids"])

    if tr_doc is None:
        status = "trace_missing"
        details.append("crash trace artifact is missing")
    elif or_doc is None:
        status = "oracle_missing"
        details.append("recovery oracle artifact is missing")
    elif not tr_sig_ok or not or_sig_ok:
        status = "signature_invalid"
        if not tr_sig_ok:
            details.append("crash trace signature missing or invalid")
        if not or_sig_ok:
            details.append("recovery oracle signature missing or invalid")
    elif not sacrificial:
        status = "non_sacrificial_target"
        details.append("crash verification requires sacrificial_fixture=true")
    elif not backend_auth:
        status = "backend_unauthorized"
        details.append(f"backend {backend_id} is not an authorized isolated crash backend")
    else:
        or_ind = verify_blackout_authorities(
            tr_doc["issuer"], or_doc["issuer"], trust_root, separate_oracle=separate_oracle,
        )
        if not or_ind:
            status = "oracle_not_independent"
            details.append("crash harness and recovery oracle share principal, key, or authority")
        else:
            aligned = (
                tr_doc["subject_id"] == subject_id and or_doc["subject_id"] == subject_id
                and tr_doc["snapshot"] == target_snapshot and or_doc["snapshot"] == target_snapshot
                and tr_doc["environment"] == environment and or_doc["environment"] == environment
                and tr_doc["backend_id"] == or_doc["backend_id"]
                and tr_doc["window_start"] == or_doc["window_start"]
                and tr_doc["window_end"] == or_doc["window_end"]
                and tr_doc["fault_model"] == expected_fault_model
                and expected_fault_model in tr_doc["covered_fault_models"]
            )
            domain_cov = aligned
            acked_set = set(tr_doc["acked_write_ids"])
            unacked_set = set(tr_doc["unacked_write_ids"])
            persisted_set = set(or_doc["persisted_write_ids"])
            known_set = acked_set | unacked_set
            persisted_acked = acked_set & persisted_set
            persisted_acked_n = len(persisted_acked)
            false_ack_n = len(acked_set - persisted_set)
            unacked_drop_n = len(unacked_set - persisted_set)
            phantom = persisted_set - known_set
            or_cons = bool(or_doc["integrity_ok"]) and not or_doc["corrupted_write_ids"] and not phantom
            if not domain_cov:
                status = "uncovered_domain"
                details.append("fault model, snapshot, backend, environment, or window falls outside declared coverage")
            elif not rec_comp:
                status = "recovery_interrupted"
                details.append("crash recovery did not complete cleanly")
            elif false_ack_n > 0:
                status = "false_ack"
                details.append(f"{false_ack_n} acknowledged write(s) missing after recovery")
            elif not or_cons:
                status = "oracle_diverged"
                details.append("independent recovery oracle reported corruption or unexpected persisted writes")
            else:
                status = "recovered"

    if or_ind and tr_doc is not None and or_doc is not None:
        origins = sorted({
            f"crash-harness:{tr_doc['issuer']}",
            f"recovery-oracle:{or_doc['issuer']}",
        })
    else:
        origins = [f"blackout-local:{issuer}"]

    verdict_doc = {
        "schema": VERDICT_SCHEMA,
        "status": status,
        "subject_id": subject_id,
        "target_snapshot": target_snapshot,
        "environment": environment,
        "backend_id": backend_id,
        "backend_authorized": backend_auth,
        "sacrificial_fixture": sacrificial,
        "fault_model": fault_model,
        "domain_covered": domain_cov,
        "recovery_completed": rec_comp,
        "oracle_independent": or_ind,
        "oracle_consistent": or_cons,
        "writes_attempted": writes_att,
        "acked_count": acked_n,
        "persisted_acked_count": persisted_acked_n,
        "false_ack_count": false_ack_n,
        "unacked_dropped_count": unacked_drop_n,
        "window_start": w_start,
        "window_end": w_end,
        "checked_at": ck_at,
        "details": details,
    }
    verdict_digest = _sha256_bytes(canonical_json(verdict_doc).encode("utf-8"))
    exec_digest = domain_id(VERDICT_SCHEMA, {
        "trace_digest": tr_digest,
        "oracle_digest": or_digest,
        "verdict_digest": verdict_digest,
    })
    envelope = {
        "schema": EVIDENCE_SCHEMA,
        "profile": RECOVERY_PROFILE,
        "issuer": issuer,
        "subject": {
            "id": subject_id,
            "snapshot": target_snapshot,
            "scope": {
                "domain": "crash-recovery",
                "environment": environment,
                "quantifier": "bounded",
            },
        },
        "context": {
            "policy": policy_digest,
            "execution": exec_digest,
        },
        "observed_at": ck_at,
        "valid_until": valid_until,
        "origins": origins,
        "deps": [],
        "native": [
            {"role": "crash_trace", "media_type": "application/json", "digest": tr_digest},
            {"role": "oracle", "media_type": "application/json", "digest": or_digest},
            {"role": "verdict", "media_type": "application/json", "digest": verdict_digest},
        ],
        "result": {
            "acked_count": acked_n,
            "backend_authorized": backend_auth,
            "backend_id": backend_id,
            "checked_at": ck_at,
            "domain_covered": domain_cov,
            "false_ack_count": false_ack_n,
            "fault_model": fault_model,
            "oracle_consistent": or_cons,
            "oracle_independent": or_ind,
            "persisted_acked_count": persisted_acked_n,
            "recovery_completed": rec_comp,
            "sacrificial_fixture": sacrificial,
            "status": status,
            "target_snapshot": target_snapshot,
            "unacked_dropped_count": unacked_drop_n,
            "window_end": w_end,
            "window_start": w_start,
            "writes_attempted": writes_att,
        },
        "assumptions": [
            "Crash injection executed externally only on a sacrificial fixture and isolated authorized backend.",
            "Post-recovery state was verified by a cryptographically independent recovery oracle.",
        ],
        "limitations": [
            f"Bounded to fault_model={fault_model}, backend={backend_id}, environment={environment}, window [{w_start}, {w_end}], no universal durability claim.",
            "External MIT adapter only, DRIFT never runs crash injectors or owns runtime storage synchronization.",
        ],
    }
    return envelope, verdict_doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="drift_blackout.py", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    pe = sub.add_parser("evaluate", help="Verify external crash trace and independent oracle into drift.recovery@1.")
    pe.add_argument("--trace", type=Path, default=None)
    pe.add_argument("--oracle", type=Path, default=None)
    pe.add_argument("--trust-root", type=Path, required=True)
    pe.add_argument("--target-snapshot", required=True)
    pe.add_argument("--environment", required=True)
    pe.add_argument("--subject-id", required=True)
    pe.add_argument("--fault-model", required=True, choices=RECOVERY_FAULT_MODELS)
    pe.add_argument("--authorized-backend", action="append", default=[])
    pe.add_argument("--policy", required=True)
    pe.add_argument("--checked-at", required=True)
    pe.add_argument("--issuer", required=True)
    pe.add_argument("--same-authority", action="store_true")
    pe.add_argument("--out", type=Path, default=None)
    pe.add_argument("--sign-key", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        envelope, _ = evaluate_blackout(
            trace_path=args.trace,
            oracle_path=args.oracle,
            trust_root=args.trust_root,
            target_snapshot=args.target_snapshot,
            environment=args.environment,
            subject_id=args.subject_id,
            expected_fault_model=args.fault_model,
            authorized_backends=tuple(args.authorized_backend),
            policy_digest=args.policy,
            checked_at=args.checked_at,
            issuer=args.issuer,
            separate_oracle=not args.same_authority,
        )
    except (DuplicateKeyError, OSError, ValueError) as exc:
        print(f"drift_blackout.py: {exc}", file=sys.stderr)
        return 2
    out_text = json.dumps(envelope, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.write_text(out_text, encoding="utf-8")
        if args.sign_key is not None:
            _sign_evidence_file(evidence_id(envelope), args.sign_key, Path(f"{args.out}.sshsig"))
    else:
        print(out_text, end="")
    return 0 if envelope["result"]["status"] == "recovered" else 1


if __name__ == "__main__":
    raise SystemExit(main())

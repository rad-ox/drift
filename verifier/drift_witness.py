#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline correlated process-attempt and independent sink-acceptance witness adapter emitting drift.effect@1 (D534)."""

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
from drift_evidence_profiles import EFFECT_PROFILE
from drift_verify_base import (
    _check_trust_verify_time,
    _valid_ext_trust_root_py,
    canonical_json,
    ssh_keygen_executable,
)

ATTEMPT_SCHEMA = "drift.witness-attempt/1"
SINK_SCHEMA = "drift.witness-sink/1"
VERDICT_SCHEMA = "drift.witness-verdict/1"
ATTEMPT_NS = "drift-witness-attempt/1"
SINK_NS = "drift-witness-sink/1"
MAX_BYTES = 1024 * 1024
MAX_LEDGER_LINES = 2048
SHA_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
SNAP_RE = re.compile(r"^(?:git:sha1:[0-9a-f]{40}|git:sha256:[0-9a-f]{64}|sha256:[0-9a-f]{64})\Z")
ZERO_SHA = "sha256:" + "0" * 64
SINK_DECISIONS = ("accepted", "denied")
ATTEMPT_KEYS = frozenset((
    "schema", "test_id", "subject_id", "snapshot", "epoch", "attempt_id",
    "effect_commitment", "sink_id", "observed_at", "observability_complete",
    "dropped_events", "observer_kind", "issuer",
))
SINK_KEYS = frozenset((
    "schema", "subject_id", "snapshot", "epoch", "attempt_id", "effect_commitment",
    "sink_id", "decision", "sequence", "prev_sequence", "accepted_at",
    "duplicate_detected", "issuer",
))
OBSERVER_KINDS = ("process_probe", "ebpf_probe", "boundary_proxy")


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
    with tempfile.TemporaryDirectory(prefix="drift-wit-sig-") as td:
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
    with tempfile.TemporaryDirectory(prefix="drift-wit-sign-") as td:
        msg_p = Path(td) / "msg"
        msg_p.write_bytes(msg)
        subprocess.run([keygen, "-Y", "sign", "-q", "-n", namespace, "-f", str(key_path), str(msg_p)], check=True)
        return Path(f"{msg_p}.sig").read_text("utf-8")


def _sign_evidence_file(rid: str, key_path: Path, out_sig: Path) -> None:
    msg = f"{EVIDENCE_SCHEMA}:{rid}".encode("ascii")
    keygen = ssh_keygen_executable()
    with tempfile.TemporaryDirectory(prefix="drift-wit-esig-") as td:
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


def _validate_attempt_fields(doc: dict) -> str:
    if not (
        _nonempty(doc["test_id"])
        and _nonempty(doc["subject_id"])
        and isinstance(doc["snapshot"], str) and SNAP_RE.match(doc["snapshot"])
        and _is_int(doc["epoch"]) and doc["epoch"] >= 1
        and _nonempty(doc["attempt_id"])
        and isinstance(doc["effect_commitment"], str) and SHA_RE.match(doc["effect_commitment"])
        and _nonempty(doc["sink_id"])
        and isinstance(doc["observability_complete"], bool)
        and _is_int(doc["dropped_events"]) and doc["dropped_events"] >= 0
        and doc["observer_kind"] in OBSERVER_KINDS
    ):
        raise ValueError("invalid drift.witness-attempt/1 field types or bounds")
    return normalize_clock(doc["observed_at"])


def _validate_sink_fields(doc: dict) -> str:
    if not (
        _nonempty(doc["subject_id"])
        and isinstance(doc["snapshot"], str) and SNAP_RE.match(doc["snapshot"])
        and _is_int(doc["epoch"]) and doc["epoch"] >= 1
        and _nonempty(doc["attempt_id"])
        and isinstance(doc["effect_commitment"], str) and SHA_RE.match(doc["effect_commitment"])
        and _nonempty(doc["sink_id"])
        and doc["decision"] in SINK_DECISIONS
        and _is_int(doc["sequence"]) and doc["sequence"] >= 1
        and _is_int(doc["prev_sequence"]) and doc["prev_sequence"] >= 0
        and isinstance(doc["duplicate_detected"], bool)
    ):
        raise ValueError("invalid drift.witness-sink/1 field types or bounds")
    return normalize_clock(doc["accepted_at"])


def verify_witness_authorities(attempt_issuer: str, sink_issuer: str, trust_root: Path, *, separate_control: bool = True) -> bool:
    """Return True iff process observer and sink authority are cryptographically independent."""
    if not separate_control or not _nonempty(attempt_issuer) or not _nonempty(sink_issuer):
        return False
    if attempt_issuer == sink_issuer:
        return False
    keys = _parse_trust_root_keys(trust_root)
    a_keys = keys.get(attempt_issuer, set())
    s_keys = keys.get(sink_issuer, set())
    if not a_keys or not s_keys:
        return False
    return a_keys.isdisjoint(s_keys)


def _load_previous_ledger(ledger_path: Path | None) -> tuple[set[tuple[str, int, str]], dict[tuple[str, int], tuple[int, str]]]:
    seen_attempts: set[tuple[str, int, str]] = set()
    max_seq: dict[tuple[str, int], tuple[int, str]] = {}
    if ledger_path is None:
        return seen_attempts, max_seq
    raw = _read_bounded(ledger_path).decode("utf-8")
    records: list[tuple[int, dict]] = []
    try:
        single = _parse_json_obj(raw)
        records.append((1, single))
    except DuplicateKeyError:
        raise
    except ValueError:
        lines = [ln for ln in raw.splitlines() if ln.strip()]
        if len(lines) > MAX_LEDGER_LINES:
            raise ValueError("previous ledger exceeds line limit") from None
        for idx, line in enumerate(lines, 1):
            records.append((idx, _parse_json_obj(line)))
    for idx, rec in records:
        if rec.get("schema") == EVIDENCE_SCHEMA and rec.get("profile") == EFFECT_PROFILE:
            res = rec.get("result")
            if not isinstance(res, dict):
                raise ValueError(f"ledger line {idx}: missing result object")
            if res.get("status") in ("attempt_missing", "sink_missing", "signature_invalid", "origin_not_independent"):
                continue
            sink_id = res.get("sink_id")
            epoch = res.get("epoch")
            att_id = res.get("attempt_id")
            seq = res.get("sink_sequence")
            sink_at = res.get("sink_at")
        else:
            if set(rec.keys()) != {"sink_id", "epoch", "attempt_id", "sink_sequence", "sink_at"}:
                raise ValueError(f"ledger line {idx}: invalid prior witness record")
            sink_id = rec["sink_id"]
            epoch = rec["epoch"]
            att_id = rec["attempt_id"]
            seq = rec["sink_sequence"]
            sink_at = rec["sink_at"]
        if not (_nonempty(sink_id) and _is_int(epoch) and epoch >= 1 and _nonempty(att_id) and _is_int(seq) and seq >= 1):
            raise ValueError(f"ledger line {idx}: invalid field types")
        s_at = normalize_clock(sink_at)
        seen_attempts.add((sink_id, epoch, att_id))
        key = (sink_id, epoch)
        prev = max_seq.get(key)
        if prev is None or seq > prev[0] or (seq == prev[0] and s_at > prev[1]):
            max_seq[key] = (seq, s_at)
    return seen_attempts, max_seq


def evaluate_witness(
    *,
    attempt_path: Path | None,
    sink_path: Path | None,
    trust_root: Path,
    target_snapshot: str,
    environment: str,
    subject_id: str,
    test_id: str,
    expected_epoch: int,
    expected_sink_id: str,
    policy_digest: str,
    checked_at: str,
    issuer: str,
    separate_control: bool = True,
    previous_ledger_path: Path | None = None,
    expected_commitment: str = "",
    valid_ttl_s: int = 86400,
) -> tuple[dict, dict]:
    """Correlate signed process attempt and independent sink acceptance into a drift.effect@1 receipt."""
    if not SNAP_RE.match(target_snapshot):
        raise ValueError("target_snapshot must be git:sha1:, git:sha256:, or sha256:")
    if not SHA_RE.match(policy_digest):
        raise ValueError("policy_digest must be sha256:<64 hex>")
    if expected_commitment and not SHA_RE.match(expected_commitment):
        raise ValueError("expected_commitment must be sha256:<64 hex>")
    if not (_nonempty(environment) and _nonempty(subject_id) and _nonempty(test_id) and _nonempty(expected_sink_id) and _nonempty(issuer)):
        raise ValueError("environment, subject_id, test_id, expected_sink_id, and issuer are required")
    if not _is_int(expected_epoch) or expected_epoch < 1:
        raise ValueError("expected_epoch must be >= 1")
    if not _valid_ext_trust_root_py(trust_root):
        raise ValueError(f"invalid trust root: {trust_root}")
    ck_at = normalize_clock(checked_at)
    ck_dt = _parse_dt(ck_at)
    valid_until = (ck_dt + timedelta(seconds=valid_ttl_s)).strftime("%Y-%m-%dT%H:%M:%SZ")
    seen_attempts, max_seq = _load_previous_ledger(previous_ledger_path)

    att_doc: dict | None = None
    att_digest = ZERO_SHA
    att_sig_ok = False
    att_obs = ck_at
    if attempt_path is not None and (attempt_path.exists() or attempt_path.is_symlink()):
        att_doc, att_digest, att_sig_ok = _verify_signed_doc(
            attempt_path, ATTEMPT_SCHEMA, ATTEMPT_KEYS, ATTEMPT_NS, trust_root, ck_at,
        )
        att_obs = _validate_attempt_fields(att_doc)
        if att_obs > ck_at:
            raise ValueError("attempt observed_at must not exceed checked_at")

    sink_doc: dict | None = None
    sink_digest = ZERO_SHA
    sink_sig_ok = False
    sink_at = ck_at
    if sink_path is not None and (sink_path.exists() or sink_path.is_symlink()):
        sink_doc, sink_digest, sink_sig_ok = _verify_signed_doc(
            sink_path, SINK_SCHEMA, SINK_KEYS, SINK_NS, trust_root, ck_at,
        )
        sink_at = _validate_sink_fields(sink_doc)
        if sink_at > ck_at:
            raise ValueError("sink accepted_at must not exceed checked_at")

    details: list[str] = []
    authority_ind = False
    obs_complete = False
    sink_accepted = False
    eff_commit = ZERO_SHA
    eff_attempt_id = "missing"
    eff_epoch = expected_epoch
    eff_sink_seq = 1
    eff_sink_id = expected_sink_id

    if att_doc is not None:
        obs_complete = bool(att_doc["observability_complete"]) and att_doc["dropped_events"] == 0
        eff_commit = att_doc["effect_commitment"]
        eff_attempt_id = att_doc["attempt_id"]
        eff_epoch = att_doc["epoch"]
        eff_sink_id = att_doc["sink_id"]
    if sink_doc is not None:
        sink_accepted = sink_doc["decision"] == "accepted"
        eff_sink_seq = sink_doc["sequence"]
        if att_doc is None:
            eff_commit = sink_doc["effect_commitment"]
            eff_attempt_id = sink_doc["attempt_id"]
            eff_epoch = sink_doc["epoch"]
            eff_sink_id = sink_doc["sink_id"]

    if att_doc is None:
        status = "attempt_missing"
        details.append("attempt observation artifact is missing")
    elif sink_doc is None:
        status = "sink_missing"
        details.append("sink acceptance attestation artifact is missing")
    elif not att_sig_ok or not sink_sig_ok:
        status = "signature_invalid"
        if not att_sig_ok:
            details.append("attempt signature missing or invalid")
        if not sink_sig_ok:
            details.append("sink signature missing or invalid")
    else:
        authority_ind = verify_witness_authorities(
            att_doc["issuer"], sink_doc["issuer"], trust_root, separate_control=separate_control,
        )
        if not authority_ind:
            status = "origin_not_independent"
            details.append("process observer and sink authority share principal, key, or control plane")
        elif not obs_complete:
            status = "observability_lost"
            details.append(f"observability_complete={att_doc['observability_complete']} dropped_events={att_doc['dropped_events']}")
        elif (
            att_doc["test_id"] != test_id
            or att_doc["subject_id"] != subject_id or sink_doc["subject_id"] != subject_id
            or att_doc["snapshot"] != target_snapshot or sink_doc["snapshot"] != target_snapshot
            or att_doc["epoch"] != expected_epoch or sink_doc["epoch"] != expected_epoch
            or att_doc["attempt_id"] != sink_doc["attempt_id"]
            or att_doc["effect_commitment"] != sink_doc["effect_commitment"]
            or (expected_commitment and att_doc["effect_commitment"] != expected_commitment)
            or att_doc["sink_id"] != expected_sink_id or sink_doc["sink_id"] != expected_sink_id
        ):
            status = "correlation_mismatch"
            details.append("attempt, sink, and expected subject/snapshot/epoch/attempt/commitment/sink do not match")
        elif sink_doc["duplicate_detected"] or (sink_doc["sink_id"], sink_doc["epoch"], sink_doc["attempt_id"]) in seen_attempts:
            status = "duplicate_attempt"
            details.append(f"duplicate attempt_id={sink_doc['attempt_id']} for sink={sink_doc['sink_id']} epoch={sink_doc['epoch']}")
        else:
            prev_pair = max_seq.get((sink_doc["sink_id"], sink_doc["epoch"]))
            seq_oos = sink_doc["sequence"] <= sink_doc["prev_sequence"]
            ledger_oos = prev_pair is not None and (sink_doc["sequence"] <= prev_pair[0] or sink_at < prev_pair[1])
            time_oos = sink_at < att_obs
            if seq_oos or ledger_oos or time_oos:
                status = "out_of_order"
                details.append("sink sequence or timestamp violates monotonic causal order")
            elif not sink_accepted:
                status = "sink_denied"
                details.append(f"sink {sink_doc['sink_id']} denied attempt {sink_doc['attempt_id']}")
            else:
                status = "verified"

    clamped_obs = att_obs
    clamped_sink = sink_at
    if status == "verified":
        origins = sorted({
            f"process-observer:{att_doc['issuer']}",
            f"sink-authority:{sink_doc['issuer']}",
        })
    elif authority_ind and att_doc is not None and sink_doc is not None:
        origins = sorted({
            f"process-observer:{att_doc['issuer']}",
            f"sink-authority:{sink_doc['issuer']}",
        })
    else:
        origins = [f"witness-local:{issuer}"]

    verdict_doc = {
        "schema": VERDICT_SCHEMA,
        "status": status,
        "test_id": test_id,
        "subject_id": subject_id,
        "target_snapshot": target_snapshot,
        "epoch": eff_epoch,
        "attempt_id": eff_attempt_id,
        "effect_commitment": eff_commit,
        "sink_id": eff_sink_id,
        "sink_sequence": eff_sink_seq,
        "authority_independent": authority_ind,
        "observability_complete": obs_complete,
        "sink_accepted": sink_accepted,
        "observed_at": clamped_obs,
        "sink_at": clamped_sink,
        "checked_at": ck_at,
        "details": details,
    }
    verdict_digest = _sha256_bytes(canonical_json(verdict_doc).encode("utf-8"))
    exec_digest = domain_id(VERDICT_SCHEMA, {
        "attempt_digest": att_digest,
        "sink_digest": sink_digest,
        "verdict_digest": verdict_digest,
    })
    envelope = {
        "schema": EVIDENCE_SCHEMA,
        "profile": EFFECT_PROFILE,
        "issuer": issuer,
        "subject": {
            "id": subject_id,
            "snapshot": target_snapshot,
            "scope": {
                "domain": "effect-witness",
                "environment": environment,
                "quantifier": "single",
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
            {"role": "attempt", "media_type": "application/json", "digest": att_digest},
            {"role": "sink", "media_type": "application/json", "digest": sink_digest},
            {"role": "verdict", "media_type": "application/json", "digest": verdict_digest},
        ],
        "result": {
            "attempt_id": eff_attempt_id,
            "authority_independent": authority_ind,
            "checked_at": ck_at,
            "effect_commitment": eff_commit,
            "epoch": eff_epoch,
            "observability_complete": obs_complete,
            "observed_at": clamped_obs,
            "sink_accepted": sink_accepted,
            "sink_at": clamped_sink,
            "sink_id": eff_sink_id,
            "sink_sequence": eff_sink_seq,
            "status": status,
            "target_snapshot": target_snapshot,
            "test_id": test_id,
        },
        "assumptions": [
            "Process/eBPF observer and sink authority are operated under distinct administrative controls and verified against pinned trust-root keys.",
            "Effect commitments hash minimized synthetic payloads and carry no raw credentials or PII.",
        ],
        "limitations": [
            f"Correlated witness covers attempt {eff_attempt_id} on sink {eff_sink_id} in {environment} only, not universal side-effect absence.",
            "External MIT adapter only, DRIFT core embeds no eBPF tracer or runtime sink SDK.",
        ],
    }
    return envelope, verdict_doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="drift_witness.py", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    pe = sub.add_parser("evaluate", help="Correlate signed attempt and sink attestations into a drift.effect@1 receipt.")
    pe.add_argument("--attempt", type=Path, default=None)
    pe.add_argument("--sink", type=Path, default=None)
    pe.add_argument("--trust-root", type=Path, required=True)
    pe.add_argument("--target-snapshot", required=True)
    pe.add_argument("--environment", required=True)
    pe.add_argument("--subject-id", required=True)
    pe.add_argument("--test-id", required=True)
    pe.add_argument("--epoch", type=int, default=1)
    pe.add_argument("--sink-id", required=True)
    pe.add_argument("--policy", required=True)
    pe.add_argument("--checked-at", required=True)
    pe.add_argument("--issuer", required=True)
    pe.add_argument("--same-control", action="store_true")
    pe.add_argument("--previous-ledger", type=Path, default=None)
    pe.add_argument("--expected-commitment", default="")
    pe.add_argument("--out", type=Path, default=None)
    pe.add_argument("--sign-key", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        envelope, _ = evaluate_witness(
            attempt_path=args.attempt,
            sink_path=args.sink,
            trust_root=args.trust_root,
            target_snapshot=args.target_snapshot,
            environment=args.environment,
            subject_id=args.subject_id,
            test_id=args.test_id,
            expected_epoch=args.epoch,
            expected_sink_id=args.sink_id,
            policy_digest=args.policy,
            checked_at=args.checked_at,
            issuer=args.issuer,
            separate_control=not args.same_control,
            previous_ledger_path=args.previous_ledger,
            expected_commitment=args.expected_commitment,
        )
    except (DuplicateKeyError, OSError, ValueError) as exc:
        print(f"drift_witness.py: {exc}", file=sys.stderr)
        return 2
    out_text = json.dumps(envelope, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.write_text(out_text, encoding="utf-8")
        if args.sign_key is not None:
            _sign_evidence_file(evidence_id(envelope), args.sign_key, Path(f"{args.out}.sshsig"))
    else:
        print(out_text, end="")
    return 0 if envelope["result"]["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline verifiable commit-reveal challenge adapter emitting drift.challenge@1 (D528)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from drift_evidence import (
    CHALLENGE_PROFILE,
    DuplicateKeyError,
    SCHEMA as EVIDENCE_SCHEMA,
    _unique_pairs,
    _utc as normalize_clock,
    receipt_id as evidence_id,
)
from drift_verify_base import (
    _check_trust_verify_time,
    _valid_ext_trust_root_py,
    canonical_json,
    ssh_keygen_executable,
)

COMMIT_SCHEMA = "drift.challenge-commit/1"
REVEAL_SCHEMA = "drift.challenge-reveal/1"
LEDGER_SCHEMA = "drift.challenge-ledger/1"
VECTOR_SCHEMA = "drift.challenge-vector/1"
COMMIT_NS = "drift-challenge-commit/1"
REVEAL_NS = "drift-challenge-reveal/1"
LEDGER_NS = "drift-challenge-ledger/1"
MAX_BYTES = 1024 * 1024
MAX_LEDGER_LINES = 1024
SHA_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
DR2B_RE = re.compile(r"^dr2b:sha256:[0-9a-f]{64}\Z")
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
SNAP_RE = re.compile(r"^(?:git:sha1:[0-9a-f]{40}|git:sha256:[0-9a-f]{64}|sha256:[0-9a-f]{64})\Z")
ZERO_SHA = "sha256:" + "0" * 64
COMMIT_KEYS = frozenset((
    "schema", "behavior", "snapshot", "policy", "domain", "generator",
    "beacon_id", "committed_at_round", "target_round", "committed_at", "issuer",
))
REVEAL_KEYS = frozenset(("schema", "beacon_id", "round", "published_at", "randomness", "issuer"))
LEDGER_KEYS = frozenset((
    "schema", "seq", "prev_hash", "event", "commit_id", "beacon_id",
    "round", "attempt_no", "challenge_digest", "outcome", "recorded_at", "issuer",
))
LEDGER_EVENTS = ("commit", "attempt", "abort", "consume")
LEDGER_OUTCOMES = ("committed", "passed", "failed", "aborted", "consumed")


def _sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def domain_id(schema: str, doc: dict) -> str:
    return _sha256_bytes(schema.encode("utf-8") + b"\x00" + canonical_json(doc).encode("utf-8"))


def _parse_json_obj(raw: str) -> dict:
    def _bad_const(val: str):
        raise ValueError(f"invalid JSON constant {val}")

    doc = json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_bad_const)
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


def _compact_clock(value: str) -> str:
    if not value:
        return ""
    return normalize_clock(value).translate(str.maketrans("", "", "-:T"))


def _verify_sshsig_bytes(
    sig_text: str,
    namespace: str,
    message: bytes,
    issuer: str,
    trust_root: Path,
    verify_time: str = "",
) -> bool:
    if not sig_text.strip() or not _valid_ext_trust_root_py(trust_root):
        return False
    pinned, ok = _check_trust_verify_time(trust_root.read_text("utf-8"), _compact_clock(verify_time))
    if not ok:
        return False
    keygen = ssh_keygen_executable()
    with tempfile.TemporaryDirectory(prefix="drift-chg-sig-") as td:
        sig_file = Path(td) / "sig.sshsig"
        sig_file.write_text(sig_text, encoding="utf-8")
        common = ["-q", "-n", namespace, "-s", str(sig_file)]
        chk = subprocess.run([keygen, "-Y", "check-novalidate", *common], input=message, capture_output=True)
        if chk.returncode:
            return False
        cmd = [keygen, "-Y", "verify", *common, "-f", str(trust_root), "-I", issuer]
        if pinned:
            cmd += ["-O", f"verify-time={pinned}"]
        ver = subprocess.run(cmd, input=message, capture_output=True)
        return ver.returncode == 0


def sign_sshsig(key_path: Path, namespace: str, message: bytes) -> str:
    keygen = ssh_keygen_executable()
    with tempfile.TemporaryDirectory(prefix="drift-chg-sign-") as td:
        msg_path = Path(td) / "payload.msg"
        msg_path.write_bytes(message)
        res = subprocess.run(
            [keygen, "-q", "-Y", "sign", "-f", str(key_path), "-n", namespace, str(msg_path)],
            capture_output=True, text=True,
        )
        if res.returncode:
            raise ValueError(f"ssh-keygen sign failed: {res.stderr.strip()}")
        return Path(f"{msg_path}.sig").read_text("utf-8")


def _trust_root_key_map(trust_root: Path) -> dict[str, set[str]]:
    keys_by_principal: dict[str, set[str]] = {}
    for line in trust_root.read_text("utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) < 3:
            continue
        principals = [p for p in parts[0].split(",") if p]
        idx = 1
        while idx < len(parts) and not parts[idx].startswith(("ssh-", "ecdsa-", "sk-")):
            idx += 1
        if idx + 1 >= len(parts):
            continue
        key_fp = f"{parts[idx]} {parts[idx + 1]}"
        for principal in principals:
            keys_by_principal.setdefault(principal, set()).add(key_fp)
    return keys_by_principal


def _authorities_independent(principals: list[str], trust_root: Path) -> bool:
    if len(set(principals)) != len(principals):
        return False
    key_map = _trust_root_key_map(trust_root)
    seen_keys: set[str] = set()
    for principal in principals:
        keys = key_map.get(principal, set())
        if not keys or (keys & seen_keys):
            return False
        seen_keys |= keys
    return True


def validate_commit_doc(doc: dict) -> bool:
    if set(doc.keys()) != COMMIT_KEYS or doc["schema"] != COMMIT_SCHEMA:
        return False
    gen = doc["generator"]
    if not (
        isinstance(gen, dict) and set(gen.keys()) == {"id", "version", "digest"}
        and _nonempty(gen["id"]) and _nonempty(gen["version"])
        and isinstance(gen["digest"], str) and bool(SHA_RE.match(gen["digest"]))
    ):
        return False
    try:
        normalize_clock(doc["committed_at"])
    except (TypeError, ValueError):
        return False
    return (
        isinstance(doc["behavior"], str) and bool(DR2B_RE.match(doc["behavior"]))
        and isinstance(doc["snapshot"], str) and bool(SNAP_RE.match(doc["snapshot"]))
        and isinstance(doc["policy"], str) and bool(SHA_RE.match(doc["policy"]))
        and _nonempty(doc["domain"]) and _nonempty(doc["beacon_id"]) and _nonempty(doc["issuer"])
        and _is_int(doc["committed_at_round"]) and _is_int(doc["target_round"])
        and doc["committed_at_round"] >= 0 and doc["target_round"] >= 1
    )


def validate_reveal_doc(doc: dict) -> bool:
    if set(doc.keys()) != REVEAL_KEYS or doc["schema"] != REVEAL_SCHEMA:
        return False
    try:
        normalize_clock(doc["published_at"])
    except (TypeError, ValueError):
        return False
    return (
        _nonempty(doc["beacon_id"]) and _nonempty(doc["issuer"])
        and _is_int(doc["round"]) and doc["round"] >= 1
        and isinstance(doc["randomness"], str) and bool(HEX64_RE.match(doc["randomness"]))
    )


def validate_ledger_entry(doc: dict) -> bool:
    if set(doc.keys()) != LEDGER_KEYS or doc["schema"] != LEDGER_SCHEMA:
        return False
    try:
        normalize_clock(doc["recorded_at"])
    except (TypeError, ValueError):
        return False
    chg = doc["challenge_digest"]
    chg_ok = chg is None if doc["event"] == "commit" else (isinstance(chg, str) and bool(SHA_RE.match(chg)))
    return (
        _is_int(doc["seq"]) and doc["seq"] >= 0
        and isinstance(doc["prev_hash"], str) and bool(SHA_RE.match(doc["prev_hash"]))
        and doc["event"] in LEDGER_EVENTS and doc["outcome"] in LEDGER_OUTCOMES
        and isinstance(doc["commit_id"], str) and bool(SHA_RE.match(doc["commit_id"]))
        and _nonempty(doc["beacon_id"]) and _nonempty(doc["issuer"])
        and _is_int(doc["round"]) and doc["round"] >= 1
        and _is_int(doc["attempt_no"]) and doc["attempt_no"] >= 0
        and chg_ok
    )


def derive_challenge(commit_doc: dict, reveal_doc: dict, *, count: int = 4) -> tuple[dict, str]:
    if count < 1 or count > 64:
        raise ValueError("challenge item count must be in 1..64")
    cid = domain_id(COMMIT_SCHEMA, commit_doc)
    rid = domain_id(REVEAL_SCHEMA, reveal_doc)
    seed_in = b"\x00".join((
        b"drift.challenge/1",
        cid.encode("utf-8"),
        rid.encode("utf-8"),
        reveal_doc["randomness"].encode("ascii"),
        commit_doc["generator"]["digest"].encode("utf-8"),
    ))
    seed = _sha256_bytes(seed_in)
    items = [
        {
            "index": idx,
            "vector": hashlib.sha256(f"{seed}:{idx}".encode("ascii")).hexdigest(),
        }
        for idx in range(count)
    ]
    payload = {
        "schema": VECTOR_SCHEMA,
        "commit_id": cid,
        "reveal_id": rid,
        "beacon_id": commit_doc["beacon_id"],
        "round": commit_doc["target_round"],
        "domain": commit_doc["domain"],
        "generator": dict(commit_doc["generator"]),
        "seed": seed,
        "items": items,
    }
    return payload, _sha256_bytes(canonical_json(payload).encode("utf-8"))


def _verify_ledger(
    ledger_path: Path,
    trust_root: Path,
    verify_time: str,
    pinned_head: str,
) -> tuple[bool, list[dict], str, str]:
    raw = _read_bounded(ledger_path)
    lines = [ln for ln in raw.decode("utf-8").splitlines() if ln.strip()]
    if not lines or len(lines) > MAX_LEDGER_LINES:
        return False, [], ZERO_SHA, ""
    entries: list[dict] = []
    prev_id = ZERO_SHA
    ledger_issuer = ""
    seen_seqs: set[int] = set()
    pin_seq, pin_id = None, ""
    if pinned_head:
        if ":" in pinned_head and not pinned_head.startswith("sha256:"):
            seq_s, pin_id = pinned_head.split(":", 1)
            if not seq_s.isdigit() or not SHA_RE.match(pin_id):
                return False, [], ZERO_SHA, ""
            pin_seq = int(seq_s)
        elif SHA_RE.match(pinned_head):
            pin_id = pinned_head
        else:
            return False, [], ZERO_SHA, ""
    pin_matched = not bool(pinned_head)
    for idx, line in enumerate(lines):
        try:
            row = _parse_json_obj(line)
        except (DuplicateKeyError, ValueError):
            return False, [], ZERO_SHA, ""
        if set(row.keys()) != {"entry", "sshsig"} or not isinstance(row["entry"], dict) or not isinstance(row["sshsig"], str):
            return False, [], ZERO_SHA, ""
        entry = row["entry"]
        if not validate_ledger_entry(entry):
            return False, [], ZERO_SHA, ""
        seq = entry["seq"]
        if seq in seen_seqs or seq != idx or entry["prev_hash"] != prev_id:
            return False, [], ZERO_SHA, ""
        seen_seqs.add(seq)
        if not ledger_issuer:
            ledger_issuer = entry["issuer"]
        elif entry["issuer"] != ledger_issuer:
            return False, [], ZERO_SHA, ""
        eid = domain_id(LEDGER_SCHEMA, entry)
        msg = f"{LEDGER_SCHEMA}:{eid}".encode("ascii")
        if not _verify_sshsig_bytes(row["sshsig"], LEDGER_NS, msg, ledger_issuer, trust_root, verify_time):
            return False, [], ZERO_SHA, ""
        if pin_seq is not None and seq == pin_seq:
            if eid != pin_id:
                return False, [], ZERO_SHA, ""
            pin_matched = True
        entries.append(entry)
        prev_id = eid
    if pin_seq is None and pinned_head:
        pin_matched = prev_id == pin_id
    if not pin_matched:
        return False, [], prev_id, ledger_issuer
    return True, entries, prev_id, ledger_issuer


def _build_receipt(
    commit_doc: dict,
    cid: str,
    rid: str,
    chg_digest: str,
    ledger_head: str,
    native_digests: tuple[str, str, str],
    origins: list[str],
    status: str,
    binding_ok: bool,
    attempts: int,
    failed_attempts: int,
    issuer: str,
    observed_at: str,
    execution_digest: str | None,
    limitations: list[str],
) -> dict:
    chg_raw_dig, com_raw_dig, led_raw_dig = native_digests
    return {
        "schema": EVIDENCE_SCHEMA,
        "profile": CHALLENGE_PROFILE,
        "issuer": issuer,
        "subject": {
            "id": commit_doc["domain"],
            "snapshot": commit_doc["snapshot"],
            "scope": {
                "domain": commit_doc["domain"],
                "environment": "offline-challenge",
                "quantifier": "bounded",
            },
        },
        "context": {
            "policy": commit_doc["policy"],
            "execution": execution_digest,
        },
        "observed_at": observed_at,
        "valid_until": None,
        "origins": sorted(set(origins)),
        "deps": [],
        "native": [
            {"digest": chg_raw_dig, "media_type": "application/json", "role": "challenge"},
            {"digest": com_raw_dig, "media_type": "application/json", "role": "commit"},
            {"digest": led_raw_dig, "media_type": "application/json", "role": "ledger"},
        ],
        "result": {
            "behavior": commit_doc["behavior"],
            "commit_id": cid,
            "reveal_id": rid,
            "beacon_id": commit_doc["beacon_id"],
            "round": commit_doc["target_round"],
            "committed_at_round": commit_doc["committed_at_round"],
            "generator_id": commit_doc["generator"]["id"],
            "generator_version": commit_doc["generator"]["version"],
            "generator_digest": commit_doc["generator"]["digest"],
            "challenge_digest": chg_digest,
            "ledger_head": ledger_head,
            "attempts": attempts,
            "failed_attempts": failed_attempts,
            "binding_verified": binding_ok,
            "status": status,
        },
        "assumptions": [
            "offline challenge binding verified against caller-pinned OpenSSH trust roots and append-only ledger",
        ],
        "limitations": limitations,
    }


def evaluate_challenge(
    *,
    commit_path: Path,
    reveal_path: Path | None,
    ledger_path: Path,
    trust_root: Path,
    verify_time: str = "",
    current_round: int | None = None,
    expected_generator_version: str = "",
    expected_generator_digest: str = "",
    expected_behavior: str = "",
    expected_snapshot: str = "",
    expected_policy: str = "",
    pinned_ledger_head: str = "",
    receipt_issuer: str = "",
    receipt_sign_key: Path | None = None,
    count: int = 4,
    observed_at: str = "",
) -> tuple[dict, dict, str]:
    commit_bytes = _read_bounded(commit_path)
    commit_doc = _parse_json_obj(commit_bytes.decode("utf-8"))
    if not validate_commit_doc(commit_doc):
        raise ValueError("invalid commit document")
    cid = domain_id(COMMIT_SCHEMA, commit_doc)
    commit_sig_path = Path(f"{commit_path}.sshsig")
    commit_sig_ok = commit_sig_path.is_file() and _verify_sshsig_bytes(
        commit_sig_path.read_text("utf-8"), COMMIT_NS, f"{COMMIT_SCHEMA}:{cid}".encode("ascii"),
        commit_doc["issuer"], trust_root, verify_time,
    )
    ledger_bytes = _read_bounded(ledger_path)
    ledger_ok, entries, ledger_head, ledger_issuer = _verify_ledger(
        ledger_path, trust_root, verify_time, pinned_ledger_head,
    )
    reveal_doc: dict | None = None
    rid = ZERO_SHA
    reveal_sig_ok = False
    if reveal_path is not None and reveal_path.is_file() and not reveal_path.is_symlink():
        try:
            reveal_doc = _parse_json_obj(_read_bounded(reveal_path).decode("utf-8"))
            if validate_reveal_doc(reveal_doc):
                rid = domain_id(REVEAL_SCHEMA, reveal_doc)
                rsig = Path(f"{reveal_path}.sshsig")
                reveal_sig_ok = rsig.is_file() and _verify_sshsig_bytes(
                    rsig.read_text("utf-8"), REVEAL_NS, f"{REVEAL_SCHEMA}:{rid}".encode("ascii"),
                    reveal_doc["issuer"], trust_root, verify_time,
                )
            else:
                reveal_doc = None
        except (DuplicateKeyError, ValueError, OSError):
            reveal_doc = None

    attempts, failed_attempts = 0, 0
    commit_logged = False
    commit_recorded_at = ""
    ledger_inconsistent = False
    aborted = False
    round_consumed_other = False
    consume_count = 0
    attempt_digests: list[str] = []
    consume_digests: list[str] = []
    seen_attempt_nos: set[int] = set()
    dup_attempt = False
    for e in entries:
        same_commit = e["commit_id"] == cid
        same_round = e["beacon_id"] == commit_doc["beacon_id"] and e["round"] == commit_doc["target_round"]
        if same_round and e["event"] == "consume" and not same_commit:
            round_consumed_other = True
        if not same_commit:
            continue
        if not same_round:
            ledger_inconsistent = True
        if e["event"] == "commit":
            if commit_logged:
                dup_attempt = True
            else:
                commit_recorded_at = e["recorded_at"]
            if attempts > 0 or consume_count > 0:
                ledger_inconsistent = True
            commit_logged = True
        elif e["event"] == "attempt":
            if not commit_logged or consume_count > 0:
                ledger_inconsistent = True
            attempts += 1
            if e["attempt_no"] in seen_attempt_nos or e["attempt_no"] < 1:
                dup_attempt = True
            seen_attempt_nos.add(e["attempt_no"])
            if e["challenge_digest"]:
                attempt_digests.append(e["challenge_digest"])
            if e["outcome"] != "passed":
                failed_attempts += 1
        elif e["event"] == "abort":
            if not commit_logged:
                ledger_inconsistent = True
            attempts += 1
            failed_attempts += 1
            aborted = True
        elif e["event"] == "consume":
            if not commit_logged or attempts == 0:
                ledger_inconsistent = True
            consume_count += 1
            if e["challenge_digest"]:
                consume_digests.append(e["challenge_digest"])

    chg_payload: dict = {"schema": VECTOR_SCHEMA, "commit_id": cid, "reveal_id": rid, "status": "uncomputed"}
    chg_digest = _sha256_bytes(canonical_json(chg_payload).encode("utf-8"))
    if reveal_doc is not None:
        chg_payload, chg_digest = derive_challenge(commit_doc, reveal_doc, count=count)

    # Strict ordered failure classification: never hide aborts, forks, drift, or missing beacons.
    status = "passed"
    limitations = ["bounded offline challenge; proves commitment-to-reveal integrity, not exhaustive input coverage"]
    if not commit_sig_ok or commit_doc["committed_at_round"] >= commit_doc["target_round"]:
        status = "commit_invalid"
    elif (expected_behavior and commit_doc["behavior"] != expected_behavior) or (
        expected_snapshot and commit_doc["snapshot"] != expected_snapshot
    ) or (expected_policy and commit_doc["policy"] != expected_policy):
        status = "commit_invalid"
    elif (expected_generator_version and commit_doc["generator"]["version"] != expected_generator_version) or (
        expected_generator_digest and commit_doc["generator"]["digest"] != expected_generator_digest
    ):
        status = "generator_drift"
    elif not ledger_ok or ledger_inconsistent:
        status = "ledger_fork"
    elif current_round is not None and current_round < commit_doc["target_round"]:
        status = "round_future"
    elif reveal_path is None or not reveal_path.exists():
        status = "beacon_unavailable"
    elif reveal_doc is None or not reveal_sig_ok or reveal_doc["beacon_id"] != commit_doc["beacon_id"] or reveal_doc["round"] != commit_doc["target_round"]:
        status = "reveal_invalid"
    elif reveal_doc["published_at"] <= commit_doc["committed_at"]:
        status = "commit_invalid"
    elif not _authorities_independent([commit_doc["issuer"], reveal_doc["issuer"], ledger_issuer], trust_root):
        status = "authority_not_independent"
    elif not commit_logged or not commit_recorded_at or commit_recorded_at >= reveal_doc["published_at"]:
        status = "commit_invalid"
    elif round_consumed_other or consume_count > 1:
        status = "round_consumed"
    elif aborted:
        status = "aborted"
    elif dup_attempt or attempts > 1:
        status = "replay_detected"
    elif failed_attempts > 0:
        status = "failed"
    elif attempts != 1 or consume_count != 1 or attempt_digests != [chg_digest] or consume_digests != [chg_digest]:
        status = "reveal_invalid"

    binding_ok = status == "passed"
    if not binding_ok:
        limitations.append(f"non-positive challenge status: {status}; never admissible as surrogate green")
    origins = [f"commit:{commit_doc['issuer']}"]
    if reveal_doc is not None and reveal_sig_ok:
        origins.append(f"beacon:{reveal_doc['issuer']}")
    if ledger_ok and ledger_issuer:
        origins.append(f"ledger:{ledger_issuer}")
    obs_time = observed_at or (reveal_doc["published_at"] if reveal_doc is not None else commit_doc["committed_at"])
    normalize_clock(obs_time)
    chg_bytes = canonical_json(chg_payload).encode("utf-8")
    exec_digest = None if status in ("beacon_unavailable", "round_future") else _sha256_bytes(
        b"\x00".join((commit_bytes, chg_bytes, ledger_bytes))
    )
    receipt = _build_receipt(
        commit_doc=commit_doc,
        cid=cid,
        rid=rid,
        chg_digest=chg_digest,
        ledger_head=ledger_head,
        native_digests=(_sha256_bytes(chg_bytes), _sha256_bytes(commit_bytes), _sha256_bytes(ledger_bytes)),
        origins=origins,
        status=status,
        binding_ok=binding_ok,
        attempts=attempts,
        failed_attempts=failed_attempts,
        issuer=receipt_issuer or commit_doc["issuer"],
        observed_at=obs_time,
        execution_digest=exec_digest,
        limitations=limitations,
    )
    sig_armor = ""
    if receipt_sign_key is not None:
        rec_id = evidence_id(receipt)
        sig_armor = sign_sshsig(receipt_sign_key, EVIDENCE_SCHEMA, f"{EVIDENCE_SCHEMA}:{rec_id}".encode("ascii"))
    return receipt, chg_payload, sig_armor


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="drift_challenge.py", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_der = sub.add_parser("derive", help="Derive deterministic challenge vector from commit and reveal.")
    p_der.add_argument("--commit", type=Path, required=True)
    p_der.add_argument("--reveal", type=Path, required=True)
    p_der.add_argument("--count", type=int, default=4)

    p_ver = sub.add_parser("verify", help="Verify offline challenge bundle and emit drift.challenge@1 receipt.")
    p_ver.add_argument("--commit", type=Path, required=True)
    p_ver.add_argument("--reveal", type=Path, default=None)
    p_ver.add_argument("--ledger", type=Path, required=True)
    p_ver.add_argument("--trust-root", type=Path, required=True)
    p_ver.add_argument("--verify-time", default="")
    p_ver.add_argument("--current-round", type=int, default=None)
    p_ver.add_argument("--expected-generator-version", default="")
    p_ver.add_argument("--expected-generator-digest", default="")
    p_ver.add_argument("--expected-behavior", default="")
    p_ver.add_argument("--expected-snapshot", default="")
    p_ver.add_argument("--expected-policy", default="")
    p_ver.add_argument("--pinned-ledger-head", default="")
    p_ver.add_argument("--receipt-issuer", default="")
    p_ver.add_argument("--sign-key", type=Path, default=None)
    p_ver.add_argument("--observed-at", default="")
    p_ver.add_argument("--count", type=int, default=4)
    p_ver.add_argument("--out", type=Path, default=None)
    p_ver.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "derive":
            c_doc = _parse_json_obj(_read_bounded(args.commit).decode("utf-8"))
            r_doc = _parse_json_obj(_read_bounded(args.reveal).decode("utf-8"))
            if not validate_commit_doc(c_doc) or not validate_reveal_doc(r_doc):
                raise ValueError("invalid commit or reveal document")
            payload, digest = derive_challenge(c_doc, r_doc, count=args.count)
            print(json.dumps({"challenge_digest": digest, "challenge": payload}, indent=2, sort_keys=True))
            return 0
        receipt, _, sig_armor = evaluate_challenge(
            commit_path=args.commit,
            reveal_path=args.reveal,
            ledger_path=args.ledger,
            trust_root=args.trust_root,
            verify_time=args.verify_time,
            current_round=args.current_round,
            expected_generator_version=args.expected_generator_version,
            expected_generator_digest=args.expected_generator_digest,
            expected_behavior=args.expected_behavior,
            expected_snapshot=args.expected_snapshot,
            expected_policy=args.expected_policy,
            pinned_ledger_head=args.pinned_ledger_head,
            receipt_issuer=args.receipt_issuer,
            receipt_sign_key=args.sign_key,
            count=args.count,
            observed_at=args.observed_at,
        )
    except (DuplicateKeyError, OSError, ValueError) as exc:
        print(f"drift_challenge.py: {exc}", file=sys.stderr)
        return 2
    if args.out is not None:
        if args.out.exists() or args.out.is_symlink():
            print(f"drift_challenge.py: refusing to overwrite {args.out}", file=sys.stderr)
            return 2
        args.out.write_text(canonical_json(receipt) + "\n", encoding="utf-8")
        if sig_armor:
            Path(f"{args.out}.sshsig").write_text(sig_armor, encoding="utf-8")
    if args.json:
        print(json.dumps({"id": evidence_id(receipt), "receipt": receipt}, indent=2, sort_keys=True))
    else:
        res = receipt["result"]
        print(f"drift.challenge@1: {res['status']} (binding_verified={res['binding_verified']}, attempts={res['attempts']}, failed={res['failed_attempts']})")
    return 0 if receipt["result"]["binding_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

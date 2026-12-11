#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline rollout/rollback tombstone constraint adapter emitting drift.tombstone@1 (D531)."""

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
    TOMBSTONE_PROFILE,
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

LIST_SCHEMA = "drift.tombstone-list/1"
INVENTORY_SCHEMA = "drift.tombstone-inventory/1"
VERDICT_SCHEMA = "drift.tombstone-verdict/1"
LIST_NS = "drift-tombstone-list/1"
INVENTORY_NS = "drift-tombstone-inventory/1"
MAX_BYTES = 1024 * 1024
MAX_LIST_LINES = 2048
SHA_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
SNAP_RE = re.compile(r"^(?:git:sha1:[0-9a-f]{40}|git:sha256:[0-9a-f]{64}|sha256:[0-9a-f]{64})\Z")
ZERO_SHA = "sha256:" + "0" * 64
TOMBSTONE_KINDS = ("must_cease_by", "must_not_reappear")
LIST_EVENTS = ("tombstone", "revoke")
TOMBSTONE_ENTRY_KEYS = frozenset((
    "schema", "seq", "epoch", "prev_hash", "event", "entry_id",
    "identity", "environment", "kind", "deadline", "recorded_at", "issuer",
))
REVOKE_ENTRY_KEYS = frozenset((
    "schema", "seq", "epoch", "prev_hash", "event", "entry_id",
    "target_entry_id", "reason", "recorded_at", "issuer",
))
INVENTORY_KEYS = frozenset((
    "schema", "environment", "snapshot", "inventory_epoch",
    "observed_window_start", "observed_window_end", "present_identities", "issuer",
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


def _parse_dt(ts: str) -> datetime:
    return datetime.strptime(normalize_clock(ts), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _compact_utc(ts: str) -> str:
    n = normalize_clock(ts)
    return n.replace("-", "").replace(":", "").replace("T", "")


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
    with tempfile.TemporaryDirectory(prefix="drift-tomb-sig-") as td:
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
    payload_id = domain_id(schema, doc)
    msg = f"{schema}:{payload_id}".encode("ascii")
    keygen = ssh_keygen_executable()
    with tempfile.TemporaryDirectory(prefix="drift-tomb-sign-") as td:
        msg_p = Path(td) / "msg"
        msg_p.write_bytes(msg)
        subprocess.run([keygen, "-Y", "sign", "-q", "-n", namespace, "-f", str(key_path), str(msg_p)], check=True)
        return Path(f"{msg_p}.sig").read_text("utf-8")


def _sign_evidence_file(receipt_id: str, key_path: Path, out_sig: Path) -> None:
    msg = f"{EVIDENCE_SCHEMA}:{receipt_id}".encode("ascii")
    keygen = ssh_keygen_executable()
    with tempfile.TemporaryDirectory(prefix="drift-tomb-esig-") as td:
        msg_p = Path(td) / "msg"
        msg_p.write_bytes(msg)
        subprocess.run([keygen, "-Y", "sign", "-q", "-n", EVIDENCE_SCHEMA, "-f", str(key_path), str(msg_p)], check=True)
        out_sig.write_text(Path(f"{msg_p}.sig").read_text("utf-8"), encoding="utf-8")


def verify_tombstone_list(
    list_path: Path,
    trust_root: Path,
    verify_time: str,
    *,
    pinned_head: str = "",
) -> tuple[bool, str, dict]:
    raw_bytes = _read_bounded(list_path)
    lines = [ln for ln in raw_bytes.decode("utf-8").splitlines() if ln.strip()]
    if not lines or len(lines) > MAX_LIST_LINES:
        return False, "list_fork_or_tampered", {}
    prev_hash = ZERO_SHA
    prev_epoch = 0
    prev_recorded = ""
    entries: list[dict] = []
    seen_entry_ids: set[str] = set()
    tombstones_by_id: dict[str, dict] = {}
    revocations: dict[str, dict] = {}
    issuers: set[str] = set()
    for idx, line in enumerate(lines, start=1):
        try:
            row = _parse_json_obj(line)
        except (DuplicateKeyError, ValueError):
            return False, "list_fork_or_tampered", {}
        sig = row.pop("signature", None)
        if not isinstance(sig, str) or not sig.strip():
            return False, "list_fork_or_tampered", {}
        ev = row.get("event")
        if ev not in LIST_EVENTS:
            return False, "list_fork_or_tampered", {}
        req_keys = TOMBSTONE_ENTRY_KEYS if ev == "tombstone" else REVOKE_ENTRY_KEYS
        if set(row.keys()) != req_keys or row.get("schema") != LIST_SCHEMA:
            return False, "list_fork_or_tampered", {}
        if not (_is_int(row.get("seq")) and row["seq"] == idx):
            return False, "list_fork_or_tampered", {}
        if not (_is_int(row.get("epoch")) and row["epoch"] >= 1 and row["epoch"] >= prev_epoch):
            return False, "list_epoch_stale", {}
        if row.get("prev_hash") != prev_hash:
            return False, "list_fork_or_tampered", {}
        try:
            rec_at = normalize_clock(row.get("recorded_at"))
        except ValueError:
            return False, "list_fork_or_tampered", {}
        if prev_recorded and rec_at < prev_recorded:
            return False, "list_fork_or_tampered", {}
        entry_id = str(row.get("entry_id") or "")
        issuer = str(row.get("issuer") or "")
        if not (_nonempty(entry_id) and _nonempty(issuer)) or entry_id in seen_entry_ids:
            return False, "list_fork_or_tampered", {}
        row_hash = domain_id(LIST_SCHEMA, row)
        if not _verify_ssh_sig(f"{LIST_SCHEMA}:{row_hash}".encode("ascii"), sig, LIST_NS, issuer, trust_root, verify_time):
            return False, "list_fork_or_tampered", {}
        if ev == "tombstone":
            if (
                not _nonempty(row.get("identity"))
                or not _nonempty(row.get("environment"))
                or row.get("kind") not in TOMBSTONE_KINDS
            ):
                return False, "list_fork_or_tampered", {}
            try:
                normalize_clock(row.get("deadline"))
            except ValueError:
                return False, "list_fork_or_tampered", {}
            tombstones_by_id[entry_id] = dict(row)
        else:
            target_id = str(row.get("target_entry_id") or "")
            if not target_id or target_id not in tombstones_by_id or not _nonempty(row.get("reason")):
                return False, "list_fork_or_tampered", {}
            revocations[target_id] = dict(row)
        seen_entry_ids.add(entry_id)
        issuers.add(issuer)
        entries.append(row)
        prev_hash = row_hash
        prev_epoch = row["epoch"]
        prev_recorded = rec_at

    if pinned_head and prev_hash != pinned_head:
        return False, "list_fork_or_tampered", {}
    return True, "", {
        "list_digest": _sha256_bytes(raw_bytes),
        "list_head": prev_hash,
        "list_epoch": prev_epoch,
        "entries": entries,
        "tombstones": tombstones_by_id,
        "revocations": revocations,
        "issuers": sorted(issuers),
    }


def verify_inventory(inventory_path: Path, trust_root: Path, verify_time: str) -> tuple[bool, str, dict]:
    if not inventory_path.exists():
        return False, "inventory_missing", {}
    try:
        raw_bytes = _read_bounded(inventory_path)
        doc = _parse_json_obj(raw_bytes.decode("utf-8"))
    except (DuplicateKeyError, OSError, UnicodeDecodeError, ValueError):
        return False, "inventory_missing", {}
    sig = doc.pop("signature", None)
    if not isinstance(sig, str) or not sig.strip() or set(doc.keys()) != INVENTORY_KEYS:
        return False, "inventory_stale", {}
    if doc.get("schema") != INVENTORY_SCHEMA or not _nonempty(doc.get("environment")) or not _nonempty(doc.get("issuer")):
        return False, "inventory_stale", {}
    if not SNAP_RE.match(str(doc.get("snapshot") or "")) or not (_is_int(doc.get("inventory_epoch")) and doc["inventory_epoch"] >= 1):
        return False, "inventory_stale", {}
    try:
        w_st = normalize_clock(doc.get("observed_window_start"))
        w_en = normalize_clock(doc.get("observed_window_end"))
    except ValueError:
        return False, "inventory_stale", {}
    if w_st > w_en:
        return False, "inventory_stale", {}
    pres = doc.get("present_identities")
    if not isinstance(pres, list):
        return False, "inventory_stale", {}
    present_set: set[str] = set()
    for item in pres:
        if not isinstance(item, dict) or not _nonempty(item.get("identity")):
            return False, "inventory_stale", {}
        present_set.add(str(item["identity"]))
    inv_hash = domain_id(INVENTORY_SCHEMA, doc)
    if not _verify_ssh_sig(f"{INVENTORY_SCHEMA}:{inv_hash}".encode("ascii"), sig, INVENTORY_NS, str(doc["issuer"]), trust_root, verify_time):
        return False, "inventory_stale", {}
    return True, "", {
        "inventory_digest": _sha256_bytes(raw_bytes),
        "environment": str(doc["environment"]),
        "snapshot": str(doc["snapshot"]),
        "inventory_epoch": int(doc["inventory_epoch"]),
        "observed_window_start": w_st,
        "observed_window_end": w_en,
        "present_identities": present_set,
        "issuer": str(doc["issuer"]),
    }


def evaluate_tombstone(
    *,
    list_path: Path,
    inventory_path: Path | None,
    trust_root: Path,
    target_snapshot: str,
    environment: str,
    subject_id: str,
    policy_digest: str,
    checked_at: str,
    issuer: str,
    min_list_epoch: int = 1,
    min_inventory_epoch: int = 1,
    max_inventory_age_s: int = 3600,
    pinned_list_head: str = "",
    external_authority: bool = True,
    previous_receipt_path: Path | None = None,
    valid_ttl_s: int = 86400,
) -> tuple[dict, dict]:
    ck_at = normalize_clock(checked_at)
    ck_dt = _parse_dt(ck_at)
    valid_until = (ck_dt + timedelta(seconds=max(60, valid_ttl_s))).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not (SNAP_RE.match(target_snapshot) and _nonempty(environment) and _nonempty(subject_id) and SHA_RE.match(policy_digest) and _nonempty(issuer)):
        raise ValueError("invalid evaluation parameters")
    if not _valid_ext_trust_root_py(trust_root):
        raise ValueError("invalid trust_root")

    l_ok, l_err, l_info = verify_tombstone_list(list_path, trust_root, ck_at, pinned_head=pinned_list_head)
    list_epoch = int(l_info.get("list_epoch") or 1)
    list_head = str(l_info.get("list_head") or ZERO_SHA)
    list_digest = str(l_info.get("list_digest") or _sha256_bytes(b""))
    list_issuers = list(l_info.get("issuers") or [])

    if inventory_path is None:
        i_ok, i_err, i_info = False, "inventory_missing", {}
    else:
        i_ok, i_err, i_info = verify_inventory(inventory_path, trust_root, ck_at)
    inv_epoch = int(i_info.get("inventory_epoch") or 1)
    inv_digest = str(i_info.get("inventory_digest") or _sha256_bytes(b""))
    w_start = str(i_info.get("observed_window_start") or ck_at)
    w_end = str(i_info.get("observed_window_end") or ck_at)
    if w_start > ck_at:
        w_start = ck_at
    if w_end > ck_at:
        w_end = ck_at
    if w_start > w_end:
        w_start = w_end

    # Check authority independence: tombstone list authority must be external and share no principal or public key with inventory observer.
    keys_map = _parse_trust_root_keys(trust_root)
    inv_issuer = str(i_info.get("issuer") or "")
    list_keys = set().union(*(keys_map.get(p, set()) for p in list_issuers)) if list_issuers else set()
    inv_keys = keys_map.get(inv_issuer, set()) if inv_issuer else set()
    distinct_authority = (
        external_authority
        and bool(list_issuers)
        and bool(inv_issuer)
        and (inv_issuer not in list_issuers)
        and bool(list_keys)
        and bool(inv_keys)
        and list_keys.isdisjoint(inv_keys)
    )

    cease_v = 0
    reapp_v = 0
    constraints_checked = 1
    status = "compliant"
    rollback_protected = False
    reasons: list[str] = []

    if not l_ok:
        status = l_err
        reasons.append(l_err)
    elif list_epoch < min_list_epoch:
        status = "list_epoch_stale"
        reasons.append("list_epoch_stale")
    elif not i_ok:
        status = i_err
        reasons.append(i_err)
    elif i_info["environment"] != environment:
        status = "snapshot_mismatch"
        reasons.append("environment_mismatch")
    elif i_info["snapshot"] != target_snapshot:
        status = "snapshot_mismatch"
        reasons.append("snapshot_mismatch")
    elif (
        inv_epoch < min_inventory_epoch
        or _parse_dt(i_info["observed_window_end"]) > ck_dt
        or (ck_dt - _parse_dt(i_info["observed_window_end"])).total_seconds() > max_inventory_age_s
    ):
        status = "inventory_stale"
        reasons.append("inventory_stale")
    else:
        # Check optional previous receipt for false-green reuse across snapshot, environment, expiry, list_head, or epoch.
        reused = False
        if previous_receipt_path is not None:
            try:
                prev_doc = _parse_json_obj(_read_bounded(previous_receipt_path).decode("utf-8"))
                prev_res = prev_doc.get("result") if isinstance(prev_doc.get("result"), dict) else {}
                prev_snap = str((prev_doc.get("subject") or {}).get("snapshot") or "")
                prev_env = str(prev_res.get("environment") or "")
                prev_head = str(prev_res.get("list_head") or "")
                prev_le = prev_res.get("list_epoch")
                prev_ie = prev_res.get("inventory_epoch")
                prev_vu = normalize_clock(prev_doc.get("valid_until"))
                if (
                    prev_snap != target_snapshot
                    or prev_env != environment
                    or prev_head != list_head
                    or not _is_int(prev_le) or prev_le < list_epoch
                    or not _is_int(prev_ie) or prev_ie < inv_epoch
                    or prev_vu <= ck_at
                ):
                    reused = True
            except (DuplicateKeyError, OSError, UnicodeDecodeError, ValueError):
                reused = True
        if reused:
            status = "receipt_reused"
            reasons.append("receipt_reused")
        else:
            present = i_info["present_identities"]
            rev_map = l_info["revocations"]
            env_tombstones = [
                t for t in l_info["tombstones"].values()
                if t.get("environment") == environment
            ]
            if not env_tombstones:
                status = "list_epoch_stale"
                reasons.append("no_constraints_for_environment")
            else:
                constraints_checked = len(env_tombstones)
                pre_deadline_window = False
                for t in env_tombstones:
                    eid = str(t["entry_id"])
                    rev = rev_map.get(eid)
                    if rev is not None and normalize_clock(rev["recorded_at"]) <= ck_at:
                        continue
                    ident = str(t["identity"])
                    deadline = normalize_clock(t["deadline"])
                    kind = str(t["kind"])
                    if ident in present and ck_at >= deadline:
                        if kind == "must_cease_by":
                            cease_v += 1
                        elif kind == "must_not_reappear":
                            reapp_v += 1
                    elif ck_at >= deadline and w_end < deadline:
                        pre_deadline_window = True
                if cease_v > 0:
                    status = "must_cease_by_violated"
                    reasons.append("must_cease_by_violated")
                elif reapp_v > 0:
                    status = "must_not_reappear_violated"
                    reasons.append("must_not_reappear_violated")
                elif pre_deadline_window:
                    status = "inventory_stale"
                    reasons.append("inventory_observed_before_deadline")
                elif not distinct_authority:
                    status = "advisory_no_external_authority"
                    reasons.append("advisory_no_external_authority")
                else:
                    status = "compliant"
                    rollback_protected = True

    verdict_doc = {
        "schema": VERDICT_SCHEMA,
        "status": status,
        "environment": environment,
        "target_snapshot": target_snapshot,
        "checked_at": ck_at,
        "list_epoch": list_epoch,
        "min_list_epoch": min_list_epoch,
        "list_head": list_head,
        "inventory_epoch": inv_epoch,
        "constraints_checked": constraints_checked,
        "must_cease_by_violations": cease_v,
        "must_not_reappear_violations": reapp_v,
        "authority_external": distinct_authority,
        "rollback_protected": rollback_protected,
        "reasons": reasons,
    }
    verdict_digest = _sha256_bytes(canonical_json(verdict_doc).encode("utf-8"))
    origins = sorted(set(
        [f"tombstone-list:{p}" for p in list_issuers]
        + ([f"inventory:{inv_issuer}"] if inv_issuer else [])
    ))
    if not distinct_authority:
        origins = [f"controller:{issuer}"]

    exec_digest = _sha256_bytes(canonical_json({
        "checked_at": ck_at, "environment": environment, "inventory": inv_digest,
        "list": list_digest, "min_list_epoch": min_list_epoch, "target_snapshot": target_snapshot,
    }).encode("utf-8"))

    envelope = {
        "schema": EVIDENCE_SCHEMA,
        "profile": TOMBSTONE_PROFILE,
        "issuer": issuer,
        "subject": {
            "id": subject_id,
            "snapshot": target_snapshot,
            "scope": {
                "domain": "rollout-tombstone",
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
            {"role": "inventory", "media_type": "application/json", "digest": inv_digest},
            {"role": "list", "media_type": "application/json", "digest": list_digest},
            {"role": "verdict", "media_type": "application/json", "digest": verdict_digest},
        ],
        "result": {
            "authority_external": distinct_authority,
            "checked_at": ck_at,
            "constraints_checked": constraints_checked,
            "environment": environment,
            "inventory_epoch": inv_epoch,
            "list_epoch": list_epoch,
            "list_head": list_head,
            "min_list_epoch": min_list_epoch,
            "must_cease_by_violations": cease_v,
            "must_not_reappear_violations": reapp_v,
            "observed_window_end": w_end,
            "observed_window_start": w_start,
            "rollback_protected": rollback_protected,
            "status": status,
            "target_snapshot": target_snapshot,
        },
        "assumptions": [
            "Tombstone list is administered outside the code rollback pointer and verified against pinned trust-root keys.",
        ],
        "limitations": [
            f"Observed absence in {environment} during [{w_start}, {w_end}] does not prove universal disappearance.",
            "Local verification only; no automatic deployment or rollback is performed.",
        ],
    }
    return envelope, verdict_doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="drift_tombstone.py", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    pe = sub.add_parser("evaluate", help="Evaluate tombstone constraints and emit a drift.tombstone@1 receipt.")
    pe.add_argument("--list", dest="list_path", type=Path, required=True)
    pe.add_argument("--inventory", type=Path, default=None)
    pe.add_argument("--trust-root", type=Path, required=True)
    pe.add_argument("--target-snapshot", required=True)
    pe.add_argument("--environment", required=True)
    pe.add_argument("--subject-id", required=True)
    pe.add_argument("--policy", required=True)
    pe.add_argument("--checked-at", required=True)
    pe.add_argument("--issuer", required=True)
    pe.add_argument("--min-list-epoch", type=int, default=1)
    pe.add_argument("--min-inventory-epoch", type=int, default=1)
    pe.add_argument("--max-inventory-age-s", type=int, default=3600)
    pe.add_argument("--pin-list-head", default="")
    pe.add_argument("--no-external-authority", action="store_true")
    pe.add_argument("--previous-receipt", type=Path, default=None)
    pe.add_argument("--out", type=Path, default=None)
    pe.add_argument("--sign-key", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        envelope, _ = evaluate_tombstone(
            list_path=args.list_path,
            inventory_path=args.inventory,
            trust_root=args.trust_root,
            target_snapshot=args.target_snapshot,
            environment=args.environment,
            subject_id=args.subject_id,
            policy_digest=args.policy,
            checked_at=args.checked_at,
            issuer=args.issuer,
            min_list_epoch=args.min_list_epoch,
            min_inventory_epoch=args.min_inventory_epoch,
            max_inventory_age_s=args.max_inventory_age_s,
            pinned_list_head=args.pin_list_head,
            external_authority=not args.no_external_authority,
            previous_receipt_path=args.previous_receipt,
        )
    except (DuplicateKeyError, OSError, ValueError) as exc:
        print(f"drift_tombstone.py: {exc}", file=sys.stderr)
        return 2
    out_text = json.dumps(envelope, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.write_text(out_text, encoding="utf-8")
        if args.sign_key is not None:
            _sign_evidence_file(evidence_id(envelope), args.sign_key, Path(f"{args.out}.sshsig"))
    else:
        print(out_text, end="")
    return 0 if envelope["result"]["status"] == "compliant" else 1


if __name__ == "__main__":
    raise SystemExit(main())

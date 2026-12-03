#!/usr/bin/env python3
"""Offline profile bundle companion (Python 3.11+, MIT licensed).

Producer lineage is checked against the supplied previous lock, not a registry.
Publisher authentication does not enforce freshness; pin a digest to select a
specific release. Verification is a point-in-time check, not an installer.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from datetime import datetime
from pathlib import Path
from typing import Any

PROFILE_LOCK_SCHEMA = "drift.profile-lock/1"
PROFILE_LOCK_DOMAIN = b"drift.profile-lock/2\x00"
DR2K_PREFIX = "dr2k:sha256:"
PROFILE_LOCK_NAMESPACE = "drift-profile-lock@v1"
ID_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
PROFILE_REF_RE = re.compile(r"[a-z][a-z0-9-]*@[1-9][0-9]*")
SHA256_REF_RE = re.compile(r"sha256:[0-9a-f]{64}")
DR2K_RE = re.compile(r"dr2k:sha256:[0-9a-f]{64}")
LOCK_KEYS = {"bundle_id", "digest", "profiles", "revision", "schema"}
PROFILE_TABLES = (
    "schema", "requires", "params", "units", "invariants", "concepts",
    "cases", "decisions", "assurance", "risks", "controls",
)


class ProfileLockError(ValueError):
    def __init__(self, reason: str, exit_code: int = 1):
        super().__init__(reason)
        self.exit_code = exit_code


def _matches(pattern: re.Pattern[str], value: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _valid_revision(value: Any) -> bool:
    # Match the standalone verifier's canonical JSON safe-integer range.
    return type(value) is int and 1 <= value <= (1 << 53) - 1


def _lock_digest(unsigned: dict) -> str:
    # Validated lock fields contain only ASCII strings, objects and a safe
    # integer. For this subset, sorted compact JSON is canonical_json.
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"))
    return DR2K_PREFIX + hashlib.sha256(PROFILE_LOCK_DOMAIN + canonical.encode("utf-8")).hexdigest()


def _sha256(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _json_text(doc: dict) -> str:
    return json.dumps(doc, sort_keys=True, indent=2) + "\n"


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def _no_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant: {token}")


def _has_symlink(path: Path) -> bool:
    absolute = path.absolute()
    return any(part.is_symlink() for part in (*reversed(absolute.parents), absolute))


def _read_regular(path: Path) -> bytes:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("not a regular file")
    return path.read_bytes()


def _load_lock(path: Path, reason: str = "profile_lock.invalid") -> tuple[dict, bytes]:
    try:
        raw = _read_regular(path)
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys,
                         parse_constant=_no_json_constant)
        if not isinstance(doc, dict):
            raise ValueError("object")
        revision = doc.get("revision")
        if not _valid_revision(revision):
            raise ValueError("revision")
        if set(doc) != (LOCK_KEYS | {"supersedes"} if revision > 1 else LOCK_KEYS):
            raise ValueError("keys")
        if doc["schema"] != PROFILE_LOCK_SCHEMA or not _matches(ID_RE, doc["bundle_id"]):
            raise ValueError("header")
        if revision > 1 and not _matches(DR2K_RE, doc["supersedes"]):
            raise ValueError("supersedes")
        profiles = doc["profiles"]
        if not isinstance(profiles, dict) or not profiles:
            raise ValueError("profiles")
        for ref, entry in profiles.items():
            if (not _matches(PROFILE_REF_RE, ref) or not isinstance(entry, dict)
                    or set(entry) != {"sha256"} or not _matches(SHA256_REF_RE, entry["sha256"])):
                raise ValueError("profile entry")
        if doc["digest"] != _lock_digest({k: v for k, v in doc.items() if k != "digest"}):
            raise ValueError("digest")
    except (OSError, ValueError, RecursionError) as exc:
        raise ProfileLockError(reason) from exc
    return doc, raw


def _profile_entries(directory: Path, *, allow_missing: bool = False) -> dict[str, Path]:
    try:
        if _has_symlink(directory):
            raise ProfileLockError("profile_lock.symlink")
        return {entry.name: entry for entry in directory.iterdir()}
    except FileNotFoundError as exc:
        if allow_missing:
            return {}
        raise ProfileLockError("profile_lock.profiles_invalid") from exc
    except OSError as exc:
        raise ProfileLockError("profile_lock.profiles_invalid") from exc


def _profile_bytes(path: Path) -> bytes:
    try:
        if path.is_symlink():
            raise ProfileLockError("profile_lock.symlink")
        return _read_regular(path)
    except ProfileLockError:
        raise
    except FileNotFoundError as exc:
        raise ProfileLockError(f"profile_lock.profile_missing:{path.stem}") from exc
    except (OSError, ValueError) as exc:
        raise ProfileLockError(f"profile_lock.profile_invalid:{path.stem}") from exc


def _validate_profile(ref: str, raw: bytes) -> None:
    """Check the flat 0.3 envelope; full DRIFT semantics belong to drift check."""
    invalid = f"profile_lock.profile_invalid:{ref}"
    try:
        doc = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ProfileLockError(invalid) from exc
    if doc.get("profile") != ref or not _matches(PROFILE_REF_RE, ref):
        raise ProfileLockError(f"profile_lock.id_path_mismatch:{ref}")
    if doc.get("drift") != "0.3":
        raise ProfileLockError(invalid)
    if "extends" in doc:
        raise ProfileLockError(f"profile_lock.extends_forbidden:{ref}")
    if "approval" in doc:
        raise ProfileLockError(f"profile_lock.approval_forbidden:{ref}")
    if any(key in doc and not isinstance(doc[key], dict) for key in PROFILE_TABLES):
        raise ProfileLockError(invalid)
    schema = doc.get("schema", {})
    if (not schema or set(schema) - {"when", "then"}
            or any(not isinstance(side, dict) for side in schema.values())
            or any(not isinstance(doc["assurance"][key], dict)
                   for key in ("risks", "controls") if key in doc.get("assurance", {}))):
        raise ProfileLockError(invalid)


def _signature_path(lock: Path) -> Path:
    return lock.with_name(lock.name + ".sig")


def _ssh_keygen() -> str:
    return shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"


def _publish(out: Path, lock: dict, profiles: dict[str, bytes], ssh_sign: Path | None) -> Path:
    out = out.absolute()
    rel_lock = Path(".drift", "profile-locks", lock["bundle_id"] + ".lock.json")
    if out.is_symlink() or (out.exists() and (not out.is_dir() or any(out.iterdir()))):
        raise ProfileLockError("profile_lock.out_exists", 2)
    with tempfile.TemporaryDirectory(prefix=f"{out.name}.stage-", dir=out.parent) as temp:
        stage = Path(temp)
        profile_dir = stage / ".drift" / "profiles"
        profile_dir.mkdir(parents=True)
        for ref, raw in profiles.items():
            (profile_dir / (ref + ".toml")).write_bytes(raw)
        lock_path = stage / rel_lock
        lock_path.parent.mkdir(parents=True)
        lock_path.write_bytes(_json_text(lock).encode("utf-8"))
        if ssh_sign is not None:
            try:
                signed = subprocess.run(
                    [_ssh_keygen(), "-Y", "sign", "-f", str(ssh_sign), "-n",
                     PROFILE_LOCK_NAMESPACE, str(lock_path)],
                    stdin=subprocess.DEVNULL, capture_output=True,
                )
                if signed.returncode or not _signature_path(lock_path).is_file():
                    raise ProfileLockError("profile_lock.sign_failed")
            except OSError as exc:
                raise ProfileLockError("profile_lock.sign_failed") from exc
        stage.rename(out)
    return out / rel_lock


def seal_profile_lock(
    profiles: Path, bundle_id: str, revision: int, *, out: Path | None = None,
    dry_run: bool = False, prev_lock: Path | None = None, ssh_sign: Path | None = None,
) -> dict:
    """Validate profiles and return a seal summary, optionally publishing a bundle."""
    if not _matches(ID_RE, bundle_id) or not _valid_revision(revision):
        raise ProfileLockError("profile_lock.invalid_bundle_or_revision", 2)
    if revision == 1 and prev_lock is not None:
        raise ProfileLockError("profile_lock.prev_lock_forbidden", 2)
    if revision > 1 and prev_lock is None:
        raise ProfileLockError("profile_lock.prev_lock_required", 2)
    if not dry_run and out is None:
        raise ProfileLockError("profile_lock.out_required", 2)
    if dry_run and ssh_sign is not None:
        raise ProfileLockError("profile_lock.dry_run_sign_forbidden", 2)

    previous = None
    if prev_lock is not None:
        previous, _ = _load_lock(prev_lock, "profile_lock.prev_lock_invalid")
        if previous["bundle_id"] != bundle_id or previous["revision"] >= revision:
            raise ProfileLockError("profile_lock.prev_lock_invalid")
    profile_bytes = {}
    hashes = {}
    for name, path in sorted(_profile_entries(profiles).items()):
        if path.is_symlink():
            raise ProfileLockError("profile_lock.symlink")
        if not name.endswith(".toml"):
            continue
        raw = _profile_bytes(path)
        _validate_profile(path.stem, raw)
        profile_bytes[path.stem] = raw
        hashes[path.stem] = {"sha256": _sha256(raw)}
    if not hashes:
        raise ProfileLockError("profile_lock.no_profiles")

    old = previous["profiles"] if previous else {}
    retained = sorted(old.keys() & hashes.keys())
    for ref in retained:
        if old[ref] != hashes[ref]:
            raise ProfileLockError(f"profile_lock.profile_mutated_in_place:{ref}")
    lock = {"schema": PROFILE_LOCK_SCHEMA, "bundle_id": bundle_id,
            "revision": revision, "profiles": hashes}
    if previous:
        lock["supersedes"] = previous["digest"]
    lock["digest"] = _lock_digest(lock)
    lock_path = None if dry_run else _publish(out, lock, profile_bytes, ssh_sign)
    return {"ok": True, "lock": lock, "digest": lock["digest"], "dry_run": dry_run,
            "lock_path": str(lock_path) if lock_path else None, "signed": ssh_sign is not None,
            "retained": retained, "added": sorted(hashes.keys() - old.keys()),
            "removed": sorted(old.keys() - hashes.keys())}


def _valid_verify_time(value: str) -> bool:
    if not re.fullmatch(r"[0-9]{14}Z", value):
        return False
    try:
        return datetime.strptime(value, "%Y%m%d%H%M%SZ").year >= 1970
    except ValueError:
        return False


def _check_temporal_bounds(text: str, verify_time: str | None) -> None:
    # Only inspect the options field, not key comments or quoted namespace lists.
    for line in text.split("\n"):
        line = line.lstrip(" \t")
        if not line or line.startswith("#"):
            continue
        fields = re.split(r"[ \t]+", line, maxsplit=1)
        if len(fields) != 2:
            continue
        options = re.match(r'(?:[^" \t]|"(?:\\"|[^"])*")+', fields[1])
        if options is None:
            continue
        for option in re.findall(r'(?:[^,"]|"(?:\\"|[^"])*")+', options[0]):
            key, _, value = option.partition("=")
            if key.lower() in {"valid-after", "valid-before"}:
                if verify_time is None or not _valid_verify_time(value.removeprefix('"').removesuffix('"')):
                    raise ProfileLockError("trust.verify_time_required", 2)


def _verify_publisher(
    lock: Path, payload: bytes, trust_root: Path, verify_time: str | None,
) -> None:
    try:
        if (trust_root.is_symlink() or "config.toml" == trust_root.name
                or ".drift" in trust_root.parts or ".drift" in trust_root.resolve().parts):
            raise ValueError("not an external trust root")
        trust_bytes = _read_regular(trust_root)
        trust_text = trust_bytes.decode("utf-8")
    except (OSError, ValueError, RuntimeError) as exc:
        raise ProfileLockError("trust.root_required", 2) from exc
    _check_temporal_bounds(trust_text, verify_time)
    try:
        sig_bytes = _read_regular(_signature_path(lock))
        # All three OpenSSH calls must see the same signature and trust root.
        with tempfile.TemporaryDirectory(prefix="drift-profile-lock-") as temp:
            root = Path(temp) / "allowed_signers"
            sig = Path(temp) / "lock.sig"
            root.write_bytes(trust_bytes)
            sig.write_bytes(sig_bytes)
            keygen = [_ssh_keygen(), "-Y"]
            signature = ["-n", PROFILE_LOCK_NAMESPACE, "-s", str(sig)]
            timing = ["-O", f"verify-time={verify_time}"] if verify_time else []
            if subprocess.run(keygen + ["check-novalidate", "-q"] + signature,
                              input=payload, capture_output=True).returncode:
                raise ProfileLockError("profile_lock.signature_invalid")
            found = subprocess.run(keygen + ["find-principals", "-f", str(root), "-s", str(sig)] + timing,
                                   stdin=subprocess.DEVNULL, capture_output=True)
            if found.returncode == 0:
                for principal in found.stdout.decode("utf-8").split("\n"):
                    if principal and not subprocess.run(
                        keygen + ["verify", "-q", "-f", str(root), "-I", principal] + signature + timing,
                        input=payload, capture_output=True,
                    ).returncode:
                        return
    except ProfileLockError:
        raise
    except (OSError, ValueError) as exc:
        raise ProfileLockError("profile_lock.signature_invalid") from exc
    raise ProfileLockError("profile_lock.signer_unauthorized")


def verify_profile_lock(
    lock: Path, profiles: Path, *, expect_digest: str | None = None,
    trust_root: Path | None = None, verify_time: str | None = None, present_only: bool = False,
) -> dict:
    """Validate the lock, its external anchors, and the exact installed bytes."""
    if expect_digest is None and trust_root is None:
        raise ProfileLockError("profile_lock.trust_anchor_required", 2)
    if expect_digest is not None and not _matches(DR2K_RE, expect_digest):
        raise ProfileLockError("profile_lock.expect_digest_invalid", 2)
    if verify_time is not None and not _valid_verify_time(verify_time):
        raise ProfileLockError("trust.verify_time_required", 2)
    doc, payload = _load_lock(lock)
    if expect_digest is not None and expect_digest != doc["digest"]:
        raise ProfileLockError("profile_lock.digest_mismatch")
    if trust_root is not None:
        _verify_publisher(lock, payload, trust_root, verify_time)

    entries = _profile_entries(profiles, allow_missing=True)
    filenames = {f"{ref}.toml" for ref in doc["profiles"]}
    if any(name not in filenames and name.casefold() in filenames for name in entries):
        raise ProfileLockError("profile_lock.profile_alias")
    checked, missing = [], []
    for ref, entry in sorted(doc["profiles"].items()):
        path = entries.get(f"{ref}.toml")
        if path is None:
            if not present_only:
                raise ProfileLockError(f"profile_lock.profile_missing:{ref}")
            missing.append(ref)
            continue
        raw = _profile_bytes(path)
        if _sha256(raw) != entry["sha256"]:
            raise ProfileLockError(f"profile_lock.profile_tampered:{ref}")
        _validate_profile(ref, raw)
        checked.append(ref)
    mode = "integrity_only" if trust_root is None else (
        "publisher_authenticated" if expect_digest is None else "both"
    )
    return {"ok": True, "auth_mode": mode, "digest": doc["digest"],
            "profiles_verified": checked, "profiles_missing": missing}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)
    seal = sub.add_parser("seal", help="seal flat 0.3 profiles", allow_abbrev=False)
    seal.add_argument("--profiles", type=Path, required=True)
    seal.add_argument("--bundle-id", required=True)
    seal.add_argument("--revision", type=int, required=True)
    seal.add_argument("--out", type=Path, help="new or empty bundle directory (existing parent)")
    seal.add_argument("--dry-run", action="store_true")
    seal.add_argument("--prev-lock", type=Path)
    seal.add_argument("--ssh-sign", type=Path)
    seal.add_argument("--json", action="store_true")
    verify = sub.add_parser("verify", help="verify a lock and installed profiles", allow_abbrev=False)
    verify.add_argument("--lock", type=Path, required=True)
    verify.add_argument("--profiles", type=Path, required=True)
    verify.add_argument("--expect-digest")
    verify.add_argument("--trust-root", type=Path)
    verify.add_argument("--verify-time")
    presence = verify.add_mutually_exclusive_group()
    presence.add_argument("--require-all-present", action="store_true", help="require every locked profile (default)")
    presence.add_argument("--present-only", action="store_true", help="allow missing but not altered locked profiles")
    verify.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "seal":
            result = seal_profile_lock(args.profiles, args.bundle_id, args.revision, out=args.out,
                                       dry_run=args.dry_run, prev_lock=args.prev_lock, ssh_sign=args.ssh_sign)
            if args.dry_run and not args.json:
                print(_json_text(result["lock"]), end="")
                return 0
            message = f"Sealed {args.bundle_id} revision {args.revision}: {result['digest']}"
        else:
            result = verify_profile_lock(args.lock, args.profiles, expect_digest=args.expect_digest,
                                         trust_root=args.trust_root, verify_time=args.verify_time,
                                         present_only=args.present_only)
            message = f"Verified {result['digest']} ({result['auth_mode']})"
            if result["profiles_missing"]:
                message += "; missing: " + ", ".join(result["profiles_missing"])
    except (ProfileLockError, OSError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, ProfileLockError) else "profile_lock.io_error"
        if args.json:
            print(_json_text({"ok": False, "reason": reason}), end="")
        else:
            print(reason, file=sys.stderr)
        return exc.exit_code if isinstance(exc, ProfileLockError) else 1
    print(_json_text(result) if args.json else message + "\n", end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())

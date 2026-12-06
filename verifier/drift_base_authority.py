#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Stage protected base-SHA policy and report its trust posture (Python 3.11+).

Use an absent or empty --out outside the live .drift directory. The caller must
provide any --trust-root from a protected source, not from the PR checkout. This
helper stages the inputs; the verifier still has to verify signed approvals. Pass
--head-trust-root to compare a proposed replacement (a missing file is a deletion).
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import tomllib


SCHEMA = "drift.base-authority/1"
OID_RE = re.compile(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?")
REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
CONFIG = ".drift/config.toml"
SIGNERS = "allowed_signers"
GIT_TIMEOUT = 30
REST_TIMEOUT = 10


class AuthorityError(Exception):
    """Authority could not be established."""


class GitUnavailable(AuthorityError):
    """Git could not supply an object; authenticated REST may supply it."""


def git(root: Path, *args: str, data: bytes | None = None,
        fetch_settings: tuple[str, ...] = (), local_only: bool = True) -> subprocess.CompletedProcess:
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1")
    if local_only:
        env["GIT_NO_LAZY_FETCH"] = "1"
    else:
        env.pop("GIT_NO_LAZY_FETCH", None)
    try:
        return subprocess.run(
            ["git", "-C", str(root), *fetch_settings, *args], input=data,
            capture_output=True, timeout=GIT_TIMEOUT, env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitUnavailable(f"git {args[0]} unavailable") from exc


def has_commit(root: Path, sha: str) -> bool:
    if git(root, "cat-file", "-e", f"{sha}^{{commit}}").returncode:
        return False
    resolved = git(root, "rev-parse", "--verify", f"{sha}^{{commit}}")
    # cat-file's commit peel alone also accepts annotated tags and abbreviations.
    return resolved.returncode == 0 and resolved.stdout.strip() == sha.encode("ascii")


def fetch_settings_for(root: Path, remote: str) -> tuple[str, ...]:
    # Git needs a promisor remote to hydrate the blobs omitted by the first fetch.
    if git(root, "remote", "get-url", "--", remote).returncode == 0:
        return ("-c", f"remote.{remote}.promisor=true")
    return (
        "-c", f"remote.drift-authority.url={remote}",
        "-c", "remote.drift-authority.promisor=true",
    )


def path_parts(path: object) -> tuple[str, ...]:
    if not isinstance(path, str) or "\\" in path or "\0" in path:
        raise AuthorityError("unsafe authority tree path")
    parts = tuple(path.split("/"))
    if any(part in {"", ".", ".."} or ":" in part for part in parts):
        raise AuthorityError("unsafe authority tree path")
    return parts


def selected(parts: tuple[str, ...], include_contracts: bool) -> bool:
    return parts in {(".drift", "config.toml"), (".drift", SIGNERS)} or (
        len(parts) == 3 and parts[0] == ".drift" and parts[2].endswith(".toml")
        and (parts[1] == "profiles" or (include_contracts and parts[1] == "contracts"))
    )


def git_authority(root: Path, sha: str, include_contracts: bool,
                  fetch_settings: tuple[str, ...] = ()) -> dict[str, bytes]:
    tree = git(root, "ls-tree", "-z", "-r", sha, "--", ".drift")
    if tree.returncode:
        raise GitUnavailable("git could not read the base .drift tree")
    entries = {}
    for row in tree.stdout.split(b"\0")[:-1]:
        metadata, raw_path = row.split(b"\t", 1)
        path = os.fsdecode(raw_path)
        if not path.startswith(".drift/") or not selected(path_parts(path), include_contracts):
            continue
        mode, kind, oid = metadata.split()
        if (mode, kind) != (b"100644", b"blob"):
            raise AuthorityError(f"non-regular authority file: {path!r}")
        entries[path] = oid
    if CONFIG not in entries:
        raise AuthorityError(f"base commit has no {CONFIG}")

    oids = dict.fromkeys(entries.values())
    batch = git(root, "cat-file", "--batch", data=b"\n".join(oids) + b"\n",
                fetch_settings=fetch_settings, local_only=not fetch_settings)
    if batch.returncode:
        raise GitUnavailable("git could not read the base authority blobs")
    blobs = {}
    stream = io.BytesIO(batch.stdout)
    for oid in oids:
        header = stream.readline().split()
        if len(header) != 3 or header[:2] != [oid, b"blob"] or not header[2].isdigit():
            raise GitUnavailable("git did not return an expected base authority blob")
        size = int(header[2])
        raw = stream.read(size)
        if len(raw) != size or stream.read(1) != b"\n":
            raise GitUnavailable("incomplete git authority blob")
        blobs[oid] = raw
    return {path: blobs[oid] for path, oid in entries.items()}


def is_rest_oid(value: object) -> bool:
    return isinstance(value, str) and len(value) == 40 and bool(OID_RE.fullmatch(value))


class RestAuthority:
    def __init__(self, api_url: str, repo: str, token_env: str):
        from urllib.parse import urlsplit
        from urllib.request import HTTPRedirectHandler, build_opener

        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                # Never pass the bearer token to a redirected destination.
                return None

        url = urlsplit(api_url)
        if not url.hostname or url.username or url.password or url.query or url.fragment:
            raise AuthorityError("invalid --rest-api-url")
        if url.scheme != "https" and not (
            url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"}
        ):
            raise AuthorityError("--rest-api-url must use HTTPS outside loopback")
        if not REPO_RE.fullmatch(repo) or any(p in {".", ".."} for p in repo.split("/")):
            raise AuthorityError("--repo must name an owner/repository")
        token = os.environ.get(token_env, "").strip()
        if not token:
            raise AuthorityError(f"REST fallback requires an authentication token in {token_env}")
        self.api = f"{api_url.rstrip('/')}/repos/{repo}/git"
        self.opener = build_opener(NoRedirect())
        self.headers = {"Accept": "application/vnd.github+json", "Authorization": f"Bearer {token}"}

    def get(self, resource: str, sha: str, query: str = "") -> dict:
        from urllib.request import Request

        request = Request(f"{self.api}/{resource}/{sha}{query}", headers=self.headers)
        try:
            with self.opener.open(request, timeout=REST_TIMEOUT) as response:
                body = json.load(response)
        except (OSError, ValueError) as exc:
            raise AuthorityError(f"could not read REST {resource} object {sha}") from exc
        if not isinstance(body, dict) or body.get("sha") != sha:
            raise AuthorityError(f"unexpected REST {resource} OID for {sha}")
        return body

    def tree(self, sha: str, recursive: bool = False) -> list:
        body = self.get("trees", sha, "?recursive=1" if recursive else "")
        entries = body.get("tree")
        if body.get("truncated", False) is not False or not isinstance(entries, list):
            raise AuthorityError("incomplete REST authority tree")
        if any(not isinstance(entry, dict) for entry in entries):
            raise AuthorityError("invalid REST authority tree entry")
        return entries

    def blob(self, sha: str) -> bytes:
        import base64

        body = self.get("blobs", sha)
        if body.get("encoding") != "base64" or not isinstance(body.get("content"), str):
            raise AuthorityError("REST authority blob has invalid encoding")
        try:
            raw = base64.b64decode(body["content"].replace("\n", "").replace("\r", ""), validate=True)
        except ValueError as exc:
            raise AuthorityError("REST authority blob has invalid base64") from exc
        digest = hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()
        if digest != sha:
            raise AuthorityError(f"REST authority blob OID mismatch for {sha}")
        return raw

    def acquire(self, sha: str, include_contracts: bool) -> dict[str, bytes]:
        commit = self.get("commits", sha)
        root = commit.get("tree")
        if not isinstance(root, dict) or not is_rest_oid(root.get("sha")):
            raise AuthorityError("invalid root tree in REST commit")
        drift = [entry for entry in self.tree(root["sha"]) if entry.get("path") == ".drift"]
        if len(drift) != 1 or (drift[0].get("type"), drift[0].get("mode")) != ("tree", "040000"):
            raise AuthorityError("REST commit has no regular .drift tree")
        if not is_rest_oid(drift[0].get("sha")):
            raise AuthorityError("invalid .drift tree OID")

        entries = {}
        seen = set()
        for entry in self.tree(drift[0]["sha"], recursive=True):
            parts = (".drift", *path_parts(entry.get("path")))
            path = "/".join(parts)
            oid = entry.get("sha")
            if path in seen or not is_rest_oid(oid):
                raise AuthorityError(f"invalid or duplicate REST tree entry: {path!r}")
            seen.add(path)
            kind_mode = (entry.get("type"), entry.get("mode"))
            if kind_mode == ("tree", "040000"):
                continue
            if kind_mode != ("blob", "100644"):
                raise AuthorityError(f"non-regular REST authority file: {path!r}")
            if selected(parts, include_contracts):
                entries[path] = oid
        if CONFIG not in entries:
            raise AuthorityError(f"base commit has no {CONFIG}")
        blobs = {oid: self.blob(oid) for oid in dict.fromkeys(entries.values())}
        return {path: blobs[oid] for path, oid in entries.items()}


def acquire(args: argparse.Namespace, sha: str) -> tuple[dict[str, bytes], str]:
    root = args.repo_root
    unavailable = None
    try:
        if has_commit(root, sha):
            return git_authority(root, sha, args.include_contracts), "local_catfile"
        if args.fetch_remote:
            settings = fetch_settings_for(root, args.fetch_remote)
            fetched = git(root, "fetch", "--no-tags", "--depth=1", "--filter=blob:none",
                          "--", args.fetch_remote, sha, fetch_settings=settings, local_only=False)
            if fetched.returncode == 0 and has_commit(root, sha):
                return (git_authority(root, sha, args.include_contracts, settings),
                        "shallow_blobless_fetch")
    except GitUnavailable as exc:
        unavailable = exc
    if args.rest_api_url and args.repo:
        rest = RestAuthority(args.rest_api_url, args.repo, args.github_token_env)
        return rest.acquire(sha, args.include_contracts), "rest_oid_verified"
    raise AuthorityError(f"base commit {sha} unavailable") from unavailable


def regular_bytes(path: Path) -> bytes | None:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(mode):
        raise AuthorityError(f"not a regular file: {path}")
    return path.read_bytes()


def external_signers(path: Path | None) -> bytes | None:
    if path is None or ".drift" in path.absolute().parts or ".drift" in path.resolve().parts:
        return None
    try:
        return regular_bytes(path)
    except AuthorityError:
        return None


def head_drift_file(root: Path, name: str) -> bytes | None:
    directory = root / ".drift"
    try:
        if not stat.S_ISDIR(directory.lstat().st_mode):
            return None
    except FileNotFoundError:
        return None
    try:
        return regular_bytes(directory / name)
    except AuthorityError:
        return None


def sha256(raw: bytes | None) -> str | None:
    return hashlib.sha256(raw).hexdigest() if raw is not None else None


def stage(out: Path, files: dict[str, bytes]) -> None:
    if out.is_symlink() or (out.exists() and (not out.is_dir() or any(out.iterdir()))):
        raise AuthorityError("--out must be absent or an empty directory")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".drift-authority-", dir=out.parent) as temp:
        staged = Path(temp)
        for path, raw in files.items():
            target = staged / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        os.replace(staged, out)


def report(args: argparse.Namespace) -> dict:
    sha = args.base_sha.lower()
    files, tier = acquire(args, sha)
    config = files[CONFIG]
    try:
        parsed = tomllib.loads(config.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise AuthorityError(f"invalid base {CONFIG}: {exc}") from exc
    policy = parsed.get("policy", {})
    signed_required = isinstance(policy, dict) and policy.get("require_signed_approval") is True
    external = external_signers(args.trust_root)
    signed = signed_required and bool(external and external.strip())
    if external is not None:
        files[SIGNERS] = external
    base_signers = external if args.trust_root is not None else files.get(f".drift/{SIGNERS}")
    if args.head_trust_root is not None:
        head_signers = external_signers(args.head_trust_root)
    elif args.trust_root is not None:
        head_signers = base_signers
    else:
        head_signers = head_drift_file(args.repo_root, SIGNERS)

    base_config_hash = sha256(config)
    head_config_hash = sha256(head_drift_file(args.repo_root, "config.toml"))
    base_signers_hash = sha256(base_signers)
    head_signers_hash = sha256(head_signers)
    change = base_config_hash != head_config_hash or base_signers_hash != head_signers_hash
    result = {
        "schema": SCHEMA, "base_sha": sha, "acquisition_tier": tier,
        "posture": "signed_protected" if signed else "unsigned_protected",
        "stops_a15": signed,
        "posture_note": (
            "signed base policy enforced against external trust root" if signed else
            "unsigned base policy cannot stop A15 self-approval of weakened contracts"
        ),
        "base_config_sha256": base_config_hash, "head_config_sha256": head_config_hash,
        "base_signers_sha256": base_signers_hash, "head_signers_sha256": head_signers_hash,
        "policy_change_proposed": change,
        "auto_merge_allowed": signed and not change,
        "authorizing_authority": "base_sha",
    }
    if ".drift" in args.out.resolve().parts:
        raise AuthorityError("--out must be outside .drift")
    stage(args.out, files)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path.cwd())
    parser.add_argument("--base-sha", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--fetch-remote")
    parser.add_argument("--rest-api-url")
    parser.add_argument("--repo")
    parser.add_argument("--github-token-env", default="GITHUB_TOKEN")
    parser.add_argument("--trust-root", type=Path)
    parser.add_argument("--head-trust-root", type=Path)
    parser.add_argument("--include-contracts", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if not OID_RE.fullmatch(args.base_sha):
        parser.error("--base-sha must be a full 40- or 64-character hexadecimal commit OID")
    if bool(args.rest_api_url) != bool(args.repo):
        parser.error("--rest-api-url and --repo must be supplied together")
    if not args.repo_root.is_dir():
        parser.error("--repo-root must be a directory")
    try:
        result = report(args)
    except (AuthorityError, OSError, ValueError) as exc:
        print(f"drift-base-authority: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(f"{result['base_sha']} ({result['acquisition_tier']}): {result['posture_note']}")
        if result["policy_change_proposed"]:
            print("Policy change proposed; evaluate under the base SHA. Auto-merge blocked.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

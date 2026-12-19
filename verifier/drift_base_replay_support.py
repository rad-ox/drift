#!/usr/bin/env python3
"""Git, overlay, output classification, and ack helpers for drift_base_replay.py (MIT License)."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import pathlib
import re
import shlex
import subprocess
import time
import tomllib
from typing import Any

SCHEMA = "drift.base-replay/1"
CACHE_VERSION = 2
OID_RE = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")
DEFAULT_TEST_GLOBS = (
    "test_*.py", "*_test.py", "*.test.js", "*.test.ts", "*.test.jsx", "*.test.tsx",
    "*.test.mjs", "*.test.cjs", "*.spec.js", "*.spec.ts", "*.spec.jsx", "*.spec.tsx",
    "*.spec.mjs", "*.spec.cjs", "*Test.java", "*Tests.java", "*_test.go", "*_test.rs", "*_test.v",
)
SCRUB_ENV_EXACT = frozenset((
    "GITHUB_TOKEN", "GH_TOKEN", "INPUT_GITHUB_TOKEN", "DRIFT_ACTIONS_TOKEN", "DRIFT_POST_TOKEN",
    "DRIFT_RELEASE_SSH_KEY", "DRIFT_TUF_TARGETS_KEY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN", "NPM_TOKEN", "NODE_AUTH_TOKEN", "PYPI_TOKEN", "TWINE_PASSWORD",
    "CARGO_REGISTRY_TOKEN", "SSH_AUTH_SOCK", "GIT_ASKPASS", "SSH_ASKPASS",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_RUNTIME_TOKEN",
))
SCRUB_ENV_SUBSTRS = ("TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "PRIVATE_KEY", "API_KEY")
UNCOMPARABLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("removed_api", re.compile(
        r"(?m)(?:^\s*(?:E\s+)?(?:ImportError|AttributeError):|cannot import name\b|"
        r"NoSuchMethodError|cannot find symbol|SyntaxError:[^\n]*does not provide an export named)", re.I)),
    ("missing_prerequisite", re.compile(
        r"(?m)(?:^\s*(?:E\s+)?(?:ModuleNotFoundError|OSError):[^\n]*(?:No module named|\.so|\.dylib|\.dll|cannot open shared object file)?|"
        r"Error \[ERR_MODULE_NOT_FOUND\]|Cannot find module\b|command not found\b|"
        r"cannot open shared object file|fatal error:[^\n]+\.h:\s*No such file)", re.I)),
    ("collection_error", re.compile(
        r"(?m)(?:^\s*(?:E\s+)?(?:SyntaxError|IndentationError):|^\s*ERROR collecting\b|"
        r"^\s*no tests ran\b|Compilation failed|error: failed to compile|\[build failed\]|"
        r"^[^\n]*\.go:\d+:\d+:\s*undefined:|^\s*[^\n]*\(\d+,\d+\):\s*error TS\d{4}:|\bTS\d{4}:)", re.I)),
)
_ASSERT_LINE_RE = re.compile(r"^\s*(?:E\s+)?AssertionError:", re.I)
_PREREQ_SKIP_RE = re.compile(
    r"not available|missing|prerequisite|NotImplementedError|cannot open|no such file|unsupported", re.I,
)
_GO_TEST_RE = re.compile(r"(?:^|\s|/)go\s+test(?:\s|$)")
_NODE_TEST_RE = re.compile(r"(?:^|\s|/)node\b[^\n]*\s--test(?:\s|$)")


def _is_valid_oid(val: str) -> bool:
    return bool(OID_RE.fullmatch(val.strip()))


def _scrubbed_test_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    src = os.environ if base_env is None else base_env
    return {
        k: v for k, v in src.items()
        if k not in SCRUB_ENV_EXACT and k.upper() not in SCRUB_ENV_EXACT
        and not any(tok in k.upper() for tok in SCRUB_ENV_SUBSTRS)
    }


def _is_test_path(rel_path: str, extra_globs: list[str] | None = None) -> bool:
    norm = rel_path.replace("\\", "/")
    base = norm.rsplit("/", 1)[-1]
    globs = tuple(extra_globs) if extra_globs else DEFAULT_TEST_GLOBS
    return any(fnmatch.fnmatch(base, g) or fnmatch.fnmatch(norm, g) for g in globs)


def _runner_bucket(rel_path: str) -> str:
    low = rel_path.replace("\\", "/").lower()
    if low.endswith(".py"):
        return "python"
    if low.endswith((".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")):
        return "js"
    if low.endswith(".go"):
        return "go"
    if low.endswith(".java"):
        return "java"
    if low.endswith(".rs"):
        return "rust"
    if low.endswith(".v"):
        return "v"
    return "default"


def _select_candidates(
    candidates: list[dict[str, str]],
    *,
    max_targets: int,
    max_files_per_runner: int,
) -> tuple[list[dict[str, str]], list[str]]:
    selected: list[dict[str, str]] = []
    omitted: list[str] = []
    per_runner: dict[str, int] = {}
    lim_total = max(1, max_targets)
    lim_runner = max(1, max_files_per_runner)
    for cand in candidates:
        bucket = _runner_bucket(cand["base_path"])
        if len(selected) >= lim_total or per_runner.get(bucket, 0) >= lim_runner:
            omitted.append(cand["base_path"])
            continue
        selected.append(cand)
        per_runner[bucket] = per_runner.get(bucket, 0) + 1
    return selected, omitted


def _git(
    repo_root: pathlib.Path,
    args: list[str],
    *,
    input_bytes: bytes | None = None,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", "-C", str(repo_root), *args], input=input_bytes, capture_output=True, timeout=timeout)


def _commit_exists(repo_root: pathlib.Path, sha: str) -> bool:
    return _git(repo_root, ["cat-file", "-e", f"{sha}^{{commit}}"]).returncode == 0


def ensure_base_commit(repo_root: pathlib.Path, base_sha: str, fetch_remote: str = "") -> tuple[bool, str]:
    if _commit_exists(repo_root, base_sha):
        return True, "local"
    if fetch_remote:
        r = _git(repo_root, ["fetch", "--no-tags", "--depth=1", "--filter=blob:none", fetch_remote, base_sha])
        if r.returncode == 0 and _commit_exists(repo_root, base_sha):
            return True, "shallow_fetch"
    return False, "missing_base"


def discover_changed_base_tests(
    repo_root: pathlib.Path, base_sha: str, head_sha: str, *, test_globs: list[str] | None = None,
) -> list[dict[str, str]]:
    r = _git(repo_root, ["diff", "--name-status", "-z", base_sha, head_sha])
    if r.returncode != 0:
        raise RuntimeError(f"git diff failed: {r.stderr.decode('utf-8', errors='replace').strip()}")
    tokens = [t.decode("utf-8", errors="surrogateescape") for t in r.stdout.split(b"\x00") if t]
    candidates: list[dict[str, str]] = []
    i = 0
    while i < len(tokens):
        status = tokens[i]
        i += 1
        if status.startswith(("R", "C")):
            if i + 1 >= len(tokens):
                break
            old_p, new_p = tokens[i], tokens[i + 1]
            i += 2
            if status.startswith("R") and _is_test_path(old_p, test_globs):
                candidates.append({"status": status, "base_path": old_p, "head_path": new_p})
        elif i < len(tokens):
            p = tokens[i]
            i += 1
            if status in ("M", "D") and _is_test_path(p, test_globs):
                candidates.append({"status": status, "base_path": p, "head_path": "" if status == "D" else p})
    candidates.sort(key=lambda item: item["base_path"])
    return candidates


def read_base_blobs_batch(repo_root: pathlib.Path, base_sha: str, paths: list[str]) -> dict[str, tuple[str, bytes]]:
    if not paths:
        return {}
    ls = _git(repo_root, ["ls-tree", "-z", "-r", base_sha, "--", *paths])
    if ls.returncode != 0:
        raise RuntimeError(f"git ls-tree failed: {ls.stderr.decode('utf-8', errors='replace').strip()}")
    oids: dict[str, str] = {}
    for entry in ls.stdout.split(b"\x00"):
        if b"\t" not in entry:
            continue
        meta, raw_path = entry.split(b"\t", 1)
        parts = meta.decode("ascii", errors="replace").split()
        if len(parts) >= 3 and parts[1] == "blob":
            oids[raw_path.decode("utf-8", errors="surrogateescape")] = parts[2]
    ordered = [(p, oids[p]) for p in paths if p in oids]
    if not ordered:
        return {}
    cat = _git(repo_root, ["cat-file", "--batch"], input_bytes="".join(f"{o}\n" for _, o in ordered).encode("ascii"))
    if cat.returncode != 0:
        raise RuntimeError(f"git cat-file --batch failed: {cat.stderr.decode('utf-8', errors='replace').strip()}")
    buf, pos, out = cat.stdout, 0, {}
    for rel_path, expected_oid in ordered:
        nl = buf.find(b"\n", pos)
        if nl < 0:
            raise RuntimeError("truncated git cat-file --batch header")
        hdr = buf[pos:nl].decode("ascii", errors="replace").split()
        pos = nl + 1
        if len(hdr) < 3 or hdr[1] == "missing":
            continue
        size = int(hdr[2])
        out[rel_path] = (expected_oid, buf[pos : pos + size])
        pos += size + 1
    return out


def _materialize_overlay_workspace(
    repo_root: pathlib.Path, overlay_root: pathlib.Path,
    blobs: dict[str, tuple[str, bytes]], remove_paths: list[str] | None = None,
) -> None:
    mutated = {p.replace("\\", "/") for p in blobs} | {p.replace("\\", "/") for p in (remove_paths or []) if p}
    parents = {"/".join(parts[:d]) for rel in mutated for parts in [rel.split("/")] for d in range(1, len(parts))}

    def _link_dir(src_dir: pathlib.Path, dst_dir: pathlib.Path, prefix: str) -> None:
        dst_dir.mkdir(parents=True, exist_ok=True)
        for child in sorted(src_dir.iterdir(), key=lambda p: p.name):
            if child.name == ".git":
                continue
            rel = f"{prefix}/{child.name}" if prefix else child.name
            if rel in mutated:
                continue
            dst_child = dst_dir / child.name
            if rel in parents and child.is_dir() and not child.is_symlink():
                _link_dir(child, dst_child, rel)
            else:
                os.symlink(child.resolve(), dst_child)

    _link_dir(repo_root, overlay_root, "")
    for rel, (_, content) in blobs.items():
        target = overlay_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)


def _extract_expectation(stdout: str, stderr: str) -> str:
    combined = (stdout + "\n" + stderr).splitlines()
    for idx, ln in enumerate(combined):
        s = ln.strip()
        if re.match(r"^not ok\b", s):
            details = []
            for sub in combined[idx + 1 : idx + 25]:
                st = sub.strip()
                if st.startswith(("expected:", "actual:", "operator:", "error:")):
                    details.append(st)
                elif st == "...":
                    break
            return re.sub(r"\s+", " ", f"{s} | {' '.join(details)}" if details else s)[:200]
    for idx, ln in enumerate(combined):
        if re.match(r"^\s*---\s+FAIL:\s+", ln):
            for sub in combined[max(0, idx - 12) : idx] + combined[idx + 1 : idx + 6]:
                st = sub.strip()
                if st and re.match(r"^[^:\s]+_test\.go:\d+:", st):
                    return re.sub(r"\s+", " ", f"{ln.strip()} | {st}")[:200]
    for pat in (
        re.compile(r"^\s*(?:E\s+)?(?:AssertionError:?|assert\b|Expected\b|Received\b|FAIL:?)\s*.*", re.I),
        re.compile(r".*(?:!=|==|expected .* got|toBe|toEqual).*", re.I),
    ):
        for ln in combined:
            s = ln.strip()
            if s and pat.match(s):
                return re.sub(r"\s+", " ", s)[:200]
    for ln in reversed(combined):
        if ln.strip():
            return re.sub(r"\s+", " ", ln.strip())[:200]
    return "assertion failed"


def _classify_uncomparable_output(rc: int, stdout: str, stderr: str) -> str:
    text = "\n".join(ln for ln in (stdout + "\n" + stderr).splitlines() if not _ASSERT_LINE_RE.match(ln))
    for reason, pat in UNCOMPARABLE_PATTERNS:
        if pat.search(text):
            return reason
    low = text.lower()
    if rc in (2, 4, 5) and any(k in low for k in ("pytest", "usage:", "collected 0 items", "no tests ran")):
        return "collection_error"
    return ""


def _zero_pass_reason(stdout: str, stderr: str) -> str:
    text = stdout + "\n" + stderr
    m_ran = re.search(r"Ran\s+(\d+)\s+tests?\b", text)
    if m_ran and int(m_ran.group(1)) == 0:
        return "no_tests_ran"
    if re.search(r"(?im)^\s*no tests ran\b|\bcollected 0 items\b", text):
        return "no_tests_ran"
    if "[no tests to run]" in text or re.search(r"(?i)testing:\s*warning:\s*no tests to run", text):
        return "no_tests_ran"
    if re.search(r"(?m)^#\s*tests\s+0\b", text):
        return "no_tests_ran"
    has_tap_pass_0 = bool(re.search(r"(?m)^#\s*pass\s+0\b", text))
    has_tap_skip_pos = bool(re.search(r"(?m)^#\s*skipped\s+[1-9]\d*\b", text))
    has_tap_fail_pos = bool(re.search(r"(?m)^#\s*fail\s+[1-9]\d*\b", text))
    if has_tap_pass_0 and not has_tap_skip_pos and not has_tap_fail_pos:
        return "no_tests_ran"
    zero_skipped = (
        (bool(re.search(r"\b[1-9]\d*\s+skipped\b", text)) and not re.search(r"\b[1-9]\d*\s+passed\b", text))
        or (has_tap_pass_0 and has_tap_skip_pos)
        or ("[no test files]" in text)
        or (bool(re.search(r"(?m)^---\s+SKIP:", text)) and not re.search(r"(?m)^---\s+PASS:", text))
    )
    m_skip = re.search(r"OK\s*\(skipped=(\d+)\)", text)
    if m_ran and m_skip:
        zero_skipped = int(m_ran.group(1)) > 0 and int(m_ran.group(1)) == int(m_skip.group(1))
    if not zero_skipped:
        return ""
    return "missing_prerequisite" if _PREREQ_SKIP_RE.search(text) else "all_skipped"


def _adapter_tag(cmd_template: str) -> str:
    if _GO_TEST_RE.search(cmd_template):
        return "go"
    if _NODE_TEST_RE.search(cmd_template):
        return "node"
    if re.search(r"\bpytest\b", cmd_template):
        return "pytest"
    if re.search(r"\bunittest\b", cmd_template):
        return "unittest"
    return "generic"


def _prepare_cmd(cmd_template: str, target_files: list[str]) -> str:
    tmpl, args = cmd_template, list(target_files)
    if _GO_TEST_RE.search(tmpl) and any(f.endswith("_test.go") for f in args):
        pkgs: list[str] = []
        for f in args:
            pkg = (f"./{d}" if (d := os.path.dirname(f.replace("\\", "/"))) else ".") if f.endswith("_test.go") else f
            if pkg not in pkgs:
                pkgs.append(pkg)
        args = pkgs
        if not re.search(r"(?:^|\s)-v(?:\s|$)", tmpl):
            tmpl = re.sub(r"(\bgo\s+test)\b", r"\1 -v", tmpl, count=1)
    elif _NODE_TEST_RE.search(tmpl) and "--test-reporter" not in tmpl:
        tmpl = re.sub(r"(--test)\b", r"\1 --test-reporter=tap", tmpl, count=1)
    quoted = " ".join(shlex.quote(f) for f in args)
    return tmpl.replace("{files}", quoted) if "{files}" in tmpl else (f"{tmpl} {quoted}".strip() if args else tmpl)


def _run_test_cmd(
    cmd_template: str, cwd: pathlib.Path, target_files: list[str], env: dict[str, str],
    timeout_s: float, *, extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    run_env = {
        **env, **(extra_env or {}), "PYTHONDONTWRITEBYTECODE": "1",
        "DRIFT_REPLAY_OVERLAY_DIR": str(cwd), "DRIFT_REPLAY_FILES": "\n".join(target_files),
    }
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            ["bash", "-lc", _prepare_cmd(cmd_template, target_files)],
            cwd=str(cwd), env=run_env, capture_output=True, text=True, timeout=max(0.5, timeout_s),
        )
        return {
            "rc": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr,
            "timed_out": False, "elapsed_ms": int((time.monotonic() - t0) * 1000),
        }
    except subprocess.TimeoutExpired as exc:
        out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return {
            "rc": 124, "stdout": out_s, "stderr": err_s,
            "timed_out": True, "elapsed_ms": int((time.monotonic() - t0) * 1000),
        }


def _env_digest(
    env: dict[str, str],
    cmd_template: str,
    *,
    adapter: str = "",
    version: int = CACHE_VERSION,
) -> str:
    ad = adapter or _adapter_tag(cmd_template)
    h = hashlib.sha256(f"v={version}\nadapter={ad}\ncmd={cmd_template}".encode("utf-8"))
    for k in ("PATH", "VIRTUAL_ENV", "PYTHONPATH", "NODE_ENV"):
        h.update(f"\n{k}={env.get(k, '')}".encode("utf-8"))
    return h.hexdigest()[:16]


def load_replay_acks(ack_path: pathlib.Path | None) -> tuple[list[dict[str, str]], list[str]]:
    if ack_path is None or not ack_path.is_file():
        return [], []
    try:
        doc = tomllib.loads(ack_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [], [f"invalid_replay_ack: {exc}"]
    raw = doc.get("ack")
    if not isinstance(raw, list):
        return [], []
    return [
        {k: str(item.get(k) or "").strip() for k in ("head_sha", "node", "expectation", "by", "reason")}
        for item in raw if isinstance(item, dict)
    ], []


def _match_ack(
    acks: list[dict[str, str]], *, head_sha: str, node: str, expectation: str, pr_author: str,
) -> tuple[dict[str, str] | None, str]:
    author_norm = pr_author.strip().lower()
    saw_self = saw_unknown = False
    for a in acks:
        if a["node"] != node or a["head_sha"].lower() != head_sha.lower() or not a["expectation"] or a["expectation"] != expectation:
            continue
        if not author_norm:
            saw_unknown = True
            continue
        by_norm = a["by"].strip().lower()
        if not by_norm or by_norm == author_norm:
            saw_self = True
            continue
        return a, ""
    if saw_unknown:
        return None, "replay.unknown_author_ack_rejected"
    return (None, "replay.self_ack_rejected") if saw_self else (None, "")


def _read_github_event(event_path: pathlib.Path | None) -> tuple[str, str, str]:
    if event_path is None or not event_path.is_file():
        return "", "", ""
    try:
        doc = json.loads(event_path.read_text(encoding="utf-8"))
    except Exception:
        return "", "", ""
    pr = doc.get("pull_request") if isinstance(doc, dict) else None
    if not isinstance(pr, dict):
        return "", "", ""
    return (
        str((pr.get("base") or {}).get("sha") or "").strip(),
        str((pr.get("head") or {}).get("sha") or "").strip(),
        str((pr.get("user") or {}).get("login") or "").strip(),
    )

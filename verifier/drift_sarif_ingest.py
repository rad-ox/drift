#!/usr/bin/env python3
"""Convert SARIF 2.1.0 to DRIFT security receipts (MIT License).

Run from the source root. Use an output directory with a single writer;
publication never exposes a partially populated new generation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit


MAX_SARIF_BYTES = 32 * 1024 * 1024
MAX_JSON_DEPTH = 64
SEC_CATEGORIES = ("sast", "policy")
SNAPSHOT_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
SHA256_REF_RE = re.compile(r"sha256:[0-9a-f]{64}")
DIGEST_RE = re.compile(r"dr2b:sha256:[0-9a-f]{64}")
ID_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")
LEVELS = {"note": 1, "warning": 2, "error": 3}
KINDS = ("fail", "pass", "open", "review", "notApplicable", "informational")


def canonical_json(obj: Any) -> str:
    # Policy object keys are ASCII, and the values contain no numbers.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _decode_no_dup_keys(text: str) -> Any:
    depth, in_string, escaped = 0, False, False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError(f"JSON nesting exceeds {MAX_JSON_DEPTH}")
        elif ch in "}]":
            depth = max(0, depth - 1)

    def object_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ValueError("duplicate JSON object key")
            out[key] = value
        return out

    def reject_constant(_: str) -> Any:
        raise ValueError("non-finite JSON number")

    def finite_float(token: str) -> float:
        number = float(token)
        if not math.isfinite(number):
            reject_constant(token)
        return number

    return json.loads(text, object_pairs_hook=object_hook, parse_constant=reject_constant,
                      parse_float=finite_float)


def _object(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be an object")
    return value


def _objects(doc: dict[str, Any], field: str) -> list[dict[str, Any]]:
    items = doc.get(field, [])
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise ValueError(f"{field} must be an array of objects")
    return items


def _string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or CONTROL_RE.search(value):
        raise ValueError(f"{field} must be a non-empty string without control characters")
    return value


def _matches(value: Any, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _read_sarif(path: Path) -> list[dict[str, Any]]:
    if not path.is_file() or path.stat().st_size > MAX_SARIF_BYTES:
        raise ValueError(f"SARIF must be a regular file of at most {MAX_SARIF_BYTES} bytes")
    with path.open("rb") as stream:
        data = stream.read(MAX_SARIF_BYTES + 1)
    if len(data) > MAX_SARIF_BYTES:
        raise ValueError(f"SARIF exceeds {MAX_SARIF_BYTES} bytes")
    doc = _object(_decode_no_dup_keys(data.decode("utf-8")), "SARIF")
    if doc.get("version") != "2.1.0" or not (runs := _objects(doc, "runs")):
        raise ValueError("SARIF requires version 2.1.0 and non-empty runs")
    return runs


def _relative_path(raw: str, *, root: Path | None = None, directory: bool = False) -> str:
    """Normalize a path without consulting the filesystem or removing '..'."""
    path = raw.replace("\\", "/")
    if CONTROL_RE.search(path) or ":" in path or path.startswith("//") or ".." in path.split("/"):
        raise ValueError("unsafe path")
    if path.startswith("/"):
        if root is None:
            raise ValueError("expected a relative path")
        try:
            path = Path(path).relative_to(root).as_posix()
        except ValueError:
            raise ValueError("file URI is outside the source root") from None
    while path.startswith("./"):
        path = path[2:]
    if directory:
        path = path.rstrip("/")
        if path in ("", "."):
            return ""
    if not path or path.strip() != path or any(p in ("", ".", "..") for p in path.split("/")):
        raise ValueError("invalid relative path")
    return path


def _scope_entry(value: Any) -> str:
    scope = _string(value, "scope entry").strip().replace("\\", "/")
    path, sep, anchor = scope.partition("#")
    if "://" in scope or not (base := _relative_path(path, directory=True)):
        raise ValueError("invalid scope entry")
    return base + sep + anchor


def _scope_list(value: Any, field: str) -> list[str]:
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{field} must be a list of relative paths or globs")
    return sorted({_scope_entry(entry) for entry in value})


def _literal_uri(value: Any, root: Path, *, directory: bool = False) -> tuple[str, bool]:
    uri = _string(value, "artifact URI")
    if uri.strip() != uri or "#" in uri or "?" in uri or re.search(r"%(?![0-9a-fA-F]{2})", uri):
        raise ValueError("invalid artifact URI")
    parsed = urlsplit(uri.replace("\\", "/"))
    if (parsed.scheme not in ("", "file") or uri.replace("\\", "/").startswith("//")
            or (parsed.netloc and (parsed.scheme != "file" or parsed.netloc.lower() != "localhost"))):
        raise ValueError("external or unsafe artifact URI")
    if not parsed.path:
        raise ValueError("missing artifact URI path")
    path = unquote(parsed.path, errors="strict").replace("\\", "/")
    if "*" in path or "#" in path:
        raise ValueError("artifact path cannot be represented literally in covered_scope")
    absolute = path.startswith("/")
    if not parsed.scheme and absolute:
        raise ValueError("absolute artifact paths require a local file URI")
    return _relative_path(path, root=root if parsed.scheme else None, directory=directory), absolute


def _uri_bases(run: dict[str, Any], root: Path) -> dict[str, str]:
    raw = _object(run.get("originalUriBaseIds", {}), "originalUriBaseIds")
    bases: dict[str, str] = {}

    def resolve(base_id: str, chain: set[str]) -> str:
        if base_id in bases:
            return bases[base_id]
        if base_id in chain or len(chain) >= MAX_JSON_DEPTH or base_id not in raw:
            raise ValueError("unknown, cyclic or excessively nested uriBaseId")
        base = _object(raw[base_id], "URI base")
        path, absolute = _literal_uri(base.get("uri"), root, directory=True)
        if "uriBaseId" in base:
            parent = resolve(_string(base["uriBaseId"], "uriBaseId"), chain | {base_id})
            if not absolute:
                path = "/".join(filter(None, (parent, path)))
        bases[base_id] = path
        return path

    for base_id in raw:
        resolve(base_id, set())
    return bases


def _finding_paths(result: dict[str, Any], bases: dict[str, str], root: Path) -> list[str]:
    paths = set()
    for location in _objects(result, "locations"):
        physical = _object(location.get("physicalLocation", {}), "physicalLocation")
        artifact = _object(physical.get("artifactLocation", {}), "artifactLocation")
        base = ""
        if "uriBaseId" in artifact:
            base_id = _string(artifact["uriBaseId"], "uriBaseId")
            if base_id not in bases:
                raise ValueError("unknown uriBaseId")
            base = bases[base_id]
        if "uri" in artifact:
            path, absolute = _literal_uri(artifact["uri"], root)
            paths.add(f"{base}/{path}" if base and not absolute else path)
    return sorted(paths)


def _rule_levels(run: dict[str, Any]) -> dict[str, str]:
    tool = _object(run.get("tool", {}), "tool")
    levels: dict[str, str] = {}
    for component in [_object(tool.get("driver", {}), "tool.driver"), *_objects(tool, "extensions")]:
        for rule in _objects(component, "rules"):
            rule_id = _string(rule.get("id"), "rule.id")
            config = _object(rule.get("defaultConfiguration", {}), "defaultConfiguration")
            level = _string(config.get("level", "warning"), "rule level")
            # A bare ruleId can be shared by multiple components. Do not let a
            # lower-severity default override a potentially blocking default.
            if rule_id not in levels or LEVELS.get(level, 4) > LEVELS.get(levels[rule_id], 4):
                levels[rule_id] = level
    return levels


def _scan(runs: list[dict[str, Any]], root: Path, mode: str, fail_on: str,
          assert_execution_successful: bool) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings, degraded = [], []
    for run_idx, run in enumerate(runs):
        invocations = _objects(run, "invocations")
        reasons = set()
        if mode == "verified" and not invocations and not assert_execution_successful:
            reasons.add("invocation_missing")
        for invocation in invocations:
            if invocation.get("executionSuccessful") is not True:
                reasons.add("invocation_failed")
            for key in ("toolExecutionNotifications", "toolConfigurationNotifications"):
                for notification in _objects(invocation, key):
                    if _string(notification.get("level", "warning"), "notification level") == "error":
                        reasons.add("tool_execution_error")
        if reasons:
            degraded.append({"run": run_idx, "reasons": sorted(reasons)})
        rules, bases = _rule_levels(run), _uri_bases(run, root)
        for idx, result in enumerate(_objects(run, "results")):
            kind = result.get("kind", "fail")
            if kind not in KINDS:
                raise ValueError("invalid result kind")
            rule_id = _string(result["ruleId"], "ruleId") if "ruleId" in result else ""
            level = _string(result.get("level", rules.get(rule_id, "warning")), "result level")
            suppressed = bool(_objects(result, "suppressions"))
            paths = _finding_paths(result, bases, root)
            if suppressed or (kind == "fail" and LEVELS.get(level, 4) >= LEVELS[fail_on]):
                findings.append({"run": run_idx, "result": idx, "paths": paths,
                                 "level": level if level in LEVELS else "unknown", "suppressed": suppressed})
    return findings, degraded


def _wild_token(pattern: str, text: str) -> bool:
    # Match the verifier's '*' semantics (not fnmatch's '?' or '[]').
    if "*" not in pattern:
        return pattern == text
    parts = pattern.split("*")
    pos, end = len(parts[0]), len(text) - len(parts[-1])
    if pos > end or not text.startswith(parts[0]) or not text.endswith(parts[-1]):
        return False
    for part in filter(None, parts[1:-1]):
        idx = text.find(part, pos, end)
        if idx < 0:
            return False
        pos = idx + len(part)
    return True


def _covers_file(scope: str, path: str) -> bool:
    scope = scope.split("#", 1)[0]
    if scope in (path, "*", "**") or ("*" not in scope and path.startswith(scope + "/")):
        return True
    pattern, segments = scope.split("/"), path.split("/")
    pi = si = 0
    star = restart = -1
    while si < len(segments):
        if pi < len(pattern) and pattern[pi] == "**":
            star, restart, pi = pi, si, pi + 1
        elif pi < len(pattern) and _wild_token(pattern[pi], segments[si]):
            pi, si = pi + 1, si + 1
        elif star >= 0:
            restart += 1
            si, pi = restart, star + 1
        else:
            return False
    return all(token == "**" for token in pattern[pi:])


def _load_views(directory: Path) -> tuple[dict[str, Any], list[dict[str, str]]]:
    views, skipped, seen = {}, [], set()
    if not directory.is_dir():
        raise ValueError("--resolved must be a directory")
    for file in sorted(directory.iterdir()):
        if file.name.startswith(".") or file.suffix != ".json" or not file.is_file():
            continue
        doc = _decode_no_dup_keys(file.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or not (
            "id" in doc and "digest" in doc
            or doc.get("drift") == "0.3" and ("id" in doc or "cases" in doc)
        ):
            continue
        cid, digest = doc.get("id"), doc.get("digest")
        if not _matches(cid, ID_RE) or not _matches(digest, DIGEST_RE) or cid in seen:
            raise ValueError("invalid or duplicate resolved contract id/digest")
        seen.add(cid)
        scope = _object(doc.get("scope", {}), "scope")
        code = scope["code"] if "code" in scope else _object(doc.get("bind", {}), "bind").get("code", [])
        scopes = _scope_list(code, "scope.code")
        cases = sorted(case for case, body in _object(doc.get("cases", {}), "cases").items()
                       if isinstance(body, dict) and "status" not in body)
        if not all(_matches(case, ID_RE) for case in cases):
            raise ValueError("invalid active case id")
        if not scopes or not cases:
            skipped.append({"contract": cid, "reason": "empty_scope" if not scopes else "no_active_cases"})
        else:
            views[cid] = (digest, scopes, cases)
    return views, skipped


def _attribute(views: dict[str, Any], findings: list[dict[str, Any]]) -> tuple[dict[str, set[str]], list[dict[str, Any]]]:
    matched: dict[str, set[str]] = {cid: set() for cid in views}
    unowned, owners = [], {}
    for finding in findings:
        unmatched = []
        for path in finding["paths"]:
            if path not in owners:
                owners[path] = [cid for cid, (_, scopes, _) in views.items()
                                if any(_covers_file(scope, path) for scope in scopes)]
            for cid in owners[path]:
                matched[cid].add(path)
            if not owners[path]:
                unmatched.append(path)
        if unmatched or not finding["paths"]:
            unowned.append({**finding, "paths": unmatched, "unlocated": not finding["paths"]})
    return matched, unowned


def _sha256_file(path: Path) -> str:
    if not path.is_file():
        raise ValueError("tool and ruleset inputs must be regular files")
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def _shards(out: Path, suffix: str) -> list[Path]:
    return [path for path in out.iterdir() if path.name.endswith(suffix)
            and ID_RE.fullmatch(path.name[:-len(suffix)])]


def _publish(out: Path, suffix: str, receipts: dict[str, Any]) -> None:
    """Publish a staged generation with directory renames, not visible shard writes.

    Portable directory renames need a brief absent-directory interval when
    replacing an existing generation. Keep other producers' files unchanged.
    """
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".sarif-ingest-stage-", dir=out.parent) as stage:
        staged = Path(stage)
        for name, receipt in receipts.items():
            (staged / name).write_text(canonical_json(receipt) + "\n", encoding="utf-8")
        if not out.exists():
            staged.replace(out)
            return
        retired = Path(tempfile.mkdtemp(prefix=".sarif-ingest-retired-", dir=out.parent))
        try:
            out.replace(retired)
        except OSError:
            retired.rmdir()
            raise
        ready = False
        try:
            for old in _shards(retired, suffix):
                old.unlink()
            for file in staged.iterdir():
                file.replace(retired / file.name)
            ready = True
        except BaseException:
            # Do not publish a partial set. If cleanup itself fails, leave
            # the directory retired rather than restoring suspect evidence.
            try:
                for shard in _shards(retired, suffix):
                    shard.unlink()
                ready = True
            except OSError as exc:
                raise OSError(f"could not clear shards; directory retained at {retired}") from exc
            raise
        finally:
            if ready:
                try:
                    retired.replace(out)
                except OSError as exc:
                    raise OSError(f"could not publish output; directory retained at {retired}") from exc


def _write_lock_entry(path: Path, lock: dict[str, Any]) -> None:
    with tempfile.TemporaryDirectory(prefix=".sarif-ingest-lock-", dir=path.parent) as stage:
        temp = Path(stage) / "entry"
        temp.write_text(canonical_json(lock) + "\n", encoding="utf-8")
        temp.replace(path)


def ingest_sarif(
    sarif: Path, resolved: Path, out: Path, *, mode: str, category: str, tool: str,
    ruleset: list[Path], code_snapshot: str, fail_on: str, unowned: str,
    tool_bin: Path | None = None, tool_ref: str | None = None,
    suppressions: str = "fail", covered_scope: list[str] | None = None,
    assert_execution_successful: bool = False, subject_ref: str | None = None,
    artifact_ref: str | None = None, emit_lock_entry: Path | None = None,
) -> dict[str, Any]:
    """Validate inputs, replace this category/tool's shards, and return a summary."""
    if category not in SEC_CATEGORIES:
        raise ValueError("unsupported category: SARIF ingest supports only sast and policy (not deps or fuzz)")
    tool = _string(tool, "--tool")
    if tool.strip() != tool or any(char in tool for char in ":/\\"):
        raise ValueError("--tool must be trimmed and contain no colon or path separators")
    suffix = f".{category}.{tool}.security.json"
    root = Path.cwd()
    if out.is_symlink():
        raise ValueError("--out must not be a symlink")
    out = out.resolve()
    if out == root or out in root.parents or (out.exists() and not out.is_dir()):
        raise ValueError("--out must be a directory that does not contain the working directory")
    if out.is_dir() and _shards(out, suffix):
        # Revoke the previous generation before any fallible input reads.
        _publish(out, suffix, {})

    if mode not in ("verified", "findings-only") or fail_on not in LEVELS or unowned not in ("fail", "report"):
        raise ValueError("invalid mode, fail-on or unowned policy")
    if suppressions != "fail":
        raise ValueError("--suppressions must be fail")
    if not _matches(code_snapshot, SNAPSHOT_RE):
        raise ValueError("--code-snapshot must be bare lowercase 40- or 64-hex")
    if (tool_bin is None) == (tool_ref is None):
        raise ValueError("supply exactly one of --tool-bin or --tool-ref")
    for field, ref in (("tool", tool_ref), ("subject", subject_ref), ("artifact", artifact_ref)):
        if ref is not None and not _matches(ref, SHA256_REF_RE):
            raise ValueError(f"--{field}-ref must be sha256:<64 lowercase hex>")
    if not ruleset:
        raise ValueError("--ruleset requires at least one file")
    coverage = _scope_list(covered_scope, "--covered-scope") if covered_scope is not None else []
    if mode == "verified" and not coverage:
        raise ValueError("--covered-scope is required in verified mode")
    if mode == "findings-only" and covered_scope is not None:
        raise ValueError("--covered-scope is forbidden in findings-only mode")

    runs = _read_sarif(sarif)
    views, skipped = _load_views(resolved)
    findings, degraded = _scan(runs, root, mode, fail_on, assert_execution_successful)
    matched, unowned_findings = _attribute(views, findings)
    policy = {
        "category": category, "converter_ref": _sha256_file(Path(__file__)), "fail_on": fail_on,
        "mode": mode, "ruleset_digests": sorted((path.name, _sha256_file(path)) for path in ruleset),
        "schema": "drift.sarif-ingest-policy/1", "suppressions": suppressions, "tool": tool,
    }
    pins = {
        "tool_ref": _sha256_file(tool_bin) if tool_bin is not None else tool_ref,
        "ruleset_ref": "sha256:" + hashlib.sha256(canonical_json(policy).encode("utf-8")).hexdigest(),
    }
    common = {"kind": "security_check", "category": category, "tool": tool,
              "code_snapshot": code_snapshot, **pins}
    for field, ref in (("subject_ref", subject_ref), ("artifact_ref", artifact_ref)):
        if ref is not None:
            common[field] = ref
    receipts, contracts = {}, []
    for cid, (digest, _, cases) in sorted(views.items()):
        paths = sorted(matched[cid])
        if paths:
            outcome = "violated"
        elif mode == "findings-only" or degraded:
            outcome = "inconclusive"
        else:
            outcome = "passed"
        cov = coverage if mode == "verified" else paths
        name = f"{cid}{suffix}" if cov else None
        if name is not None:
            receipts[name] = {**common, "contract": cid, "digest": digest, "cases": cases,
                              "covered_scope": cov, "outcome": outcome}
        contracts.append({"contract": cid, "outcome": outcome, "receipt": name})

    lock_entry = {f"{category}:{tool}": pins}
    if emit_lock_entry is not None and emit_lock_entry != Path("-"):
        if emit_lock_entry.name.endswith(".security.json"):
            raise ValueError("--emit-lock-entry must not name a security receipt")
        _write_lock_entry(emit_lock_entry, lock_entry)
    _publish(out, suffix, receipts)
    blocked = (mode == "verified" and any(c["outcome"] != "passed" for c in contracts)
               or mode == "findings-only" and bool(findings)
               or unowned == "fail" and bool(unowned_findings))
    return {"ok": not blocked, "contracts": contracts, "skipped_contracts": skipped,
            "finding_count": len(findings), "unowned_count": len(unowned_findings),
            "unowned_findings": unowned_findings, "degraded_runs": degraded, "lock_entry": lock_entry}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("--sarif", "--resolved", "--out"):
        parser.add_argument(flag, type=Path, required=True)
    parser.add_argument("--mode", required=True, metavar="{verified,findings-only}")
    parser.add_argument("--category", required=True, metavar="{sast,policy}")
    parser.add_argument("--tool", required=True)
    tool = parser.add_mutually_exclusive_group(required=True)
    tool.add_argument("--tool-bin", type=Path)
    tool.add_argument("--tool-ref")
    parser.add_argument("--ruleset", type=Path, nargs="+", required=True)
    parser.add_argument("--code-snapshot", required=True)
    parser.add_argument("--fail-on", required=True, metavar="{error,warning,note}")
    parser.add_argument("--suppressions", default="fail", metavar="fail")
    parser.add_argument("--unowned", required=True, metavar="{fail,report}")
    parser.add_argument("--covered-scope", nargs="+")
    parser.add_argument("--assert-execution-successful", action="store_true")
    parser.add_argument("--subject-ref")
    parser.add_argument("--artifact-ref")
    parser.add_argument("--emit-lock-entry", type=Path, help="write lock entry to FILE, or '-' for stdout")
    parser.add_argument("--json", action="store_true")
    args = vars(parser.parse_args(argv))
    as_json = args.pop("json")
    try:
        summary = ingest_sarif(**args)
    except (ValueError, OSError) as exc:
        if as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        else:
            print(f"drift_sarif_ingest: {exc}", file=sys.stderr)
        return 2
    if as_json:
        print(json.dumps(summary, sort_keys=True))
    else:
        emitted = sum(c["receipt"] is not None for c in summary["contracts"])
        print(f"drift_sarif_ingest: {emitted} receipts, {summary['finding_count']} findings, "
              f"{summary['unowned_count']} unowned", file=sys.stderr)
        for key in ("unowned_findings", "degraded_runs", "skipped_contracts"):
            if summary[key]:
                print(f"{key}: {json.dumps(summary[key], sort_keys=True)}", file=sys.stderr)
        if args["emit_lock_entry"] == Path("-"):
            print(canonical_json(summary["lock_entry"]))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

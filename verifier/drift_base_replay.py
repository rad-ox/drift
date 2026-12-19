#!/usr/bin/env python3
"""Zero-TOML Base-Tests Replay companion (`drift.base-replay/1`, MIT License)."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import pathlib
import sys
import tarfile
import tempfile
import time
from typing import Any

_HERE = str(pathlib.Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from drift_base_replay_support import (  # noqa: E402
    CACHE_VERSION,
    DEFAULT_TEST_GLOBS,
    OID_RE,
    SCHEMA,
    SCRUB_ENV_EXACT,
    SCRUB_ENV_SUBSTRS,
    UNCOMPARABLE_PATTERNS,
    _GO_TEST_RE,
    _NODE_TEST_RE,
    _adapter_tag,
    _classify_uncomparable_output,
    _commit_exists,
    _env_digest,
    _extract_expectation,
    _git,
    _is_test_path,
    _is_valid_oid,
    _match_ack,
    _materialize_overlay_workspace,
    _prepare_cmd,
    _read_github_event,
    _run_test_cmd,
    _runner_bucket,
    _scrubbed_test_env,
    _select_candidates,
    _zero_pass_reason,
    discover_changed_base_tests,
    ensure_base_commit,
    load_replay_acks,
    read_base_blobs_batch,
)

__all__ = [
    "CACHE_VERSION",
    "DEFAULT_TEST_GLOBS",
    "OID_RE",
    "SCHEMA",
    "SCRUB_ENV_EXACT",
    "SCRUB_ENV_SUBSTRS",
    "UNCOMPARABLE_PATTERNS",
    "_adapter_tag",
    "_classify_uncomparable_output",
    "_commit_exists",
    "_env_digest",
    "_extract_expectation",
    "_is_test_path",
    "_is_valid_oid",
    "_match_ack",
    "_materialize_overlay_workspace",
    "_prepare_cmd",
    "_read_github_event",
    "_run_test_cmd",
    "_runner_bucket",
    "_scrubbed_test_env",
    "_select_candidates",
    "_zero_pass_reason",
    "discover_changed_base_tests",
    "ensure_base_commit",
    "load_replay_acks",
    "main",
    "read_base_blobs_batch",
    "run_base_replay",
]

_VALID_BASE_CHECK_STATES = frozenset(("base_unchecked", "passed", "failed_base", "flaky_base", "timeout"))


def _replay_result(
    *, ok: bool, state: str, base_sha: str, head_sha: str, base_source: str,
    overlaid_blobs: dict[str, str] | None = None, broken_tests: list[dict[str, Any]] | None = None,
    acked_tests: list[dict[str, Any]] | None = None, exhausted: list[str] | None = None,
    reasons: list[str] | None = None,
    candidates: int = 0, selected_files: int = 0, executed_files: int = 0,
    omitted_files: int = 0, base_check_state: str = "base_unchecked",
) -> dict[str, Any]:
    return {
        "schema": SCHEMA, "ok": ok, "state": state, "base_sha": base_sha, "head_sha": head_sha,
        "base_source": base_source, "base_check_state": base_check_state,
        "candidates": candidates, "selected_files": selected_files,
        "executed_files": executed_files, "omitted_files": omitted_files,
        "overlaid_blobs": overlaid_blobs or {},
        "broken_tests": broken_tests or [], "acked_tests": acked_tests or [],
        "budget_exhausted_targets": exhausted or [], "reasons": sorted(set(reasons or [])),
    }


def _check_base_on_pin(
    repo_root: pathlib.Path,
    *,
    base_sha: str,
    base_paths: list[str],
    base_check_cmd: str,
    clean_env: dict[str, str],
    cache_dir: pathlib.Path | None,
    rem_fn,
) -> tuple[str, str]:
    adapter = _adapter_tag(base_check_cmd)
    paths_sig = hashlib.sha256("\n".join(sorted(base_paths)).encode("utf-8")).hexdigest()[:12]
    digest = _env_digest(clean_env, base_check_cmd, adapter=adapter, version=CACHE_VERSION)
    cache_path = (cache_dir / f"{base_sha}_{paths_sig}_{digest}.json") if cache_dir else None
    if cache_path and cache_path.is_file():
        try:
            cdoc = json.loads(cache_path.read_text(encoding="utf-8"))
            st = cdoc.get("state") if isinstance(cdoc, dict) else None
            if (
                isinstance(cdoc, dict)
                and cdoc.get("version") == CACHE_VERSION
                and cdoc.get("adapter") == adapter
                and cdoc.get("cmd") == base_check_cmd
                and st in ("passed", "failed_base", "flaky_base")
            ):
                return str(st), str(cdoc.get("reason") or ("" if st == "passed" else st))
        except Exception:
            pass

    if rem_fn() <= 0.5:
        return "timeout", "timeout"
    with tempfile.TemporaryDirectory(prefix="drift-base-pin-") as btd:
        base_root = pathlib.Path(btd) / "base"
        base_root.mkdir(parents=True)
        arc = _git(repo_root, ["archive", "--format=tar", base_sha])
        if arc.returncode != 0:
            return "failed_base", "missing_base"
        with tarfile.open(fileobj=io.BytesIO(arc.stdout), mode="r:") as tf:
            tf.extractall(base_root)
        for dep in (".venv", "venv", "node_modules"):
            src_dep, dst_dep = repo_root / dep, base_root / dep
            if src_dep.exists() and not dst_dep.exists():
                os.symlink(src_dep.resolve(), dst_dep)
        r1 = _run_test_cmd(
            base_check_cmd, base_root, base_paths, clean_env, rem_fn(),
            extra_env={"DRIFT_REPLAY_BASE_SHA": base_sha},
        )
        if r1["timed_out"]:
            return "timeout", "timeout"
        if r1["rc"] == 0:
            zp1 = _zero_pass_reason(r1["stdout"], r1["stderr"])
            if zp1:
                state, reason = "failed_base", zp1
            else:
                state, reason = "passed", ""
        else:
            if rem_fn() <= 0.5:
                return "timeout", "timeout"
            r2 = _run_test_cmd(
                base_check_cmd, base_root, base_paths, clean_env, rem_fn(),
                extra_env={"DRIFT_REPLAY_BASE_SHA": base_sha},
            )
            if r2["timed_out"]:
                return "timeout", "timeout"
            if r2["rc"] == 0 and not _zero_pass_reason(r2["stdout"], r2["stderr"]):
                state, reason = "flaky_base", "flaky_base"
            else:
                state, reason = "failed_base", "failed_base"

    if cache_path and state in ("passed", "failed_base", "flaky_base"):
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(
            json.dumps({
                "version": CACHE_VERSION,
                "adapter": adapter,
                "cmd": base_check_cmd,
                "base_sha": base_sha,
                "paths": sorted(base_paths),
                "state": state,
                "reason": reason,
                "ok": state == "passed",
            }) + "\n",
            encoding="utf-8",
        )
    return state, reason


def run_base_replay(
    repo_root: pathlib.Path, *, base_sha: str, head_sha: str, test_cmd: str,
    fetch_remote: str = "", pr_author: str = "", ack_file: pathlib.Path | None = None,
    cache_dir: pathlib.Path | None = None, base_check_cmd: str = "",
    test_globs: list[str] | None = None, max_targets: int = 10,
    max_files_per_runner: int = 2, timeout_s: float = 60.0,
) -> dict[str, Any]:
    start_ts, clean_env = time.monotonic(), _scrubbed_test_env()

    base_ok, base_src = ensure_base_commit(repo_root, base_sha, fetch_remote=fetch_remote)
    if not base_ok:
        return _replay_result(
            ok=False, state="uncomparable", base_sha=base_sha, head_sha=head_sha,
            base_source=base_src, reasons=["missing_base"],
        )

    candidates = discover_changed_base_tests(repo_root, base_sha, head_sha, test_globs=test_globs)
    if not candidates:
        return _replay_result(
            ok=True, state="green", base_sha=base_sha, head_sha=head_sha,
            base_source=base_src,
        )

    selected, exhausted = _select_candidates(
        candidates, max_targets=max_targets, max_files_per_runner=max_files_per_runner,
    )
    base_paths = [c["base_path"] for c in selected]
    blobs = read_base_blobs_batch(repo_root, base_sha, base_paths)
    acks, ack_errs = load_replay_acks(ack_file)
    reasons: list[str] = list(ack_errs) + (["budget_exhausted"] if exhausted else [])
    base_check_state = "base_unchecked"
    executed_oids: dict[str, str] = {}

    def _finish(
        ok: bool,
        state: str,
        extra: list[str],
        broken: list[dict[str, Any]] | None = None,
        acked: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        return _replay_result(
            ok=ok, state=state, base_sha=base_sha, head_sha=head_sha, base_source=base_src,
            overlaid_blobs=dict(sorted(executed_oids.items())), broken_tests=broken, acked_tests=acked,
            exhausted=exhausted, reasons=[*reasons, *extra],
            candidates=len(candidates), selected_files=len(selected),
            executed_files=len(executed_oids), omitted_files=len(exhausted),
            base_check_state=base_check_state,
        )

    def _rem() -> float:
        return timeout_s - (time.monotonic() - start_ts)

    # 1. Head-on-head control for modified/renamed test files
    head_existing = [c["head_path"] for c in selected if c["head_path"] and (repo_root / c["head_path"]).is_file()]
    if head_existing:
        if _rem() <= 0.5:
            return _finish(False, "uncomparable", ["timeout"])
        r_hh = _run_test_cmd(test_cmd, repo_root, head_existing, clean_env, _rem())
        if r_hh["timed_out"]:
            return _finish(False, "uncomparable", ["timeout"])
        if r_hh["rc"] != 0:
            return _finish(False, "uncomparable", [_classify_uncomparable_output(r_hh["rc"], r_hh["stdout"], r_hh["stderr"]) or "head_not_green"])
        if _zero_pass_reason(r_hh["stdout"], r_hh["stderr"]) == "no_tests_ran":
            return _finish(False, "uncomparable", ["no_tests_ran"])

    # 2. Optional base-on-base control on pinned base_sha snapshot
    if base_check_cmd:
        base_check_state, base_check_reason = _check_base_on_pin(
            repo_root,
            base_sha=base_sha,
            base_paths=base_paths,
            base_check_cmd=base_check_cmd,
            clean_env=clean_env,
            cache_dir=cache_dir,
            rem_fn=_rem,
        )
        if base_check_state != "passed":
            return _finish(False, "uncomparable", [base_check_reason or base_check_state])

    # 3. Base-on-head replay inside private temporary overlay (never mutates live checkout)
    broken_tests: list[dict[str, Any]] = []
    acked_tests: list[dict[str, Any]] = []
    uncomp_reasons: list[str] = []
    is_go_replay = bool(_GO_TEST_RE.search(test_cmd))
    renamed_head = [c["head_path"] for c in selected if c["status"].startswith("R") and c["head_path"]]

    with tempfile.TemporaryDirectory(prefix="drift-base-replay-") as td:
        shared_overlay = None if is_go_replay else (pathlib.Path(td) / "workspace")
        if shared_overlay is not None:
            _materialize_overlay_workspace(repo_root, shared_overlay, blobs, remove_paths=renamed_head)
        for idx, cand in enumerate(selected):
            bp = cand["base_path"]
            if bp not in blobs:
                uncomp_reasons.append("missing_base_blob")
                continue
            if is_go_replay:
                overlay_root = pathlib.Path(td) / f"go-{idx}"
                rem_paths = [cand["head_path"]] if (cand["status"].startswith("R") and cand["head_path"]) else []
                _materialize_overlay_workspace(repo_root, overlay_root, {bp: blobs[bp]}, remove_paths=rem_paths)
            else:
                assert shared_overlay is not None
                overlay_root = shared_overlay
            exps: list[str] = []
            stop_target = False
            for attempt in range(2):
                if _rem() <= 0.5:
                    uncomp_reasons.append("timeout")
                    stop_target = True
                    break
                executed_oids[bp] = blobs[bp][0]
                res = _run_test_cmd(test_cmd, overlay_root, [bp], clean_env, _rem())
                if res["timed_out"]:
                    uncomp_reasons.append("timeout")
                    stop_target = True
                    break
                if res["rc"] == 0:
                    if attempt == 0:
                        if zp := _zero_pass_reason(res["stdout"], res["stderr"]):
                            uncomp_reasons.append(zp)
                    else:
                        uncomp_reasons.append("flaky_base")
                    stop_target = True
                    break
                if u := _classify_uncomparable_output(res["rc"], res["stdout"], res["stderr"]):
                    uncomp_reasons.append(u)
                    stop_target = True
                    break
                exps.append(_extract_expectation(res["stdout"], res["stderr"]))
            if stop_target:
                continue
            if len(exps) < 2 or exps[0] != exps[1]:
                uncomp_reasons.append("flaky_base")
                continue
            matched_ack, ack_warn = _match_ack(acks, head_sha=head_sha, node=bp, expectation=exps[0], pr_author=pr_author)
            if ack_warn:
                reasons.append(ack_warn)
            if matched_ack is not None:
                acked_tests.append({"node": bp, "blob_oid": blobs[bp][0], "expectation": exps[0], "by": matched_ack["by"], "reason": matched_ack["reason"]})
            else:
                broken_tests.append({"node": bp, "blob_oid": blobs[bp][0], "expectation": exps[0], "status": cand["status"]})

    if broken_tests:
        return _finish(False, "broken_base_tests", [*uncomp_reasons, "replay.base_test_failed"], broken_tests, acked_tests)
    if uncomp_reasons or exhausted:
        return _finish(False, "uncomparable", uncomp_reasons, acked=acked_tests)
    return _finish(True, "green", uncomp_reasons, acked=acked_tests)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    for opt, kw in (
        ("--repo-root", {"default": "."}), ("--base-sha", {"default": ""}), ("--head-sha", {"default": ""}),
        ("--github-event", {"default": ""}), ("--fetch-remote", {"default": ""}),
        ("--test-cmd", {"required": True}), ("--base-check-cmd", {"default": ""}),
        ("--pr-author", {"default": ""}), ("--ack-file", {"default": ""}), ("--cache-dir", {"default": ""}),
        ("--test-glob", {"action": "append", "default": []}), ("--max-targets", {"type": int, "default": 10}),
        ("--max-files-per-runner", {"type": int, "default": 2}), ("--timeout", {"type": float, "default": 60.0}),
        ("--require-baseline", {"action": "store_true"}), ("--json-out", {"default": ""}),
    ):
        p.add_argument(opt, **kw)
    args = p.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()
    if not repo_root.is_dir():
        print(f"drift_base_replay: repo root not found: {repo_root}", file=sys.stderr)
        return 2
    if args.max_targets < 1 or args.max_files_per_runner < 1 or args.timeout <= 0:
        print("drift_base_replay: budgets and timeout must be positive", file=sys.stderr)
        return 2

    ev_base, ev_head, ev_author = _read_github_event(pathlib.Path(args.github_event) if args.github_event else None)
    base_sha = (args.base_sha or ev_base).strip()
    head_sha = (args.head_sha or ev_head).strip()
    pr_author = (args.pr_author or ev_author).strip()
    if not head_sha:
        hr = _git(repo_root, ["rev-parse", "HEAD"])
        if hr.returncode == 0:
            head_sha = hr.stdout.decode("ascii", errors="replace").strip()

    if base_sha and not _is_valid_oid(base_sha):
        print(f"drift_base_replay: invalid base-sha '{base_sha}' (expected 40 or 64 hex chars)", file=sys.stderr)
        return 2
    if not head_sha or not _is_valid_oid(head_sha):
        print(f"drift_base_replay: invalid or missing head-sha '{head_sha}'", file=sys.stderr)
        return 2

    if not base_sha:
        report = _replay_result(
            ok=False, state="uncomparable", base_sha="", head_sha=head_sha,
            base_source="missing_base", reasons=["missing_base"],
        )
    else:
        ack_path = pathlib.Path(args.ack_file) if args.ack_file else (repo_root / ".drift" / "replay-ack.toml")
        cache_path = pathlib.Path(args.cache_dir) if args.cache_dir else None
        try:
            report = run_base_replay(
                repo_root, base_sha=base_sha, head_sha=head_sha, test_cmd=args.test_cmd,
                fetch_remote=args.fetch_remote, pr_author=pr_author, ack_file=ack_path,
                cache_dir=cache_path, base_check_cmd=args.base_check_cmd,
                test_globs=args.test_glob or None, max_targets=args.max_targets,
                max_files_per_runner=args.max_files_per_runner, timeout_s=args.timeout,
            )
        except Exception as exc:
            print(f"drift_base_replay: {exc}", file=sys.stderr)
            return 2

    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json_out and args.json_out != "-":
        out_p = pathlib.Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)

    state = report["state"]
    if state == "broken_base_tests" or (state == "uncomparable" and args.require_baseline):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

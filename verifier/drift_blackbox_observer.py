#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Drive resolved DRIFT contracts; let the gates judge the captured responses.

Run HTTP candidates in a separate write perimeter before invoking this tool.
Local CLI candidates require Linux Landlock ABI 3+ (fail closed otherwise).
Their designated scratch directory is writable; the rest of the filesystem is
not. This is not a network sandbox or a boundary for readable host secrets.
Run untrusted artifacts on dedicated infrastructure without ambient credentials.

Completed requests and ordinary process exits produce returned observations;
the observer's exit status describes capture, not contractual conformance.
"""

from __future__ import annotations

import argparse
import ctypes
import http.client
import json
import math
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any


ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
DIGEST = re.compile(r"dr2b:(?:sha256:[a-f0-9]{64}|[a-f0-9]{12})")
WORD = re.compile(r"[a-z][a-z0-9_]*")
SECRET = re.compile(r"TOKEN|SECRET|KEY|PASSWORD", re.IGNORECASE)
RESERVED = {"HOME", "PATH", "PWD", "OLDPWD", "TMP", "TEMP", "TMPDIR"}
EXEMPT = {"deferred", "reviewed", "waived"}


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=False)


def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def invalid_json_constant(value: str) -> None:
    raise ValueError(f"{value} is not a JSON number")


def wire(value: Any) -> Any:
    if isinstance(value, dict):
        return {("$" + k if k.startswith("$") else k): wire(v) for k, v in value.items()}
    if isinstance(value, list):
        return [wire(v) for v in value]
    if type(value) is int and not -(2**53) <= value <= 2**53:
        if -(2**63) <= value < 2**63:
            return {"$t": "i64", "v": str(value)}
        if 0 <= value < 2**64:
            return {"$t": "u64", "v": str(value)}
        raise ValueError("JSON integer outside the observation domain")
    if isinstance(value, Decimal):
        _, digits, exponent = value.as_tuple()
        if not value.is_finite() or len(digits) + max(exponent, 0) > 19 or exponent < -308:
            raise ValueError("JSON decimal outside the observation domain")
        raw = format(value, "f")
        if not -(2**63) <= int(raw.replace(".", "")) < 2**63:
            raise ValueError("JSON decimal coefficient outside the observation domain")
        return {"$t": "dec", "v": raw}
    if isinstance(value, str):
        value.encode("utf-8")  # Refuse lone surrogates rather than rewriting candidate data.
    return value


@dataclass(frozen=True)
class Case:
    contract: str
    digest: str
    name: str
    level: str
    inputs: tuple[Any, ...]
    direct: frozenset[str]

    @property
    def test(self) -> str:
        return f"BlackBox.{self.contract}#{self.name}"


def literal(when: dict[str, Any], key: str, default: Any = None) -> Any:
    if key not in when:
        return default
    value = when[key]
    if isinstance(value, dict):
        if set(value) == {"eq"}:
            return value["eq"]
        raise ValueError(f"when.{key} needs a concrete equality input")
    return value


def string_map(value: Any, key: str) -> dict[str, str]:
    if not isinstance(value, dict) or not all(isinstance(v, str) for v in value.values()):
        raise ValueError(f"when.{key} must be a string map")
    return value


def http_inputs(when: dict[str, Any]) -> tuple[Any, ...]:
    method, path = literal(when, "method"), literal(when, "path")
    if "request" in when:
        request = literal(when, "request")
        if not isinstance(request, str) or len(parts := request.split()) != 2:
            raise ValueError("when.request must be 'METHOD /path'")
        if (method is not None and method != parts[0]) or (path is not None and path != parts[1]):
            raise ValueError("conflicting HTTP request inputs")
        method, path = parts
    if not isinstance(method, str) or not re.fullmatch(r"[A-Z]+", method):
        raise ValueError("missing or invalid HTTP method")
    if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
            or "#" in path or re.search(r"[\x00-\x20\x7f]", path)):
        raise ValueError("HTTP path must be an origin-relative request target")
    headers = string_map(literal(when, "headers", {}), "headers")
    body = literal(when, "body")
    data = canonical(body).encode("utf-8") if "body" in when else None
    if data is not None and not any(k.lower() == "content-type" for k in headers):
        headers = {**headers, "Content-Type": "application/json"}
    return method, path, headers, data


def cli_inputs(when: dict[str, Any], output_paths: tuple[Path, ...]) -> tuple[Any, ...]:
    args = literal(when, "args", [])
    stdin = literal(when, "stdin", "")
    env = string_map(literal(when, "env", {}), "env")
    if not isinstance(args, list) or not all(isinstance(s, str) and "\0" not in s for s in args):
        raise ValueError("when.args must be a list of strings without NUL")
    if not isinstance(stdin, str):
        raise ValueError("when.stdin must be a string")
    for name, value in env.items():
        upper = name.upper()
        if (not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name) or "\0" in value or SECRET.search(name)
                or upper in RESERVED or upper.startswith(("DRIFT_", "LD_", "DYLD_"))
                or any(str(path) in value for path in output_paths)):
            raise ValueError(f"unsafe when.env variable {name!r}")
    return args, stdin.encode("utf-8"), env


def read_cases(resolved: Path, mode: str, output_paths: tuple[Path, ...]) -> list[Case]:
    paths = sorted(resolved.glob("*.json")) if resolved.is_dir() else [resolved]
    result: list[Case] = []
    seen: set[str] = set()
    for path in paths:
        view = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)
        contract, digest = view["id"], view["digest"]
        if (view["drift"] != "0.3" or not ID.fullmatch(contract) or not DIGEST.fullmatch(digest)
                or contract in seen or not isinstance(view["cases"], dict)):
            raise ValueError(f"invalid or duplicate resolved contract in {path}")
        seen.add(contract)
        projected = (view.get("projections") or {}).get("then") or {}
        schema = (view.get("schema") or {}).get("then") or {}
        for name, case in view["cases"].items():
            if case.get("status") in EXEMPT:
                continue
            levels = case.get("at") or ["unit"]
            if not ID.fullmatch(name) or not isinstance(levels, list) or not WORD.fullmatch(levels[0]):
                raise ValueError(f"invalid case identity or level in {path}")
            when = case["when"]
            if not isinstance(when, dict):
                raise ValueError(f"{contract}#{name}: invalid when")
            inputs = http_inputs(when) if mode == "http" else cli_inputs(when, output_paths)
            direct = set()
            for predicate in {*(case.get("then") or {}), *(view.get("invariants") or {})}:
                default_ptr = "/" + predicate.replace("~", "~0").replace("/", "~1")
                ptr = projected.get(predicate, schema.get(predicate, {}).get("ptr", default_ptr))
                if ptr == default_ptr:
                    direct.add(predicate)
            result.append(Case(contract, digest, name, levels[0], inputs, frozenset(direct)))
    if not seen:
        raise ValueError("no resolved contract views")
    return sorted(result, key=lambda case: case.test)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def capture_http(base_url: str, case: Case, timeout: float) -> tuple[str, dict[str, Any]]:
    method, path, headers, data = case.inputs
    req = urllib.request.Request(base_url + path, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        response = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        text = response.read().decode(response.headers.get_content_charset() or "utf-8")
        try:
            body = json.loads(
                text, object_pairs_hook=no_duplicates, parse_float=Decimal, parse_constant=invalid_json_constant,
            )
        except ValueError:
            body = text
        response_headers = {name: ", ".join(response.headers.get_all(name)) for name in response.headers}
        payload = {"status": response.code, "headers": response_headers, "body": body}
    if isinstance(body, dict):
        for key in (case.direct | {"error"}) & body.keys():
            payload.setdefault(key, body[key])
    return "returned", payload


def landlock(work: Path) -> None:
    # These Linux syscall numbers are shared by the supported architectures.
    if sys.platform != "linux" or platform.machine() not in {"x86_64", "aarch64", "riscv64"}:
        raise OSError("CLI write isolation requires Linux Landlock on x86_64, aarch64 or riscv64")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    create, add_rule, restrict_self = 444, 445, 446
    abi = libc.syscall(create, None, 0, 1)
    if abi < 3:
        raise OSError("CLI write isolation requires Linux Landlock ABI 3 or newer")

    def checked(rc: int) -> None:
        if rc < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))

    class Ruleset(ctypes.Structure):
        _fields_ = [("fs", ctypes.c_uint64), ("net", ctypes.c_uint64), ("scoped", ctypes.c_uint64)]

    class PathRule(ctypes.Structure):
        _fields_ = [("access", ctypes.c_uint64), ("parent", ctypes.c_int32)]

    # WRITE_FILE, REMOVE_*, MAKE_*, REFER and TRUNCATE; no claim about read isolation.
    writes = (1 << 1) | sum(1 << bit for bit in range(4, 15))
    handled = writes | ((1 << 15) if abi >= 5 else 0)
    config = Ruleset(handled, 0, 3 if abi >= 6 else 0)
    ruleset = libc.syscall(create, ctypes.byref(config), 24 if abi >= 6 else 8, 0)
    checked(ruleset)
    try:
        directory = os.open(work, os.O_PATH | os.O_DIRECTORY)
        try:
            rule = PathRule(writes, directory)
            checked(libc.syscall(add_rule, ruleset, 1, ctypes.byref(rule), 0))
        finally:
            os.close(directory)
        checked(libc.prctl(38, 1, 0, 0, 0))  # PR_SET_NO_NEW_PRIVS
        checked(libc.syscall(restrict_self, ruleset, 0))
    finally:
        os.close(ruleset)


def cli_text(data: bytes | None) -> str:
    return (data or b"").decode("utf-8")


def capture_cli(command: list[str], case: Case, timeout: float, work: Path) -> tuple[str, dict[str, Any]]:
    args, stdin, env = case.inputs
    child_env = {"PATH": os.defpath, "HOME": str(work), "TMPDIR": str(work), **env}
    try:
        result = subprocess.run(
            [*command, *args], input=stdin, capture_output=True, timeout=timeout, cwd=work,
            env=child_env, preexec_fn=lambda: landlock(work), check=False,
        )
    except subprocess.TimeoutExpired as error:
        return "timeout", {"exit_code": None, "stdout": cli_text(error.stdout), "stderr": cli_text(error.stderr)}
    return (
        "thrown" if result.returncode < 0 else "returned",
        {"exit_code": result.returncode, "stdout": cli_text(result.stdout), "stderr": cli_text(result.stderr)},
    )


def capture(opts: argparse.Namespace, case: Case, work: Path) -> tuple[str, dict[str, Any]]:
    try:
        if opts.mode == "http":
            outcome, payload = capture_http(opts.base_url, case, opts.timeout)
        else:
            outcome, payload = capture_cli(opts.command, case, opts.timeout, work)
        return outcome, wire(payload)
    except urllib.error.URLError as error:
        if isinstance(error.reason, TimeoutError):
            return "timeout", {}
    except TimeoutError:
        return "timeout", {}
    except (OSError, http.client.HTTPException, subprocess.SubprocessError, ValueError, LookupError, RecursionError):
        pass
    return "interrupted", {}


def observe(opts: argparse.Namespace, case: Case, work: Path) -> tuple[str, dict[str, Any], int, bool]:
    # Only the trusted capture worker can write this channel. The candidate's
    # stdin/stdout/stderr are separate subprocess pipes; close_fds is on.
    receiver, sender = socket.socketpair()
    with receiver, sender:
        worker = os.fork()
        if worker == 0:
            try:
                receiver.close()
                os.setsid()
                sender.sendall(canonical(capture(opts, case, work)).encode("utf-8"))
            except BaseException:
                os._exit(1)
            os._exit(0)
        sender.close()
        # Give subprocess.run a short window to reap its timed-out child and
        # forward the partial output; the supervisor still bounds total time.
        deadline = time.monotonic() + opts.timeout + (0.1 if opts.mode == "cli" else 0)
        chunks = bytearray()
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                receiver.settimeout(remaining)
                chunk = receiver.recv(65536)
                if not chunk:
                    break
                chunks.extend(chunk)
            if chunks:
                outcome, payload = json.loads(chunks)
                return outcome, payload, worker, True
            return "interrupted", {}, worker, False
        except TimeoutError:
            payload = {"exit_code": None, "stdout": "", "stderr": ""} if opts.mode == "cli" else {}
            return "timeout", payload, worker, True
        finally:
            # Also clean up candidate descendants that keep inherited pipes open.
            try:
                os.killpg(worker, signal.SIGKILL)
            except ProcessLookupError:
                try:
                    os.kill(worker, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            os.waitpid(worker, 0)


def event(case: Case, outcome: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "test": case.test, "contract": case.contract, "cases": [case.name], "read": [case.name],
        "level": case.level, "outcome": {"returned": "passed", "thrown": "failed"}.get(outcome, outcome),
        "digest": case.digest, "schema": "0.3", "capabilities": [],
        "observations": {case.name: {"schema": "drift.observation/1", "outcome": outcome, "payload": payload}},
    }


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, encoding="utf-8", mode="w", delete=False) as file:
        scratch = Path(file.name)
        try:
            file.write(text)
            file.close()
            scratch.replace(path)
        finally:
            scratch.unlink(missing_ok=True)


def run(opts: argparse.Namespace, cases: list[Case]) -> int:
    shard = opts.events_out / (opts.shard_stem + ".jsonl")
    meta = shard.with_suffix(".meta.json")
    shard.unlink(missing_ok=True)
    if opts.session_out:
        opts.session_out.unlink(missing_ok=True)
    events, workers, invocations, reasons = [], [], [], []
    cwd = Path.cwd()
    scratch_root = opts.events_out.parent if cwd.is_relative_to(opts.events_out) else cwd
    for case in cases:
        with tempfile.TemporaryDirectory(prefix=".drift-blackbox-", dir=scratch_root) as directory:
            outcome, payload, pid, closed = observe(opts, case, Path(directory))
        events.append(event(case, outcome, payload))
        workers.append({"invocation_id": case.test, "worker_id": case.test, "worker_pid": pid})
        invocations.append({"invocation_id": case.test, "test": case.test, "outcome": outcome,
                            "started": True, "observed": closed, "ended": closed})
        if outcome != "returned":
            reasons.append(f"bridge.{outcome if closed else 'invocation_unclosed'}:{case.test}")
    failures = sum(row["outcome"] != "passed" for row in events)
    incomplete = any(not row["ended"] for row in invocations)
    code = int(bool(failures))
    if opts.session_out:
        # The V diagnostic envelope and the normative closed receipt are distinct
        # shapes. Keep the receipt intact within the observer diagnostics.
        receipt = {"schema": "drift.bridge-session/1", "channel": "unix_socket", "runner_exit": code,
                   "oracle_failures": failures, "incomplete_shards": int(incomplete),
                   "verdict_swallowed": False, "events": events, "reasons": sorted(reasons)}
        session = {"schema": receipt["schema"], "channel_mode": receipt["channel"], "workers": workers,
                   "runner_exit": code, "oracle_failed": bool(failures), "runner_failed": bool(failures),
                   "invocations": invocations, "incomplete_inventory": incomplete, "receipt": receipt}
        atomic_write(opts.session_out, canonical(session) + "\n")
    atomic_write(meta, canonical({"version": 1, "classes": sorted({c.test.split("#")[0] for c in cases}),
                                  "tests": [c.test for c in cases]}) + "\n")
    atomic_write(shard, "".join(canonical(row) + "\n" for row in events))
    return code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--resolved", type=Path, required=True)
    parser.add_argument("--mode", choices=("http", "cli"), required=True)
    parser.add_argument("--base-url")
    parser.add_argument("--target-cmd", help="command line split into arguments, never evaluated by a shell")
    parser.add_argument("--events-out", type=Path, required=True)
    parser.add_argument("--session-out", type=Path, help="observer diagnostics with a canonical bridge receipt")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--shard-stem", default="blackbox")
    args = list(sys.argv[1:] if argv is None else argv)
    command = []
    if "--" in args:
        split = args.index("--")
        command, args = args[split + 1:], args[:split]
        if not command:
            parser.error("missing executable after --")
    opts = parser.parse_args(args)
    try:
        if not hasattr(os, "fork"):
            raise ValueError("observer requires a POSIX host")
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", opts.shard_stem):
            raise ValueError("invalid --shard-stem")
        if not math.isfinite(opts.timeout) or opts.timeout <= 0:
            raise ValueError("--timeout must be positive and finite")
        opts.events_out = opts.events_out.resolve()
        outputs = (opts.events_out,)
        if opts.session_out:
            opts.session_out = opts.session_out.resolve()
            if opts.session_out.is_relative_to(opts.events_out) and (
                opts.session_out == opts.events_out or opts.session_out.suffix == ".jsonl"
                or opts.session_out.name.endswith(".meta.json")
            ):
                raise ValueError("--session-out must not collide with shard files")
            outputs += (opts.session_out,)
        if opts.mode == "http":
            if not opts.base_url or opts.target_cmd is not None or command:
                raise ValueError("HTTP mode requires --base-url and does not take a command")
            url = urllib.parse.urlsplit(opts.base_url)
            if (url.scheme not in {"http", "https"} or not url.hostname or url.username is not None
                    or url.query or url.fragment):
                raise ValueError("invalid HTTP(S) base URL")
            opts.base_url = opts.base_url.rstrip("/")
        else:
            if opts.base_url is not None or (opts.target_cmd is not None and command):
                raise ValueError("CLI mode requires exactly one command form and no --base-url")
            opts.command = shlex.split(opts.target_cmd) if opts.target_cmd is not None else command
            if not opts.command:
                raise ValueError("CLI mode requires --target-cmd or -- <cmd>")
            candidate = shutil.which(opts.command[0])
            opts.command[0] = os.path.abspath(candidate or opts.command[0])
        return run(opts, read_cases(opts.resolved, opts.mode, outputs))
    except (AttributeError, OSError, TypeError, ValueError, KeyError) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    sys.exit(main())

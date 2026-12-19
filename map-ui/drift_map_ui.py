#!/usr/bin/env python3
"""Isolated zero-approval offline loopback explorer for DRIFT flow maps."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import argparse
import http.cookies
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request


# Also loaded by the approval deck. Keep these helpers free of server state so
# both isolated entry points can use the copy already shipped in every edition.
def sanitize_text(val, collapse_ws: bool = True) -> str:
    if val is None:
        return ""
    out = []
    for ch in str(val):
        cp = ord(ch)
        if ch in ("\n", "\t"):
            out.append(" " if collapse_ws else ch)
        elif (
            cp < 0x20 or 0x7F <= cp <= 0x9F or 0x200B <= cp <= 0x200F
            or cp in (0x2028, 0x2029, 0xFEFF)
            or 0x202A <= cp <= 0x202E or 0x2060 <= cp <= 0x206F or 0xE0000 <= cp <= 0xE007F
        ):
            continue
        else:
            out.append(ch)
    return "".join(out)


def verify_runtime_root() -> Path:
    uid = os.getuid() if hasattr(os, "getuid") else 0
    base = Path(os.environ.get("XDG_RUNTIME_DIR") or os.environ.get("TMPDIR") or "/tmp")
    if base.is_symlink():
        raise RuntimeError("runtime base must not be a symlink")
    root = base / f"drift-map-ui-{uid}"
    if root.exists() or root.is_symlink():
        st = os.lstat(root)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or (hasattr(os, "getuid") and st.st_uid != uid):
            raise RuntimeError("invalid runtime directory")
    else:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    st2 = os.lstat(root)
    if stat.S_ISLNK(st2.st_mode) or (st2.st_mode & 0o077) != 0:
        raise RuntimeError("runtime directory failed 0700 check")
    return root


def resolve_drift_cli(here: Path) -> str:
    for cand in (
        os.environ.get("DRIFT_CLI", "").strip(),
        str(here / "drift"),
        str(here.parent / "bin/drift"),
        str(here.parent.parent / "bin/drift"),
        str(here.parent.parent / ".build/drift"),
        str(Path.home() / ".local/bin/drift"),
        shutil.which("drift") or "",
    ):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    raise RuntimeError("cannot locate executable drift CLI")


def find_chromium_app_binary() -> str:
    s = platform.system()
    if s == "Darwin":
        for app in ("Google Chrome", "Brave Browser", "Microsoft Edge", "Chromium"):
            p = f"/Applications/{app}.app/Contents/MacOS/{app}"
            if os.access(p, os.X_OK):
                return p
    elif s == "Windows":
        pf, pf86, la = os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), os.environ.get("LOCALAPPDATA", "")
        for p in (
            os.path.join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
            os.path.join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
            os.path.join(pf, "Google", "Chrome", "Application", "chrome.exe"),
            os.path.join(la, "Google", "Chrome", "Application", "chrome.exe") if la else "",
        ):
            if p and os.path.isfile(p):
                return p
    for n in ("google-chrome", "chromium", "chromium-browser", "brave-browser", "microsoft-edge"):
        if found := shutil.which(n):
            return found
    return ""


def is_wsl() -> bool:
    return Path("/proc/sys/fs/binfmt_misc/WSLInterop").exists() or bool(os.environ.get("WSL_INTEROP"))


def find_wsl_windows_browser() -> str:
    if not is_wsl():
        return ""
    for wb in (
        "/mnt/c/Program Files/Google/Chrome/Application/chrome.exe",
        "/mnt/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
        "/mnt/c/Program Files/Microsoft/Edge/Application/msedge.exe",
    ):
        if os.access(wb, os.X_OK):
            return wb
    return ""


def open_browser(url: str) -> bool:
    s = platform.system()
    if s == "Darwin":
        cmd = ["open", url]
    elif is_wsl():
        wb = find_wsl_windows_browser()
        cmd = [wb, f"--app={url}"] if wb else ["cmd.exe", "/c", "start", "", url]
    elif s == "Windows":
        cmd = ["cmd", "/c", "start", "", url]
    else:
        op = shutil.which("xdg-open")
        if not op:
            return False
        cmd = [op, url]
    try:
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except OSError:
        return False


def probe_desktop(*, wsl_default_opener: bool = True) -> tuple[bool, str]:
    env = os.environ
    if env.get("DRIFT_UI", "").strip().lower() == "off":
        return False, "drift_ui_off"
    if env.get("CI", "").lower() in ("1", "true") or env.get("GITHUB_ACTIONS", "").lower() == "true":
        return False, "ci_environment"
    if env.get("SSH_CONNECTION") or env.get("SSH_TTY"):
        return False, "ssh_remote_session"
    s = platform.system()
    if s == "Darwin":
        try:
            if subprocess.run(["pgrep", "-x", "WindowServer"], capture_output=True, timeout=2).returncode != 0:
                return False, "no_macos_windowserver"
        except Exception:
            pass
        return (True, "macos_aqua") if (find_chromium_app_binary() or shutil.which("open")) else (False, "no_macos_opener")
    if s == "Windows":
        return (True, "windows_web_deck") if (find_chromium_app_binary() or env.get("SystemRoot")) else (False, "no_windows_opener")
    wsl = wsl_default_opener and is_wsl()
    if not (env.get("DISPLAY") or env.get("WAYLAND_DISPLAY") or wsl):
        return False, "no_display"
    xs = env.get("XDG_SESSION_ID", "").strip()
    if xs and shutil.which("loginctl"):
        try:
            lk = subprocess.run(["loginctl", "show-session", xs, "-p", "LockedHint", "--value"], capture_output=True, text=True, timeout=2)
            if lk.returncode == 0 and lk.stdout.strip().lower() == "yes":
                return False, "desktop_locked"
        except Exception:
            pass
    if wsl:
        return True, "wsl"
    return (True, "linux_desktop") if (find_chromium_app_binary() or find_wsl_windows_browser() or shutil.which("xdg-open")) else (False, "no_linux_opener")


class MapSession:
    def __init__(self, drift_bin: str, cwd: str, a: argparse.Namespace, html_path: Path):
        self.drift_bin, self.cwd, self.target = drift_bin, cwd, a.target
        self.default_view = a.view or ("flow" if os.path.isdir(a.target) else "cases")
        self.default_focus, self.default_depth, self.default_max_nodes = list(a.focus or []), a.depth, a.max_nodes
        self.with_flow, self.what_ifs, self.profiles = bool(a.flow), list(a.what_if or []), a.profiles or ""
        self.html_template = html_path.read_text(encoding="utf-8")
        self.boot_secret, self.boot_consumed = secrets.token_urlsafe(24), False
        self.session_id, self.csrf_token, self.nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(16)
        self.lock, self.done_event = threading.Lock(), threading.Event()
        self.exit_code, self.stdout_bytes = 1, b""
        self.index_cache: dict[str, dict] = {}
        self.status_cache: dict[str, str] | None = None

    def set_terminal(self, code: int, out_bytes: bytes = b"") -> None:
        with self.lock:
            if not self.done_event.is_set():
                self.exit_code, self.stdout_bytes = code, out_bytes
                self.done_event.set()

    def render_html(self) -> bytes:
        return (
            self.html_template.replace("__NONCE__", self.nonce)
            .replace("__CSRF__", self.csrf_token)
            .replace("__DEFAULT_VIEW__", sanitize_text(self.default_view))
        ).encode("utf-8")

    def fallback_msg(self, reason: str) -> str:
        cmd = " ".join(shlex.quote(x) for x in ["drift", *self.build_map_argv("mermaid")[1:]])
        return f"drift-map-ui: fallback ({reason}); run: {cmd}"

    def add_common_flags(self, argv: list[str]) -> list[str]:
        for wf in self.what_ifs:
            argv.extend(["--what-if", wf])
        if self.profiles:
            argv.extend(["--profiles", self.profiles])
        return argv

    def load_proof_status(self) -> dict[str, str]:
        with self.lock:
            if self.status_cache is not None:
                return dict(self.status_cache)
        m: dict[str, str] = {}
        if os.path.isdir(self.target):
            rc, out, _ = self.run_cli([self.drift_bin, "status", self.target, "--json"] + (["--profiles", self.profiles] if self.profiles else []))
            if rc in (0, 1) and out:
                try:
                    for c in json.loads(out.decode()).get("contracts") or []:
                        if isinstance(c, dict):
                            ap, ok = str(c.get("approval") or "").strip().lower(), bool(c.get("ok"))
                            st = "verified" if (ap == "current" and ok) else "stale" if ap in ("stale", "blocked") else "bound" if (ap == "absent" and ok) else "draft"
                            for k in (c.get("id"), c.get("file")):
                                s = sanitize_text(k or "").strip()
                                if s:
                                    m[s] = st
                except Exception:
                    pass
        with self.lock:
            self.status_cache = dict(m)
        return m

    def get_full_index(self, view: str, expected_ref: str = "") -> tuple[int, dict]:
        v = view or self.default_view
        if expected_ref:
            with self.lock:
                c = self.index_cache.get(v)
                if c and c.get("map_ref") == expected_ref:
                    return 200, c
        pmap, nodes, seen, mref, total, skip = self.load_proof_status(), [], set(), "", 0, 0
        for _ in range(20):
            rc, out, err = self.run_cli(self.build_map_argv("json", v, [], self.default_depth, 128, skip))
            if rc != 0:
                return 400, {"error": sanitize_text(err.strip())}
            doc = json.loads(out.decode())
            mref = str(doc.get("map_ref") or mref)
            hs, pg = doc.get("handles") or {}, doc.get("nodes") or []
            total = int(((doc.get("omitted") or {}).get("nodes") or {}).get("total") or len(pg))
            if not pg:
                break
            for nd in pg:
                h = str(nd.get("h") or "") if isinstance(nd, dict) else ""
                if not h or h in seen:
                    continue
                seen.add(h)
                mt = hs.get(h) or {}
                nid, nf, ep = sanitize_text(nd.get("id") or ""), sanitize_text(mt.get("file") or ""), sanitize_text(nd.get("epistemic") or "declared")
                ps = pmap.get(nid) or pmap.get(nf) or ("whatif" if ep == "hypothetical" else ep if ep in ("draft", "assumed") else ("bound" if nd.get("kind") == "resource" else "verified"))
                nodes.append({"h": h, "id": nid, "label": sanitize_text(nd.get("label") or ""), "kind": sanitize_text(nd.get("kind") or ""), "epistemic": ep, "proof_status": ps, "findings": [sanitize_text(f) for f in (nd.get("findings") or [])], "folded_edges": int(nd.get("folded_edges") or 0), "file": nf, "resource": sanitize_text(mt.get("name") or mt.get("resource") or "")})
            skip += len(pg)
            if skip >= total or len(pg) < 128:
                break
        res = {"map_ref": mref, "nodes": nodes, "proof_status": pmap, "total": max(total, len(nodes)), "view": v}
        with self.lock:
            self.index_cache[v] = res
        return 200, res

    def build_map_argv(self, fmt: str, view: str = "", focus: list[str] | None = None, depth: int | None = None, max_nodes: int | None = None, skip: int = 0) -> list[str]:
        v = view or self.default_view
        argv = [self.drift_bin, "map", self.target, "--view", v, "--as", fmt]
        for f in (focus if focus is not None else self.default_focus):
            if f:
                argv += ["--focus", f]
        d = self.default_depth if depth is None else depth
        if v == "flow" and d is not None:
            argv += ["--depth", str(d)]
        mn = self.default_max_nodes if max_nodes is None else max_nodes
        if mn is not None:
            argv += ["--max-nodes", str(mn)]
        if skip > 0:
            argv += ["--skip", str(skip)]
        if self.with_flow and v == "flow":
            argv.append("--flow")
        return self.add_common_flags(argv)

    def run_cli(self, argv: list[str]) -> tuple[int, bytes, str]:
        p = subprocess.run(argv, cwd=self.cwd, env={**os.environ, "DRIFT_NO_OPS_LOG": "1"}, capture_output=True)
        return p.returncode, p.stdout, p.stderr.decode("utf-8", errors="replace")


def start_server(sess: MapSession) -> tuple[ThreadingHTTPServer, int, str]:
    cookie_box = {"name": ""}
    JSON_CT, TEXT_CT, HTML_CT = "application/json; charset=utf-8", "text/plain; charset=utf-8", "text/html; charset=utf-8"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def check_session(self) -> bool:
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(self.headers.get("Cookie") or "")
            except http.cookies.CookieError:
                return False
            m = jar.get(cookie_box["name"])
            return m is not None and secrets.compare_digest(m.value, sess.session_id)

        def send_bytes(self, status: int, ctype: str, payload: bytes, extra: dict[str, str] | None = None):
            self.send_response(status)
            csp = f"default-src 'none'; script-src 'nonce-{sess.nonce}'; style-src 'nonce-{sess.nonce}'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'"
            for k, v in (
                ("Content-Type", ctype), ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"), ("Cache-Control", "no-store"),
                ("Content-Security-Policy", csp), *(extra or {}).items(),
            ):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(payload)

        def send_json(self, status: int, obj: dict):
            self.send_bytes(status, JSON_CT, json.dumps(obj, sort_keys=True).encode("utf-8"))

        def guard_req(self, *, need_auth: bool = False, need_csrf: bool = False):
            if (self.headers.get("Host") or "").strip() != f"127.0.0.1:{self.server.server_port}":
                self.send_json(403, {"error": "forbidden_host"})
                return None
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/api/gesture":
                self.send_json(404, {"error": "not_found"})
                return None
            if need_auth:
                tok = (self.headers.get("X-Drift-Map-CSRF") or "").strip()
                if not self.check_session() or (need_csrf and not (tok and secrets.compare_digest(tok, sess.csrf_token))):
                    self.send_json(403, {"error": "unauthenticated_or_csrf" if need_csrf else "unauthenticated"})
                    return None
            return parsed

        def run_and_send(self, argv: list[str], ctype: str):
            rc, out, err = sess.run_cli(argv)
            if rc != 0:
                return self.send_json(400, {"error": sanitize_text(err.strip())})
            return self.send_bytes(200, ctype, out)

        def read_json_body(self) -> dict | None:
            try:
                length = int(self.headers.get("Content-Length") or "0")
                if not 0 <= length <= 262144:
                    return None
                data = json.loads((self.rfile.read(length) if length > 0 else b"{}").decode("utf-8"))
                return data if isinstance(data, dict) else None
            except Exception:
                return None

        def do_GET(self):
            parsed = self.guard_req()
            if parsed is None:
                return
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path == "/":
                boot = (qs.get("boot") or [""])[0]
                if boot:
                    with sess.lock:
                        if sess.boot_consumed or not secrets.compare_digest(boot, sess.boot_secret):
                            return self.send_json(403, {"error": "invalid_or_replayed_boot"})
                        sess.boot_consumed = True
                    return self.send_bytes(200, HTML_CT, sess.render_html(), {"Set-Cookie": f"{cookie_box['name']}={sess.session_id}; HttpOnly; SameSite=Strict; Path=/"})
                if not self.check_session():
                    return self.send_json(403, {"error": "unauthenticated"})
                return self.send_bytes(200, HTML_CT, sess.render_html())
            if not self.check_session():
                return self.send_json(403, {"error": "unauthenticated"})
            view = (qs.get("view") or [sess.default_view])[0]
            if parsed.path == "/api/index":
                code, payload = sess.get_full_index(view, sanitize_text((qs.get("map_ref") or [""])[0]).strip())
                return self.send_json(code, payload)
            if parsed.path in ("/api/view", "/api/mermaid"):
                fmt = "json" if parsed.path == "/api/view" else "mermaid"
                q1 = lambda k, d: int((qs.get(k) or [str(d)])[0])
                argv = sess.build_map_argv(fmt, view, [x for x in qs.get("focus", []) if x], q1("depth", sess.default_depth), q1("max_nodes", sess.default_max_nodes), q1("skip", 0))
                return self.run_and_send(argv, JSON_CT if fmt == "json" else TEXT_CT)
            return self.send_json(404, {"error": "not_found"})

        def do_POST(self):
            parsed = self.guard_req(need_auth=True, need_csrf=True)
            if parsed is None:
                return
            body = self.read_json_body()
            if body is None:
                return self.send_json(400, {"error": "invalid_json"})
            if parsed.path == "/api/closed":
                self.send_json(200, {"status": "closed"})
                return sess.set_terminal(1, b"")
            if parsed.path == "/api/walk":
                ep = sanitize_text(body.get("from") or "").strip()
                if not ep:
                    return self.send_json(400, {"error": "from is required"})
                fmt = "mermaid" if body.get("format") == "mermaid" else "json"
                argv = [sess.drift_bin, "map", "walk", sess.target, "--from", ep, "--as", fmt]
                for v in body.get("via") or []:
                    vs = sanitize_text(v).strip()
                    if vs:
                        argv += ["--via", vs]
                mh = body.get("max_hops")
                if isinstance(mh, int) and 1 <= mh <= 32:
                    argv += ["--max-hops", str(mh)]
                return self.run_and_send(sess.add_common_flags(argv), TEXT_CT if fmt == "mermaid" else JSON_CT)
            if parsed.path == "/api/focus":
                hs = [s for h in (body.get("handles") or []) if (s := sanitize_text(h).strip())]
                if not hs:
                    return self.send_json(400, {"error": "at least one handle is required"})
                argv = [sess.drift_bin, "map", "focus", sess.target, *hs, "--view", sanitize_text(body.get("view") or sess.default_view).strip(), "--as", "json"]
                for flg, key in (("--map", "map_ref"), ("--question", "question")):
                    val = sanitize_text(body.get(key) or "").strip()
                    if val:
                        argv += [flg, val]
                rc, out, err = sess.run_cli(sess.add_common_flags(argv))
                if rc != 0:
                    return self.send_json(400, {"error": sanitize_text(err.strip())})
                self.send_json(200, {"status": "submitted"})
                return sess.set_terminal(0, out)
            return self.send_json(404, {"error": "not_found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    cookie_box["name"] = f"drift_map_sid_{port}"
    return srv, port, cookie_box["name"]


def http_req(url: str, method: str = "GET", headers: dict[str, str] | None = None, body: bytes | None = None) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, dict(r.headers.items()), r.read()
    except urllib.error.HTTPError as e:
        try:
            return e.code, dict(e.headers.items()), e.read()
        finally:
            e.close()


def page_offline_clean(page: str, nonce: str) -> bool:
    if any(t in page for t in ("__NONCE__", "__CSRF__", "__DEFAULT_VIEW__")):
        return False
    blocks = re.findall(r"<(?:script|style)\b([^>]*)>", page, flags=re.I)
    if not blocks or any(f'nonce="{nonce}"' not in a or re.search(r"\bsrc\s*=", a, flags=re.I) for a in blocks):
        return False
    markup = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", "", page, flags=re.I | re.S)
    if re.search(r"<[^>]*\s(?:on[a-z]+|style)\s*=", markup, flags=re.I) or re.search(r"\b(?:src|href)\s*=\s*[\"']?\s*(?:https?:)?//", markup, flags=re.I):
        return False
    return not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(|@import|url\(\s*[\"']?(?:https?:)?//", page)


def run_self_test(sess: MapSession) -> int:
    if sanitize_text("a\u200eb\u200fc\u2060d\n\te") != "abcd  e":
        return 2
    srv, port, cname = start_server(sess)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{port}"
        st_host = http_req(f"{base}/?boot={sess.boot_secret}", headers={"Host": "evil.example"})[0]
        st_unauth = http_req(f"{base}/api/view")[0]
        st_gest = http_req(f"{base}/api/gesture", method="POST", body=b"{}")[0]
        st_boot, hdrs, page_raw = http_req(f"{base}/?boot={sess.boot_secret}")
        sc = hdrs.get("Set-Cookie") or hdrs.get("set-cookie") or ""
        csp = hdrs.get("Content-Security-Policy") or hdrs.get("content-security-policy") or ""
        st_replay = http_req(f"{base}/?boot={sess.boot_secret}")[0]
        ck = {"Cookie": f"{cname}={sess.session_id}"}
        st_view, _, vraw = http_req(f"{base}/api/view", headers=ck)
        st_mmd, _, mraw = http_req(f"{base}/api/mermaid", headers=ck)
        vdoc = json.loads(vraw.decode())
        fh, mref = vdoc["nodes"][0]["h"], vdoc["map_ref"]
        fb = json.dumps({"handles": [fh], "map_ref": mref, "view": sess.default_view}).encode()
        st_foc = http_req(f"{base}/api/focus", method="POST", headers={**ck, "X-Drift-Map-CSRF": sess.csrf_token, "Content-Type": "application/json"}, body=fb)[0]
        sess.done_event.wait(timeout=5)
        crc, craw, _ = sess.run_cli([sess.drift_bin, "map", "focus", sess.target, fh, "--view", sess.default_view, "--map", mref, "--as", "json"])
        rep = {
            "cookie_port_scoped": cname in sc and str(port) in cname,
            "csp_offline_exact": "default-src 'none'" in csp and "connect-src 'self'" in csp and "cdn" not in csp.lower(),
            "gesture_endpoint_status": st_gest,
            "mermaid_ok": st_mmd == 200 and len(mraw) > 0,
            "page_offline_clean": page_offline_clean(page_raw.decode("utf-8", errors="replace"), sess.nonce),
            "replay_boot_status": st_replay,
            "spoofed_host_status": st_host,
            "stdout_matches_cli_focus": crc == 0 and sess.stdout_bytes == craw and st_foc == 200,
            "unauth_status": st_unauth,
            "view_ok": st_view == 200 and st_boot == 200,
        }
        print(json.dumps(rep, sort_keys=True))
        ok = (st_host, st_unauth, st_replay, st_gest) == (403, 403, 403, 404) and all(rep[k] for k in ("cookie_port_scoped", "csp_offline_exact", "view_ok", "mermaid_ok", "page_offline_clean", "stdout_matches_cli_focus"))
        return 0 if ok else 1
    finally:
        srv.shutdown()
        srv.server_close()


def main() -> int:
    ap = argparse.ArgumentParser(prog="drift-map-ui")
    for flg, kw in (
        ("--launcher-dir", {"required": True}),
        ("target", {"nargs": "?", "default": ".drift/contracts"}),
        ("--view", {"default": ""}),
        ("--focus", {"action": "append", "default": []}),
        ("--depth", {"type": int, "default": 1}),
        ("--max-nodes", {"type": int, "default": 40}),
        ("--flow", {"action": "store_true"}),
        ("--what-if", {"action": "append", "default": []}),
        ("--profiles", {"default": ""}),
        ("--timeout", {"type": int, "default": 600}),
        ("--self-test", {"action": "store_true"}),
    ):
        ap.add_argument(flg, **kw)
    args = ap.parse_args()

    here = Path(args.launcher_dir).resolve()
    html_path = Path(__file__).resolve().parent / "drift_map_ui.html"
    if not html_path.is_file():
        html_path = here / "drift_map_ui.html"
    if not html_path.is_file():
        print("drift-map-ui: missing drift_map_ui.html", file=sys.stderr)
        return 2
    try:
        drift_bin = resolve_drift_cli(here)
        verify_runtime_root()
    except Exception as exc:
        print(f"drift-map-ui: {exc}", file=sys.stderr)
        return 2
    if not os.path.exists(args.target) or args.target.endswith(".json"):
        msg = "expects a contract file or area directory, not pre-rendered JSON" if args.target.endswith(".json") else f"target not found: {args.target}"
        print(f"drift-map-ui: {msg}", file=sys.stderr)
        return 2
    sess = MapSession(drift_bin, os.getcwd(), args, html_path)
    if args.self_test:
        return run_self_test(sess)
    ok, reason = probe_desktop()
    if not ok:
        print(sess.fallback_msg(reason), file=sys.stderr)
        return 10
    srv, port, _ = start_server(sess)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    sig_code, prev_h = [0], {}
    def _on_sig(signum, _f):
        sig_code[0] = 130 if signum == signal.SIGINT else 143
        sess.done_event.set()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            prev_h[sig] = signal.getsignal(sig)
            signal.signal(sig, _on_sig)
        except (ValueError, OSError):
            pass
    try:
        if not open_browser(f"http://127.0.0.1:{port}/?boot={sess.boot_secret}"):
            print(sess.fallback_msg("browser_unavailable"), file=sys.stderr)
            return 10
        dl = time.monotonic() + max(5, args.timeout)
        while not sess.done_event.is_set() and time.monotonic() < dl:
            sess.done_event.wait(timeout=min(0.25, max(0.01, dl - time.monotonic())))
        if sig_code[0]:
            print(f"drift-map-ui: {'interrupted' if sig_code[0] == 130 else 'terminated'}", file=sys.stderr)
            return sig_code[0]
        if not sess.done_event.is_set():
            print(sess.fallback_msg("timeout"), file=sys.stderr)
            return 10
        if sess.exit_code == 0 and sess.stdout_bytes:
            sys.stdout.buffer.write(sess.stdout_bytes)
            sys.stdout.buffer.flush()
        return sess.exit_code
    except KeyboardInterrupt:
        print("drift-map-ui: interrupted", file=sys.stderr)
        return 130
    finally:
        for sig, prev in prev_h.items():
            try:
                signal.signal(sig, prev)
            except (ValueError, OSError):
                pass
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("drift-map-ui: interrupted", file=sys.stderr)
        raise SystemExit(130)

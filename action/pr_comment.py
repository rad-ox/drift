#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Lukasz Radkiewicz (rad-ox)
"""Post or update the trusted DRIFT correctness receipt on a PR."""

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


MARKER = "<!-- drift-release-gate-summary -->"
E = os.environ.get


def warn(msg):
    print(f"::warning::drift-action: {msg}")


def skip(msg):
    warn(msg)
    raise SystemExit(0)


def as_dict(val):
    return val if isinstance(val, dict) else {}


def as_str(val):
    return str(val or "")


def pos_int(val):
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def main(argv: list[str]) -> int:
    ev_name = E("GITHUB_EVENT_NAME", "")
    if ev_name == "pull_request_target":
        sys.stderr.write("drift-action: security error: pr-comment=true forbidden under pull_request_target (docs/workflows/github-actions.md)\n")
        raise SystemExit(2)

    if ev_name not in ("pull_request", "workflow_run"):
        skip(f"pr-comment unsupported on event '{ev_name or 'unknown'}'")
    try:
        summary = open(argv[0], "r", encoding="utf-8").read().strip()
    except OSError as exc:
        skip(f"unable to read summary: {exc}")

    repo = E("GITHUB_REPOSITORY", "").strip()
    tok = E("DRIFT_POST_TOKEN", "").strip()
    is_builtin = E("DRIFT_POST_BUILTIN", "") == "1"
    api = (E("GITHUB_API_URL") or "https://api.github.com").strip().rstrip("/")
    ev_p = E("GITHUB_EVENT_PATH", "")
    if (
        not summary
        or not tok
        or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo)
        or urllib.parse.urlsplit(api).scheme not in ("http", "https")
        or not ev_p
        or not os.path.isfile(ev_p)
    ):
        skip("missing summary, token, repo, API URL, or event payload")
    try:
        ev = json.loads(open(ev_p, "r", encoding="utf-8").read())
    except Exception as exc:
        skip(f"unreadable event payload: {exc}")
    if not isinstance(ev, dict):
        skip("invalid event payload")

    hdrs = {
        "Authorization": f"Bearer {tok}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "drift-release-gate-action",
    }

    def req(method, url, payload=None):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        rh = dict(hdrs)
        if data is not None:
            rh["Content-Type"] = "application/json; charset=utf-8"
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=rh, method=method), timeout=15) as r:
            raw = r.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}

    req_pr = E("INPUT_PR_NUMBER", "").strip()
    body = f"{MARKER}\n{summary}\n"
    notice = "\n\n_(truncated; see full report in workflow step summary)_\n"
    if len(body) > 65000:
        kept, used, budget = [], 0, 65000 - len(notice)
        for ln in body.splitlines(keepends=True):
            if used + len(ln) > budget:
                break
            kept.append(ln)
            used += len(ln)
        body = "".join(kept).rstrip("\n") + notice

    try:
        pr_num = ""
        if ev_name == "pull_request":
            cand = as_dict(ev.get("pull_request")).get("number")
            if pos_int(cand):
                if req_pr and req_pr != str(cand):
                    skip("pr-number disagrees with pull_request event")
                pr_num = str(cand)
        else:
            wr = as_dict(ev.get("workflow_run"))
            if wr.get("event") != "pull_request":
                skip("workflow_run did not originate from pull_request")
            wr_sha = as_str(wr.get("head_sha"))
            wr_br = as_str(wr.get("head_branch"))
            wr_r = as_dict(wr.get("head_repository"))
            wr_hrepo = as_str(wr_r.get("full_name"))
            wr_hown = as_str(as_dict(wr_r.get("owner")).get("login") or (wr_hrepo.split("/", 1)[0] if "/" in wr_hrepo else ""))
            bps = [
                str(p["number"])
                for p in (wr.get("pull_requests") or [])
                if isinstance(p, dict) and pos_int(p.get("number"))
            ]
            if bps:
                cand = req_pr if req_pr else (bps[0] if len(bps) == 1 else "")
                if not cand or cand not in bps:
                    skip("pr-number unbound or ambiguous in workflow_run")
                po = as_dict(req("GET", f"{api}/repos/{repo}/pulls/{cand}"))
                ph = as_dict(po.get("head"))
                if (
                    po.get("number") != int(cand)
                    or (wr_sha and as_str(ph.get("sha")) != wr_sha)
                    or (wr_hrepo and as_str(as_dict(ph.get("repo")).get("full_name")) != wr_hrepo)
                ):
                    skip(f"PR #{cand} metadata mismatch")
                pr_num = cand
            else:
                if not (wr_hown and wr_hrepo and wr_br and wr_sha):
                    skip("workflow_run lacks pull_requests and head metadata")
                q = urllib.parse.urlencode({"state": "open", "head": f"{wr_hown}:{wr_br}", "per_page": "100"})
                matches, done_prs = [], False
                for pg in range(1, 11):
                    pl = req("GET", f"{api}/repos/{repo}/pulls?{q}&page={pg}")
                    if not isinstance(pl, list):
                        break
                    for p in pl:
                        ph = as_dict(as_dict(p).get("head"))
                        if (
                            as_str(ph.get("sha")) == wr_sha
                            and as_str(ph.get("ref")) == wr_br
                            and as_str(as_dict(ph.get("repo")).get("full_name")) == wr_hrepo
                            and pos_int(as_dict(p).get("number"))
                        ):
                            matches.append(str(p["number"]))
                    if len(pl) < 100:
                        done_prs = True
                        break
                if not done_prs or len(matches) != 1 or (req_pr and req_pr != matches[0]):
                    skip(f"workflow_run matched {len(matches)} open PRs")
                pr_num = matches[0]
        if not re.fullmatch(r"[1-9][0-9]*", pr_num):
            skip("could not bind unique PR")

        poster = ""
        try:
            me = as_dict(req("GET", f"{api}/user"))
            if isinstance(me.get("login"), str):
                poster = me["login"].strip()
        except urllib.error.HTTPError as ue:
            if ue.code == 403 and is_builtin:
                poster = "github-actions[bot]"
            else:
                skip(f"cannot establish posting identity (HTTP {ue.code})")
        if not poster:
            skip("cannot establish posting identity")

        tid, complete = None, False
        for pg in range(1, 101):
            items = req("GET", f"{api}/repos/{repo}/issues/{pr_num}/comments?per_page=100&page={pg}")
            if not isinstance(items, list):
                break
            for c in items:
                cd = as_dict(c)
                cid = cd.get("id")
                if (
                    pos_int(cid)
                    and as_str(as_dict(cd.get("user")).get("login")) == poster
                    and as_str(cd.get("body")).splitlines()[:1] == [MARKER]
                ):
                    tid = cid
            if len(items) < 100:
                complete = True
                break
        if tid is not None:
            req("PATCH", f"{api}/repos/{repo}/issues/comments/{tid}", {"body": body})
        elif complete:
            req("POST", f"{api}/repos/{repo}/issues/{pr_num}/comments", {"body": body})
        else:
            warn("PR comment lookup incomplete")
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            warn("PR comment skipped (HTTP 403 — missing pull-requests: write; see GITHUB_STEP_SUMMARY)")
            ss = E("GITHUB_STEP_SUMMARY", "")
            if ss:
                try:
                    with open(ss, "a", encoding="utf-8") as sf:
                        sf.write("\n> **Note:** PR comment skipped (HTTP 403 — missing `pull-requests: write`; see `docs/workflows/github-actions.md`).\n")
                except OSError:
                    pass
        else:
            warn(f"PR comment failed (HTTP {exc.code})")
    except Exception as exc:
        warn(f"PR comment failed ({exc})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

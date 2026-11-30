# MIT drift.certificate/1 checker
import json, sys

CERT_SCHEMA = "drift.certificate/1"
_I, _S, _D, _A = lambda v: type(v) is int, lambda v: type(v) is str, lambda v: type(v) is dict, lambda v: type(v) is list
_N = lambda v: type(v) in (int, float)
_L = lambda v: v if _A(v) and all(map(_I, v)) else None
_M = lambda v: v if _A(v) and all(_L(r) is not None for r in v) else None
_Q = lambda a, b: a == b and (type(a) is bool) == (type(b) is bool)


def _ad(m, v):
    x, n, lo, hi = map(m.get, ("in", "not_in", "min", "max"))
    if "in" in m and (not _A(x) or not any(_Q(e, v) for e in x)): return 0
    if _A(n) and any(_Q(e, v) for e in n): return 0
    return not (_N(lo) and (not _N(v) or v < lo)) and not (_N(hi) and (not _N(v) or v > hi))


def _fark(k, g):
    rs, rh, us = _M(g("rows")), _L(g("rhs")), _L(g("multipliers"))
    if not (rs and rh and us and len(rh) == len(rs) == len(us) and rs[0] and len({len(r) for r in rs}) == 1): return 0
    cs, rb = [sum(u * x for u, x in zip(us, c)) for c in zip(*rs)], sum(u * b for u, b in zip(us, rh))
    if k == "farkas_div":
        m = g("modulus")
        return _I(m) and m >= 2 and all(v % m == 0 for v in cs) and rb % m != 0
    return min(us) >= 0 and max(us) > 0 and not any(cs) and rb < 0


def _core(g):
    ms, rl = g("members"), g("relief")
    if not (_A(ms) and _A(rl) and 2 <= len(ms) == len(rl) and all(_D(m) and _S(m.get("contract")) and m["contract"] for m in ms)): return 0
    if len({m["contract"] for m in ms}) != len(ms): return 0
    lo, hi, fs = [m["min"] for m in ms if _N(m.get("min"))], [m["max"] for m in ms if _N(m.get("max"))], [m["in"] for m in ms if _A(m.get("in"))]
    if not ((lo and hi and max(lo) > min(hi)) or (fs and not any(all(_ad(m, x) for m in ms) for x in min(fs, key=len)))): return 0
    return all(_D(r) and r.get("drop") == ms[i]["contract"] and "witness" in r and not _ad(ms[i], r["witness"]) and all(_ad(m, r["witness"]) for j, m in enumerate(ms) if j != i) for i, r in enumerate(rl))


def _sched(g):
    ws, cs, mx, rw, wt = _L(g("weights")), _L(g("colors")), _M(g("mutex", [])), _M(g("rw", [])), _L(g("floor_witness"))
    fk, sp, fl, gp, opt = map(g, ("floor_kind", "span", "floor", "gap", "optimal"))
    if not (ws and cs is not None and mx is not None and rw is not None and wt and len(cs) == len(ws) and _I(sp) and _I(fl) and _I(gp) and fk in ("clique", "rw_path") and (opt is None or type(opt) is bool)): return 0
    n, ms2, rs2 = len(ws), set(), set()
    adj = [[] for _ in range(n)]
    for u, v in mx:
        if not (0 <= u < n > v >= 0 and u != v and cs[u] != cs[v]): return 0
        ms2 |= {(u, v), (v, u)}
        a, b = (u, v) if cs[u] < cs[v] else (v, u)
        adj[a].append(b)
    for u, v in rw:
        if not (0 <= u < n > v >= 0 and u != v and cs[u] < cs[v]): return 0
        rs2.add((u, v))
        adj[u].append(v)
    d = list(ws)
    for u in sorted(range(n), key=lambda x: (cs[x], x)):
        for v in adj[u]: d[v] = max(d[v], d[u] + ws[v])
    okw = all(0 <= u < n for u in wt) and ((min(ws[u] for u in wt) >= 0 and all(a != b and (a, b) in ms2 for i, a in enumerate(wt) for b in wt[i+1:])) if fk == "clique" else all(e in rs2 for e in zip(wt, wt[1:])))
    return max(d) == sp and okw and sum(ws[u] for u in wt) == fl and sp >= fl and gp == sp - fl and not (opt is True and gp != 0)


def verify_certificate_py(c):
    if not _D(c) or not _S(c.get("kind")): return False, "", "bad"
    k, g = c["kind"], c.get
    try:
        if k == "diff_cycle":
            ns, ws = g("nodes"), _L(g("weights"))
            ok = _A(ns) and all(map(_S, ns)) and ws and len(ns) >= 1 and len(ws) == len(ns) and sum(ws) < 0
        elif k in ("farkas_div", "farkas_ineq"): ok = _fark(k, g)
        elif k == "conflict_core": ok = _core(g)
        elif k == "schedule_bound": ok = _sched(g)
        else: return False, k, "?"
    except ValueError: ok = 0
    return (True, k, "") if ok else (False, k, "bad")


def verify_certificate_bundle_py(d):
    if not _D(d) or d.get("schema") != CERT_SCHEMA or not _A(d.get("certificates")): return False, [{"ok": False}]
    r = [{"ok": o, "kind": k, "reason": e} for o, k, e in map(verify_certificate_py, d["certificates"])]
    return all(x["ok"] for x in r), r


def run_certificates_cli(p, js, dec):
    try:
        ok, r = verify_certificate_bundle_py(dec(p.read_text("utf-8")))
    except Exception as e:
        print(e, file=sys.stderr)
        return 2
    print(json.dumps({"ok": ok, "schema": CERT_SCHEMA, "results": r}, sort_keys=True) if js else f"certs: {'ok' if ok else 'bad'} ({len(r)})")
    return 0 if ok else 1

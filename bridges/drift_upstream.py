"""Upstream boundary bundle discovery and stub synthesis for DRIFT Python."""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

try: from . import drift_probes as _pm
except ImportError: import drift_probes as _pm  # type: ignore[no-redef]
_cli, _sec, _ce, _uic = _pm.sib(__package__, __file__, 'drift_cli', 'drift_security', 'drift_ui_recovery', 'drift_ui_collector')
_is_relational_map, clone_json, split_resource_pointer, desugar_03_rel = _sec._is_relational_map, _sec.clone_json, _sec.split_resource_pointer, _ce.desugar_03_rel
_is_num = lambda val: isinstance(val, (int, float)) and not isinstance(val, bool)


def apply_bare_witness_at_ptr(dest, src, ptr):
    if not isinstance(ptr, str) or (ptr and not ptr.startswith('/')): return (False, dest)
    if not ptr: return (True, clone_json(src))
    same = lambda a, b: (isinstance(a, Mapping) and isinstance(b, Mapping)) or (isinstance(a, list) and isinstance(b, list))
    if not same(dest, src): return (True, clone_json(src))
    segs = [s.replace('~1', '/').replace('~0', '~') for s in ptr[1:].split('/')]
    cd, cs = dest, src
    for i, seg in enumerate(segs):
        last = i == len(segs) - 1
        if isinstance(cs, Mapping):
            if seg not in cs: return (False, dest)
            sn = cs[seg]
            if last or seg not in cd or not same(cd[seg], sn): cd[seg] = clone_json(sn); return (True, dest)
            cd, cs = cd[seg], sn
        elif isinstance(cs, list) and (seg == '0' or (seg.isdigit() and not seg.startswith('0'))) and int(seg) < len(cs):
            idx = int(seg); sn, added = cs[idx], len(cd) <= idx
            while len(cd) <= idx: cd.append(clone_json(cs[len(cd)]))
            if added: return (True, dest)
            if last or not same(cd[idx], sn): cd[idx] = clone_json(sn); return (True, dest)
            cd, cs = cd[idx], sn
        else: return (False, dest)
    return (True, dest)


def write_pointer(target, raw_ptr, value, bare: bool = False):
    _, ptr = ('', raw_ptr) if bare else split_resource_pointer(raw_ptr)
    if ptr == '': return clone_json(value)
    if not isinstance(ptr, str) or not ptr.startswith('/'): raise ValueError(f'invalid RFC 6901 JSON Pointer "{raw_ptr}"')
    segs = [s.replace('~1', '/').replace('~0', '~') for s in ptr[1:].split('/')]

    def put_at(cur, idx):
        seg, last = segs[idx], idx == len(segs) - 1
        n_idx = not last and (segs[idx + 1] == '0' or (segs[idx + 1].isdigit() and not segs[idx + 1].startswith('0')))
        if (seg == '0' or (seg.isdigit() and not seg.startswith('0'))) and isinstance(cur, list):
            ai, arr = int(seg), list(cur)
            while len(arr) <= ai: arr.append(None)
            arr[ai] = clone_json(value) if last else put_at(arr[ai] if isinstance(arr[ai], (dict, list)) else ([] if n_idx else {}), idx + 1)
            return arr
        obj = dict(cur) if isinstance(cur, Mapping) else {}
        obj[seg] = clone_json(value) if last else put_at(obj[seg] if isinstance(obj.get(seg), (Mapping, list)) else ([] if n_idx else {}), idx + 1)
        return obj

    return put_at(target, 0)


def _rel_peer_rank(val, rk):
    if not _is_relational_map(val, rk): return 0
    if isinstance(val.get('sum_fields'), (list, tuple)): return 2 + len(val['sum_fields'])
    return 1 if any(k in val for k in ('eq_field', 'ge_field', 'le_field')) else 0


def read_pointer(target, raw_ptr, bare: bool = False):
    if not isinstance(raw_ptr, str): return (False, None)
    res, ptr = ('', raw_ptr) if bare else split_resource_pointer(raw_ptr)
    cur = target[res] if res and isinstance(target, Mapping) and res in target else target
    if ptr == '': return (True, cur)
    if not ptr.startswith('/'): return (False, None)
    for seg in (s.replace('~1', '/').replace('~0', '~') if '~' in s else s for s in ptr[1:].split('/')):
        if isinstance(cur, (list, tuple)):
            if not (seg == '0' or (seg.isdigit() and not seg.startswith('0'))): return (False, None)
            idx = int(seg)
            if idx < 0 or idx >= len(cur): return (False, None)
            cur = cur[idx]
        elif isinstance(cur, Mapping) and seg in cur:
            cur = cur[seg]
        elif callable(cur):
            cur = cur(seg)
            if cur is None: return (False, None)
        elif hasattr(cur, 'getAttribute') and callable(getattr(cur, 'getAttribute')):
            if seg == 'dataset':
                el = cur
                cur = lambda k, e=el: e.getAttribute('data-' + re.sub(r'[A-Z]', lambda m: '-' + m.group(0).lower(), k))
            else:
                cur = cur.getAttribute(seg)
                if cur is None: return (False, None)
        else:
            return (False, None)
    return (True, cur)


def _build_peer_index(raw_when_map, raw_then_map, wp, tp, rk):
    when_map = {k: (desugar_03_rel(v) if isinstance(v, Mapping) else v) for k, v in raw_when_map.items()}
    then_map = {k: (desugar_03_rel(v) if isinstance(v, Mapping) else v) for k, v in raw_then_map.items()}
    idx = {}
    for wk, wv in when_map.items():
        if not _is_relational_map(wv, rk):
            idx[wk] = idx[f'when.{wk}'] = wv
            p = split_resource_pointer(wp.get(wk, ''))[1]
            if p.startswith('/'): idx[p] = wv
    rel_entries = []
    for tk, tv in then_map.items():
        if _is_relational_map(tv, rk):
            rel_entries.append((tk, tv))
        else:
            idx[tk] = idx[f'then.{tk}'] = tv
            p = split_resource_pointer(tp.get(tk, ''))[1]
            if p.startswith('/'): idx[p] = tv
    if rel_entries:
        rel_entries.sort(key=lambda e: (_rel_peer_rank(e[1], rk), e[0]))
        peer_fn = lambda ref: _resolve_stub_peer(ref, {}, idx, wp, tp, rk)
        for _ in range(8):
            progress = False
            for tk, tv in rel_entries:
                if tk not in idx and not any(k in tv and not peer_fn(tv[k])[0] for k in ('eq_field', 'ge_field', 'le_field')) and not (isinstance(tv.get('sum_fields'), (list, tuple)) and any(not peer_fn(sf)[0] for sf in tv['sum_fields'])):
                    w = witness_value(tv, rk, lambda x: x, peer_fn)
                    idx[tk] = idx[f'then.{tk}'] = w
                    p = split_resource_pointer(tp.get(tk, ''))[1]
                    if p.startswith('/'): idx[p] = w
                    progress = True
            if not progress: break
    return idx


def _resolve_stub_peer(ref, base, peer_idx, wp, tp, rk):
    if not isinstance(ref, str) or not ref.strip(): return (False, None)
    s = ref.strip()
    qn = s[5:] if s.startswith(('then.', 'when.')) else s
    pms = (tp,) if s.startswith('then.') else ((wp,) if s.startswith('when.') else (tp, wp))
    bare = qn.lstrip('/')
    if s.startswith('/'):
        ok, val = read_pointer(base, s)
        if ok and not _is_relational_map(val, rk): return (True, val)
    else:
        if isinstance(base, Mapping) and qn in base and not _is_relational_map(base[qn], rk): return (True, base[qn])
        for pm in pms:
            if pm and qn in pm:
                ok, val = read_pointer(base, split_resource_pointer(pm[qn])[1])
                if ok and not _is_relational_map(val, rk): return (True, val)
        ok, val = read_pointer(base, '/' + bare)
        if ok and not _is_relational_map(val, rk): return (True, val)
    tgt = split_resource_pointer(s if s.startswith('/') else (tp.get(qn) or wp.get(qn) or ('/' + bare)))[1]
    for cand in (s, qn, bare, tgt):
        if cand and cand in peer_idx: return (True, peer_idx[cand])
    return (False, None)


def _resolve_rel_bounds(val, peer_fn):
    if 'eq' in val and 'balance_fields' not in val and 'sum_fields' not in val and 'peer' not in val:
        return (True, val['eq'], None, None)
    if peer_fn is not None and 'eq_field' in val:
        ok, eq_v = peer_fn(val['eq_field'])
        if ok: return (True, eq_v, None, None)
    lo = val['min'] if _is_num(val.get('min')) else None
    hi = val['max'] if _is_num(val.get('max')) else None
    if _is_num(val.get('approx')):
        ap_v = float(val['approx'])
        lo = ap_v if lo is None or ap_v > lo else lo
        hi = ap_v if hi is None or ap_v < hi else hi
    if peer_fn is not None and 'ge_field' in val:
        ok, ge_v = peer_fn(val['ge_field'])
        if ok and _is_num(ge_v): lo = ge_v if lo is None or ge_v > lo else lo
    if peer_fn is not None and 'le_field' in val:
        ok, le_v = peer_fn(val['le_field'])
        if ok and _is_num(le_v): hi = le_v if hi is None or le_v < hi else hi
    if peer_fn is not None and isinstance(val.get('sum_fields'), (list, tuple)) and len(val['sum_fields']) >= 2:
        s_val, all_ok = 0, True
        for sf in val['sum_fields']:
            ok, sv = peer_fn(sf)
            if not ok or not _is_num(sv):
                all_ok = False
                break
            s_val = s_val + sv
        if all_ok:
            if isinstance(s_val, float): s_val = round(s_val, 12)
            lo = s_val if lo is None or s_val > lo else lo
            hi = s_val if hi is None or s_val < hi else hi
    return (False, None, lo, hi)


def _build_affix_str(val, length):
    pfx, sfx = (val['prefix'] if isinstance(val.get('prefix'), str) else ''), (val['suffix'] if isinstance(val.get('suffix'), str) else '')
    return f"{pfx}{'x' * max(0, length - len(pfx) - len(sfx))}{sfx}"


def witness_value(val, rk, clone_fn, peer_fn=None):
    return witness_variants(val, rk, clone_fn, peer_fn)[0]


def witness_variants(raw_val, rk, clone_fn, peer_fn=None):
    val = desugar_03_rel(raw_val) if isinstance(raw_val, Mapping) else raw_val
    if _is_relational_map(val, rk):
        eq_ok, eq_v, lo, hi = _resolve_rel_bounds(val, peer_fn)
        if eq_ok: return [clone_fn(eq_v)]
        if isinstance(val.get('in'), (list, tuple)) and val['in']:
            filt = [x for x in val['in'] if (lo is None or (_is_num(x) and x >= lo)) and (hi is None or (_is_num(x) and x <= hi))]
            return [clone_fn(x) for x in (filt or val['in'])]
        if lo is not None and hi is not None: return [lo] if lo == hi else [lo, hi]
        if lo is not None or hi is not None: return [lo if lo is not None else hi]
        if isinstance(val.get('contains'), (list, tuple)) and val['contains']:
            out = [clone_fn(x) for x in val['contains']]
            min_l = max(1 if val.get('non_empty') is True else 0, int(val.get('min_len') or 0) if type(val.get('min_len')) is int else 0)
            while len(out) < min_l: out.append(clone_fn(val['contains'][0]))
            return [out]
        if isinstance(val.get('prefix'), str) or isinstance(val.get('suffix'), str) or type(val.get('min_len')) is int or type(val.get('max_len')) is int or val.get('non_empty') is True:
            pfx_len, sfx_len = (len(val['prefix']) if isinstance(val.get('prefix'), str) else 0), (len(val['suffix']) if isinstance(val.get('suffix'), str) else 0)
            llo = max(1 if val.get('non_empty') is True else 0, int(val.get('min_len') or 0) if type(val.get('min_len')) is int else 0, pfx_len + sfx_len)
            lhi = int(val['max_len']) if type(val.get('max_len')) is int else llo
            return [_build_affix_str(val, llo), _build_affix_str(val, lhi)] if lhi > llo else [_build_affix_str(val, llo)]
        if 'sum_total' in val or 'monotonic' in val or 'step_max_delta' in val:
            st = val.get('sum_total')
            tgt = float(st) if _is_num(st) else (float(st['eq']) if isinstance(st, Mapping) and _is_num(st.get('eq')) else ((float(st['min']) + float(st['max'])) / 2.0 if isinstance(st, Mapping) and _is_num(st.get('min')) and _is_num(st.get('max')) else (float(st['min']) if isinstance(st, Mapping) and _is_num(st.get('min')) else (float(st['max']) if isinstance(st, Mapping) and _is_num(st.get('max')) else 1.0))))
            eps = min(0.2, float(val['step_max_delta']) / 2.0) if _is_num(val.get('step_max_delta')) and float(val['step_max_delta']) > 0.0 else 0.2
            mode = str(val.get('monotonic') or '')
            if mode in ('strictly_decreasing', 'non_increasing'):
                a = round(tgt / 2.0 + eps / 2.0, 12)
                return [[a, round(tgt - a, 12)]] if 'sum_total' in val else [[round(1.0 + eps, 12), 1.0]]
            if mode in ('strictly_increasing', 'non_decreasing'):
                a = round(tgt / 2.0 - eps / 2.0, 12)
                return [[a, round(tgt - a, 12)]] if 'sum_total' in val else [[1.0, round(1.0 + eps, 12)]]
            return [[round(tgt / 2.0, 12), round(tgt - round(tgt / 2.0, 12), 12)]]
        return ['']
    return [clone_fn(val)]


_HOMOLOGS = frozenset({'1:2', 'a:b', 'x:y', 'left:right', 'src:dst', 'source:target', 'from:to', 'primary:secondary', 'first:second'})


def _is_homologous_key(a: str, b: str) -> bool:
    if a == b: return False
    la, lb = a.lower(), b.lower()
    ta, tb = la.split('_'), lb.split('_')
    if len(ta) == len(tb) >= 2:
        diffs = [(ta[i], tb[i]) for i in range(len(ta)) if ta[i] != tb[i]]
        if len(diffs) == 1 and (f'{diffs[0][0]}:{diffs[0][1]}' in _HOMOLOGS or f'{diffs[0][1]}:{diffs[0][0]}' in _HOMOLOGS): return True
    return len(la) == len(lb) >= 2 and la[:-1] == lb[:-1] and la[-1] in '12abxy' and lb[-1] in '12abxy'


def synthesize_view_output(view, case_id, base, then_map, extract_proj_fn, write_ptr_fn, clone_fn, rk):
    wp, tp = extract_proj_fn(view, 'when'), extract_proj_fn(view, 'then')
    case_m = (view.get('cases') or {}).get(case_id) or {}
    when_map = {k: (desugar_03_rel(v) if isinstance(v, Mapping) else v) for k, v in (case_m.get('when') or {}).items()}
    tbl = {k: (desugar_03_rel(v) if isinstance(v, Mapping) else v) for k, v in ((then_map if then_map is not None else case_m.get('then')) or {}).items()}
    out = clone_fn(base if isinstance(base, Mapping) else {})
    peer_idx = _build_peer_index(when_map, tbl, wp, tp, rk)
    peer_fn = lambda ref: _resolve_stub_peer(ref, out, peer_idx, wp, tp, rk)
    resolved = {}
    for k, v in sorted(tbl.items(), key=lambda e: (_rel_peer_rank(e[1], rk), e[0])):
        vars_v = witness_variants(v, rk, clone_fn, peer_fn)
        w = vars_v[0]
        if len(vars_v) > 1 and not (isinstance(v, Mapping) and 'eq_field' in v):
            for pk, pv in resolved.items():
                if _is_homologous_key(pk, k) and pv == w and type(pv) is type(w):
                    w = next((c for c in vars_v[1:] if c != pv or type(c) is not type(pv)), w)
                    break
        resolved[k] = peer_idx[k] = w
        p = split_resource_pointer(tp.get(k, ''))[1]
        if p.startswith('/'): peer_idx[p] = w
        if k in tp: out = write_ptr_fn(out, tp[k], w)
    for k in tbl:
        if k not in tp and isinstance(out, dict): out[k] = resolved[k]
    return out


def _lookup_when_input(when_input, wk, wp):
    if wk in when_input: return (True, when_input[wk])
    raw_p = wp.get(wk, '')
    for p in (raw_p, split_resource_pointer(raw_p)[1], '/' + wk):
        if p:
            if p in when_input: return (True, when_input[p])
            ok, val = read_pointer(when_input, p)
            if ok: return (True, val)
    return (False, None)


def resolve_stub_case_id(view: Mapping[str, Any], id_or_res: str, case_or_when: str | Mapping[str, Any], base: Mapping[str, Any] | None, extract_proj_fn: Callable[[Mapping[str, Any], str], dict[str, str]], write_ptr_fn: Callable[[Any, str, Any], Any], clone_fn: Callable[[Any], Any], rk: frozenset[str]) -> str:
    cases = view.get('cases') if isinstance(view, Mapping) else None
    if isinstance(case_or_when, str):
        cm = cases.get(case_or_when) if isinstance(cases, Mapping) else None
        if not isinstance(cm, Mapping): raise KeyError(f'contract "{id_or_res}" has no case "{case_or_when}"')
        if 'status' in cm: raise ValueError(f'case "{case_or_when}" of contract "{id_or_res}" is {cm["status"]} and cannot be stubbed')
        return case_or_when
    if not isinstance(case_or_when, Mapping) or not isinstance(cases, Mapping): raise KeyError(f'contract "{id_or_res}" has no case matching when input')
    wp, tp, best_score, best_cases = extract_proj_fn(view, 'when'), extract_proj_fn(view, 'then'), 0, []
    for cid in sorted(cases.keys()):
        cm = cases[cid]
        if not isinstance(cm, Mapping) or 'status' in cm or not isinstance(cm.get('when'), Mapping): continue
        matched, compat = 0, True
        for wk, raw_wv in cm['when'].items():
            wv = raw_wv['eq'] if isinstance(raw_wv, Mapping) and len(raw_wv) == 1 and 'eq' in raw_wv else raw_wv
            ok, actual = _lookup_when_input(case_or_when, wk, wp)
            if ok:
                if actual != wv or type(actual) is not type(wv): compat = False; break
                matched += 1
        if compat and matched > 0:
            if matched > best_score: best_score, best_cases = matched, [cid]
            elif matched == best_score: best_cases.append(cid)
    if not best_cases: raise KeyError(f'contract "{id_or_res}" has no case matching when input')
    if len(best_cases) >= 2:
        pl = _uic.get_bridge_plan(view) if not base else None
        vars_by_c: list[dict[str, list[Any]]] = []
        for c in best_cases:
            pc = ((pl or {}).get('cases') or {}).get(c) if isinstance(pl, Mapping) else None
            if isinstance(pc, Mapping) and isinstance(pc.get('stub_variants'), list) and pc['stub_variants'] and isinstance(pc.get('then_pointers'), Mapping):
                m: dict[str, list[Any]] = {}
                for _, ptr in sorted(pc['then_pointers'].items()):
                    vals: list[Any] = []
                    for sv in pc['stub_variants']:
                        ok_p, rv = read_pointer(sv, str(ptr), True)
                        if ok_p and not any(x == rv and type(x) is type(rv) for x in vals): vals.append(rv)
                    m.setdefault(str(ptr), vals)
                vars_by_c.append(m)
                continue
            cm, t_tbl = cases[c], cases[c].get('then') or {}
            p_idx = _build_peer_index(cm.get('when') or {}, t_tbl, wp, tp, rk)
            p_fn = lambda ref, idx=p_idx: _resolve_stub_peer(ref, base, idx, wp, tp, rk)
            m = {}
            for tk in sorted(t_tbl.keys()): m.setdefault(split_resource_pointer(tp.get(tk, ''))[1] or tk, witness_variants(t_tbl[tk], rk, clone_fn, p_fn))
            vars_by_c.append(m)
        for i, c1 in enumerate(best_cases):
            for j in range(i + 1, len(best_cases)):
                for ptr, v1 in vars_by_c[i].items():
                    if ptr in vars_by_c[j]:
                        v2 = vars_by_c[j][ptr]
                        if v1 != v2 or [type(x) for x in v1] != [type(x) for x in v2]: raise ValueError(f'ambiguous boundary projection on "{id_or_res}" ({ptr}) across {c1}, {best_cases[j]}')
    return best_cases[0]


def synthesize_view_variants(view, case_id, base, extract_proj_fn, write_ptr_fn, clone_fn, rk):
    wp, tp = extract_proj_fn(view, 'when'), extract_proj_fn(view, 'then')
    case_m = (view.get('cases') or {}).get(case_id) or {}
    when_map = {k: (desugar_03_rel(v) if isinstance(v, Mapping) else v) for k, v in (case_m.get('when') or {}).items()}
    tbl = {k: (desugar_03_rel(v) if isinstance(v, Mapping) else v) for k, v in (case_m.get('then') or {}).items()}
    peer_idx = _build_peer_index(when_map, tbl, wp, tp, rk)
    peer_fn = lambda ref: _resolve_stub_peer(ref, base, peer_idx, wp, tp, rk)
    keys = sorted(tbl.keys())
    d, vars_by_key = len(keys), [witness_variants(tbl[k], rk, clone_fn, peer_fn) for k in keys]
    cur, max_exc, out = {keys[i]: vars_by_key[i][0] for i in range(d)}, (2 if d >= 3 else d), []

    def dfs(pos: int, exc: int) -> None:
        if pos == d or exc >= max_exc:
            eff = {k: (tbl[k] if _rel_peer_rank(tbl[k], rk) > 0 and cur[k] == vars_by_key[i][0] else cur[k]) for i, k in enumerate(keys)}
            out.append(synthesize_view_output(view, case_id, base, eff, extract_proj_fn, write_ptr_fn, clone_fn, rk))
            return
        dfs(pos + 1, exc)
        vars_p, k = vars_by_key[pos], keys[pos]
        for idx in range(1, len(vars_p)):
            cur[k] = vars_p[idx]
            dfs(pos + 1, exc + 1)
        cur[k] = vars_p[0]

    dfs(0, 0)
    return out


v2_session_events_dir = _pm.v2_session_events_dir


def discover_events_dir(cwd: Path, environ: Mapping[str, str]) -> str:
    sd = _pm.validate_shadow_state_dir(cwd, environ)
    base_s = environ.get('DRIFT_EVENTS_ROOT', '').strip()
    base: Path | None = Path(base_s) if base_s else None
    wt_root = cwd
    pick = lambda d: next((d / s / 'events' for s in ('.drift', '.drift-work') if (d / s / 'events').is_dir()), None)
    if sd:
        sd_p = Path(sd)
        mf = sd_p / 'shadow.toml'
        txt = mf.read_text(encoding='utf-8') if mf.is_file() else ''
        m = re.search(r'(?m)^\s*source_root\s*=\s*"([^"]*)"', txt) if txt else None
        sr = environ.get('DRIFT_SOURCE_ROOT', '').strip() or (m.group(1) if m else '')
        if sr: wt_root = (sd_p / sr).resolve()
        if base is None: base = pick(sd_p) or (sd_p / '.drift-work' / 'events' if not environ.get('DRIFT_RESOLVED', '').strip() else None)
    else:
        cur, area = cwd.resolve(), None
        while True:
            if base is None: base = pick(cur)
            if (cur / '.drift' / 'config.toml').is_file() or (cur / '.drift' / 'contracts').is_dir(): area = cur; break
            if cur.parent == cur: break
            cur = cur.parent
        if area is not None:
            wt_root = area
            if base is None and not environ.get('DRIFT_RESOLVED', '').strip(): base = area / '.drift-work' / 'events'
    return v2_session_events_dir(base, wt_root, environ) if base is not None else ''



def resolve_seam_mutated_then(cur_ctx, prod_view, id_or_res, resolved_case_id, escape_ptr_fn, apply_mut_fn):
    m = getattr(cur_ctx, 'mutation_override', None) if cur_ctx is not None else None
    if not isinstance(m, Mapping) or not isinstance(m.get('path'), str):
        return None
    prod_id = str(prod_view.get('id') or id_or_res)
    pfx = f"/cases/{escape_ptr_fn(str(m.get('case', '')))}/seam/{escape_ptr_fn(prod_id)}#{escape_ptr_fn(resolved_case_id)}/"
    if not m['path'].startswith(pfx):
        return None
    sub_path = f"/cases/{escape_ptr_fn(resolved_case_id)}/then/{m['path'][len(pfx):]}"
    raw_then = dict(((prod_view.get('cases') or {}).get(resolved_case_id) or {}).get('then') or {})
    cur_ctx._mut_hit = True
    return apply_mut_fn(raw_then, prod_id, resolved_case_id, sub_path, m.get('after'), 'then', None)


def run_seam_bounds_checks(ctx, case_id, id_or_res, prod_case_or_when, checks, base, resolve_stub_fn, build_variants_fn):
    ctx._require_tagged(case_id)
    prod_view, prod_case_id = resolve_stub_fn(id_or_res, prod_case_or_when, base)
    prod_id = str(prod_view.get('id') or id_or_res)
    variants = build_variants_fn(prod_view, prod_case_id, base)
    exec_fn = checks if callable(checks) else (checks.get('execute') if isinstance(checks, Mapping) and callable(checks.get('execute')) else None)
    if exec_fn is None:
        raise ValueError(f'check_seam_bounds for {ctx.contract_id}.{case_id} requires an execute callable or mapping with execute')
    proj_checks = checks if isinstance(checks, Mapping) else None
    for variant in variants:
        try:
            observed = exec_fn(variant)
            ctx.check_projection(case_id, observed, proj_checks)
        except AssertionError as e:
            if '[seam counterexample:' not in str(e):
                raise AssertionError(f'{ctx.contract_id}.{case_id} failed on seam {prod_id}#{prod_case_id} [seam counterexample: {json.dumps(variant, sort_keys=True)}]: {e}') from e
            raise


def run_case_mutants(mut_cfg, mut_out, ctx, contract, passed, elapsed, time_mod, with_mut_fn, make_ctx_fn, fn, dump_json_fn):
    targets = [m for cid in ctx.cases for m in mut_cfg['by_case'].get(f'{contract}\x00{cid}', ())]
    if not targets:
        return
    budget_s, mut_start, over, lines = max(0.25 * len(targets), 20.0 * len(targets) * elapsed), time_mod.perf_counter(), False, []
    for target in targets:
        outcome = 'inconclusive'
        if not passed or over or time_mod.perf_counter() - mut_start > budget_s:
            over = over or passed
        else:
            thrown, failed, m_ctx = None, False, make_ctx_fn(target)
            try:
                with_mut_fn(target, lambda c=m_ctx: fn(c))
            except BaseException as m_err:
                failed, thrown = True, m_err
            if time_mod.perf_counter() - mut_start > budget_s:
                over = True
            elif not failed:
                outcome = 'survived'
            elif isinstance(thrown, AssertionError) and getattr(m_ctx, '_mut_hit', False) and (getattr(m_ctx, '_then_hit', False) or bool(m_ctx.reads.get(target['case']))):
                outcome = 'killed'
        lines.append(dump_json_fn({'manifest': mut_cfg['manifest_id'], 'contract': target['contract'], 'digest': target['digest'], 'mutant': target['id'], 'case': target['case'], 'outcome': outcome, 'control': 'passed' if passed else 'failed'}))
    with mut_out.open('a', encoding='utf-8') as fh:
        fh.write('\n'.join(lines) + '\n')


_UP_CACHE: dict[str, dict[str, tuple[dict[str, Any], Path]]] = {}


def clear_upstream_cache() -> None:
    _UP_CACHE.clear()


def find_upstream_contract(id_or_res: str, cwd: Path | None = None) -> tuple[dict[str, Any], Path] | None:
    cur = (cwd or Path.cwd()).resolve()
    up_dir: Path | None = None
    while True:
        if (cur / '.drift' / 'upstream').is_dir():
            up_dir = cur / '.drift' / 'upstream'
            break
        if cur.parent == cur:
            break
        cur = cur.parent
    if up_dir is None:
        return None
    dk = str(up_dir)
    idx = _UP_CACHE.get(dk)
    if idx is None:
        idx = {}
        for fp in sorted(up_dir.glob('*.json')):
            try:
                doc = json.loads(fp.read_text(encoding='utf-8').lstrip('\ufeff'))
                if not isinstance(doc, Mapping):
                    continue
                area = doc.get('area') if isinstance(doc.get('area'), str) else ''
                cts = doc.get('contracts') if doc.get('kind') == 'boundary' and isinstance(doc.get('contracts'), list) else ([doc] if isinstance(doc.get('id'), str) else [])
                for c in (x for x in cts if isinstance(x, Mapping)):
                    hit, cid = (dict(c), fp), c.get('id') if isinstance(c.get('id'), str) else ''
                    if cid:
                        idx.setdefault(cid, hit)
                        if area:
                            idx.setdefault(f'{area}:{cid}', hit)
                    sc = c.get('scope') if isinstance(c.get('scope'), Mapping) else {}
                    for r in list(sc.get('out') or ()) + list(sc.get('writes') or ()) + list(sc.get('reads') or ()):
                        rs, base = str(r), str(r).partition('#')[0]
                        idx.setdefault(rs, hit)
                        if base:
                            idx.setdefault(base, hit)
            except Exception:
                pass
        _UP_CACHE[dk] = idx
    return idx.get(id_or_res) or idx.get(str(id_or_res).partition('#')[0])

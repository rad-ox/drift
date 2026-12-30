"""Surface key evaluation helper for the DRIFT Python bridge."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

try: from . import drift_probes as _pm
except ImportError: import drift_probes as _pm  # type: ignore[no-redef]
_ui = _pm.sib(__package__, __file__, 'drift_ui')
_map = _ui._map


_is_fin = _ui._is_fin_num


def unwrap_03_eq(v: Any) -> Any:
    return v['eq'] if isinstance(v, Mapping) and len(v) == 1 and 'eq' in v else v


def build_when_env(wt: Mapping[str, Any] | None, wp: Mapping[str, str] | None, tt: Mapping[str, Any] | None, tp: Mapping[str, str] | None, pay: Any = None, ew: Mapping[str, Any] | None = None, rp: Any = None, cr: Any = None, cid: str = '', cs: str = '') -> dict[str, Any]:
    env: dict[str, Any] = {}
    he = isinstance(ew, Mapping) or (isinstance(pay, Mapping) and (isinstance(pay.get('when'), Mapping) or isinstance(pay.get('before'), Mapping)))
    if not he:
        for k, v in (wt or {}).items():
            if not isinstance(v, Mapping): env[str(k)] = v
            elif 'eq' in v and 'peer' not in v and 'eq_field' not in v: env[str(k)] = v['eq']
    if isinstance(ew, Mapping): env.update({str(k): v for k, v in ew.items()})
    if isinstance(pay, Mapping):
        for sk in ('when', 'before'):
            if isinstance(sub := pay.get(sk), Mapping): env.update({str(k): v for k, v in sub.items()})
        for pk, pv in pay.items():
            if isinstance(pk, str) and pk.startswith('when.') and len(pk) > 5: env[pk[5:]] = pv
        if isinstance(wp, Mapping) and wp and rp is not None:
            tps = set((tp or {}).values()) | {f'/{k}' for k in (tt or ())}
            srcs = (ew, pay.get('when') if isinstance(pay.get('when'), Mapping) else None, pay.get('before') if isinstance(pay.get('before'), Mapping) else None)
            for k, ptr in wp.items():
                for s in srcs:
                    if isinstance(s, Mapping):
                        ok, val = rp(s, ptr)
                        if ok: env[str(k)] = val; break
                else:
                    if not he and ptr and ptr not in tps and k not in (tt or ()):
                        ok, val = rp(pay, ptr)
                        if ok: env[str(k)] = val
    if he and isinstance(wt, Mapping) and cr is not None:
        for k, we in wt.items():
            if k in env:
                aw = env[k]
                if isinstance(we, Mapping): cr(cid, cs, f'when.{k}', we, aw, env, wp or {}, None, env)
                elif aw != we: raise AssertionError(f'{cid}.{cs}: exp when.{k}={we!r}, got {aw!r}')
    return env


def resolve_peer_value(ref: Any, pay: Any, proj: Mapping[str, str], we: Mapping[str, Any] | None, rp: Any) -> tuple[bool, Any]:
    if not isinstance(ref, str) or not ref.strip(): return (False, None)
    r = ref.strip()
    if r.startswith('when.'):
        k = r[5:]
        if not k: return (False, None)
        if isinstance(we, Mapping):
            if k in we: return (True, we[k])
            if r in we: return (True, we[r])
        if isinstance(pay, Mapping) and we is None:
            if r in pay: return (True, pay[r])
            for sk in ('when', 'before'):
                if isinstance(s := pay.get(sk), Mapping) and k in s: return (True, s[k])
        return (False, None)
    if r.startswith('then.'):
        k = r[5:]
        if not k: return (False, None)
        ts = pay.get('then') if isinstance(pay, Mapping) and isinstance(pay.get('then'), Mapping) and k not in pay else pay
        if k in proj:
            ok, pv = rp(ts, proj[k])
            if ok: return (True, pv)
        if isinstance(ts, Mapping) and k in ts: return (True, ts[k])
        if isinstance(pay, Mapping) and r in pay: return (True, pay[r])
        return (False, None)
    if r.startswith('/'): return rp(pay, r)
    if r in proj: return rp(pay, proj[r])
    if isinstance(pay, Mapping) and r in pay: return (True, pay[r])
    if isinstance(we, Mapping) and r in we: return (True, we[r])
    return (False, None)


def check_surface_key(cid: str, cs: str, key: str, exp: Any, v: Mapping[str, Any], tt: Mapping[str, Any], proj: Mapping[str, str] | None, mov: Any, cr: Any) -> bool:
    pfx = f'{cid}.{cs}'
    def fu(msg: str) -> None:
        em = v.get('evidence') if isinstance(v, Mapping) else None
        if isinstance(em, dict) and isinstance(em.get('unverifiable_checks'), int):
            em['unverifiable_checks'] += 1
            if isinstance(em.get('unverifiable_reasons'), list): em['unverifiable_reasons'].append(f'unverifiable_then:{key}')
        raise AssertionError(msg)
    def aeq(e: Any, a: Any) -> None:
        if a != e: raise AssertionError(f'{pfx}: exp {key}={e}, got {a}')
    def ab(op: str, e: Any, a: float) -> None:
        if not _is_fin(e) or not _is_fin(a) or ((a > float(e)) if op == '<=' else (a < float(e))): raise AssertionError(f'{pfx}: exp {key}{op}{e}, got {a}')
    if isinstance(v.get('adapter'), Mapping) and isinstance(v['adapter'].get('capabilities'), list):
        _ui.check_required_adapter_capability(cid, cs, key, v, proj)
    els, po = list(v.get('elements') or ()), _map(v, 'presentation')
    if key in ('clipped_elements', 'unintentional_clipped_count'):
        ec = v.get(key, _map(po, 'clipping').get('unintentional_clipped_count'))
        if not els and not _is_fin(ec): fu(f'{pfx}: unverifiable then.{key}: empty surface view')
        aeq(exp, int(ec) if (_is_fin(ec) and not els) else sum(1 for el in els if _ui.evaluate_element_clipping(el)['clipped']))
        return True
    if key == 'horizontal_overflow_px':
        eo, hvp = v.get(key, po.get(key)), _is_fin(v.get('viewportWidth')) and float(v['viewportWidth']) > 0 and _is_fin(v.get('documentWidth'))
        if not hvp and not _is_fin(eo): fu(f'{pfx}: unverifiable then.{key}: missing viewportWidth')
        ab('<=', exp, float(eo) if (_is_fin(eo) and not hvp) else max(0.0, float(v.get('documentWidth') or 0) - float(v.get('viewportWidth') or 0)))
        return True
    if key in ('min_contrast_ratio', 'min_contrast_wcag22', 'min_contrast_text_normal', 'min_contrast_text_large', 'min_contrast_ui_component'):
        csm, cw = _ui.evaluate_wcag22_contrast(els), _map(po, 'contrast_wcag22')
        if csm['unverifiableCount'] > 0 and 'contrast_unverifiable_count' not in tt and 'unverifiable_checks' not in tt:
            fu(f"{pfx}: unverifiable then.{key}: {csm['unverifiableCount']} element(s) have indeterminate background")
        cm = {'min_contrast_text_normal': ('textNormalMin', 'text_normal_min'), 'min_contrast_text_large': ('textLargeMin', 'text_large_min'), 'min_contrast_ui_component': ('uiComponentMin', 'ui_component_min')}.get(key)
        ac = (csm[cm[0]] if csm[cm[0]] is not None else cw.get(cm[1], v.get(key))) if cm else (csm['overallMin'] if csm['overallMin'] is not None else v.get(key, v.get('min_contrast_ratio')))
        if not _is_fin(ac): fu(f'{pfx}: unverifiable then.{key}: no measured elements')
        if isinstance(exp, Mapping) and ('min' in exp or 'max' in exp): cr(cid, cs, key, exp, float(ac), v, proj or {}, mov)
        else: ab('>=', exp, float(ac))
        return True
    if key in ('contrast_violations_count', 'contrast_unverifiable_count'):
        csm, cw = _ui.evaluate_wcag22_contrast(els), _map(po, 'contrast_wcag22')
        ck, sk = ('violations_count', 'violationsCount') if key == 'contrast_violations_count' else ('unverifiable_count', 'unverifiableCount')
        if csm['measuredCount'] == 0 and csm['unverifiableCount'] == 0 and not (_is_fin(v.get(key)) or _is_fin(cw.get(ck))): fu(f'{pfx}: unverifiable then.{key}: no measured elements')
        aeq(exp, int(v.get(key, cw.get(ck, csm[sk]))))
        return True
    if key == 'min_target_px':
        mt = [min(float(el['width']), float(el['height'])) for el in els if isinstance(el, Mapping) and not _ui.is_element_hidden(el) and el.get('spacingException') is not True and _is_fin(el.get('width')) and _is_fin(el.get('height')) and float(el['width']) > 0 and float(el['height']) > 0]
        et = v.get(key, _map(po, 'target_size').get('min_target_size'))
        if not mt and not _is_fin(et): fu(f'{pfx}: unverifiable then.{key}: no measured elements')
        ab('>=', exp, min(mt) if mt else float(et))
        return True
    if key in ('obscured_focus_elements', 'fully_obscured_focus_count', 'partially_obscured_focus_count'):
        me = [r for el in els if isinstance(el, Mapping) and not _ui.is_element_hidden(el) and bool(el.get('focusable', True)) for r in (_ui.evaluate_focus_obscuration(el),) if r['status'] == 'measured']
        pt = key == 'partially_obscured_focus_count'
        ef = v.get(key, _map(po, 'focus_visibility').get('partially_obscured_count' if pt else 'fully_obscured_count'))
        if not me and not _is_fin(ef): fu(f'{pfx}: unverifiable then.{key}: no measured elements')
        aeq(exp, sum(1 for r in me if r['partiallyObscured' if pt else 'fullyObscured']) if me else int(ef))
        return True
    if key in ('unverified_elements', 'unverifiable_checks'):
        ru = v.get('unverified_elements', v.get('unverifiable_checks', _map(v, 'evidence').get('unverifiable_checks')))
        if not _is_fin(ru) and not els: fu(f'{pfx}: unverifiable then.{key}: empty surface view')
        aeq(exp, int(ru or 0))
        return True
    return False


def check_tuning_and_numeric_rel(pfx: str, key: str, exp: Mapping[str, Any], act: Any, peer_of: Any, is_num: Any, rk: frozenset[str]) -> None:
    tol = float(exp['abs_tol']) if is_num(exp.get('abs_tol')) and float(exp['abs_tol']) >= 0.0 else 1e-9
    gf = lambda k: float(exp[k]) if k in exp and is_num(exp[k]) else 0.0
    if 'approx' in exp:
        ap, at, rt = exp['approx'], gf('abs_tol'), gf('rel_tol')
        if not is_num(act) or not is_num(ap) or ('abs_tol' not in exp and 'rel_tol' not in exp) or at < 0.0 or rt < 0.0:
            raise AssertionError(f'{pfx}: invalid approx on then.{key}')
        if abs(float(act) - float(ap)) > at + rt * abs(float(ap)):
            raise AssertionError(f'{pfx}: exp then.{key} approx {ap} (+/- {at + rt * abs(float(ap))}), got {act!r}')
    for op in ('balance_fields', 'sum_fields'):
        if op not in exp: continue
        is_s, ex = op == 'sum_fields', exp[op]
        if (not isinstance(ex, (list, tuple)) or len(ex) < 2) if is_s else not isinstance(ex, Mapping):
            raise AssertionError(f'{pfx}: invalid {op} on then.{key}')
        tot, mag = 0.0, 0.0
        for sgn, refs in (((1.0, ex),) if is_s else ((1.0, ex.get('add') or ()), (-1.0, ex.get('sub') or ()))):
            for ref in refs:
                ok, pv = peer_of(ref)
                if not ok or not is_num(pv): raise AssertionError(f'{pfx}: missing numeric peer "{ref}" for then.{key}.{op}')
                tot += sgn * float(pv); mag += abs(float(pv))
        pt = (gf('abs_tol') + gf('rel_tol') * mag) if ('abs_tol' in exp or 'rel_tol' in exp) else 1e-9
        if not is_num(act) or abs(float(act) - tot) > pt: raise AssertionError(f'{pfx}: exp then.{key} == {op} ({tot}), got {act!r}')
    if ('monotonic' in exp or 'step_max_delta' in exp or 'sum_total' in exp) and isinstance(act, (list, tuple)) and ('min' in exp or 'max' in exp):
        for v in act:
            if not is_num(v) or ('min' in exp and float(v) + tol < float(exp['min'])) or ('max' in exp and float(v) - tol > float(exp['max'])):
                raise AssertionError(f'{pfx}: sequence element {v!r} outside [min, max] on then.{key}')
    if 'monotonic' in exp:
        md = str(exp['monotonic'])
        if not isinstance(act, (list, tuple)) or not act or not all(is_num(x) for x in act): raise AssertionError(f'{pfx}: exp numeric sequence for then.{key}.monotonic')
        for i in range(1, len(act)):
            p, c = float(act[i - 1]), float(act[i])
            if not (p - tol <= c if md == 'non_decreasing' else p + tol < c if md == 'strictly_increasing' else p + tol >= c if md == 'non_increasing' else p - tol > c if md == 'strictly_decreasing' else False):
                raise AssertionError(f'{pfx}: monotonic={md} violated at {i}')
    if 'step_max_delta' in exp:
        dr = exp['step_max_delta']
        if not is_num(dr) or float(dr) <= 0.0 or not isinstance(act, (list, tuple)) or not act or not all(is_num(x) for x in act): raise AssertionError(f'{pfx}: invalid step_max_delta on then.{key}')
        if any(abs(float(act[i]) - float(act[i - 1])) > float(dr) + tol for i in range(1, len(act))): raise AssertionError(f'{pfx}: step_max_delta exceeded on then.{key}')
    if 'sum_total' in exp:
        if isinstance(act, Mapping) and act and all(k in rk for k in act): raise AssertionError(f'{pfx}: literal relational table cannot satisfy then.{key}.sum_total')
        vals = list(act) if isinstance(act, (list, tuple)) else (list(act.values()) if isinstance(act, Mapping) else [])
        if not vals or not all(is_num(x) for x in vals): raise AssertionError(f'{pfx}: invalid sequence for then.{key}.sum_total')
        tot, st = sum(float(x) for x in vals), exp['sum_total']
        if is_num(st):
            if abs(tot - float(st)) > tol: raise AssertionError(f'{pfx}: sum_total {tot}!={st}')
        elif isinstance(st, Mapping):
            if ('eq' in st and (not is_num(st['eq']) or abs(tot - float(st['eq'])) > tol)) or ('min' in st and (not is_num(st['min']) or tot + tol < float(st['min']))) or ('max' in st and (not is_num(st['max']) or tot - tol > float(st['max']))):
                raise AssertionError(f'{pfx}: sum_total {tot} outside {st!r}')
        else: raise AssertionError(f'{pfx}: invalid sum_total on then.{key}')


def _collect_case_key_policy(then_tbl: Mapping[str, Any], proj_tbl: Mapping[str, Any]) -> tuple[bool, set[str], set[str], set[str]]:
    allowed, forbidden, peers, has_closed = set(), set(), set(), False
    for exp in then_tbl.values():
        if not isinstance(exp, Mapping): continue
        if isinstance(exp.get('allowed_keys'), (list, tuple)):
            has_closed = True; allowed.update(str(x) for x in exp['allowed_keys'])
        fk = exp.get('forbid_keys')
        if isinstance(fk, (list, tuple)): forbidden.update(str(x) for x in fk)
        elif isinstance(fk, str): forbidden.add(fk)
        for pk in ('le_field', 'ge_field', 'eq_field'):
            if isinstance(exp.get(pk), str): peers.add(exp[pk].lstrip('/'))
        if isinstance(exp.get('sum_fields'), (list, tuple)): peers.update(sf.lstrip('/') for sf in exp['sum_fields'] if isinstance(sf, str))
        bf = _map(exp, 'balance_fields')
        for side in ('add', 'sub'):
            if isinstance(bf.get(side), (list, tuple)): peers.update(x.lstrip('/') for x in bf[side] if isinstance(x, str))
    if has_closed: allowed.update(map(str, then_tbl), map(str, proj_tbl), peers)
    return has_closed, allowed, forbidden, peers


def run_precheck_test_literals(test_files: list[str], res_dir: Any, area: Any) -> dict[str, Any]:
    import ast, json
    from pathlib import Path
    res_dir, area = Path(res_dir), Path(area)
    views: dict[str, Mapping[str, Any]] = {}
    known: set[str] = set()
    for d in (res_dir, area / '.drift' / 'upstream'):
        if d.is_dir():
            for jf in d.glob('*.json'):
                try:
                    v = json.loads(jf.read_text(encoding='utf-8'))
                    cid = str(v.get('id') or jf.stem); views.setdefault(cid, v); known.add(cid)
                except Exception: pass
    if (area / '.drift' / 'contracts').is_dir():
        known.update(tf.stem for tf in (area / '.drift' / 'contracts').glob('*.toml'))
    findings, advisory, unverified = [], [], 0
    other_methods = {'expect', 'then', 'find_then', 'check_projection', 'check_view', 'check_bounds', 'check_profile_bounds', 'check_adverse', 'check_seam_bounds'}
    _AMBIG = object()
    _an = lambda a: {x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)} | ({a.vararg.arg} if a.vararg else set()) | ({a.kwarg.arg} if a.kwarg else set())
    def _sb(stmts, init=frozenset()):
        sc = {n: _AMBIG for n in init}
        def _s(n):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)): sc[n.name] = _AMBIG if n.name in sc else n; return
            if isinstance(n, ast.ClassDef): sc[n.name] = _AMBIG; return
            if isinstance(n, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)): return
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)): sc[n.id] = _AMBIG
            elif isinstance(n, ast.ExceptHandler) and n.name: sc[n.name] = _AMBIG
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                for al in n.names: sc[al.asname or al.name.split('.')[0]] = _AMBIG
            for ch in ast.iter_child_nodes(n): _s(ch)
        for st in stmts: _s(st)
        return sc
    def _wctx(root, cp):
        def _r(n, top=False):
            if not top:
                if isinstance(n, ast.Lambda) and cp in _an(n.args): return
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and (cp in _an(n.args) or cp in _sb(n.body)): return
                if isinstance(n, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)) and any(isinstance(x, ast.Name) and x.id == cp for g in n.generators for x in ast.walk(g.target)): return
            if isinstance(n, ast.Call): yield n
            for ch in ast.iter_child_nodes(n): yield from _r(ch)
        yield from _r(root, True)
    _str_dict = lambda d: isinstance(d, ast.Dict) and all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in d.keys)
    for rel in test_files:
        fp = Path(rel) if Path(rel).is_absolute() else (area / rel)
        if not fp.is_file(): continue
        try: tree = ast.parse(fp.read_text(encoding='utf-8'))
        except Exception: continue
        calls = []
        def _col(n, scs):
            if isinstance(n, ast.Call): calls.append((n, [s for s, _ in scs]))
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                ns = [(s, c) for s, c in scs if not c] + [(_sb(n.body, _an(n.args)), False)]
                for d in n.decorator_list: _col(d, scs)
                for ch in n.body: _col(ch, ns)
                return
            if isinstance(n, ast.ClassDef):
                for x in (*n.decorator_list, *n.bases, *(kw.value for kw in n.keywords)): _col(x, scs)
                for ch in n.body: _col(ch, scs + [(_sb(n.body), True)])
                return
            for ch in ast.iter_child_nodes(n): _col(ch, scs)
        _col(tree, [(_sb(tree.body), False)])
        for node, call_scopes in calls:
            fn_name = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else '')
            if fn_name != 'run_drift_case': continue
            kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            c_node = node.args[0] if len(node.args) >= 1 else kw_map.get('contract')
            if not (isinstance(c_node, ast.Constant) and isinstance(c_node.value, str)): unverified += 1; continue
            cid = c_node.value
            if cid not in known:
                findings.append({'code': 'test.unknown_contract', 'file': rel, 'contract': cid, 'message': f'unknown contract "{cid}"'}); continue
            view = views.get(cid)
            cases_tbl = view.get('cases') if isinstance(view, Mapping) else None
            if not isinstance(cases_tbl, Mapping): unverified += 1; continue
            cs_node = node.args[2] if len(node.args) >= 3 else kw_map.get('cases')
            if isinstance(cs_node, (ast.List, ast.Tuple)):
                for elt in cs_node.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        if elt.value not in cases_tbl: findings.append({'code': 'test.unknown_case', 'file': rel, 'contract': cid, 'case': elt.value, 'message': f'contract "{cid}" has no case "{elt.value}"'})
                    else: unverified += 1
            elif cs_node is not None: unverified += 1
            cb_node = node.args[3] if len(node.args) >= 4 else kw_map.get('fn')
            target_ast: Any = cb_node
            if isinstance(cb_node, ast.Name):
                target_ast = next((sc[cb_node.id] for sc in reversed(call_scopes) if cb_node.id in sc), None)
                if target_ast is _AMBIG: unverified += 1; continue
            if target_ast is None: continue
            pos_a = (*target_ast.args.posonlyargs, *target_ast.args.args) if isinstance(target_ast, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)) else ()
            ctx_param = pos_a[0].arg if pos_a else ''
            if not ctx_param: unverified += 1; continue
            has_other, checked_by_case, dyn_cases = False, {}, set()
            for sub in _wctx(target_ast, ctx_param):
                if not (isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Name) and sub.func.value.id == ctx_param): continue
                m_name = sub.func.attr
                if m_name in other_methods: has_other = True; continue
                if m_name != 'check': continue
                if len(sub.args) < 2 or sub.keywords: unverified += 1; continue
                ca_node, map_node = sub.args[0], sub.args[1]
                if not (isinstance(ca_node, ast.Constant) and isinstance(ca_node.value, str)): unverified += 1; continue
                case_id = ca_node.value
                if case_id not in cases_tbl:
                    findings.append({'code': 'test.unknown_case', 'file': rel, 'contract': cid, 'case': case_id, 'message': f'contract "{cid}" has no case "{case_id}"'}); continue
                if not _str_dict(map_node) or len(sub.args) > 2: unverified += 1; dyn_cases.add(case_id); continue
                then_tbl = (cases_tbl.get(case_id) or {}).get('then') or {}
                top_keys = [k.value for k in map_node.keys]
                if 'then' in top_keys and not any(k in then_tbl for k in top_keys):
                    then_v = [v for k, v in zip(top_keys, map_node.values, strict=True) if k == 'then'][-1]
                    if not _str_dict(then_v): unverified += 1; dyn_cases.add(case_id); continue
                    map_node = then_v
                proj_tbl = _map(_map(view, 'projections'), 'then')
                has_closed, allowed_k, forbid_k, peer_k = _collect_case_key_policy(then_tbl, proj_tbl)
                seen_k = checked_by_case.setdefault(case_id, set())
                for k_node in map_node.keys:
                    k_str = k_node.value
                    if k_str == '_frame': continue
                    seen_k.add(k_str)
                    if k_str not in then_tbl and k_str not in proj_tbl and k_str not in peer_k:
                        if k_str in forbid_k or (has_closed and k_str not in allowed_k):
                            findings.append({'code': 'test.then_key_mismatch', 'file': rel, 'contract': cid, 'case': case_id, 'key': k_str, 'message': f'{cid}.{case_id}: unknown then.{k_str}'})
                        else:
                            advisory.append({'code': 'test.extra_check_key', 'file': rel, 'contract': cid, 'case': case_id, 'key': k_str, 'message': f'{cid}.{case_id}: extra key "{k_str}" in check literal'})
            if not has_other:
                for case_id, seen_k in checked_by_case.items():
                    if case_id in dyn_cases: continue
                    for req_k in ((cases_tbl.get(case_id) or {}).get('then') or {}):
                        if req_k not in seen_k:
                            findings.append({'code': 'test.then_key_mismatch', 'file': rel, 'contract': cid, 'case': case_id, 'key': req_k, 'message': f'{cid}.{case_id}: missing required then.{req_k}'})
    return {'ok': len(findings) == 0, 'findings': findings, 'advisory_findings': advisory, 'unverified_static': unverified}



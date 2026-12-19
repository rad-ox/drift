module drift_v

import math
import x.json2 { Any }

const rel_keys = ['min', 'max', 'min_len', 'max_len', 'non_empty', 'le_field', 'ge_field', 'eq_field',
	'in', 'not_in', 'contains', 'prefix', 'suffix', 'sum_fields', 'allowed_keys', 'forbid_keys',
	'monotonic', 'sum_total', 'step_max_delta', 'approx', 'abs_tol', 'rel_tol', 'balance_fields',
	'unit', 'unit_conversion', 'eq', 'len', 'keys', 'peer', 'series', 'tol', 'convert_from']!

const no_obj = map[string]Any{}
const write_metrics = ['writes', 'operations', 'events']!

fn j_map(v json2.Any) ?map[string]json2.Any {
	return if v is map[string]json2.Any { v } else { none }
}

fn j_arr(v json2.Any) ?[]json2.Any {
	return if v is []json2.Any { v } else { none }
}

fn j_str(v Any) ?string {
	return if v is string { v } else { none }
}

fn j_bool(v Any) ?bool {
	return if v is bool { v } else { none }
}

fn at(m map[string]Any, k string) Any {
	return m[k] or { json2.Null{} }
}

fn map_field(m map[string]Any, k string) map[string]Any {
	return j_map(at(m, k)) or { no_obj }
}

fn arr_field(m map[string]Any, k string) []Any {
	return j_arr(at(m, k)) or { []Any{} }
}

fn str_field(m map[string]Any, k string) string {
	return j_str(at(m, k)) or { '' }
}

fn bool_field(m map[string]Any, k string, d bool) bool {
	return j_bool(at(m, k)) or { d }
}

fn any_of(m map[string]Any, a string, b string) Any {
	return m[a] or { at(m, b) }
}

fn require_number(v Any, p string, op string) !f64 {
	return as_finite_f64(v) or { error('${p}: need finite num for ${op}') }
}

fn trim_any_arr(src []Any, mut shells []Any) []Any {
	mut out := []Any{cap: src.len}
	for it in src {
		s := if it is string { it.trim_space() } else { it.str() }
		push_a(mut shells, Any(s))
		out << Any(s)
	}
	push_a(mut shells, Any(out))
	return out
}

fn desugar_03_rel(raw map[string]Any, mut shells []Any) map[string]Any {
	mut out := map[string]Any{}
	for k, v in raw {
		match k {
			'tol', 'len', 'keys' {
				ps := match k {
					'tol' { [['abs', 'abs_tol']!, ['rel', 'rel_tol']!]! }
					'len' { [['min', 'min_len']!, ['max', 'max_len']!]! }
					else { [['allow', 'allowed_keys']!, ['forbid', 'forbid_keys']!]! }
				}
				if m := j_map(v) {
					for p in ps {
						if val := m[p[0]] {
							out[p[1]] = val
						}
					}
				}
			}
			'peer' {
				if m := j_map(v) {
					for pk in ['le', 'ge', 'eq'] {
						if ps := j_str(at(m, pk)) {
							ts := ps.trim_space()
							push_a(mut shells, Any(ts))
							fk := '${pk}_field'
							out[fk] = ts
							fs(fk)
						}
					}
					if sf := j_arr(at(m, 'sum')) {
						out['sum_fields'] = trim_any_arr(sf, mut shells)
					}
					if bm := j_map(at(m, 'balance')) {
						mut nb := map[string]Any{}
						for side in ['add', 'sub'] {
							if arr := j_arr(at(bm, side)) {
								nb[side] = trim_any_arr(arr, mut shells)
							}
						}
						push_a(mut shells, Any(nb))
						out['balance_fields'] = nb
					}
				}
			}
			'series' {
				if sm := j_map(v) {
					for sk, sv in sm {
						ss := j_str(sv) or { '' }
						if sk == 'monotonic' && ss in ['increasing', 'decreasing'] {
							ns := 'strictly_${ss}'
							push_a(mut shells, Any(ns))
							out[sk] = Any(ns)
						} else {
							out[sk] = sv
						}
						fs(sk)
					}
				}
			}
			'convert_from' {}
			else {
				out[k] = v
			}
		}
		fs(k)
	}
	eq := at(out, 'eq')
	if has_tolerance(out) && is_finite_num(eq) {
		out['approx'] = eq
		out.delete('eq')
	}
	push_a(mut shells, Any(out))
	return out
}

fn normalize_rel(raw map[string]Any, contract map[string]Any, pred string, mut shells []Any) !map[string]Any {
	mut out := desugar_03_rel(raw, mut shells)
	cf := raw['convert_from'] or { return out }
	from := j_str(cf) or { '' }
	units := j_map(contract['units'] or { at(raw, 'unit_conversion') }) or { no_obj }
	schema := map_field(map_field(map_field(contract, 'schema'), 'then'), pred)
	target := j_str(schema['unit'] or { at(raw, 'unit') }) or { '' }
	if target == from {
		return out
	}
	key := '${from}->${target}'
	mut r := 0.0
	if target == '' {
		mut h := 0
		mut f := 0.0
		for uk, uv in units {
			if uk.starts_with(key) {
				f = as_finite_f64(uv) or { 0.0 }
				h++
			}
			fs(uk)
		}
		if h == 1 { r = f }
	} else {
		r = as_finite_f64(at(units, key)) or { 0.0 }
	}
	fs(key)
	if r <= 0 {
		return error('${pred}: missing unit conversion from ${from}')
	}
	return apply_conv_scale(mut out, r, mut shells)
}

fn scale_num_03(v Any, r f64) Any {
	return if n := as_finite_f64(v) { Any(n * r) } else { v }
}

fn apply_conv_scale(mut out map[string]Any, ratio f64, mut shells []Any) map[string]Any {
	if ratio == 1.0 {
		return out
	}
	for k in ['eq', 'approx', 'min', 'max', 'abs_tol', 'step_max_delta'] {
		v := out[k] or { continue }
		out[k] = scale_num_03(v, ratio)
	}
	for k in ['in', 'not_in'] {
		if arr := j_arr(at(out, k)) {
			mut na := []Any{cap: arr.len}
			for it in arr {
				na << scale_num_03(it, ratio)
			}
			push_a(mut shells, Any(na))
			out[k] = na
		}
	}
	if st := out['sum_total'] {
		if stm := j_map(st) {
			mut sc := stm.clone()
			for k, v in stm {
				sc[k] = scale_num_03(v, ratio)
				fs(k)
			}
			push_a(mut shells, Any(sc))
			out['sum_total'] = sc
		} else {
			out['sum_total'] = scale_num_03(st, ratio)
		}
	}
	return out
}

fn plan_side_pointers(plan map[string]Any, view map[string]Any, cid string, side string) map[string]string {
	pk := '${side}_pointers'
	pm := map_field(plan_case(plan, cid), pk)
	fs(pk)
	return if pm.len > 0 { string_fields(pm) } else { extract_side_projections(view, side) }
}

fn extract_side_projections(view map[string]Any, side string) map[string]string {
	proj := map_field(view, 'projections')
	mut out := string_fields(proj)
	out.delete('when')
	out.delete('then')
	for k, v in map_field(proj, side) {
		if v is string {
			out[k] = v
		}
		fs(k)
	}
	return out
}

fn string_fields(fields map[string]Any) map[string]string {
	mut out := map[string]string{}
	for k, v in fields {
		if v is string {
			out[k] = v
		}
		fs(k)
	}
	return out
}

fn pred_pointer(proj map[string]string, pred string) string {
	if p := proj[pred] {
		return p.clone()
	}
	e := escape_pointer(pred)
	r := '/' + e
	fs(e)
	return r
}

pub fn escape_pointer(seg string) string {
	if !seg.contains_any('~/') {
		return seg.clone()
	}
	a := seg.replace('~', '~0')
	r := a.replace('/', '~1')
	fs(a)
	return r
}

pub fn unescape_pointer(seg string) string {
	if !seg.contains('~') {
		return seg.clone()
	}
	a := seg.replace('~1', '/')
	r := a.replace('~0', '~')
	fs(a)
	return r
}

pub fn normalize_pointer(raw string) string {
	if raw == '' {
		return ''
	}
	c := raw.index_u8(`:`)
	if c > 0 && c + 1 < raw.len && raw[c + 1] == `/` {
		return raw[c + 1..]
	}
	if raw.starts_with('/') {
		return raw.clone()
	}
	e := escape_pointer(raw)
	r := '/' + e
	fs(e)
	return r
}

fn pointer_segments(raw string) []string {
	ptr := normalize_pointer(raw)
	if ptr == '' {
		return []string{}
	}
	mut cap := 1
	for k := 1; k < ptr.len; k++ {
		if ptr[k] == `/` {
			cap++
		}
	}
	mut out := []string{cap: cap}
	mut i := 1
	for {
		mut j := i
		for j < ptr.len && ptr[j] != `/` {
			j++
		}
		out << unescape_pointer(unsafe { ptr.substr_unsafe(i, j) })
		if j >= ptr.len {
			break
		}
		i = j + 1
	}
	fs(ptr)
	return out
}

fn array_index(key string, len int) ?int {
	if key == '' || (key.len > 1 && key[0] == `0`) {
		return none
	}
	mut n := 0
	for b in key {
		if b < `0` || b > `9` {
			return none
		}
		n = n * 10 + int(b - `0`)
		if n >= len {
			return none
		}
	}
	return n
}

fn step_pointer(cur Any, seg string) ?Any {
	if m := j_map(cur) {
		return m[seg] or { return none }
	}
	if a := j_arr(cur) {
		return a[array_index(seg, a.len)?]
	}
	return none
}

pub fn resolve_pointer(root Any, ptr string) ?Any {
	if ptr == '' {
		return root
	}
	c := ptr.index_u8(`:`)
	s := if c > 0 && c + 1 < ptr.len && ptr[c + 1] == `/` { c + 1 } else { 0 }
	if ptr[s] != `/` {
		return step_pointer(root, unsafe { ptr.substr_unsafe(s, ptr.len) })
	}
	mut cur := root
	mut i := s + 1
	for {
		mut j := i
		for j < ptr.len && ptr[j] != `/` {
			j++
		}
		seg := unsafe { ptr.substr_unsafe(i, j) }
		if seg.contains('~') {
			u := unescape_pointer(seg)
			nxt := step_pointer(cur, u)
			fs(u)
			cur = nxt?
		} else {
			cur = step_pointer(cur, seg)?
		}
		if j >= ptr.len {
			break
		}
		i = j + 1
	}
	return cur
}

pub fn is_finite_num(v Any) bool {
	return as_finite_f64(v) != none
}

pub fn as_finite_f64(v Any) ?f64 {
	n := match v {
		i64, int, i32, i16, i8, u64, u32, u16, u8, f64, f32 { v.f64() }
		else { return none }
	}
	return if math.is_finite(n) { n } else { none }
}

pub fn values_equal(a Any, b Any) bool {
	if a is bool || b is bool {
		return a == b
	}
	if order := compare_integers(a, b) {
		return order == 0
	}
	if fa := as_finite_f64(a) {
		fb := as_finite_f64(b) or { return false }
		return math.abs(fa - fb) <= 1e-9
	}
	if a is json2.Null || a is string {
		return a == b
	}
	if aa := j_arr(a) {
		ba := j_arr(b) or { return false }
		if aa.len != ba.len {
			return false
		}
		for i, item in aa {
			if !values_equal(item, ba[i]) {
				return false
			}
		}
		return true
	}
	if am := j_map(a) {
		bm := j_map(b) or { return false }
		if am.len != bm.len {
			return false
		}
		for k, va in am {
			eq := values_equal(va, bm[k] or {
				fs(k)
				return false
			})
			fs(k)
			if !eq {
				return false
			}
		}
		return true
	}
	return false
}

pub fn is_relational_table(v Any) bool {
	m := j_map(v) or { return false }
	if m.len == 0 {
		return false
	}
	for k, _ in m {
		ok := k in rel_keys
		fs(k)
		if !ok {
			return false
		}
	}
	return true
}

fn resolve_peer_target(doc Any, proj_then map[string]string, ref string) ?Any {
	if ref.starts_with('when.') {
		wk := unsafe { ref.substr_unsafe(5, ref.len) }
		dm := j_map(doc) or { return none }
		if v := dm[ref] {
			return v
		}
		for sk in ['when', 'before', '_when_env'] {
			if v := map_field(dm, sk)[wk] {
				return v
			}
		}
		return none
	}
	pp := peer_pointer(proj_then, ref)?
	res := resolve_pointer(doc, pp)
	fs(pp)
	return res
}

fn peer_pointer(proj map[string]string, ref string) ?string {
	key := if ref.starts_with('then.') { unsafe { ref.substr_unsafe(5, ref.len) } } else { ref }
	return if key == '' {
		none
	} else if key.starts_with('/') {
		key.clone()
	} else {
		pred_pointer(proj, key)
	}
}

fn len_of_actual(actual Any) ?int {
	return match actual {
		string { actual.len_utf8() }
		[]json2.Any { actual.len }
		map[string]json2.Any { actual.len }
		else { none }
	}
}

pub fn check_relational_leaf(doc Any, actual Any, raw_rel map[string]Any, proj_then map[string]string, pred string) ! {
	mut shells := []Any{cap: 16}
	defer {
		free_shells(mut shells)
	}
	rel := normalize_rel(raw_rel, j_map(doc) or { no_obj }, pred, mut shells)!
	check_rel(doc, actual, rel, proj_then, pred)!
}

pub fn eval_compiled_plan_case(contract_id string, case_id string, plan_case map[string]Any, doc Any) !(bool, []string) {
	mut need := map[string]bool{}
	defer {
		fbmap(need)
	}
	return eval_compiled_plan_case_mut(contract_id, case_id, plan_case, doc, no_obj, mut need)
}

fn clause_peers(cl map[string]Any) map[string]string {
	mut peers := map[string]string{}
	for k, v in map_field(cl, 'peer_pointers') {
		ck := if k.starts_with('then.') { unsafe { k.substr_unsafe(5, k.len) } } else { k }
		if vs := j_str(v) {
			peers[ck] = vs
		}
		fs(k)
	}
	return peers
}

fn plan_case(plan map[string]Any, cid string) map[string]Any {
	return map_field(map_field(plan, 'cases'), cid)
}

fn attach_when_peers(doc Any, cm map[string]Any) (Any, map[string]Any, map[string]Any, bool) {
	if 'when_peers' !in cm || doc !is map[string]json2.Any {
		return doc, no_obj, no_obj, false
	}
	mut copy_m := doc.as_map().clone()
	mut wenv := map_field(copy_m, '_when_env').clone()
	for wk, wv in map_field(cm, 'when_peers') {
		clean := if wk.starts_with('when.') { unsafe { wk.substr_unsafe(5, wk.len) } } else { wk }
		wenv[clean] = wv
		fk := 'when.${clean}'
		copy_m[fk] = wv
		fs(fk)
		fs(wk)
	}
	copy_m['_when_env'] = wenv
	return Any(copy_m), copy_m, wenv, true
}

fn eval_plan_clause(cid string, case_id string, cm map[string]Any, doc Any, mut_rel map[string]Any, mut need map[string]bool) !string {
	pred, cl_name := str_field(cm, 'pred'), str_field(cm, 'clause')
	esc := escape_pointer(pred)
	def_ptr := '/' + esc
	fs(esc)
	defer {
		fs(def_ptr)
	}
	ptr := str_field(cm, 'pointer')
	use_ptr := if ptr != '' { ptr } else { def_ptr }
	rel := j_map(mut_rel[cl_name] or { at(cm, 'rel') }) or {
		return error('${cid}.${case_id}: invalid compiled rel "${pred}"')
	}
	eval_doc, copy_m, wenv, has_wp := attach_when_peers(doc, cm)
	peers := clause_peers(cm)
	defer {
		fsmap(peers)
		if has_wp {
			unsafe {
				wenv.free()
				copy_m.free()
			}
		}
	}
	rk := keys_guard(rel) && use_ptr == def_ptr
	check_rel(eval_doc, projected_value(eval_doc, pred, use_ptr, rk)!, rel, peers, pred)!
	obs_clause_paths(mut need, doc, peers, use_ptr, rel, rk)
	return if cl_name.starts_with('then.') { pred } else { '' }
}

fn eval_compiled_plan_case_mut(contract_id string, case_id string, plan_case map[string]Any, doc Any, mut_rel map[string]Any, mut need map[string]bool) !(bool, []string) {
	clauses := j_arr(at(plan_case, 'clauses')) or { return false, []string{} }
	mut read_preds := []string{cap: clauses.len}
	mut ok := false
	defer {
		if !ok {
			fstrs(read_preds)
		}
	}
	for c_any in clauses {
		cm := j_map(c_any) or { continue }
		p := eval_plan_clause(contract_id, case_id, cm, doc, mut_rel, mut need)!
		if p != '' && p !in read_preds {
			read_preds << p.clone()
		}
	}
	ok = true
	return true, read_preds
}

fn keys_guard(rel map[string]Any) bool {
	return 'allowed_keys' in rel || 'forbid_keys' in rel
}

fn projected_value(doc Any, pred string, ptr string, root_keys bool) !Any {
	if root_keys {
		return (j_map(doc) or { no_obj })[pred] or { doc }
	}
	return resolve_pointer(doc, ptr) or { error('missing pointer "${ptr}" for predicate "${pred}"') }
}

fn has_tolerance(rel map[string]Any) bool {
	return 'abs_tol' in rel || 'rel_tol' in rel
}

fn rel_tolerance(rel map[string]Any, magnitude f64) f64 {
	return (as_finite_f64(at(rel, 'abs_tol')) or { 0.0 }) +
		(as_finite_f64(at(rel, 'rel_tol')) or { 0.0 }) * magnitude
}

fn within(op string, n f64, target f64, tol f64) bool {
	return match op {
		'min', 'ge_field' { n >= target - tol }
		'max', 'le_field' { n <= target + tol }
		else { math.abs(n - target) <= tol }
	}
}

fn check_numeric_bound(pred string, op string, actual Any, bound Any, tol f64) ! {
	ok := if order := compare_integers(actual, bound) {
		if op in ['min', 'ge_field'] { order >= 0 } else { order <= 0 }
	} else {
		n := require_number(actual, pred, op)!
		target := require_number(bound, pred, op)!
		within(op, n, target, tol)
	}
	if !ok {
		return rel_error(pred, op)
	}
}

fn rel_error(pred string, operator string) IError {
	return error('${pred}: ${operator} violated')
}

fn check_rel(doc Any, act Any, rel map[string]Any, proj map[string]string, pred string) ! {
	if eqv := rel['eq'] {
		if !values_equal(act, eqv) {
			a_s, e_s := jenc_any(act), jenc_any(eqv)
			m := '${pred}: mismatch on eq: ${a_s} != ${e_s}'
			fs(a_s)
			fs(e_s)
			return error(m)
		}
	}
	if keys_guard(rel) {
		flds := j_map(act) or { return rel_error(pred, 'object key guard') }
		if al := rel['allowed_keys'] {
			ls := j_arr(al) or { return error('${pred}: bad allowed_keys') }
			for k, v in flds {
				if Any(k) !in ls && !(k in ['_frame', '_when_env'] && v is map[string]json2.Any) {
					m := '${pred}: "${k}" outside allowed_keys'
					fs(k)
					return error(m)
				}
				fs(k)
			}
		}
		if fb := rel['forbid_keys'] {
			rt := if dm := j_map(doc) {
				unsafe { voidptr(flds.data) == voidptr(dm.data) }
			} else {
				false
			}
			if k := j_str(fb) {
				if !scan_key(act, k, rt, 0)! { return rel_error(pred, 'drop-forbid-key mutant') }
			} else {
				ls := j_arr(fb) or { return error('${pred}: bad forbid_keys') }
				for it in ls {
					if k := j_str(it) {
						if scan_key(act, k, rt, 0)! {
							return error('${pred}: forbidden key "${k}"')
						}
					}
				}
			}
		}
	}
	for op in ['not_in', 'in'] {
		val := rel[op] or { continue }
		if ls := j_arr(val) {
			if (op == 'in') != ls.any(values_equal(act, it)) || (op == 'not_in' && act is json2.Null) {
				return rel_error(pred, op)
			}
		} else if op == 'not_in' && (act is json2.Null || !values_equal(act, val)) {
			return rel_error(pred, op)
		}
	}
	seq := 'monotonic' in rel || 'step_max_delta' in rel || 'sum_total' in rel
	at_f := as_finite_f64(at(rel, 'abs_tol')) or { 1e-9 }
	tol := if at_f >= 0 { at_f } else { 1e-9 }
	for op in ['min', 'max'] {
		b := rel[op] or { continue }
		if !seq {
			check_numeric_bound(pred, op, act, b, 1e-9)!
		} else if xs := j_arr(act) {
			for x in xs { check_numeric_bound(pred, op, x, b, tol)! }
		}
	}
	if apv := rel['approx'] {
		af, apf := require_number(act, pred, 'approx')!, require_number(apv, pred, 'approx')!
		if !has_tolerance(rel) { return rel_error(pred, 'approx without tolerance') }
		ab, rt := require_number(rel['abs_tol'] or { Any(0) }, pred, 'abs_tol')!, require_number(rel['rel_tol'] or { Any(0) }, pred, 'rel_tol')!
		if ab < 0.0 || rt < 0.0 || math.abs(af - apf) > ab + rt * math.abs(apf) {
			return rel_error(pred, 'approx')
		}
	}
	for op in ['balance_fields', 'sum_fields'] {
		op_v := rel[op] or { continue }
		af := require_number(act, pred, op)!
		mut tot, mut mag := 0.0, 0.0
		g0, g1 := if op == 'sum_fields' {
			j_arr(op_v) or { return rel_error(pred, op) }, []Any{}
		} else {
			b := j_map(op_v) or { return rel_error(pred, op) }
			arr_field(b, 'add'), arr_field(b, 'sub')
		}
		for si in 0 .. 2 {
			xs, sg := if si == 0 { g0, 1.0 } else { g1, -1.0 }
			for it in xs {
				s := j_str(it) or { continue }
				p := resolve_peer_target(doc, proj, s) or { return error('${pred}: missing ${op} "${s}"') }
				pf := require_number(p, pred, s)!
				tot += sg * pf
				mag += math.abs(pf)
			}
		}
		if math.abs(af - tot) > (if has_tolerance(rel) { rel_tolerance(rel, mag) } else { 1e-9 }) {
			return rel_error(pred, op)
		}
	}
	for op in ['min_len', 'max_len', 'non_empty'] {
		v := rel[op] or { continue }
		if op == 'non_empty' && v !is bool { continue }
		n := len_of_actual(act) or { return rel_error(pred, op) }
		ok := if op == 'non_empty' {
			v.bool() == (n > 0)
		} else {
			l := math.trunc(require_number(v, pred, op)!)
			if op == 'min_len' { f64(n) >= l } else { f64(n) <= l }
		}
		if !ok { return rel_error(pred, op) }
	}
	for sk in ['prefix', 'suffix'] {
		if sub := j_str(at(rel, sk)) {
			s := j_str(act) or { return rel_error(pred, sk) }
			if !(if sk == 'prefix' { s.starts_with(sub) } else { s.ends_with(sub) }) {
				return rel_error(pred, sk)
			}
		}
	}
	if ctv := rel['contains'] {
		if rs := j_arr(ctv) {
			for nd in rs { check_contains_one(act, nd, pred)! }
		} else {
			check_contains_one(act, ctv, pred)!
		}
	}
	for fk in ['eq_field', 'le_field', 'ge_field'] {
		rs := j_str(at(rel, fk)) or { continue }
		p := resolve_peer_target(doc, proj, rs) or { return error('${pred}: missing ${fk} "${rs}"') }
		if fk != 'eq_field' {
			check_numeric_bound(pred, fk, act, p, 1e-9)!
		} else if !values_equal(act, p) {
			return error('${pred}: != eq_field "${rs}"')
		}
	}
	for op in ['monotonic', 'step_max_delta'] {
		arg := rel[op] or { continue }
		ar := j_arr(act) or { return rel_error(pred, op) }
		dl := if op == 'step_max_delta' { require_number(arg, pred, op)! } else { 0.0 }
		if ar.len == 0 || (op == 'step_max_delta' && dl <= 0) { return rel_error(pred, op) }
		mut pv := require_number(ar[0], pred, op)!
		as_s := j_str(arg) or { '' }
		for i := 1; i < ar.len; i++ {
			cu := require_number(ar[i], pred, op)!
			ok := if op == 'step_max_delta' {
				math.abs(cu - pv) <= dl + tol
			} else {
				match as_s {
					'non_decreasing' { pv - tol <= cu }
					'strictly_increasing' { pv + tol < cu }
					'non_increasing' { pv + tol >= cu }
					'strictly_decreasing' { pv - tol > cu }
					else { false }
				}
			}
			if !ok { return error('${pred}: ${op} ${as_s} at ${i}') }
			pv = cu
		}
	}
	if stv := rel['sum_total'] {
		if is_relational_table(act) { return rel_error(pred, 'sum_total') }
		mut tot, mut cnt := 0.0, 0
		if ar := j_arr(act) {
			for it in ar {
				tot += require_number(it, pred, 'sum_total')!
				cnt++
			}
		} else if m := j_map(act) {
			for _, it in m {
				tot += require_number(it, pred, 'sum_total')!
				cnt++
			}
		} else {
			return rel_error(pred, 'sum_total')
		}
		if cnt == 0 { return rel_error(pred, 'sum_total') }
		if sm := j_map(stv) {
			for op in ['eq', 'min', 'max'] {
				lm := sm[op] or { continue }
				if !within(op, tot, require_number(lm, pred, 'sum_total')!, tol) {
					return rel_error(pred, 'sum_total.${op}')
				}
			}
		} else if !within('eq', tot, require_number(stv, pred, 'sum_total')!, tol) {
			return rel_error(pred, 'sum_total.eq')
		}
	}
}

fn check_contains_one(act Any, nd Any, pred string) ! {
	ok := if ar := j_arr(act) {
		ar.any(values_equal(it, nd))
	} else if s := j_str(act) {
		s.contains(j_str(nd) or { return rel_error(pred, 'contains') })
	} else {
		false
	}
	if !ok { return rel_error(pred, 'contains') }
}

fn base_resource(r string) string {
	i := r.index_u8(`#`)
	return if i >= 0 { unsafe { r.substr_unsafe(0, i) } } else { r }
}

fn is_write_resource_allowed(r string, al []Any) bool {
	b := base_resource(r)
	for it in al {
		if s := j_str(it) {
			if s == r || s == b || (r == b && base_resource(s) == r) { return true }
		}
	}
	return false
}

fn forbidden_writes_of(v map[string]Any, cid string) []string {
	al := j_arr(at(plan_case(v, cid), 'writes')) or { return []string{} }
	sw := arr_field(map_field(v, 'scope'), 'writes')
	mut out := []string{cap: sw.len}
	for it in sw {
		if s := j_str(it) {
			if !is_write_resource_allowed(s, al) { out << s.clone() }
		}
	}
	return out
}

fn verify_single_frame_obs(pfx string, res string, obs Any, is_ambient bool) ! {
	m := j_map(obs) or {
		n := as_finite_f64(obs) or {
			return error('${pfx}: frame observation for "${res}" requires counts or snapshots')
		}
		return verify_frame_count(pfx, res, 'writes', obs, n, is_ambient)
	}
	mut checked := false
	for wk in write_metrics {
		wv := m[wk] or { continue }
		verify_frame_count(pfx, res, wk, wv, frame_count(wv), is_ambient)!
		checked = true
	}
	if 'before' in m && 'after' in m {
		if !values_equal(at(m, 'before'), at(m, 'after')) {
			label := if is_ambient {
				'undeclared state mutation on perimeter resource'
			} else {
				'frame state mutation on resource'
			}
			return error('${pfx}: ${label} "${res}": before and after snapshots differ')
		}
		return
	}
	if !checked {
		return error('${pfx}: frame observation for "${res}" requires counts or snapshots')
	}
}

fn verify_frame_count(pfx string, res string, wk string, wv Any, n f64, is_ambient bool) ! {
	if n < 0 || n != math.trunc(n) {
		return error('${pfx}: invalid frame ${wk} for "${res}"')
	}
	if n > 0 {
		lbl := if is_ambient {
			'undeclared write on perimeter resource'
		} else {
			'frame violation on resource'
		}
		cnt := if a := j_arr(wv) { a.len.str() } else { n.str() }
		msg := '${pfx}: ${lbl} "${res}": expected 0 writes, observed ${cnt}'
		fs(cnt)
		return error(msg)
	}
}

fn frame_count(v Any) f64 {
	return if a := j_arr(v) { f64(a.len) } else { as_finite_f64(v) or { -1.0 } }
}

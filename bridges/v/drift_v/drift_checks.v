module drift_v

import math
import x.json2 { Any, Null }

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

fn j_str(v json2.Any) ?string {
	return if v is string { v } else { none }
}

fn j_bool(v json2.Any) ?bool {
	return if v is bool { v } else { none }
}

fn at(m map[string]Any, k string) Any {
	return m[k] or { Null{} }
}

fn map_field(m map[string]Any, k string) map[string]Any {
	return j_map(at(m, k)) or { no_obj }
}

fn arr_field(m map[string]Any, k string) []Any {
	return j_arr(at(m, k)) or { []Any{} }
}

fn str_field(m map[string]Any, k string) string {
	return (m[k] or { Any('') }).str()
}

fn bool_field(m map[string]Any, k string, def bool) bool {
	return j_bool(at(m, k)) or { def }
}

fn any_of(m map[string]Any, a string, b string) Any {
	return m[a] or { at(m, b) }
}

fn num_or(v Any, msg string) !f64 {
	return as_finite_f64(v) or { return error(msg) }
}

fn qualify_peer_03(s string) string {
	t := s.trim_space()
	return if t == '' || t.starts_with('when.') || t.starts_with('then.') || t.starts_with('/') {
		t
	} else {
		'then.${t}'
	}
}

fn desugar_03_rel(raw map[string]Any) map[string]Any {
	mut out := map[string]Any{}
	for k, v in raw {
		if k in ['tol', 'len', 'keys'] {
			if m := j_map(v) {
				ps := if k == 'tol' {
					[['abs', 'abs_tol']!, ['rel', 'rel_tol']!]!
				} else if k == 'len' {
					[['min', 'min_len']!, ['max', 'max_len']!]!
				} else {
					[['allow', 'allowed_keys']!, ['forbid', 'forbid_keys']!]!
				}
				for p in ps {
					if val := m[p[0]] {
						out[p[1]] = val
					}
				}
			}
		} else if k == 'peer' {
			if m := j_map(v) {
				for pk in ['le', 'ge', 'eq'] {
					if ps := j_str(at(m, pk)) {
						out['${pk}_field'] = qualify_peer_03(ps)
					}
				}
				if sf := j_arr(at(m, 'sum')) {
					out['sum_fields'] = sf.map(Any(qualify_peer_03(it.str())))
				}
				if bm := j_map(at(m, 'balance')) {
					mut nb := map[string]Any{}
					for side in ['add', 'sub'] {
						if arr := j_arr(at(bm, side)) {
							nb[side] = arr.map(Any(qualify_peer_03(it.str())))
						}
					}
					out['balance_fields'] = nb
				}
			}
		} else if k == 'series' {
			if m := j_map(v) {
				for sk, sv in m {
					out[sk] = if sk == 'monotonic' && sv.str() in ['increasing', 'decreasing'] {
						Any('strictly_${sv.str()}')
					} else {
						sv
					}
				}
			}
		} else if k != 'convert_from' {
			out[k] = v
		}
	}
	if 'eq' in out && ('abs_tol' in out || 'rel_tol' in out) {
		if eq_v := out['eq'] {
			if _ := as_finite_f64(eq_v) {
				out['approx'] = eq_v
				out.delete('eq')
			}
		}
	}
	return out
}

fn normalize_rel(raw map[string]Any, contract map[string]Any, pred string) !map[string]Any {
	mut out := desugar_03_rel(raw)
	cf := raw['convert_from'] or { return out }
	from := cf.str()
	units := j_map(contract['units'] or { at(raw, 'unit_conversion') }) or { no_obj }
	schema := map_field(map_field(map_field(contract, 'schema'), 'then'), pred)
	target := (schema['unit'] or { raw['unit'] or { Any('') } }).str()
	mut ratio := 0.0
	if target == from {
		ratio = 1.0
	} else if target != '' {
		if r := units['${from}->${target}'] {
			ratio = as_finite_f64(r) or { 0.0 }
		}
	} else {
		mut cnt := 0
		for k, r in units {
			if k.starts_with('${from}->') {
				cnt++
				ratio = as_finite_f64(r) or { 0.0 }
			}
		}
		if cnt != 1 {
			ratio = 0.0
		}
	}
	if ratio <= 0 || !math.is_finite(ratio) {
		return error('${pred}: missing unit conversion from ${from}')
	}
	return apply_conv_scale(mut out, ratio)
}

fn scale_num_03(v Any, r f64) Any {
	return if n := as_finite_f64(v) { Any(n * r) } else { v }
}

fn apply_conv_scale(mut out map[string]Any, ratio f64) map[string]Any {
	if ratio == 1.0 {
		return out
	}
	for k in ['eq', 'approx', 'min', 'max', 'abs_tol', 'step_max_delta'] {
		if v := out[k] {
			out[k] = scale_num_03(v, ratio)
		}
	}
	for k in ['in', 'not_in'] {
		if arr := j_arr(at(out, k)) {
			out[k] = arr.map(scale_num_03(it, ratio))
		}
	}
	if st := out['sum_total'] {
		if stm := j_map(st) {
			mut sc := map[string]Any{}
			for k, v in stm {
				sc[k] = scale_num_03(v, ratio)
			}
			out['sum_total'] = sc
		} else {
			out['sum_total'] = scale_num_03(st, ratio)
		}
	}
	return out
}

fn plan_side_pointers(plan map[string]Any, view map[string]Any, case_id string, side string) map[string]string {
	pm := map_field(map_field(map_field(plan, 'cases'), case_id), '${side}_pointers')
	if pm.len > 0 {
		mut out := map[string]string{}
		for k, v in pm {
			if v is string {
				out[k] = v
			}
		}
		return out
	}
	return extract_side_projections(view, side)
}

fn extract_side_projections(view map[string]Any, side string) map[string]string {
	mut out := map[string]string{}
	proj := map_field(view, 'projections')
	for k, v in proj {
		if k !in ['when', 'then'] && v is string {
			out[k] = v
		}
	}
	for k, v in map_field(proj, side) {
		if v is string {
			out[k] = v
		}
	}
	return out
}

fn pred_pointer(proj map[string]string, pred string) string {
	return proj[pred] or { '/' + escape_pointer(pred) }
}

pub fn escape_pointer(seg string) string {
	return seg.replace('~', '~0').replace('/', '~1')
}

pub fn unescape_pointer(seg string) string {
	return seg.replace('~1', '/').replace('~0', '~')
}

pub fn normalize_pointer(raw string) string {
	if raw == '' {
		return ''
	}
	colon := raw.index_u8(`:`)
	if colon > 0 && colon + 1 < raw.len && raw[colon + 1] == `/` {
		return raw[colon + 1..]
	}
	return if raw.starts_with('/') { raw } else { '/' + escape_pointer(raw) }
}

pub fn resolve_pointer(root Any, ptr string) ?Any {
	norm := normalize_pointer(ptr)
	if norm == '' {
		return root
	}
	mut cur := root
	for raw_seg in norm[1..].split('/') {
		seg := unescape_pointer(raw_seg)
		if m := j_map(cur) {
			cur = m[seg] or { return none }
		} else if a := j_arr(cur) {
			idx := seg.int()
			if seg != idx.str() || idx < 0 || idx >= a.len {
				return none
			}
			cur = a[idx]
		} else {
			return none
		}
	}
	return cur
}

pub fn is_finite_num(v Any) bool {
	return as_finite_f64(v) != none
}

pub fn as_finite_f64(v Any) ?f64 {
	n := match v {
		i64, int, u64, f64, f32 { v.f64() }
		else { return none }
	}

	return if math.is_finite(n) { n } else { none }
}

pub fn values_equal(a Any, b Any) bool {
	if a is bool || b is bool {
		return a is bool && b is bool && a == b
	}
	if is_finite_num(a) || is_finite_num(b) {
		fa := as_finite_f64(a) or { return false }
		fb := as_finite_f64(b) or { return false }
		return math.abs(fa - fb) <= 1e-9
	}
	if a is json2.Null {
		return b is json2.Null
	}
	if a is string && b is string {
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
			if !values_equal(va, bm[k] or { return false }) {
				return false
			}
		}
		return true
	}
	return false
}

pub fn is_relational_table(v Any) bool {
	m := j_map(v) or { return false }
	return m.len > 0 && m.keys().all(it in rel_keys)
}

fn resolve_peer_target(doc Any, proj_then map[string]string, ref string) ?Any {
	if ref.starts_with('when.') {
		wk := ref[5..]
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
	return resolve_pointer(doc, peer_pointer(proj_then, ref)?)
}

fn peer_pointer(proj map[string]string, ref string) ?string {
	key := ref.trim_string_left('then.')
	return if key == '' {
		none
	} else if key.starts_with('/') {
		key
	} else {
		pred_pointer(proj, key)
	}
}

fn len_of_actual(actual Any) ?int {
	return match actual {
		string { actual.runes().len }
		[]json2.Any { actual.len }
		map[string]json2.Any { actual.len }
		else { none }
	}
}

pub fn check_relational_leaf(doc Any, actual Any, raw_rel map[string]Any, proj_then map[string]string, pred string) ! {
	rel := normalize_rel(raw_rel, j_map(doc) or { no_obj }, pred)!
	check_rel(doc, actual, rel, proj_then, pred)!
}

pub fn eval_compiled_plan_case(contract_id string, case_id string, plan_case map[string]Any, doc Any) !(bool, []string) {
	mut need := map[string]bool{}
	return eval_compiled_plan_case_mut(contract_id, case_id, plan_case, doc, {}, mut need)
}

fn clause_peers(cl map[string]Any) map[string]string {
	mut peers := map[string]string{}
	for k, v in map_field(cl, 'peer_pointers') {
		peers[k.trim_string_left('then.')] = v.str()
	}
	return peers
}

fn eval_compiled_plan_case_mut(contract_id string, case_id string, plan_case map[string]Any, doc Any, mut_rel map[string]Any, mut need map[string]bool) !(bool, []string) {
	clauses := j_arr(at(plan_case, 'clauses')) or {
		return false, []string{}
	}
	mut read_preds := []string{cap: clauses.len}
	for c_any in clauses {
		cm := j_map(c_any) or { continue }
		pred, cl_name := str_field(cm, 'pred'), str_field(cm, 'clause')
		ptr := (cm['pointer'] or { Any('/' + escape_pointer(pred)) }).str()
		pfx := '${contract_id}.${case_id}'
		raw_rel := mut_rel[cl_name] or {
			cm['rel'] or {
				return error('${pfx}: missing precompiled rel in drift.bridge-plan/2 clause "${pred}"')
			}
		}
		rel := j_map(raw_rel) or {
			return error('${pfx}: invalid precompiled rel in drift.bridge-plan/2 clause "${pred}"')
		}
		mut eval_doc := doc
		if wp := j_map(at(cm, 'when_peers')) {
			if dm := j_map(doc) {
				mut copy_m := dm.clone()
				mut wenv := map_field(copy_m, '_when_env').clone()
				for wk, wv in wp {
					clean := wk.trim_string_left('when.')
					wenv[clean], copy_m['when.${clean}'] = wv, wv
				}
				copy_m['_when_env'] = wenv
				eval_doc = copy_m
			}
		}
		root_keys := keys_guard(rel) && ptr == '/' + escape_pointer(pred)
		actual := if root_keys {
			key_target(eval_doc, pred)
		} else {
			resolve_pointer(eval_doc, ptr) or {
				return error('${pfx}: missing pointer "${ptr}" for predicate "${pred}"')
			}
		}
		peers := clause_peers(cm)
		check_rel(eval_doc, actual, rel, peers, pred)!
		obs_clause_paths(mut need, doc, peers, ptr, rel, root_keys)
		if cl_name.starts_with('then.') && pred !in read_preds {
			read_preds << pred
		}
	}
	return true, read_preds
}

fn keys_guard(rel map[string]Any) bool {
	return 'allowed_keys' in rel || 'forbid_keys' in rel
}

fn key_target(doc Any, pred string) Any {
	m := j_map(doc) or { return doc }
	return m[pred] or { doc }
}

fn check_rel(doc Any, act Any, rel map[string]Any, proj map[string]string, pred string) ! {
	if eq_v := rel['eq'] {
		if !values_equal(act, eq_v) {
			return error('${pred}: mismatch on eq: got ${act.json_str()}, expected ${eq_v.json_str()}')
		}
		if rel.len == 1 {
			return
		}
	}
	if keys_guard(rel) {
		act_map := j_map(act) or {
			return error('${pred}: expected JSON object for allowed_keys/forbid_keys')
		}
		if ak_v := rel['allowed_keys'] {
			ak_arr := j_arr(ak_v) or { return error('${pred}: invalid allowed_keys') }
			for act_k, act_v in act_map {
				if act_k in ['_frame', '_when_env'] && act_v is map[string]json2.Any {
					continue
				}
				if Any(act_k) !in ak_arr {
					return error('${pred}: unexpected key "${act_k}" outside allowed_keys')
				}
			}
		}
		if fk_v := rel['forbid_keys'] {
			is_root_t := act.json_str() == doc.json_str()
			if fk_arr := j_arr(fk_v) {
				for item in fk_arr {
					if s := j_str(item) {
						if scan_key(act, s, is_root_t, 0)! {
							return error('${pred}: forbidden key "${s}" present on ${pred}')
						}
					}
				}
			} else if fk_s := j_str(fk_v) {
				if !scan_key(act, fk_s, is_root_t, 0)! {
					return error('${pred}: drop-forbid-key mutant on forbid_keys killed')
				}
			} else {
				return error('${pred}: invalid forbid_keys')
			}
		}
	}
	if ni_v := rel['not_in'] {
		if act is json2.Null {
			return error('${pred}: expected non-null value for not_in')
		}
		if ni_arr := j_arr(ni_v) {
			if ni_arr.any(values_equal(act, it)) {
				return error('${pred}: forbidden value ${act.json_str()} in not_in')
			}
		} else if !values_equal(act, ni_v) {
			return error('${pred}: pick-forbidden-value mutant on not_in killed')
		}
	}
	is_seq_tuning := 'monotonic' in rel || 'step_max_delta' in rel || 'sum_total' in rel
	mut tol := 1e-9
	if at_f := as_finite_f64(at(rel, 'abs_tol')) {
		if at_f >= 0.0 {
			tol = at_f
		}
	}
	if !is_seq_tuning {
		for bk in ['min', 'max'] {
			if bv := rel[bk] {
				af := num_or(act, '${pred}: expected finite number for ${bk}')!
				bf := num_or(bv, '${pred}: invalid ${bk} bound')!
				if (bk == 'min' && af < bf - 1e-9) || (bk == 'max' && af > bf + 1e-9) {
					return error('${pred}: ${af} ${if bk == 'min' { '<' } else { '>' }} ${bk} ${bf}')
				}
			}
		}
	}
	if ap_v := rel['approx'] {
		af := num_or(act, '${pred}: expected finite number for approx')!
		apf := num_or(ap_v, '${pred}: invalid approx target')!
		if 'abs_tol' !in rel && 'rel_tol' !in rel {
			return error('${pred}: approx requires abs_tol or rel_tol')
		}
		ab := if v := rel['abs_tol'] { num_or(v, '${pred}: invalid abs_tol')! } else { 0.0 }
		rt := if v := rel['rel_tol'] { num_or(v, '${pred}: invalid rel_tol')! } else { 0.0 }
		if ab < 0.0 || rt < 0.0 || math.abs(af - apf) > ab + rt * math.abs(apf) {
			return error('${pred}: ${af} outside approx ${apf}')
		}
	}
	for op in ['balance_fields', 'sum_fields'] {
		op_v := rel[op] or { continue }
		af := num_or(act, '${pred}: non-numeric ${op} target')!
		mut total := 0.0
		mut mag := 0.0
		adds := if op == 'sum_fields' {
			j_arr(op_v) or {
				return error('${pred}: invalid sum_fields')
			}
		} else {
			arr_field(j_map(op_v) or { return error('${pred}: invalid balance_fields') }, 'add')
		}
		subs := if op == 'sum_fields' { []Any{} } else { arr_field(map_field(rel, op), 'sub') }
		for sgn_idx, items in [adds, subs] {
			sgn := if sgn_idx == 0 { 1.0 } else { -1.0 }
			for item in items {
				if s := j_str(item) {
					peer := resolve_peer_target(doc, proj, s) or {
						return error('${pred}: missing ${op} "${s}"')
					}
					pf := num_or(peer, '${pred}: non-numeric ${op} "${s}"')!
					total += sgn * pf
					mag += math.abs(pf)
				}
			}
		}
		ptol := if 'abs_tol' in rel || 'rel_tol' in rel {
			(as_finite_f64(at(rel, 'abs_tol')) or { 0.0 }) + (as_finite_f64(at(rel, 'rel_tol')) or { 0.0 }) * mag
		} else {
			1e-9
		}
		if math.abs(af - total) > ptol {
			return error('${pred}: ${af} != ${op} ${total}')
		}
	}
	for lk in ['min_len', 'max_len'] {
		if lv := rel[lk] {
			lim := int(num_or(lv, '${pred}: invalid ${lk}')!)
			al := len_of_actual(act) or { return error('${pred}: invalid type for ${lk}') }
			if (lk == 'min_len' && al < lim) || (lk == 'max_len' && al > lim) {
				return error('${pred}: length ${al} ${if lk == 'min_len' { '<' } else { '>' }} ${lk} ${lim}')
			}
		}
	}
	if ne := j_bool(at(rel, 'non_empty')) {
		al := len_of_actual(act) or { return error('${pred}: invalid type for non_empty') }
		if (ne && al == 0) || (!ne && al > 0) {
			return error('${pred}: non_empty=${ne} violated (len=${al})')
		}
	}
	for sk in ['prefix', 'suffix'] {
		if sub := j_str(at(rel, sk)) {
			s := j_str(act) or { return error('${pred}: expected string for ${sk}') }
			if !(if sk == 'prefix' { s.starts_with(sub) } else { s.ends_with(sub) }) {
				return error('${pred}: "${s}" does not match ${sk} "${sub}"')
			}
		}
	}
	if in_arr := j_arr(at(rel, 'in')) {
		if !in_arr.any(values_equal(act, it)) {
			return error('${pred}: value not in allowed set')
		}
	}
	if ct_v := rel['contains'] {
		reqs := j_arr(ct_v) or { [ct_v] }
		for needle in reqs {
			if arr := j_arr(act) {
				if !arr.any(values_equal(it, needle)) {
					return error('${pred}: array missing required element')
				}
			} else if s := j_str(act) {
				ns := j_str(needle) or { return error('${pred}: invalid contains needle') }
				if !s.contains(ns) {
					return error('${pred}: string missing "${ns}"')
				}
			} else {
				return error('${pred}: invalid contains target')
			}
		}
	}
	if eq_s := j_str(at(rel, 'eq_field')) {
		peer := resolve_peer_target(doc, proj, eq_s) or {
			return error('${pred}: missing eq_field "${eq_s}"')
		}
		if !values_equal(act, peer) {
			return error('${pred}: does not equal eq_field "${eq_s}"')
		}
	}
	for fk in ['le_field', 'ge_field'] {
		if ref_s := j_str(at(rel, fk)) {
			peer := resolve_peer_target(doc, proj, ref_s) or {
				return error('${pred}: missing ${fk} "${ref_s}"')
			}
			af := num_or(act, '${pred}: non-numeric ${fk} source')!
			pf := num_or(peer, '${pred}: non-numeric ${fk} target')!
			if (fk == 'le_field' && af > pf + 1e-9) || (fk == 'ge_field' && af < pf - 1e-9) {
				return error('${pred}: ${af} violates ${fk} ${pf}')
			}
		}
	}

	if is_seq_tuning {
		if arr := j_arr(act) {
			for bk in ['min', 'max'] {
				if bv := rel[bk] {
					bf := num_or(bv, '${pred}: invalid ${bk}')!
					for it in arr {
						v := num_or(it, '${pred}: non-numeric')!
						if (bk == 'min' && v + tol < bf) || (bk == 'max' && v - tol > bf) {
							return error('${pred}: sequence element violates ${bk} ${bf}')
						}
					}
				}
			}
		}
	}
	if mono_v := rel['monotonic'] {
		mode := j_str(mono_v) or { '' }
		arr := j_arr(act) or { return error('${pred}: expected array for monotonic') }
		if arr.len == 0 {
			return error('${pred}: empty array for monotonic')
		}
		mut prev := num_or(arr[0], '${pred}: non-numeric')!
		for i := 1; i < arr.len; i++ {
			cur := num_or(arr[i], '${pred}: non-numeric')!
			ok := match mode {
				'non_decreasing' { prev - tol <= cur }
				'strictly_increasing' { prev + tol < cur }
				'non_increasing' { prev + tol >= cur }
				'strictly_decreasing' { prev - tol > cur }
				else { false }
			}

			if !ok {
				return error('${pred}: monotonic ${mode} violated at index ${i}')
			}
			prev = cur
		}
	}
	if delta_v := rel['step_max_delta'] {
		delta := num_or(delta_v, '${pred}: invalid step_max_delta')!
		arr := j_arr(act) or { return error('${pred}: expected array for step_max_delta') }
		if delta <= 0.0 || arr.len == 0 {
			return error('${pred}: invalid step_max_delta sequence')
		}
		mut prev := num_or(arr[0], '${pred}: non-numeric')!
		for i := 1; i < arr.len; i++ {
			cur := num_or(arr[i], '${pred}: non-numeric')!
			if math.abs(cur - prev) > delta + tol {
				return error('${pred}: step_max_delta ${delta} exceeded at index ${i}')
			}
			prev = cur
		}
	}
	if st_v := rel['sum_total'] {
		if is_relational_table(act) {
			return error('${pred}: literal relational table cannot satisfy sum_total')
		}
		vals := j_arr(act) or {
			m := j_map(act) or { return error('${pred}: expected array or map for sum_total') }
			m.values()
		}
		if vals.len == 0 {
			return error('${pred}: empty container for sum_total')
		}
		mut total := 0.0
		for it in vals {
			total += num_or(it, '${pred}: non-numeric sum_total element')!
		}
		if tgt := as_finite_f64(st_v) {
			if math.abs(total - tgt) > tol {
				return error('${pred}: sum_total ${total} != ${tgt}')
			}
		} else if stm := j_map(st_v) {
			for k in ['eq', 'min', 'max'] {
				if bv := stm[k] {
					bf := num_or(bv, '${pred}: bad ${k}')!
					bad := (k == 'eq' && math.abs(total - bf) > tol)
						|| (k == 'min' && total + tol < bf)
						|| (k == 'max' && total - tol > bf)
					if bad {
						return error('${pred}: sum_total ${k} mismatch')
					}
				}
			}
		} else {
			return error('${pred}: invalid sum_total')
		}
	}
}

fn allowed_write_sets_of(view map[string]Any, case_id string) (map[string]bool, map[string]bool, bool) {
	cm := map_field(map_field(view, 'cases'), case_id)
	cw := j_arr(at(cm, 'writes'))
	raw_allowed := cw or { arr_field(map_field(view, 'scope'), 'writes') }
	mut allowed := map[string]bool{}
	mut bases := map[string]bool{}
	for item in raw_allowed {
		if s := j_str(item) {
			allowed[s] = true
			bases[s.all_before('#')] = true
		}
	}
	return allowed, bases, cw != none
}

fn is_write_resource_allowed(res string, allowed map[string]bool, bases map[string]bool) bool {
	base := res.all_before('#')
	return res in allowed || base in allowed || (res == base && res in bases)
}

fn forbidden_writes_of(view map[string]Any, case_id string) []string {
	allowed, bases, has_cw := allowed_write_sets_of(view, case_id)
	if !has_cw {
		return []string{}
	}
	mut out := []string{}
	for it in arr_field(map_field(view, 'scope'), 'writes') {
		if s := j_str(it) {
			if !is_write_resource_allowed(s, allowed, bases) {
				out << s
			}
		}
	}
	return out
}

fn verify_single_frame_obs(pfx string, res string, obs Any, is_ambient bool) ! {
	write_lbl := if is_ambient {
		'undeclared write on perimeter resource'
	} else {
		'frame violation on resource'
	}
	write_msg := '${pfx}: ${write_lbl} "${res}": expected 0 writes, observed '
	snap_lbl := if is_ambient {
		'undeclared state mutation on perimeter resource "${res}"'
	} else {
		'frame state mutation on resource "${res}"'
	}
	if n := as_finite_f64(obs) {
		if n >= 0 && n == math.trunc(n) {
			if n > 0 {
				return error(write_msg + n.str())
			}
			return
		}
	}
	if m := j_map(obs) {
		mut checked := false
		for wk in write_metrics {
			if wv := m[wk] {
				wn := if n := as_finite_f64(wv) {
					n
				} else if arr := j_arr(wv) {
					f64(arr.len)
				} else {
					-1.0
				}
				if wn < 0 || wn != math.trunc(wn) {
					return error('${pfx}: invalid frame ${wk} for "${res}"')
				}
				checked = true
				if wn > 0 {
					count := if a := j_arr(wv) { a.len.str() } else { wn.str() }
					return error(write_msg + count)
				}
			}
		}
		if bef := m['before'] {
			if aft := m['after'] {
				checked = true
				if !values_equal(bef, aft) {
					return error('${pfx}: ${snap_lbl}: before and after snapshots differ')
				}
			}
		}
		if checked {
			return
		}
	}
	return error('${pfx}: frame observation for "${res}" must supply writes/operations/events or before/after snapshots')
}

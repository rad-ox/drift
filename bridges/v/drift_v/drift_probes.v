module drift_v

import os
import x.json2

const default_volatile_keys = ['request_id', 'timestamp', 'trace_id', 'audit_id']!
const default_allowed_second_writes = ['AUDIT_LOG', 'audit_log', 'METRICS', 'metrics']!

fn in_tree(c string, b string) bool {
	s := os.path_separator
	return c == b || c.starts_with(if b.ends_with(s) { b } else { b + s })
}

fn rpath(p string) string {
	return if os.exists(p) { os.real_path(p) } else { os.abs_path(p) }
}

pub fn resolve_state_dir(cwd string) !string {
	raw := os.getenv('DRIFT_STATE_DIR').trim_space()
	if raw == '' {
		return ''
	}
	sd, rc := rpath(raw), rpath(cwd)
	mf := os.join_path(sd, 'shadow.toml')
	if os.is_link(mf) || (os.exists(mf) && !os.is_file(mf)) {
		return error('bad shadow.toml')
	}
	if os.is_file(mf) {
		txt := os.read_file(mf)!
		mut sr := os.getenv('DRIFT_SOURCE_ROOT').trim_space()
		if sr == '' {
			for ln in txt.split_into_lines() {
				t := ln.trim_space()
				if t.starts_with('source_root') && t.contains('"') {
					sr = t.all_after('"').all_before_last('"')
				}
			}
		}
		rs := rpath(if os.is_abs_path(sr) { sr } else { os.join_path(sd, sr) })
		if !txt.contains('"drift.shadow-area/1"') || sr == '' || in_tree(sd, rs) || !in_tree(rc, rs) {
			return error('state_dir mismatch')
		}
	}
	return sd
}

pub fn default_state_events_dir(sd string) string {
	if sd == '' || os.getenv('DRIFT_RESOLVED').trim_space() != '' {
		return ''
	}
	d := os.join_path(sd, '.drift', 'events')
	return if os.is_dir(d) { d } else { os.join_path(sd, '.drift-work', 'events') }
}

fn is_frame_metadata_envelope(val json2.Any) bool {
	frame := j_map(val) or { return false }
	for _, entry in frame {
		if _ := is_non_neg_json_int(entry) {
			continue
		}
		fields := j_map(entry) or { return false }
		for k, _ in fields {
			if k != 'writes' && k != 'operations' && k != 'events' && k != 'before' && k != 'after'
				&& k != 'observed' {
				return false
			}
		}
	}
	return true
}

pub fn has_key_recursive(val json2.Any, fk string, is_root bool) bool {
	return scan_key(val, fk, is_root, 0) or { true }
}

fn scan_key(val json2.Any, fk string, is_root bool, depth int) !bool {
	if depth > 64 {
		return error('observation.incomplete: max_depth_exceeded (> 64)')
	}
	if arr := j_arr(val) {
		for item in arr {
			if scan_key(item, fk, false, depth + 1)! {
				return true
			}
		}
		return false
	}
	m := j_map(val) or { return false }
	for k in ['_truncated', '__truncated__'] {
		if j_bool(m[k] or { continue }) or { false } {
			return error('observation.incomplete: truncated_capture')
		}
	}
	if fk in m {
		return true
	}
	for k, v in m {
		if is_root && k == '_frame' && is_frame_metadata_envelope(v) {
			continue
		}
		if scan_key(v, fk, false, depth + 1)! {
			return true
		}
	}
	return false
}

fn (mut ctx DriftContext) unverified_or_error(case_id string, strict bool, reason string, detail string) !bool {
	ctx.read_keys[case_id] = map[string]bool{}
	return if strict { error('${ctx.contract_id}.${case_id}: ${reason}: ${detail}') } else { false }
}

fn is_non_neg_json_int(v json2.Any) ?i64 {
	if v is bool {
		return none
	}
	f := as_finite_f64(v) or { return none }
	return if f >= 0.0 && f == f64(i64(f)) { i64(f) } else { none }
}

fn parse_probe_map(mut ctx DriftContext, case_id string, obs_json string, unobs_code string, unobs_msg string) !(map[string]json2.Any, bool, bool) {
	_ := ctx.case_map(case_id)!
	doc := json2.decode[json2.Any](obs_json) or { return error('obs_json is not valid JSON') }
	m := j_map(doc) or {
		_ = ctx.unverified_or_error(case_id, true, unobs_code, 'expected JSON object')!
		return map[string]json2.Any{}, true, false
	}
	strict := bool_field(m, 'strict', true)
	if !bool_field(m, 'observed', true) {
		_ = ctx.unverified_or_error(case_id, strict, unobs_code, unobs_msg)!
		return m, strict, true
	}
	return m, strict, false
}

pub fn (mut ctx DriftContext) check_idempotency(case_id string, obs_json string) !bool {
	m, strict, skipped := parse_probe_map(mut ctx, case_id, obs_json, 'idempotency.unobserved',
		'unobserved')!
	if skipped {
		return false
	}
	s1, s2 := any_of(m, 'stateAfterFirst', 'state_after_first'), any_of(m, 'stateAfterSecond',
		'state_after_second')
	has_s := s1 !is json2.Null && s2 !is json2.Null
	sw_map := j_map(any_of(m, 'secondWrites', 'second_writes'))
	if !has_s && sw_map == none {
		return ctx.unverified_or_error(case_id, strict, 'idempotency.unobserved', 'unobserved')
	}
	if fa := m['first'] {
		if fa !is json2.Null {
			ctx.check_projection(case_id, fa.json_str())!
		}
	}
	pfx := '${ctx.contract_id}.${case_id}'
	if has_s && !values_equal(s1, s2) {
		return error('${pfx}: idempotency.domain_state_mutated')
	}
	if sw := sw_map {
		mut a2 := default_allowed_second_writes[..].clone()
		if ra := j_arr(m['allowedSecondWrites'] or { json2.Null{} }) {
			a2 = ra.filter(it is string).map(it.str())
		}
		for res, wv in sw {
			if res in a2 || res.all_before('#') in a2 {
				continue
			}
			cnt := if arr := j_arr(wv) { i64(arr.len) } else { is_non_neg_json_int(wv) or { -1 } }
			if cnt != 0 {
				return error('${pfx}: idempotency.duplicate_write "${res}"')
			}
		}
	}
	if f1 := j_map(m['first'] or { json2.Null{} }) {
		if f2 := j_map(m['second'] or { json2.Null{} }) {
			for k, v1 in f1 {
				if k !in default_volatile_keys && k != '_frame' {
					if v2 := f2[k] {
						if !values_equal(v1, v2) {
							return error('${pfx}: idempotency.response_diverged "${k}"')
						}
					}
				}
			}
		}
	}
	return true
}

pub fn (mut ctx DriftContext) check_seam_probe(case_id string, obs_json string) !bool {
	m, strict, skipped := parse_probe_map(mut ctx, case_id, obs_json, 'seam.unobserved',
		'unobserved')!
	if skipped {
		return false
	}
	has_r := 'retryable' in m || 'maxAttempts' in m || 'max_attempts' in m
	has_t := bool_field(m, 'timedOut', false)
	has_q := 'maxQueries' in m || 'max_queries' in m
	if !has_r && !has_t && !has_q {
		return ctx.unverified_or_error(case_id, strict, 'seam.unobserved', 'unobserved')
	}
	pfx := '${ctx.contract_id}.${case_id}'
	if has_r {
		att := is_non_neg_json_int(m['attempts'] or { json2.Null{} }) or { -1 }
		if att <= 0 {
			return ctx.unverified_or_error(case_id, strict, 'seam.unobserved', 'unobserved')
		}
		if r_v := j_bool(m['retryable'] or { json2.Null{} }) {
			if !r_v && att > 1 {
				return error('${pfx}: seam.non_retryable_retried')
			}
			if r_v && att < 2 {
				return error('${pfx}: seam.retry_missing')
			}
		}
		if ma_v := m['maxAttempts'] {
			ma := is_non_neg_json_int(ma_v) or { -1 }
			if ma < 0 || att > ma {
				return error('${pfx}: seam.max_attempts_exceeded')
			}
		}
	}
	if has_t {
		lw := is_non_neg_json_int(any_of(m, 'lateWrites', 'late_writes')) or { -1 }
		if lw < 0 {
			return ctx.unverified_or_error(case_id, strict, 'seam.unobserved', 'unobserved')
		}
		if lw > 0 {
			return error('${pfx}: seam.timeout_late_write')
		}
	}
	if has_q {
		mq := is_non_neg_json_int(any_of(m, 'maxQueries', 'max_queries')) or { -1 }
		q := is_non_neg_json_int(m['queries'] or { json2.Null{} }) or { -1 }
		if q < 0 || mq < 0 {
			return ctx.unverified_or_error(case_id, strict, 'queries.unobserved', 'unobserved')
		}
		if q > mq {
			return error('${pfx}: seam.query_budget_exceeded')
		}
	}
	return true
}

pub fn (mut ctx DriftContext) check_rollback(case_id string, obs_json string) !bool {
	m, strict, skipped := parse_probe_map(mut ctx, case_id, obs_json, 'rollback.unobserved',
		'unobserved')!
	if skipped {
		return false
	}
	bef, aft := m['before'] or { json2.Null{} }, m['after'] or { json2.Null{} }
	if bef is json2.Null || aft is json2.Null {
		return ctx.unverified_or_error(case_id, strict, 'rollback.unobserved', 'unobserved')
	}
	res := j_str(m['resource'] or { json2.Any('primary') }) or { 'primary' }
	if !values_equal(bef, aft) && !bool_field(m, 'compensated', false) {
		return error('${ctx.contract_id}.${case_id}: rollback.dirty_partial_write "${res}"')
	}
	return true
}

pub fn check_bola_variant_pair(pfx string, v_doc json2.Any) !bool {
	vm := j_map(v_doc) or { return false }
	b := j_map(vm['bola'] or { json2.Null{} }) or { vm }
	if 'actor_owner' !in b && 'resource_owner' !in b {
		return false
	}
	actor := (j_str(b['actor_owner'] or { json2.Any('') }) or { '' }).trim_space()
	owner := (j_str(b['resource_owner'] or { json2.Any('') }) or { '' }).trim_space()
	if actor == '' || owner == '' || actor == owner {
		return error('${pfx}: bola.invalid_fixture')
	}
	return true
}

fn contains_str_leaf(val json2.Any, needle string) bool {
	return match val {
		string { val.contains(needle) }
		[]json2.Any { val.any(contains_str_leaf(it, needle)) }
		map[string]json2.Any { val.values().any(contains_str_leaf(it, needle)) }
		else { false }
	}
}

pub fn (mut ctx DriftContext) check_log_sink(case_id string, obs_json string) !bool {
	m, strict, skipped := parse_probe_map(mut ctx, case_id, obs_json, 'log_sink.unobserved',
		'log sink collector is unobserved')!
	if skipped {
		return false
	}
	secrets := (j_arr(any_of(m, 'secretValues', 'secret_values')) or { []json2.Any{} }).filter(
		it is string && it.str().trim_space() != '').map(it.str())
	logs := any_of(m, 'logLines', 'log_lines')
	has_logs := logs is string || logs is []json2.Any
	payload := m['payload'] or { json2.Null{} }
	has_payload := payload !is json2.Null
	if secrets.len == 0 || (!has_logs && !has_payload) {
		return ctx.unverified_or_error(case_id, strict, 'log_sink.unobserved',
			'missing secretValues')
	}
	for s in secrets {
		if (has_logs && contains_str_leaf(logs, s))
			|| (has_payload && contains_str_leaf(payload, s)) {
			return error('${ctx.contract_id}.${case_id}: log_sink.secret_leaked')
		}
	}
	return true
}

fn set_nested_mutant_map(cur map[string]json2.Any, segs []string, after json2.Any) map[string]json2.Any {
	mut m := cur.clone()
	if segs.len == 1 {
		m[segs[0]] = after
		return m
	}
	if sub := j_map(m[segs[0]] or { json2.Null{} }) {
		m[segs[0]] = json2.Any(set_nested_mutant_map(sub, segs[1..], after))
	}
	return m
}

fn apply_mutant_to_view(base_view map[string]json2.Any, cid string, path string, after json2.Any) map[string]json2.Any {
	cloned_any := json2.decode[json2.Any](json2.Any(base_view).json_str()) or { return base_view }
	mut cloned := (j_map(cloned_any) or { return base_view }).clone()
	side := if path.starts_with('/cases/${escape_pointer(cid)}/when/') { 'when' } else { 'then' }
	prefix := '/cases/${escape_pointer(cid)}/${side}/'
	if !path.starts_with(prefix) {
		return cloned
	}
	segs := path[prefix.len..].split('/').map(unescape_pointer(it))
	if segs.len == 0 || segs[0] == '' {
		return cloned
	}
	mut cases_map := (cloned['cases'] or { return cloned }).as_map()
	mut case_obj := (cases_map[cid] or { return cloned }).as_map()
	mut side_map := (case_obj[side] or { return cloned }).as_map()
	mut paired := false
	if segs.len == 2 {
		k0, k1 := segs[0], segs[1]
		if am := j_map(after) {
			if k0 in side_map && k1 in side_map && k0 in am && k1 in am {
				side_map[k0], side_map[k1] = am[k0] or { json2.Null{} }, am[k1] or { json2.Null{} }
				paired = true
			}
		}
	}
	if !paired {
		side_map = set_nested_mutant_map(side_map, segs, after)
	}
	case_obj[side] = json2.Any(side_map)
	cases_map[cid] = json2.Any(case_obj)
	cloned['cases'] = json2.Any(cases_map)
	return cloned
}

fn frame_entry_wrote(obs json2.Any) bool {
	if n := as_finite_f64(obs) {
		return n > 0
	}
	m := j_map(obs) or { return false }
	for wk in ['writes', 'operations', 'events'] {
		wv := m[wk] or { continue }
		if (as_finite_f64(wv) or { 0.0 }) > 0 || (j_arr(wv) or { []json2.Any{} }).len > 0 {
			return true
		}
	}
	return 'before' in m && 'after' in m && !values_equal(m['before'] or { json2.Null{} }, m['after'] or {
		json2.Null{}
	})
}

const obs_max_safe_int = i64(9007199254740992)

fn sanitize_obs_value(v json2.Any, depth int) ?json2.Any {
	if depth > 6 {
		return none
	}
	match v {
		json2.Null, bool, int, i32, i16, i8, u32, u16, u8 {
			return v
		}
		string {
			return if v.len <= 1024 { v } else { none }
		}
		i64 {
			return if v > -obs_max_safe_int && v < obs_max_safe_int { v } else { none }
		}
		u64 {
			return if v < u64(obs_max_safe_int) { v } else { none }
		}
		f64, f32 {
			_ := as_finite_f64(v) or { return none }
			return v
		}
		[]json2.Any {
			if v.len > 64 {
				return none
			}
			mut out := []json2.Any{cap: v.len}
			for item in v {
				out << sanitize_obs_value(item, depth + 1)?
			}
			return json2.Any(out)
		}
		map[string]json2.Any {
			if v.len > 64 {
				return none
			}
			mut out := map[string]json2.Any{}
			for k, val in v {
				if depth == 0 && k in ['_frame', '_when_env'] {
					continue
				}
				ek := if k.starts_with('$') { '$' + k } else { k }
				out[ek] = sanitize_obs_value(val, depth + 1)?
			}
			return json2.Any(out)
		}
		else {
			return none
		}
	}
}

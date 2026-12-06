module drift_v

import encoding.utf8
import os
import x.json2 { Any, Null }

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

fn is_frame_metadata_envelope(val Any) bool {
	frame := j_map(val) or { return false }
	for _, entry in frame {
		if _ := is_non_neg_json_int(entry) {
			continue
		}
		fields := j_map(entry) or { return false }
		for k, _ in fields {
			if k !in write_metrics && k !in ['before', 'after', 'observed'] {
				return false
			}
		}
	}
	return true
}

pub fn has_key_recursive(val Any, fk string, is_root bool) bool {
	return scan_key(val, fk, is_root, 0) or { true }
}

fn scan_key(val Any, fk string, is_root bool, depth int) !bool {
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
		if !(is_root && k == '_frame' && is_frame_metadata_envelope(v))
			&& scan_key(v, fk, false, depth + 1)! {
			return true
		}
	}
	return false
}

fn (mut ctx DriftContext) unverified(cid string, strict bool, reason string, detail string) !bool {
	ctx.read_keys[cid] = map[string]bool{}
	return if strict { error('${ctx.contract_id}.${cid}: ${reason}: ${detail}') } else { false }
}

fn (mut ctx DriftContext) unobserved(cid string, strict bool, probe string) !bool {
	return ctx.unverified(cid, strict, '${probe}.unobserved', 'unobserved')
}

fn is_non_neg_json_int(v Any) ?i64 {
	f := as_finite_f64(v) or { return none }
	return if f >= 0.0 && f == f64(i64(f)) { i64(f) } else { none }
}

fn parse_probe(mut ctx DriftContext, cid string, raw string, probe string, detail string) !(map[string]Any, bool, bool) {
	_ := ctx.case_map(cid)!
	doc := json2.decode[Any](raw) or { return error('obs_json is not valid JSON') }
	reason := '${probe}.unobserved'
	m := j_map(doc) or {
		_ = ctx.unverified(cid, true, reason, 'expected JSON object')!
		return no_obj, true, false
	}
	strict := bool_field(m, 'strict', true)
	skipped := !bool_field(m, 'observed', true)
	if skipped {
		_ = ctx.unverified(cid, strict, reason, detail)!
	}
	return m, strict, skipped
}

pub fn (mut ctx DriftContext) check_idempotency(cid string, obs_json string) !bool {
	m, strict, skipped := parse_probe(mut ctx, cid, obs_json, 'idempotency', 'unobserved')!
	if skipped {
		return false
	}
	s1, s2 := any_of(m, 'stateAfterFirst', 'state_after_first'), any_of(m, 'stateAfterSecond',
		'state_after_second')
	has_s := s1 !is json2.Null && s2 !is json2.Null
	sw_map := j_map(any_of(m, 'secondWrites', 'second_writes'))
	if !has_s && sw_map == none {
		return ctx.unobserved(cid, strict, 'idempotency')
	}
	fa := at(m, 'first')
	if fa !is json2.Null {
		ctx.check_projection(cid, fa.json_str())!
	}
	pfx := '${ctx.contract_id}.${cid}'
	if has_s && !values_equal(s1, s2) {
		return error('${pfx}: idempotency.domain_state_mutated')
	}
	if sw := sw_map {
		mut a2 := default_allowed_second_writes[..].clone()
		if ra := j_arr(at(m, 'allowedSecondWrites')) {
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
	f2 := map_field(m, 'second')
	for k, v1 in map_field(m, 'first') {
		v2 := f2[k] or { continue }
		if k !in default_volatile_keys && k != '_frame' && !values_equal(v1, v2) {
			return error('${pfx}: idempotency.response_diverged "${k}"')
		}
	}
	return true
}

pub fn (mut ctx DriftContext) check_seam_probe(cid string, obs_json string) !bool {
	m, strict, skipped := parse_probe(mut ctx, cid, obs_json, 'seam', 'unobserved')!
	if skipped {
		return false
	}
	has_r := 'retryable' in m || 'maxAttempts' in m || 'max_attempts' in m
	has_t := bool_field(m, 'timedOut', false)
	has_q := 'maxQueries' in m || 'max_queries' in m
	if !has_r && !has_t && !has_q {
		return ctx.unobserved(cid, strict, 'seam')
	}
	pfx := '${ctx.contract_id}.${cid}'
	if has_r {
		att := is_non_neg_json_int(at(m, 'attempts')) or { -1 }
		if att <= 0 {
			return ctx.unobserved(cid, strict, 'seam')
		}
		if r_v := j_bool(at(m, 'retryable')) {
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
		lw := is_non_neg_json_int(any_of(m, 'lateWrites', 'late_writes')) or {
			return ctx.unobserved(cid, strict, 'seam')
		}
		if lw > 0 {
			return error('${pfx}: seam.timeout_late_write')
		}
	}
	if has_q {
		mq := is_non_neg_json_int(any_of(m, 'maxQueries', 'max_queries')) or { -1 }
		q := is_non_neg_json_int(at(m, 'queries')) or { -1 }
		if q < 0 || mq < 0 {
			return ctx.unobserved(cid, strict, 'queries')
		}
		if q > mq {
			return error('${pfx}: seam.query_budget_exceeded')
		}
	}
	return true
}

pub fn (mut ctx DriftContext) check_rollback(cid string, obs_json string) !bool {
	m, strict, skipped := parse_probe(mut ctx, cid, obs_json, 'rollback', 'unobserved')!
	if skipped {
		return false
	}
	bef, aft := at(m, 'before'), at(m, 'after')
	if bef is json2.Null || aft is json2.Null {
		return ctx.unobserved(cid, strict, 'rollback')
	}
	res := j_str(at(m, 'resource')) or { 'primary' }
	if !values_equal(bef, aft) && !bool_field(m, 'compensated', false) {
		return error('${ctx.contract_id}.${cid}: rollback.dirty_partial_write "${res}"')
	}
	return true
}

pub fn check_bola_variant_pair(pfx string, v_doc Any) !bool {
	vm := j_map(v_doc) or { return false }
	b := j_map(at(vm, 'bola')) or { vm }
	if 'actor_owner' !in b && 'resource_owner' !in b {
		return false
	}
	actor := (j_str(at(b, 'actor_owner')) or { '' }).trim_space()
	owner := (j_str(at(b, 'resource_owner')) or { '' }).trim_space()
	if actor == '' || owner == '' || actor == owner {
		return error('${pfx}: bola.invalid_fixture')
	}
	return true
}

fn contains_str_leaf(val Any, needle string) bool {
	return match val {
		string { val.contains(needle) }
		[]json2.Any { val.any(contains_str_leaf(it, needle)) }
		map[string]json2.Any { val.values().any(contains_str_leaf(it, needle)) }
		else { false }
	}
}

pub fn (mut ctx DriftContext) check_log_sink(cid string, obs_json string) !bool {
	m, strict, skipped := parse_probe(mut ctx, cid, obs_json, 'log_sink',
		'log sink collector is unobserved')!
	if skipped {
		return false
	}
	secrets := (j_arr(any_of(m, 'secretValues', 'secret_values')) or { []Any{} }).filter(it is string && it.str().trim_space() != '').map(it.str())
	logs := any_of(m, 'logLines', 'log_lines')
	has_logs := logs is string || logs is []json2.Any
	payload := at(m, 'payload')
	has_payload := payload !is json2.Null
	if secrets.len == 0 || (!has_logs && !has_payload) {
		return ctx.unverified(cid, strict, 'log_sink.unobserved',
			'missing secretValues')
	}
	for s in secrets {
		if (has_logs && contains_str_leaf(logs, s))
			|| (has_payload && contains_str_leaf(payload, s)) {
			return error('${ctx.contract_id}.${cid}: log_sink.secret_leaked')
		}
	}
	return true
}

fn set_nested_mutant_map(cur map[string]Any, segs []string, after Any) map[string]Any {
	mut m := cur.clone()
	if segs.len == 1 {
		m[segs[0]] = after
		return m
	}
	if sub := j_map(at(m, segs[0])) {
		m[segs[0]] = set_nested_mutant_map(sub, segs[1..], after)
	}
	return m
}

fn apply_mutant_to_view(base_view map[string]Any, cid string, path string, after Any) map[string]Any {
	cloned_any := json2.decode[Any](Any(base_view).json_str()) or { return base_view }
	mut cloned := cloned_any.as_map().clone()
	case_prefix := '/cases/${escape_pointer(cid)}/'
	side := if path.starts_with(case_prefix + 'when/') { 'when' } else { 'then' }
	prefix := '${case_prefix}${side}/'
	if !path.starts_with(prefix) {
		return cloned
	}
	segs := path[prefix.len..].split('/').map(unescape_pointer(it))
	if segs[0] == '' {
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
				side_map[k0], side_map[k1] = at(am, k0), at(am, k1)
				paired = true
			}
		}
	}
	if !paired {
		side_map = set_nested_mutant_map(side_map, segs, after)
	}
	case_obj[side] = side_map
	cases_map[cid] = case_obj
	cloned['cases'] = cases_map
	return cloned
}

fn frame_entry_wrote(obs Any) bool {
	if n := as_finite_f64(obs) {
		return n > 0
	}
	m := j_map(obs) or { return false }
	for wk in write_metrics {
		wv := m[wk] or { continue }
		if (as_finite_f64(wv) or { 0.0 }) > 0 || arr_field(m, wk).len > 0 {
			return true
		}
	}
	return 'before' in m && 'after' in m && !values_equal(at(m, 'before'), at(m, 'after'))
}

const obs_max_safe_int = i64(9007199254740992)

// Keep entire targets (keys guards and equality); false marks ancestors.
fn add_obs_path(mut need map[string]bool, doc Any, ptr string) {
	mut path := normalize_pointer(ptr)
	if resolve_pointer(doc, path) == none {
		return
	}
	need[path] = true
	for path != '' {
		path = path.all_before_last('/')
		if path in need {
			break
		}
		need[path] = false
	}
}

fn add_obs_peers(mut need map[string]bool, doc Any, proj map[string]string, refs Any) {
	for r in refs.as_array() {
		if s := j_str(r) {
			if !s.starts_with('when.') {
				add_obs_path(mut need, doc, peer_pointer(proj, s) or { continue })
			}
		}
	}
}

fn obs_clause_paths(mut need map[string]bool, doc Any, proj map[string]string, ptr string, rel map[string]Any, root_keys bool) {
	if need.len == 0 || need[''] {
		return
	}
	if root_keys && resolve_pointer(doc, ptr) == none {
		need[''] = true
	} else {
		add_obs_path(mut need, doc, ptr)
	}
	for k in ['eq_field', 'le_field', 'ge_field', 'sum_fields'] {
		add_obs_peers(mut need, doc, proj, rel[k] or { continue })
	}
	for k in ['add', 'sub'] {
		add_obs_peers(mut need, doc, proj, map_field(rel, 'balance_fields')[k] or { continue })
	}
}

fn is_ui_observation(doc Any) bool {
	m := j_map(doc) or { return false }
	return str_field(m, 'schema') == 'drift.ui-observation/1' || j_map(at(m, 'evidence')) != none
}

fn (mut ctx DriftContext) record_projected_obs(cid string, doc Any, need map[string]bool) ! {
	if clean := sanitize_obs_value(doc, 0, need, '', false) {
		if observation_fits(clean) {
			ctx.observations[cid] = clean
			return
		}
	}
	id := '${ctx.contract_id}.${cid}'
	eprintln('drift_v: warning: observation omitted for ${id} (exceeds 4096 B cap or sanitizer limit)')
	if os.getenv('DRIFT_STRICT_OBS').trim_space() in ['1', 'true'] {
		return error('bridge.observation_too_large:${id}')
	}
}

fn sanitize_obs_value(v Any, depth int, need map[string]bool, path string, full bool) ?Any {
	if depth > 6 {
		return none
	}
	all := full || need[path]
	match v {
		json2.Null, bool, int, i32, i16, i8, u32, u16, u8 {
			return v
		}
		string {
			return if utf8.validate_str(v) && v.len_utf8() <= 1024 { v } else { none }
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
			mut out := []Any{cap: if v.len > 64 { 64 } else { v.len }}
			for i, item in v {
				child := if all { '' } else { '${path}/${i}' }
				if !all && child !in need {
					continue
				}
				if i >= 64 {
					return none
				}
				for out.len < i {
					out << Null{}
				}
				out << sanitize_obs_value(item, depth + 1, need, child, all)?
			}
			return Any(out)
		}
		map[string]json2.Any {
			mut out := map[string]Any{}
			for k, val in v {
				if depth == 0 && k in ['_frame', '_when_env'] {
					continue
				}
				child := if all { '' } else { '${path}/${escape_pointer(k)}' }
				if !all && child !in need {
					continue
				}
				ek := if k.starts_with('$') { '$' + k } else { k }
				out[ek] = sanitize_obs_value(val, depth + 1, need, child, all)?
				if out.len > 64 {
					return none
				}
			}
			return Any(out)
		}
		else {
			return none
		}
	}
}

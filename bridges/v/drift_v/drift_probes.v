module drift_v

import encoding.utf8
import math
import os
import x.json2 { Any }

const default_volatile_keys = ['request_id', 'timestamp', 'trace_id', 'audit_id']!
const default_allowed_second_writes = ['AUDIT_LOG', 'audit_log', 'METRICS', 'metrics']!

fn in_tree(c string, b string) bool {
	s := os.path_separator
	if c == b {
		return true
	}
	if b.ends_with(s) {
		return c.starts_with(b)
	}
	return c.len > b.len && c.starts_with(b) && c[b.len..].starts_with(s)
}

fn rpath(p string) string {
	return if os.exists(p) { os.real_path(p) } else { os.abs_path(p) }
}

pub fn resolve_state_dir(cwd string) !string {
	raw := env_s('DRIFT_STATE_DIR')
	if raw == '' {
		return ''
	}
	sd, rc := rpath(raw), rpath(cwd)
	fs(raw)
	mf := pjoin(sd, 'shadow.toml')
	mut ok := false
	defer {
		fs(rc)
		fs(mf)
		if !ok {
			fs(sd)
		}
	}
	if os.is_link(mf) || (os.exists(mf) && !path_is_file(mf)) {
		return error('bad shadow.toml')
	}
	if path_is_file(mf) {
		txt := os.read_file(mf)!
		defer {
			fs(txt)
		}
		mut sr := env_s('DRIFT_SOURCE_ROOT')
		defer {
			fs(sr)
		}
		if sr == '' {
			mut lines := txt.split_into_lines()
			for ln in lines {
				t := ln.trim_space()
				if t.starts_with('source_root') && t.contains('"') {
					q1, q2 := t.index_u8(`"`), t.last_index_u8(`"`)
					if q1 >= 0 && q2 > q1 {
						fs(sr)
						sr = t[q1 + 1..q2]
					}
				}
				fs(t)
			}
			fstrs(lines)
		}
		joined := if os.is_abs_path(sr) { sr.clone() } else { pjoin(sd, sr) }
		rs := rpath(joined)
		fs(joined)
		bad := !txt.contains('"drift.shadow-area/1"') || sr == '' || in_tree(sd, rs)
			|| !in_tree(rc, rs)
		fs(rs)
		if bad {
			return error('state_dir mismatch')
		}
	}
	ok = true
	return sd
}

fn v2_norm(p string) string {
	r := p.replace('\\', '/')
	if r == '/' || r.len == 0 { return r }
	t := r.trim_right('/')
	fs(r)
	return t
}

fn v2_tok(raw string, fb string) string {
	mut b := []u8{cap: raw.len}
	for c in raw {
		b << if c.is_alnum() || c in [`-`, `_`, `.`] { c } else { `_` }
	}
	s := b.bytestr()
	t := s.trim('._')
	fs(s)
	if t != '' { return t }
	fs(t)
	return fb.clone()
}

fn v2_wt_id(root string) string {
	rp := rpath(root)
	ca := v2_norm(rp)
	fs(rp)
	mut cur, mut gd := ca.clone(), ''.clone()
	s := os.path_separator
	for {
		dot := '${cur}${s}.git'
		if path_is_dir(dot) || path_is_file(dot) {
			mut j := dot.clone()
			if path_is_file(dot) {
				txt := os.read_file(dot) or { ''.clone() }
				if txt.contains('gitdir:') {
					mut lines := txt.split_into_lines()
					for ln in lines {
						tl := ln.trim_space()
						if tl.starts_with('gitdir:') {
							tgt := tl[7..].trim_space()
							fs(j)
							j = if os.is_abs_path(tgt) { tgt.clone() } else { '${cur}${s}${tgt}' }
							fs(tgt)
						}
						fs(tl)
					}
					fstrs(lines)
				}
				fs(txt)
			}
			dr := rpath(j)
			fs(gd)
			gd = v2_norm(dr)
			fs(dr)
			fs(j)
			fs(dot)
			break
		}
		fs(dot)
		par := os.dir(cur)
		np := v2_norm(par)
		fs(par)
		if np == cur || np == '' {
			fs(np)
			break
		}
		fs(cur)
		cur = np
	}
	fs(cur)
	pay := 'drift.worktree/2\x00${ca}\x00${gd}'
	hx := sha256_hex(pay.bytes())
	sub := hx[..16]
	res := 'wt-${sub}'
	fs(ca)
	fs(gd)
	fs(pay)
	fs(hx)
	fs(sub)
	return res
}

pub fn default_state_events_dir(sd string) string {
	er := env_s('DRIFT_EVENTS_ROOT')
	s := os.path_separator
	mut base := er
	if base == '' {
		if sd == '' { return '' }
		res := env_s('DRIFT_RESOLVED')
		hr := res != ''
		fs(res)
		if hr { return '' }
		d := '${sd}${s}.drift${s}events'
		base = if path_is_dir(d) {
			d
		} else {
			fs(d)
			'${sd}${s}.drift-work${s}events'
		}
	}
	cwd, sr := os.getwd(), env_s('DRIFT_SOURCE_ROOT')
	wt := v2_wt_id(if sr != '' { sr } else { cwd })
	fs(cwd)
	fs(sr)
	re, we := env_s('DRIFT_RUN_ID'), env_s('DRIFT_WORKER_ID')
	run := if re != '' { v2_tok(re, 'local') } else { 'local'.clone() }
	wk := if we != '' {
		v2_tok(we, 'w0')
	} else if re != '' {
		'w-${os.getpid()}'
	} else {
		'w0'.clone()
	}
	out := '${base}${s}v2${s}${wt}${s}${run}${s}${wk}'
	fs(base)
	fs(wt)
	fs(re)
	fs(we)
	fs(run)
	fs(wk)
	return out
}

fn is_frame_metadata_envelope(val Any) bool {
	frame := j_map(val) or { return false }
	for _, entry in frame {
		if _ := is_non_neg_json_int(entry) {
			continue
		}
		fields := j_map(entry) or { return false }
		for k, _ in fields {
			ok := k in write_metrics || k in ['before', 'after', 'observed']
			fs(k)
			if !ok {
				return false
			}
		}
	}
	return true
}

pub fn has_key_recursive(val Any, fk string, is_root bool) bool {
	return scan_key(val, fk, is_root, 0) or {
		free_err(err)
		return true
	}
}

const trunc_keys = ['_truncated', '__truncated__']!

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
	for k in trunc_keys {
		if j_bool(m[k] or { continue }) or { false } {
			return error('observation.incomplete: truncated_capture')
		}
	}
	if fk in m {
		return true
	}
	for k, v in m {
		skip := is_root && k == '_frame' && is_frame_metadata_envelope(v)
		fs(k)
		if !skip && scan_key(v, fk, false, depth + 1)! {
			return true
		}
	}
	return false
}

fn (mut ctx DriftContext) unverified(cid string, strict bool, reason string, detail string) !bool {
	if prev := ctx.read_keys[cid] {
		fbmap(prev)
	}
	ctx.read_keys[cid] = map[string]bool{}
	return if strict { probe_error(ctx, cid, '${reason}: ${detail}') } else { false }
}

fn (mut ctx DriftContext) unobserved(cid string, strict bool, probe string) !bool {
	r := '${probe}.unobserved'
	res := ctx.unverified(cid, strict, r, 'unobserved') or {
		fs(r)
		return err
	}
	fs(r)
	return res
}

fn probe_error(ctx &DriftContext, cid string, message string) IError {
	return error('${ctx.contract_id}.${cid}: ${message}')
}

fn is_non_neg_json_int(v Any) ?i64 {
	f := as_finite_f64(v) or { return none }
	return if f >= 0 && f < -f64(min_i64) && f == math.trunc(f) { i64(f) } else { none }
}

fn (mut ctx DriftContext) parse_probe(cid string, raw string, probe string, detail string) !(map[string]Any, bool) {
	_ := ctx.case_map(cid)!
	doc := decode_observation(raw) or {
		free_err(err)
		return error('obs_json is not valid JSON')
	}
	m := j_map(doc) or {
		free_any(doc)
		r := '${probe}.unobserved'
		ctx.unverified(cid, true, r, 'expected object') or {
			fs(r)
			return err
		}
		fs(r)
		return no_obj, false
	}
	strict := bool_field(m, 'strict', true)
	if !bool_field(m, 'observed', true) {
		free_map(m)
		r := '${probe}.unobserved'
		ctx.unverified(cid, strict, r, detail) or {
			fs(r)
			return err
		}
		fs(r)
		return no_obj, false
	}
	return m, strict
}

pub fn (mut ctx DriftContext) check_idempotency(cid string, obs_json string) !bool {
	m, strict := ctx.parse_probe(cid, obs_json, 'idempotency', 'unobserved')!
	defer { free_map(m) }
	s1, s2 := any_of(m, 'stateAfterFirst', 'state_after_first'), any_of(m, 'stateAfterSecond', 'state_after_second')
	hs := s1 !is json2.Null && s2 !is json2.Null
	swm := j_map(any_of(m, 'secondWrites', 'second_writes'))
	if !hs && swm == none { return ctx.unobserved(cid, strict, 'idempotency') }
	fa := at(m, 'first')
	if fa !is json2.Null { ctx.check_value(cid, fa)! }
	if hs && !values_equal(s1, s2) {
		return probe_error(ctx, cid, 'idempotency.domain_state_mutated')
	}
	if sw := swm {
		a2 := j_arr(at(m, 'allowedSecondWrites'))
		for r, wv in sw {
			b := base_resource(r)
			ok := if ar := a2 {
				Any(r) in ar || Any(b) in ar
			} else {
				r in default_allowed_second_writes || b in default_allowed_second_writes
			}
			if !ok && frame_count(wv) != 0 {
				e := probe_error(ctx, cid, 'idempotency.duplicate_write "${r}"')
				fs(r)
				return e
			}
			fs(r)
		}
	}
	f2 := map_field(m, 'second')
	for k, v1 in map_field(m, 'first') {
		v2 := f2[k] or {
			fs(k)
			continue
		}
		if k !in default_volatile_keys && k != '_frame' && !values_equal(v1, v2) {
			e := probe_error(ctx, cid, 'idempotency.response_diverged "${k}"')
			fs(k)
			return e
		}
		fs(k)
	}
	return true
}

pub fn (mut ctx DriftContext) check_seam_probe(cid string, obs_json string) !bool {
	m, strict := ctx.parse_probe(cid, obs_json, 'seam', 'unobserved')!
	defer { free_map(m) }
	hr, ht, hq := 'retryable' in m || 'maxAttempts' in m || 'max_attempts' in m, bool_field(m, 'timedOut', false), 'maxQueries' in m || 'max_queries' in m
	if !hr && !ht && !hq { return ctx.unobserved(cid, strict, 'seam') }
	if hr {
		a := is_non_neg_json_int(at(m, 'attempts')) or { -1 }
		if a <= 0 { return ctx.unobserved(cid, strict, 'seam') }
		if rt := j_bool(at(m, 'retryable')) {
			if rt != (a > 1) {
				return probe_error(ctx, cid, if rt {
					'seam.retry_missing'
				} else {
					'seam.non_retryable_retried'
				})
			}
		}
		if mv := m['maxAttempts'] {
			ma := is_non_neg_json_int(mv) or { -1 }
			if ma < 0 || a > ma { return probe_error(ctx, cid, 'seam.max_attempts_exceeded') }
		}
	}
	if ht {
		lw := is_non_neg_json_int(any_of(m, 'lateWrites', 'late_writes')) or { return ctx.unobserved(cid, strict, 'seam') }
		if lw > 0 { return probe_error(ctx, cid, 'seam.timeout_late_write') }
	}
	if hq {
		mq, q := is_non_neg_json_int(any_of(m, 'maxQueries', 'max_queries')) or { -1 }, is_non_neg_json_int(at(m, 'queries')) or { -1 }
		if q < 0 || mq < 0 { return ctx.unobserved(cid, strict, 'queries') }
		if q > mq { return probe_error(ctx, cid, 'seam.query_budget_exceeded') }
	}
	return true
}

pub fn (mut ctx DriftContext) check_rollback(cid string, obs_json string) !bool {
	m, strict := ctx.parse_probe(cid, obs_json, 'rollback', 'unobserved')!
	defer {
		free_map(m)
	}
	bef, aft := at(m, 'before'), at(m, 'after')
	if bef is json2.Null || aft is json2.Null {
		return ctx.unobserved(cid, strict, 'rollback')
	}
	res := j_str(at(m, 'resource')) or { 'primary' }
	if !values_equal(bef, aft) && !bool_field(m, 'compensated', false) {
		return probe_error(ctx, cid, 'rollback.dirty_partial_write "${res}"')
	}
	return true
}

pub fn check_bola_variant_pair(pfx string, v_doc Any) !bool {
	vm := j_map(v_doc) or { return false }
	b := j_map(at(vm, 'bola')) or { vm }
	if 'actor_owner' !in b && 'resource_owner' !in b {
		return false
	}
	a, o := (j_str(at(b, 'actor_owner')) or { '' }).trim_space(), (j_str(at(b, 'resource_owner')) or {
		''
	}).trim_space()
	bad := a == '' || o == '' || a == o
	fs(a)
	fs(o)
	if bad {
		return error('${pfx}: bola.invalid_fixture')
	}
	return true
}

fn contains_str_leaf(val Any, needle string) bool {
	match val {
		string { return val.contains(needle) }
		[]json2.Any {
			for it in val {
				if contains_str_leaf(it, needle) {
					return true
				}
			}
		}
		map[string]json2.Any {
			for _, it in val {
				if contains_str_leaf(it, needle) {
					return true
				}
			}
		}
		else {}
	}
	return false
}

pub fn (mut ctx DriftContext) check_log_sink(cid string, obs_json string) !bool {
	m, strict := ctx.parse_probe(cid, obs_json, 'log_sink', 'log sink collector is unobserved')!
	defer {
		free_map(m)
	}
	raw_secrets := j_arr(any_of(m, 'secretValues', 'secret_values')) or { []Any{} }
	logs, payload := any_of(m, 'logLines', 'log_lines'), at(m, 'payload')
	sink := if logs is string || logs is []json2.Any { logs } else { at(no_obj, '') }
	mut has_s := false
	for item in raw_secrets {
		if s := j_str(item) {
			if s.trim_space() != '' {
				has_s = true
				if contains_str_leaf(sink, s) || contains_str_leaf(payload, s) {
					return probe_error(ctx, cid, 'log_sink.secret_leaked')
				}
			}
		}
	}
	if !has_s || (sink is json2.Null && payload is json2.Null) {
		return ctx.unverified(cid, strict, 'log_sink.unobserved', 'missing secretValues')
	}
	return true
}

fn apply_mutant_to_view(base_view map[string]Any, cid string, path string, after Any, mut shells []Any) map[string]Any {
	parts := pointer_segments(path)
	defer {
		fstrs(parts)
	}
	if parts.len < 4 || parts[0] != 'cases' || parts[1] != cid || parts[2] !in ['when', 'then']
		|| parts[3] == '' {
		return base_view
	}
	doc := Any(base_view)
	if parts.len == 5 {
		a, b := parts[3], parts[4]
		side := map_field(map_field(map_field(base_view, 'cases'), cid), parts[2])
		pair := j_map(after) or { no_obj }
		if a in side && b in side && a in pair && b in pair {
			mut updated := side.clone()
			updated[a], updated[b] = at(pair, a), at(pair, b)
			push_a(mut shells, Any(updated))
			res := write_seam_value(doc, parts[..3], Any(updated), mut shells) or {
				free_err(err)
				doc
			}
			return res.as_map()
		}
	}
	res := write_seam_value(doc, parts, after, mut shells) or {
		free_err(err)
		doc
	}
	return res.as_map()
}

fn frame_entry_wrote(obs Any) bool {
	m := j_map(obs) or { return (as_finite_f64(obs) or { 0 }) > 0 }
	for wk in write_metrics {
		if frame_count(at(m, wk)) > 0 {
			return true
		}
	}
	return 'before' in m && 'after' in m && !values_equal(at(m, 'before'), at(m, 'after'))
}

const obs_max_safe_int = i64(1) << 53

// True keeps target; false marks ancestors.
fn add_obs_path(mut need map[string]bool, doc Any, ptr string) {
	path := normalize_pointer(ptr)
	if resolve_pointer(doc, path) != none {
		need[path] = true
		mut end := path.len
		for end > 0 {
			mut slash := end - 1
			for slash >= 0 && path[slash] != `/` {
				slash--
			}
			end = if slash > 0 { slash } else { 0 }
			anc := unsafe { path.substr_unsafe(0, end) }
			if anc in need {
				break
			}
			need[anc] = false
		}
	}
	fs(path)
}

fn add_obs_peer_ref(mut need map[string]bool, doc Any, proj map[string]string, s string) {
	if s.starts_with('when.') {
		return
	}
	pp := peer_pointer(proj, s) or { return }
	add_obs_path(mut need, doc, pp)
	fs(pp)
}

fn add_obs_peers(mut need map[string]bool, doc Any, proj map[string]string, refs Any) {
	if s := j_str(refs) {
		add_obs_peer_ref(mut need, doc, proj, s)
	} else if items := j_arr(refs) {
		for r in items {
			if s := j_str(r) {
				add_obs_peer_ref(mut need, doc, proj, s)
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
		add_obs_peers(mut need, doc, proj, at(rel, k))
	}
	bal := map_field(rel, 'balance_fields')
	for k in ['add', 'sub'] {
		add_obs_peers(mut need, doc, proj, at(bal, k))
	}
}

fn is_ui_observation(doc Any) bool {
	m := j_map(doc) or { return false }
	return str_field(m, 'schema') == 'drift.ui-observation/1' || j_map(at(m, 'evidence')) != none
}

fn (mut ctx DriftContext) record_projected_obs(cid string, doc Any, need map[string]bool) ! {
	if clean := sanitize_obs_value(doc, 0, need, '', false) {
		if observation_fits(clean) {
			ctx.set_obs(cid, clean)
			return
		}
		free_any(clean)
	}
	id := '${ctx.contract_id}.${cid}'
	eprintln('drift_v: warning: observation omitted for ${id} (payload limit)')
	strict := env_s('DRIFT_STRICT_OBS')
	is_s := strict in ['1', 'true']
	fs(strict)
	if is_s {
		msg := 'bridge.observation_too_large:${id}'
		fs(id)
		return error(msg)
	}
	fs(id)
}

fn sanitize_obs_value(v Any, d int, need map[string]bool, p string, full bool) ?Any {
	if d > 16 { return none }
	all := full || need[p]
	match v {
		json2.Null, bool, i32, i16, i8, u32, u16, u8 { return v }
		string {
			return if utf8.validate_str(v) && v.len_utf8() <= 1024 { Any(v.clone()) } else { none }
		}
		int, i64 {
			n := v.i64()
			return if n > -obs_max_safe_int && n < obs_max_safe_int {
				v
			} else {
				obs_tag('i64', n.str())
			}
		}
		u64 { return if v < u64(obs_max_safe_int) { v } else { obs_tag('u64', v.str()) } }
		f64, f32 {
			n := as_finite_f64(v) or { return none }
			return if math.f64_bits(n) == u64(0x8000000000000000) {
				obs_tag('f64', '-0.0')
			} else {
				v
			}
		}
		[]json2.Any {
			mut out := []Any{cap: int_min(64, v.len)}
			for i, it in v {
				ch := if all { '' } else { '${p}/${i}' }
				if !all && ch !in need {
					fs(ch)
					continue
				}
				if i >= 64 {
					fs(ch)
					free_any(Any(out))
					return none
				}
				for out.len < i { out << json2.Null{} }
				sv := sanitize_obs_value(it, d + 1, need, ch, all) or {
					fs(ch)
					free_any(Any(out))
					return none
				}
				fs(ch)
				out << sv
			}
			return Any(out)
		}
		map[string]json2.Any {
			mut out := map[string]Any{}
			for k, val in v {
				if d == 0 && k in ['_frame', '_when_env'] {
					fs(k)
					continue
				}
				mut ch := ''
				if !all {
					e := escape_pointer(k)
					ch = '${p}/${e}'
					fs(e)
				}
				if !all && ch !in need {
					fs(ch)
					fs(k)
					continue
				}
				if out.len == 64 {
					fs(ch)
					fs(k)
					free_map(out)
					return none
				}
				sv := sanitize_obs_value(val, d + 1, need, ch, all) or {
					fs(ch)
					fs(k)
					free_map(out)
					return none
				}
				fs(ch)
				if k.starts_with('$') {
					ek := '$' + k
					out[ek] = sv
					fs(ek)
				} else {
					out[k] = sv
				}
				fs(k)
			}
			return Any(out)
		}
		else { return none }
	}
}

module drift_v

import os
import x.json2 { Any }

pub const adapter_id = 'drift_v.v@0.17.0'
pub const bridge_version = '0.17.0'
pub const bridge_runtime_baseline = 'v-0.5.3'
pub const bridge_capabilities_list = ['allowed_keys', 'case_frames', 'counterexample_replay',
	'forbid_keys', 'inventory_sidecar', 'mutants', 'not_in', 'predicates', 'projections',
	'relational_bounds', 'stubs']!

const env_keys = ['adapter', 'config', 'deps', 'drift', 'policy', 'runner', 'toolchain']!

pub struct RunOptions {
pub:
	contract            string
	test                string
	cases               []string
	level               string = 'unit'
	resolved_dir        string
	events_dir          string
	mutation_events_dir string
}

pub struct DriftContext {
pub:
	contract_id    string
	test_id        string
	canonical_test string
	cases          []string
	level          string
	// Shared with read-only when accessors.
	mut_target_checked &bool = unsafe { nil }
pub mut:
	view            map[string]Any
	plan            map[string]Any
	read_keys       map[string]map[string]bool
	inputs          map[string]string
	touched_symbols []string
	observations    map[string]Any
	obs_frames      map[string][]string
	self_stubbed    bool
	in_mutation     bool
	mutant_case     string
	mutant_rel      map[string]Any
	seam_mutant     map[string]Any
}

fn (mut ctx DriftContext) set_obs(cid string, val Any) {
	if old := ctx.observations[cid] {
		free_any(old)
	}
	ctx.observations[cid] = val
}

fn (mut ctx DriftContext) del_obs(cid string) {
	if old := ctx.observations[cid] {
		free_any(old)
		ctx.observations.delete(cid)
	}
}

fn (mut ctx DriftContext) del_frame(cid string) {
	if mut old := ctx.obs_frames[cid] {
		unsafe { old.free() }
		ctx.obs_frames.delete(cid)
	}
}

fn free_ctx_owned(mut ctx DriftContext) {
	for _, rk in ctx.read_keys {
		fbmap(rk)
	}
	unsafe { ctx.read_keys.free() }
	for _, v in ctx.inputs {
		fs(v)
	}
	fsmap(ctx.inputs)
	fstrs(ctx.touched_symbols)
	free_map(ctx.observations)
	for _, fr in ctx.obs_frames {
		fstrs(fr)
	}
	unsafe { ctx.obs_frames.free() }
}

pub fn normalize_crlf_bytes(raw []u8) []u8 {
	if 0 in raw {
		return raw
	}
	mut out := []u8{cap: raw.len}
	for i := 0; i < raw.len; i++ {
		if i + 1 < raw.len && raw[i] == 13 && raw[i + 1] == 10 {
			out << 10
			i++
		} else {
			out << raw[i]
		}
	}
	return out
}

pub fn hash_fixture_bytes(raw []u8) string {
	if 0 in raw {
		h := sha256_hex(raw)
		res := 'sha256:${h}'
		fs(h)
		return res
	}
	mut norm := normalize_crlf_bytes(raw)
	h := sha256_hex(norm)
	unsafe { norm.free() }
	res := 'sha256:${h}'
	fs(h)
	return res
}

pub fn canonical_test_id(test string) !(string, string, string) {
	trimmed := test.trim_space()
	defer {
		fs(trimmed)
	}
	hash := trimmed.index_u8(`#`)
	if hash <= 0 || hash + 1 >= trimmed.len {
		return error('test id "${test}" must have form <class>#<method>')
	}
	cls := trimmed[..hash]
	mut rm := unsafe { trimmed.substr_unsafe(hash + 1, trimmed.len) }
	idx := rm.index_any('([')
	if idx >= 0 {
		rm = unsafe { rm.substr_unsafe(0, idx) }
	}
	mth := rm.trim_space()
	if mth == '' || mth.contains('#') {
		fs(cls)
		fs(mth)
		return error('invalid test id "${test}"')
	}
	return cls, mth, '${cls}#${mth}'
}

fn find_up(start string, rel string, matches fn (string) bool) string {
	mut dir := start.clone()
	for {
		cand := pjoin(dir, rel)
		if matches(cand) {
			fs(dir)
			return cand
		}
		fs(cand)
		parent := os.dir(dir)
		if parent == dir {
			fs(dir)
			fs(parent)
			return ''
		}
		fs(dir)
		dir = parent
	}
	return ''
}

fn find_drift_cli() string {
	raw := env_s('DRIFT_CLI')
	if raw != '' {
		return raw
	}
	fs(raw)
	cwd, rel := os.getwd(), pjoin('.build', 'drift')
	bin := find_up(cwd, rel, os.is_executable)
	fs(cwd)
	fs(rel)
	return if bin == '' { 'drift' } else { bin }
}

fn from_env(option string, key string) string {
	return if option != '' { option.clone() } else { env_s(key) }
}

fn load_contract_plan(cid string, rdir_opt string, view map[string]Any) map[string]Any {
	rdir := from_env(rdir_opt, 'DRIFT_RESOLVED')
	// No fallback: plan must match this generation.
	if rdir == '' {
		fs(rdir)
		return no_obj
	}
	pdir, fnm := pjoin(rdir, '.plans'), '${cid}.plan.json'
	pf := pjoin(pdir, fnm)
	fs(rdir)
	fs(pdir)
	fs(fnm)
	txt := os.read_file(pf) or {
		fs(pf)
		free_err(err)
		return no_obj
	}
	fs(pf)
	pm := decode_object(txt) or {
		fs(txt)
		free_err(err)
		return no_obj
	}
	fs(txt)
	pdig := str_field(pm, 'digest')
	if str_field(pm, 'schema') == 'drift.bridge-plan/2' && pdig != ''
		&& (pdig == str_field(view, 'digest') || pdig == str_field(view, 'ref')) {
		return pm
	}
	free_map(pm)
	return no_obj
}

fn load_contract_view(cid string, ro string) !map[string]Any {
	cwd := os.getwd()
	defer { fs(cwd) }
	sd := resolve_state_dir(cwd)!
	rd := from_env(ro, 'DRIFT_RESOLVED')
	defer {
		fs(sd)
		fs(rd)
	}
	if rd != '' {
		fnm := '${cid}.json'
		p := pjoin(rd, fnm)
		fs(fnm)
		defer { fs(p) }
		txt := os.read_file(p) or {
			free_err(err)
			return error('cannot read ${p}')
		}
		defer { fs(txt) }
		return decode_object(txt) or {
			m := 'bad ${p}: ${err.msg()}'
			free_err(err)
			return error(m)
		}
	}
	s := os.path_separator
	rel := '.drift${s}contracts${s}${cid}.toml'
	tp := if sd != '' { pjoin(sd, rel) } else { find_up(cwd, rel, path_is_file) }
	fs(rel)
	defer { fs(tp) }
	if tp == '' || (sd != '' && !path_is_file(tp)) { return error('contract not found: ${cid}') }
	cli := find_drift_cli()
	defer { fs(cli) }
	mut args := []string{cap: 7}
	args << [cli, 'show', tp, '--as', 'json']
	if sd != '' { args << ['--state-dir', sd] }
	res := os.exec(args)
	fstr_buf(args)
	defer { fs(res.output) }
	if res.exit_code != 0 { return error('drift show ${tp}: ${res.output}') }
	return decode_object(res.output) or {
		m := 'bad JSON: ${err.msg()}'
		free_err(err)
		return error(m)
	}
}

fn (ctx &DriftContext) case_map(cid string) !map[string]Any {
	if ctx.in_mutation && ctx.seam_mutant.len == 0 && ctx.mutant_case == cid {
		ctx.mark_mutant_checked()
	}
	if cid !in ctx.cases {
		return error('case "${cid}" is not tagged on test "${ctx.test_id}"')
	}
	return find_case(ctx.view, cid)
}

pub fn (mut ctx DriftContext) each_case(cb fn (mut DriftContext, string) !) ! {
	if ctx.in_mutation {
		cb(mut ctx, ctx.mutant_case)!
		return
	}
	for cid in ctx.cases {
		cb(mut ctx, cid)!
	}
}

fn (mut ctx DriftContext) mark_read(case_id string, key string) {
	if case_id !in ctx.read_keys {
		ctx.read_keys[case_id] = map[string]bool{}
	}
	ctx.read_keys[case_id][key] = true
}

fn (ctx &DriftContext) unwrap_if_03(val Any) Any {
	m := j_map(val) or { return val }
	if m.len == 1 && str_field(ctx.view, 'drift') == '0.3' {
		return m['eq'] or { val }
	}
	return val
}

pub fn (ctx &DriftContext) when_any(case_id string, key string) !Any {
	return ctx.predicate(case_id, 'when', key)
}

fn (ctx &DriftContext) predicate(cid string, side string, key string) !Any {
	c := ctx.case_map(cid)!
	m := j_map(at(c, side)) or { return error('case "${cid}" has no ${side}') }
	return ctx.unwrap_if_03(m[key] or { return error('case "${cid}" has no ${side}."${key}"') })
}

pub fn (ctx &DriftContext) when_str(case_id string, key string) !string {
	return j_str(ctx.when_any(case_id, key)!) or { error('when."${key}" is not a string') }
}

pub fn (ctx &DriftContext) when_int(case_id string, key string) !i64 {
	return signed_number(ctx.when_any(case_id, key)!)
}

pub fn (ctx &DriftContext) find_when_str(case_id string, key string, fallback string) string {
	return ctx.when_str(case_id, key) or {
		free_err(err)
		return fallback
	}
}

pub fn (mut ctx DriftContext) then_any(case_id string, key string) !Any {
	val := ctx.predicate(case_id, 'then', key)!
	ctx.mark_read(case_id, key)
	return val
}

pub fn (mut ctx DriftContext) then_str(case_id string, key string) !string {
	return j_str(ctx.then_any(case_id, key)!) or { error('then."${key}" is not a string') }
}

pub fn (mut ctx DriftContext) then_int(case_id string, key string) !i64 {
	return signed_number(ctx.then_any(case_id, key)!)
}

pub fn (mut ctx DriftContext) then_bool(case_id string, key string) !bool {
	return j_bool(ctx.then_any(case_id, key)!) or { error('then."${key}" is not a bool') }
}

pub fn (mut ctx DriftContext) record_input(rel_path string, digest string) {
	if !ctx.in_mutation {
		norm := rel_path.replace('\\', '/')
		key := norm.trim_left('/')
		if old := ctx.inputs[key] {
			fs(old)
		}
		ctx.inputs[key] = digest.clone()
		fs(norm)
		fs(key)
	}
}

pub fn (mut ctx DriftContext) read_fixture(rel_path string) !string {
	mut raw := os.read_bytes(rel_path) or {
		free_err(err)
		return error('cannot read fixture "${rel_path}"')
	}
	dig := hash_fixture_bytes(raw)
	ctx.record_input(rel_path, dig)
	out := raw.bytestr()
	fs(dig)
	unsafe { raw.free() }
	return out
}

pub fn (mut ctx DriftContext) verify_golden(rel_path string, actual string) ! {
	mut exp_raw := os.read_bytes(rel_path) or {
		free_err(err)
		return error('cannot read golden "${rel_path}"')
	}
	ed := hash_fixture_bytes(exp_raw)
	ad := hash_fixture_bytes(unsafe { actual.str.vbytes(actual.len) })
	ctx.record_input(rel_path, ed)
	bad := ed != ad
	unsafe { exp_raw.free() }
	fs(ed)
	fs(ad)
	if bad {
		return error('golden mismatch for "${rel_path}"')
	}
}

pub type AdverseExecuteFn = fn (string) !string

pub fn (mut ctx DriftContext) check_adverse(cid string, vars []string, exec AdverseExecuteFn) ! {
	cm := ctx.case_map(cid)!
	pfx := '${ctx.contract_id}.${cid}'
	defer { fs(pfx) }
	if vars.len == 0 { return error('${pfx}: no adverse variants') }
	ptrs := plan_side_pointers(ctx.plan, ctx.view, cid, 'when')
	defer { fsmap(ptrs) }
	for vj in vars {
		vd := decode_observation(vj)!
		_ = check_bola_variant_pair(pfx, vd) or {
			free_any(vd)
			return err
		}
		if vd is map[string]json2.Any {
			for wk, we in map_field(cm, 'when') {
				wp := pred_pointer(ptrs, wk)
				act := resolve_pointer(vd, wp)
				fs(wp)
				if a := act {
					if !values_equal(a, we) {
						m := '${pfx}.when.${wk} fixture mismatch'
						fs(wk)
						free_any(vd)
						return error(m)
					}
				}
				fs(wk)
			}
		}
		free_any(vd)
		ctx.check_variant(cid, vj, exec)!
	}
}

fn is_unobserved_frame_entry(obs Any) bool {
	return if m := j_map(obs) { !bool_field(m, 'observed', true) } else { false }
}

fn verify_frame_entry(pfx string, res string, obs Any, amb bool, strict bool) !bool {
	un := is_unobserved_frame_entry(obs)
	m := j_map(obs) or { no_obj }
	mut hm := !un || ('before' in m && 'after' in m)
	for wk in write_metrics { if wk in m { hm = true } }
	if hm { verify_single_frame_obs(pfx, res, obs, amb)! }
	if un && strict {
		l := if amb { 'perimeter resource "${res}"' } else { '"${res}"' }
		msg := '${pfx}: frame.observer_missing for ${l}'
		fs(l)
		return error(msg)
	}
	return !un
}

pub fn (mut ctx DriftContext) check_frame(cid string, fj string) ! {
	_ := ctx.case_map(cid)!
	fm := decode_object(fj)!
	defer { free_map(fm) }
	ctx.check_frame_map(cid, fm, true)!
}

fn (mut ctx DriftContext) check_frame_map(cid string, fm map[string]Any, strict bool) ! {
	pfx := '${ctx.contract_id}.${cid}'
	ctx.check_frame_map_inner(cid, fm, strict, pfx) or {
		fs(pfx)
		return err
	}
	fs(pfx)
}

fn (mut ctx DriftContext) check_frame_map_inner(cid string, fm map[string]Any, strict bool, pfx string) ! {
	forb := forbidden_writes_of(ctx.view, cid)
	mut chk, mut ao, mut ow, mut kept := map[string]bool{}, true, []string{cap: fm.len}, false
	defer {
		fstrs(forb)
		fbmap(chk)
		if !kept { fstrs(ow) }
	}
	for r in forb {
		br := base_resource(r)
		chk[r], chk[br] = true, true
		obs := fm[if r in fm { r } else { br }] or {
			if strict { return error('${pfx}: missing frame for "${r}"') }
			ao = false
			continue
		}
		if verify_frame_entry(pfx, r, obs, false, strict)! {
			fk := '@frame:${r}'
			ctx.mark_read(cid, fk)
			fs(fk)
		} else {
			ao = false
		}
	}
	al := j_arr(at(plan_case(ctx.view, cid), 'writes')) or { arr_field(map_field(ctx.view, 'scope'), 'writes') }
	mut fks := fm.keys()
	fks.sort()
	defer { fstrs(fks) }
	for k in fks {
		ov := fm[k] or { continue }
		if is_unobserved_frame_entry(ov) { ao = false }
		if frame_entry_wrote(ov) { ow << k.clone() }
		if k !in chk && !is_write_resource_allowed(k, al) {
			_ = verify_frame_entry(pfx, k, ov, true, strict)!
		}
	}
	if !ctx.in_mutation {
		ctx.del_frame(cid)
		if ao && (forb.len > 0 || ow.len > 0) {
			ctx.obs_frames[cid] = ow
			kept = true
		}
	}
}

pub fn (mut ctx DriftContext) check_struct[T](cid string, obs T) ! {
	raw := jenc5(obs)
	defer {
		fs(raw)
	}
	ctx.check_projection(cid, raw)!
}

pub fn (mut ctx DriftContext) check_projection(cid string, payload_json string) ! {
	doc := decode_observation(payload_json) or {
		ctx.del_obs(cid)
		msg := 'invalid observation JSON: ${err.msg()}'
		free_err(err)
		return error(msg)
	}
	defer {
		free_any(doc)
	}
	ctx.check_value(cid, doc)!
}

fn attach_when_env(orig_doc Any, cm map[string]Any) (Any, map[string]Any, map[string]Any, bool) {
	dm_orig := j_map(orig_doc) or { return orig_doc, no_obj, no_obj, false }
	if 'when' in dm_orig || 'before' in dm_orig {
		return orig_doc, no_obj, no_obj, false
	}
	mut dm := dm_orig.clone()
	mut w_env := map[string]Any{}
	for wk, wv in map_field(cm, 'when') {
		if wm := j_map(wv) {
			if 'peer' !in wm && 'eq_field' !in wm {
				if eqv := wm['eq'] {
					w_env[wk] = eqv
				}
			}
		} else {
			w_env[wk] = wv
		}
		fs(wk)
	}
	unsafe { dm['_when_env'] = w_env }
	return Any(dm), dm, w_env, true
}

pub fn (mut ctx DriftContext) check_value(cid string, orig_doc Any) ! {
	if !ctx.in_mutation {
		ctx.del_obs(cid)
	}
	cm := ctx.case_map(cid)!
	t_map := j_map(at(cm, 'then')) or { return error('case "${cid}" has no then table') }
	doc, dm, w_env, cloned_dm := attach_when_env(orig_doc, cm)
	proj_then := extract_side_projections(ctx.view, 'then')
	mut need := map[string]bool{}
	defer {
		fbmap(need)
		fsmap(proj_then)
		if cloned_dm {
			unsafe {
				w_env.free()
				dm.free()
			}
		}
	}
	check_ui_projection_guards(ctx.contract_id, cid, doc, proj_then, t_map)!
	if !ctx.in_mutation && !ctx.self_stubbed && t_map.len > 0 && !is_ui_observation(orig_doc) {
		need[''] = false
	}
	mut used_plan := false
	mrel := if ctx.mutant_case == cid { ctx.mutant_rel } else { no_obj }
	if ctx.mutant_case != cid || mrel.len > 0 || ctx.seam_mutant.len > 0 {
		ok, preds := eval_compiled_plan_case_mut(ctx.contract_id, cid, plan_case(ctx.plan, cid),
			doc, mrel, mut need)!
		used_plan = ok
		for p in preds {
			ctx.mark_read(cid, p)
		}
		fstrs(preds)
	}
	if !used_plan {
		ctx.check_unplanned(cid, doc, orig_doc, t_map, proj_then, mut need)!
	}
	if fr := j_map(at(j_map(doc) or { no_obj }, '_frame')) {
		mut all_obs := true
		for _, fv in fr {
			if is_unobserved_frame_entry(fv) {
				all_obs = false
				break
			}
		}
		ctx.check_frame_map(cid, fr, all_obs)!
	}
	if need.len > 0 {
		ctx.record_projected_obs(cid, orig_doc, need)!
	}
}

fn (mut ctx DriftContext) check_unplanned(cid string, doc Any, orig_doc Any, t_map map[string]Any, proj map[string]string, mut need map[string]bool) ! {
	mut shells := []Any{cap: t_map.len * 4 + 8}
	defer {
		free_shells(mut shells)
	}
	for pred, raw in t_map {
		ctx.mark_read(cid, pred)
		rel := if is_relational_table(raw) {
			normalize_rel(raw.as_map(), ctx.view, pred, mut shells) or {
				fs(pred)
				return err
			}
		} else {
			rm := {
				'eq': raw
			}
			push_a(mut shells, Any(rm))
			rm
		}
		ptr := pred_pointer(proj, pred)
		rk := keys_guard(rel) && pred !in proj
		pv := projected_value(doc, pred, ptr, rk) or {
			fs(ptr)
			fs(pred)
			return err
		}
		check_rel(doc, pv, rel, proj, pred) or {
			fs(ptr)
			fs(pred)
			return err
		}
		obs_clause_paths(mut need, orig_doc, proj, ptr, rel, rk)
		fs(ptr)
		fs(pred)
	}
	for pred, raw in map_field(ctx.view, 'invariants') {
		rel := desugar_03_rel(j_map(raw) or { no_obj }, mut shells)
		ptr := pred_pointer(proj, pred)
		obs_clause_paths(mut need, orig_doc, proj, ptr, rel, keys_guard(rel) && pred !in proj)
		fs(ptr)
		fs(pred)
	}
}

fn check_stubbable_case(view map[string]Any, cid string) ! {
	st := j_str(at(find_case(view, cid)!, 'status')) or { return }
	if st != '' {
		return error('cannot synthesize stub for ${st} case "${cid}"')
	}
}

fn find_case(view map[string]Any, cid string) !map[string]Any {
	return j_map(at(map_field(view, 'cases'), cid)) or { error('unknown case "${cid}"') }
}

fn plan_stub(plan map[string]Any, cid string) !Any {
	return plan_case(plan, cid)['stub_output'] or {
		error('missing drift.bridge-plan/2 stub_output for "${cid}"')
	}
}

fn (mut ctx DriftContext) build_self_stub(case_id string) !string {
	check_stubbable_case(ctx.view, case_id)!
	if !ctx.in_mutation {
		ctx.self_stubbed = true
	}
	inp := '.drift/self-stub/${ctx.contract_id}'
	ctx.record_input(inp, 'sha256:self-stub')
	fs(inp)
	return jenc_any(plan_stub(ctx.plan, case_id)!)
}

pub fn (mut ctx DriftContext) build_output(case_id string) !string {
	if case_id !in ctx.cases {
		return error('case "${case_id}" is not tagged on test "${ctx.test_id}"')
	}
	return ctx.build_self_stub(case_id)
}

pub fn (mut ctx DriftContext) build_stub(target string, case_id string, resolved_dir string) !string {
	if target == ctx.contract_id {
		return ctx.build_self_stub(case_id)
	}
	view, plan := ctx.seam_producer(target, case_id, resolved_dir)!
	defer {
		free_map(view)
		free_map(plan)
	}
	return ctx.seam_payload_json(view, plan, case_id, plan_stub(plan, case_id)!)
}

fn (ctx &DriftContext) fully_read_cases() []string {
	mut out := []string{cap: ctx.cases.len}
	for cid in ctx.cases {
		then := map_field(plan_case(ctx.view, cid), 'then')
		if then.len == 0 || cid !in ctx.read_keys {
			continue
		}
		rk := ctx.read_keys[cid]
		mut ok := true
		for k, _ in then {
			r := rk[k]
			fs(k)
			if !r {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		forb := forbidden_writes_of(ctx.view, cid)
		for f in forb {
			fk := '@frame:${f}'
			if !rk[fk] {
				ok = false
			}
			fs(fk)
		}
		fstrs(forb)
		if ok {
			out << cid.clone()
		}
	}
	out.sort()
	return out
}

fn new_ctx(opts RunOptions, canon_test string, view map[string]Any, plan map[string]Any) &DriftContext {
	return &DriftContext{
		contract_id:    opts.contract
		test_id:        opts.test
		canonical_test: canon_test
		cases:          opts.cases
		level:          if opts.level != '' { opts.level } else { 'unit' }
		view:           view
		plan:           plan
		mutant_rel:     unsafe { no_obj }
		seam_mutant:    unsafe { no_obj }
	}
}

fn run_in_process_mutants(o RunOptions, ct string, view map[string]Any, plan map[string]Any, cb fn (mut DriftContext) !) ! {
	if o.events_dir != '' && o.mutation_events_dir == '' { return }
	md, mf := from_env(o.mutation_events_dir, 'DRIFT_MUTATION_EVENTS'), env_s('DRIFT_MUTANTS')
	defer {
		fs(md)
		fs(mf)
	}
	if md == '' || !path_is_file(mf) { return }
	raw := os.read_file(mf)!
	defer { fs(raw) }
	h := sha256_hex(unsafe { raw.str.vbytes(raw.len) })
	mid_id := 'sha256:${h}'
	fs(h)
	defer { fs(mid_id) }
	doc := decode_object(raw) or {
		free_err(err)
		return error('invalid DRIFT_MUTANTS JSON')
	}
	defer { free_map(doc) }
	ensure_dir(md)!
	fnm := 'v-${os.getpid()}-mutants.jsonl'
	of := pjoin(md, fnm)
	fs(fnm)
	defer { fs(of) }
	mut sb := new_sb(256)
	defer { drop_sb(mut sb) }
	for ci in arr_field(doc, 'contracts') {
		cm := j_map(ci) or { continue }
		if str_field(cm, 'id') != o.contract { continue }
		cdig := str_field(cm, 'digest')
		for it in arr_field(cm, 'mutants') {
			mm := j_map(it) or { continue }
			mc_id, mid, mp := str_field(mm, 'case'), str_field(mm, 'id'), str_field(mm, 'path')
			ma := mm['after'] or { continue }
			if mc_id !in o.cases || mid == '' { continue }
			mut chk := false
			segs := pointer_segments(mp)
			side := segs[2] or { '' }
			mut sh := []Any{cap: segs.len + 4}
			mv := if side == 'seam' {
				view
			} else {
				apply_mutant_to_view(view, mc_id, mp, ma, mut sh)
			}
			mut mc := DriftContext{
				contract_id:        o.contract
				test_id:            o.test
				canonical_test:     ct
				cases:              o.cases
				level:              if o.level != '' { o.level } else { 'unit' }
				view:               mv
				plan:               plan
				in_mutation:        true
				mutant_case:        mc_id
				mutant_rel:         if side == 'when' { no_obj } else { map_field(mm, 'rel') }
				seam_mutant:        if side == 'seam' { mm } else { no_obj }
				mut_target_checked: &chk
			}
			fstrs(segs)
			mut out := 'survived'
			cb(mut mc) or {
				free_err(err)
				out = if chk { 'killed' } else { 'inconclusive' }
			}
			free_ctx_owned(mut mc)
			free_shells(mut sh)
			ev := {
				'manifest': mid_id
				'contract': o.contract
				'digest':   cdig
				'mutant':   mid
				'case':     mc_id
				'outcome':  out
				'control':  'passed'
			}
			json2.encode_append(ev, mut sb)
			sb.write_u8(`\n`)
			fsmap(ev)
		}
	}
	out_s := sb.str()
	defer {
		fs(out_s)
	}
	write_and_close(os.vfopen(of, 'ab')!, out_s)!
}

fn str_any_arr(xs []string) []Any {
	mut out := []Any{cap: xs.len}
	for x in xs {
		out << Any(x)
	}
	return out
}

pub fn run_drift_case(opts RunOptions, cb fn (mut DriftContext) !) !string {
	if opts.contract.trim_space() == '' || opts.cases.len == 0 {
		return error('contract and cases are required')
	}
	cls, mth, canon_test := canonical_test_id(opts.test)!
	defer {
		fs(cls)
		fs(mth)
		fs(canon_test)
	}
	view := load_contract_view(opts.contract, opts.resolved_dir)!
	plan := load_contract_plan(opts.contract, opts.resolved_dir, view)
	defer {
		free_map(view)
		free_map(plan)
	}
	dref := str_field(view, 'ref')
	dig := if dref != '' { dref } else { str_field(view, 'digest') }
	ev_raw, cwd := from_env(opts.events_dir, 'DRIFT_EVENTS'), os.getwd()
	defer {
		fs(ev_raw)
		fs(cwd)
	}
	sd := resolve_state_dir(cwd)!
	ev_dir := if ev_raw == '' { default_state_events_dir(sd) } else { ev_raw.clone() }
	defer {
		fs(sd)
		fs(ev_dir)
	}
	mut ctx := new_ctx(opts, canon_test, view, plan)
	defer {
		free_ctx_owned(mut ctx)
		unsafe { free(ctx) }
	}
	mut outcome := 'passed'
	mut run_err := ''
	mut ret_err := false
	defer {
		if !ret_err {
			fs(run_err)
		}
	}
	cb(mut ctx) or {
		outcome = 'failed'
		run_err = err.msg().clone()
		free_err(err)
	}
	if ev_dir != '' {
		read_list := if outcome == 'passed' { ctx.fully_read_cases() } else { []string{} }
		mut evs := []Any{cap: 16 + read_list.len * 3}
		defer {
			fstrs(read_list)
			free_shells(mut evs)
		}
		ca := str_any_arr(opts.cases)
		evs << Any(ca)
		mut ev := {
			'cases':    Any(ca)
			'contract': opts.contract
			'level':    ctx.level
			'outcome':  outcome
			'test':     opts.test
		}
		evs << Any(ev)
		if dig != '' {
			ev['digest'] = dig
		}
		if read_list.len > 0 {
			ra := str_any_arr(read_list)
			evs << Any(ra)
			ev['read'] = Any(ra)
		}
		if str_field(view, 'drift') == '0.3' {
			sup := ['rel-keys-guard/1', 'rel-linear-balance/1', 'rel-peer-sum/1', 'rel-series/1',
				'rel-tol/1', 'unit-conversion/1']!
			for item in arr_field(view, 'required_capabilities') {
				s := j_str(item) or { '' }
				if s !in sup {
					return error('bridge.capability_unsupported:${s}')
				}
			}
			ev['schema'] = '0.3'
			mut caps_a := []Any{cap: sup.len}
			for sc in sup {
				caps_a << Any(sc)
			}
			evs << Any(caps_a)
			ev['capabilities'] = Any(caps_a)
			if outcome == 'passed' && !ctx.self_stubbed && ctx.observations.len > 0 {
				ss := ctx.touched_symbols.sorted()
				syms := str_any_arr(ss)
				fstr_buf(ss)
				evs << Any(syms)
				mut obs_out := map[string]Any{}
				evs << Any(obs_out)
				for ck in read_list {
					payload := ctx.observations[ck] or { continue }
					has_fr := ck in ctx.obs_frames
					forb := if has_fr { []string{} } else { forbidden_writes_of(view, ck) }
					fl := forb.len
					fstrs(forb)
					if !observation_fits(payload) || (!has_fr && fl > 0) {
						continue
					}
					mut env_m := {
						'outcome': Any('returned')
						'payload': payload
						'schema':  Any('drift.observation/1')
					}
					evs << Any(env_m)
					if syms.len > 0 {
						env_m['touched_symbols'] = Any(syms)
					}
					if has_fr {
						wa := str_any_arr(ctx.obs_frames[ck])
						fm := {
							'writes': Any(wa)
						}
						evs << Any(wa)
						evs << Any(fm)
						env_m['frame'] = Any(fm)
					}
					obs_out[ck] = Any(env_m)
				}
				if obs_out.len > 0 {
					ev['observations'] = Any(obs_out)
				}
			}
		}
		ev_json := jenc_any(Any(ev))
		defer {
			fs(ev_json)
		}
		update_shard_and_meta(ev_dir, ev_json, cls, canon_test, ctx.inputs, ctx.self_stubbed)!
	}
	if outcome != 'passed' {
		ret_err = true
		return error(run_err)
	}
	run_in_process_mutants(opts, canon_test, view, plan, cb)!
	return outcome
}

pub fn (mut ctx DriftContext) record_touched_symbol(sym string) {
	s := sym.trim_space()
	if s != '' && s !in ctx.touched_symbols {
		push_s(mut ctx.touched_symbols, s)
	} else {
		fs(s)
	}
}

fn observation_fits(payload Any) bool {
	encoded := jenc_any(payload)
	fits := encoded.len <= 4096
	fs(encoded)
	return fits
}

pub fn (mut ctx DriftContext) record_observation(case_id string, payload Any) {
	if case_id == '' {
		return
	}
	if observation_fits(payload) {
		ctx.set_obs(case_id, clone_any(payload))
	} else {
		ctx.del_obs(case_id)
	}
}

pub fn require_capabilities(required []string) ! {
	for cap in required {
		k := cap.trim_space()
		ok := k in bridge_capabilities_list
		if !ok {
			msg := 'bridge.capability_unsupported:${k}'
			fs(k)
			return error(msg)
		}
		fs(k)
	}
}

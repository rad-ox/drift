module drift_v

import crypto.sha256
import os
import x.json2 { Any }

pub const adapter_id = 'drift_v.v@0.15.0'
pub const bridge_version = '0.15.0'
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
	return 'sha256:${sha256.hexhash(normalize_crlf_bytes(raw).bytestr())}'
}

pub fn canonical_test_id(test string) !(string, string, string) {
	trimmed := test.trim_space()
	hash := trimmed.index_u8(`#`)
	if hash <= 0 || hash + 1 >= trimmed.len {
		return error('test id "${test}" must have form <class>#<method>')
	}
	cls := trimmed[..hash]
	mut mth := trimmed[hash + 1..]
	for ch in [`(`, `[`] {
		idx := mth.index_u8(ch)
		if idx >= 0 {
			mth = mth[..idx]
		}
	}
	mth = mth.trim_space()
	if cls == '' || mth == '' || cls.contains('#') || mth.contains('#') {
		return error('invalid test id "${test}"')
	}
	return cls, mth, '${cls}#${mth}'
}

fn resolve_env_map() !map[string]Any {
	raw := os.getenv('DRIFT_ENV').trim_space()
	pk := os.getenv('DRIFT_PROOF_KEY').trim_space()
	if raw == '' && pk !in ['1', 'true'] {
		return {}
	}
	mut base := {
		'adapter':   Any(adapter_id)
		'config':    Any('default')
		'deps':      Any('none')
		'drift':     Any(bridge_version)
		'policy':    Any('core@1')
		'runner':    Any('v-test')
		'toolchain': Any('v@0.15.0')
	}
	if raw != '' {
		doc := json2.decode[Any](raw) or { return error('DRIFT_ENV must be valid JSON') }
		dm := j_map(doc) or { return error('DRIFT_ENV must be a JSON object') }
		for k, v in dm {
			if k !in env_keys || v !is string || v.str().trim_space() == '' {
				return error('invalid DRIFT_ENV key "${k}"')
			}
			base[k] = v.str().trim_space()
		}
	}
	return base
}

fn find_up(start string, rel string, matches fn (string) bool) string {
	mut dir := start
	for {
		cand := os.join_path(dir, rel)
		if matches(cand) {
			return cand
		}
		parent := os.dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ''
}

fn find_drift_cli() string {
	raw := os.getenv('DRIFT_CLI').trim_space()
	if raw != '' {
		return raw
	}
	bin := find_up(os.getwd(), os.join_path('.build', 'drift'), os.is_executable)
	return if bin == '' { 'drift' } else { bin }
}

fn from_env(option string, key string) string {
	return if option != '' { option } else { os.getenv(key).trim_space() }
}

fn load_contract_plan(contract_id string, resolved_dir string, view map[string]Any) map[string]Any {
	rdir := from_env(resolved_dir, 'DRIFT_RESOLVED')
	if rdir == '' {
		return {}
	}
	txt := os.read_file(os.join_path(rdir, '.plans', '${contract_id}.plan.json')) or { return {} }
	doc := json2.decode[Any](txt) or { return {} }
	pm := j_map(doc) or { return {} }
	pdig := str_field(pm, 'digest')
	if str_field(pm, 'schema') != 'drift.bridge-plan/2' || pdig == ''
		|| pdig !in [str_field(view, 'digest'), str_field(view, 'ref')] {
		return {}
	}
	return pm
}

fn load_contract_view(contract_id string, resolved_dir string) !map[string]Any {
	sd := resolve_state_dir(os.getwd())!
	rdir := from_env(resolved_dir, 'DRIFT_RESOLVED')
	if rdir != '' {
		p := os.join_path(rdir, '${contract_id}.json')
		txt := os.read_file(p) or { return error('cannot read resolved view ${p}') }
		doc := json2.decode[Any](txt) or { return error('invalid JSON in ${p}') }
		return j_map(doc) or { error('resolved view ${p} is not a JSON object') }
	}
	rel := os.join_path('.drift', 'contracts', '${contract_id}.toml')
	toml_path := if sd != '' { os.join_path(sd, rel) } else { find_up(os.getwd(), rel, os.is_file) }
	if toml_path == '' || (sd != '' && !os.is_file(toml_path)) {
		return error('cannot locate contract ${contract_id}.toml')
	}
	mut args := []string{cap: 7}
	args << [find_drift_cli(), 'show', toml_path]
	if sd != '' {
		args << ['--state-dir', sd]
	}
	args << ['--as', 'json']
	res := os.exec(args)
	if res.exit_code != 0 {
		return error('drift show failed for ${toml_path}: ${res.output}')
	}
	doc := json2.decode[Any](res.output) or { return error('invalid JSON from drift show') }
	return j_map(doc) or { error('drift show output is not a JSON object') }
}

fn (ctx &DriftContext) case_map(cid string) !map[string]Any {
	if ctx.in_mutation && ctx.mutant_case == cid && !isnil(ctx.mut_target_checked) {
		unsafe { *ctx.mut_target_checked = true }
	}
	if cid !in ctx.cases {
		return error('case "${cid}" is not tagged on test "${ctx.test_id}"')
	}
	cases := j_map(at(ctx.view, 'cases')) or {
		return error('contract "${ctx.contract_id}" has no cases')
	}
	return j_map(at(cases, cid)) or {
		error('contract "${ctx.contract_id}" has no case "${cid}"')
	}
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
	if str_field(ctx.view, 'drift') == '0.3' {
		if m := j_map(val) {
			if m.len == 1 {
				if eq_v := m['eq'] {
					return eq_v
				}
			}
		}
	}
	return val
}

pub fn (ctx &DriftContext) when_any(case_id string, key string) !Any {
	cm := ctx.case_map(case_id)!
	wm := j_map(at(cm, 'when')) or { return error('case "${case_id}" has no when') }
	if val := wm[key] {
		return ctx.unwrap_if_03(val)
	}
	return error('case "${case_id}" has no when."${key}"')
}

pub fn (ctx &DriftContext) when_str(case_id string, key string) !string {
	return j_str(ctx.when_any(case_id, key)!) or { error('when."${key}" is not a string') }
}

pub fn (ctx &DriftContext) when_int(case_id string, key string) !i64 {
	return i64(as_finite_f64(ctx.when_any(case_id, key)!) or {
		return error('when."${key}" is not a number')
	})
}

pub fn (ctx &DriftContext) find_when_str(case_id string, key string, fallback string) string {
	return ctx.when_str(case_id, key) or { fallback }
}

pub fn (mut ctx DriftContext) then_any(case_id string, key string) !Any {
	cm := ctx.case_map(case_id)!
	tm := j_map(at(cm, 'then')) or { return error('case "${case_id}" has no then') }
	if val := tm[key] {
		ctx.mark_read(case_id, key)
		return ctx.unwrap_if_03(val)
	}
	return error('case "${case_id}" has no then."${key}"')
}

pub fn (mut ctx DriftContext) then_str(case_id string, key string) !string {
	return j_str(ctx.then_any(case_id, key)!) or { error('then."${key}" is not a string') }
}

pub fn (mut ctx DriftContext) then_int(case_id string, key string) !i64 {
	return i64(as_finite_f64(ctx.then_any(case_id, key)!) or {
		return error('then."${key}" is not a number')
	})
}

pub fn (mut ctx DriftContext) then_bool(case_id string, key string) !bool {
	return j_bool(ctx.then_any(case_id, key)!) or { error('then."${key}" is not a bool') }
}

pub fn (mut ctx DriftContext) record_input(rel_path string, digest string) {
	if !ctx.in_mutation {
		ctx.inputs[rel_path.replace('\\', '/').trim_left('/')] = digest
	}
}

pub fn (mut ctx DriftContext) read_fixture(rel_path string) !string {
	raw := os.read_bytes(rel_path) or { return error('cannot read fixture "${rel_path}"') }
	ctx.record_input(rel_path, hash_fixture_bytes(raw))
	return raw.bytestr()
}

pub fn (mut ctx DriftContext) verify_golden(rel_path string, actual string) ! {
	expected_raw := os.read_bytes(rel_path) or { return error('cannot read golden "${rel_path}"') }
	exp_dig := hash_fixture_bytes(expected_raw)
	ctx.record_input(rel_path, exp_dig)
	if exp_dig != hash_fixture_bytes(actual.bytes()) {
		return error('golden mismatch for "${rel_path}"')
	}
}

pub type AdverseExecuteFn = fn (string) !string

pub fn (mut ctx DriftContext) check_adverse(cid string, variants []string, exec AdverseExecuteFn) ! {
	cm := ctx.case_map(cid)!
	pfx := '${ctx.contract_id}.${cid}'
	if variants.len == 0 {
		return error('check_adverse for ${pfx} requires at least one variant')
	}
	ptrs := plan_side_pointers(ctx.plan, ctx.view, cid, 'when')
	for v_json in variants {
		v_doc := json2.decode[Any](v_json) or { return error('variant is not valid JSON') }
		_ = check_bola_variant_pair(pfx, v_doc)!
		if j_map(v_doc) != none {
			for wk, wexp in map_field(cm, 'when') {
				act := resolve_pointer(v_doc, pred_pointer(ptrs, wk)) or { continue }
				if !values_equal(act, wexp) {
					return error('${pfx}.when.${wk} fixture mismatch')
				}
			}
		}
		ctx.check_projection(cid, exec(v_json)!)!
	}
}

fn is_unobserved_frame_entry(obs Any) bool {
	return if m := j_map(obs) { !bool_field(m, 'observed', true) } else { false }
}

fn verify_frame_entry(pfx string, res string, obs Any, is_ambient bool, strict bool) !bool {
	if !is_unobserved_frame_entry(obs) {
		verify_single_frame_obs(pfx, res, obs, is_ambient)!
		return true
	}
	m := obs.as_map()
	if write_metrics.any(it in m) || ('before' in m && 'after' in m) {
		verify_single_frame_obs(pfx, res, obs, is_ambient)!
	}
	if strict {
		lbl := if is_ambient { 'perimeter resource "${res}"' } else { '"${res}"' }
		return error('${pfx}: frame.observer_missing for ${lbl}')
	}
	return false
}

pub fn (mut ctx DriftContext) check_frame(case_id string, frame_json string) ! {
	_ := ctx.case_map(case_id)!
	doc := json2.decode[Any](frame_json) or { return error('frame_json is not valid JSON') }
	fmap := j_map(doc) or { return error('frame_json must be a JSON object') }
	ctx.check_frame_map(case_id, fmap, true)!
}

fn (mut ctx DriftContext) check_frame_map(cid string, fmap map[string]Any, strict bool) ! {
	forbidden := forbidden_writes_of(ctx.view, cid)
	pfx := '${ctx.contract_id}.${cid}'
	mut checked := map[string]bool{}
	mut all_obs := true
	mut obs_writes := []string{cap: fmap.len}
	for res in forbidden {
		base_res := res.all_before('#')
		checked[res], checked[base_res] = true, true
		obs := any_of(fmap, res, base_res)
		if res !in fmap && base_res !in fmap {
			all_obs = false
			if strict {
				return error('${pfx}: missing frame observation for "${res}"')
			}
			continue
		}
		if !verify_frame_entry(pfx, res, obs, false, strict)! {
			all_obs = false
			continue
		}
		ctx.mark_read(cid, '@frame:${res}')
	}
	allowed, bases, _ := allowed_write_sets_of(ctx.view, cid)
	mut fkeys := fmap.keys()
	fkeys.sort()
	for k in fkeys {
		obs_k := fmap[k] or { continue }
		if is_unobserved_frame_entry(obs_k) {
			all_obs = false
		}
		if frame_entry_wrote(obs_k) {
			obs_writes << k
		}
		if k !in checked && !is_write_resource_allowed(k, allowed, bases) {
			_ = verify_frame_entry(pfx, k, obs_k, true, strict)!
		}
	}
	if !ctx.in_mutation {
		if all_obs && (forbidden.len > 0 || obs_writes.len > 0) {
			ctx.obs_frames[cid] = obs_writes
		} else {
			ctx.obs_frames.delete(cid)
		}
	}
}

pub fn (mut ctx DriftContext) check_projection(cid string, payload_json string) ! {
	if !ctx.in_mutation {
		ctx.observations.delete(cid)
	}
	cm := ctx.case_map(cid)!
	t_map := j_map(at(cm, 'then')) or {
		return error('case "${cid}" has no then table')
	}
	orig_doc := json2.decode[Any](payload_json) or {
		return error('payload is not valid JSON')
	}
	mut doc := orig_doc
	if dm_orig := j_map(doc) {
		if 'when' !in dm_orig && 'before' !in dm_orig {
			mut dm := map[string]Any{}
			for k, v in dm_orig {
				dm[k] = v
			}
			mut w_env := map[string]Any{}
			for wk, wv in map_field(cm, 'when') {
				if wm := j_map(wv) {
					if eq_v := wm['eq'] {
						if 'peer' !in wm && 'eq_field' !in wm {
							w_env[wk] = eq_v
						}
					}
				} else {
					w_env[wk] = wv
				}
			}
			dm['_when_env'] = w_env
			doc = dm
		}
	}
	proj_then := extract_side_projections(ctx.view, 'then')
	check_ui_projection_guards(ctx.contract_id, cid, doc, proj_then, t_map)!
	mut need := map[string]bool{}
	if !ctx.in_mutation && !ctx.self_stubbed && t_map.len > 0 && !is_ui_observation(orig_doc) {
		need[''] = false
	}
	mut used_plan := false
	mrel := if ctx.mutant_case == cid { ctx.mutant_rel } else { no_obj }
	if !ctx.in_mutation || ctx.mutant_case != cid || mrel.len > 0 {
		pc := map_field(map_field(ctx.plan, 'cases'), cid)
		ok, preds := eval_compiled_plan_case_mut(ctx.contract_id, cid, pc, doc, mrel, mut need)!
		used_plan = ok
		for p in preds {
			ctx.mark_read(cid, p)
		}
	}
	if !used_plan {
		for pred, raw_expected in t_map {
			ctx.mark_read(cid, pred)
			is_rel := is_relational_table(raw_expected)
			rel := if is_rel {
				normalize_rel(raw_expected.as_map(), ctx.view, pred)!
			} else {
				no_obj
			}
			ptr := pred_pointer(proj_then, pred)
			root_keys := keys_guard(rel) && pred !in proj_then
			actual := if root_keys {
				key_target(doc, pred)
			} else {
				resolve_pointer(doc, ptr) or { return error('missing pointer "${ptr}" for predicate "${pred}"') }
			}
			if is_rel {
				check_rel(doc, actual, rel, proj_then, pred)!
			} else if !values_equal(actual, raw_expected) {
				return error('mismatch on "${pred}" (${ptr}): got ${actual.json_str()}, expected ${raw_expected.json_str()}')
			}
			obs_clause_paths(mut need, orig_doc, proj_then, ptr, rel, root_keys)
		}
		if need.len > 0 {
			for pred, raw in map_field(ctx.view, 'invariants') {
				rel := desugar_03_rel(j_map(raw) or { no_obj })
				obs_clause_paths(mut need, orig_doc, proj_then, pred_pointer(proj_then, pred), rel,
					keys_guard(rel) && pred !in proj_then)
			}
		}
	}
	if dm := j_map(doc) {
		if fr := j_map(at(dm, '_frame')) {
			ctx.check_frame_map(cid, fr, !fr.values().any(is_unobserved_frame_entry(it)))!
		}
	}
	if need.len > 0 {
		ctx.record_projected_obs(cid, orig_doc, need)!
	}
}

fn check_stubbable_case(view map[string]Any, cid string) ! {
	cases := j_map(at(view, 'cases')) or { return error('contract has no cases') }
	cm := j_map(at(cases, cid)) or { return error('unknown case "${cid}"') }
	st := j_str(at(cm, 'status')) or { return }
	if st != '' {
		return error('cannot synthesize stub for ${st} case "${cid}"')
	}
}

fn plan_stub(plan map[string]Any, cid string) !string {
	if out := map_field(map_field(plan, 'cases'), cid)['stub_output'] {
		return out.json_str()
	}
	return error('missing drift.bridge-plan/2 stub_output for "${cid}"')
}

fn (mut ctx DriftContext) build_self_stub(case_id string) !string {
	check_stubbable_case(ctx.view, case_id)!
	if !ctx.in_mutation {
		ctx.self_stubbed = true
		ctx.record_input('.drift/self-stub/${ctx.contract_id}', 'sha256:self-stub')
	}
	return plan_stub(ctx.plan, case_id)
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
	up_view := load_contract_view(target, resolved_dir)!
	prod_id := (up_view['id'] or { Any(target) }).str()
	if prod_id == ctx.contract_id {
		return ctx.build_self_stub(case_id)
	}
	up_plan := load_contract_plan(prod_id, resolved_dir, up_view)
	check_stubbable_case(up_view, case_id)!
	out := plan_stub(up_plan, case_id)!
	if !ctx.in_mutation {
		prod_ref := (up_view['ref'] or { up_view['digest'] or { Any('sha256:seam-stub') } }).str()
		ctx.record_input('.drift/seam-stub/${prod_id}#${case_id}', prod_ref)
	}
	return out
}

fn (ctx &DriftContext) fully_read_cases() []string {
	mut out := []string{}
	cm_all := map_field(ctx.view, 'cases')
	for cid in ctx.cases {
		cm := j_map(cm_all[cid] or { continue }) or { continue }
		t_map := j_map(cm['then'] or { continue }) or { continue }
		if t_map.len == 0 || cid !in ctx.read_keys {
			continue
		}
		if t_map.keys().all(ctx.read_keys[cid][it])
			&& forbidden_writes_of(ctx.view, cid).all(ctx.read_keys[cid]['@frame:${it}']) {
			out << cid
		}
	}
	out.sort()
	return out
}

fn inventory_ids(arr []Any, item string) []Any {
	mut dst := []string{cap: arr.len + 1}
	if item != '' {
		dst << item
	}
	for v in arr {
		s := v.str()
		if s !in dst {
			dst << s
		}
	}
	if item != '' {
		dst.sort()
	}
	return dst.map(Any(it))
}

fn update_shard_and_meta(events_dir string, event_line string, cls string, canon_test string, inputs map[string]string, self_stubbed bool) ! {
	os.mkdir_all(events_dir)!
	base := os.join_path(events_dir, 'v-shard')
	// Do not unlink the lock: waiters must share its inode.
	handle := lock_shard(base + '.lock')!
	defer {
		unlock_shard(handle)
	}
	meta := base + '.meta.json'
	raw := os.read_file(meta) or {
		if !os.is_not_exist(err) {
			return err
		}
		''
	}
	defer {
		unsafe { raw.free() }
	}

	inv := if raw != '' {
		doc := json2.decode[Any](raw) or { return error('corrupt v-shard.meta.json') }
		j_map(doc) or { return error('corrupt v-shard.meta.json') }
	} else {
		no_obj
	}
	mut all_inputs := map_field(inv, 'inputs').clone()
	if inputs.len > 0 {
		mut my_inps := map_field(all_inputs, canon_test).clone()
		for k, v in inputs {
			my_inps[k] = v
		}
		all_inputs[canon_test] = my_inps
	}
	mut meta_obj := {
		'version': Any(1)
		'classes': Any(inventory_ids(arr_field(inv, 'classes'), cls))
		'tests':   Any(inventory_ids(arr_field(inv, 'tests'), canon_test))
	}
	snap := os.getenv('DRIFT_SNAPSHOT').trim_space()
	if snap.len in [40, 64] {
		meta_obj['snapshot'] = snap
	}
	if all_inputs.len > 0 {
		meta_obj['inputs'] = all_inputs
	}
	stubs := inventory_ids(arr_field(inv, 'self_stubbed'), if self_stubbed {
		canon_test
	} else {
		''
	})
	if stubs.len > 0 {
		meta_obj['self_stubbed'] = stubs
	}
	env_map := resolve_env_map()!
	if env_map.len > 0 {
		meta_obj['env'] = env_map
	}
	tmp := '${base}.meta.${os.getpid()}.tmp'
	os.rm(tmp) or {
		if !os.is_not_exist(err) {
			return err
		}
	}
	stage := os.vfopen(tmp, 'wbx')!
	defer {
		os.rm(tmp) or {}
	}
	write_and_close(stage, Any(meta_obj).json_str() + '\n')!
	write_and_close(os.vfopen(base + '.jsonl', 'ab')!, event_line + '\n')!
	// os.mv can fall back to a non-atomic copy.
	rename_shard(tmp, meta)!
}

fn write_and_close(f &C.FILE, text string) ! {
	n := uint(text.len)
	written := C.fwrite(text.str, 1, n, f)
	if C.fclose(f) != 0 || written != n {
		return error('cannot write V bridge output')
	}
}

fn run_in_process_mutants(opts RunOptions, base_view map[string]Any, base_plan map[string]Any, canon_test string, cb fn (mut DriftContext) !) ! {
	if opts.events_dir != '' && opts.mutation_events_dir == '' {
		return
	}
	mut_dir := from_env(opts.mutation_events_dir, 'DRIFT_MUTATION_EVENTS')
	mut_file := os.getenv('DRIFT_MUTANTS').trim_space()
	if mut_dir == '' || !os.is_file(mut_file) {
		return
	}
	raw := os.read_file(mut_file)!
	manifest_id := 'sha256:${sha256.hexhash(raw)}'
	doc := j_map(json2.decode[Any](raw) or {
		return error('invalid DRIFT_MUTANTS JSON')
	}) or { return }
	contracts_arr := j_arr(at(doc, 'contracts')) or { return }
	os.mkdir_all(mut_dir)!
	out_file := os.join_path(mut_dir, 'v-${os.getpid()}-mutants.jsonl')
	mut new_lines := ''
	for c_item in contracts_arr {
		cm := j_map(c_item) or { continue }
		if str_field(cm, 'id') != opts.contract {
			continue
		}
		cdig := str_field(cm, 'digest')
		for item in arr_field(cm, 'mutants') {
			mm := j_map(item) or { continue }
			mcase, mid, mpath := str_field(mm, 'case'), str_field(mm, 'id'), str_field(mm, 'path')
			mafter := mm['after'] or { continue }
			if mcase !in opts.cases || mid == '' {
				continue
			}
			mrel := if !mpath.starts_with('/cases/${escape_pointer(mcase)}/when/') {
				map_field(mm, 'rel')
			} else {
				no_obj
			}
			mut checked := false
			mut mut_ctx := DriftContext{
				contract_id:        opts.contract
				test_id:            opts.test
				canonical_test:     canon_test
				cases:              opts.cases
				level:              opts.level
				view:               apply_mutant_to_view(base_view, mcase, mpath, mafter)
				plan:               base_plan
				in_mutation:        true
				mutant_case:        mcase
				mutant_rel:         mrel
				mut_target_checked: &checked
			}
			mut outcome := 'survived'
			cb(mut mut_ctx) or { outcome = if checked { 'killed' } else { 'inconclusive' } }
			ev := {
				'manifest': manifest_id
				'contract': opts.contract
				'digest':   cdig
				'mutant':   mid
				'case':     mcase
				'outcome':  outcome
				'control':  'passed'
			}
			new_lines += json2.encode(ev) + '\n'
		}
	}
	write_and_close(os.vfopen(out_file, 'ab')!, new_lines)!
}

pub fn run_drift_case(opts RunOptions, cb fn (mut DriftContext) !) !string {
	if opts.contract.trim_space() == '' || opts.cases.len == 0 {
		return error('contract and cases are required')
	}
	cls, _, canon_test := canonical_test_id(opts.test)!
	view := load_contract_view(opts.contract, opts.resolved_dir)!
	plan := load_contract_plan(opts.contract, opts.resolved_dir, view)
	digest := (view['ref'] or { Any(str_field(view, 'digest')) }).str()
	ev_raw := from_env(opts.events_dir, 'DRIFT_EVENTS')
	sd := resolve_state_dir(os.getwd())!
	ev_dir := if ev_raw != '' { ev_raw } else { default_state_events_dir(sd) }
	mut ctx := DriftContext{
		contract_id:    opts.contract
		test_id:        opts.test
		canonical_test: canon_test
		cases:          opts.cases
		level:          if opts.level != '' { opts.level } else { 'unit' }
		view:           view
		plan:           plan
	}
	mut outcome := 'passed'
	mut run_err := ''
	cb(mut ctx) or {
		outcome = 'failed'
		run_err = err.msg()
	}
	if ev_dir != '' {
		mut ev := {
			'cases':    Any(opts.cases.map(Any(it)))
			'contract': Any(opts.contract)
			'level':    Any(ctx.level)
			'outcome':  Any(outcome)
			'test':     Any(opts.test)
		}
		if digest != '' {
			ev['digest'] = digest
		}
		read_list := if outcome == 'passed' { ctx.fully_read_cases() } else { []string{} }
		if read_list.len > 0 {
			ev['read'] = read_list.map(Any(it))
		}
		if str_field(view, 'drift') == '0.3' {
			supported_03 := ['rel-keys-guard/1', 'rel-linear-balance/1', 'rel-peer-sum/1',
				'rel-series/1', 'rel-tol/1', 'unit-conversion/1']
			for item in arr_field(view, 'required_capabilities') {
				if item.str() !in supported_03 {
					return error('bridge.capability_unsupported:${item.str()}')
				}
			}
			ev['schema'] = '0.3'
			ev['capabilities'] = supported_03.map(Any(it))
			if outcome == 'passed' && !ctx.self_stubbed && ctx.observations.len > 0 {
				mut syms := ctx.touched_symbols.clone()
				if syms.len > 1 {
					syms.sort()
				}
				mut obs_out := map[string]Any{}
				for ck in read_list {
					payload := ctx.observations[ck] or { continue }
					if !observation_fits(payload) {
						continue
					}
					has_fr := ck in ctx.obs_frames
					if forbidden_writes_of(view, ck).len > 0 && !has_fr {
						continue
					}
					mut env_m := {
						'outcome': Any('returned')
						'payload': payload
						'schema':  Any('drift.observation/1')
					}
					if syms.len > 0 {
						env_m['touched_symbols'] = syms.map(Any(it))
					}
					if has_fr {
						env_m['frame'] = {
							'writes': Any(ctx.obs_frames[ck].map(Any(it)))
						}
					}
					obs_out[ck] = env_m
				}
				if obs_out.len > 0 {
					ev['observations'] = obs_out
				}
			}
		}
		update_shard_and_meta(ev_dir, Any(ev).json_str(), cls, canon_test, ctx.inputs,
			ctx.self_stubbed)!
	}
	if outcome != 'passed' {
		return error(run_err)
	}
	run_in_process_mutants(opts, view, plan, canon_test, cb)!
	return outcome
}

pub fn (mut ctx DriftContext) record_touched_symbol(sym string) {
	s := sym.trim_space()
	if s != '' && s !in ctx.touched_symbols {
		ctx.touched_symbols << s
	}
}

fn observation_fits(payload Any) bool {
	encoded := payload.json_str()
	fits := encoded.len <= 4096
	unsafe { encoded.free() }
	return fits
}

pub fn (mut ctx DriftContext) record_observation(case_id string, payload Any) {
	if case_id == '' {
		return
	}
	if observation_fits(payload) {
		ctx.observations[case_id] = payload
	} else {
		ctx.observations.delete(case_id)
	}
}

pub fn require_capabilities(required []string) ! {
	for cap in required {
		k := cap.trim_space()
		if k == '' || k !in bridge_capabilities_list {
			return error('bridge.capability_unsupported:${k}')
		}
	}
}

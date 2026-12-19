module drift_v

import x.json2 { Any }

fn (mut ctx DriftContext) seam_producer(target string, cid string, rdir string) !(map[string]Any, map[string]Any) {
	view := load_contract_view(target, rdir)!
	mut ok := false
	defer {
		if !ok {
			free_map(view)
		}
	}
	id := str_field(view, 'id')
	if id == ctx.contract_id {
		return error('cannot probe self seam "${id}"')
	}
	check_stubbable_case(view, cid)!
	plan := load_contract_plan(id, rdir, view)
	inp := '.drift/seam-stub/${id}#${cid}'
	ctx.record_input(inp, str_field(plan, 'digest'))
	fs(inp)
	ok = true
	return view, plan
}

pub fn (mut ctx DriftContext) check_seam_bounds(cid string, target string, producer_case string, execute AdverseExecuteFn, resolved_dir string) ! {
	_ := ctx.case_map(cid)!
	view, plan := ctx.seam_producer(target, producer_case, resolved_dir)!
	defer {
		free_map(view)
		free_map(plan)
	}
	variants := arr_field(plan_case(plan, producer_case), 'stub_variants')
	if variants.len == 0 {
		return error('missing seam variants: ${target}#${producer_case}')
	}
	for variant in variants {
		raw := ctx.seam_payload_json(view, plan, producer_case, variant)!
		ctx.check_variant(cid, raw, execute) or {
			msg := '${target}#${producer_case} [seam counterexample: ${raw}]: ${err.msg()}'
			fs(raw)
			free_err(err)
			return error(msg)
		}
		fs(raw)
		if ctx.seam_mutant.len > 0 && !isnil(ctx.mut_target_checked)
			&& unsafe { *ctx.mut_target_checked } {
			break
		}
	}
}

fn (mut ctx DriftContext) check_variant(cid string, raw string, execute AdverseExecuteFn) ! {
	out := execute(raw)!
	defer {
		fs(out)
	}
	ctx.check_projection(cid, out)!
}

fn (ctx &DriftContext) seam_payload_json(view map[string]Any, plan map[string]Any, cid string, payload Any) !string {
	m := ctx.seam_mutant
	ec, ei, eid := escape_pointer(ctx.mutant_case), escape_pointer(str_field(view, 'id')), escape_pointer(cid)
	prefix := '/cases/${ec}/seam/${ei}#${eid}/'
	fs(ec)
	fs(ei)
	fs(eid)
	defer {
		fs(prefix)
	}
	path := str_field(m, 'path')
	if !path.starts_with(prefix) {
		return jenc_any(payload)
	}
	mut parts := pointer_segments(unsafe { path.substr_unsafe(prefix.len - 1, path.len) })
	defer {
		fstrs(parts)
	}
	proj := plan_side_pointers(plan, view, cid, 'then')
	defer {
		fsmap(proj)
	}
	ptr := pred_pointer(proj, parts[0])
	defer {
		fs(ptr)
	}
	mut segs := pointer_segments(ptr)
	defer {
		fstrs(segs)
	}
	mut val := at(m, 'after')
	mut shells := []Any{cap: segs.len + parts.len + 4}
	defer {
		free_shells(mut shells)
	}
	op := str_field(m, 'operator')
	if op == 'seam-drop-forbid-key' {
		push_s(mut segs, str_field(m, 'after').clone())
	} else if parts.last() == 'max_len'
		|| (parts.len == 3 && parts[1] == 'len' && parts[2] == 'max') {
		actual := resolve_pointer(payload, ptr) or { return error('missing seam target ${ptr}') }
		n := val.int() - (len_of_actual(actual) or { return error('invalid seam length target') })
		if n <= 0 || n > 4096 {
			return error('invalid seam length increment')
		}
		if s := j_str(actual) {
			pad := 'x'.repeat(n)
			ns := s + pad
			fs(pad)
			shells << Any(ns)
			val = ns
		} else if items := j_arr(actual) {
			mut na := []Any{cap: items.len + n}
			for it in items {
				na << it
			}
			for _ in 0 .. n {
				na << Any(0)
			}
			shells << Any(na)
			val = na
		} else {
			return error('invalid seam length target ${ptr}')
		}
	} else if parts.len > 1 && parts[1] !in ['eq', 'min', 'max', 'not_in'] {
		for p in parts[1..] {
			push_s(mut segs, p.clone())
		}
	}
	out := write_seam_value(payload, segs, val, mut shells)!
	if values_equal(out, payload) {
		return error('seam mutant left stub unchanged')
	}
	ctx.mark_mutant_checked()
	return jenc_any(out)
}

fn (ctx &DriftContext) mark_mutant_checked() {
	if !isnil(ctx.mut_target_checked) {
		unsafe { *ctx.mut_target_checked = true }
	}
}

fn write_seam_value(value Any, path []string, val Any, mut shells []Any) !Any {
	if path.len == 0 {
		return val
	}
	k := path[0]
	if m := j_map(value) {
		item := write_seam_value(at(m, k), path[1..], val, mut shells)!
		mut out := m.clone()
		unsafe { out[k] = item }
		push_a(mut shells, Any(out))
		return Any(out)
	}
	if a := j_arr(value) {
		if i := array_index(k, a.len) {
			item := write_seam_value(a[i], path[1..], val, mut shells)!
			mut out := a.clone()
			unsafe { out[i] = item }
			push_a(mut shells, Any(out))
			return Any(out)
		}
	}
	return error('cannot apply seam mutant at ${k}')
}

module drift_v

import os
import x.json2 { Any }

fn resolve_env_map() !map[string]Any {
	raw, pk := env_s('DRIFT_ENV'), env_s('DRIFT_PROOF_KEY')
	defer {
		fs(raw)
		fs(pk)
	}
	if raw == '' && pk !in ['1', 'true'] {
		return {}
	}
	values := [adapter_id, 'default', 'none', bridge_version, 'core@1', 'v-test', 'v@0.17.0']!
	mut base := map[string]Any{}
	mut ok := false
	defer {
		if !ok {
			free_map(base)
		}
	}
	for i, key in env_keys {
		base[key] = values[i]
	}
	if raw != '' {
		env_doc := decode_object(raw) or {
			free_err(err)
			return error('DRIFT_ENV must be a JSON object')
		}
		defer {
			free_map(env_doc)
		}
		for k, v in env_doc {
			s := (j_str(v) or { '' }).trim_space()
			if k !in base || s == '' {
				msg := 'invalid DRIFT_ENV key "${k}"'
				fs(s)
				fs(k)
				return error(msg)
			}
			if prev := base[k] {
				free_any(prev)
			}
			base[k] = s
			fs(k)
		}
	}
	ok = true
	return base
}

fn inventory_ids(arr []Any, item string) []Any {
	mut dst := []string{cap: arr.len + 1}
	if item != '' {
		dst << item.clone()
	}
	for v in arr {
		s := j_str(v) or { continue }
		if s !in dst {
			dst << s.clone()
		}
	}
	if item != '' {
		dst.sort()
	}
	mut out := []Any{cap: dst.len}
	for s in dst {
		out << Any(s)
	}
	fstr_buf(dst)
	return out
}

fn update_shard_and_meta(events_dir string, event_line string, cls string, canon_test string, inputs map[string]string, self_stubbed bool) ! {
	ensure_dir(events_dir)!
	base := pjoin(events_dir, 'v-shard')
	lkp, meta, jsonl := base + '.lock', base + '.meta.json', base + '.jsonl'
	defer {
		fs(base)
		fs(lkp)
		fs(meta)
		fs(jsonl)
	}
	// Keep lock inode shared by waiters.
	handle := lock_shard(lkp)!
	defer {
		unlock_shard(handle)
	}
	raw := if path_is_file(meta) { os.read_file(meta)! } else { '' }
	defer {
		fs(raw)
	}
	inv := if raw == '' {
		no_obj
	} else {
		decode_object(raw) or {
			free_err(err)
			return error('corrupt v-shard.meta.json')
		}
	}
	defer {
		free_map(inv)
	}
	mut all_in := clone_any(Any(map_field(inv, 'inputs'))).as_map()
	if inputs.len > 0 {
		mut my_in := clone_any(Any(map_field(all_in, canon_test))).as_map()
		for k, v in inputs {
			if old := my_in[k] {
				free_any(old)
			}
			my_in[k] = Any(v.clone())
			fs(k)
		}
		if old := all_in[canon_test] {
			free_any(old)
		}
		all_in[canon_test] = my_in
	}
	mut meta_obj := {
		'version': Any(1)
		'classes': Any(inventory_ids(arr_field(inv, 'classes'), cls))
		'tests':   Any(inventory_ids(arr_field(inv, 'tests'), canon_test))
	}
	defer {
		free_map(meta_obj)
	}
	snap := env_s('DRIFT_SNAPSHOT')
	if snap.len in [40, 64] {
		meta_obj['snapshot'] = snap
	} else {
		fs(snap)
	}
	if all_in.len > 0 {
		meta_obj['inputs'] = all_in
	} else {
		free_map(all_in)
	}
	stubs := inventory_ids(arr_field(inv, 'self_stubbed'), if self_stubbed {
		canon_test
	} else {
		''
	})
	if stubs.len > 0 {
		meta_obj['self_stubbed'] = Any(stubs)
	} else {
		free_any(Any(stubs))
	}
	env_m := resolve_env_map()!
	if env_m.len > 0 {
		meta_obj['env'] = Any(env_m)
	} else {
		free_map(env_m)
	}
	tmp := '${base}.meta.${os.getpid()}.tmp'
	defer {
		fs(tmp)
	}
	rm_if_exists(tmp)!
	stage := os.vfopen(tmp, 'wbx')!
	defer {
		rm_if_exists(tmp) or { free_err(err) }
	}
	mj := jenc_any(Any(meta_obj))
	ml, el := mj + '\n', event_line + '\n'
	fs(mj)
	defer {
		fs(ml)
		fs(el)
	}
	write_and_close(stage, ml)!
	write_and_close(os.vfopen(jsonl, 'ab')!, el)!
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

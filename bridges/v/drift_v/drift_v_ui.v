module drift_v

import x.json2 { Any }

fn ui_cap_key(k string) string {
	return match k {
		'min_contrast_ratio', 'min_contrast_wcag22', 'min_contrast_text_normal',
		'min_contrast_text_large', 'min_contrast_ui_component', 'contrast_violations_count' {
			'wcag22_contrast'
		}
		'assistive_announcement', 'active_assistive_focus' { 'assistive_focus' }
		'observed_transition_ms', 'max_transition_ms', 'observed_duration_ms' {
			'observed_transition'
		}
		'scroll_context_preserved' { 'scroll_state' }
		'horizontal_overflow_px', 'min_target_px', 'clipped_elements',
		'unintentional_clipped_count', 'obscured_focus_elements', 'fully_obscured_focus_count',
		'partially_obscured_focus_count', 'notice_precedes_detail' {
			'geometry'
		}
		'after_focus_role', 'active_focus', 'trigger_restored', 'unexpected_focus_steals',
		'input_focus_role' {
			'input_focus'
		}
		else { '' }
	}
}

fn required_ui_capability_for(pred string, ptr string) string {
	c := ui_cap_key(pred)
	if c != '' {
		return c
	}
	i := ptr.last_index_u8(`/`)
	return ui_cap_key(if i < 0 { ptr } else { unsafe { ptr.substr_unsafe(i + 1, ptr.len) } })
}

fn check_ui_projection_guards(contract string, cid string, doc Any, proj map[string]string, tmap map[string]Any) ! {
	dm := j_map(doc) or { return }
	is_ui := str_field(dm, 'schema') == 'drift.ui-observation/1'
	s1, s2 := j_bool(at(dm, 'surface_found')), j_bool(at(dm, 'surfaceFound'))
	if s1 == ?bool(false) || s2 == ?bool(false) || (is_ui && s1 == none && s2 == none) {
		return error('${contract}.${cid}: surface.missing')
	}
	if bool_field(map_field(dm, 'collector'), 'settle_timed_out', false)
		|| Any('ui.settle_timeout') in arr_field(map_field(dm, 'evidence'), 'unverifiable_reasons') {
		return error('${contract}.${cid}: ui.settle_timeout')
	}
	caps := j_arr(at(map_field(dm, 'adapter'), 'capabilities'))
	for pred, exp in tmap {
		ptr := pred_pointer(proj, pred)
		mut msg := ''
		if ca := caps {
			req := required_ui_capability_for(pred, ptr)
			if req != '' && Any(req) !in ca {
				msg = '${contract}.${cid}: ui.capability_unverifiable:${req} for then.${pred}'
			}
		}
		if msg == '' && is_ui && exp !is json2.Null && (resolve_pointer(doc, ptr) or { Any(0) }) is json2.Null {
			msg = '${contract}.${cid}: unverifiable then.${pred}: unmeasured value at "${ptr}"'
		}
		fs(ptr)
		fs(pred)
		if msg != '' {
			return error(msg)
		}
	}
}

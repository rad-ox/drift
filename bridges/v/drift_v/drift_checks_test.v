module drift_v

import os
import x.json2

fn parity_check(expected string, actual string, context string) bool {
	raw := json2.decode[json2.Any](expected) or { return false }
	act := json2.decode[json2.Any](actual) or { return false }
	doc := json2.decode[json2.Any](context) or { return false }
	check_relational_leaf(doc, act, raw.as_map(), map[string]string{}, 'value') or { return false }
	return true
}

fn test_forbid_keys_checks_root_envelopes_and_fails_closed_at_depth_65() {
	for k in ['_frame', '_when_env'] {
		fake := json2.Any({
			k: json2.Any({
				'secret': json2.Any('value')
			})
		})
		assert has_key_recursive(fake, 'secret', true)
	}
	frame := json2.decode[json2.Any]('{"_frame":{"DB":{"writes":0}}}') or { panic(err) }
	assert !has_key_recursive(frame, 'writes', true)
	assert has_key_recursive(frame, '_frame', true)
	assert has_key_recursive(frame, 'writes', false)
	mut deep := json2.Any(json2.Null{})
	for _ in 0 .. 64 {
		deep = json2.Any([deep])
	}
	assert !has_key_recursive(deep, 'secret', true)
	deep = json2.Any([deep])
	assert has_key_recursive(deep, 'secret', true)
}

fn test_record_observation_respects_utf8_payload_cap() {
	mut ctx := DriftContext{}
	// 12 structural bytes plus 2042 two-byte characters.
	at_limit := json2.Any({
		'value': json2.Any('é'.repeat(2042))
	})
	too_big := json2.Any({
		'value': json2.Any('é'.repeat(2042) + 'x')
	})
	assert at_limit.json_str().len == 4096
	assert too_big.json_str().len == 4097
	ctx.record_observation('at-limit', at_limit)
	ctx.record_observation('oversize', too_big)
	assert 'at-limit' in ctx.observations
	assert 'oversize' !in ctx.observations
	ctx.record_observation('at-limit', too_big)
	assert 'at-limit' !in ctx.observations
}

fn test_frame_array_diagnostic_preserves_integer_count() {
	obs := json2.Any({
		'writes': json2.Any([json2.Any('a'), json2.Any('b')])
	})
	verify_single_frame_obs('c.k', 'DB', obs, false) or {
		assert err.msg() == 'c.k: frame violation on resource "DB": expected 0 writes, observed 2'
		return
	}
	assert false
}

fn test_numeric_bounds_use_d224_tolerance() {
	assert parity_check('{"min":1.0}', '0.9999999995', '{}')
	assert parity_check('{"max":1.0}', '1.0000000005', '{}')
	assert !parity_check('{"min":1.0}', '0.999999998', '{}')
	assert !parity_check('{"max":1.0}', '1.000000002', '{}')
}

fn test_conversion_uses_schema_or_unique_ratio() {
	raw := '{"eq":2000,"min":1000,"max":3000,"in":[2000,"opaque"],"not_in":[1000],"tol":{"abs":10},"convert_from":"ms"}'
	context := '{"units":{"ms->s":0.001,"ms->us":1000},"schema":{"then":{"value":{"unit":"s"}}}}'
	assert parity_check(raw, '2', context)
	assert !parity_check(raw, '2000', context)
	assert parity_check('{"min":1000,"convert_from":"ms"}', '2', '{"units":{"ms->s":0.001}}')
	assert !parity_check('{"min":1000,"convert_from":"ms"}', '2',
		'{"units":{"ms->s":0.001,"ms->us":1000}}')
	assert parity_check('{"series":{"sum_total":3000,"step_max_delta":1000},"convert_from":"ms"}',
		'[1,2]', context)
}

fn test_keys_conjoin_eq_lengths_and_membership() {
	assert parity_check('{"keys":{"allow":["a"],"forbid":["secret"]},"eq":{"a":1},"len":{"min":1,"max":1},"in":[{"a":1}]}',
		'{"a":1}', '{}')
	for raw in [
		'{"keys":{"allow":["a"]},"eq":{"a":2}}',
		'{"allowed_keys":["a"],"min_len":2}',
		'{"allowed_keys":["a"],"not_in":[{"a":1}]}',
		'{"allowed_keys":["b"]}',
	] {
		assert !parity_check(raw, '{"a":1}', '{}')
	}
}

fn test_contains_unicode_and_empty_maps() {
	for raw in ['{"contains":"😀","len":{"min":3,"max":3}}', '{"contains":["😀","b"]}'] {
		assert parity_check(raw, '"a😀b"', '{}')
	}
	for raw in ['{"contains":2}', '{"contains":[1,2]}'] {
		assert parity_check(raw, '[1,2,3]', '{}')
	}
	assert !parity_check('{"contains":["missing"]}', '"a😀b"', '{}')
	assert parity_check('{"non_empty":false}', '{}', '{}')
	assert !parity_check('{"non_empty":false}', '{"a":1}', '{}')
}

fn test_load_contract_plan_requires_schema_and_matching_digest() {
	tmp := os.join_path(os.temp_dir(), 'drift-v-plan-test-${os.getpid()}')
	plans := os.join_path(tmp, '.plans')
	os.mkdir_all(plans) or { panic(err) }
	defer {
		os.rmdir_all(tmp) or {}
	}
	pf := os.join_path(plans, 'c.plan.json')
	view := {
		'digest': json2.Any('sha256:abc')
		'ref':    json2.Any('sha256:ref1')
	}
	for bad in [
		'{"digest":"sha256:abc","cases":{}}',
		'{"schema":"drift.bridge-plan/1","digest":"sha256:abc","cases":{}}',
		'{"schema":"drift.bridge-plan/999","digest":"sha256:abc","cases":{}}',
		'{"schema":123,"digest":"sha256:abc","cases":{}}',
		'{"schema":"drift.bridge-plan/2","digest":"sha256:wrong","cases":{}}',
		'{"schema":"drift.bridge-plan/2","cases":{}}',
	] {
		os.write_file(pf, bad) or { panic(err) }
		assert load_contract_plan('c', tmp, view).len == 0
	}
	for good in [
		'{"schema":"drift.bridge-plan/2","digest":"sha256:abc","cases":{}}',
		'{"schema":"drift.bridge-plan/2","digest":"sha256:ref1","cases":{}}',
	] {
		os.write_file(pf, good) or { panic(err) }
		pm := load_contract_plan('c', tmp, view)
		assert pm.len > 0 && 'cases' in pm
	}
}

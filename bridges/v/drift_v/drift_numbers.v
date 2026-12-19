module drift_v

import crypto.sha256
import os
import strconv
import strings
import x.json2 { Any }

struct JsonReader {
	src string
mut:
	pos int
}

fn (mut r JsonReader) skip_ws() {
	for r.pos < r.src.len && r.src[r.pos] in [` `, `\t`, `\n`, `\r`] {
		r.pos++
	}
}

fn (mut r JsonReader) digits() int {
	s := r.pos
	for r.pos < r.src.len && r.src[r.pos] >= `0` && r.src[r.pos] <= `9` {
		r.pos++
	}
	return r.pos - s
}

fn (mut r JsonReader) hex4() !u32 {
	if r.pos + 4 > r.src.len {
		return error('bad \\u')
	}
	mut v := u32(0)
	for i in 0 .. 4 {
		b := r.src[r.pos + i]
		d := if b >= `0` && b <= `9` {
			u32(b - `0`)
		} else if b >= `a` && b <= `f` {
			u32(b - `a` + 10)
		} else if b >= `A` && b <= `F` {
			u32(b - `A` + 10)
		} else {
			return error('bad hex')
		}
		v = (v << 4) | d
	}
	r.pos += 4
	return v
}

fn (mut r JsonReader) parse_str() !string {
	if r.pos >= r.src.len || r.src[r.pos] != `"` {
		return error('expected string')
	}
	r.pos++
	start := r.pos
	for r.pos < r.src.len {
		b := r.src[r.pos]
		if b == `"` {
			end := r.pos
			r.pos++
			return r.src[start..end]
		}
		if b < 0x20 {
			return error('ctrl char')
		}
		if b == `\\` {
			return r.parse_esc_str(start)
		}
		r.pos++
	}
	return error('unterminated string')
}

fn (mut r JsonReader) parse_esc_str(start int) !string {
	mut sb := new_sb(32)
	defer {
		drop_sb(mut sb)
	}
	if r.pos > start {
		sb.write_string(unsafe { r.src.substr_unsafe(start, r.pos) })
	}
	for r.pos < r.src.len {
		b := r.src[r.pos]
		r.pos++
		if b == `"` {
			return sb.str()
		}
		if b < 0x20 {
			return error('ctrl char')
		}
		if b != `\\` {
			sb.write_u8(b)
			continue
		}
		if r.pos >= r.src.len {
			return error('bad escape')
		}
		e := r.src[r.pos]
		r.pos++
		match e {
			`"`, `\\`, `/` { sb.write_u8(e) }
			`b` { sb.write_u8(8) }
			`f` { sb.write_u8(12) }
			`n` { sb.write_u8(`\n`) }
			`r` { sb.write_u8(`\r`) }
			`t` { sb.write_u8(`\t`) }
			`u` {
				mut cp := r.hex4()!
				if cp >= 0xd800 && cp <= 0xdbff {
					if r.pos + 2 > r.src.len || r.src[r.pos] != `\\` || r.src[r.pos + 1] != `u` {
						return error('bad surrogate')
					}
					r.pos += 2
					lo := r.hex4()!
					if lo < 0xdc00 || lo > 0xdfff {
						return error('bad surrogate')
					}
					cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00)
				} else if cp >= 0xdc00 && cp <= 0xdfff {
					return error('bad surrogate')
				}
				sb.write_rune(rune(cp))
			}
			else { return error('bad escape') }
		}
	}
	return error('unterminated string')
}

fn (mut r JsonReader) parse_num() !Any {
	start := r.pos
	if r.pos < r.src.len && r.src[r.pos] == `-` {
		r.pos++
	}
	if r.pos >= r.src.len {
		return error('bad number')
	}
	if r.src[r.pos] == `0` {
		r.pos++
	} else if r.src[r.pos] >= `1` && r.src[r.pos] <= `9` {
		r.digits()
	} else {
		return error('bad number')
	}
	mut flt := false
	if r.pos < r.src.len && r.src[r.pos] == `.` {
		flt = true
		r.pos++
		if r.digits() == 0 {
			return error('bad frac')
		}
	}
	if r.pos < r.src.len && r.src[r.pos] in [`e`, `E`] {
		flt = true
		r.pos++
		if r.pos < r.src.len && r.src[r.pos] in [`+`, `-`] {
			r.pos++
		}
		if r.digits() == 0 {
			return error('bad exp')
		}
	}
	raw := unsafe { r.src.substr_unsafe(start, r.pos) }
	if !flt && raw != '-0' {
		if raw[0] == `-` {
			return Any(strconv.atoi64(raw)!)
		}
		u := strconv.atou64(raw)!
		return if u <= u64(max_i64) { Any(i64(u)) } else { Any(u) }
	}
	return Any(strconv.atof64(raw)!)
}

fn (mut r JsonReader) parse_val(depth int) !Any {
	if depth > 256 {
		return error('max depth')
	}
	r.skip_ws()
	if r.pos >= r.src.len {
		return error('EOF')
	}
	b := r.src[r.pos]
	if b == `"` {
		return Any(r.parse_str()!)
	}
	if b == `{` {
		r.pos++
		r.skip_ws()
		mut out := map[string]Any{}
		if r.pos < r.src.len && r.src[r.pos] == `}` {
			r.pos++
			return Any(out)
		}
		for {
			r.skip_ws()
			k := r.parse_str() or {
				free_map(out)
				return err
			}
			r.skip_ws()
			if r.pos >= r.src.len || r.src[r.pos] != `:` {
				fs(k)
				free_map(out)
				return error('expected :')
			}
			r.pos++
			v := r.parse_val(depth + 1) or {
				fs(k)
				free_map(out)
				return err
			}
			if old := out[k] {
				free_any(old)
			}
			out[k] = v
			fs(k)
			r.skip_ws()
			if r.pos < r.src.len && r.src[r.pos] == `,` {
				r.pos++
				continue
			}
			if r.pos < r.src.len && r.src[r.pos] == `}` {
				r.pos++
				return Any(out)
			}
			free_map(out)
			return error('expected }')
		}
	}
	if b == `[` {
		r.pos++
		r.skip_ws()
		mut out := []Any{cap: 4}
		if r.pos < r.src.len && r.src[r.pos] == `]` {
			r.pos++
			return Any(out)
		}
		for {
			v := r.parse_val(depth + 1) or {
				free_any(Any(out))
				return err
			}
			push_a(mut out, v)
			r.skip_ws()
			if r.pos < r.src.len && r.src[r.pos] == `,` {
				r.pos++
				continue
			}
			if r.pos < r.src.len && r.src[r.pos] == `]` {
				r.pos++
				return Any(out)
			}
			free_any(Any(out))
			return error('expected ]')
		}
	}
	rem := r.src.len - r.pos
	if b == `t` && rem >= 4 && unsafe { r.src.substr_unsafe(r.pos, r.pos + 4) } == 'true' {
		r.pos += 4
		return Any(true)
	}
	if b == `f` && rem >= 5 && unsafe { r.src.substr_unsafe(r.pos, r.pos + 5) } == 'false' {
		r.pos += 5
		return Any(false)
	}
	if b == `n` && rem >= 4 && unsafe { r.src.substr_unsafe(r.pos, r.pos + 4) } == 'null' {
		r.pos += 4
		return Any(json2.Null{})
	}
	return r.parse_num()
}

fn decode_observation(raw string) !Any {
	mut r := &JsonReader{
		src: raw
	}
	defer {
		unsafe { free(r) }
	}
	v := r.parse_val(0)!
	r.skip_ws()
	if r.pos != r.src.len {
		free_any(v)
		return error('trailing JSON')
	}
	return v
}

fn decode_object(raw string) !map[string]Any {
	v := decode_observation(raw)!
	if m := j_map(v) {
		return m
	}
	free_any(v)
	return error('expected JSON object')
}

fn fs(s string) {
	unsafe { s.free() }
}

fn fstrs(a []string) {
	unsafe { a.free() }
}

fn fsmap(m map[string]string) {
	unsafe { m.free() }
}

fn fbmap(m map[string]bool) {
	unsafe { m.free() }
}

fn fstr_buf(a []string) {
	unsafe { (&array(&a)).free() }
}

fn push_s(mut a []string, s string) {
	if a.len == a.cap {
		mut n := []string{cap: if a.cap == 0 { 8 } else { a.cap * 2 }}
		for x in a {
			n << x
		}
		unsafe {
			(&array(&a)).free()
			a = n
		}
	}
	a << s
}

fn push_a(mut a []Any, v Any) {
	if a.len == a.cap {
		mut n := []Any{cap: if a.cap == 0 { 8 } else { a.cap * 2 }}
		for x in a {
			n << x
		}
		unsafe {
			(&array(&a)).free()
			a = n
		}
	}
	a << v
}

fn new_sb(cap int) &strings.Builder {
	mut b := unsafe { &strings.Builder(malloc(int(sizeof(strings.Builder)))) }
	unsafe {
		*b = strings.new_builder(cap)
	}
	return b
}

fn drop_sb(mut b strings.Builder) {
	unsafe {
		b.free()
		free(voidptr(b))
	}
}

fn free_any(v Any) {
	match v {
		string {
			fs(v)
		}
		[]json2.Any {
			for it in v {
				free_any(it)
			}
			unsafe { v.free() }
		}
		map[string]json2.Any {
			free_map(v)
		}
		else {}
	}
}

fn free_map(m map[string]Any) {
	if unsafe { voidptr(m.data) == voidptr(no_obj.data) } {
		return
	}
	for _, v in m {
		free_any(v)
	}
	unsafe { m.free() }
}

fn clone_any(v Any) Any {
	return match v {
		string { Any(v.clone()) }
		[]json2.Any {
			mut out := []Any{cap: v.len}
			for it in v {
				out << clone_any(it)
			}
			Any(out)
		}
		map[string]json2.Any {
			mut out := map[string]Any{}
			for k, val in v {
				out[k] = clone_any(val)
				fs(k)
			}
			Any(out)
		}
		else { v }
	}
}

fn jenc_any(v Any) string {
	mut b := new_sb(256)
	json2.encode_append(v, mut b)
	res := b.str()
	drop_sb(mut b)
	return res
}

fn jenc5[T](v T) string {
	mut b := new_sb(256)
	json2.encode_append(v, mut b, json5: true)
	res := b.str()
	drop_sb(mut b)
	return res
}

fn free_shells(mut a []Any) {
	for x in a {
		match x {
			string { fs(x) }
			[]json2.Any { unsafe { x.free() } }
			map[string]json2.Any { unsafe { x.free() } }
			else {}
		}
	}
	unsafe { a.free() }
}

fn free_err(err IError) {
	if err is MessageError {
		unsafe { err.free() }
	}
	unsafe { err.free() }
}

fn pjoin(a string, b string) string {
	s := os.path_separator
	return if a == '' {
		b.clone()
	} else if a.ends_with(s) {
		a + b
	} else {
		'${a}${s}${b}'
	}
}

fn env_s(k string) string {
	raw := os.getenv(k)
	res := raw.trim_space()
	fs(raw)
	return res
}

fn sha256_hex(raw []u8) string {
	mut d := sha256.new()
	mut out := []u8{len: 32}
	d.write(raw) or {}
	d.checksum_into(mut out)
	res := out.hex()
	unsafe {
		out.free()
		d.free()
		free(d)
	}
	return res
}

fn obs_tag(kind string, value string) Any {
	return Any({
		r'$t': Any(kind)
		'v':   Any(value)
	})
}

fn integer_magnitude(v Any) ?(bool, u64) {
	match v {
		u64, u32, u16, u8 { return false, v.u64() }
		int, i64, i32, i16, i8 {
			n := v.i64()
			return n < 0, if n < 0 { u64(-(n + 1)) + 1 } else { u64(n) }
		}
		else { return none }
	}
}

fn compare_integers(a Any, b Any) ?int {
	an, am := integer_magnitude(a)?
	bn, bm := integer_magnitude(b)?
	less := if an != bn { an } else { (am < bm) != an }
	return if an == bn && am == bm {
		0
	} else if less {
		-1
	} else {
		1
	}
}

fn signed_number(v Any) !i64 {
	if v is i64 {
		return v
	}
	if n := as_finite_f64(v) {
		if n >= f64(min_i64) && n < -f64(min_i64) {
			return i64(n)
		}
	}
	return error('expected a signed number')
}

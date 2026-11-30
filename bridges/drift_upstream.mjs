// Upstream boundary discovery, stub synthesis, and auto-resolve helpers for the DRIFT JavaScript bridge.
import {
  REL_KEYS,
  cloneJson,
  isObj,
  isStr,
  readPointer,
  splitResourcePointer,
  writePointer,
} from './drift_checks.mjs';
import { clearUpstreamCache, findTomlInDir, findUpstreamContract, maxSourceMtime, runCaseMutants } from './drift_probes.mjs';
import { attachBridgePlan } from './drift_ui_collector.mjs';
import { desugar03Rel } from './drift_ui_recovery.mjs';
export { clearUpstreamCache, findTomlInDir, findUpstreamContract, runCaseMutants };

const isRelationalMap = (v) => isObj(v) && Object.keys(v).length > 0 && Object.keys(v).every((k) => REL_KEYS.has(k));
const stripRes = (p) => splitResourcePointer(String(p || ''))[1];
const relPeerRank = (v) => (!isRelationalMap(v) ? 0 : (Array.isArray(v.sum_fields) ? 2 + v.sum_fields.length : (('eq_field' in v || 'ge_field' in v || 'le_field' in v) ? 1 : 0)));

const desugarMap = (m) => Object.fromEntries(Object.entries(m || {}).map(([k, v]) => [k, isObj(v) ? desugar03Rel(v) : v]));

function buildPeerIndex(rawWhenMap, rawThenMap, whenProjections, thenProjections) {
  const whenMap = desugarMap(rawWhenMap);
  const thenMap = desugarMap(rawThenMap);
  const idx = new Map();
  for (const [wk, wv] of Object.entries(whenMap)) {
    if (isRelationalMap(wv)) continue;
    idx.set(wk, wv);
    idx.set(`when.${wk}`, wv);
    const wp = stripRes(whenProjections?.[wk] || '');
    if (wp.startsWith('/')) idx.set(wp, wv);
  }
  const relEntries = [];
  for (const [tk, tv] of Object.entries(thenMap || {})) {
    if (isRelationalMap(tv)) {
      relEntries.push([tk, tv]);
      continue;
    }
    idx.set(tk, tv);
    idx.set(`then.${tk}`, tv);
    const tp = stripRes(thenProjections?.[tk] || '');
    if (tp.startsWith('/')) idx.set(tp, tv);
  }
  if (relEntries.length) {
    relEntries.sort((a, b) => (relPeerRank(a[1]) - relPeerRank(b[1])) || a[0].localeCompare(b[0]));
    const peerFn = (ref) => resolveStubPeer(ref, {}, idx, whenProjections, thenProjections);
    for (let pass = 0; pass < 8; pass++) {
      let progress = false;
      for (const [tk, tv] of relEntries) {
        if (idx.has(tk)) continue;
        if (('eq_field' in tv && !peerFn(tv.eq_field).found)
          || ('ge_field' in tv && !peerFn(tv.ge_field).found)
          || ('le_field' in tv && !peerFn(tv.le_field).found)
          || (Array.isArray(tv.sum_fields) && tv.sum_fields.some((sf) => !peerFn(sf).found))) continue;
        const w = witnessValue(tv, peerFn);
        idx.set(tk, w);
        idx.set(`then.${tk}`, w);
        const tp = stripRes(thenProjections?.[tk] || '');
        if (tp.startsWith('/')) idx.set(tp, w);
        progress = true;
      }
      if (!progress) break;
    }
  }
  return idx;
}

function resolveStubPeer(ref, base, peerIdx, whenProjections, thenProjections) {
  if (!isStr(ref) || !ref.trim()) return { found: false, value: undefined };
  const s = ref.trim();
  const qName = s.startsWith('then.') ? s.slice(5) : (s.startsWith('when.') ? s.slice(5) : s);
  const pms = s.startsWith('then.') ? [thenProjections] : (s.startsWith('when.') ? [whenProjections] : [thenProjections, whenProjections]);
  const bare = qName.replace(/^\/+/u, '');
  if (s.startsWith('/')) {
    const r = readPointer(base, s);
    if (r.found && !isRelationalMap(r.value)) return r;
  } else {
    if (isObj(base) && qName in base && !isRelationalMap(base[qName])) return { found: true, value: base[qName] };
    for (const pm of pms) {
      if (pm && qName in pm) {
        const r = readPointer(base, stripRes(pm[qName]));
        if (r.found && !isRelationalMap(r.value)) return r;
      }
    }
    const r = readPointer(base, '/' + bare);
    if (r.found && !isRelationalMap(r.value)) return r;
  }
  const tgt = stripRes(s.startsWith('/') ? s : (thenProjections?.[qName] || whenProjections?.[qName] || ('/' + bare)));
  for (const cand of [s, qName, bare, tgt]) {
    if (cand && peerIdx.has(cand)) return { found: true, value: peerIdx.get(cand) };
  }
  return { found: false, value: undefined };
}

function resolveRelPeerBounds(val, peerFn) {
  if (isObj(val) && 'eq' in val && !('balance_fields' in val) && !('sum_fields' in val) && !('peer' in val)) {
    return { eqFound: true, eqVal: val.eq, min: undefined, max: undefined };
  }
  if (!isRelationalMap(val) || !peerFn) return { eqFound: false, eqVal: undefined, min: val?.min, max: val?.max };
  if ('eq_field' in val) {
    const pr = peerFn(val.eq_field);
    if (pr.found) return { eqFound: true, eqVal: pr.value, min: undefined, max: undefined };
  }
  let lo = typeof val.min === 'number' ? val.min : undefined;
  let hi = typeof val.max === 'number' ? val.max : undefined;
  if (typeof val.approx === 'number') {
    lo = lo === undefined ? val.approx : Math.max(lo, val.approx);
    hi = hi === undefined ? val.approx : Math.min(hi, val.approx);
  }
  if ('ge_field' in val) {
    const pr = peerFn(val.ge_field);
    if (pr.found && typeof pr.value === 'number') lo = lo === undefined ? pr.value : Math.max(lo, pr.value);
  }
  if ('le_field' in val) {
    const pr = peerFn(val.le_field);
    if (pr.found && typeof pr.value === 'number') hi = hi === undefined ? pr.value : Math.min(hi, pr.value);
  }
  if (Array.isArray(val.sum_fields) && val.sum_fields.length >= 2) {
    let sum = 0;
    let ok = true;
    for (const sf of val.sum_fields) {
      const pr = peerFn(sf);
      if (!pr.found || typeof pr.value !== 'number') {
        ok = false;
        break;
      }
      sum += pr.value;
    }
    if (ok) {
      sum = Number.isInteger(sum) ? sum : Math.round(sum * 1e12) / 1e12;
      lo = lo === undefined ? sum : Math.max(lo, sum);
      hi = hi === undefined ? sum : Math.min(hi, sum);
    }
  }
  return { eqFound: false, eqVal: undefined, min: lo, max: hi };
}

function buildAffixString(val, len) {
  const pfx = isStr(val.prefix) ? val.prefix : '';
  const sfx = isStr(val.suffix) ? val.suffix : '';
  const target = Math.max(len, pfx.length + sfx.length);
  const pad = Math.max(0, target - pfx.length - sfx.length);
  return `${pfx}${'x'.repeat(pad)}${sfx}`;
}

export function witnessValue(rawVal, peerFn = null) {
  const val = isObj(rawVal) ? desugar03Rel(rawVal) : rawVal;
  if (isRelationalMap(val)) {
    const b = resolveRelPeerBounds(val, peerFn);
    if (b.eqFound) return cloneJson(b.eqVal);
    if (Array.isArray(val.in) && val.in.length) {
      const filt = val.in.filter((x) => (b.min === undefined || (typeof x === 'number' && x >= b.min))
        && (b.max === undefined || (typeof x === 'number' && x <= b.max)));
      return cloneJson((filt.length ? filt : val.in)[0]);
    }
    if (typeof b.min === 'number') return b.min;
    if (typeof b.max === 'number') return b.max;
    if (Array.isArray(val.contains) && val.contains.length) {
      const out = val.contains.map(cloneJson);
      const minL = Math.max(val.non_empty === true ? 1 : 0, Number(val.min_len || 0));
      while (out.length < minL) out.push(cloneJson(val.contains[0]));
      return out;
    }
    if (isStr(val.prefix) || isStr(val.suffix) || typeof val.min_len === 'number' || val.non_empty === true) {
      const minL = Math.max(val.non_empty === true ? 1 : 0, Number(val.min_len || 0));
      return buildAffixString(val, minL);
    }
    if ('sum_total' in val || 'monotonic' in val || 'step_max_delta' in val) {
      const st = val.sum_total;
      const tgt = typeof st === 'number' ? st : (isObj(st) && typeof st.eq === 'number' ? st.eq : (isObj(st) && typeof st.min === 'number' && typeof st.max === 'number' ? (st.min + st.max) / 2 : (isObj(st) && typeof st.min === 'number' ? st.min : (isObj(st) && typeof st.max === 'number' ? st.max : 1.0))));
      const eps = typeof val.step_max_delta === 'number' && val.step_max_delta > 0 ? Math.min(0.2, val.step_max_delta / 2) : 0.2;
      const mode = String(val.monotonic || '');
      if (mode === 'strictly_decreasing' || mode === 'non_increasing') {
        const a = Math.round((tgt / 2 + eps / 2) * 1e12) / 1e12;
        return 'sum_total' in val ? [a, Math.round((tgt - a) * 1e12) / 1e12] : [Math.round((1 + eps) * 1e12) / 1e12, 1];
      }
      if (mode === 'strictly_increasing' || mode === 'non_decreasing') {
        const a = Math.round((tgt / 2 - eps / 2) * 1e12) / 1e12;
        return 'sum_total' in val ? [a, Math.round((tgt - a) * 1e12) / 1e12] : [1, Math.round((1 + eps) * 1e12) / 1e12];
      }
      return [tgt / 2, tgt - tgt / 2];
    }
    return '';
  }
  return cloneJson(val);
}

export function witnessVariants(rawVal, peerFn = null) {
  const val = isObj(rawVal) ? desugar03Rel(rawVal) : rawVal;
  if (isRelationalMap(val)) {
    const b = resolveRelPeerBounds(val, peerFn);
    if (b.eqFound) return [cloneJson(b.eqVal)];
    if (Array.isArray(val.in) && val.in.length) {
      const filt = val.in.filter((x) => (b.min === undefined || (typeof x === 'number' && x >= b.min))
        && (b.max === undefined || (typeof x === 'number' && x <= b.max)));
      return (filt.length ? filt : val.in).map(cloneJson);
    }
    if (typeof b.min === 'number' && typeof b.max === 'number') {
      return b.min === b.max ? [b.min] : [b.min, b.max];
    }
    if (typeof b.min === 'number') return [b.min];
    if (typeof b.max === 'number') return [b.max];
    if (Array.isArray(val.contains) && val.contains.length) {
      return [witnessValue(val, peerFn)];
    }
    if (isStr(val.prefix) || isStr(val.suffix) || typeof val.min_len === 'number' || typeof val.max_len === 'number' || val.non_empty === true) {
      const pfxLen = isStr(val.prefix) ? val.prefix.length : 0;
      const sfxLen = isStr(val.suffix) ? val.suffix.length : 0;
      const lo = Math.max(val.non_empty === true ? 1 : 0, Number(val.min_len ?? 0), pfxLen + sfxLen);
      const hi = typeof val.max_len === 'number' ? Number(val.max_len) : lo;
      return hi > lo ? [buildAffixString(val, lo), buildAffixString(val, hi)] : [buildAffixString(val, lo)];
    }
    if ('sum_total' in val || 'monotonic' in val || 'step_max_delta' in val) {
      return [witnessValue(val, peerFn)];
    }
    return [''];
  }
  return [cloneJson(val)];
}

export function extractProjectionMap(view, side) {
  const raw = view?.projections;
  if (!isObj(raw)) return {};
  const out = {};
  for (const [k, v] of Object.entries(raw)) {
    if (k !== 'when' && k !== 'then' && isStr(v)) out[k] = v;
  }
  if (isObj(raw[side])) {
    for (const [k, v] of Object.entries(raw[side])) {
      if (isStr(v)) out[k] = v;
    }
  }
  return out;
}

const HOMOLOGOUS_PAIRS = new Set(['1:2', 'a:b', 'x:y', 'left:right', 'src:dst', 'source:target', 'from:to', 'primary:secondary', 'first:second']);

function isHomologousKey(a, b) {
  if (a === b) return false;
  const la = a.toLowerCase(), lb = b.toLowerCase(), ta = la.split('_'), tb = lb.split('_');
  if (ta.length === tb.length && ta.length >= 2) {
    let diff = 0, ok = true;
    for (let i = 0; i < ta.length; i++) if (ta[i] !== tb[i] && (++diff > 1 || (!HOMOLOGOUS_PAIRS.has(`${ta[i]}:${tb[i]}`) && !HOMOLOGOUS_PAIRS.has(`${tb[i]}:${ta[i]}`)))) { ok = false; break; }
    if (ok && diff === 1) return true;
  }
  return la.length === lb.length && la.length >= 2 && la.slice(0, -1) === lb.slice(0, -1) && '12abxy'.includes(la.at(-1)) && '12abxy'.includes(lb.at(-1));
}

function applyBareWitnessAtPtr(dest, src, ptr) {
  if (!isStr(ptr)) return { ok: false, val: dest };
  if (ptr === '') return { ok: true, val: cloneJson(src) };
  if (!ptr.startsWith('/')) return { ok: false, val: dest };
  const sameKind = (a, b) => (isObj(a) && isObj(b)) || (Array.isArray(a) && Array.isArray(b));
  if (!sameKind(dest, src)) return { ok: true, val: cloneJson(src) };
  const segs = ptr.slice(1).split('/').map((s) => (s.includes('~') ? s.replace(/~1/gu, '/').replace(/~0/gu, '~') : s));
  let curD = dest, curS = src;
  const setOwn = (o, k, v) => Object.defineProperty(o, k, { value: v, writable: true, enumerable: true, configurable: true });
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i], last = i === segs.length - 1;
    if (isObj(curS)) {
      if (!Object.hasOwn(curS, seg)) return { ok: false, val: dest };
      const sn = curS[seg];
      if (last || !Object.hasOwn(curD, seg) || !sameKind(curD[seg], sn)) { setOwn(curD, seg, cloneJson(sn)); return { ok: true, val: dest }; }
      curD = curD[seg]; curS = sn;
    } else if (Array.isArray(curS) && (seg === '0' || /^[1-9][0-9]*$/u.test(seg))) {
      const idx = Number(seg);
      if (idx >= curS.length) return { ok: false, val: dest };
      const sn = curS[idx], added = curD.length <= idx;
      while (curD.length <= idx) curD.push(cloneJson(curS[curD.length]));
      if (added) return { ok: true, val: dest };
      if (last || !sameKind(curD[idx], sn)) { curD[idx] = cloneJson(sn); return { ok: true, val: dest }; }
      curD = curD[idx]; curS = sn;
    } else return { ok: false, val: dest };
  }
  return { ok: true, val: dest };
}

function mergePlanStub(base, stub, pc) {
  if (!isObj(base) || !Object.keys(base).length) return cloneJson(stub);
  if ((pc.clauses || []).some((cl) => isObj(cl?.when_peers) && Object.keys(cl.when_peers).length)) return null;
  const ptrs = isObj(pc.then_pointers) ? Object.values(pc.then_pointers) : [];
  if (!ptrs.length) return null;
  let out = cloneJson(base);
  for (const p of [...new Set(ptrs)].sort((a, b) => a.length - b.length)) {
    const r = applyBareWitnessAtPtr(out, stub, p);
    if (!r.ok) return null;
    out = r.val;
  }
  return out;
}

export function synthesizeViewOutput(view, caseId, base = {}, thenMap = null, allowPlan = null) {
  const pc = view?.__plan?.cases?.[caseId];
  const usePlan = allowPlan === null ? (!thenMap || thenMap === view?.cases?.[caseId]?.then) : Boolean(allowPlan);
  if (usePlan && pc && 'stub_output' in pc) {
    const merged = mergePlanStub(base, pc.stub_output, pc);
    if (merged !== null) return merged;
  }
  const whenProjections = extractProjectionMap(view, 'when');
  const thenProjections = extractProjectionMap(view, 'then');
  const whenMap = desugarMap(view?.cases?.[caseId]?.when);
  const tbl = desugarMap(thenMap || view?.cases?.[caseId]?.then);
  let out = cloneJson(isObj(base) ? base : {});
  const peerIdx = buildPeerIndex(whenMap, tbl, whenProjections, thenProjections);
  const peerFn = (ref) => resolveStubPeer(ref, out, peerIdx, whenProjections, thenProjections);
  const entries = Object.entries(tbl).sort((a, b) => (relPeerRank(a[1]) - relPeerRank(b[1])) || a[0].localeCompare(b[0]));
  const resolved = new Map();
  for (const [k, v] of entries) {
    const vars = witnessVariants(v, peerFn);
    let w = vars[0];
    if (vars.length > 1 && !(isObj(v) && 'eq_field' in v)) {
      for (const [pk, pv] of resolved.entries()) {
        if (isHomologousKey(pk, k) && JSON.stringify(pv) === JSON.stringify(w)) {
          const alt = vars.find((cand) => JSON.stringify(cand) !== JSON.stringify(pv));
          if (alt !== undefined) w = alt;
          break;
        }
      }
    }
    resolved.set(k, w);
    peerIdx.set(k, w);
    const tp = stripRes(thenProjections?.[k] || '');
    if (tp.startsWith('/')) peerIdx.set(tp, w);
    if (k in thenProjections) out = writePointer(out, thenProjections[k], w);
  }
  for (const k of Object.keys(tbl)) {
    if (!(k in thenProjections) && isObj(out)) out[k] = resolved.get(k);
  }
  return out;
}

function lookupWhenInput(whenInput, wk, whenProjections) {
  if (!isObj(whenInput)) return { found: false, value: undefined };
  if (wk in whenInput) return { found: true, value: whenInput[wk] };
  const rawP = whenProjections?.[wk] || '';
  const bareP = stripRes(rawP);
  for (const p of [rawP, bareP, '/' + wk]) {
    if (!p) continue;
    if (p in whenInput) return { found: true, value: whenInput[p] };
    const r = readPointer(whenInput, p);
    if (r.found) return r;
  }
  return { found: false, value: undefined };
}

export function resolveStubCaseId(view, idOrRes, caseIdOrWhen, base, errFn) {
  if (isStr(caseIdOrWhen)) {
    const cm = view?.cases?.[caseIdOrWhen];
    if (!isObj(cm)) errFn(`contract "${idOrRes}" has no case "${caseIdOrWhen}"`);
    if ('status' in cm) errFn(`case "${caseIdOrWhen}" of contract "${idOrRes}" is ${cm.status} and cannot be stubbed`);
    return caseIdOrWhen;
  }
  if (!isObj(caseIdOrWhen) || !isObj(view?.cases)) errFn(`contract "${idOrRes}" has no case matching when input`);
  const whenProjections = extractProjectionMap(view, 'when');
  const thenProjections = extractProjectionMap(view, 'then');
  let bestScore = 0;
  let bestCases = [];
  for (const caseId of Object.keys(view.cases).sort()) {
    const cm = view.cases[caseId];
    if (!isObj(cm) || 'status' in cm || !isObj(cm.when)) continue;
    let matched = 0;
    let compat = true;
    for (const [wk, rawWv] of Object.entries(cm.when)) {
      const wv = isObj(rawWv) && Object.keys(rawWv).length === 1 && 'eq' in rawWv ? rawWv.eq : rawWv;
      const hit = lookupWhenInput(caseIdOrWhen, wk, whenProjections);
      if (!hit.found) continue;
      if (JSON.stringify(hit.value) !== JSON.stringify(wv)) {
        compat = false;
        break;
      }
      matched++;
    }
    if (compat && matched > 0) {
      if (matched > bestScore) {
        bestScore = matched;
        bestCases = [caseId];
      } else if (matched === bestScore) {
        bestCases.push(caseId);
      }
    }
  }
  if (!bestCases.length) errFn(`contract "${idOrRes}" has no case matching when input`);
  if (bestCases.length >= 2) {
    const varsByCase = bestCases.map((c) => {
      const m = new Map(), pc = (!isObj(base) || !Object.keys(base).length) ? view?.__plan?.cases?.[c] : null;
      if (Array.isArray(pc?.stub_variants) && pc.stub_variants.length && isObj(pc.then_pointers)) {
        for (const [, ptr] of Object.entries(pc.then_pointers).sort(([a], [b]) => a.localeCompare(b))) {
          const vals = [];
          for (const sv of pc.stub_variants) {
            const rd = readPointer(sv, ptr, true);
            if (rd.found && !vals.some((x) => JSON.stringify(x) === JSON.stringify(rd.value))) vals.push(rd.value);
          }
          if (!m.has(ptr)) m.set(ptr, JSON.stringify(vals));
        }
        return m;
      }
      const cm = view.cases[c] || {}, tTbl = cm.then || {};
      const pIdx = buildPeerIndex(cm.when || {}, tTbl, whenProjections, thenProjections);
      const pFn = (ref) => resolveStubPeer(ref, base, pIdx, whenProjections, thenProjections);
      for (const tk of Object.keys(tTbl).sort()) {
        const ptr = stripRes(thenProjections[tk] || '') || tk;
        if (!m.has(ptr)) m.set(ptr, JSON.stringify(witnessVariants(tTbl[tk], pFn)));
      }
      return m;
    });
    for (let i = 0; i < bestCases.length; i++) {
      for (let j = i + 1; j < bestCases.length; j++) {
        for (const [ptr, v1] of varsByCase[i].entries()) {
          if (varsByCase[j].has(ptr) && varsByCase[j].get(ptr) !== v1) {
            errFn(`ambiguous boundary projection on "${idOrRes}" (${ptr}) across ${bestCases[i]}, ${bestCases[j]}`);
          }
        }
      }
    }
  }
  return bestCases[0];
}

export function synthesizeViewVariants(view, caseId, base = {}) {
  const pc = view?.__plan?.cases?.[caseId];
  if (Array.isArray(pc?.stub_variants) && pc.stub_variants.length) {
    const merged = pc.stub_variants.map((v) => mergePlanStub(base, v, pc));
    if (merged.every((x) => x !== null)) return merged;
  }
  const whenProjections = extractProjectionMap(view, 'when');
  const thenProjections = extractProjectionMap(view, 'then');
  const whenMap = desugarMap(view?.cases?.[caseId]?.when);
  const tbl = desugarMap(view?.cases?.[caseId]?.then);
  const peerIdx = buildPeerIndex(whenMap, tbl, whenProjections, thenProjections);
  const peerFn = (ref) => resolveStubPeer(ref, base, peerIdx, whenProjections, thenProjections);
  const keys = Object.keys(tbl).sort();
  const d = keys.length;
  const varsByKey = keys.map((k) => witnessVariants(tbl[k], peerFn));
  const cur = {};
  for (let i = 0; i < d; i++) cur[keys[i]] = varsByKey[i][0];
  const maxExcursions = d >= 3 ? 2 : d;
  const out = [];
  const dfs = (pos, exc) => {
    if (pos === d || exc >= maxExcursions) {
      const eff = Object.fromEntries(keys.map((k, i) => [k, relPeerRank(tbl[k]) > 0 && cur[k] === varsByKey[i][0] ? tbl[k] : cur[k]]));
      out.push(synthesizeViewOutput(view, caseId, base, eff));
      return;
    }
    dfs(pos + 1, exc);
    const vars = varsByKey[pos];
    const k = keys[pos];
    for (let i = 1; i < vars.length; i++) {
      cur[k] = vars[i];
      dfs(pos + 1, exc + 1);
    }
    cur[k] = vars[0];
  };
  dfs(0, 0);
  return out;
}

import { validateShadowStateDir } from './drift_probes.mjs';

export function autoResolveView(id, state, fs, path, execFileSync, readJson, parseJson, targetJson = '') {
  const sd = !targetJson ? validateShadowStateDir(process.cwd(), process.env, fs, path) : '';
  if (!targetJson && state.batch.has(id) && !sd) return state.batch.get(id);
  let cur = targetJson ? path.dirname(targetJson) : (sd || process.cwd());
  const home = process.env.HOME || process.env.USERPROFILE || '';
  const lCli = home ? path.join(home, '.local', 'bin', 'drift') : '';
  const appD = process.env.LOCALAPPDATA || (home ? path.join(home, 'AppData', 'Local') : '');
  const wCli = appD ? path.join(appD, 'Programs', 'drift', 'bin', 'drift.exe') : '';
  while (true) {
    const rc = targetJson
      ? (fs.existsSync(targetJson) ? targetJson : '')
      : ([
        path.join('.drift', 'resolved', `${id}.json`),
        path.join('.drift', 'views', `${id}.json`),
        path.join('.drift-work', 'resolved', `${id}.json`),
        path.join('target', 'drift', 'resolved', `${id}.json`),
      ].map((r) => path.join(cur, r)).find((c) => fs.existsSync(c)) || '');
    const cDir = path.join(cur, '.drift', 'contracts');
    const toml = fs.existsSync(cDir) ? findTomlInDir(cDir, id, state.tomlDirs, fs, path) : '';
    const srcMtime = toml ? maxSourceMtime(cur, toml, fs, path) : 0;
    if (targetJson && !toml) {
      if (fs.existsSync(path.join(cur, '.drift')) || fs.existsSync(path.join(cur, '.git'))) return null;
      const p = path.dirname(cur);
      if (p === cur) return null;
      cur = p;
      continue;
    }
    const isViewsDir = Boolean(targetJson && /[/\\]\.drift[/\\](?:views|resolved)[/\\][^/\\]+\.json$/u.test(targetJson));
    if (rc && (!toml || (targetJson && !isViewsDir ? fs.statSync(rc).mtimeMs >= srcMtime : fs.statSync(rc).mtimeMs > srcMtime))) {
      return attachBridgePlan(readJson(rc), rc, fs, path, readJson);
    }
    if (toml) {
      const envCli = (process.env.DRIFT_CLI || '').trim();
      const ck = `${envCli}\u0000${cur}`, bCli = path.join(cur, '.build', 'drift'), clis = [];
      for (const c of [state.cachedCliKey === ck ? state.cachedCliPath : '', envCli, fs.existsSync(bCli) ? bCli : '', 'drift', lCli && fs.existsSync(lCli) ? lCli : '', wCli && fs.existsSync(wCli) ? wCli : '']) {
        if (c && !clis.includes(c)) clis.push(c);
      }
      const warm = !targetJson && state.warmed.has(cDir);
      if (!targetJson) state.warmed.add(cDir);
      for (const cli of clis) {
        let tmp = '';
        try {
          tmp = fs.mkdtempSync(path.join(process.env.TMPDIR || '/tmp', 'drift-resolved-'));
          execFileSync(cli, ['show', warm ? cDir : toml, '--out', tmp], { cwd: cur, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
          state.cachedCliKey = ck; state.cachedCliPath = cli;
          let found = null;
          for (const fn of fs.readdirSync(tmp)) {
            if (!fn.endsWith('.json')) continue;
            const jf = path.join(tmp, fn), cid = fn.slice(0, -5), d = attachBridgePlan(readJson(jf), jf, fs, path, readJson);
            if (warm) state.batch.set(cid, d);
            if (cid === id) found = d;
          }
          if (found) {
            if (!warm) {
              const dirs = [path.join(cur, '.drift', 'resolved'), path.join(cur, '.drift', 'views'), path.join(cur, '.drift-work', 'resolved')];
              if (!targetJson && !rc && !dirs.some((d) => fs.existsSync(d))) try { fs.mkdirSync(dirs[2], { recursive: true }); } catch {}
              const tgt = targetJson || rc || dirs.filter((d) => fs.existsSync(d)).map((d) => path.join(d, `${id}.json`))[0] || '';
              if (tgt) {
                try {
                  fs.mkdirSync(path.dirname(tgt), { recursive: true });
                  fs.copyFileSync(path.join(tmp, `${id}.json`), tgt);
                  const sp = path.join(tmp, '.plans', `${id}.plan.json`), tp = path.join(path.dirname(tgt), '.plans', `${id}.plan.json`);
                  if (fs.existsSync(sp)) { fs.mkdirSync(path.dirname(tp), { recursive: true }); fs.copyFileSync(sp, tp); }
                  else if (fs.existsSync(tp)) fs.rmSync(tp, { force: true });
                } catch {}
              }
            }
            return found;
          }
        } catch {} finally {
          if (tmp) try { fs.rmSync(tmp, { recursive: true, force: true }); } catch {}
        }
      }
    }
    if (rc) return attachBridgePlan(readJson(rc), rc, fs, path, readJson);
    if (targetJson && (fs.existsSync(path.join(cur, '.drift')) || fs.existsSync(path.join(cur, '.git')))) return null;
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return targetJson ? null : (findUpstreamContract(id, process.cwd(), fs, path)?.view || null);
}

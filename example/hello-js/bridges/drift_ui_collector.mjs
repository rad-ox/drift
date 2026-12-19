// Three-stage live UI sequence collector, observed-only capability derivation, and visual overlay focus checks.
import { isElementHidden, observeUiSequence } from './drift_ui.mjs';
import { deriveObservedCapabilities, isFinNum, isObj, isPointCoveredByVisualOverlays, isStr } from './drift_ui_recovery.mjs';

export { deriveObservedCapabilities, isPointCoveredByVisualOverlays };

const np = (p) => p.replace(/\\/gu, '/').replace(/\/+$/u, '') || '/';
const rp = (p, fs, path) => np(fs.existsSync(p) ? fs.realpathSync(p) : path.resolve(p));
const tok = (v, fb) => String(v || '').trim().replace(/[^A-Za-z0-9._-]+/gu, '_').replace(/^[._]+|[._]+$/gu, '') || fb;

export function worktreeIdOf(root, fs, path, crypto) {
  const ca = rp(root, fs, path);
  let cur = ca, gd = '';
  while (true) {
    const dot = path.join(cur, '.git');
    if (fs.existsSync(dot)) {
      const st = fs.statSync(dot);
      if (st.isDirectory()) { gd = rp(dot, fs, path); break; }
      if (st.isFile()) {
        const m = /^\s*gitdir:\s*(.+)$/mu.exec(fs.readFileSync(dot, 'utf8'));
        gd = rp(m ? path.resolve(cur, m[1].trim()) : dot, fs, path); break;
      }
    }
    const p = np(path.dirname(cur));
    if (p === cur) break;
    cur = p;
  }
  return `wt-${crypto.createHash('sha256').update(`drift.worktree/2\0${ca}\0${gd}`).digest('hex').slice(0, 16)}`;
}

export function findDriftCli(area, env, fs, path, ex) {
  const h = env.HOME || env.USERPROFILE || '', ad = env.LOCALAPPDATA || (h ? path.join(h, 'AppData', 'Local') : '');
  return [(env.DRIFT_CLI || '').trim(), path.join(area, '.build', 'drift'), 'drift', h ? path.join(h, '.local', 'bin', 'drift') : '', ad ? path.join(ad, 'Programs', 'drift', 'bin', 'drift.exe') : ''].filter(Boolean).find((c) => { try { ex(c, ['version'], { cwd: area, stdio: 'ignore' }); return true; } catch { return false; } }) || '';
}

export function v2SessionEventsDir(base, wtRoot, env, fs, path, crypto) {
  const wt = worktreeIdOf(wtRoot, fs, path, crypto), r = tok(env.DRIFT_RUN_ID, 'local');
  const wr = env.DRIFT_WORKER_ID || env.VITEST_POOL_ID || env.JEST_WORKER_ID;
  return path.join(base, 'v2', wt, r, wr ? tok(wr, `w-${process.pid}`) : (env.DRIFT_RUN_ID ? `w-${process.pid}` : 'w0'));
}

export function writeV2RunManifest(runDir, meta, status, fs, path, crypto) {
  const hf = (p) => `sha256:${crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex')}`;
  const workers = [], shards = [];
  if (status === 'complete' && fs.existsSync(runDir)) {
    const addS = (f, rel) => { const m = `${f.slice(0, -6)}.meta.json`; shards.push({ meta_sha256: fs.existsSync(m) ? hf(m) : '', path: rel, sha256: hf(f) }); };
    let rHas = false;
    for (const n of fs.readdirSync(runDir).sort()) {
      if (n[0] === '.') continue;
      const f = path.join(runDir, n);
      if (fs.lstatSync(f).isSymbolicLink()) continue;
      const st = fs.statSync(f);
      if (st.isFile() && n.endsWith('.jsonl')) { rHas = true; addS(f, n); }
      else if (st.isDirectory()) {
        let h = false;
        for (const s of fs.readdirSync(f).sort()) {
          const sf = path.join(f, s);
          if (s[0] !== '.' && s.endsWith('.jsonl') && !fs.lstatSync(sf).isSymbolicLink() && fs.statSync(sf).isFile()) { h = true; addS(sf, `${n}/${s}`); }
        }
        if (h) workers.push(n);
      }
    }
    if (rHas) workers.push('.');
    workers.sort(); shards.sort((a, b) => a.path.localeCompare(b.path));
  }
  const doc = { area_id: meta.area_id, digests: meta.digests || {}, run_id: meta.run_id, schema: 'drift.run-manifest/2', seq: Number(process.hrtime.bigint() / 1000n) * 1000, shards, snapshot: meta.snapshot || '', status, workers, worktree_id: meta.worktree_id };
  const tgt = path.join(runDir, '.run-manifest.json'), tmp = `${tgt}.tmp.${process.pid}.${Date.now()}`;
  fs.mkdirSync(runDir, { recursive: true }); fs.writeFileSync(tmp, JSON.stringify(doc, null, 2) + '\n', 'utf8'); fs.renameSync(tmp, tgt);
  return doc;
}

export function validateShadowStateDir(cwd, env, fs, path) {
  const raw = (env.DRIFT_STATE_DIR || '').trim();
  if (!raw) return '';
  const sd = fs.existsSync(raw) ? fs.realpathSync(raw) : path.resolve(cwd, raw), mf = path.join(sd, 'shadow.toml');
  if (fs.existsSync(mf)) {
    if (fs.lstatSync(mf).isSymbolicLink()) throw new Error('symlink shadow.toml');
    const txt = fs.readFileSync(mf, 'utf8'), sr = (env.DRIFT_SOURCE_ROOT || '').trim() || (txt.match(/^\s*source_root\s*=\s*"([^"]*)"/mu) || [])[1] || '';
    const rc = fs.existsSync(cwd) ? fs.realpathSync(cwd) : path.resolve(cwd), rs = sr ? fs.realpathSync(path.resolve(sd, sr)) : '';
    const sub = (a, b) => a === b || a.startsWith(b + path.sep);
    if (!txt.includes('"drift.shadow-area/1"') || !rs || sub(sd, rs) || !sub(rc, rs)) throw new Error('state_dir mismatch');
  }
  return sd;
}

function extractSurfaceRoleState(root, roleSel) {
  const roles = {};
  if (!isObj(root)) return roles;
  if (isObj(root.roles)) {
    for (const [k, v] of Object.entries(root.roles)) roles[k] = isObj(v) ? { ...v, ...(isObj(v.geometry) ? { geometry: { ...v.geometry } } : {}) } : v;
    return roles;
  }
  if (isObj(roleSel) && typeof root.querySelector === 'function') {
    for (const [rid, sel] of Object.entries(roleSel)) {
      const n = root.querySelector(sel);
      if (!n) { roles[rid] = { presence: 'absent' }; continue; }
      const rc = typeof n.getBoundingClientRect === 'function' ? n.getBoundingClientRect() : (n.rect ?? {});
      const ga = (k) => (typeof n.getAttribute === 'function' ? n.getAttribute(k) : n[k]);
      const opt = (a, b) => { const v = ga(a) ?? n[b]; return v ? { [b]: v } : {}; };
      roles[rid] = {
        presence: isElementHidden(n) ? 'hidden' : 'visible',
        semantic_role: String(ga('role') ?? n.semantic_role ?? 'region').toLowerCase(),
        text: String(n.textContent ?? n.text ?? '').trim(),
        hasIcon: Boolean(n.hasIcon || (typeof n.querySelector === 'function' && n.querySelector('svg, [role="img"]'))),
        ...opt('data-selected-entity-id', 'selected_entity_id'),
        ...opt('data-bound-entity-id', 'bound_entity_id'),
        ...opt('data-container-mode', 'container_mode'),
        geometry: { unit: 'px', x: Number(rc.left ?? rc.x ?? 0), y: Number(rc.top ?? rc.y ?? 0), width: Number(rc.width ?? n.width ?? 0), height: Number(rc.height ?? n.height ?? 0), ...(isFinNum(n.reading_order_rank) ? { reading_order_rank: Number(n.reading_order_rank) } : {}) },
      };
    }
  }
  return roles;
}

export async function collectPlaywrightSequence(options) {
  const o = isObj(options) ? options : {}, root = typeof o.resolveRoot === 'function' ? await o.resolveRoot() : (o.root ?? null);
  if (!root || root.surfaceFound === false || root.surface_found === false) {
    return observeUiSequence({ surface_found: false, adapter: { name: o.adapter?.name ?? 'playwright-collector', capabilities: [] }, evidence: { unverifiable_checks: 1, unverifiable_reasons: ['surface.missing'] } });
  }
  const now = typeof o.now === 'function' ? o.now : () => Date.now();
  const snap = (base, a, b, focus) => {
    const out = { ...base, input_focus_role: focus };
    for (const k of ['selected_entity_id', 'scroll_anchor_id']) { const v = a?.[k] ?? b?.[k]; if (v !== undefined) out[k] = v; }
    for (const k of ['dirty_inputs', 'step_data']) { const v = a?.[k] ?? b?.[k]; if (isObj(v)) out[k] = JSON.parse(JSON.stringify(v)); }
    return out;
  };
  const bef = snap({}, o.before, root, o.before?.input_focus_role ?? root.input_focus_role ?? root.activeFocusRole ?? '');
  const fTr = [], aReq = [], oOps = [];
  let att = false, det = false, tOut = false;
  const onF = (ev) => {
    const r = typeof ev === 'string' ? ev : String(ev?.target?.getAttribute?.('data-drift-role') ?? ev?.target?.roleId ?? ev?.role ?? '');
    if (r) { fTr.push(r); root.input_focus_role = r; }
  };
  const bind = () => {
    att = true;
    if (typeof root.addEventListener === 'function') root.addEventListener('focusin', onF);
    else if (Array.isArray(root._focusListeners)) root._focusListeners.push(onF);
    else root._focusListeners = [onF];
  };
  const unbind = () => {
    if (!att) return;
    if (typeof root.removeEventListener === 'function') root.removeEventListener('focusin', onF);
    else if (Array.isArray(root._focusListeners)) { const i = root._focusListeners.indexOf(onF); if (i >= 0) root._focusListeners.splice(i, 1); }
    att = false; det = true;
  };
  const sc = { root, emitFocus: onF, recordRequest: (r) => { if (isObj(r)) aReq.push({ ...r }); }, recordOptimisticOp: (op) => { if (isObj(op)) oOps.push({ ...op }); }, get listenersAttached() { return att; } };
  const t0 = Number(now());
  bind();
  try {
    if (typeof o.action === 'function') await o.action(sc);
    if (typeof o.waitUntil === 'function') {
      const lim = isFinNum(o.timeoutMs) ? Number(o.timeoutMs) : 1000, poll = isFinNum(o.pollIntervalMs) ? Number(o.pollIntervalMs) : 5;
      let ok = Boolean(await o.waitUntil(sc));
      while (!ok && Number(now()) - t0 < lim) {
        if (typeof o.advanceTime === 'function') await o.advanceTime(poll);
        else await new Promise((r) => setTimeout(r, poll));
        ok = Boolean(await o.waitUntil(sc));
      }
      if (!ok) tOut = true;
    }
  } finally { unbind(); }
  const dur = isFinNum(o.observedDurationMs) ? Number(o.observedDurationMs) : Math.max(0, Math.round(Number(now()) - t0));
  const rAft = extractSurfaceRoleState(root, o.roleSelectors);
  const aft = snap({ ...(isObj(o.after) ? o.after : {}), ...(isObj(root.after) ? root.after : {}) }, root, null, root.input_focus_role ?? root.activeFocusRole ?? o.after?.input_focus_role ?? bef.input_focus_role);
  const uReas = [...(Array.isArray(o.evidence?.unverifiable_reasons) ? o.evidence.unverifiable_reasons : [])];
  let uCnt = Number(o.evidence?.unverifiable_checks ?? 0);
  if (tOut) { uCnt += 1; uReas.push('ui.settle_timeout'); }
  const obs = observeUiSequence({
    ...o,
    roles: Object.keys(rAft).length > 0 ? rAft : (o.roles ?? {}),
    elements: Array.isArray(root.elements) ? root.elements : (Array.isArray(o.elements) ? o.elements : []),
    before: bef,
    action: isObj(o.actionMeta) ? o.actionMeta : { kind: o.actionName ?? 'collected_action' },
    transition: { ...(isObj(o.transition) ? o.transition : {}), ...(isFinNum(o.configuredDurationMs ?? root.configuredDurationMs) ? { configured_duration_ms: Number(o.configuredDurationMs ?? root.configuredDurationMs) } : {}), observed_duration_ms: tOut ? null : dur, focus_trace: fTr },
    after: aft,
    ...(aReq.length > 0 ? { async_requests: aReq } : {}),
    ...(oOps.length > 0 ? { optimistic_ops: oOps } : {}),
    evidence: { unverifiable_checks: uCnt, unverifiable_reasons: uReas },
  });
  obs.collector = { stages_completed: tOut ? ['before', 'during'] : ['before', 'during', 'after'], listeners_detached: det && !att, settle_timed_out: tOut };
  return obs;
}

export const collectUiSequence = collectPlaywrightSequence;

export function attachBridgePlan(doc, jsonFile, fs, path, readJson) {
  if (!isObj(doc) || doc.__plan || !jsonFile) return doc;
  const pf = path.join(path.dirname(jsonFile), '.plans', `${doc.id || path.basename(jsonFile, '.json')}.plan.json`);
  if (fs.existsSync(pf)) {
    try {
      const pl = readJson(pf);
      if (isObj(pl) && pl.schema === 'drift.bridge-plan/2' && pl.digest && (pl.digest === doc.digest || pl.digest === doc.ref)) {
        Object.defineProperty(doc, '__plan', { value: pl, enumerable: false, configurable: true });
      }
    } catch {}
  }
  return doc;
}

const throwError = (msg) => { throw new Error(msg); };

function closedObjKeys(expr) {
  const s = expr.trim();
  if (!s.startsWith('{') || !s.endsWith('}')) return null;
  const body = s.slice(1, -1).trim();
  if (!body) return [];
  const entries = [];
  let st = 0, d = 0, q = '';
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i];
    if (q) { if (ch === '\\') i += 1; else if (ch === q) q = ''; }
    else if (ch === "'" || ch === '"' || ch === '`') q = ch;
    else if (ch === '{' || ch === '[' || ch === '(') d += 1;
    else if (ch === '}' || ch === ']' || ch === ')') d -= 1;
    else if (ch === ',' && d === 0) { entries.push(body.slice(st, i).trim()); st = i + 1; }
  }
  entries.push(body.slice(st).trim());
  const keys = [];
  for (const e of entries) {
    if (!e) continue;
    if (e.startsWith('...') || e.startsWith('[')) return null;
    const m = /^(?:(['"])([^'"]+)\1|([A-Za-z_$][A-Za-z0-9_$]*))\s*:/u.exec(e);
    if (!m) return null;
    keys.push(m[2] || m[3]);
  }
  return keys;
}

function caseKeyPol(thenTbl, projTbl) {
  const al = new Set(), fb = new Set(), pr = new Set();
  let closed = false;
  for (const e of Object.values(thenTbl)) {
    if (!isObj(e)) continue;
    if (Array.isArray(e.allowed_keys)) { closed = true; for (const k of e.allowed_keys) al.add(String(k)); }
    if (Array.isArray(e.forbid_keys)) for (const k of e.forbid_keys) fb.add(String(k));
    else if (isStr(e.forbid_keys)) fb.add(e.forbid_keys);
    for (const pk of ['le_field', 'ge_field', 'eq_field']) if (isStr(e[pk])) pr.add(e[pk].replace(/^\//u, ''));
    for (const sf of Array.isArray(e.sum_fields) ? e.sum_fields : []) if (isStr(sf)) pr.add(sf.replace(/^\//u, ''));
    if (isObj(e.balance_fields)) for (const sd of ['add', 'sub']) for (const bf of Array.isArray(e.balance_fields[sd]) ? e.balance_fields[sd] : []) if (isStr(bf)) pr.add(bf.replace(/^\//u, ''));
  }
  if (closed) for (const k of [...Object.keys(thenTbl), ...Object.keys(projTbl), ...pr]) al.add(k);
  return { closed, al, fb, pr };
}

function scanBalanced(s, start) {
  let d = 1, i = start, q = '';
  while (i < s.length && d > 0) {
    const c = s[i];
    if (q) { if (c === '\\') i += 1; else if (c === q) q = ''; }
    else if (c === "'" || c === '"' || c === '`') q = c;
    else if (c === '(') d += 1;
    else if (c === ')') d -= 1;
    i += 1;
  }
  return s.slice(start, Math.max(start, i - 1)).trim();
}

export function runPrecheckTestLiterals(testFiles, resDir, area, fs, path) {
  const views = new Map(), known = new Set();
  for (const dir of [resDir, path.join(area, '.drift', 'upstream')]) {
    if (fs.existsSync(dir)) for (const fn of fs.readdirSync(dir).filter((f) => f.endsWith('.json'))) {
      try { const v = JSON.parse(fs.readFileSync(path.join(dir, fn), 'utf8')), id = v?.id || path.basename(fn, '.json'); if (!views.has(id)) views.set(id, v); known.add(id); } catch {}
    }
  }
  const cDir = path.join(area, '.drift', 'contracts');
  if (fs.existsSync(cDir)) for (const fn of fs.readdirSync(cDir).filter((f) => f.endsWith('.toml'))) known.add(path.basename(fn, '.toml'));
  const fnd = [], adv = [];
  let unv = 0;
  for (const rel of Array.isArray(testFiles) ? testFiles : []) {
    const full = path.isAbsolute(rel) ? rel : path.join(area, rel);
    if (!fs.existsSync(full)) continue;
    const src = fs.readFileSync(full, 'utf8').replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gmu, '');
    const rx = /\brunDriftCase\s*\(/gu;
    let rm;
    while ((rm = rx.exec(src)) !== null) {
      const body = scanBalanced(src, rm.index + rm[0].length);
      let cid = '', csRaw = '';
      if (body.startsWith('{')) {
        const cm = /\bcontract\s*:\s*(?:(['"])([^'"]+)\1|([^,\s}]+))/u.exec(body);
        if (!cm || !cm[2]) { unv += 1; continue; }
        cid = cm[2]; csRaw = (/\bcases\s*:\s*(\[[^\]]*\]|[^,\s}]+)/u.exec(body)?.[1] || '').trim();
      } else {
        const cm = /^(?:(['"])([^'"]+)\1|([^,\s)]+))\s*,\s*(?:(['"])[^'"]*\4|[^,]+)\s*,\s*(\[[^\]]*\]|[^,)]+)/u.exec(body);
        if (!cm || !cm[2]) { unv += 1; continue; }
        cid = cm[2]; csRaw = (cm[5] || '').trim();
      }
      if (!known.has(cid)) { fnd.push({ code: 'test.unknown_contract', file: rel, contract: cid, message: `unknown contract "${cid}"` }); continue; }
      const view = views.get(cid);
      if (!isObj(view) || !isObj(view.cases)) { unv += 1; continue; }
      if (csRaw.startsWith('[') && csRaw.endsWith(']')) {
        for (const p of csRaw.slice(1, -1).split(',').map((x) => x.trim()).filter(Boolean)) {
          const lm = /^(['"])([^'"]+)\1$/u.exec(p);
          if (!lm) unv += 1;
          else if (!(lm[2] in view.cases)) fnd.push({ code: 'test.unknown_case', file: rel, contract: cid, case: lm[2], message: `contract "${cid}" has no case "${lm[2]}"` });
        }
      } else if (csRaw) unv += 1;
      const pm = /(?:async\s*)?(?:\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)|([A-Za-z_$][A-Za-z0-9_$]*))\s*=>|function\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)/u.exec(body);
      const cp = pm ? (pm[1] || pm[2] || pm[3] || '') : '';
      if (!cp) { unv += 1; continue; }
      const ep = cp.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
      const hasOth = new RegExp(`\\b${ep}\\s*\\.\\s*(?:expect|then|findThen|checkProjection|checkView|checkBounds|checkProfileBounds|checkAdverse|checkSeamBounds)\\s*\\(`, 'u').test(body);
      const byC = new Map(), dyn = new Set(), chkRx = new RegExp(`\\b${ep}\\s*\\.\\s*check\\s*\\(`, 'gu');
      let cm2;
      while ((cm2 = chkRx.exec(body)) !== null) {
        const as = scanBalanced(body, cm2.index + cm2[0].length), fc = as.indexOf(',');
        if (fc < 0) { unv += 1; continue; }
        const clm = /^(['"])([^'"]+)\1$/u.exec(as.slice(0, fc).trim());
        if (!clm) { unv += 1; continue; }
        const cId = clm[2];
        if (!(cId in view.cases)) { fnd.push({ code: 'test.unknown_case', file: rel, contract: cid, case: cId, message: `contract "${cid}" has no case "${cId}"` }); continue; }
        const lks = closedObjKeys(as.slice(fc + 1).trim());
        if (lks === null) { unv += 1; dyn.add(cId); continue; }
        const tT = view.cases[cId]?.then || {}, pT = isObj(view.projections?.then) ? view.projections.then : {}, pol = caseKeyPol(tT, pT);
        if (!byC.has(cId)) byC.set(cId, new Set());
        for (const k of lks) {
          if (k === '_frame') continue;
          byC.get(cId).add(k);
          if (!(k in tT) && !(k in pT) && !pol.pr.has(k)) {
            if (pol.fb.has(k) || (pol.closed && !pol.al.has(k))) fnd.push({ code: 'test.then_key_mismatch', file: rel, contract: cid, case: cId, key: k, message: `${cid}.${cId}: unknown then.${k}` });
            else adv.push({ code: 'test.extra_check_key', file: rel, contract: cid, case: cId, key: k, message: `${cid}.${cId}: extra key "${k}" in check literal` });
          }
        }
      }
      if (!hasOth) {
        for (const [cId, seen] of byC.entries()) {
          if (dyn.has(cId)) continue;
          for (const rk of Object.keys(view.cases[cId]?.then || {})) {
            if (!seen.has(rk)) fnd.push({ code: 'test.then_key_mismatch', file: rel, contract: cid, case: cId, key: rk, message: `${cid}.${cId}: missing required then.${rk}` });
          }
        }
      }
    }
  }
  return { ok: fnd.length === 0, findings: fnd, advisory_findings: adv, unverified_static: unv };
}

function fnv1aHex(str) {
  let h1 = 0x811c9dc5, h2 = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    const c = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ ((c << 3) | (c >>> 5)), 0x01000193) >>> 0;
  }
  return h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0');
}

export function ensureExportGeneration(area, cli, ids, tomls, resDir, execFileSync, fs, path) {
  const parts = ['drift.export-generation/1'];
  const addFile = (tag, fp) => {
    try { if (fs.existsSync(fp)) parts.push(`${tag}:${fnv1aHex(fs.readFileSync(fp, 'utf8'))}`); } catch {}
  };
  addFile('cfg', path.join(area, '.drift', 'config.toml'));
  const pDir = path.join(area, '.drift', 'profiles');
  if (fs.existsSync(pDir)) {
    for (const f of fs.readdirSync(pDir).filter((x) => x.endsWith('.toml')).sort()) addFile(`prof:${f}`, path.join(pDir, f));
  }
  for (let i = 0; i < tomls.length; i += 1) addFile(`c:${ids[i]}`, tomls[i]);
  const genId = `gen-${fnv1aHex(parts.join('\n'))}`;
  const genRoot = path.join(area, '.drift-work', 'resolved-gen');
  const genDir = path.join(genRoot, genId);
  const manPath = path.join(genDir, 'manifest.json');
  const hf = (p) => fnv1aHex(fs.readFileSync(p, 'utf8'));
  let warmOk = false;
  if (fs.existsSync(manPath)) {
    try {
      const man = JSON.parse(fs.readFileSync(manPath, 'utf8'));
      if (man?.generation === genId && isObj(man.files) && isObj(man.plans)) {
        warmOk = ids.every((id) => {
          const gf = path.join(genDir, `${id}.json`), pf = path.join(genDir, '.plans', `${id}.plan.json`);
          return fs.existsSync(gf) && hf(gf) === man.files[id] && (!(id in man.plans) || (fs.existsSync(pf) && hf(pf) === man.plans[id]));
        });
      }
    } catch { warmOk = false; }
  }
  let srcDir = genDir;
  if (!warmOk) {
    fs.mkdirSync(genRoot, { recursive: true });
    srcDir = path.join(genRoot, `.tmp-${process.pid}-${Date.now()}`);
    fs.mkdirSync(srcDir, { recursive: true });
    try {
      execFileSync(cli, ['show', ...tomls, '--out', srcDir], { cwd: area, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
      const files = {}, plans = {};
      for (const id of ids) {
        const tf = path.join(srcDir, `${id}.json`), pf = path.join(srcDir, '.plans', `${id}.plan.json`);
        if (fs.existsSync(tf)) files[id] = hf(tf);
        if (fs.existsSync(pf)) plans[id] = hf(pf);
      }
      fs.writeFileSync(path.join(srcDir, 'manifest.json'), JSON.stringify({ schema: 'drift.export-generation/1', generation: genId, files, plans }) + '\n', 'utf8');
    } catch (e) {
      fs.rmSync(srcDir, { recursive: true, force: true });
      throwError(String(e?.stderr || e?.stdout || e?.message || '').trim() || 'drift show failed');
    }
  }
  if (resDir) {
    const resPlans = path.join(resDir, '.plans');
    for (const id of ids) {
      const gf = path.join(srcDir, `${id}.json`), pf = path.join(srcDir, '.plans', `${id}.plan.json`), rp = path.join(resPlans, `${id}.plan.json`);
      if (fs.existsSync(gf)) fs.copyFileSync(gf, path.join(resDir, `${id}.json`));
      if (fs.existsSync(pf)) { fs.mkdirSync(resPlans, { recursive: true }); fs.copyFileSync(pf, rp); }
      else if (fs.existsSync(rp)) fs.rmSync(rp, { force: true });
    }
  }
  if (srcDir !== genDir) {
    try { fs.renameSync(srcDir, genDir); } catch { fs.rmSync(srcDir, { recursive: true, force: true }); }
  }
  return genDir;
}

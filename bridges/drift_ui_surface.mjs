// Surface key evaluation and DOM capture helper for DRIFT JS bridge.
import { checkRequiredAdapterCapability, evaluateElementClipping, evaluateFocusObscuration, evaluateWcag22Contrast, isElementHidden, isElementScrollable } from './drift_ui.mjs';
import { isObj, isFinNum, isStr } from './drift_ui_recovery.mjs';

export function checkSurfaceKey(cId, csId, k, exp, v, tTbl, proj, mOv, chkRel, fail) {
  const pfx = `${cId}.${csId}`, els = Array.isArray(v.elements) ? v.elements : [];
  const fUnv = (m) => {
    if (isObj(v.evidence) && typeof v.evidence.unverifiable_checks === 'number') {
      v.evidence.unverifiable_checks += 1;
      if (Array.isArray(v.evidence.unverifiable_reasons)) v.evidence.unverifiable_reasons.push(`unverifiable_then:${k}`);
    }
    fail(m);
  };
  const aEq = (e, a) => { if (a !== e) fail(`${pfx}: expected ${k}=${e}, got ${a}`); };
  const aBnd = (op, e, a) => { if (!isFinNum(a) || !isFinNum(Number(e)) || (op === '<=' ? a > Number(e) : a < Number(e))) fail(`${pfx}: expected ${k}${op}${e}, got ${a}`); };
  if (v.adapter?.capabilities) checkRequiredAdapterCapability(cId, csId, k, v, proj);
  if (k === 'clipped_elements' || k === 'unintentional_clipped_count') {
    const ec = v[k] ?? v.presentation?.clipping?.unintentional_clipped_count;
    if (!els.length && !isFinNum(ec)) fUnv(`${pfx}: unverifiable then.${k}: empty surface view`);
    aEq(exp, isFinNum(ec) && !els.length ? Number(ec) : els.filter((el) => evaluateElementClipping(el).clipped).length);
    return true;
  }
  if (k === 'horizontal_overflow_px') {
    const eo = v.horizontal_overflow_px ?? v.presentation?.horizontal_overflow_px;
    const hv = isFinNum(v.viewportWidth) && Number(v.viewportWidth) > 0 && isFinNum(v.documentWidth);
    if (!hv && !isFinNum(eo)) fUnv(`${pfx}: unverifiable then.horizontal_overflow_px: missing viewportWidth`);
    aBnd('<=', exp, isFinNum(eo) && !hv ? Number(eo) : Math.max(0, Number(v.documentWidth ?? 0) - Number(v.viewportWidth ?? 0)));
    return true;
  }
  if (['min_contrast_ratio', 'min_contrast_wcag22', 'min_contrast_text_normal', 'min_contrast_text_large', 'min_contrast_ui_component'].includes(k)) {
    const cs = evaluateWcag22Contrast(els), cp = v.presentation?.contrast_wcag22;
    if (cs.unverifiableCount > 0 && !('contrast_unverifiable_count' in tTbl) && !('unverifiable_checks' in tTbl)) fUnv(`${pfx}: unverifiable then.${k}: ${cs.unverifiableCount} element(s) have indeterminate background`);
    const act = k === 'min_contrast_text_normal' ? (cs.textNormalMin ?? cp?.text_normal_min ?? (isFinNum(v[k]) ? Number(v[k]) : null))
      : k === 'min_contrast_text_large' ? (cs.textLargeMin ?? cp?.text_large_min ?? (isFinNum(v[k]) ? Number(v[k]) : null))
      : k === 'min_contrast_ui_component' ? (cs.uiComponentMin ?? cp?.ui_component_min ?? (isFinNum(v[k]) ? Number(v[k]) : null))
      : (cs.overallMin ?? (isFinNum(v[k]) ? Number(v[k]) : (isFinNum(v.min_contrast_ratio) ? Number(v.min_contrast_ratio) : null)));
    if (!isFinNum(act)) fUnv(`${pfx}: unverifiable then.${k}: no measured elements`);
    if (isObj(exp) && ('min' in exp || 'max' in exp)) chkRel(cId, csId, k, exp, act, v, proj || {}, mOv); else aBnd('>=', exp, act);
    return true;
  }
  if (k === 'contrast_violations_count' || k === 'contrast_unverifiable_count') {
    const cs = evaluateWcag22Contrast(els), cp = v.presentation?.contrast_wcag22, isV = k === 'contrast_violations_count';
    const cv = isV ? cp?.violations_count : cp?.unverifiable_count;
    if (!cs.measuredCount && !cs.unverifiableCount && !isFinNum(v[k]) && !isFinNum(cv)) fUnv(`${pfx}: unverifiable then.${k}: no measured elements`);
    aEq(exp, Number(v[k] ?? cv ?? (isV ? cs.violationsCount : cs.unverifiableCount)));
    return true;
  }
  if (k === 'min_target_px') {
    let act = Infinity;
    for (const el of els) if (isObj(el) && !isElementHidden(el) && el.spacingException !== true && isFinNum(el.width) && isFinNum(el.height) && el.width > 0 && el.height > 0) act = Math.min(act, Number(el.width), Number(el.height));
    if (!Number.isFinite(act)) {
      const et = v.min_target_px ?? v.presentation?.target_size?.min_target_size;
      if (!isFinNum(et)) fUnv(`${pfx}: unverifiable then.min_target_px: no measured elements`);
      act = Number(et);
    }
    aBnd('>=', exp, act);
    return true;
  }
  if (['obscured_focus_elements', 'fully_obscured_focus_count', 'partially_obscured_focus_count'].includes(k)) {
    const ev = els.filter((el) => isObj(el) && !isElementHidden(el) && (el.focusable ?? true)).map((el) => evaluateFocusObscuration(el, null)).filter((r) => r.status === 'measured');
    const isP = k === 'partially_obscured_focus_count', ex = v[k] ?? (isP ? v.presentation?.focus_visibility?.partially_obscured_count : v.presentation?.focus_visibility?.fully_obscured_count);
    if (!ev.length && !isFinNum(ex)) fUnv(`${pfx}: unverifiable then.${k}: no measured elements`);
    aEq(exp, ev.length ? ev.filter((r) => (isP ? r.partiallyObscured : r.fullyObscured)).length : Number(ex));
    return true;
  }
  if (k === 'unverified_elements' || k === 'unverifiable_checks') {
    const ru = v.unverified_elements ?? v.unverifiable_checks ?? v.evidence?.unverifiable_checks;
    if (!isFinNum(ru) && !els.length) fUnv(`${pfx}: unverifiable then.${k}: empty surface view`);
    aEq(exp, Number(ru ?? 0));
    return true;
  }
  return false;
}

export function captureSurfaceDom(rOrS, opts) {
  const doc = globalThis?.document ?? null, win = globalThis?.window ?? null;
  const root = typeof rOrS === 'string' ? (typeof doc?.querySelector === 'function' ? doc.querySelector(rOrS) : null) : (rOrS || doc?.documentElement || doc?.body || null);
  if (!root) return { surfaceFound: false, surface_found: false, documentWidth: 0, viewportWidth: 0, elements: [], controls: {}, unverifiableChecks: 1, unverifiable_checks: 1, unverified_elements: 1, unverifiableReasons: ['surface.missing'] };
  const dEl = root.ownerDocument?.documentElement || doc?.documentElement || root, dw = Number(dEl.scrollWidth ?? root.scrollWidth ?? 0), vw = Number(win?.innerWidth ?? dEl.clientWidth ?? root.clientWidth ?? dw);
  const ga = (el, k) => (typeof el?.getAttribute === 'function' ? el.getAttribute(k) : (el?.attributes && k in el.attributes ? el.attributes[k] : null));
  const nodes = typeof root.querySelectorAll === 'function' ? [root, ...Array.from(root.querySelectorAll('*'))] : [root, ...(Array.isArray(root.children) ? root.children : [])];
  const els = [], ctrls = {}, oDoc = root.ownerDocument || doc, iTag = new Set(['BUTTON', 'INPUT', 'SELECT', 'TEXTAREA', 'A']), iRole = new Set(['button', 'link', 'textbox', 'combobox', 'checkbox', 'radio', 'tab', 'switch', 'menuitem']);
  let uCnt = 0;
  const uReas = [];
  for (const el of nodes) {
    if (!el || typeof el !== 'object') continue;
    const tag = String(el.tagName || '').toUpperCase(), role = ga(el, 'role') || '';
    const dd = ga(el, 'data-drift'), dt = dd ? null : ga(el, 'data-testid'), fc = dd || dt ? null : ga(el, 'formcontrolname');
    const key = dd || dt || fc || ga(el, 'name') || ga(el, 'id') || '';
    const hid = Boolean(el.hidden === true || ga(el, 'hidden') !== null || ga(el, 'aria-hidden') === 'true' || el.presence === 'hidden' || el.presence === 'absent' || el.style?.display === 'none');
    const pres = el.presence || (hid ? 'hidden' : 'visible');
    const foc = Boolean(el.focusable ?? (iTag.has(tag) || iRole.has(role) || ga(el, 'tabindex') !== null));
    const rc = typeof el.getBoundingClientRect === 'function' ? el.getBoundingClientRect() : el.rect;
    const rw = el.width ?? rc?.width ?? el.clientWidth, rh = el.height ?? rc?.height ?? el.clientHeight;
    const hSz = isFinNum(Number(rw)) && isFinNum(Number(rh)) && Number(rw) > 0 && Number(rh) > 0;
    const w = hSz ? Number(rw) : undefined, h = hSz ? Number(rh) : undefined;
    const fe = evaluateFocusObscuration({ ...el, rect: rc, width: w, height: h, focusable: foc, hidden: hid, presence: pres }, oDoc);
    const scr = isElementScrollable(el);
    if (!hid && (el.contrastUnverifiable === true || el.backgroundUnverifiable === true)) { uCnt += 1; uReas.push(`contrast_unverifiable:${key || tag || 'element'}`); }
    els.push({
      ...(key ? { id: key } : {}), presence: pres, hidden: hid, status: hid ? 'not_applicable' : (hSz ? 'measured' : 'unverifiable'),
      scrollWidth: Number(el.scrollWidth ?? w ?? 0), clientWidth: Number(el.clientWidth ?? w ?? 0),
      scrollHeight: Number(el.scrollHeight ?? h ?? 0), clientHeight: Number(el.clientHeight ?? h ?? 0),
      ...(w !== undefined ? { width: w } : {}), ...(h !== undefined ? { height: h } : {}),
      ...(scr ? { scrollable: true } : {}), ...(el.overflowX ? { overflowX: el.overflowX } : {}), ...(el.overflowY ? { overflowY: el.overflowY } : {}),
      focusable: foc, obscured: fe.fullyObscured, fullyObscured: fe.fullyObscured, partiallyObscured: fe.partiallyObscured,
      ...(typeof el.contrastRatio === 'number' ? { contrastRatio: el.contrastRatio } : {}),
      ...(el.contrastCategory ? { contrastCategory: el.contrastCategory } : {}),
      ...(el.backgroundUnverifiable === true || el.contrastUnverifiable === true ? { contrastUnverifiable: true } : {}),
    });
    if (key && (foc || dd || dt || fc) && !(key in ctrls)) {
      const dis = Boolean(el.disabled === true || ga(el, 'disabled') !== null || ga(el, 'aria-disabled') === 'true');
      const ro = Boolean(el.readOnly === true || ga(el, 'readonly') !== null || ga(el, 'aria-readonly') === 'true');
      const ent = { state: hid ? 'hidden' : (dis ? 'disabled' : (ro ? 'readonly' : 'enabled')), presence: pres, evidence_status: hid ? 'not_applicable' : (hSz ? 'measured' : 'unverifiable'), disabled: dis, readonly: ro, hidden: hid, ...(role ? { role } : {}) };
      if (typeof el.checked === 'boolean') ent.checked = el.checked;
      else if (ga(el, 'aria-checked') !== null) ent.checked = ga(el, 'aria-checked') === 'true';
      const val = el.value !== undefined ? el.value : ga(el, 'value');
      if (val != null) ent.value = val;
      const href = ga(el, 'href'); if (href != null) ent.href = href;
      const txt = typeof el.textContent === 'string' ? el.textContent.trim() : (typeof el.innerText === 'string' ? el.innerText.trim() : '');
      if (txt) ent.text = txt;
      let scA = false;
      if (el.attributes) {
        if (typeof el.attributes[Symbol.iterator] === 'function') { scA = true; for (const a of el.attributes) if (a && isStr(a.name) && (a.name.startsWith('data-') || a.name.startsWith('aria-'))) ent[a.name] = a.value; }
        else if (isObj(el.attributes)) for (const [ak, av] of Object.entries(el.attributes)) if ((ak.startsWith('data-') || ak.startsWith('aria-')) && av != null) ent[ak] = av;
      }
      if (!scA) for (const dk of ['data-mode', 'data-phase', 'data-status', 'aria-expanded', 'aria-invalid']) { const dv = !(dk in ent) ? ga(el, dk) : null; if (dv != null) ent[dk] = dv; }
      ctrls[key] = ent;
    }
  }
  if (isObj(opts?.expectedControls)) {
    for (const [cid, ep] of Object.entries(opts.expectedControls)) {
      const c = ctrls[cid], em = els.find((e) => e.id === cid);
      if (String(ep).toLowerCase() === 'visible' && (!c || c.hidden || em?.status === 'unverifiable')) { uCnt += 1; uReas.push(`expected_visible_unverifiable:${cid}`); }
    }
  }
  return { surfaceFound: true, surface_found: true, documentWidth: dw, viewportWidth: vw, elements: els, controls: ctrls, unverifiableChecks: uCnt, unverifiable_checks: uCnt, unverified_elements: uCnt, unverifiableReasons: uReas };
}

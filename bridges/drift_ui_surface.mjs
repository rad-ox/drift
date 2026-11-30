// Surface key evaluation and DOM capture helper for DRIFT JS bridge.
import { checkRequiredAdapterCapability, evaluateElementClipping, evaluateFocusObscuration, evaluateWcag22Contrast, isElementHidden, isElementScrollable } from './drift_ui.mjs';
import { isObj, isFinNum } from './drift_ui_recovery.mjs';

export function checkSurfaceKey(contractId, caseId, k, exp, v, thenTable, proj, mutationOverride, checkRelationalLeaf, fail) {
  const pfx = `${contractId}.${caseId}`, els = Array.isArray(v.elements) ? v.elements : [];
  const failUnverifiable = (msg) => {
    if (isObj(v.evidence) && typeof v.evidence.unverifiable_checks === 'number') {
      v.evidence.unverifiable_checks += 1;
      if (Array.isArray(v.evidence.unverifiable_reasons)) v.evidence.unverifiable_reasons.push(`unverifiable_then:${k}`);
    }
    fail(msg);
  };
  const assertEq = (key, expected, act) => { if (act !== expected) fail(`${pfx}: expected ${key}=${expected}, got ${act}`); };
  const assertBound = (key, op, expected, act) => {
    if (!isFinNum(act) || !isFinNum(Number(expected)) || (op === '<=' ? act > Number(expected) : act < Number(expected))) fail(`${pfx}: expected ${key}${op}${expected}, got ${act}`);
  };
  if (v.adapter?.capabilities) checkRequiredAdapterCapability(contractId, caseId, k, v, proj);
  if (k === 'clipped_elements' || k === 'unintentional_clipped_count') {
    const expClip = v[k] ?? v.presentation?.clipping?.unintentional_clipped_count;
    if (!els.length && !isFinNum(expClip)) failUnverifiable(`${pfx}: unverifiable then.${k}: empty surface view`);
    assertEq(k, exp, isFinNum(expClip) && !els.length ? Number(expClip) : els.filter((el) => evaluateElementClipping(el).clipped).length);
    return true;
  }
  if (k === 'horizontal_overflow_px') {
    const expOv = v.horizontal_overflow_px ?? v.presentation?.horizontal_overflow_px;
    const hasVp = isFinNum(v.viewportWidth) && Number(v.viewportWidth) > 0 && isFinNum(v.documentWidth);
    if (!hasVp && !isFinNum(expOv)) failUnverifiable(`${pfx}: unverifiable then.horizontal_overflow_px: missing viewportWidth`);
    assertBound(k, '<=', exp, isFinNum(expOv) && !hasVp ? Number(expOv) : Math.max(0, Number(v.documentWidth ?? 0) - Number(v.viewportWidth ?? 0)));
    return true;
  }
  if (['min_contrast_ratio', 'min_contrast_wcag22', 'min_contrast_text_normal', 'min_contrast_text_large', 'min_contrast_ui_component'].includes(k)) {
    const cSum = evaluateWcag22Contrast(els), cPres = v.presentation?.contrast_wcag22;
    if (cSum.unverifiableCount > 0 && !('contrast_unverifiable_count' in thenTable) && !('unverifiable_checks' in thenTable)) {
      failUnverifiable(`${pfx}: unverifiable then.${k}: ${cSum.unverifiableCount} element(s) have indeterminate background`);
    }
    const act = k === 'min_contrast_text_normal' ? (cSum.textNormalMin ?? cPres?.text_normal_min ?? (isFinNum(v[k]) ? Number(v[k]) : null))
      : k === 'min_contrast_text_large' ? (cSum.textLargeMin ?? cPres?.text_large_min ?? (isFinNum(v[k]) ? Number(v[k]) : null))
      : k === 'min_contrast_ui_component' ? (cSum.uiComponentMin ?? cPres?.ui_component_min ?? (isFinNum(v[k]) ? Number(v[k]) : null))
      : (cSum.overallMin ?? (isFinNum(v[k]) ? Number(v[k]) : (isFinNum(v.min_contrast_ratio) ? Number(v.min_contrast_ratio) : null)));
    if (!isFinNum(act)) failUnverifiable(`${pfx}: unverifiable then.${k}: no measured elements`);
    if (isObj(exp) && ('min' in exp || 'max' in exp)) checkRelationalLeaf(contractId, caseId, k, exp, act, v, proj || {}, mutationOverride);
    else assertBound(k, '>=', exp, act);
    return true;
  }
  if (k === 'contrast_violations_count' || k === 'contrast_unverifiable_count') {
    const cSum = evaluateWcag22Contrast(els), cPres = v.presentation?.contrast_wcag22;
    const hasExp = isFinNum(v[k]) || (k === 'contrast_violations_count' ? isFinNum(cPres?.violations_count) : isFinNum(cPres?.unverifiable_count));
    if (!cSum.measuredCount && !cSum.unverifiableCount && !hasExp) failUnverifiable(`${pfx}: unverifiable then.${k}: no measured elements`);
    assertEq(k, exp, k === 'contrast_violations_count' ? Number(v[k] ?? cPres?.violations_count ?? cSum.violationsCount) : Number(v[k] ?? cPres?.unverifiable_count ?? cSum.unverifiableCount));
    return true;
  }
  if (k === 'min_target_px') {
    let act = Infinity;
    for (const el of els) {
      if (isObj(el) && !isElementHidden(el) && el.spacingException !== true && isFinNum(el.width) && isFinNum(el.height) && el.width > 0 && el.height > 0) {
        act = Math.min(act, Number(el.width), Number(el.height));
      }
    }
    if (!Number.isFinite(act)) {
      const expT = v.min_target_px ?? v.presentation?.target_size?.min_target_size;
      if (!isFinNum(expT)) failUnverifiable(`${pfx}: unverifiable then.min_target_px: no measured elements`);
      act = Number(expT);
    }
    assertBound(k, '>=', exp, act);
    return true;
  }
  if (['obscured_focus_elements', 'fully_obscured_focus_count', 'partially_obscured_focus_count'].includes(k)) {
    const evaluated = els.filter((el) => isObj(el) && !isElementHidden(el) && (el.focusable ?? true)).map((el) => evaluateFocusObscuration(el, null)).filter((r) => r.status === 'measured');
    const expVal = v[k] ?? (k === 'partially_obscured_focus_count' ? v.presentation?.focus_visibility?.partially_obscured_count : v.presentation?.focus_visibility?.fully_obscured_count);
    if (!evaluated.length && !isFinNum(expVal)) failUnverifiable(`${pfx}: unverifiable then.${k}: no measured elements`);
    assertEq(k, exp, evaluated.length ? evaluated.filter((r) => (k === 'partially_obscured_focus_count' ? r.partiallyObscured : r.fullyObscured)).length : Number(expVal));
    return true;
  }
  if (k === 'unverified_elements' || k === 'unverifiable_checks') {
    const rawU = v.unverified_elements ?? v.unverifiable_checks ?? v.evidence?.unverifiable_checks;
    if (!isFinNum(rawU) && !els.length) failUnverifiable(`${pfx}: unverifiable then.${k}: empty surface view`);
    assertEq(k, exp, Number(rawU ?? 0));
    return true;
  }
  return false;
}

export function captureSurfaceDom(rootOrSelector, options) {
  const doc = globalThis?.document ?? null, win = globalThis?.window ?? null;
  const root = typeof rootOrSelector === 'string' ? (typeof doc?.querySelector === 'function' ? doc.querySelector(rootOrSelector) : null) : (rootOrSelector || doc?.documentElement || doc?.body || null);
  if (!root) {
    return { surfaceFound: false, surface_found: false, documentWidth: 0, viewportWidth: 0, elements: [], controls: {}, unverifiableChecks: 1, unverifiable_checks: 1, unverified_elements: 1, unverifiableReasons: ['surface.missing'] };
  }
  const docEl = root.ownerDocument?.documentElement || doc?.documentElement || root;
  const documentWidth = Number(docEl.scrollWidth ?? root.scrollWidth ?? 0);
  const viewportWidth = Number(win?.innerWidth ?? docEl.clientWidth ?? root.clientWidth ?? documentWidth);
  const getAttr = (el, k) => (typeof el?.getAttribute === 'function' ? el.getAttribute(k) : (el?.attributes && k in el.attributes ? el.attributes[k] : null));
  const rawNodes = typeof root.querySelectorAll === 'function' ? [root, ...Array.from(root.querySelectorAll('*'))] : [root, ...(Array.isArray(root.children) ? root.children : [])];
  const elements = [], controls = {}, ownerDoc = root.ownerDocument || doc;
  const INTERACTIVE_TAGS = new Set(['BUTTON', 'INPUT', 'SELECT', 'TEXTAREA', 'A']);
  const INTERACTIVE_ROLES = new Set(['button', 'link', 'textbox', 'combobox', 'checkbox', 'radio', 'tab', 'switch', 'menuitem']);
  let unverifiableChecks = 0;
  const unverifiableReasons = [];
  for (const el of rawNodes) {
    if (!el || typeof el !== 'object') continue;
    const tag = String(el.tagName || '').toUpperCase(), role = getAttr(el, 'role') || '';
    const dDrift = getAttr(el, 'data-drift'), dTestId = dDrift ? null : getAttr(el, 'data-testid'), fCtrl = dDrift || dTestId ? null : getAttr(el, 'formcontrolname');
    const key = dDrift || dTestId || fCtrl || getAttr(el, 'name') || getAttr(el, 'id') || '';
    const hidden = Boolean(el.hidden === true || getAttr(el, 'hidden') !== null || getAttr(el, 'aria-hidden') === 'true' || el.presence === 'hidden' || el.presence === 'absent' || el.style?.display === 'none');
    const presence = el.presence || (hidden ? 'hidden' : 'visible');
    const focusable = Boolean(el.focusable ?? (INTERACTIVE_TAGS.has(tag) || INTERACTIVE_ROLES.has(role) || getAttr(el, 'tabindex') !== null));
    const rect = typeof el.getBoundingClientRect === 'function' ? el.getBoundingClientRect() : el.rect;
    const rawW = el.width ?? rect?.width ?? el.clientWidth, rawH = el.height ?? rect?.height ?? el.clientHeight;
    const hasSize = isFinNum(Number(rawW)) && isFinNum(Number(rawH)) && Number(rawW) > 0 && Number(rawH) > 0;
    const width = hasSize ? Number(rawW) : undefined, height = hasSize ? Number(rawH) : undefined;
    const focusEval = evaluateFocusObscuration({ ...el, rect, width, height, focusable, hidden, presence }, ownerDoc);
    const scrollable = isElementScrollable(el);
    if (!hidden && (el.contrastUnverifiable === true || el.backgroundUnverifiable === true)) {
      unverifiableChecks += 1;
      unverifiableReasons.push(`contrast_unverifiable:${key || tag || 'element'}`);
    }
    elements.push({
      ...(key ? { id: key } : {}), presence, hidden,
      status: hidden ? 'not_applicable' : (hasSize ? 'measured' : 'unverifiable'),
      scrollWidth: Number(el.scrollWidth ?? width ?? 0), clientWidth: Number(el.clientWidth ?? width ?? 0),
      scrollHeight: Number(el.scrollHeight ?? height ?? 0), clientHeight: Number(el.clientHeight ?? height ?? 0),
      ...(width !== undefined ? { width } : {}), ...(height !== undefined ? { height } : {}),
      ...(scrollable ? { scrollable: true } : {}), ...(el.overflowX ? { overflowX: el.overflowX } : {}), ...(el.overflowY ? { overflowY: el.overflowY } : {}),
      focusable, obscured: focusEval.fullyObscured, fullyObscured: focusEval.fullyObscured, partiallyObscured: focusEval.partiallyObscured,
      ...(typeof el.contrastRatio === 'number' ? { contrastRatio: el.contrastRatio } : {}),
      ...(el.contrastCategory ? { contrastCategory: el.contrastCategory } : {}),
      ...(el.backgroundUnverifiable === true || el.contrastUnverifiable === true ? { contrastUnverifiable: true } : {}),
    });
    if (key && (focusable || dDrift || dTestId || fCtrl) && !(key in controls)) {
      const disabled = Boolean(el.disabled === true || getAttr(el, 'disabled') !== null || getAttr(el, 'aria-disabled') === 'true');
      const readonly = Boolean(el.readOnly === true || getAttr(el, 'readonly') !== null || getAttr(el, 'aria-readonly') === 'true');
      const entry = {
        state: hidden ? 'hidden' : (disabled ? 'disabled' : (readonly ? 'readonly' : 'enabled')),
        presence, evidence_status: hidden ? 'not_applicable' : (hasSize ? 'measured' : 'unverifiable'),
        disabled, readonly, hidden, ...(role ? { role } : {}),
      };
      if (typeof el.checked === 'boolean') entry.checked = el.checked;
      else if (getAttr(el, 'aria-checked') !== null) entry.checked = getAttr(el, 'aria-checked') === 'true';
      const val = el.value !== undefined ? el.value : getAttr(el, 'value');
      if (val !== null && val !== undefined) entry.value = val;
      const href = getAttr(el, 'href');
      if (href !== null && href !== undefined) entry.href = href;
      const txt = typeof el.textContent === 'string' ? el.textContent.trim() : (typeof el.innerText === 'string' ? el.innerText.trim() : '');
      if (txt) entry.text = txt;
      let scannedAttrs = false;
      if (el.attributes) {
        if (typeof el.attributes[Symbol.iterator] === 'function') {
          scannedAttrs = true;
          for (const a of el.attributes) if (a && isStr(a.name) && (a.name.startsWith('data-') || a.name.startsWith('aria-'))) entry[a.name] = a.value;
        } else if (isObj(el.attributes)) {
          for (const [ak, av] of Object.entries(el.attributes)) if ((ak.startsWith('data-') || ak.startsWith('aria-')) && av != null) entry[ak] = av;
        }
      }
      if (!scannedAttrs) {
        for (const dk of ['data-mode', 'data-phase', 'data-status', 'aria-expanded', 'aria-invalid']) {
          const dv = !(dk in entry) ? getAttr(el, dk) : null;
          if (dv !== null && dv !== undefined) entry[dk] = dv;
        }
      }
      controls[key] = entry;
    }
  }
  if (isObj(options?.expectedControls)) {
    for (const [ctrlId, expPres] of Object.entries(options.expectedControls)) {
      const ctrl = controls[ctrlId], elMatch = elements.find((e) => e.id === ctrlId);
      if (String(expPres).toLowerCase() === 'visible' && (!ctrl || ctrl.hidden || elMatch?.status === 'unverifiable')) {
        unverifiableChecks += 1;
        unverifiableReasons.push(`expected_visible_unverifiable:${ctrlId}`);
      }
    }
  }
  return { surfaceFound: true, surface_found: true, documentWidth, viewportWidth, elements, controls, unverifiableChecks, unverifiable_checks: unverifiableChecks, unverified_elements: unverifiableChecks, unverifiableReasons };
}

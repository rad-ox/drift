// Reusable Vitest globalSetup helper: 1 content-addressed view export per suite + v2 session isolation.
import { execFileSync as ex } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { ensureExportGeneration, findDriftCli, worktreeIdOf, writeV2RunManifest } from './drift_ui_collector.mjs';

export function createVitestGlobalSetup(opts = {}) {
  return async () => {
    let cur = path.resolve(opts.cwd || process.cwd()), area = '';
    while (true) {
      if (fs.existsSync(path.join(cur, '.drift', 'config.toml')) || fs.existsSync(path.join(cur, '.drift', 'contracts'))) { area = cur; break; }
      const p = path.dirname(cur); if (p === cur) break; cur = p;
    }
    if (!area) throw new Error('drift vitest setup: no .drift/config.toml found');
    const cDir = path.join(area, '.drift', 'contracts');
    const tomls = fs.existsSync(cDir) ? fs.readdirSync(cDir).filter((f) => f.endsWith('.toml')).sort().map((f) => path.join(cDir, f)) : [];
    const ids = tomls.map((f) => path.basename(f, '.toml'));
    const cli = opts.cli || findDriftCli(area, process.env, fs, path, ex);
    if (!cli) throw new Error('drift vitest setup: drift CLI not found');
    const genDir = tomls.length ? ensureExportGeneration(area, cli, ids, tomls, '', ex, fs, path) : '', digests = {};
    for (const id of ids) {
      const jf = path.join(genDir, `${id}.json`);
      if (fs.existsSync(jf)) { const v = JSON.parse(fs.readFileSync(jf, 'utf8')); if (v?.ref || v?.digest) digests[id] = v.ref || v.digest; }
    }
    const wt = worktreeIdOf(area, fs, path, crypto), cfg = path.join(area, '.drift', 'config.toml');
    const aid = `area-${crypto.createHash('sha256').update(`drift.area/2\0${fs.existsSync(cfg) ? fs.readFileSync(cfg, 'utf8') : wt}`).digest('hex').slice(0, 16)}`;
    const rid = (process.env.DRIFT_RUN_ID || '').trim() || `vitest-${Date.now()}-${process.pid}`;
    const er = path.resolve(area, opts.eventsRoot || path.join('.drift-work', 'events')), rDir = path.join(er, 'v2', wt, rid);
    const meta = { area_id: aid, digests, run_id: rid, snapshot: genDir ? `sha256:${path.basename(genDir)}` : '', worktree_id: wt };
    writeV2RunManifest(rDir, meta, 'open', fs, path, crypto);
    if (genDir) process.env.DRIFT_RESOLVED = genDir;
    Object.assign(process.env, { DRIFT_RUN_ID: rid, DRIFT_WORKTREE_ID: wt, DRIFT_EVENTS_ROOT: er });
    return async () => { writeV2RunManifest(rDir, meta, 'complete', fs, path, crypto); };
  };
}

export default createVitestGlobalSetup();

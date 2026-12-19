# Polyglot bridges (non-JVM)

Read when binding tests to a contract or running the gate on a non-JVM project
(JavaScript/TypeScript, Python, Rust, Go, V, C++20, C#, GDScript, PHP, or COBOL).
For Java, Scala, and legacy JUnit 4 projects, use [jvm-bridge.md](jvm-bridge.md).

## Installed paths & auto-resolution

The release installer places the zero-dependency polyglot bridges under
`~/.local/share/drift/bridges/` on Linux/macOS and
`%LOCALAPPDATA%\Programs\drift\bridges\` on Windows (`bridges/` in the release
archive).

- Bridges read `DRIFT_RESOLVED` (JS and Python also auto-resolve from
  `.drift/resolved`, `.drift-work/resolved`, `target/drift/resolved`, or
  `.drift/contracts/**/<id>.toml` via `DRIFT_CLI`/`drift`, caching views in
  `.drift-work/resolved/<id>.json`), write per-process `.jsonl` shards and
  `.meta.json` inventories to `DRIFT_EVENTS` (auto-creating `.drift-work/events`
  when unset inside an area), and honour `DRIFT_SELECT`,
  `DRIFT_CONTRACTS=<id1,id2>`, and `DRIFT_SNAPSHOT`.
- Quick loop for any non-JVM runner:
  ```bash
  drift run --gate -- <test-cmd>
  ```
  Or export, run, and gate explicitly:
  ```bash
  drift show .drift/contracts --as json --out .drift-work/resolved
  DRIFT_RESOLVED=.drift-work/resolved DRIFT_EVENTS=.drift-work/events <test-cmd>
  drift gate .drift/contracts --events .drift-work/events --json
  ```

## JavaScript / TypeScript (`bridges/drift.mjs`)

Install from npm with `npm i -D @rad-ox/drift-bridge`, vendor the offline
tarball `bridges/drift-bridge-0.17.0.tgz` (`npm i -D ./vendor/drift-bridge-0.17.0.tgz`),
or import `~/.local/share/drift/bridges/drift.mjs` (never copy `drift.mjs`
without its sibling modules). Compatible with `node --test`, Vitest, and Jest;
supports `strictWhen: true` / `DRIFT_STRICT_WHEN=1`, `check`, `checkBounds`,
`checkProfileBounds`, `checkView`, `readFixture`/`recordInput`, single-command
runner (`node lib/drift.mjs [test|prove|gate] <contract...> [--prove|--gate] [--json]`),
and in-process mutants.

```js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runDriftCase } from '@rad-ox/drift-bridge';

test('returns item', async (t) => {
  await runDriftCase({ contract: 'item-get', t, cases: ['found'], level: 'http' }, async (d) => {
    const res = await send(d.when('found', 'request'));
    await d.check('found', { status: (v) => assert.equal(res.status, v) });
  });
});
```

## Python 3 (`bridges/drift.py`)

Install with `pip install rad-ox-drift-bridge` (`from drift_bridge import run_drift_case`
or `import drift`) or pass `PYTHONPATH="$HOME/.local/share/drift/bridges"`
offline (never copy `drift.py` without its sibling modules). Compatible with
`pytest` and `unittest`; supports `strict_when=True` / `DRIFT_STRICT_WHEN=1`,
`check`, `check_bounds`, `check_profile_bounds`, `check_view`,
`read_fixture`/`record_input`, single-command runner (`python3 lib/drift.py <contract...>`),
and in-process mutants.

```python
import drift

def test_found():
    drift.run_drift_case(
        contract="item-get",
        test="test_items.py#test_found",
        cases=["found"],
        level="http",
        fn=lambda d: d.check("found", {"status": lambda v: assert_eq(send(d.when("found", "request")).status, v)}),
    )
```

## Rust (`drift_rust` · `bridges/rust`)

Add `drift_rust` under `[dev-dependencies]` from crates.io (`cargo add --dev drift_rust`)
or from the installed local path (`~/.local/share/drift/bridges/rust` on
Linux/macOS, `%LOCALAPPDATA%\Programs\drift\bridges\rust` on Windows). Zero
runtime dependencies, `#![forbid(unsafe_code)]`, Rust 1.80+ (Edition 2021),
supports `strict_when: true` / `DRIFT_STRICT_WHEN=1` and subprocess mutants.

```rust
use drift_rust::{canonical_rust_test_id, run_drift_case, RunOptions};

#[test]
fn test_found() {
    let tid = canonical_rust_test_id("catalog", module_path!(), "test_found");
    run_drift_case(
        RunOptions {
            contract: "item-get".to_string(),
            test: tid,
            cases: vec!["found".to_string()],
            level: "http".to_string(),
            strict_when: true,
            ..Default::default()
        },
        |ctx| ctx.check_projection("found", &send(ctx.when_str("found", "request")?)),
    ).expect("drift case verified");
}
```

Run and gate directly:

```bash
drift run --gate -- cargo test
```

## Go (`bridges/go`) and V (`bridges/v/drift_v`)

- **Go (`bridges/go`, Go 1.22+):** zero-dependency package with `RunDriftCase`,
  `d.When`, `d.Check`, `BuildOutput` self-stub guard, `drift.observation/1`, and
  `.meta.json` discovery sidecars under `drift run --gate -- go test ./...`.
- **V (`bridges/v/drift_v`):** `vlib`-only bridge invoked with
  `v -path "bridges/v|@vlib|@vmodules" test .`:
  ```v
  import drift_v

  fn test_found() {
      res := drift_v.run_drift_case(drift_v.RunOptions{
          contract: 'item-get'
          test:     'items_test#test_found'
          cases:    ['found']
          level:    'http'
      }, fn (mut ctx drift_v.DriftContext) ! {
          ctx.check_projection('found', send(ctx.when_str('found', 'request')!))!
      }) or { panic(err) }
      assert res == 'passed'
  }
  ```

## Native, Game, PHP & COBOL Bridges

- **C++20 (`bridges/drift_cpp.hpp`)**, **C# / .NET / Unity (`bridges/Drift.cs`)**,
  and **Godot 4 GDScript (`bridges/drift.gd`)**: single-file bridges supporting
  `series`, numeric tolerances (`tol`), `peer.balance`, `checkFrame`,
  `*.cex.json` replay, `drift.observation/1` (C++20), and `drift.sim-receipt/1`.
- **PHP 8.2+ (`bridges/Drift.php`)**: single-file bridge with JSON Pointer
  projections, `keys.forbid`, `not_in`, `checkFrame`, and `*.cex.json` replay.
- **COBOL 85 Batch (`bridges/drift_cobol.py`)**: copybook `PIC`/`COMP-3`/EBCDIC
  marshaling and `drift.parity-receipt/1` cutover receipts.

## Vendored Bridge Integrity (`drift bridge check`) & Certification

- For repositories that vendor a bridge copy with a `PROVENANCE.sha256` manifest
  and sibling `cli-version` file, run `drift bridge check [path] [--cli-version FILE] [--json]`.
  It is strictly read-only, rejects symlinks and path traversal in
  `PROVENANCE.sha256`, verifies SHA-256 digests and unlisted files, and checks
  CLI version compatibility (`drift.bridge-check/1`).
- Never write uncertified custom event emitters; custom adapters must pass
  `drift bridge certify --capabilities <file> [--with-verifier] -- <cmd>`. If
  no official bridge fits the runtime, stop and hand off to the owner.

## Mutation testing & gate options

- When `core@1` or `requires.proof = "killed"` is active, generate mutants with
  `drift mutants .drift/contracts --out "$OUT/mutants.json" [--when]`, run tests
  with `DRIFT_MUTANTS="$OUT/mutants.json"` and
  `DRIFT_MUTATION_EVENTS="$OUT/mut-events"`, and pass `--mutants` /
  `--mutation-events` to `drift prove` or `drift gate`.
- Pass `--at LEVEL...` to separate `unit` from `cli`/`bin`/`http`/`field`
  levels, `--phase execution|release` to enforce `decide_by`/`blocks` deadlines,
  `--compare-before <file>` for fault-to-pass (`f2p`) transitions, `--explain`
  for triage and reuse diagnostics, and `--attest FILE` (`--as junit` for JUnit
  XML) for release evidence.

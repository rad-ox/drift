# Adopt DRIFT on an Existing Repository (Shadow Mode & Brownfield)

> **Tier:** Free (Shadow Mode, 2-phase JUnit XML adapter, `--graduate`, `--unshadow`) · Pro (`[policy].uncovered`, `[runners.<id>]`, incremental selection)

You can evaluate and adopt DRIFT on any existing, legacy, or third-party repository **without committing a single `.drift/` file** into its Git history.

---

## 1. Zero-Footprint Shadow Mode (`--state-dir`)

Shadow Mode stores `.drift/` configuration, profiles, contracts, baselines, and proof events outside the target repository (`--state-dir` or `DRIFT_STATE_DIR`). The target checkout—and even its `.git` directory—can be mounted **read-only** (`GIT_OPTIONAL_LOCKS=0`):

```bash
# 1. Initialize an external shadow area pointing at an untouched repository
drift init alice /path/to/repo --state-dir ~/.drift-shadows/my-service
drift approve ~/.drift-shadows/my-service/.drift/config.toml --by alice

# 2. Add a profile and scaffold your first slice contract inside the shadow area
mkdir -p ~/.drift-shadows/my-service/.drift/profiles
cp ~/.local/share/drift/example/.drift/profiles/http-json@1.toml ~/.drift-shadows/my-service/.drift/profiles/
drift new ~/.drift-shadows/my-service/.drift/contracts/item-get.toml --profile http-json@1 --intent "Return one catalog item by id."

# 3. Check status from inside the target repo (auto-discovered via ~/.config/drift/shadows.toml)
drift status /path/to/repo
```

- Contract digests remain portable via `<state-dir>/shadow.toml` (`drift.shadow-area/1`), so promoting the area in-tree later preserves your approval seals.
- Content-addressed baselines live in `<state-dir>/.drift-work/baselines/`.
- External state is kept out of the target repo, while your test runner itself may still write its usual build/test output inside the checkout unless configured otherwise.

### Choosing Your First 1–3 Slices (and When to Stop)

- **Start from one observable boundary, not a bulk scan:** Pick a single HTTP endpoint, CLI command, or critical write seam you can test end to end today instead of trying to contract an entire `src/` tree up front.
- **Stop and narrow first when expectations are still ambiguous:** If the owner cannot yet state concrete `when`/`then` outcomes for a boundary, leave it out of `.drift/contracts/` rather than encoding guesses as approved truth.
- **Do not auto-broaden `[policy].uncovered`:** Keep uncovered globs explicit and owner-reviewed; overly broad `uncovered` patterns suppress unowned-code widening in `drift select`.
- **Keep private evaluation outputs outside the target repo:** Use `--state-dir` outside the checkout so exploratory contracts and baselines never leak into the repository history before `--graduate`.

---

## 2. Credit Existing JUnit XML Suites (Two-Phase Provenance)

Map existing canonical `Class#method` test IDs to approved `<contract>:<case>` pairs in `<state-dir>/.drift/proves.toml`:

```toml
[tests."example.ItemTest#returnsExistingItem"]
proves = ["item-get:found"]
```

Then run your suite in one command via the installed MIT adapter (`~/.local/share/drift/verifier/drift_shadow_junit.py`), which prepares an isolated empty `{reports_dir}` (`DRIFT_SHADOW_REPORTS_DIR`), executes your runner directly without a shell, canonicalizes parameterized JUnit 5 / pytest suffixes into strict sidecar test IDs while ignoring unmapped display-name tests, and verifies post-run tree snapshots:

```bash
# Single-command two-phase shadow run (Maven Surefire or pytest --junitxml={reports_dir}/junit.xml)
python3 ~/.local/share/drift/verifier/drift_shadow_junit.py run \
  --state-dir ~/.drift-shadows/my-service --run-id run-01 -- \
  mvn -f /path/to/repo/pom.xml test -Dsurefire.reportsDirectory={reports_dir}

# Evaluate the gate
drift gate ~/.drift-shadows/my-service/.drift/contracts --events ~/.drift-shadows/my-service/.drift-work/events
```

*(You can also invoke `begin` and `finish` separately around multi-step builds, directing reports into `<state-dir>/.drift-work/runs/<run-id>/reports`—never copy pre-existing XML files from `target/`.)*

**Epistemic cap:** XML-credited runs reach at most **`bound`** (they prove mapped tests executed and passed against the snapshot, not that assertions read every `then.*` field). If your `[policy]` sets `proof = "verified"`, wire a language bridge (see **[Bridges](../bridges.md)**) to promote cases to `verified`.

---

## 3. Graduate In-Tree When Ready (`--graduate`)

Once the team is ready to commit `.drift/` into the repository, promote the shadow area while preserving current approval digests:

```bash
drift init /path/to/repo --graduate --state-dir ~/.drift-shadows/my-service
```

`--graduate` promotes `config.toml`, `profiles/`, `upstream/`, and `contracts/` into `<repo>/.drift/`, leaves any external `.drift/proves.toml`, `harness/`, or `fixtures/` intact in `<state-dir>` (printing a `stderr` notice when present), and requires a fresh in-tree test proof to turn the gate green. To discard a local shadow registration without promoting files into the repository, run `drift init /path/to/repo --unshadow`.

---

## 4. Incremental Brownfield Coverage (`Pro`)

When adopting DRIFT slice-by-slice in a large repository where most files are not yet governed by contracts:

- Declare explicit uncovered brownfield globs under `[policy]` in `.drift/config.toml` (`uncovered = ["legacy/**"]`) so `drift select` distinguishes intentional uncovered paths (`uncovered_paths`) from accidental unowned code.
- Configure explicit test runner profiles (`[runners.<id>]` with `widen_argv` or exact Rust test selectors) so `drift select --plan` and `drift select --cmd` emit ready-to-run narrowed or widened commands cleanly.
- See **[Incremental Selection & Wave Orchestration](../workflows/incremental-and-waves.md)** and **[Legacy Carve-Outs & Cutover](../workflows/legacy-cutover.md)** for full workflows.

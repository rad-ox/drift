<p align="center">
  <img src="assets/banner.svg" alt="DRIFT — Specification-Driven Proof Gate" width="100%" />
</p>

<!-- drift:hero:start -->
> **DRIFT is a release gate that binds test evidence to owner-approved TOML behaviour contracts by digest.**
> **Use it** when AI agents or fast-moving teams write code and tests together and CI must fail if a test drops, weakens, skips, or silently edits an expected behaviour.
> **Skip it** for throwaway prototypes or when passing unit tests are enough: DRIFT is not a test runner, and it only guards behaviour you declare.
<!-- drift:hero:end -->

<p align="center">
  <a href="https://github.com/rad-ox/drift/pull/1">Live Blocked PR #1</a> ·
  <a href="#try-in-60-seconds-zero-binary-install">60s Demo &amp; Codespaces</a> ·
  <a href="#add-to-github-actions-4-lines-zero-binary-default">GitHub Action</a> ·
  <a href="#trust-without-taking-our-word-for-it">Verifier-Only CI</a> ·
  <a href="docs/bridges.md">12 Bridges</a> ·
  <a href="docs/errors.md">Error Catalog</a> ·
  <a href="EDITIONS.md">Editions</a>
</p>

---

## Caught in the Act: Test Runner vs. DRIFT Gate ([Inspect Live PR #1 →](https://github.com/rad-ox/drift/pull/1))

When an agent breaks `GET /items/1` and "fixes" CI by weakening or deleting the test, ordinary runners still exit `0`:

| Agent Shortcut | Standard Runner (`pytest` / `node --test` / `go test` / `mvn test`) | `drift gate` & MIT `verifier/drift_verify.py` |
|---|---|---|
| **Drops `name` assertion** | **PASS (False Green)** — status `200` passes; runner exits `0`. | **FAIL** — `d.check` throws `no check for then.name`; incomplete reads stay `bound`, never `verified`. |
| **Edits `then.status = 500` in `.toml`** | **PASS (False Green)** — test reads `500` and passes. | **FAIL ([`DR-E601`](docs/errors.md#dr-e601))** — `dr2b:` digest changes; stale owner seal blocks the gate. |
| **Deletes the failing test** | **PASS (False Green)** — remaining tests pass. | **FAIL (`gone: 1`, when coverage drops)** — `.meta.json` inventory discards orphaned events and blocks the unproved case. |

<details>
<summary>Anti-cheat guards, real-world showcases (FastAPI, Zod, serde_json, {fmt}, Spring) & proof states</summary>

- **Empty / tautology callbacks** (`(v) => {}`, `() => true`, `(v) => true`, `lambda v: None`, `lambda v: True`) fail immediately with `AssertionError`; self-stubbed `d.buildOutput(...)` checks stay `bound` and surface `oracle.self_stubbed`.
- **Strict proof progression:** `missing` → `red` → `bound` → `verified` → `killed` *(Enterprise mutants)*. Full threat model & 23-scenario live benchmark: **[GUARANTEES.md](GUARANTEES.md)** · **[Red-Team Benchmark](docs/redteam-benchmark.md)**.
- **Live real-world showcases:** **[FastAPI](https://github.com/rad-ox/drift-showcase-fastapi)** · **[Zod](https://github.com/rad-ox/drift-showcase-zod)** · **[serde_json](https://github.com/rad-ox/drift-showcase-serde-json)** · **[{fmt}](https://github.com/rad-ox/drift-showcase-fmt)** · **[Spring Petclinic](https://github.com/rad-ox/drift-showcase-spring-petclinic-rest)** · **[Benchmark Suite](https://github.com/rad-ox/drift-realworld)**.
</details>

---

## Try in 60 Seconds (Zero Binary Install)

Reproduce all 3 false-green cheats and the verified control using only **Python 3.11+ standard library** (or launch `.devcontainer/` in **[GitHub Codespaces](https://codespaces.new/rad-ox/drift)**):

```bash
git clone --depth=1 https://github.com/rad-ox/drift.git && cd drift
./drift-demo                                # Runs 3 false-green cheats vs. MIT verifier in <2s
python3 benchmarks/false-green-evals/run_eval.py  # Standalone AI-agent eval fixtures (zero DRIFT dep)
```

---

## Add to GitHub Actions (4 Lines, Zero-Binary Default)

`uses: rad-ox/drift@main` defaults to **`mode: verifier`** (100% inspectable MIT Python stdlib `verifier/drift_verify.py`, zero closed binary in CI), writes a Markdown verdict table to `$GITHUB_STEP_SUMMARY`, and optionally emits **SARIF 2.1.0** (`verifier/drift_sarif.py`) or runs a **Zero-TOML JUnit Ratchet** (`verifier/drift_junit_ratchet.py`) before you write a single `.toml`:

```yaml
- uses: rad-ox/drift@main
  with:
    contracts: .drift/contracts
    events: .drift-work/events
    sarif-file: drift.sarif          # Optional: inline PR annotations via Code Scanning
    junit-base: reports/base.xml     # Optional: fail if tests vanish or turn skipped (no TOML needed)
    junit-head: reports/head.xml
```

---

## Trust Without Taking Our Word For It

- **Verifier-Only CI (MIT) + Native V CLI:** The `drift` CLI engine is a fast static compiled V binary (`0` runtime dependencies, CLI release `0.13.2`), while **[`verifier/drift_verify.py`](verifier/drift_verify.py)** (100% Python 3.11+ stdlib, **MIT License**, runnable via `uvx --from git+https://github.com/rad-ox/drift drift-verify`) independently recomputes RFC 8785 `dr2b:`/`dr2a:`/`dr1:` digests and enforces fail-closed gate verdicts offline without invoking `drift`.
- **Self-Hosted, Fuzz-Tested & Cryptographically Signed:** DRIFT is built under its own gate (**343 self-hosted contracts**), verified by differential CLI↔Python fuzzers (`verifier/json_diff_fuzz.py`, `verifier/verdict_diff_fuzz.py`) and mechanized Lean 4 semantics, and every release archive (`drift-0.13.2-linux-x64.tar.gz`, macOS, Windows) ships with `SHA256SUMS`, OpenSSH `RELEASE_SIGNERS`, **SLSA v1.0** provenance, **Sigstore Cosign** bundles, and **TUF** metadata.
- **Honest trust boundaries:** Seals detect edits; authenticating *who* approved belongs to Git `CODEOWNERS` on `.drift/**` + signed commits (`--ssh-sign` / `--trust-root`).

---

## How It Works & Quick Start

Declare expected behaviour once in schema `0.3` `.toml`, seal with `drift approve` (or the local **`drift-ask-ui`** Observatory Deck), and bind tests:

```toml
drift = "0.3"
id = "item-get"
intent = "Return catalog item 1 or 404 when absent."

[use]
profile = "http-json@1"

[scope]
surface = "GET /items/{id}"
writes = []
reads = ["items"]
indirect = "none"

[cases.found]
at = ["http"]
when.request = "GET /items/1"
then.status = 200
then.name = "lamp"
```

```bash
./install.sh                                        # Install verified CLI, bridges & agent skills
drift fmt .drift/contracts/item-get.toml            # 1. Canonical TOML layout
drift check .drift                                  # 2. Static validation
drift approve .drift/contracts/item-get.toml --by alice  # 3. Human owner seal (dr2b / dr2a)
drift run --gate -- pytest                          # 4. Run tests & fail-closed gate
```

### Bootstrap a New Project Area

```bash
drift init alice .
drift approve .drift/config.toml --by alice
drift new .drift/profiles/http-json@1.toml --from http-json@1
drift new .drift/contracts/health-check.toml --profile http-json@1 --intent "Report service readiness."
```

Evaluate any existing repository with **zero committed files** via Shadow Mode (`drift init alice /path/to/repo --state-dir ~/.drift-shadows/svc`) — see **[Brownfield & Shadow Mode](docs/adopt/existing-repo.md)** and **[AI Agents, Hooks & `drift-ask-ui`](docs/adopt/ai-agents.md)**.

---

## Polyglot Test Bridges (12 Bridges, Zero Lock-In)

| Runtimes | CI Verification Tier | Artifacts & Guide |
|---|---|---|
| **Java 17–25 (JUnit 5), JS/TS, Python 3** | **Public CI E2E** (live HTTP + CLI/verifier parity) | `drift-junit`, `drift.mjs`, `drift.py` · [Primary](docs/bridges.md#primary-bridges) |
| **Go 1.22+, Rust, C++20, C#/.NET, PHP 8.2+, COBOL** | **Public CI Smoke, `go test` & `cargo test`** | `bridges/go`, `bridges/rust`, `drift_cpp.hpp`, `Drift.cs`, `Drift.php`, `drift_cobol.py` · [Bridges](docs/bridges.md) |
| **V, Scala 2.12–3.9, JUnit 4, Godot 4** | **Shared JVM / Experimental** | `drift_v`, `drift-junit`, `DriftJUnit4.java`, `drift.gd` · [Matrix](docs/bridges.md#bridge-matrix) |

<details>
<summary>Guides, Advanced & Regulated Workflows, Editions & Repository Surface</summary>

- **Core Guides:** **[GUIDE.md](GUIDE.md)** · **[INSTALL.md](INSTALL.md)** · **[CLI Reference](docs/cli.md)** · **[Editors & `drift lsp`](docs/editors.md)** · **[CI Governance](docs/ci-governance.md)** · **[Error Catalog (`DR-E*`)](docs/errors.md)** · **[Incremental & Waves](docs/workflows/incremental-and-waves.md)** *(IT: [Guida](GUIDE.it.md) · [Installa](INSTALL.it.md))*
- **Specialized Workflows:** **[Formal & Regulated](docs/workflows/formal-and-regulated.md)** · **[Legacy Cutover](docs/workflows/legacy-cutover.md)** · **[Real-Time & Simulation](docs/workflows/realtime-and-simulation.md)** · **[UI Sequences](docs/workflows/ui-sequences.md)** · **[Multi-Repo Governance](docs/workflows/multi-repo-governance.md)**
- **Editions ([EDITIONS.md](EDITIONS.md)):** **Free** (core lifecycle, Shadow Mode, `drift run --gate`, `drift lsp`, `drift-ask-ui`, `drift-map-ui`, all 12 bridges, MIT verifier) · **Pro** (`select`, `gate --base`, `impact`, `recall`, `plan`, `merge`, `pact`, OpenAPI/AsyncAPI scaffolding) · **Enterprise** (`mutants`, `sweep --flow`, `gate --attest`, `stats`; *complimentary grant for public OSI open-source repos*).
- **Dual-Surface License ([LICENSE](LICENSE) · [LICENSE-BINARY](LICENSE-BINARY)):** Open surface (`bridges/`, `verifier/`, `schemas/`, `profiles/`, `hooks/`, `ui/`, `map-ui/`, `release/`, `skill/drift/`, `skills/drift/`, `example/`, `benchmarks/`, `templates/`, `.devcontainer/`, `assets/`, `action.yml`, `pyproject.toml`, `drift-demo`, installers, docs) is **MIT**; CLI binaries follow [`LICENSE-BINARY`](LICENSE-BINARY). **[SECURITY.md](SECURITY.md)** · **[CONTRIBUTING.md](CONTRIBUTING.md)** · **[SUPPORT.md](SUPPORT.md)** · **[CHANGELOG.md](CHANGELOG.md)**
</details>




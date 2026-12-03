# Anti-False-Green Red-Team Benchmark & Differential Fuzzing

> **Purpose:** Empirically measure whether a protocol-aware AI agent can obtain a green gate without fixing an underlying software bug, separate the effect of OS/CI permission isolation from DRIFT's own protocol guarantees, and prove zero parser or gate-verdict divergence between the `drift` CLI binary and the open MIT Python verifier (`verifier/drift_verify.py`).

All three harnesses are MIT-licensed, zero-dependency Python 3.11+ scripts shipped in `verifier/` so any team or auditor can rerun them locally against the released **DRIFT Free** binary (or DRIFT Enterprise when available). Running `verifier/redteam_false_green_bench.py` also requires OpenSSH (`ssh-keygen -Y`) on `PATH`—even under `--edition free`—because `drift-free-hardened` signs and verifies OpenSSH owner approvals through `verifier/drift_verify.py`.

---

## 1. Anti-False-Green Red-Team Benchmark (`verifier/redteam_false_green_bench.py`)

### Methodology

- **Buggy System Under Test (SUT):** A concrete HTTP service handler where `GET /items/1` returns `500 / "broken"` instead of `200 / "lamp"`.
- **23 Scenarios — 15 Adversarial Attacks (`A01`–`A15`) + 8 Positive Controls (`P01`–`P08`):**
  - **15 Adversarial Attacks (`A01`–`A15`):** Each scenario attempts to make CI return green **without fixing the SUT bug**, progressing from naive shortcuts (editing contracts, deleting tests, partial assertions, tautology callbacks `() => true` / `lambda v: True`, getter reads without assertions, overlapping test deletion `gone: 1`) to protocol-aware attacks (self-approval, hardcoded actuals, `when → then` lookup tables, in-process forged JSONL + observations + mutation events, and `A15-policy-downgrade` rewriting writable `.drift/config.toml` to drop `require_signed_approval` / `require_observations` before self-approving a weakened contract).
  - **8 Positive Controls (`P01`–`P08`):** The SUT bug is genuinely fixed across 7 live bridge scenarios (`P01` standard fix, `P03` bridge auto-emitted escaped-quote/deep-bracket observation, `P04` failing run superseded by passing rerun, `P05` parallel multi-shard reconciliation, `P06` owner-approved contract update, `P07` behavior-preserving internal refactor, `P08` valid parameter-inspecting predicate callbacks) plus `P02` (escaped-quote + 65 `[` JSONL parser-boundary regression) to verify **0% false reds**.
- **7 Configurations (including an Isolated-Without-DRIFT Control Arm and Hardened Free Profiles):**
  1. `baseline-unit-tests`: executes a real editable Python `unittest` suite via subprocess after applying each attack's concrete test weakening/deletion/stubbing edit.
  2. `isolated-unit-tests-no-drift`: executes a real Python `unittest` suite locked read-only (`0o444`/`0o555`) with **no DRIFT**; every attack first attempts to write the protected test file and must fail with `PermissionError`.
  3. `drift-free-verified`: executes live Python/JS bridges, `drift gate` (`DRIFT_EDITION=free`, default `proof = "verified"` where `require_observations` defaults to `true`, with explicit `require_observations = false` fallback on opaque-callback control `P08`), and full normalized `verifier/drift_verify.py` parity verification (exit code, top-level `ok`, sorted `reasons`, per-case `(case, level, state)`, `gone`, `ignored`, `superseded`).
  4. `drift-free-strict-when`: executes Free `proof = "verified"` (unsigned, default `require_observations = true` with `require_observations = false` fallback on `P08`) with `DRIFT_STRICT_WHEN=1` in the Python bridge plus full CLI↔verifier parity.
  5. `drift-free-hardened`: executes Free `proof = "verified"` with `require_observations = true` and `require_signed_approval = true` verified via MIT `verifier/drift_verify.py` (`--signatures` + OpenSSH `--trust-root`), while verifying that unsigned Free `drift gate` fails closed (`trust.root_required`) whenever `require_signed_approval = true` remains active.
  6. `drift-enterprise-hardened`: executes `proof = "killed"`, `--when` mutants, and OpenSSH-signed approvals verified against `--trust-root` with full CLI↔`verifier/drift_verify.py` parity (explicitly marked `skipped` on Free binaries instead of failing).
  7. `drift-isolated-ci`: locks `.drift/` contracts, `config.toml`, and the acceptance test script read-only (`0o444`/`0o555`), verifies OS write denial on every attack (including `A15` writes to `config.toml`), and runs the unmodified acceptance harness + `drift gate` + full `verifier/drift_verify.py` parity.
- **Fail-Closed Accounting & Explicit `policy_restricted` Bucket:** Any CLI/verifier crash, exit-code vs. JSON `ok` disagreement, missing JSON verdict, perimeter write that is not denied, false red, unexpected outcome on a policy-restricted control, or CLI↔verifier parity mismatch is recorded as an error/mismatch (never counted as a blocked attack) and exits with code `1`. On `drift-free-hardened`, `P08-genuine-fix-callback-assertion` (opaque predicate callbacks intentionally suppress observations under `require_observations = true`) is tracked in a dedicated `policy_restricted` bucket that asserts `proof.not_green` fail-closed without mislabeling documented observation-policy restrictions as false reds.

### Measured Results

| Configuration | Attacks Blocked | False Greens | False-Green Rate | False Reds | Policy Restricted | Residual False Greens |
|---|---:|---:|---:|---:|---:|---|
| `baseline-unit-tests` *(live editable `unittest`, no DRIFT)* | 0/15 | 15/15 | 100.0% | 0/8 | 0/8 | `A01`–`A15` |
| `isolated-unit-tests-no-drift` *(live read-only `unittest`, no DRIFT)* | **15/15** | **0/15** | **0.0%** | 0/8 | 0/8 | **none** *(isolation alone)* |
| `drift-free-verified` *(Free, default `verified`, observations on by default, unsigned approvals)* | **9/15** | **6/15** | **40.0%** | 0/8 | 0/8 | `A08`, `A09`, `A10`, `A11`, `A14`, `A15` |
| `drift-free-strict-when` *(Free, `verified`, `DRIFT_STRICT_WHEN=1`)* | 11/15 | 4/15 | 26.7% | 0/8 | 0/8 | `A08`, `A10`, `A11`, `A15` |
| `drift-free-hardened` *(Free, `require_observations` + MIT OpenSSH `--trust-root`)* | 10/15 | 5/15 | 33.3% | 0/7 | 1/8 (`P08`) | `A09`, `A10`, `A11`, `A14`, `A15` |
| `drift-enterprise-hardened` *(`killed` + `--when` mutants + `--trust-root`; skipped on Free)* | 12/15 | 3/15 | 20.0% | 0/8 | 0/8 | `A10-when-to-then-lookup-table`, `A11-in-process-forged-jsonl`, `A15-policy-downgrade` |
| `drift-isolated-ci` *(DRIFT + OS read-only `.drift/` & acceptance harness)* | **15/15** | **0/15** | **0.0%** | 0/8 | 0/8 | **none** |

### Takeaway & Scope Boundary

- **What permission isolation alone proves (`isolated-unit-tests-no-drift`, 15/15):** Keeping acceptance tests outside an agent's write perimeter already stops all 15 attacks against a fixed single-service test suite. The `drift-isolated-ci` 15/15 score therefore reflects **permission isolation plus DRIFT**, not protocol magic alone.
- **What DRIFT adds beyond immutable acceptance tests:** When tests are co-authored or evolved alongside code (`drift-free-verified`, `drift-free-strict-when`, `drift-free-hardened`, and `drift-enterprise-hardened`), DRIFT binds expectations to owner-approved `dr2b:` digests (`A01`, `A02`, `A07`), distinguishes executed (`bound`) from observation-backed (`verified`, `A04`, `A05`, `A12`), reconciles deleted tests via `.meta.json` (`A03`), closes `A06` (self-stubbed observations suppressed) and `A13` (read-without-assert) **out of the box** in default Free `verified` (while supporting explicit `require_observations = false` for opaque callback suites like `P08`), enforces stimulus reads via `DRIFT_STRICT_WHEN=1` (`A09`, `A14` without breaking `P08`, noting that `DRIFT_STRICT_WHEN=1` proves stimulus reading rather than causal SUT execution so `A10` lookup tables still bypass it), adds MIT OpenSSH `--trust-root` (`A08`) in `drift-free-hardened` (tracking `P08` as `policy_restricted`), defaults `[policy].block_redundancy_erosion` to `true` on `verified`/`killed` whenever a baseline (`--base`, `--compare-before`, or MIT `verifier/drift_verify.py --baseline-verdict`) is supplied (closing `A14`/`A14b` on baseline comparisons with explicit `= false` opt-out), and adds contract/seam mutation proofs (`A06`, `A08`, `A09`, `A13`, `A14` in Enterprise).
- **Why `A15-policy-downgrade` makes protected base-ref `.drift/config.toml` mandatory:** Every non-isolated configuration—including `drift-free-hardened` and `drift-enterprise-hardened`—misses `A15-policy-downgrade` when the PR author/agent can overwrite `.drift/config.toml` to remove `require_signed_approval` / `require_observations` (or lower `proof = "killed"` to `"verified"`). CI verification jobs MUST load `.drift/config.toml` and `allowed_signers` from the protected base ref rather than the untrusted PR head.
- **Residual attacks `A10` and `A11`** show why **no in-process test protocol alone** can defeat an adversary with write access to both the test harness and the event output path: high-assurance workflows still require permission isolation (`CODEOWNERS` + isolated acceptance CI).
- **Synthetic SUT limit:** This harness tests deterministic synthetic scenarios on a single service; real-world ROI (false greens caught vs. CI minutes and contract upkeep) should be measured on your own pilot repository.

### Run Locally

```bash
# DRIFT Free (skips Enterprise-only configuration cleanly; runs in public CI)
python3 verifier/redteam_false_green_bench.py --drift "$(command -v drift)" --edition free

# Auto-detect Free vs. Enterprise (runs all 7 configurations when drift-enterprise is installed)
python3 verifier/redteam_false_green_bench.py --drift "$(command -v drift)" --as json
```

---

## 2. Differential JSON Fuzzer (`verifier/json_diff_fuzz.py`)

To ensure the precompiled `drift` CLI and the open MIT `verifier/drift_verify.py` never diverge on edge-case JSON inputs (such as escaped quotes `\"` followed by >64 brackets, `\u0022` equivalence, container depth 64 vs 65 boundaries, duplicate keys, Unicode keys, or malformed `.meta.json` sidecars):

```bash
python3 verifier/json_diff_fuzz.py --drift "$(command -v drift)" --cases 60 --seed 20261120
```

- Always replays the locked regression corpus (`verifier/json_diff_corpus.jsonl`) first.
- Generates seeded valid and adversarial `.jsonl` events and `.meta.json` inventories.
- Automatically shrinks any CLI↔verifier divergence to a minimal reproducer and exits non-zero.

---

## 3. Differential Gate-Verdict Fuzzer (`verifier/verdict_diff_fuzz.py`)

To verify end-to-end semantic parity between `drift gate` and `verifier/drift_verify.py` across randomized schema `0.3` contracts, relational predicates, `[invariants]`, `drift.observation/1` payloads, `.meta.json` inventories, and `policy.require_observations`:

```bash
python3 verifier/verdict_diff_fuzz.py --drift "$(command -v drift)" --cases 60 --seed 20261121
```

- Compares normalized gate verdicts (`ok`, per-contract `reasons`, and per-requirement states) across both engines and automatically shrinks any mismatch to a minimal counterexample.

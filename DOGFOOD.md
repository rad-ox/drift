# DRIFT Assurance — Public Dogfooding & Blind-Spot Ledger

This ledger records real defect classes discovered while dogfooding **DRIFT Assurance** (`rad-ox/drift`) on its own adoption surface, companions, and release pipeline. Every entry names the blind spot, which tool in the `rad-ox` Assurance Suite (**DRIFT**, **Countergreen**, **Assertide**, **Tarebeam**) should have intercepted it, and the permanent automated gate installed to keep the class closed.

---

## Defect Classes & Permanent Gates

| Class | Blind Spot Found | Should Have Been Caught By | Permanent Gate Installed |
|---|---|---|---|
| **D1** | **Unrunnable quickstart docs:** `README.md` paired `profile = "http-json@1"` with undeclared `then.name = "lamp"` (`DR-E101`) and conflated `drift run --junit` (`bound`) with `pytest` without `--junitxml=...` and bridge-backed `verified` proofs. | **Assertide** (doc claim admissibility against cold execution) + **DRIFT** (executable contract quickstart proof) | `scripts/readme_quickstart_test.py` — extracts the literal TOML and shell recipes from `README.md`, executes cold `drift start`/`fmt`/`check`/`approve`, and proves both positive (`lamp` → `verified`) and negative (`lamp` → `desk` → `red`) parity across CLI and MIT verifier. |
| **D2** | **False-green Base-Tests Replay edges:** `drift_base_replay.py` missed zero-test outputs (`Ran 0 tests`, TAP `# tests 0` / `# pass 0` + `# skipped 0`, `no tests ran`, Go `[no tests to run]`), skipped zero-test checks on head-on-head runs, collapsed deterministic `failed_base` and `timeout` into `flaky_base`, lacked explicit execution counts, and merged `max_targets` with `max_files_per_runner`. | **Countergreen** (green-PR negative-case adequacy) + **DRIFT** (boundary proof cases on companion runners) | `scripts/drift_base_replay_test.py` — negative tests for every zero-test runner signature, head-on-head zero-test blocking (`executed_files == 0`), distinct `failed_base` / `flaky_base` / `timeout` / `base_unchecked` states, versioned cache invalidation, and separated `max_targets` vs `max_files_per_runner` buckets. |
| **D3** | **JUnit Ratchet duplicate-ID & `status=` bypasses:** Worst-state reduction turned `base: A passed + A skipped + B passed` → `head: B passed` into a false green (treating `A` as `skipped` and dropping it from protected passing IDs), missed `2→1` passing cardinality drops, and treated `<testcase status="failed|error|skipped"/>` without child tags as `passed`. | **Countergreen** (plausible-wrong-implementation audit on XML inventory logic) + **DRIFT** (ratchet negative invariants) | `scripts/drift_junit_ratchet_test.py` & `scripts/drift_junit_ratchet_waivers_test.py` — multiset per-ID tracking, mixed-collision and `2→1` cardinality-drop blocking (`junit.tests_cardinality_dropped`), `status=` attribute enforcement, and deterministic candidate rename suggestions. |
| **D4** | **Simulated demo checks & non-isolated Scenario 2:** `scripts/drift_demo.py` hardcoded `naive_pass_2 = True` / `naive_pass_3 = True` instead of running real test processes, and recycled Scenario 1's incomplete event in Scenario 2 instead of proving an isolated `DR-E601` (`contract.approval.stale`) block. | **Assertide** (claim verification that demo runner verdicts come from real executions) + **Countergreen** (oracle isolation check) | `scripts/drift_demo_test.py` — asserts four independent real `unittest` subprocesses, counterfactual `unittest` failure on the buggy SUT, and Scenario 2 failing exclusively on `contract.approval.stale` (`DR-E601`) with verified case state and zero `proof.not_green`. |
| **D5** | **Misleading receipt labels & missing `base-check-cmd` Action input:** `drift_sarif_receipt.py` labeled blobs as `replayed` even when overlay execution never ran and stamped `Passed` on zero-eligible-test replays; `action.yml` did not expose `base-check-cmd`. | **DRIFT** (receipt-state matrix contract) + **Countergreen** (consumer-facing Action/summary parity review) | `scripts/replay_receipt_matrix_test.py` & `scripts/public_action_test.py` — verifies `base-check-cmd` validation and wiring in `action.yml`, explicit `base check: <state>` rendering, `0 of N files executed (0 replayed)` on early aborts, and `No Eligible Tests` (never `Passed`) on zero-candidate replays. |
| **D7** | **Stale commit SHA pins with updated release labels:** `README.md` carried an older commit SHA on both Action `uses:` and `uvx --from git+...` references while displaying a newer release tag label; pre-tag pin checks only validated 40-hex syntax and missed `uvx` pins. | **Assertide** (release artifact claim check against published tag SHA) | `scripts/release_verify.py`, `scripts/release_preflight.py`, `scripts/bump_version.py`, and `scripts/release_pin_guard_test.py` — post-tag `--expected-sha <sha> --tag <tag>` guard rejecting stale or mismatched Action and `uvx` SHAs even when relabeled, without requiring self-referential pre-tag commits. |
| **D8** | **Suite routing ambiguity & documentation drift:** Readers and coding agents lacked a single decision matrix distinguishing when to reach for **DRIFT**, **Countergreen**, **Assertide**, **Keelpin**, **Riskweir**, or **Tarebeam**. | **Tarebeam** (paired skill-routing & trace evaluation across the suite) + **DRIFT** (public surface alignment checks) | `README.md` six-question problem selector table, this `DOGFOOD.md` blind-spot ledger, and `scripts/docs_alignment_test.py` — keeping public surface docs concise, cross-linked, and free of stale versions or internal markers. |

---

## Reproducing All Permanent Gates Locally

Run the full set of regression suites backing `D1`–`D5`, `D7`, and `D8` from a repository checkout (after building `.build/drift` with `make cli`):

```bash
python3 -B -m unittest \
  scripts/readme_quickstart_test.py \
  scripts/drift_base_replay_test.py \
  scripts/drift_junit_ratchet_test.py \
  scripts/drift_junit_ratchet_waivers_test.py \
  scripts/drift_demo_test.py \
  scripts/replay_receipt_matrix_test.py \
  scripts/release_pin_guard_test.py \
  scripts/docs_alignment_test.py
```

And verify post-tag `README.md` Action and `uvx` SHA pins explicitly:

```bash
python3 -B scripts/release_verify.py \
  --check-readme-pins \
  --expected-sha d2aff4fa8940288695882c8cb00b2202f0602a4f \
  --tag v0.16.2 \
  README.md
```

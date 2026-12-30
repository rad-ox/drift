# Proof tiers and evidence

Read after test binding and before interpreting a gate or release report.
Use the effective edition and capabilities reported by the CLI.

## What the proof state means

Proof progresses through `missing` → `red` → `bound` → `verified` → `killed`
as evidence becomes available and passes stronger checks:

- **CI distribution vs local edition:** public `rad-ox/drift` GitHub Release
  binaries ship **Free (OSS Core)** only (`mutation_attest` / `drift mutants`
  and Pro/Enterprise commands are excluded). Custom CI/release workflows must
  probe the actual runner binary with `drift version --json` (`effective_edition`
  and `capabilities`, e.g. `"mutation_attest"`)—never `drift mutants --help`,
  which can exit `0` even under `DRIFT_EDITION=free`. Separate mechanism from
  policy: if the project's release policy requires `proof = "killed"`, fail
  closed on missing `mutation_attest` rather than silently downgrading; an OSS
  path (`verified`) is valid only when explicitly declared by project policy.

- `missing`: no admissible evidence for the case.
- `red`: the bound execution failed; diagnose the event rather than advancing.
- `bound`: an event is bound to the case, but the oracle is not yet verified.
- `verified`: check every `then` obligation against the observed evidence,
  including rejection and non-write obligations. A green test or an event
  receipt alone is not enough.
- `killed`: admissible mutation results demonstrate sensitivity to changes
  in contract assertions. This is not application-code mutation testing or
  adversarial code review.

Report the attained state and unmet obligations, not the requested threshold
as if it had already been reached. These are evidence states, not mandatory
steps: a first passing execution can bind or verify without a prior red run.

## Free — execute and explain

- Use `drift run --gate [--junit <file>] -- <cmd>` to run supported tests and
  gate fresh evidence. The optional runner argument ingests JUnit input;
  it does not select a gate output format.
- Use `drift gate .drift/contracts --events <dir> --explain`. Inspect
  `unverified_surface` and `oracle_discrimination`; `deferred` and `waived`
  cases remain unverified. Carry all claim limits into the handoff.
- Use `drift eval` to evaluate recorded observations and
  `drift bridge certify` to check a bridge's supported observation path.
  Neither replaces gating the actual test run.
- Use `drift events prune [<dir>] [--keep-current --apply]` (dry-run by default)
  to reclaim unreferenced completed v2 event generations while keeping active,
  current, and attested runs intact.
- Use `drift release-status [<dir>] --env <env> [--commit <sha>] [--profile <name>] [--events DIR] [--evidence-in FILE]... [--json]`
  to classify each applicable obligation as `verified`, `missing`, or
  `uncomparable` for that exact `(commit, profile, env)` context, with
  `owner_decision: null`, `action_authority: "none"`, and exact rerun commands.
  Missing or cross-environment evidence never implies deploy readiness.
- For independent evidence binding, supply `--subject-root`,
  `--base-profiles`, and `--strict-hex` where required. For integration locks,
  use the configured `--grant-lock` and `--pact-lock`; do not infer acceptance
  from the mere presence of a lock file.
- For an offline cross-check use the MIT verifier, `verifier/drift_verify.py`,
  with the same scope and admissible inputs. Preserve warnings and scope
  limitations in the result.

For CI test reports use `drift gate .drift/contracts --events <dir> --as junit`.


# Proof tiers and evidence

Read after test binding and before interpreting a gate or release report.
Use the effective edition and capabilities reported by the CLI.

## What the proof state means

Proof progresses through `missing` → `red` → `bound` → `verified` → `killed`
as evidence becomes available and passes stronger checks:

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
- For independent evidence binding, supply `--subject-root`,
  `--base-profiles`, and `--strict-hex` where required. For integration locks,
  use the configured `--grant-lock` and `--pact-lock`; do not infer acceptance
  from the mere presence of a lock file.
- For an offline cross-check use the MIT verifier, `verifier/drift_verify.py`,
  with the same scope and admissible inputs. Preserve warnings and scope
  limitations in the result.


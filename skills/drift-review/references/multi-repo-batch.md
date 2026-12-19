# Multi-repo batch review advisory

Read when presenting pending DRIFT reviews across multiple independent
repositories in one owner checkpoint (`owner_decision: null`,
`action_authority: "none"`).

## Boundaries (non-negotiable)

- **`drift` stays strictly per-repo:** each repository has its own `.drift/`,
  its own `review_snapshot.review_ref`, and its own seal command. External
  orchestrators may collect per-repo snapshots, never grant approval authority.
- **No wave digest or atomic cross-repo seal:** never invent an aggregate
  hash replacing native `review_ref` values, never treat multi-repo sealing as
  an atomic transaction, and never accept vague "approve the whole wave" prose
  without binding consent to the exact listed targets and refs.
- **Anti-rubber-stamping:** a bare table of digests hides what changed. Group
  rows by **delta class** (`identical-pattern` vs `divergent`) and explicitly
  expand every `divergent` row and every row with a pending `config_sha` before
  requesting consent.
- **`--expect-config` pins bytes only:** when `.drift/config.toml` is new or
  modified, present its policy/diff explicitly alongside the contract delta; a
  SHA-256 hash never proves owner comprehension.

## Building the index from live CLI outputs

For each repository, capture the exact guided snapshot (exit `1` is expected
when approval is missing or stale; stop on exit `2` or non-`DR-E601` blockers):

```sh
drift review <target> --detail guided --as json > "<out>/<repo>.review.json"
```

Read `review_snapshot.review_ref`, each contract's `dr2b`, open decisions,
`blocking_reasons`, `claim_limits`, and (when `.drift/config.toml` is pending)
its exact SHA-256 (`sha256:<hex>`).

## Presentation template

```markdown
### Multi-repo review index (<N> repos · <M> divergent · <K> pending config)

| repo | target | delta_class | dr2b | review_ref | config_sha | status |
|---|---|---|---|---|---|---|
| repo-a | .drift/contracts/a.toml | identical-pattern | dr2b:... | sha256:... | current | awaiting |
| repo-b | .drift/contracts/b.toml | divergent | dr2b:... | sha256:... | sha256:... | awaiting |
| repo-c | .drift/contracts/c.toml | blocked | dr2b:... | n/a | current | blocked (`DR-...`) |

#### Expanded deltas (mandatory for every `divergent` and pending-config row)
- **repo-b** (`divergent`, pending `.drift/config.toml` `sha256:...`):
  - Config policy diff: <summary/diff>
  - Contract delta & decisions: <affected cases, impacts, choices, claim_limits>
```

## Guarded per-repo seal commands (run only after explicit current-turn consent)

```sh
# One independent command per explicitly approved repository:
(cd repo-a && drift approve --reviewed "<out>/repo-a.review.json" \
  --expect-review "sha256:<ref-a>" --by "<owner>")

(cd repo-b && drift approve --reviewed "<out>/repo-b.review.json" \
  --expect-review "sha256:<ref-b>" --expect-config "sha256:<cfg-b>" --by "<owner>")
```

- **Partial approval / cancellation:** execute only the explicitly approved
  repositories; leave unselected, blocked, or cancelled repositories untouched
  and report each repository's exact post-seal state (`current` / `waiting` /
  `blocked` / `cancelled`).
- **Stale input:** if any repository's contract or `.drift/config.toml` changes
  after snapshot capture, regenerate that repository's guided snapshot and
  request fresh consent; never reuse an earlier ref.

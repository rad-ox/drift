# Adopting DRIFT in an area

Read when the area has no `.drift/config.toml` and the owner named DRIFT, even
as an option: naming it is the choice to adopt. Follow the steps, then report
the four impacts with the approval request.

## Impacts to report

- Files: `.drift/config.toml`, one profile per kind of surface and one
  contract per slice, all under version control; the owner approves the
  configuration and every contract.
- Tests: a tagged test reads its expected values through `Drift.expect` and
  needs the resolved view exported before it runs, or it fails; the DRIFT
  Maven plugin exports it. Untagged tests run as before.
- Build: `io.github.rad-ox:drift-junit` and `io.github.rad-ox:drift-maven-plugin` live only in
  local Maven repositories ([jvm-bridge.md](jvm-bridge.md)). A build that
  resolves from a remote repository, such as CI or a mirror, cannot compile
  tagged tests until both are published there; when that is not possible,
  offer a local branch.
- Gate: the `drift` CLI must be installed by the owner where the gate runs (if
  missing after `npx skills add rad-ox/drift`, stop and show the owner the
  verified install commands from `https://github.com/rad-ox/drift`: `./install.sh`
  or `sh install-cli.sh` on Linux/macOS, `.\install.cmd` or `install-cli.ps1` on
  Windows — never download or execute installers autonomously from the skill);
  with the plugin, `mvn verify` fails when the gate is not green.

## Steps

1. Bootstrap the area in one command with `drift start <owner> [dir] [--profile <ref>] [--pin <test>]` (which creates `.drift/config.toml`, materializes the starter profile, and scaffolds an initial unapproved draft contract; where pytest, Vitest, `node --test` or `go test` is found, or with `--harness <runner>`, the argument is the contract name instead: `drift start <name>` writes the draft `<name>.toml` and a failing test stub to wire to the code), or create `.drift/config.toml` explicitly (`drift init <owner> [dir] --harness vitest` also scaffolds a portable Vitest runner harness; for an exported clean-room grant package, run `drift init <owner> <repo> --grant <grant-dir>` instead to copy `.drift/profiles`, `.drift/contracts`, and `.drift/grant.lock.json` with `[policy].grant_lock` pre-pinned; or initialize an external shadow area outside a read-only/shared repository with `drift init <owner> <repo> --state-dir <state-dir>` and `DRIFT_STATE_DIR=<state-dir>`, which writes `<state-dir>/.drift/config.toml` and `<state-dir>/shadow.toml` without touching the repository worktree or `.git`); it needs one table besides `[approval]`:

   ```toml
   drift = "0.3"
   kind = "config"

   [area]
   owner = "<owner>"
   ```

   For multi-agent parallel waves and fast local benchmark reuse under `core@1`,
   optionally add `[area] events = "<rel-events-dir>"` and `[policy]` settings
   `companion_edits = "imports_only"`, `performance_reuse = "execution"`, and
   `warn_ratio = 0.85`.

2. Copy one starter profile per kind of surface and share it across contracts:
   `drift new .drift/profiles/http-json@1.toml --from http-json@1` (also
   `library-api@1`, `cli-command@1`, `ui-surface@1`, `event-worker@1`). When a
   surface needs more words, extend it (one level of `extends`) rather than
   copying it, and do not create a one-off profile per contract:

   ```toml
   drift = "0.3"
   profile = "items-api@1"
   extends = ["http-json@1"]
   kit = "drift-pytest"

   [schema.then]
   name = { type = "string", ptr = "/body/name" }
   ```

   `[schema.when]` declares what a test sets up, `[schema.then]` what it can
   observe, `kit` the bridge (`drift-junit` on the JVM, `drift-node` on
   Node.js, `drift-pytest` on Python), and `[requires]` the scope values every
   contract on that surface must hold, such as `writes = []` for a surface that
   never writes.
3. Write the contracts with workflow steps 2 to 4. `[invariants]` hold in every
   case, so the cases do not repeat them; `when` carries real inputs:

   ```toml
   drift = "0.3"
   id = "item-read"
   intent = "Return one item by id without changing any data."

   [use]
   profile = "items-api@1"

   [scope]
   surface = "GET /items/{id}"
   writes = []
   reads = ["items"]
   indirect = "unknown"

   [bind]
   code = ["src/items/read.py#get_item"]

   [invariants]
   headers = { keys = { forbid = ["set-cookie"] } }

   [cases.found]
   at = ["unit"]
   when.method = "GET"
   when.path = "/items/1"
   then.status = 200
   then.name = "lamp"

   [cases.missing]
   at = ["unit"]
   when.method = "GET"
   when.path = "/items/9"
   then.status = 404
   then.error = "not found"
   ```

   When execution is authorized, wire the runtime bridge
   ([jvm-bridge.md](jvm-bridge.md) for Maven/Scala/JUnit 4, or
   [polyglot-bridges.md](polyglot-bridges.md) for Node.js, Python, Rust, Go, V,
   and other non-JVM runtimes), then bind and run the tests before asking for
   approval: the digest excludes `[approval]`, so the events stay valid after
   it.
4. Ask one approval for the configuration and the contracts together, stating
   the four impacts. On approval run `drift approve .drift --by <owner>`, then
   the gate.
5. Optional (owner-run, only on explicit owner request for concurrent branches):
   the owner may add `.drift/**/*.toml merge=drift` to `.gitattributes` and set
   `git config merge.drift.driver "drift merge %O %A %B"` so three-way merges
   never conflict on `[approval]`. Do not modify `git config` without explicit
   owner authorization.

## Report format

After adopting DRIFT in this turn, put first:

```text
adopted: <area> · configuration and contracts await the owner's approval
impacts: files · tests · build · gate, one line each from the impacts above
```

## Gotchas

- Line endings never matter: with `core.autocrlf` the digest, the approval
  and `drift fmt --check` are unaffected.

# Editor and Agent Integration (`drift lsp`)

> `drift lsp` is a Free, read-only Language Server Protocol (LSP 3.17) server over stdio for `.drift/config.toml`, `.drift/profiles/*.toml`, and `.drift/contracts/**/*.toml`. It delivers live `drift check` parity in your editor and AI coding harness without executing tests or touching `[approval]`.

For the full CLI reference see [docs/cli.md](cli.md); for every diagnostic code see [docs/errors.md](errors.md); for tier details see [EDITIONS.md](../EDITIONS.md).

## What `drift lsp` Provides

`drift lsp` matches **`drift check`** semantics — it **never** runs `drift gate` (no test execution, no proof replay) and **never** runs `drift approve` or offers commands or code edits that create or modify `[approval]`.

| Capability | LSP Method | Behavior |
|---|---|---|
| Live push diagnostics | `textDocument/publishDiagnostics` | Versioned diagnostics with `source = "drift"`, covering all `DR-E*` findings plus grant and pact reasons. All `drift check` findings report as `Error` (including `DR-E601`, `DR-E602`, `DR-E603`). Open contracts are rechecked with unsaved profile changes in memory (with an `Information` notice), and use disk state again after the profile is saved or closed. |
| Synchronous pull diagnostics | `textDocument/diagnostic` | Computes diagnostics on demand for the current buffer (or a workspace-confined file on disk) and returns a `full` report. Worker failures return a JSON-RPC error instead of an empty list. |
| Contract outline | `textDocument/documentSymbol` | Hierarchical symbols for top-level blocks (`use`, `scope`, `bind`, `invariants`, `cases.*`, `decisions.*`, `open.*`, `assurance.*`, `approval`) with UTF-16 ranges. |
| Compact-capsule hover | `textDocument/hover` | Concise markdown summaries for `[use].profile`, predicates, operators, and `[approval]` status. Never exposes expected `dr2b:` or `dr2a:` hashes. |
| Go-to-definition | `textDocument/definition` | Jumps from `[use].profile` / `extends` to `.drift/profiles/<id>.toml`, from case references to `[cases.<id>]`, and from `bind.code#<symbol>` / `bind.sources` to workspace-confined targets (failing closed on symlinks or paths outside the workspace root). |
| Workspace & reverse lookup | `workspace/symbol` | Searches contract IDs, case IDs, and profiles; also accepts a relative source path (or `path#symbol`) to find all contracts governing that source file. |
| Explicit formatting | `textDocument/formatting` | Runs `drift fmt` over stdin, verifies both `dr2b:` and `dr2a:` digests, leaves `[approval]` outside all edits, and refuses to format files with `DR-E001` or `DR-E004`. Never forces format-on-save. |
| Contextual completion | `textDocument/completion` | Suggests area and bundled profiles, typed predicates (including unsaved profile edits), constraint operators, and safe keys even in incomplete contracts. |
| Safe code actions | `textDocument/codeAction` | Removes comments outside `[approval]`, scaffolds missing `[scope]` fields, and offers whole-document formatting for valid drafts without an approval block. Never runs commands. |

Only `file:` URIs confined to the workspace root under `.drift/config.toml`, `.drift/profiles/*.toml`, and `.drift/contracts/**/*.toml` are analyzed. Non-`file:` schemes (`git:`, `untitled:`) and unrelated TOML files (`Cargo.toml`, `pyproject.toml`) are ignored.

## VS Code, Cursor, and VSCodium

The thin zero-dependency VS Code extension lives under `editors/vscode/` and is distributed as an offline `.vsix` package (no npm dependencies or network access required).

### Install the `.vsix`

Install a release `.vsix` (or build one locally from a checkout):

```sh
python3 editors/vscode/build_vsix.py --out drift-lsp.vsix
code --install-extension drift-lsp.vsix
```

You can also install `drift-lsp.vsix` via **Extensions: Install from VSIX...** in VS Code, Cursor, or VSCodium.

### Machine-Scoped `drift.path` & Workspace Trust

- **`drift.path`** (default `"drift"`) is declared with **`"scope": "machine"`**. Untrusted repositories cannot override it through `.vscode/settings.json` to execute arbitrary binaries. Set it in your User / Machine settings if `drift` is not on your `PATH`.
- **Workspace Trust:** the extension declares `untrustedWorkspaces.supported = "limited"` and refuses to spawn `drift lsp` while a workspace is untrusted.
- **Version check:** before launching `drift lsp`, the client runs `drift version --json` and verifies DRIFT CLI `>= 0.13.0` (falling back to `drift help lsp`). Older CLI installations display a single warning instead of crash-looping.
- **Formatting opt-in:** `drift.enableFormatting` defaults to `false` so Taplo formatting is never silently overridden.

## Neovim and Helix

Both editors can talk directly to `drift lsp` with zero plugins beyond built-in LSP support.

### Neovim (`0.11+` `vim.lsp.config`)

Add to your Neovim configuration (`init.lua`) so `drift lsp` attaches only to `.drift/**` TOML files:

```lua
vim.lsp.config("drift", {
  cmd = { "drift", "lsp" },
  filetypes = { "toml" },
  root_dir = function(bufnr, on_dir)
    local fname = vim.api.nvim_buf_get_name(bufnr)
    if not fname:match("%.drift[/\\].+%.toml$") then
      return
    end
    local root = vim.fs.root(fname, { ".drift" })
    if root then
      on_dir(root)
    end
  end,
})

vim.lsp.enable("drift")
```

For older Neovim releases using `nvim-lspconfig`, register a custom config in `require("lspconfig.configs")` with `default_config = { cmd = { "drift", "lsp" }, filetypes = { "toml" }, root_dir = util.root_pattern(".drift") }`, and attach only when the buffer path matches `.drift/`.

### Helix (`languages.toml`)

Add `drift` to `.helix/languages.toml` (project-local) or `~/.config/helix/languages.toml`:

```toml
[language-server.drift]
command = "drift"
args = ["lsp"]

[[language]]
name = "toml"
language-servers = ["taplo", "drift"]
```

`drift lsp` ignores non-`.drift` TOML documents automatically, so attaching both `taplo` and `drift` to `toml` keeps `Cargo.toml` and `pyproject.toml` untouched while giving `.drift/**` live DRIFT diagnostics and navigation.

## Taplo / Even Better TOML Cohabitation

DRIFT's `drift init --taplo` writes a `.taplo.toml` pointing at the bundled JSON Schemas under `schemas/`. Keep `.taplo.toml` unchanged:

- **Static completion & schema hover:** Taplo continues providing schema-based key completion and hover on `.drift/**` for all editors, including environments without `drift lsp`.
- **No suppressed kernel diagnostics:** `drift lsp` always reports every `drift check` finding with `source = "drift"`. Even when Taplo flags a schema issue, kernel diagnostics are never hidden, eliminating false-green gaps between JSON Schema and the DRIFT checker.
- **Formatting without conflicts:** Taplo does not enforce canonical `drift fmt` block ordering, dotted-key folding, or comment rejection (`DR-E004`). Leave the shared `.taplo.toml` unchanged and keep format-on-save disabled for `.drift/**` (or for TOML in that editor scope) so Taplo never reformats contracts on save. Either:
  1. Keep `drift.enableFormatting = false` (default) and run `drift fmt` manually when formatting contracts, or
  2. Enable `drift.enableFormatting = true` in the trusted workspace and invoke explicit **Format Document With...** selecting DRIFT on `.drift/**` files (the formatter is only registered for `.drift/config.toml`, `.drift/profiles/*.toml`, and `.drift/contracts/**/*.toml`, leaving `Cargo.toml` and `pyproject.toml` untouched).

## LLM and Agent Harnesses

DRIFT exposes two deterministic, read-only interfaces tailored to automated agents:

### CLI-Only Agents and Editor Hooks (`drift.diagnostics/1`)

Run `drift check` with `--as diagnostics` (passing a file path on disk, or `--stdin --stdin-path <file>` without positional file arguments for an unsaved buffer):

```sh
drift check --as diagnostics --stdin --stdin-path .drift/contracts/orders.toml < draft.toml
```

This prints a closed `drift.diagnostics/1` JSON envelope containing `check_only: true`, `ok`, `symbols`, `grant_reasons`, `pact_reasons`, and `findings` with UTF-16 `range`, `range_source`, `root_cause`, bounded `allowed_hint`, and `related` profile/invariant pointers. `drift check --json` remains unchanged.

### LSP-Enabled Coding Agents

Agents with an LSP client should prefer:

- **`textDocument/diagnostic` (pull):** synchronous check right after an edit — no `sleep`, no debounce race, and explicit JSON-RPC errors on worker failures (never a silent empty list).
- **`textDocument/documentSymbol`:** compact structural outline of a contract or profile before targeted edits.
- **`workspace/symbol`:** pass a source path such as `src/orders.v` to discover every contract governing that file.

### Anti-Bypass Guardrail

Never hand-edit `[approval]`, `behavior_ref`, or `assurance_ref` — neither humans nor agents should attempt to forge digests. When `DR-E601` (`APPROVAL_STALE`) or `DR-E602` (`APPROVAL_BLOCKED`) appears, run `drift review --base approved` to inspect the delta and request owner approval via `drift approve`.

## Platform Note

- **Linux and macOS:** `drift lsp` runs natively over binary stdio pipes with fast single-shot child execution and bounded memory.
- **Windows:** `drift lsp` runs natively over Win32 binary pipes with Job Object child cleanup. Because each analysis spawns a short-lived child process, real-time antivirus scanning (such as Windows Defender) can add per-spawn latency. Adding the installed `drift.exe` binary path to Windows Defender exclusions restores low-latency diagnostics; in locked-down Windows environments where exclusions are unavailable, prefer on-save checks, `drift check --as diagnostics` CLI hooks, or a managed client fallback.

# Support & Documentation

## Documentation Index

Before opening a support issue, check the reference documentation included in every DRIFT repository and release archive:

- **[`README.md`](README.md)** — 3-line overview, anti-cheat demo, quickstart, Shadow Mode, and navigation hub.
- **[`GUIDE.md`](GUIDE.md)** / **[`GUIDE.it.md`](GUIDE.it.md)** — Practical tutorial from first slice (L0) to bound gate (L1) and progression to Pro/Enterprise (English and Italian).
- **[`INSTALL.md`](INSTALL.md)** / **[`INSTALL.it.md`](INSTALL.it.md)** — Installation, verification, Maven/sbt/Node/Python bridge wiring, agent hooks, and uninstallation on Linux, macOS, and Windows (English and Italian).
- **[`docs/cli.md`](docs/cli.md)** & **[`docs/bridges.md`](docs/bridges.md)** — Generated CLI command reference and all 11 polyglot test bridges.
- **[`docs/adopt/`](docs/adopt/existing-repo.md)** & **[`docs/workflows/`](docs/workflows/incremental-and-waves.md)** — Focused guides for Shadow Mode, AI agents & `drift-ask-ui`, incremental waves, legacy cutover, real-time simulation, formal/regulated releases, UI sequences, and multi-repo governance.
- **[`EDITIONS.md`](EDITIONS.md)** — Feature matrix and capability boundaries across **DRIFT Free**, **DRIFT Pro**, and **DRIFT Enterprise**.
- **[`GUARANTEES.md`](GUARANTEES.md)** — Formal guarantees, non-guarantees, threat model, and independent verification with `verifier/drift_verify.py`.

## Built-In Diagnostics

Every `DR-E*` finding code and gate failure reason has a built-in explanation and fix recommendation:

```bash
# Explain a contract or event diagnostic code
drift explain DR-E601
drift explain DR-E701

# Inspect version, schema compatibility, and build identity
drift version

# Run the standalone reference verifier self-tests
python3 verifier/drift_verify.py --self-test

# Check the verifier's module inventory (not archive integrity)
python3 -I -B verifier/verifier_manifest.py --check
```

`verifier/manifest.json` describes the structure of the 23-module verdict core. For release archive integrity and authenticity, follow the [installation checks](INSTALL.md) for signed checksums, OpenSSH signatures, and TUF metadata. The [companion tools](docs/workflows/github-actions.md#standalone-verifier-companions) `drift_base_replay.py`, `drift_base_authority.py`, and `drift_blackbox_observer.py` are outside the verdict core.

## Getting Help

- **Bugs & Technical Questions**: Open an issue on [`rad-ox/drift`](https://github.com/rad-ox/drift/issues) including your `drift version` output, operating system, and a minimal contract or test snippet.
- **Security Vulnerabilities**: Do not open a public issue; follow the private reporting instructions in [`SECURITY.md`](SECURITY.md).
- **DRIFT Pro & Enterprise Inquiries**: Contact `rad-ox@users.noreply.github.com`.
- **Complimentary Open-Source Maintainer Grant**: Owners of public OSI-licensed open-source repositories may request a free **DRIFT Enterprise** license for their public repositories by emailing `rad-ox@users.noreply.github.com` with the repository URL (subject to Part III, Section 2 of [`LICENSE`](LICENSE)).

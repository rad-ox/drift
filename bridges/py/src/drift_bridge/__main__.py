"""CLI entrypoint for `python -m drift_bridge`."""
from __future__ import annotations

import sys

from . import drift as _drift

if __name__ == "__main__":
    raise SystemExit(_drift._checks.run_drift_cli(sys.argv[1:]))

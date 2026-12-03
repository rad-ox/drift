"""Compatibility shim exposing the DRIFT Python bridge as top-level `import drift`."""
from __future__ import annotations

import sys

from drift_bridge import drift as _impl

if __name__ == "__main__":
    raise SystemExit(_impl._checks.run_drift_cli(sys.argv[1:]))
sys.modules[__name__] = _impl

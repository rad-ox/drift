"""Zero-dependency MIT Python 3 test bridge for DRIFT 0.3 behaviour contracts."""
from __future__ import annotations

from .drift import (
    DriftContext,
    ThenView,
    build_stub,
    build_stub_variants,
    expand_domain,
    flush_all_inventories,
    mutation_depth,
    observe,
    reset_drift_cache,
    run_drift_case,
    select_files,
    should_run,
    verify_stub,
    with_mutation,
)

__all__ = [
    "DriftContext",
    "ThenView",
    "build_stub",
    "build_stub_variants",
    "expand_domain",
    "flush_all_inventories",
    "mutation_depth",
    "observe",
    "reset_drift_cache",
    "run_drift_case",
    "select_files",
    "should_run",
    "verify_stub",
    "with_mutation",
]

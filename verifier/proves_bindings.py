"""Shared `proves.toml` binding reader for integration and shadow runners."""

import tomllib
from pathlib import Path
from typing import Any, Callable


def read_proves_table(path: Path) -> dict[str, Any]:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def collect_proves_entries(
    entries: Any, label: str, validate: Callable[[object, str, str], None],
) -> list[tuple[str, str]]:
    if not isinstance(entries, list):
        raise ValueError(f"invalid proves list for {label}")
    pairs = []
    for entry in entries:
        contract, _, case = str(entry).partition(":")
        validate(entry, contract, case)
        pairs.append((contract, case))
    return sorted(set(pairs))

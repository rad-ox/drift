#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Lukasz Radkiewicz (rad-ox)
"""Normalize a gate verdict to the Action's area report format."""

import json
import pathlib
import sys


def main(argv: list[str]) -> int:
    src, dst, rc = pathlib.Path(argv[0]), pathlib.Path(argv[1]), int(argv[2])
    raw = src.read_text(encoding="utf-8") if src.is_file() else ""
    if not raw.strip():
        raise SystemExit(2)
    doc = json.loads(raw)
    if not isinstance(doc, dict) or not isinstance(doc.get("ok"), bool):
        raise SystemExit(2)
    if (rc == 0 and not doc["ok"]) or (rc == 1 and doc["ok"]):
        raise SystemExit(2)
    if isinstance(doc.get("contracts"), list):
        if not all(isinstance(c, dict) for c in doc["contracts"]):
            raise SystemExit(2)
        out = doc
    elif "contract" in doc or "id" in doc:
        out = {"ok": doc["ok"], "contracts": [doc]}
        if "drift" in doc:
            out["drift"] = doc["drift"]
    else:
        raise SystemExit(2)
    dst.write_text(json.dumps(out), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

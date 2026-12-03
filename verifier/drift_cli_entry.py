"""Console script entrypoint wrapper for `drift-verify`."""
from __future__ import annotations

import sys

import drift_verify


def main() -> int:
    return int(drift_verify.main(sys.argv[1:]))


if __name__ == "__main__":
    raise SystemExit(main())

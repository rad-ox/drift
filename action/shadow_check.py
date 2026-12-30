#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Lukasz Radkiewicz (rad-ox)
"""Resolve and check gate targets against the selected shadow state."""

import os
import pathlib
import sys
from collections.abc import Callable


def _is_rel_raw(raw: str) -> bool:
    if not raw or raw.startswith(("/", "\\")):
        return False
    if len(raw) >= 3 and raw[0].isalpha() and raw[1] == ":" and raw[2] in ("/", "\\"):
        return False
    return True


def _exists_local(raw: str, cur: str) -> bool:
    if cur and (pathlib.Path(cur).exists() or pathlib.Path(cur).is_symlink()):
        return True
    if _is_rel_raw(raw):
        rel = pathlib.Path.cwd() / raw
        if rel.exists() or rel.is_symlink():
            return True
    return False


def _eff_path(raw: str, cur: str, sd_root: pathlib.Path | None) -> str:
    if sd_root is not None and _is_rel_raw(raw) and not _exists_local(raw, cur):
        cand = sd_root / raw
        if cand.exists() or cand.is_symlink():
            return str(cand)
    return cur


def _chk_targets(
    roots: dict, label: str, eff_c: str, eff_cfg: str, eff_e: str,
    resolve_shadow_roots_impl: Callable[[pathlib.Path], dict], no_reg: str,
) -> None:
    os.environ.pop("DRIFT_STATE_DIR", None)
    os.environ["DRIFT_SHADOW_REGISTRY"] = no_reg

    def _one(cand: pathlib.Path) -> None:
        t_roots = resolve_shadow_roots_impl(cand.resolve())
        if t_roots.get("is_shadow") and (
            not roots.get("is_shadow") or t_roots["area_root"] != roots["area_root"]
        ):
            raise ValueError(
                f"target shadow root {t_roots['area_root']} disagrees with {label} {roots['area_root']}"
            )

    if eff_c:
        p = pathlib.Path(eff_c)
        if p.exists() or p.is_symlink():
            _one(p)
            if p.is_dir():
                for cf in sorted(p.glob("*.toml")):
                    if cf.exists() or cf.is_symlink():
                        _one(cf)

    if eff_cfg:
        p = pathlib.Path(eff_cfg)
        if p.exists() or p.is_symlink():
            _one(p)

    _RECEIPT_SUFFIXES = (
        ".model.json",
        ".security.json",
        ".formal.json",
        ".parity.json",
        ".migration.json",
        ".deployment.json",
        ".signal.json",
        ".study.json",
        ".evaluation.json",
        ".sim.json",
        ".composition.json",
        ".bundle.json",
        ".sig.json",
        ".snapshot.json",
    )

    if eff_e:
        p = pathlib.Path(eff_e)
        if p.exists() or p.is_symlink():
            _one(p)
            if p.is_dir():
                for sf in sorted(p.glob("*.jsonl")):
                    if sf.exists() or sf.is_symlink():
                        _one(sf)
                    mp = sf.with_suffix(".meta.json")
                    if mp.exists() or mp.is_symlink():
                        _one(mp)
                for ef in sorted(p.iterdir()):
                    if (
                        ef.name.endswith(_RECEIPT_SUFFIXES)
                        and not ef.is_dir()
                        and (ef.exists() or ef.is_symlink())
                    ):
                        _one(ef)
            elif p.name.endswith(".jsonl"):
                mp = p.with_suffix(".meta.json")
                if mp.exists() or mp.is_symlink():
                    _one(mp)


def main(argv: list[str]) -> int:
    sys.path.insert(0, argv[0])
    from drift_verify_subject import lookup_registered_shadow_py, resolve_shadow_roots_impl

    raw_c, cur_c, raw_cfg, cur_cfg, raw_ev, cur_ev = argv[1:7]
    env_sd = os.environ.get("DRIFT_STATE_DIR", "").strip()
    no_reg = str(pathlib.Path(argv[0]) / "__no_reg__")

    try:
        roots = None
        label = ""
        if env_sd:
            sd_p = pathlib.Path(env_sd)
            if not sd_p.is_dir():
                raise ValueError(f"no such shadow state directory: {env_sd}")
            roots = resolve_shadow_roots_impl(sd_p)
            label = "DRIFT_STATE_DIR"
        elif not _exists_local(raw_c, cur_c):
            reg = lookup_registered_shadow_py(pathlib.Path.cwd())
            if reg:
                reg_p = pathlib.Path(reg)
                roots = resolve_shadow_roots_impl(reg_p, reg)
                r_cwd = pathlib.Path.cwd().resolve()
                if roots.get("is_shadow") and not (
                    r_cwd.is_relative_to(roots["source_root"]) or r_cwd.is_relative_to(roots["area_root"])
                ):
                    raise ValueError(
                        f"registered shadow area ({reg_p}) is bound to {roots['source_root']}, not {r_cwd}"
                    )
                label = "registered shadow area"

        sd_root = roots["area_root"] if (roots and roots.get("is_shadow")) else None
        eff_c = _eff_path(raw_c, cur_c, sd_root)
        eff_cfg = _eff_path(raw_cfg, cur_cfg, sd_root)
        eff_ev = _eff_path(raw_ev, cur_ev, sd_root)
        if roots is not None:
            _chk_targets(roots, label, eff_c, eff_cfg, eff_ev, resolve_shadow_roots_impl, no_reg)

        vals = (str(sd_root) if sd_root is not None else "", eff_c, eff_cfg, eff_ev)
        for v in vals:
            if "\n" in v or "\r" in v or "\x00" in v:
                raise ValueError("control character in resolved shadow path")
        sys.stdout.buffer.write(("\n".join((*vals, "END")) + "\n").encode("utf-8"))
    except Exception as exc:
        sys.stderr.write(f"drift-action: {exc}\n")
        raise SystemExit(2) from exc
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

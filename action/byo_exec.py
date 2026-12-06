#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Lukasz Radkiewicz (rad-ox)
"""Verify the supplied CLI's identity and digest before running its gate."""

import hashlib
import hmac
import os
import re
import stat
import subprocess
import sys


op = os.path


def die(msg):
    sys.stderr.write(f"drift-action: byo-cli-path {msg}\n")
    raise SystemExit(2)


def main(argv: list[str]) -> int:
    path, exp, contracts, cfg, events = argv[:5]
    state_dir = argv[5] if len(argv) > 5 else ""

    if not op.isabs(path):
        die("must be an absolute path")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", exp):
        die("sha256 must be 64 hex chars")
    try:
        lst = os.lstat(path)
    except OSError as exc:
        die(f"stat failed: {exc}")
    if stat.S_ISLNK(lst.st_mode):
        die("refusing symlink")
    if not stat.S_ISREG(lst.st_mode):
        die("must be a regular file")
    if os.name != "nt" and not os.access(path, os.X_OK):
        die("is not executable")

    argv = [path, "gate", contracts, "--config", cfg, "--events", events, "--json"]
    if state_dir:
        argv.extend(["--state-dir", state_dir])
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes as wt

        k, vp = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.c_void_p
        for fn, at, rt in (
            ("GetFileAttributesW", [wt.LPCWSTR], wt.DWORD),
            ("CreateFileW", [wt.LPCWSTR, wt.DWORD, wt.DWORD, vp, wt.DWORD, wt.DWORD, vp], vp),
            ("GetFileType", [vp], wt.DWORD),
            ("ReadFile", [vp, vp, wt.DWORD, ctypes.POINTER(wt.DWORD), vp], wt.BOOL),
            ("GetFinalPathNameByHandleW", [vp, wt.LPWSTR, wt.DWORD, wt.DWORD], wt.DWORD),
            ("CloseHandle", [vp], wt.BOOL),
        ):
            getattr(k, fn).argtypes, getattr(k, fn).restype = at, rt
        norm = cur = op.normpath(path)
        while True:
            attrs = k.GetFileAttributesW(cur)
            if attrs == 0xFFFFFFFF or (attrs & 0x400):
                die(f"reparse-point or unreadable path: {cur}")
            par = op.dirname(cur)
            if par == cur:
                break
            cur = par
        hnd = k.CreateFileW(norm, 0x80000000, 0x00000001, None, 3, 0x00200080, None)
        if not hnd or hnd == vp(-1).value:
            die("cannot lock for verified execution")
        try:
            if k.GetFileType(hnd) != 1:
                die("not a disk file")
            buf = ctypes.create_unicode_buffer(32768)
            nlen = k.GetFinalPathNameByHandleW(hnd, buf, 32768, 0)
            if not nlen or nlen >= 32768:
                die("cannot resolve final path")
            fp = buf.value[4:] if buf.value.startswith("\\\\?\\") else buf.value
            if op.normcase(op.normpath(fp)) != op.normcase(norm):
                die("final target mismatch")
            h = hashlib.sha256()
            rbuf = ctypes.create_string_buffer(65536)
            nread = wt.DWORD(0)
            while True:
                if not k.ReadFile(hnd, rbuf, 65536, ctypes.byref(nread), None):
                    die("read failed")
                if nread.value == 0:
                    break
                h.update(rbuf.raw[:nread.value])
            if not hmac.compare_digest(h.hexdigest().lower(), exp.lower()):
                die("sha256 mismatch")
            return subprocess.run([fp, *argv[1:]], check=False).returncode
        finally:
            k.CloseHandle(hnd)

    if os.execve not in os.supports_fd:
        if path != op.normpath(path) or path != op.realpath(path):
            die("non-fdexec requires canonical symlink-free path")
        if os.geteuid() == 0:
            die("non-fdexec immutable check unavailable as root")
        cur = path
        while True:
            cst = os.lstat(cur)
            if stat.S_ISLNK(cst.st_mode) or cst.st_uid != 0 or (cst.st_mode & 0o022) or os.access(cur, os.W_OK):
                die(f"mutable or symlinked non-fdexec path: {cur}")
            par = op.dirname(cur)
            if par == cur:
                break
            cur = par

    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        die(f"open failed: {exc}")
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_ino != lst.st_ino or fst.st_dev != lst.st_dev:
            die("changed or not regular")
        h = hashlib.sha256()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
        if not hmac.compare_digest(h.hexdigest().lower(), exp.lower()):
            die("sha256 mismatch")
        if os.execve in os.supports_fd:
            os.lseek(fd, 0, os.SEEK_SET)
            os.set_inheritable(fd, True)
            try:
                os.execve(fd, argv, os.environ)
            except OSError as exc:
                die(f"exec failed: {exc}")
        lst2 = os.lstat(path)
        if stat.S_ISLNK(lst2.st_mode) or lst2.st_ino != fst.st_ino or lst2.st_dev != fst.st_dev:
            die("identity changed")
        return subprocess.run(argv, check=False).returncode
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

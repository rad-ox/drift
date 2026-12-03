"""Zero-dependency COBOL 85 copybook PIC parser and fixed-width record marshaler."""
from __future__ import annotations

from typing import Any


def _to_snake(name):
    o = []
    for i, c in enumerate(name):
        if "A" <= c <= "Z":
            if i > 0 and o and o[-1] != "_" and not ("A" <= name[i - 1] <= "Z"): o.append("_")
            o.append(c.lower())
        elif c.isalnum(): o.append(c.lower())
        elif c in "-./:" and o and o[-1] != "_": o.append("_")
    r = "".join(o).strip("_") or "field"
    return f"f_{r}" if r[0].isdigit() else r


def _parse_pic_spec(raw_pic):
    s = raw_pic.rstrip(".;").upper()
    sg = s.startswith("S")
    if sg: s = s[1:]
    id_, dd, al, av, i = 0, 0, 0, False, 0
    while i < len(s):
        c = s[i]
        if c in ("V", "."): av, i = True, i + 1; continue
        n = 1
        if i + 1 < len(s) and s[i + 1] == "(":
            e = s.find(")", i + 2)
            if e > i + 2 and s[i + 2 : e].isdigit(): n, i = int(s[i + 2 : e]), e + 1
            else: i += 1
        else: i += 1
        if c in ("X", "A", "N"): al += n
        elif c in ("9", "Z"):
            if av: dd += n
            else: id_ += n
    if id_ or dd: return {"kind": "decimal" if dd else "int", "byte_len": id_ + dd + int(sg), "digits": id_, "scale": dd, "signed": sg}
    return {"kind": "alpha", "byte_len": max(al, 1), "digits": 0, "scale": 0, "signed": False}


def parse_copybook_layout(copybook_text):
    lay, off = [], 0
    for rl in copybook_text.splitlines():
        ln = rl.rstrip()
        if len(ln) >= 7 and all(c.isdigit() or c == " " for c in ln[:6]):
            if ln[6] in ("*", "/", "D", "d"): continue
            ln = ln[7:72]
        if "*>" in ln: ln = ln.split("*>", 1)[0]
        tr = ln.strip().rstrip(".")
        if not tr or tr.startswith("*"): continue
        ps = tr.split()
        if len(ps) < 2 or not ps[0].isdigit(): continue
        lv, nm, up = int(ps[0]), ps[1], [p.upper() for p in ps]
        if lv in (1, 66, 77, 88) and "PIC" not in up and "PICTURE" not in up: continue
        pr = ""
        for idx in range(2, len(ps) - 1):
            if up[idx] in ("PIC", "PICTURE"):
                pr = ps[idx + 2] if up[idx + 1] == "IS" and idx + 2 < len(ps) else ps[idx + 1]; break
        if not pr: continue
        oc = next((int(ps[idx + 1]) for idx in range(2, len(ps) - 1) if up[idx] == "OCCURS" and ps[idx + 1].isdigit()), 1)
        inf = _parse_pic_spec(pr)
        if nm.upper() != "FILLER": lay.append({"name": nm, "key": _to_snake(nm), "offset": off, "occurs": oc, **inf})
        off += inf["byte_len"] * oc
    return lay


def _fmt_num(mag, blen, signed, neg):
    if signed:
        w = blen - 1
        return ("-" if neg else "+") + str(mag).zfill(w)[-w:]
    return str(mag).zfill(blen)[-blen:]


def marshal_record(layout, values):
    ch, off = [], 0
    for f in layout:
        ch.append(" " * max(0, f["offset"] - off))
        v, bl, kd, sg = values.get(f["key"], values.get(f["name"])), f["byte_len"], f["kind"], f["signed"]
        off = f["offset"] + bl
        if kd == "alpha": ch.append(("" if v is None else str(v))[:bl].ljust(bl, " "))
        elif kd == "int":
            iv = 0 if v is None else int(v)
            ch.append(_fmt_num(abs(iv) if sg else max(0, iv), bl, sg, iv < 0))
        else:
            fv = 0.0 if v is None else float(v)
            ch.append(_fmt_num(int(round(abs(fv) * (10 ** f["scale"]))), bl, sg, fv < 0))
    return "".join(ch)


def unmarshal_record(layout, raw_record):
    o = {}
    for f in layout:
        seg, kd = raw_record[f["offset"] : f["offset"] + f["byte_len"]].ljust(f["byte_len"], " "), f["kind"]
        if kd == "alpha": o[f["key"]] = seg.rstrip(" ")
        elif kd == "int": o[f["key"]] = int(seg.strip() or "0")
        else:
            sg, sc = f["signed"], f["scale"]
            o[f["key"]] = round(((-1 if seg[0] == "-" else 1) if sg else 1) * (int((seg[1:] if sg else seg).strip() or "0") / (10 ** sc)), sc)
    return o

#!/usr/bin/env python3
"""The country formats are the same in the tools and in the circuits, and each one is sound.

A format is written twice: in tools/efi/formats.py, which reads the files and builds the inputs,
and in noir/pf_efi/src/format.nr, which the circuits are compiled with. If the two differ the
tools build inputs no circuit accepts, or accept a file the circuits read otherwise. This test
reads format.nr as text, so it needs no compiler and runs in a second.

  - Every format of formats.py stands in format.nr exactly as formats.py writes it
    (Format.noir_source: the request head, the response template, the four offsets, the device
    rule, the clock), and format.nr holds no format the tools do not know.
  - The e-invoice answer (einvoice.py) stands in format.nr with the same fixed text.
  - In each response template the four values sit where the offsets say, between the characters
    that delimit them, in order and without overlap (what format.nr's own layout test asserts).
  - No two formats can be taken for one another: names, constants and namespaces are distinct
    and no request head is the beginning of another.
  - Every circuit a format names exists, is built with that format's constant and has the slots
    and the request length the format states; and every circuit built with a format's constant
    belongs to a format the tools know.
  - A format changed in one place only is reported: the checks above are run again on copies of
    the Montenegrin format with one field altered, and each must fail.
  - `pf.py formats` lists every format, and `pf.py formats --noir NAME` prints what format.nr
    holds for it.

Run from anywhere:  python3 tools/efi/test_formats.py
"""
import dataclasses
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import einvoice  # noqa: E402
import formats   # noqa: E402

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
FORMAT_NR = os.path.join(ROOT, "noir", "pf_efi", "src", "format.nr")


def pf(*args):
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "pf.py"), *args], capture_output=True, text=True)
    return r.returncode, r.stdout


def noir_text(b: bytes) -> str:
    return '"' + b.decode("ascii").replace("\\", "\\\\").replace('"', '\\"') + '"'


def einvoice_source() -> str:
    """The e-invoice answer as format.nr writes it, from the constants of einvoice.py."""
    return (f"pub global ALBANIA_EINVOICES: EinvoiceFormat<{len(einvoice.HEAD)}, {len(einvoice.OPEN)}, "
            f"{len(einvoice.TAIL)}> = EinvoiceFormat {{\n"
            f"    head: {noir_text(einvoice.HEAD)}\n        .as_bytes(),\n"
            f"    open: {noir_text(einvoice.OPEN)}.as_bytes(),\n"
            f"    tail: {noir_text(einvoice.TAIL)}.as_bytes(),\n}};\n")


def layout_is_consistent(f) -> bool:
    """The Python side of format.nr's layout_is_consistent."""
    t = f.response_template
    a, b, c, d = f.response_offsets
    return (t[a:a + 36] == formats.ZERO_UUID and t[c:c + 36] == formats.ZERO_UUID
            and t[d:d + 36] == formats.ZERO_UUID and t[b:b + 25] == formats.ZERO_TIME
            and t[a - 1:a] == b'"' and t[a + 36:a + 37] == b'"'
            and t[b - 1:b] == b'"' and t[b + 25:b + 26] == b'"'
            and t[c - 1:c] == b'"' and t[c + 36:c + 37] == b'"'
            and t[d - 1:d] == b'>' and t[d + 36:d + 37] == b'<'
            and a + 36 < b and b + 25 < c and c + 36 < d and d + 36 < len(t)
            and f.request_head.endswith(b'"'))


def circuit_facts(name: str):
    """(format constant, slots, longest request) a circuit's main.nr is written with, or None."""
    path = os.path.join(ROOT, "noir", name, "src", "main.nr")
    if not os.path.exists(path):
        return None
    text = open(path, encoding="utf-8").read()
    used = re.findall(r"^use pf_efi::format::([A-Z_]+);", text, re.M)
    k = re.search(r"^global K: u32 = ([0-9]+);", text, re.M)
    m = re.search(r"^global M: u32 = ([0-9]+);", text, re.M)
    return (used, int(k.group(1)) if k else None, int(m.group(1)) if m else None)


def in_step(all_formats, text) -> list:
    """What is wrong between these formats and this text of format.nr; empty when nothing is."""
    wrong = []
    for f in all_formats:
        if f.noir_source() not in text:
            wrong.append(f"{f.name}: format.nr does not hold this format as formats.py writes it")
        if not layout_is_consistent(f):
            wrong.append(f"{f.name}: the response template and its offsets do not agree")
    known = {f.noir_name for f in all_formats}
    for name in re.findall(r"^pub global ([A-Z_]+): Format<", text, re.M):
        if name not in known:
            wrong.append(f"format.nr holds {name}, which formats.py does not know")
    for what, values in (("name", [f.name for f in all_formats]),
                         ("constant", [f.noir_name for f in all_formats]),
                         ("namespace", [f.namespace for f in all_formats])):
        if len(set(values)) != len(values):
            wrong.append(f"two formats share a {what}")
    for f in all_formats:
        for g in all_formats:
            if f is not g and g.request_head.startswith(f.request_head):
                wrong.append(f"the request head of {f.name} begins that of {g.name}")
    return wrong


def circuits_in_step(all_formats) -> list:
    wrong = []
    named = {}
    for f in all_formats:
        for slots, longest, name in f.one_buyer_circuits:
            named[name] = f
            facts = circuit_facts(name)
            if facts is None:
                wrong.append(f"{f.name}: circuit {name} is not in noir/")
            elif facts != ([f.noir_name], slots, longest):
                wrong.append(f"{f.name}: circuit {name} is written with {facts}, "
                             f"not with ({[f.noir_name]}, {slots}, {longest})")
    known = {f.noir_name for f in all_formats} | {"ALBANIA_EINVOICES"}
    for name in sorted(os.listdir(os.path.join(ROOT, "noir"))):
        facts = circuit_facts(name)
        if facts is None or not facts[0]:
            continue
        if len(facts[0]) != 1 or facts[0][0] not in known:
            wrong.append(f"circuit {name} is built with {facts[0]}")
        elif name.startswith("debtor_") and name not in named:
            wrong.append(f"circuit {name} is about one buyer and no format names it")
    return wrong


def main():
    text = open(FORMAT_NR, encoding="utf-8").read()
    me = formats.MONTENEGRO
    cases = []

    wrong = in_step(formats.ALL, text)
    cases.append((f"{len(formats.ALL)} format(s) stand in format.nr as formats.py writes them: "
                  + ", ".join(f"{f.name} ({f.country})" for f in formats.ALL), not wrong, "; ".join(wrong)))
    cases.append(("the e-invoice answer stands in format.nr with the text of einvoice.py",
                  einvoice_source() in text, ""))
    wrong = circuits_in_step(formats.ALL)
    cases.append(("every circuit a format names is built with it, with its slots and request length",
                  not wrong, "; ".join(wrong)))

    # One field altered: each copy must be reported against the format.nr that is there.
    altered = [
        ("another version", dataclasses.replace(me, version="2")),
        ("another namespace", dataclasses.replace(me, namespace=me.namespace + "/v2")),
        ("the response spelled with a prefix", dataclasses.replace(me, response_prefix="ns2")),
        ("the device code optional", dataclasses.replace(me, device_required=False)),
        ("another clock", dataclasses.replace(me, new_year_clock=120)),
    ]
    for what, f in altered:
        cases.append((f"a format differing from format.nr is reported: {what}",
                      bool(in_step((f, formats.ALBANIA), text)), ""))
    cases.append(("a constant in format.nr the tools do not know is reported",
                  bool(in_step((formats.ALBANIA,), text)), ""))
    cases.append(("two formats under one name are reported",
                  bool(in_step((me, dataclasses.replace(formats.ALBANIA, name="me")), text)), ""))
    cases.append(("an offset that is off by one is reported",
                  not layout_is_consistent(type("F", (), {
                      "response_template": me.response_template, "request_head": me.request_head,
                      "response_offsets": tuple(x + (i == 3) for i, x in enumerate(me.response_offsets))})()), ""))
    cases.append(("a circuit with other slots than its format states is reported",
                  bool(circuits_in_step((dataclasses.replace(
                      me, one_buyer_circuits=((2, 2048, "debtor_k1"),) + me.one_buyer_circuits[1:]),
                      formats.ALBANIA))), ""))
    cases.append(("a circuit built with another format's constant is reported",
                  bool(circuits_in_step((dataclasses.replace(
                      me, one_buyer_circuits=me.one_buyer_circuits + ((1, 2048, "debtor_al_k1"),)),
                      dataclasses.replace(formats.ALBANIA, one_buyer_circuits=((10, 2048, "debtor_al_k10"),))))), ""))

    code, listed = pf("formats")
    cases.append(("pf.py formats lists every format with what it was written against",
                  code == 0 and all(f"{f.name}  {f.country}\n" in listed and f.basis in listed for f in formats.ALL), ""))
    cases.append(("pf.py formats --noir prints each format as format.nr holds it",
                  all(pf("formats", "--noir", f.name) == (0, f.noir_source()) and f.noir_source() in text
                      for f in formats.ALL), ""))
    cases.append(("pf.py formats --noir refuses a name it does not know", pf("formats", "--noir", "xx")[0] != 0, ""))

    failed = 0
    for what, ok, detail in cases:
        print(("ok    " if ok else "WRONG ") + what + (f"  [{detail}]" if detail and not ok else ""))
        failed += not ok
    print("all cases behave as required" if not failed else f"{failed} case(s) WRONG")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

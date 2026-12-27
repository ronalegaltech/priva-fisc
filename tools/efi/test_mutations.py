#!/usr/bin/env python3
"""Altered requests: the buyer reader against an XML parser and the published schema.

  python3 tools/efi/test_mutations.py [N] [SEED] [--xsd-dir DIR]      # default 5000 copies, seed 1

One invented request of real shape is altered N times, as a tree and as bytes. Every copy that is
still XML is written in the canonical form a signature covers, and its buyer is read twice: by
tools/efi/buyer.py, which reads the bytes the way the circuits do (tools/efi/test_buyer.py holds
that reader and the circuit together), and by an XML parser. What is required:

  for every copy the schema allows, the byte reader returns the IDType and IDNum of the <Buyer>
  the parser finds under <Invoice>, or refuses. It never returns another buyer, and never returns
  one where the parser finds none.

The reader may refuse a request the schema allows (the run counts these). A copy the schema
refuses is not held to the rule: the tax administration would not register it, so no receipt
answers it. The run counts how often the reader read a buyer from one, because the reader looks
for the characters `<Buyer ` anywhere in the request and not at where the element stands.

The schema is the one the administration publishes; it is not kept here (see the top of
tools/efi/test_schema.py). Name its directory with --xsd-dir or in PF_EFI_XSD_DIR. Without it a
copy counts as allowed when all its elements are in the request's namespace and it has at most
one <Buyer>, standing under <Invoice>; the run says which of the two rules it used.

A processing instruction is one of the alterations. Canonical XML keeps its text as written, so it
can hold the characters `<Buyer ` where no element is, and a schema does not look at it. On
27 Dec 2026 this test showed the reader taking a buyer from such a text when the real buyer was
written under a prefix; since then the reader refuses a request that holds `<?`
(noir/pf_efi/src/buyer.nr). The two requests that showed it are tried by name at the end.

No compiler is needed. The seed makes a run repeatable; a failure prints the numbers of the copies.
"""
import argparse
import copy
import os
import random
import sys

from lxml import etree

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import buyer  # noqa: E402
from efi_common import new_key, signature_element  # noqa: E402
from formats import MONTENEGRO  # noqa: E402
from leaf_request_inputs import build_request, core_fields  # noqa: E402

NS = MONTENEGRO.namespace
Q = "{" + NS + "}"
PARSER = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)

# Text a careless reader could take for a buyer, a tag end or an attribute.
BAIT = [
    '<Buyer IDNum="99999999" IDType="TIN">', "<Buyer ", ' IDNum="99999999"', ' IDType="VAT"', 'IDNum="1" IDType="TIN"',
    "a > b", ">", '"', "'", '">', "\"><Buyer IDNum=\"7\" IDType=\"TIN\"", "</Buyer>", "/>", "]]>", "&", "&quot;", "&#34;",
    "\t", "\n", "\r", " ", "  IDNum=", "IDNum=99999999", "<!--", "-->", "<?x", "?>", "Č ć š đ ž", "\u00a0", "x" * 40, "9" * 21,
]
NUM_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
ODD_CHARS = "-_. /:;,'\"<>&\t\n=#%+*()[]{}|\\\u00e9\u0161\u0111"


def canonical(root) -> bytes:
    return etree.tostring(root, method="c14n", exclusive=True, with_comments=False)


def the_buyer(root):
    """IDType:IDNum of the one <Buyer> of the request's namespace, if it is a child of <Invoice>
    and <Invoice> a child of the request; else None."""
    buyers = list(root.iter(Q + "Buyer"))
    if len(buyers) != 1:
        return None
    parent = buyers[0].getparent()
    if parent is None or parent.tag != Q + "Invoice" or parent.getparent() is not root or root.tag != Q + "RegisterInvoiceRequest":
        return None
    id_type, id_num = buyers[0].get("IDType"), buyers[0].get("IDNum")
    return None if id_type is None or id_num is None else f"{id_type}:{id_num}"


def allowed_without_schema(root):
    names = [e.tag for e in root.iter() if isinstance(e.tag, str)]
    if any(not n.startswith(Q) for n in names) or names.count(Q + "Buyer") > 1:
        return False
    return Q + "Buyer" not in names or the_buyer(root) is not None or any(
        b.getparent().tag == Q + "Invoice" and b.getparent().getparent() is root for b in root.iter(Q + "Buyer"))


def by_reader(doc: bytes):
    try:
        return buyer.unpack(buyer.buyer_id(doc))
    except buyer.BuyerError:
        return None


def some_text(rng):
    kind = rng.randrange(4)
    if kind == 0:
        return rng.choice(BAIT)
    if kind == 1:
        return "".join(rng.choice(BAIT) for _ in range(rng.randrange(1, 4)))
    if kind == 2:
        return "".join(rng.choice(NUM_CHARS + ODD_CHARS) for _ in range(rng.randrange(0, 60)))
    return rng.choice(BAIT) + "x" * rng.randrange(0, 380)


def some_number(rng):
    kind = rng.randrange(6)
    if kind == 0:
        return "".join(rng.choice(NUM_CHARS) for _ in range(rng.randrange(1, 21)))
    if kind == 1:
        return "".join(rng.choice(NUM_CHARS) for _ in range(rng.randrange(19, 26)))
    if kind == 2:
        return ""
    if kind == 3:
        s = [rng.choice(NUM_CHARS) for _ in range(rng.randrange(1, 12))]
        s.insert(rng.randrange(len(s) + 1), rng.choice(ODD_CHARS))
        return "".join(s)
    if kind == 4:
        return rng.choice(BAIT)
    return "12345678"


def some_type(rng):
    return rng.choice(["TIN", "VAT", "ID", "PASS", "SOC", "TAX", "tin", "T", "TINNN", "T1N", "", "TI N", rng.choice(BAIT)])


def elements(root):
    return [e for e in root.iter() if isinstance(e.tag, str)]


# Each alteration takes the tree and a random source and changes the tree in place.
def alter_number(root, rng):
    for b in root.iter(Q + "Buyer"):
        b.set("IDNum", some_number(rng))


def alter_type(root, rng):
    for b in root.iter(Q + "Buyer"):
        b.set("IDType", some_type(rng))


def drop_attribute(root, rng):
    for b in root.iter(Q + "Buyer"):
        name = rng.choice(["IDNum", "IDType", "Name"])
        if name in b.attrib:
            del b.attrib[name]


def add_attribute_to_buyer(root, rng):
    for b in root.iter(Q + "Buyer"):
        b.set(rng.choice(["Address", "Country", "Town", "A", "Zz", "IDNumber", "IDTypeX", "Name"]), some_text(rng))


def add_attribute_elsewhere(root, rng):
    e = rng.choice(elements(root))
    try:
        e.set(rng.choice(["Note", "A", "Name", "Address", "Zz"]), some_text(rng))
    except ValueError:
        pass


def add_text(root, rng):
    e = rng.choice(elements(root))
    try:
        if rng.randrange(2):
            e.text = some_text(rng)
        else:
            e.tail = some_text(rng)
    except ValueError:
        pass


def remove_buyer(root, rng):
    for b in list(root.iter(Q + "Buyer")):
        b.getparent().remove(b)


def repeat_buyer(root, rng):
    b = next(root.iter(Q + "Buyer"), None)
    if b is None:
        return
    twin = copy.deepcopy(b)
    twin.tail = None
    twin.set("IDNum", some_number(rng))
    target = rng.choice(elements(root))
    target.insert(rng.randrange(len(target) + 1), twin)


def move_buyer(root, rng):
    b = next(root.iter(Q + "Buyer"), None)
    if b is None:
        return
    b.getparent().remove(b)
    b.tail = None
    target = rng.choice([e for e in elements(root) if e is not b])
    target.insert(rng.randrange(len(target) + 1), b)


def buyer_of_another_namespace(root, rng):
    target = rng.choice(elements(root))
    other = etree.SubElement(target, "{urn:example:other}Buyer", nsmap={rng.choice(["x", "b", "efi"]): "urn:example:other"})
    other.set("IDNum", some_number(rng))
    other.set("IDType", "TIN")


def buyer_without_namespace(root, rng):
    # An element named Buyer in no namespace cannot stand inside a default-namespace tree as text
    # `<Buyer `: canonical XML writes it with xmlns="", after the name. Kept to see that it is so.
    target = rng.choice(elements(root))
    other = etree.SubElement(target, "Buyer")
    other.set("IDNum", some_number(rng))
    other.set("IDType", "TIN")


def child_inside_buyer(root, rng):
    b = next(root.iter(Q + "Buyer"), None)
    if b is None:
        return
    inner = etree.SubElement(b, Q + rng.choice(["Buyer", "Seller", "X"]))
    inner.set("IDNum", some_number(rng))
    inner.set("IDType", "TIN")


def comment(root, rng):
    e = rng.choice(elements(root))
    try:
        e.insert(rng.randrange(len(e) + 1), etree.Comment(some_text(rng).replace("--", "- -").rstrip("-")))
    except ValueError:
        pass


def rename_lookalike(root, rng):
    target = rng.choice(elements(root))
    other = etree.SubElement(target, Q + rng.choice(["Buyers", "BuyerX", "Buyer_", "buyer", "BUYER", "TheBuyer"]))
    other.set("IDNum", some_number(rng))
    other.set("IDType", "TIN")


def processing_instruction(root, rng):
    e = rng.choice(elements(root))
    data = rng.choice(['<Buyer IDNum="99999999" IDType="TIN" Name="n">', "<Buyer ", ' IDNum="99999999" IDType="TIN"', "y", ""])
    e.insert(rng.randrange(len(e) + 1), etree.ProcessingInstruction(rng.choice(["x", "note", "Buyer"]), data))


TREE_ALTERATIONS = [
    alter_number, alter_type, drop_attribute, add_attribute_to_buyer, add_attribute_elsewhere, add_text, remove_buyer,
    repeat_buyer, move_buyer, buyer_of_another_namespace, buyer_without_namespace, child_inside_buyer, comment,
    rename_lookalike, processing_instruction,
]


def prefixed(doc: bytes, rng) -> bytes:
    """The same request with its buyer written under a prefix bound to the request's namespace:
    the element an XML parser reads as the buyer, in bytes that do not hold `<Buyer `."""
    p = rng.choice([b"p", b"efi", b"B"])
    out = doc.replace(b"<Buyer ", b"<" + p + b":Buyer xmlns:" + p + b'="' + NS.encode() + b'" ', 1)
    return out.replace(b"</Buyer>", b"</" + p + b":Buyer>", 1)


def altered_bytes(doc: bytes, rng) -> bytes:
    """Changes made to the bytes themselves; most results are not XML any more."""
    kind = rng.randrange(8)
    at = rng.randrange(len(doc))
    if kind == 0:
        return doc[:at] + bytes([rng.randrange(256)]) + doc[at + 1:]
    if kind == 1:
        return doc[:at] + doc[at + rng.randrange(1, 40):]
    if kind == 2:
        return doc[:at] + rng.choice(BAIT).encode() + doc[at:]
    if kind == 3:
        a, b = sorted((at, rng.randrange(len(doc))))
        return doc[:b] + doc[a:b] + doc[b:]
    if kind == 4:
        return doc.replace(b'"', b"'", rng.randrange(1, 6))
    if kind == 5:
        return doc.replace(b"<Buyer ", rng.choice([b"<Buyer\t", b"<Buyer\n", b"<Buyer  ", b"< Buyer ", b"<buyer "]), 1)
    if kind == 6:
        return doc.replace(b'IDNum="', rng.choice([b"IDNum='", b'IDNum ="', b'IDNum= "', b'IDNum\n="']), rng.randrange(1, 3))
    return prefixed(doc, rng)


def one_copy(base_root, base_doc, rng):
    """An altered request as bytes; they may be no XML at all."""
    if rng.randrange(10) < 7:
        root = copy.deepcopy(base_root)
        for _ in range(rng.choice([1, 1, 1, 2, 2, 3, 5])):
            rng.choice(TREE_ALTERATIONS)(root, rng)
        doc = canonical(root)
        return prefixed(doc, rng) if rng.randrange(12) == 0 else doc
    doc = base_doc
    for _ in range(rng.choice([1, 1, 2, 3])):
        doc = altered_bytes(doc, rng)
    return doc


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("n", nargs="?", type=int, default=5000)
    ap.add_argument("seed", nargs="?", type=int, default=1)
    ap.add_argument("--xsd-dir", default=os.environ.get("PF_EFI_XSD_DIR"))
    a = ap.parse_args()
    rng = random.Random(a.seed)
    failed = 0

    def report(label, good):
        nonlocal failed
        failed += not good
        print(f"{'PASS' if good else 'FAIL'}  {label}", flush=True)

    schema = None
    if a.xsd_dir:
        import test_schema
        schema = test_schema.load_schema(a.xsd_dir)
    key = new_key()
    base_root = build_request(key, core_fields(random.Random(a.seed), MONTENEGRO), tricky=False, fmt=MONTENEGRO)
    base_doc = canonical(base_root)
    base_root = etree.fromstring(base_doc, PARSER)
    signature = signature_element(key, b"Request", base_doc)

    def allowed(root):
        if schema is None:
            return allowed_without_schema(root)
        signed = copy.deepcopy(root)
        signed.append(copy.deepcopy(signature))
        return schema.validate(etree.fromstring(etree.tostring(signed), PARSER))

    print(f"rule for what counts as a request: {'the published schema' if schema is not None else 'no schema at hand, the simple rule'}")
    report("the invented request is allowed and both read TIN:12345678 from it",
           allowed(base_root) and by_reader(base_doc) == "TIN:12345678" == the_buyer(base_root))

    not_xml = held = agreed = refused_readable = no_buyer = outside = read_outside = 0
    wrong = []
    for i in range(a.n):
        raw = one_copy(base_root, base_doc, rng)
        try:
            doc = canonical(etree.fromstring(raw, PARSER))
            root = etree.fromstring(doc, PARSER)
        except (etree.XMLSyntaxError, etree.C14NError, ValueError):
            # not XML, or XML with no canonical form (a relative namespace name)
            not_xml += 1
            continue
        got = by_reader(doc)
        if not allowed(root):
            outside += 1
            read_outside += got is not None
            continue
        held += 1
        want = the_buyer(root)
        no_buyer += want is None
        if got is None:
            refused_readable += want is not None
        elif got == want:
            agreed += 1
        else:
            wrong.append(i)
    report(f"{a.n} altered requests (seed {a.seed}), {held} of them allowed: the reader never read another buyer than the parser "
           f"(same buyer {agreed}, refused {held - agreed - len(wrong)})", not wrong)
    if wrong:
        print(f"      copies read differently: {wrong[:10]}{' ...' if len(wrong) > 10 else ''}")
    report("the run was not empty: allowed copies read, allowed copies refused, copies without a buyer, copies not allowed",
           agreed > a.n // 50 and refused_readable > a.n // 200 and no_buyer > a.n // 200 and outside > a.n // 50)
    print(f"      allowed and readable but refused by the reader: {refused_readable}; allowed, no buyer: {no_buyer}; "
          f"not allowed: {outside}, a buyer read from {read_outside} of them; not XML: {not_xml}")

    # Said by name.
    root = copy.deepcopy(base_root)
    next(root.iter(Q + "Buyer")).set("Name", 'x"><Buyer IDNum="99999999" IDType="TIN" Name="')
    report("a name that tries to close the tag and open another buyer changes nothing",
           allowed(root) and by_reader(canonical(root)) == "TIN:12345678" == the_buyer(root))
    under_prefix = etree.fromstring(prefixed(base_doc, random.Random(0)), PARSER)
    report("a buyer written under a prefix is allowed, read by the parser and refused by the reader",
           allowed(under_prefix) and the_buyer(under_prefix) == "TIN:12345678" and by_reader(canonical(under_prefix)) is None)

    # The two requests that showed the reader taking a buyer from a processing instruction.
    bait = etree.ProcessingInstruction("x", '<Buyer IDNum="99999999" IDType="TIN" Name="n">')
    next(under_prefix.iter(Q + "Invoice")).insert(0, bait)
    report("a processing instruction with a buyer tag in it, the real buyer under a prefix: allowed, and refused by the reader",
           allowed(under_prefix) and the_buyer(under_prefix) == "TIN:12345678" and by_reader(canonical(under_prefix)) is None)
    beside = copy.deepcopy(base_root)
    next(beside.iter(Q + "Invoice")).insert(0, copy.deepcopy(bait))
    report("the same instruction beside an ordinary buyer: refused by the reader", by_reader(canonical(beside)) is None)

    print("all cases behave as required" if not failed else f"{failed} case(s) WRONG")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

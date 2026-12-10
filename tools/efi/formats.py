"""Country formats the tools read. Mirrors noir/pf_efi/src/format.nr: the two must stay byte-identical,
and tools/efi/test_formats.py checks that they are. docs/FORMATS.md says how a format is added.

The fiscalization systems read here exchange the same two signed messages and sign them the same
way. A format holds what differs from one country to the other: the address of the schema, the
version, how the response is spelled, whether every invoice names a device (TCRCode), and the
clock the country keeps at the turn of the year.

  me  Montenegro. Written against the published schema and real messages of the tax
      administration's test environment.
  al  Albania. Written against the published specification only ("Fiscalization Service, Technical
      Specification", version 09). No real signed message has been seen; the response is spelled as
      in the specification's example, with the prefix ns2. A non-cash invoice carries no device
      code there. Only the statement about one buyer is built for this format, and only for
      requests of up to 2,048 bytes.

Each format has its own circuits, so a proof made for one does not verify under the keys of
another. The format of a file is read from the file itself (the namespace of its root element).
"""
import re
from dataclasses import dataclass

ZERO_UUID = b"00000000-0000-0000-0000-000000000000"
ZERO_TIME = b"0000-00-00T00:00:00+00:00"

# A date and time as the schema writes it (UTCSType): UTC as "Z", or an offset. The circuits read
# the same spellings (noir/pf_xmldsig, parse_datetime_until_quote) and also check the ranges.
TIME = rb'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|[+-][0-9]{2}:[0-9]{2})'
# The words of the late-delivery mark in a request header (SubseqDelivType), as in request.nr.
LATE_DELIVERY = (b"NOINTERNET", b"BOUNDBOOK", b"SERVICE", b"TECHNICALERROR", b"BUSINESSNEEDS")


class BadTime(ValueError):
    pass


def read_time(text: str):
    """A time as written -> (digits YYYYMMDDhhmmss, zone code, minutes from UTC), with the checks
    the circuits make. The zone code says how the zone is spelled: 10000 + hhmm for "+hh:mm",
    20000 + hhmm for "-hh:mm", 30000 for "Z"."""
    if not re.fullmatch(TIME.decode(), text):
        raise BadTime("not a date and time with 'Z' or an offset")
    month, day, hour, minute, second = (int(text[i:i + 2]) for i in (5, 8, 11, 14, 17))
    if not (1 <= month <= 12 and 1 <= day <= 31 and hour <= 23 and minute <= 59 and second <= 59):
        raise BadTime("month, day or time of day out of range")
    digits = int(text[0:4] + text[5:7] + text[8:10] + text[11:13] + text[14:16] + text[17:19])
    if text[19] == "Z":
        return digits, 30000, 0
    hh, mm = int(text[20:22]), int(text[23:25])
    if not ((hh <= 13 and mm <= 59) or (hh == 14 and mm == 0)):
        raise BadTime("offset out of range")
    sign = -1 if text[19] == "-" else 1
    return digits, (20000 if sign < 0 else 10000) + hh * 100 + mm, sign * (hh * 60 + mm)


@dataclass(frozen=True)
class Format:
    name: str               # short name: command line, circuit names, statement.json
    country: str
    namespace: str
    version: str
    response_prefix: str    # prefix the response elements are written with; "" for the default namespace
    device_required: bool   # every invoice names its device (TCRCode)
    basis: str              # what the format was written against
    currency: str           # the currency invoices are in unless they say otherwise
    party_id_type: str      # the kind of identifier domestic companies carry, for invented invoices
    country_code: str
    one_buyer_circuits: tuple   # circuits of the statement about one buyer: ((slots, longest request in bytes, name), ...)
    has_batch_circuits: bool    # the statements about a consecutive run are built for this format
    new_year_clock: int = 60    # minutes the country's clocks are ahead of UTC at the turn of the year

    # --- request ---
    @property
    def request_head(self) -> bytes:
        """The canonical request from its first byte up to the value of SendDateTime."""
        return (f'<RegisterInvoiceRequest xmlns="{self.namespace}" Id="Request" Version="{self.version}">'
                f'<Header SendDateTime="').encode()

    @property
    def header_re(self):
        """The shapes a canonical header can take: the time, optionally the late-delivery mark,
        the identifier. Canonical XML writes attributes in the order of their names."""
        return re.compile(re.escape(self.request_head) + TIME + rb'"(?: SubseqDelivType="(?:'
                          + b"|".join(LATE_DELIVERY) + rb')")? UUID="[^"]{36}"></Header><Invoice ')

    def tag_start(self, doc: bytes) -> int:
        """Offset, in this canonical request, of the space right after `<Invoice`. It depends on
        how the header's time is written and on whether the header carries the late-delivery mark."""
        m = self.header_re.match(doc)
        if m is None:
            raise UnknownFormat("the request header is not one this tool reads")
        return m.end() - 1

    def year_of(self, text: str) -> int:
        """The year a time falls in on the country's clock at the turn of the year, as the
        circuits take it (pf_xmldsig::date_on_clock): the year of an invoice is not the four
        digits written when the time is written in UTC or with another offset."""
        _, _, offset = read_time(text)
        t = int(text[11:13]) * 60 + int(text[14:16]) + self.new_year_clock - offset
        year = int(text[0:4])
        if text[5:10] == "12-31" and t >= 1440:
            return year + 1
        if text[5:10] == "01-01" and t < 0:
            return year - 1
        return year

    # --- response ---
    def _response_parts(self):
        p = self.response_prefix + ":" if self.response_prefix else ""
        decl = f"xmlns:{self.response_prefix}" if self.response_prefix else "xmlns"
        return (
            f'<{p}RegisterInvoiceResponse {decl}="{self.namespace}" Id="Response" Version="{self.version}">'
            f'<{p}Header RequestUUID="'.encode(),
            b'" SendDateTime="',
            b'" UUID="',
            f'"></{p}Header><{p}FIC>'.encode(),
            f"</{p}FIC></{p}RegisterInvoiceResponse>".encode(),
        )

    def build_response(self, req_uuid: bytes, send_dt: bytes, resp_uuid: bytes, fic: bytes) -> bytes:
        """The canonical response for these four values."""
        p0, p1, p2, p3, p4 = self._response_parts()
        return p0 + req_uuid + p1 + send_dt + p2 + resp_uuid + p3 + fic + p4

    @property
    def response_template(self) -> bytes:
        """The canonical response with zeros where its four values go, as format.nr has it."""
        return self.build_response(ZERO_UUID, ZERO_TIME, ZERO_UUID, ZERO_UUID)

    @property
    def response_re(self):
        p0, p1, p2, p3, p4 = self._response_parts()
        return re.compile(re.escape(p0) + b"(.{36})" + re.escape(p1) + b"(.{25})" + re.escape(p2)
                          + b"(.{36})" + re.escape(p3) + b"(.{36})" + re.escape(p4), re.S)

    # --- the same format as the circuits hold it ---
    @property
    def noir_name(self) -> str:
        """The name of this format's constant in noir/pf_efi/src/format.nr."""
        return self.country.upper()

    @property
    def response_offsets(self):
        """Where in the response template its four values start: RequestUUID, SendDateTime, UUID, FIC."""
        p0, p1, p2, p3, _ = self._response_parts()
        at_request_uuid = len(p0)
        at_send_date_time = at_request_uuid + 36 + len(p1)
        at_response_uuid = at_send_date_time + 25 + len(p2)
        return at_request_uuid, at_send_date_time, at_response_uuid, at_response_uuid + 36 + len(p3)

    def noir_source(self) -> str:
        """This format as format.nr writes it. A format is entered once, here; the constant the
        circuits are built with is this text, so nobody counts the offsets by hand."""
        def text(b: bytes) -> str:
            return '"' + b.decode("ascii").replace("\\", "\\\\").replace('"', '\\"') + '"'
        a, b, c, d = self.response_offsets
        return (f"pub global {self.noir_name}: Format<{len(self.request_head)}, {len(self.response_template)}> = Format {{\n"
                f"    request_head: {text(self.request_head)}\n        .as_bytes(),\n"
                f"    response: {text(self.response_template)}\n        .as_bytes(),\n"
                f"    at_request_uuid: {a},\n    at_send_date_time: {b},\n    at_response_uuid: {c},\n    at_fic: {d},\n"
                f"    device_required: {'true' if self.device_required else 'false'},\n"
                f"    new_year_clock: {self.new_year_clock},\n}};\n")

    def one_buyer_circuit(self, slots: int, longest: int = 2048) -> str:
        """The circuit about one buyer with this many slots for requests of up to `longest` bytes."""
        return next(name for k, m, name in self.one_buyer_circuits if (k, m) == (slots, longest))

    def one_buyer_choice(self, count: int, longest: int):
        """(slots, longest request, name) of the circuit for `count` invoices to one buyer whose
        longest request is `longest` bytes, or None when no single proof holds them. The longer
        the requests, the fewer of them one proof holds. Of the circuits that fit, the one for
        the shortest requests is taken."""
        fits = [c for c in self.one_buyer_circuits if c[0] >= count and c[1] >= longest]
        return min(fits, key=lambda c: (c[1], c[0])) if fits else None

    def one_buyer_capacity(self) -> str:
        """What one proof about one buyer holds, in words."""
        by_length = {}
        for k, m, _ in self.one_buyer_circuits:
            by_length[m] = max(k, by_length.get(m, 0))
        first, *rest = sorted(by_length.items())
        return (f"{first[1]} requests of up to {first[0]:,} bytes"
                + "".join(f", or {k} of up to {m:,}" for m, k in rest))


MONTENEGRO = Format(
    name="me", country="Montenegro", namespace="https://efi.tax.gov.me/fs/schema", version="1",
    response_prefix="", device_required=True,
    basis="the published schema and real messages of the test environment",
    currency="EUR", party_id_type="TIN", country_code="MNE",
    one_buyer_circuits=((1, 2048, "debtor_k1"), (10, 2048, "debtor_k10"), (7, 4096, "debtor_k7_m4096"),
                        (4, 8192, "debtor_k4_m8192"), (2, 16384, "debtor_k2_m16384"),
                        (1, 32768, "debtor_k1_m32768")),
    has_batch_circuits=True,
)

ALBANIA = Format(
    name="al", country="Albania", namespace="https://eFiskalizimi.tatime.gov.al/FiscalizationService/schema",
    version="3", response_prefix="ns2", device_required=False,
    basis="the published specification only; no real signed message has been seen",
    currency="ALL", party_id_type="NUIS", country_code="ALB",
    # No circuits for longer requests in this format: it has not been checked against a real message.
    one_buyer_circuits=((1, 2048, "debtor_al_k1"), (10, 2048, "debtor_al_k10")),
    has_batch_circuits=False,
)

ALL = (MONTENEGRO, ALBANIA)


class UnknownFormat(ValueError):
    pass


def by_name(name: str) -> Format:
    for f in ALL:
        if f.name == name:
            return f
    raise UnknownFormat(f"unknown format {name!r}; known: " + ", ".join(f.name for f in ALL))


def by_namespace(namespace: str):
    return next((f for f in ALL if f.namespace == namespace), None)


def of_request(doc: bytes) -> Format:
    """The format a canonical request is written in."""
    for f in ALL:
        if doc.startswith(f.request_head):
            return f
    raise UnknownFormat("the request is not in a format this tool reads (header template)")


def of_response(doc: bytes) -> Format:
    """The format a canonical response is written in."""
    for f in ALL:
        if f.response_re.fullmatch(doc):
            return f
    raise UnknownFormat("the response is not in a format this tool reads (canonical template)")

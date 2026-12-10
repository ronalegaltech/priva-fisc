# Country formats: what one holds and how one is added

PRIVA-FISC proves statements about invoices from two files a company already has: the request its
invoicing software signed and sent to the tax authority, and the receipt the authority signed and
sent back. Most of the code does not depend on the country: checking an XML signature, reading an
invoice out of a signed request, tying a receipt to its request, adding up, marking each invoice so
that it cannot be presented twice, joining proofs, the registry contract. What depends on the
country is kept in one place, the format. This page says what a country must provide for the
method to apply at all, what a format holds, how a further one is added and checked, and where a
format is not enough.

## What the method needs from a country

Two things, and both can be read from the authority's published specification:

1. The authority signs something that identifies the invoice. In the systems read here the receipt
   carries the identifier of the request and the code the authority gave the invoice, and the
   invoice itself stands in the request the taxpayer signed.
2. The seller holds what was signed, or can get it. A proof is made on the seller's machine from
   these files; nothing is fetched from the authority when a proof is made or checked.

Where the authority signs nothing that the seller receives, there is nothing for a proof to rest
on, and no format changes that.

## The systems read here

Montenegro and Albania run the same kind of service: for every invoice the software sends a
`RegisterInvoiceRequest` signed with the taxpayer's key and gets back a `RegisterInvoiceResponse`
signed with the authority's, each with an enveloped XML signature (exclusive canonicalization,
SHA-256, RSA-2048). Between the two countries the messages differ in fixed text and in one rule.

| | Montenegro (`me`) | Albania (`al`) |
|---|---|---|
| Written against | the published schema and real messages of the tax administration's test environment | the published specification only (version 09); no real signed message has been seen |
| Statements built | a consecutive run of one taxpayer's invoices; invoices issued to one buyer | invoices issued to one buyer |
| Longest request | 32,768 bytes | 2,048 bytes |
| Verifier contracts on Starknet | three (`starknet/README.md`) | none |

`python3 tools/pf.py formats` prints the first three rows from the code.

## What a format holds

In `noir/pf_efi/src/format.nr`, which the circuits are compiled with:

- the canonical request from its first byte up to the value of `SendDateTime`, which includes the
  namespace and the version;
- the canonical response with zeros where its four signed values go, and where each of the four
  starts;
- whether every invoice names the device that issued it;
- how far the country's clock is ahead of UTC at the turn of the year, which decides the year an
  invoice belongs to.

In `tools/efi/formats.py`, which reads the files and builds the inputs: the same, and besides it
the short name, what the format was written against, the currency, the kind of identifier
companies carry, and which circuits exist for it.

A format is twelve lines in the first file and about ten in the second. The libraries it is
passed to are the same for every format: `pf_xmldsig` (the signature checks) and the readers and
statements of `pf_efi`. A circuit is an entry point of under sixty lines that names its format and
its sizes and calls the library: `noir/debtor_k10` and `noir/debtor_al_k10` differ in the name of
the format and in nothing else that is compiled.

A format is a compile-time constant, so each format gives its own circuits and its own
verification keys. A proof made from the files of one country does not verify under the keys of
another, and adding a format leaves the keys of the others as they were.

## Adding a format of this kind

For a country whose service exchanges these two messages:

1. Read the authority's specification and settle the two questions above. Get a real signed
   request and receipt if there is any way to. Until then the format says in `basis` that it rests
   on the specification only, and so does everything written about it.
2. Enter the format in `tools/efi/formats.py` and add it to `ALL`.
3. `python3 tools/pf.py formats --noir NAME` prints the format as the circuits hold it, with the
   offsets counted. Put that in `noir/pf_efi/src/format.nr` and add its layout test beside the two
   that are there.
4. For each statement and size wanted, copy an entry point (`noir/debtor_k1` to
   `noir/debtor_xx_k1`, say), change the name of the format in it, and list the circuit in the
   format's `one_buyer_circuits`.
5. Run the checks, and add them to `tools/test.sh`:
   - `python3 tools/efi/test_formats.py`: the two files hold the same format, the template and
     its offsets agree, no two formats can be taken for one another, and every circuit is built
     with the format that names it. It needs no compiler, and it also shows that a format altered
     in one of the two places is reported.
   - `nargo test` in `noir/pf_efi`: the layout test of step 3.
   - `python3 tools/efi/test_debtor.py --format NAME`: a valid set of invented invoices in the new
     format must execute and publish what a verifier can recompute, and every tampered set must
     be refused, a request in another country's format among them.
6. List the authority's key in `registry/issuer_keys.json` only from a real signed message, with
   its environment and its source. `verify` says so when a proof is under a key that is not
   listed or is not a production key.
7. Write in the README what the format rests on.

## Where a format is not enough

- A statement may need a fact about the country that the format does not carry. The statement
  about a consecutive run is not built for Albania, because we have not established from the
  specification which invoices the number of an invoice without a device code is consecutive
  with.
- Sizes are decided, they do not follow. The circuits for longer requests exist for Montenegrin
  files only, until the Albanian format has been checked against a real message.
- Another message needs another reader. Albania's e-invoice service answers a request for a
  taxpayer's e-invoices with a list the authority signs, amounts included. That is not a receipt
  for a request, so it has a reader and a statement of its own (`noir/pf_efi/src/einvoice.nr`,
  `tools/efi/einvoice.py`) on the same signature library. A system in which the authority signs
  something else again, a receipt over the hash of the invoice file or a seal on the file itself,
  can meet the two conditions above; it would need a reader of that kind, and none is in this
  repository.
- A new format has no verifier contract on Starknet until one is generated from its circuit and
  declared. Only Montenegrin circuits have one.

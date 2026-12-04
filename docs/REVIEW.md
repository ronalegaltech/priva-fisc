# Review log

A review of the whole repository, part by part, by Cemal Özçelik, who maintains it from December
2026. Each entry says what was read and run, what was found, what was changed (the commit) and what
is left open (the issue). Only what happened is written here.

Machine for every run below unless said otherwise: AMD Ryzen 7 8845HS, 30 GiB, Ubuntu 22.04.5,
toolchain of `tools/toolchain.env` installed with `tools/install_toolchain.sh`.

## 1 Dec 2026: before the review

- `sh tools/test.sh full` from a fresh clone at `d36b61a`: all passed in 2 h 9 min; the build in
  `starknet/pf_registry` gives the four class hashes declared on mainnet (pull request #2).
- A second full run with the largest process sampled once a second: compiling
  `noir/debtor_k2_m16384` grew to 25.9 GB in 28 seconds and was stopped by the sampler's guard;
  other compiles and `bb` steps reached 6 to 10.5 GB, where `tools/test.sh` says 6 GB. #3, closed by
  pull request #6 (a memory check before that compile). The same compile on the Apple M3,
  measured by Rohat Kahraman on 2 Dec 2026, one sample a second:
  `docs/measurements/m3-debtor_k2_m16384-2026-12-02.md`.

## 1 Dec 2026: tools/pf.py

Read: all of `tools/pf.py` (667 lines). Run: `tools/test_cli.py` (68 cases, passed).

Found:

- The threshold was read through a float: `--threshold 1.005` was proved as 1.00 without a word,
  amounts over about 10^15 lost cents, a negative amount was passed on to the circuit, and `nan` or
  `inf` ended in a Python traceback. Changed: `parse_cents` reads it exactly and refuses anything
  but an amount with at most two decimals that fits a u64 of cents (commit 4284894, with six cases
  in `tools/test_cli.py`). The e-invoice test that builds a threshold above the total did so with
  a float; it now uses Decimal and checks that the refusal is not the parser's.
- `verify --ledger` records the nullifiers of a proof whose authority key is not listed (exit 2).
  Since anyone can sign a receipt with any receipt code under an unlisted key, and receipt codes are
  printed on invoices, a forged proof can make a genuine one be refused as presented before. This
  was found by reading, not run. Changing it changes what README and `tools/test_cli.py` show for
  invented invoices, so it is left open: #4.
- The kind of a proof is told from the number of its public values (17 for e-invoices, 7 + 2k for
  one buyer, 6 + 2k for a batch, a fixed number for an aggregate). These do not collide today; a
  circuit about one buyer with five slots would collide with the e-invoice statement. Not changed.
- The help of `prove --context` says "random if omitted"; with real files it is required (the code
  refuses without it). Changed: the help says so (commit e853f5b).

## 2 Dec 2026: tools/efi/

Read: all of the modules in `tools/efi/` (`efi_common.py`, `formats.py`, `buyer.py`, `keyhash.py`,
`poseidon2.py`, `leaf_request_inputs.py`, `leaf_response_inputs.py`, `batch_inputs.py`,
`debtor_inputs.py`, `synth_files.py`, `einvoice.py`, `opening.py`, `agg.py`; 3,077 lines), and the
parts of `noir/pf_efi/src/request.nr` and `einvoice.nr` they mirror. Run: `tools/efi/test_opening.py`
(25 cases, passed, 47 s). The tests of this part that compile the large circuits were not run again
here; they passed in the full runs of 1 Dec.

Found:

- `opening.py compare --taxpayer-cert` took the seller's tax number from the first `VATME-<number>`
  anywhere in the certificate's subject, so the same text in the common name was read when that
  name came first in the subject. Changed: only the organizationIdentifier attribute (2.5.4.97) is
  read, and a subject with none or more than one is a difference (commit 64abbc4, with two cases in
  `tools/efi/test_opening.py`).
- `pf.py verify` and `opening.py check` find the circuit of a proof about one buyer by trying the
  key of every circuit with its number of slots, deriving each key, and so compiling each circuit,
  when it is not compiled yet. A proof with 9 public values that fails under `debtor_k1` and
  `debtor_al_k1` (any invalid one does) makes the verifier compile `debtor_k1_m32768`; one with 11
  values compiles `debtor_k2_m16384`, which took 26 to 28 GB here (#3). The guard in `agg.compiled`
  watches free disk, not memory, and only for `debtor_k1_m32768`. Seen by reading and by a run with
  the key check stubbed out, which listed the circuits tried; not changed here, see #3.
- `keyhash.py --from-xml` and `opening.py compare --taxpayer-cert FILE.xml` take the first
  `X509Certificate` anywhere in the file, not the one in the signature of the request. In the
  messages seen so far there is only one. Not changed.
- `opening.py compare --taxpayer-cert` reads the Montenegrin form `VATME-<number>` only; for an
  Albanian taxpayer the seller always comes out different. Not changed; the Albanian format has no
  spot-check data yet.
- `formats.read_time` and the circuits accept a day up to 31 in every month (31 February). The
  schema's type would refuse it, and an authority would not sign it. Not changed.
- `keyhash.py`, `opening.py` and `agg.py` name their temporary input files with
  `tempfile._get_candidate_names`, a private function of Python's library. Not changed.

## 2 Dec 2026: noir/pf_xmldsig

Read: all of `noir/pf_xmldsig/src/lib.nr` (719 lines). Run: `nargo test` (39 tests, passed).

Found:

- Untested: a modulus whose top limb is zero, one over 2,048 bits, a limb over 120 bits; an amount
  that is a lone minus, minus a plain zero, begins with a dot or has three decimals; an integer that
  fills its window. Changed: eight unit tests (commit 89bb5a8; `nargo test`, 47 tests, passed).
  Tests only: no circuit changes, no keys change.
- `assert_modulus_limbs` requires the top limb to be non-zero, so a modulus of 2,041 to 2,048 bits
  passes, where the comment says "a genuine 2048-bit modulus". The key is pinned by its hash, and
  the tools refuse a certificate whose key is not 2,048 bits. Not changed (it is a circuit).
- `date_on_clock` gives the date 1 January for a time on 31 December that a clock far enough
  ahead puts on 2 January; with the clock of both formats (60 minutes) this cannot happen.
  Not changed.

## 2 and 4 Dec 2026: noir/pf_efi, with noir/pf_agg

Read on 2 Dec: `request.nr`, `response.nr`, `format.nr`, `batch.nr`, `debtor.nr`. Read on 4 Dec:
`buyer.nr`, `agg.nr`, `spot.nr`, `einvoice.nr` (1,446 lines), and `noir/pf_agg/src/lib.nr` with
the mains of `agg_node`, `agg_top` and `agg_sorted_s4096`, which use them. Run: `nargo test` in
`noir/pf_efi` (134 tests, passed), `tools/efi/test_einvoice.py` (26 cases, passed, 1 min 22 s).

Found:

- Reading `buyer.nr` (which notes that canonical XML leaves a raw '>' in attribute values) showed
  the same in a tool: `opening.py` looked for the seller's number with `<Seller [^>]*IDNum=`, so a
  '>' in Address, which sorts before IDNum, hid it and the opening named no seller. Changed: the
  start tag is found as for <Invoice> (commit 2a24b39, with a case in
  `tools/efi/test_opening.py`).
- README, "What a proof says": "every receipt is signed by the authority key, names the request it
  answers, and was dated by the authority in the stated year". `batch::receipt_in_year` also
  accepts a receipt dated 1 to 3 January of the next year (an invoice of New Year's Eve registered
  after midnight), in the batch, the aggregate leaves and the statement about one buyer, and its
  unit test says so. The sentence cannot be pointed to in the code as written. Open: #8.
- What was checked in the four files of 4 Dec, and held:
  - `buyer.nr`: the reading cannot be steered by attribute values; two different pairs never pack
    to one identifier; the start tag must close before the closing tags of the signed bytes.
  - `agg.nr` with `pf_agg`: the challenge gamma is a hash of the commitments to both lists, and
    every proof in the tree must carry the same gamma, context, year and key hashes. The sorted
    list must hold as many codes as the run, each under 2^128. The depth is bounded before the
    sums are compared with the threshold.
  - `spot.nr`: leaf and join hashes are kept apart by their domains, so a node cannot pass for a
    leaf. Every sum on the path is bound by the root. The point is the high 12 bytes of
    r x sum, which fits 20 bytes because the sum is held under 2^96.
  - `einvoice.nr`: the counted elements are told apart by their offset and their code; each lies
    inside the signed bytes; type, status and both tax numbers are read whole, up to the closing
    quote.
- Untested refusals: 17 of the readers' refusals in these files had no test. Changed: seventeen unit
  tests (commit 4e3b81e). These are tests only: the bytecode of `batch_k1`, `debtor_k1`,
  `spot_open_k10` and `einvoice_al_k10` is the same as on main.
- `einvoice_al_k10` refuses two counted elements with one e-invoice code, but no case of
  `tools/efi/test_einvoice.py` reached that check. Changed: a case with such an answer, refused for
  that reason (commit bef4101). `einvoice.countable` would still select both elements. The circuit
  then refuses them, with that reason. Not changed.
- `tools/efi/test_einvoice.py` checks only that a bad case is refused, not why. A case can pass on
  a refusal it was not written for. Not changed: the reasons are printed beside each case.
- `einvoice.nr` reads the day of the answer as written in `SendDateTime`, in the authority's
  offset, so a time near midnight gives the local day, not the UTC one. A day up to 31 is taken
  in every month, as in `formats.read_time`. Tax numbers and the buyer's IDNum take lower-case
  letters too; a tag made from upper case will not match one written in lower case. Not changed;
  none of these lets a wrong statement be proved.

## 4 Dec 2026: the other circuits, starknet/pf_registry, tools/starknet/

Read: the `main.nr` of every circuit under `noir/` (1,651 lines), `starknet/pf_registry/src/lib.cairo`
(460 lines) and its tests, `tools/starknet/` (garaga.sh, refresh_fixture.sh, devnet_demo.sh,
sepolia_demo.sh). The three verifiers in `starknet/pf_*_verifier` are generated by Garaga from the
keys of their circuits and were not read line by line: a build from them gives the class hashes
declared on mainnet. Run: `scarb build` and `snforge test` in `starknet/pf_registry` (25 tests,
passed, 22 s), `sncast utils class-hash` for the four classes.

Found:

- What was checked and held:
  - The mains: each circuit's public inputs and outputs are those of the library function it
    calls. The numbers in its name match its constants (invoices K, request length M), and so
    does its format, Montenegrin or Albanian.
  - The registry: a proof counts only after its verifier accepts it and it has the expected
    number of public values. The authority key must be listed. A context keeps one kind of
    nullifier. A proof about one buyer uses only the nullifiers of the invoices it counts. An
    aggregate must name the circuits the registry was deployed with. All of this is as
    starknet/README.md says.
- `tools/starknet/garaga.sh` took Garaga's Cairo sources from GitHub's archive of the pinned commit
  and checked them against nothing. Changed: it fetches the commit with git, which checks every
  object against its hash, and stops if the commit fetched is another (commit 4f01e38). Run on
  4 Dec 2026: the tree is the same as the archive's (`diff -r` with an earlier clone). The four
  class hashes built from it are those in starknet/README.md. A commit that does not exist stops
  the script with exit 128.
- One refusal of the registry, 'unexpected public values', had no test. Changed: a registry
  deployed with the verifier about one buyer in the place of the batch verifier refuses that
  proof for its 27 public values (commit 79930cd).
- Not changed:
  - `refresh_fixture.sh` sends the output of `bb` and `garaga` to /dev/null, so when one of them
    fails the script stops without saying why.
  - The registry has no way to hand over its owner.
  - Its tests of altered proofs and of a proof of another kind expect a panic without naming
    it.

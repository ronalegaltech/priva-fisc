#!/bin/sh
# Every test in one command.
#
#   . tools/toolchain.env && sh tools/test.sh          # about 10 minutes once the circuits are compiled
#   . tools/toolchain.env && sh tools/test.sh full     # see the memory each host took, below
# The first run compiles every circuit it touches (four to six minutes for each of the large ones).
# From a fresh copy, compiling included, the full run took an hour and a half on an Apple M3 with
# 16 GB (23 Nov 2026, before the circuits about one buyer for longer requests were added), and
# 2 h 9 min on an AMD Ryzen 7 8845HS with 30 GiB under Linux (1 Dec 2026).
#
# Memory. The 6 GB once given here came from the proving steps on the M3 and was never measured
# for the compiles. On the Linux machine (1 Dec 2026, issue #3) compiling the circuit about one
# buyer for requests of 16,384 bytes (debtor_k2_m16384, step "one buyer, longer requests") took a
# peak of 28.1 GB resident, growing about 1.5 GB a second, and brought the machine close to
# locking up; the next largest steps were the compiles of agg_leaf_k10_open (10.5 GB) and
# agg_leaf_k10 (10.3 GB) and the proving of agg_leaf_k1_m32768 (9.4 GB). On the M3 with 16 GB the
# same compile finished in 273 s with a peak memory footprint of 26.4 GB, 6.0 GB of it resident and
# the rest compressed or in swap, so free disk fell from 32 to 14 GB (2 Dec 2026, measured by Rohat
# Kahraman; an earlier attempt with 23 GB free was stopped under 12 GB). Where the host reports
# memory (Linux), the tools do not start that compile with less than 27 GiB of available memory
# plus free swap, and stop any compile when that falls under 2 GiB; where it does not (macOS), they
# do not start it with less than 32 GiB of free disk, what the finished run started with: with less
# it would be stopped under the 12 GB floor below (tools/efi/agg.py, tested without compiling
# by tools/efi/test_compile_room.py). The step then says it skipped that circuit; it stays in `full`.
#
# One circuit needs more room to compile than the rest, the one about one buyer for a request of
# 32,768 bytes (debtor_k1_m32768): on that machine the compiler took 18 GB of swap in 45 seconds
# at the end of an eleven-minute compile, and filled the disk once (24 Nov 2026). It is left out
# of `full`, and the tools do not start its compile with less than 30 GB of disk free:
#   PF_ONE_BUYER_32768=1 sh tools/test.sh full     # adds its cases
#
# The default run covers the libraries, the 1-invoice circuits, the command line, the spot-check
# tools and the aggregation tree over leaves of one invoice (which proves, joins and verifies real
# proofs, with leaf circuits for two lengths of request). `full` adds the 10-invoice circuits, the
# aggregation tree over the leaves real invoices go through (10, 5, 3 and 1 invoices by length of
# request), the circuits about one buyer for requests of up to 16,384 bytes, invoices of many
# lines from files,
# the Starknet contracts against real proofs, the run on a local Starknet network and the
# demonstration.
#
# Four steps compare with material that is not kept here and are skipped without it: the schema
# the tax administration publishes (PF_EFI_XSD_DIR, see tools/efi/test_schema.py), the test vectors
# of another implementation (PF_EFI_VECTORS_DIR, see tools/efi/test_foreign_requests.py), the
# real requests printed in the administration's access instructions (PF_EFI_ACCESS_DOCX, see
# tools/efi/test_real_requests.py) and one real request with its receipt from the test service
# (PF_EFI_REAL_NOTEBOOK, see tools/efi/test_real_pair.py).
#
# PF_BEFORE_STEP, if set, is a command run before every step. On a machine that is short of memory
# it can wait until there is room: the large steps run one after another. If it fails, the step is
# not run and counts as failed.
#
# Needs: nargo and Python with lxml and cryptography for everything; bb for the aggregation tests
# and the demonstration; scarb, snforge and universal-sierra-compiler for the contract tests;
# starknet-devnet and sncast for the local network run. The contract tests take Garaga's Cairo
# sources from starknet/garaga; the first `full` run fetches them (tools/starknet/garaga.sh, 30 MB
# from GitHub). Exit status 0 only if everything passed.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
FAILED=""
ESC="$(printf '\033')"

# step LABEL COMMAND...: run, show the last line, remember a failure
step() {
    label="$1"; shift
    if [ -n "${PF_BEFORE_STEP:-}" ] && ! sh -c "$PF_BEFORE_STEP"; then
        printf 'FAIL  %-34s %s\n' "$label" "not run: PF_BEFORE_STEP failed"
        FAILED="$FAILED $label;"
        return
    fi
    out="$("$@" 2>&1)"; code=$?
    last="$(printf '%s\n' "$out" | tail -1 | sed "s/$ESC\[[0-9;]*m//g")"
    if [ $code -eq 0 ]; then
        printf 'ok    %-34s %s\n' "$label" "$last"
    else
        printf 'FAIL  %-34s %s\n' "$label" "$last"
        FAILED="$FAILED $label;"
    fi
}

in_dir() { ( cd "$1" && shift && "$@" ); }

step "pf_xmldsig unit tests"       in_dir noir/pf_xmldsig nargo test
step "pf_efi unit tests"           in_dir noir/pf_efi nargo test
step "country formats, tools and circuits" python3 tools/efi/test_formats.py
step "python hash against circuits" python3 tools/efi/test_poseidon2.py
step "authority receipt"           python3 tools/efi/test_leaf_response.py
step "taxpayer request"            python3 tools/efi/test_leaf_request.py
step "published schema (if given)" python3 tools/efi/test_schema.py
step "another implementation (if given)" python3 tools/efi/test_foreign_requests.py
step "real requests (if given)"    python3 tools/efi/test_real_requests.py
step "one real pair (if given)"    python3 tools/efi/test_real_pair.py
step "buyer named in a request"    python3 tools/efi/test_buyer.py
step "altered requests and a parser" python3 tools/efi/test_mutations.py
step "1 invoice"                   python3 tools/efi/test_batch.py --k 1
step "1 invoice to one buyer"      python3 tools/efi/test_debtor.py
step "the same, Albanian format"   python3 tools/efi/test_debtor.py --format al
step "e-invoices in a signed answer" python3 tools/efi/test_einvoice.py
step "invoice signed again"        python3 tools/efi/test_replay.py
step "spot check and comparison"   python3 tools/efi/test_opening.py
step "verifier's ledger rule"       python3 tools/test_ledger.py
step "command line on files"       python3 tools/test_cli.py
step "aggregation, leaves of 1"    python3 tools/efi/test_agg.py
step "room checks before compiling" python3 tools/efi/test_compile_room.py

if [ "${1:-}" = "full" ]; then
    step "10 invoices"                 python3 tools/efi/test_batch.py --k 10
    step "10 invoices to one buyer"    python3 tools/efi/test_debtor.py --k 10
    step "the same, Albanian format"   python3 tools/efi/test_debtor.py --k 10 --format al
    step "one buyer, longer requests"  python3 tools/efi/test_debtor.py --long
    if [ -n "${PF_ONE_BUYER_32768:-}" ]; then
        step "one buyer, a 32,768-byte request" python3 tools/efi/test_debtor.py --longest
    fi
    step "aggregation, leaves by length" python3 tools/efi/test_agg.py --family standard
    step "command line, long invoices" python3 tools/test_cli.py --long
    step "Garaga sources"              sh tools/starknet/garaga.sh
    step "registry contract"           in_dir starknet/pf_registry snforge test
    step "local Starknet network"      sh tools/starknet/devnet_demo.sh
    step "demonstration"               python3 tools/demo.py
fi

if [ -n "$FAILED" ]; then
    echo "FAILED:$FAILED"
    exit 1
fi
echo "all tests passed"

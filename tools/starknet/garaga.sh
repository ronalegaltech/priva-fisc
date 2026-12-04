#!/bin/sh
# Fetch Garaga's Cairo sources at the commit the verifiers were generated with and apply the one
# change this repository makes to them: starknet/garaga-sierra-1.10.patch, two lines in
# src/src/core/circuit.cairo (starknet/README.md says why). The result is starknet/garaga, which
# is not kept in this repository; starknet/pf_registry takes Garaga from there.
#
#   sh tools/starknet/garaga.sh
#
# Does nothing if starknet/garaga is already there for this commit and this patch.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REV=d97b4d3269fe83ac1a4587d23469e78e9ebe20e9
PATCH="$ROOT/starknet/garaga-sierra-1.10.patch"
DEST="$ROOT/starknet/garaga"
STAMP="$REV $(cksum <"$PATCH")"
if [ -f "$DEST/.fetched" ] && [ "$(cat "$DEST/.fetched")" = "$STAMP" ]; then
    echo "starknet/garaga is in place"; exit 0
fi
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
# Fetched as the commit, not as an archive: git checks every object it receives against its hash,
# so what is checked out is the tree of $REV and nothing else, as tools/install_toolchain.sh does
# for the Python side of Garaga. (An archive from GitHub carries no sum to compare with.)
git init -q "$WORK/repo"
git -C "$WORK/repo" fetch -q --depth 1 https://github.com/keep-starknet-strange/garaga.git "$REV"
if [ "$(git -C "$WORK/repo" rev-parse FETCH_HEAD)" != "$REV" ]; then
    echo "garaga: the commit fetched is not $REV" >&2; exit 1
fi
mkdir "$WORK/garaga-$REV"
git -C "$WORK/repo" archive FETCH_HEAD src README.md LICENSE | tar -x -C "$WORK/garaga-$REV"
( cd "$WORK/garaga-$REV" && patch -s -p1 <"$PATCH" )
rm -rf "$DEST"; mv "$WORK/garaga-$REV" "$DEST"
printf '%s\n' "$STAMP" >"$DEST/.fetched"
echo "starknet/garaga: Garaga at $REV with garaga-sierra-1.10.patch applied"

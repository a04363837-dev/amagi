#!/bin/bash
# AMAGI: verify CalculateASERT bit-for-bit against (1) the official aserti3-2d test vectors, (2) Bitcoin Cash Node's
# CalculateASERT on runs 11/12 of the official generator plus 360k random cases, (3) the AMAGI rules in pow.cpp.
# Usage: contrib/amagi/asert/check.sh [build_dir]   (build_dir: a configured build with bitcoin-build-config.h)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); SRC=$(cd "$HERE/../../../src" && pwd); BUILD=${1:-$SRC/../build}
WORK=$(mktemp -d /tmp/amagi-asert-XXXX); trap 'rm -rf "$WORK"' EXIT
git clone -q --depth 1 --filter=blob:none --no-checkout https://github.com/Bitcoin-ABC/bitcoin-abc "$WORK/abc"
git -C "$WORK/abc" checkout -q HEAD -- electrum/electrumabc/tests/test_asert.py
git clone -q --depth 1 --filter=blob:none --no-checkout https://github.com/bitcoin-cash-node/bitcoin-cash-node "$WORK/bchn"
git -C "$WORK/bchn" checkout -q HEAD -- src/pow.cpp
python3 -I "$HERE/extract_vectors.py" "$WORK/abc/electrum/electrumabc/tests/test_asert.py" > "$WORK/vectors.txt"
# BCHN's CalculateASERT, verbatim except its 32-spare-bit powLimit assert (AMAGI's powLimit has 20; 17 are needed).
START=$(grep -n '^arith_uint256 CalculateASERT' "$WORK/bchn/src/pow.cpp" | cut -d: -f1)
END=$(awk -v s="$START" 'NR>s && /^}/ {print NR; exit}' "$WORK/bchn/src/pow.cpp")
{ echo '#include <arith_uint256.h>'; echo '#include <cassert>'; echo '#include <cstdlib>'; echo 'namespace bchn {'
  sed -n "${START},${END}p" "$WORK/bchn/src/pow.cpp" | sed 's|assert((powLimit >> 224) == 0);|assert((powLimit >> 239) == 0);|'
  echo '}'; } > "$WORK/bchn_asert.h"
LIBS="$SRC/pow_asert.cpp $SRC/arith_uint256.cpp $SRC/uint256.cpp $SRC/util/strencodings.cpp $SRC/crypto/hex_base.cpp"
FLAGS="-std=c++20 -O1 -I$SRC -I$BUILD/src -I$WORK"
g++ $FLAGS "$HERE/vec_harness.cpp" $LIBS -o "$WORK/vec" && "$WORK/vec" < "$WORK/vectors.txt" | tail -1
g++ $FLAGS "$HERE/diff_harness.cpp" $LIBS -o "$WORK/diff" && "$WORK/diff"
g++ $FLAGS "$HERE/rule_harness.cpp" "$SRC/pow.cpp" "$SRC/chain.cpp" $LIBS -o "$WORK/rule" && "$WORK/rule"

// Differential test: AMAGI CalculateASERT vs Bitcoin Cash Node's CalculateASERT (verbatim), incl. runs 11/12 of the official generator.
#include <pow_asert.h>
#include <uint256.h>
#include "bchn_asert.h"
#include <cstdio>
#include <random>
static int n = 0, bad = 0;
static void cmp(uint32_t bits, int64_t td, int64_t hd, int64_t sp, int64_t hl, const arith_uint256& lim) {
    arith_uint256 ref; ref.SetCompact(bits);
    uint32_t want = bchn::CalculateASERT(ref, sp, td, hd, lim, hl).GetCompact();
    uint32_t got = CalculateASERT(bits, 0, 0, td, hd, sp, hl, lim);
    ++n; if (got != want) { if (++bad < 10) printf("FAIL bits=%08x td=%lld hd=%lld got %08x want %08x\n", bits, (long long)td, (long long)hd, got, want); }
}
int main() {
    const arith_uint256 bch_lim = (arith_uint256(1) << 224) - 1;
    arith_uint256 amg_lim = UintToArith256(uint256{"00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"});
    // run11: uniform random solvetimes in [-300, 900]; run12: every block 1 s before the previous (generator's definitions)
    { std::mt19937 r{424242}; std::uniform_int_distribution<int64_t> d{-300, 900}; int64_t t = 1200, h = 2;
      for (int i = 1; i <= 1000; ++i) { cmp(0x1802aee8, t, h - 1, 600, 172800, bch_lim); ++h; t += d(r); } }
    { int64_t t = 11200, h = 2; for (int i = 1; i <= 10000; ++i) { cmp(0x1802aee8, t - 10000, h - 1, 600, 172800, bch_lim); ++h; t -= 1; } }
    // random fuzz at BCH and AMAGI parameters, including extreme offsets (capping at powLimit, target floor of 1)
    std::mt19937_64 r{333};
    const uint32_t bits_list[] = {0x1e0fffff, 0x1d00ffff, 0x1c7fffff, 0x1b0404cb, 0x1802aee8, 0x01010000, 0x03000001, 0x1e00ffff};
    for (int i = 0; i < 400000; ++i) {
        const bool amg = i & 1;
        const int64_t sp = amg ? 30 : 600, hl = amg ? 7200 : 172800;
        const int64_t hd = int64_t(r() % 300'000'000);
        int64_t drift;
        switch (r() % 4) { case 0: drift = int64_t(r() % 2001) - 1000; break; case 1: drift = int64_t(r() % 4'000'001) - 2'000'000; break;
                           case 2: drift = int64_t(r() % 8'000'000'001ULL) - 4'000'000'000LL; break; default: drift = -sp * hd + int64_t(r() % 5'000'000'000ULL); }
        const uint32_t bits = bits_list[r() % 8];
        arith_uint256 t; t.SetCompact(bits); const arith_uint256& lim = amg ? amg_lim : bch_lim;
        if (t > lim || t == 0) continue; // refTarget must be valid (BCHN asserts)
        const int64_t td = sp * (hd + 1) + drift;
        if (std::llabs(td - sp * hd) >= (1LL << 47)) continue; // BCHN's documented input range
        cmp(bits, td, hd, sp, hl, lim);
    }
    printf("differential cases: %d  mismatches: %d\n", n, bad);
    return bad != 0;
}

// Exercises AMAGI's real GetNextWorkRequired (src/pow.cpp + src/chain.cpp) on hand-built header chains.
#include <chain.h>
#include <pow.h>
#include <pow_asert.h>
#include <primitives/block.h>
#include <uint256.h>
#include <cstdio>
#include <deque>
static int fails = 0;
#define CHECK(c) do { if (!(c)) { ++fails; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
int main() {
    Consensus::Params p{};
    p.powLimit = uint256{"00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
    p.nPowTargetSpacing = 30; p.nPowTargetTimespan = 86400; p.fPowUseASERT = true; p.fPowNoRetargeting = false;
    p.fPowAllowMinDifficultyBlocks = false; p.nASERTHalfLife = 3600; p.nASERTStallRescueTime = 3 * 3600;
    const uint32_t LIMIT = 0x1e0fffff; const int64_t G0 = 1796162400;
    std::deque<CBlockIndex> idx; // stable addresses
    auto add = [&](int64_t t, uint32_t bits) -> CBlockIndex* {
        CBlockIndex* prev = idx.empty() ? nullptr : &idx.back();
        idx.emplace_back(); CBlockIndex* b = &idx.back();
        b->pprev = prev; b->nHeight = prev ? prev->nHeight + 1 : 0; b->nTime = uint32_t(t); b->nBits = bits; b->BuildSkip();
        return b;
    };
    auto next = [&](const CBlockIndex* last, int64_t t) { CBlockHeader h; h.nTime = uint32_t(t); return GetNextWorkRequired(last, &h, p); };
    CBlockIndex* g = add(G0, LIMIT);
    // 1) block 1 on schedule keeps the genesis target; a chain exactly on schedule keeps it forever
    CHECK(next(g, G0 + 30) == LIMIT);
    CBlockIndex* tip = g;
    for (int i = 1; i <= 1000; ++i) tip = add(G0 + 30 * i, next(tip, G0 + 30 * i));
    CHECK(tip->nBits == LIMIT);
    // 2) running ahead: 1000 blocks in 1000*30 - 7200 s -> two half-lives ahead -> target / 4 (difficulty x4)
    idx.resize(1); tip = &idx.back();
    for (int i = 1; i <= 1000; ++i) { int64_t t = G0 + 30 * i - (i * 7200) / 1000; tip = add(t, next(tip, t)); }
    arith_uint256 lim; lim.SetCompact(LIMIT); arith_uint256 got; got.SetCompact(next(tip, tip->GetBlockTime() + 30));
    // tip is exactly 7200 s ahead; the next block's target uses the tip: 2^-2 of genesis target (within compact rounding)
    CHECK(got <= (lim >> 2) + (lim >> 20) && got >= (lim >> 2) - (lim >> 20));
    CHECK(CalculateASERT(LIMIT, G0 - 30, 0, tip->GetBlockTime(), tip->nHeight, 30, 3600, lim) == next(tip, tip->GetBlockTime() + 30));
    // 3) stall rescue: just at the limit -> ASERT, one second later -> powLimit
    const uint32_t asert_bits = next(tip, tip->GetBlockTime() + 1);
    CHECK(asert_bits != LIMIT);
    CHECK(next(tip, tip->GetBlockTime() + 3 * 3600) == next(tip, tip->GetBlockTime() + 1)); // own time does not matter below the limit
    CHECK(next(tip, tip->GetBlockTime() + 3 * 3600 + 1) == LIMIT);
    // 4) the rescue is measured from the NEWEST of the last 11 timestamps, not from the parent: a back-dated parent
    //    (MTP+1) does not bring it closer
    int64_t newest = tip->GetBlockTime();
    CBlockIndex* back = add(newest - 100, next(tip, newest - 100)); // parent stamped earlier than its own parent
    CHECK(next(back, back->GetBlockTime() + 3 * 3600 + 1) != LIMIT);
    CHECK(next(back, newest + 3 * 3600 + 1) == LIMIT);
    // 5) after a rescue block, the next block is ASERT again (not powLimit), and another rescue needs 3 more hours
    const int64_t rt = newest + 3 * 3600 + 1;
    CBlockIndex* r = add(rt, LIMIT);
    CHECK(next(r, rt + 30) == CalculateASERT(LIMIT, G0 - 30, 0, rt, r->nHeight, 30, 3600, lim));
    CHECK(next(r, rt + 3 * 3600) != LIMIT || CalculateASERT(LIMIT, G0 - 30, 0, rt, r->nHeight, 30, 3600, lim) == LIMIT);
    CHECK(next(r, rt + 3 * 3600 + 1) == LIMIT);
    // 6) rescue disabled (regtest-like parameters) -> unchanged behaviour
    p.nASERTStallRescueTime = 0; CHECK(next(tip, tip->GetBlockTime() + 100000) == asert_bits); p.nASERTStallRescueTime = 3 * 3600;
    // 7) a huge gap since genesis (launch late) -> capped at powLimit; huge lead -> very small target, no overflow
    CHECK(next(g, G0 + 400 * 86400) == LIMIT);
    CHECK(CalculateASERT(LIMIT, G0 - 30, 0, G0 + 1, 2'000'000'000, 30, 3600, lim) == 0x01010000 /* target 1 */);
    CHECK(CalculateASERT(LIMIT, G0 - 30, 0, int64_t{0xFFFFFFFF}, 1, 30, 3600, lim) == LIMIT);
    printf("rule harness: %s (%d failures)\n", fails ? "FAILED" : "all checks passed", fails);
    return fails != 0;
}

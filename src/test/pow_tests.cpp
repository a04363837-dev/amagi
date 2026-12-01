// Copyright (c) 2015-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <pow.h>
#include <pow_asert.h>
#include <test/util/random.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <deque>

BOOST_FIXTURE_TEST_SUITE(pow_tests, BasicTestingSetup)

/** AMAGI: the main network retargets with ASERT. The legacy 2016-block retarget code (still used by the disabled
 *  Bitcoin test networks) is tested with Bitcoin's parameters: testnet3's, without its min-difficulty exception. */
static Consensus::Params LegacyRetargetParams(const ArgsManager& args)
{
    Consensus::Params params{CreateChainParams(args, ChainType::TESTNET)->GetConsensus()};
    params.fPowAllowMinDifficultyBlocks = false;
    return params;
}

/* Test calculation of next difficulty target with no constraints applying */
BOOST_AUTO_TEST_CASE(get_next_work)
{
    const auto consensus{LegacyRetargetParams(*m_node.args)};
    int64_t nLastRetargetTime = 1261130161; // Block #30240
    CBlockIndex pindexLast;
    pindexLast.nHeight = 32255;
    pindexLast.nTime = 1262152739;  // Block #32255
    pindexLast.nBits = 0x1d00ffff;

    // Here (and below): expected_nbits is calculated in
    // CalculateNextWorkRequired(); redoing the calculation here would be just
    // reimplementing the same code that is written in pow.cpp. Rather than
    // copy that code, we just hardcode the expected result.
    unsigned int expected_nbits = 0x1d00d86aU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, consensus), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(consensus, pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
}

/* Test the constraint on the upper bound for next work */
BOOST_AUTO_TEST_CASE(get_next_work_pow_limit)
{
    const auto consensus{LegacyRetargetParams(*m_node.args)};
    int64_t nLastRetargetTime = 1231006505; // Block #0
    CBlockIndex pindexLast;
    pindexLast.nHeight = 2015;
    pindexLast.nTime = 1233061996;  // Block #2015
    pindexLast.nBits = 0x1d00ffff;
    unsigned int expected_nbits = 0x1d00ffffU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, consensus), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(consensus, pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
}

/* Test the constraint on the lower bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_lower_limit_actual)
{
    const auto consensus{LegacyRetargetParams(*m_node.args)};
    int64_t nLastRetargetTime = 1279008237; // Block #66528
    CBlockIndex pindexLast;
    pindexLast.nHeight = 68543;
    pindexLast.nTime = 1279297671;  // Block #68543
    pindexLast.nBits = 0x1c05a3f4;
    unsigned int expected_nbits = 0x1c0168fdU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, consensus), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(consensus, pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
    // Test that reducing nbits further would not be a PermittedDifficultyTransition.
    unsigned int invalid_nbits = expected_nbits-1;
    BOOST_CHECK(!PermittedDifficultyTransition(consensus, pindexLast.nHeight+1, pindexLast.nBits, invalid_nbits));
}

/* Test the constraint on the upper bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_upper_limit_actual)
{
    const auto consensus{LegacyRetargetParams(*m_node.args)};
    int64_t nLastRetargetTime = 1263163443; // NOTE: Not an actual block time
    CBlockIndex pindexLast;
    pindexLast.nHeight = 46367;
    pindexLast.nTime = 1269211443;  // Block #46367
    pindexLast.nBits = 0x1c387f6f;
    unsigned int expected_nbits = 0x1d00e1fdU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, consensus), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(consensus, pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
    // Test that increasing nbits further would not be a PermittedDifficultyTransition.
    unsigned int invalid_nbits = expected_nbits+1;
    BOOST_CHECK(!PermittedDifficultyTransition(consensus, pindexLast.nHeight+1, pindexLast.nBits, invalid_nbits));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_negative_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    nBits = UintToArith256(consensus.powLimit).GetCompact(true);
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_overflow_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits{~0x00800000U};
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_too_easy_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 nBits_arith = UintToArith256(consensus.powLimit);
    nBits_arith *= 2;
    nBits = nBits_arith.GetCompact();
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_biger_hash_than_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith = UintToArith256(consensus.powLimit);
    nBits = hash_arith.GetCompact();
    hash_arith *= 2; // hash > nBits
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_zero_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith{0};
    nBits = hash_arith.GetCompact();
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(GetBlockProofEquivalentTime_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    std::vector<CBlockIndex> blocks(10000);
    for (int i = 0; i < 10000; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1269211443 + i * chainParams->GetConsensus().nPowTargetSpacing;
        blocks[i].nBits = 0x207fffff; /* target 0x7fffff000... */
        blocks[i].nChainWork = i ? blocks[i - 1].nChainWork + GetBlockProof(blocks[i - 1]) : arith_uint256(0);
    }

    for (int j = 0; j < 1000; j++) {
        CBlockIndex *p1 = &blocks[m_rng.randrange(10000)];
        CBlockIndex *p2 = &blocks[m_rng.randrange(10000)];
        CBlockIndex *p3 = &blocks[m_rng.randrange(10000)];

        int64_t tdiff = GetBlockProofEquivalentTime(*p1, *p2, *p3, chainParams->GetConsensus());
        BOOST_CHECK_EQUAL(tdiff, p1->GetBlockTime() - p2->GetBlockTime());
    }
}

/* AMAGI: official aserti3-2d test vectors (Bitcoin Cash: 600 s blocks, half-life 172800 s, powLimit 2^224-1), runs 1-10
 * as published with the specification (copy in Electrum ABC, electrumabc/tests/test_asert.py). All 3000 vectors pass in
 * contrib/amagi/asert_vectors_check.sh; a sample of every run is kept here. Fields: anchor nBits, time since the anchor's
 * parent, height since the anchor, expected nBits of the next block. Only differences matter, so run 10 (heights above
 * INT64_MAX) is expressed relative to its anchor. */
struct AsertVector { uint32_t anchor_bits; int64_t time_diff; int64_t height_diff; uint32_t expected; };
static const AsertVector ASERT_VECTORS[] = {
    // test_steady_at_pow_limit (10 vectors, 9 kept)
    {0x1d00ffff, 600, 0, 0x1d00ffff}, {0x1d00ffff, 1200, 1, 0x1d00ffff}, {0x1d00ffff, 1800, 2, 0x1d00ffff},
    {0x1d00ffff, 2400, 3, 0x1d00ffff}, {0x1d00ffff, 3600, 5, 0x1d00ffff}, {0x1d00ffff, 4200, 6, 0x1d00ffff},
    {0x1d00ffff, 4800, 7, 0x1d00ffff}, {0x1d00ffff, 5400, 8, 0x1d00ffff}, {0x1d00ffff, 6000, 9, 0x1d00ffff},
    // test_steady_at_arb_non_limit (10 vectors, 9 kept)
    {0x1a2b3c4d, 600, 0, 0x1a2b3c4d}, {0x1a2b3c4d, 1200, 1, 0x1a2b3c4d}, {0x1a2b3c4d, 1800, 2, 0x1a2b3c4d},
    {0x1a2b3c4d, 2400, 3, 0x1a2b3c4d}, {0x1a2b3c4d, 3600, 5, 0x1a2b3c4d}, {0x1a2b3c4d, 4200, 6, 0x1a2b3c4d},
    {0x1a2b3c4d, 4800, 7, 0x1a2b3c4d}, {0x1a2b3c4d, 5400, 8, 0x1a2b3c4d}, {0x1a2b3c4d, 6000, 9, 0x1a2b3c4d},
    // test_steady_at_minimum_limit (10 vectors, 9 kept)
    {0x01010000, 600, 0, 0x01010000}, {0x01010000, 1200, 1, 0x01010000}, {0x01010000, 1800, 2, 0x01010000},
    {0x01010000, 2400, 3, 0x01010000}, {0x01010000, 3600, 5, 0x01010000}, {0x01010000, 4200, 6, 0x01010000},
    {0x01010000, 4800, 7, 0x01010000}, {0x01010000, 5400, 8, 0x01010000}, {0x01010000, 6000, 9, 0x01010000},
    // test_from_min_halflife_jumps_doubling_target (225 vectors, 12 kept)
    {0x01010000, 173400, 0, 0x01020000}, {0x01010000, 346800, 1, 0x01040000}, {0x01010000, 520200, 2, 0x01080000},
    {0x01010000, 5028600, 28, 0x04200000}, {0x01010000, 9883800, 56, 0x08020000}, {0x01010000, 14739000, 84, 0x0b200000},
    {0x01010000, 19594200, 112, 0x0f020000}, {0x01010000, 24449400, 140, 0x12200000}, {0x01010000, 29304600, 168, 0x16020000},
    {0x01010000, 34159800, 196, 0x19200000}, {0x01010000, 38841600, 223, 0x1d00ffff}, {0x01010000, 39015000, 224, 0x1d00ffff},
    // test_from_pow_limit_series_halflife_block_jumps_w_time_inc_target_halving (225 vectors, 12 kept)
    {0x1d00ffff, 0, 1, 0x1d00fec5}, {0x1d00ffff, 0, 289, 0x1c7f62c0}, {0x1d00ffff, 0, 577, 0x1c3fb160},
    {0x1d00ffff, 0, 8065, 0x190fec58}, {0x1d00ffff, 0, 16129, 0x1600fec5}, {0x1d00ffff, 0, 24193, 0x120fec58},
    {0x1d00ffff, 0, 32257, 0x0f00fec5}, {0x1d00ffff, 0, 40321, 0x0b0fec58}, {0x1d00ffff, 0, 48385, 0x0800fec5},
    {0x1d00ffff, 0, 56449, 0x040fec58}, {0x1d00ffff, 0, 64225, 0x01010000}, {0x1d00ffff, 0, 64513, 0x01010000},
    // test_random_solvetimes_stable_hashrate (1000 vectors, 12 kept)
    {0x1802aee8, 600, 0, 0x1802aee8}, {0x1802aee8, 710, 1, 0x1802ad91}, {0x1802aee8, 727, 2, 0x1802abf8},
    {0x1802aee8, 76749, 125, 0x1802b215}, {0x1802aee8, 158746, 250, 0x1802c5c6}, {0x1802aee8, 229538, 375, 0x1802b9de},
    {0x1802aee8, 302357, 500, 0x1802b3c7}, {0x1802aee8, 382864, 625, 0x1802c342}, {0x1802aee8, 457488, 750, 0x1802c233},
    {0x1802aee8, 517310, 875, 0x1802987c}, {0x1802aee8, 588615, 998, 0x180291e0}, {0x1802aee8, 589138, 999, 0x180291ad},
    // test_random_solvetimes_for_up_ramp_hashrate (1000 vectors, 12 kept)
    {0x1802aee8, 600, 0, 0x1802aee8}, {0x1802aee8, 710, 1, 0x1802ad91}, {0x1802aee8, 727, 2, 0x1802abf8},
    {0x1802aee8, 20947, 125, 0x180227b2}, {0x1802aee8, 25196, 250, 0x18019f60}, {0x1802aee8, 27422, 375, 0x1801363f},
    {0x1802aee8, 29008, 500, 0x1800e710}, {0x1802aee8, 30374, 625, 0x1800abfc}, {0x1802aee8, 31392, 750, 0x177fd0f4},
    {0x1802aee8, 32064, 875, 0x175ee0e9}, {0x1802aee8, 32760, 998, 0x1746c2cd}, {0x1802aee8, 32765, 999, 0x17469789},
    // test_random_solvetimes_for_down_ramping_hashrate (500 vectors, 12 kept)
    {0x1802aee8, 600, 0, 0x1802aee8}, {0x1802aee8, 710, 1, 0x1802ad91}, {0x1802aee8, 727, 2, 0x1802abf8},
    {0x1802aee8, 137533, 62, 0x180400bd}, {0x1802aee8, 502776, 125, 0x180ee2f0}, {0x1802aee8, 1142529, 187, 0x1900a6ef},
    {0x1802aee8, 2117767, 250, 0x191c02ec}, {0x1802aee8, 3353100, 312, 0x1a0d6062}, {0x1802aee8, 4338302, 375, 0x1b025631},
    {0x1802aee8, 5837035, 437, 0x1c03359a}, {0x1802aee8, 7420833, 498, 0x1d00ffff}, {0x1802aee8, 7462333, 499, 0x1d00ffff},
    // test_sequence_300s_blocks_across_s32bit_max_integer_height (10 vectors, 9 kept)
    {0x1802aee8, 900, 1, 0x1802ae16}, {0x1802aee8, 1200, 2, 0x1802ad44}, {0x1802aee8, 1500, 3, 0x1802ac71},
    {0x1802aee8, 1800, 4, 0x1802ab9e}, {0x1802aee8, 2400, 6, 0x1802a9fa}, {0x1802aee8, 2700, 7, 0x1802a929},
    {0x1802aee8, 3000, 8, 0x1802a858}, {0x1802aee8, 3300, 9, 0x1802a787}, {0x1802aee8, 3600, 10, 0x1802a6b7},
    // test_sequence_900s_blocks_across_s64bit_max_integer_height_and_s32bit_max_integer_time (10 vectors, 9 kept)
    {0x1802aee8, 1500, 1, 0x1802afbb}, {0x1802aee8, 2400, 2, 0x1802b08f}, {0x1802aee8, 3300, 3, 0x1802b166},
    {0x1802aee8, 4200, 4, 0x1802b23a}, {0x1802aee8, 6000, 6, 0x1802b3e5}, {0x1802aee8, 6900, 7, 0x1802b4bb},
    {0x1802aee8, 7800, 8, 0x1802b592}, {0x1802aee8, 8700, 9, 0x1802b669}, {0x1802aee8, 9600, 10, 0x1802b73d},
};

BOOST_AUTO_TEST_CASE(amagi_asert_official_vectors)
{
    const arith_uint256 bch_pow_limit{(arith_uint256{1} << 224) - 1};
    for (const auto& v : ASERT_VECTORS) {
        BOOST_CHECK_EQUAL(CalculateASERT(v.anchor_bits, 0, 0, v.time_diff, v.height_diff, 600, 172800, bch_pow_limit), v.expected);
    }
}

BOOST_AUTO_TEST_CASE(amagi_asert_next_work)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    const Consensus::Params& p{chainParams->GetConsensus()};
    BOOST_REQUIRE(p.fPowUseASERT && p.nASERTStallRescueTime > 0);
    const uint32_t limit_bits{UintToArith256(p.powLimit).GetCompact()};
    const arith_uint256 pow_limit{UintToArith256(p.powLimit)};
    const int64_t spacing{p.nPowTargetSpacing}, hl{p.nASERTHalfLife}, rescue{p.nASERTStallRescueTime};
    BOOST_CHECK_EQUAL(chainParams->GenesisBlock().nBits, limit_bits);
    const int64_t g0{chainParams->GenesisBlock().GetBlockTime()};

    std::deque<CBlockIndex> blocks; // stable addresses
    auto add = [&](int64_t time, uint32_t bits) -> CBlockIndex* {
        CBlockIndex* prev{blocks.empty() ? nullptr : &blocks.back()};
        CBlockIndex& b{blocks.emplace_back()};
        b.pprev = prev; b.nHeight = prev ? prev->nHeight + 1 : 0; b.nTime = uint32_t(time); b.nBits = bits; b.BuildSkip();
        return &b;
    };
    auto next = [&](const CBlockIndex* last, int64_t time) { CBlockHeader h; h.nTime = uint32_t(time); return GetNextWorkRequired(last, &h, p); };

    // Exactly on schedule: the genesis target is kept.
    CBlockIndex* tip{add(g0, limit_bits)};
    for (int i = 1; i <= 500; ++i) tip = add(g0 + spacing * i, next(tip, g0 + spacing * i));
    BOOST_CHECK_EQUAL(tip->nBits, limit_bits);
    BOOST_CHECK_EQUAL(next(&blocks.front(), g0 + 400 * 86400), limit_bits); // late launch: capped at powLimit

    // Two half-lives ahead of schedule: target / 4.
    const int n{1000};
    for (int i = 501; i <= n; ++i) { const int64_t t{g0 + spacing * i - (i - 500) * 2 * hl / (n - 500)}; tip = add(t, next(tip, t)); }
    arith_uint256 target;
    target.SetCompact(next(tip, tip->GetBlockTime() + 1));
    BOOST_CHECK(target >= (pow_limit >> 2) - (pow_limit >> 20) && target <= (pow_limit >> 2) + (pow_limit >> 20));
    BOOST_CHECK_EQUAL(next(tip, tip->GetBlockTime() + 1),
                      CalculateASERT(limit_bits, g0 - spacing, 0, tip->GetBlockTime(), tip->nHeight, spacing, hl, pow_limit));

    // Stall rescue: the block's own timestamp matters only past the rescue time, measured from the newest of the
    // last 11 timestamps (a back-dated parent does not bring it closer).
    const uint32_t asert_bits{next(tip, tip->GetBlockTime() + 1)};
    BOOST_CHECK(asert_bits != limit_bits);
    BOOST_CHECK_EQUAL(next(tip, tip->GetBlockTime() + rescue), asert_bits);
    BOOST_CHECK_EQUAL(next(tip, tip->GetBlockTime() + rescue + 1), limit_bits);
    const int64_t newest{tip->GetBlockTime()};
    CBlockIndex* back{add(newest - 100, next(tip, newest - 100))};
    BOOST_CHECK(next(back, back->GetBlockTime() + rescue + 1) != limit_bits);
    BOOST_CHECK_EQUAL(next(back, newest + rescue + 1), limit_bits);
    // After a rescue block, ASERT applies again (anchored at genesis, so the rescue's nBits does not persist).
    const int64_t rt{newest + rescue + 1};
    CBlockIndex* r{add(rt, limit_bits)};
    BOOST_CHECK_EQUAL(next(r, rt + spacing), CalculateASERT(limit_bits, g0 - spacing, 0, rt, r->nHeight, spacing, hl, pow_limit));
    BOOST_CHECK_EQUAL(next(r, rt + rescue + 1), limit_bits);
    // With ASERT there is no bound on a single step: header presync does not restrict it.
    BOOST_CHECK(PermittedDifficultyTransition(p, r->nHeight + 1, limit_bits, 0x01010000));

    // Extremes: far ahead gives the hardest target (1), far behind gives powLimit, without overflow.
    BOOST_CHECK_EQUAL(CalculateASERT(limit_bits, g0 - spacing, 0, g0 + 1, 2'000'000'000, spacing, hl, pow_limit), 0x01010000U);
    BOOST_CHECK_EQUAL(CalculateASERT(limit_bits, g0 - spacing, 0, int64_t{0xFFFFFFFF}, 1, spacing, hl, pow_limit), limit_bits);
}

void sanity_check_chainparams(const ArgsManager& args, ChainType chain_type)
{
    const auto chainParams = CreateChainParams(args, chain_type);
    const auto consensus = chainParams->GetConsensus();

    // hash genesis is correct
    BOOST_CHECK_EQUAL(consensus.hashGenesisBlock, chainParams->GenesisBlock().GetHash());

    // target timespan is an even multiple of spacing
    BOOST_CHECK_EQUAL(consensus.nPowTargetTimespan % consensus.nPowTargetSpacing, 0);

    // genesis nBits is positive, doesn't overflow and is lower than powLimit
    arith_uint256 pow_compact;
    bool neg, over;
    pow_compact.SetCompact(chainParams->GenesisBlock().nBits, &neg, &over);
    BOOST_CHECK(!neg);
    BOOST_CHECK(pow_compact != 0);
    BOOST_CHECK(!over);
    BOOST_CHECK(UintToArith256(consensus.powLimit) >= pow_compact);

    // AMAGI: ASERT needs 17 spare high bits in powLimit, and the stall rescue must be out of reach of future timestamps
    if (consensus.fPowUseASERT) {
        BOOST_CHECK((UintToArith256(consensus.powLimit) >> 239) == 0);
        BOOST_CHECK(consensus.nASERTHalfLife > 0);
        BOOST_CHECK(consensus.nASERTStallRescueTime == 0 || consensus.nASERTStallRescueTime >= MAX_FUTURE_BLOCK_TIME + 3600);
    }

    // check max target * 4*nPowTargetTimespan doesn't overflow -- see pow.cpp:CalculateNextWorkRequired()
    if (!consensus.fPowNoRetargeting) {
        arith_uint256 targ_max{UintToArith256(uint256{"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"})};
        targ_max /= consensus.nPowTargetTimespan*4;
        BOOST_CHECK(UintToArith256(consensus.powLimit) < targ_max);
    }
}

BOOST_AUTO_TEST_CASE(ChainParams_MAIN_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(ChainParams_REGTEST_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::REGTEST);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::TESTNET);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET4_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::TESTNET4);
}

BOOST_AUTO_TEST_CASE(ChainParams_SIGNET_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::SIGNET);
}

BOOST_AUTO_TEST_SUITE_END()

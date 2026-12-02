// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow.h>
#include <pow_asert.h>

#include <algorithm>
#include <arith_uint256.h>
#include <chain.h>
#include <primitives/block.h>
#include <uint256.h>
#include <util/check.h>

/**
 * AMAGI: ASERT difficulty (aserti3-2d, as specified and used by Bitcoin Cash since 2020), anchored at the genesis block.
 * Every block, target = genesis_target * 2^((time_since_genesis_parent - spacing * (blocks_since_genesis + 1)) / half_life).
 * Timestamps only move the target relative to a fixed schedule, so a block with a skewed timestamp affects only the
 * next block, and the following honest block cancels it. After a pause, blocks catch up to the time schedule
 * (total issuance stays on schedule). The genesis timestamp must therefore be set at launch time.
 */
static unsigned int GetNextASERTWorkRequired(const CBlockIndex* pindexLast, const Consensus::Params& params)
{
    const CBlockIndex* anchor{pindexLast->GetAncestor(0)};
    assert(anchor != nullptr);
    // The genesis block has no parent: treat its parent timestamp as one block spacing earlier, so that a chain
    // exactly on schedule keeps the genesis target (exponent 0 for block 1 when the genesis is the previous block).
    return CalculateASERT(anchor->nBits, anchor->GetBlockTime() - params.nPowTargetSpacing, anchor->nHeight,
                          pindexLast->GetBlockTime(), pindexLast->nHeight,
                          params.nPowTargetSpacing, params.nASERTHalfLife, UintToArith256(params.powLimit));
}

/** AMAGI: newest timestamp among the last 11 blocks (the median-time-past window) ending at pindex. */
static int64_t NewestRecentBlockTime(const CBlockIndex* pindex)
{
    int64_t newest{pindex->GetBlockTime()};
    for (int i = 1; i < CBlockIndex::nMedianTimeSpan && (pindex = pindex->pprev); ++i) {
        newest = std::max(newest, pindex->GetBlockTime());
    }
    return newest;
}

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    assert(pindexLast != nullptr);
    if (params.fPowUseASERT && !params.fPowNoRetargeting) {
        // AMAGI stall rescue. With ASERT the target of a block is fixed by its parent, so if most of the hashrate
        // leaves at once (for example a merged-mining pool that was 2^18 times the rest), the next block could take
        // months and the chain would never get the timestamps it needs to lower the difficulty. A block whose own
        // timestamp is more than nASERTStallRescueTime after the newest of the previous 11 timestamps must
        // therefore use the easiest target (powLimit). The rescue time is larger than MAX_FUTURE_BLOCK_TIME plus a
        // one-hour margin, so on a live chain nobody can reach it by stamping a block in the future: it needs the
        // whole recent window to be at least an hour old in real time. It is only one block: the block after it is
        // computed by ASERT again (anchored at genesis, not at the rescue block's nBits), already easier because of
        // the elapsed time; a further rescue needs another nASERTStallRescueTime. Same idea as the Bitcoin Cash
        // testnet rule REQ-ASERT-TESTNET-DIFF-RESET, made safe for a main network by the delay.
        if (params.nASERTStallRescueTime > 0 && pblock != nullptr &&
            pblock->GetBlockTime() > NewestRecentBlockTime(pindexLast) + params.nASERTStallRescueTime) {
            return UintToArith256(params.powLimit).GetCompact();
        }
        return GetNextASERTWorkRequired(pindexLast, params);
    }
    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    // Only change once per difficulty adjustment interval
    if ((pindexLast->nHeight+1) % params.DifficultyAdjustmentInterval() != 0)
    {
        if (params.fPowAllowMinDifficultyBlocks)
        {
            // Special difficulty rule for testnet:
            // If the new block's timestamp is more than 2* 10 minutes
            // then it MUST be a min-difficulty block.
            if (pblock->GetBlockTime() > pindexLast->GetBlockTime() + params.nPowTargetSpacing*2)
                return nProofOfWorkLimit;
            else
            {
                // Return the last non-special-min-difficulty-rules-block
                const CBlockIndex* pindex = pindexLast;
                while (pindex->pprev && pindex->nHeight % params.DifficultyAdjustmentInterval() != 0 && pindex->nBits == nProofOfWorkLimit)
                    pindex = pindex->pprev;
                return pindex->nBits;
            }
        }
        return pindexLast->nBits;
    }

    // Go back by what we want to be 14 days worth of blocks
    int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
    assert(nHeightFirst >= 0);
    const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
    assert(pindexFirst);

    return CalculateNextWorkRequired(pindexLast, pindexFirst->GetBlockTime(), params);
}

unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params& params)
{
    if (params.fPowNoRetargeting)
        return pindexLast->nBits;

    // Limit adjustment step
    int64_t nActualTimespan = pindexLast->GetBlockTime() - nFirstBlockTime;
    if (nActualTimespan < params.nPowTargetTimespan/4)
        nActualTimespan = params.nPowTargetTimespan/4;
    if (nActualTimespan > params.nPowTargetTimespan*4)
        nActualTimespan = params.nPowTargetTimespan*4;

    // Retarget
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    arith_uint256 bnNew;

    // Special difficulty rule for Testnet4
    if (params.enforce_BIP94) {
        // Here we use the first block of the difficulty period. This way
        // the real difficulty is always preserved in the first block as
        // it is not allowed to use the min-difficulty exception.
        int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
        const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
        bnNew.SetCompact(pindexFirst->nBits);
    } else {
        bnNew.SetCompact(pindexLast->nBits);
    }

    bnNew *= nActualTimespan;
    bnNew /= params.nPowTargetTimespan;

    if (bnNew > bnPowLimit)
        bnNew = bnPowLimit;

    return bnNew.GetCompact();
}

// Check that on difficulty adjustments, the new difficulty does not increase
// or decrease beyond the permitted limits.
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits)
{
    if (params.fPowAllowMinDifficultyBlocks) return true;
    // AMAGI: with ASERT the target changes every block depending on timestamps; it is fully checked
    // in ContextualCheckBlockHeader, so presync does not bound it (as on Bitcoin's test networks).
    if (params.fPowUseASERT) return true;

    if (height % params.DifficultyAdjustmentInterval() == 0) {
        int64_t smallest_timespan = params.nPowTargetTimespan/4;
        int64_t largest_timespan = params.nPowTargetTimespan*4;

        const arith_uint256 pow_limit = UintToArith256(params.powLimit);
        arith_uint256 observed_new_target;
        observed_new_target.SetCompact(new_nbits);

        // Calculate the largest difficulty value possible:
        arith_uint256 largest_difficulty_target;
        largest_difficulty_target.SetCompact(old_nbits);
        largest_difficulty_target *= largest_timespan;
        largest_difficulty_target /= params.nPowTargetTimespan;

        if (largest_difficulty_target > pow_limit) {
            largest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 maximum_new_target;
        maximum_new_target.SetCompact(largest_difficulty_target.GetCompact());
        if (maximum_new_target < observed_new_target) return false;

        // Calculate the smallest difficulty value possible:
        arith_uint256 smallest_difficulty_target;
        smallest_difficulty_target.SetCompact(old_nbits);
        smallest_difficulty_target *= smallest_timespan;
        smallest_difficulty_target /= params.nPowTargetTimespan;

        if (smallest_difficulty_target > pow_limit) {
            smallest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 minimum_new_target;
        minimum_new_target.SetCompact(smallest_difficulty_target.GetCompact());
        if (minimum_new_target > observed_new_target) return false;
    } else if (old_nbits != new_nbits) {
        return false;
    }
    return true;
}

// Bypasses the actual proof of work check during fuzz testing with a simplified validation checking whether
// the most significant bit of the last byte of the hash is set.
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    if (EnableFuzzDeterminism()) return (hash.data()[31] & 0x80) == 0;
    return CheckProofOfWorkImpl(hash, nBits, params);
}

std::optional<arith_uint256> DeriveTarget(unsigned int nBits, const uint256 pow_limit)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(pow_limit))
        return {};

    return bnTarget;
}

bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    auto bnTarget{DeriveTarget(nBits, params.powLimit)};
    if (!bnTarget) return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}

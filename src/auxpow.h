// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2011 Vince Durham (original merged-mining design)
// Copyright (c) 2014-2026 Daniel Kraft and the Namecoin developers (AuxPoW format and rules followed here)
// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_AUXPOW_H
#define BITCOIN_AUXPOW_H

#include <primitives/pureheader.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <uint256.h>

#include <vector>

class CBlockHeader;
namespace Consensus { struct Params; }

/** Maximum serialized size of a merged-mining proof. Keeps every headers message under the network message limit. */
static constexpr size_t MAX_AUXPOW_SIZE{10'000};

/** Magic bytes that precede the AMAGI block hash (or chain Merkle root) in the parent chain's coinbase. */
static constexpr unsigned char MERGED_MINING_HEADER[4] = {0xfa, 0xbe, 'm', 'm'};

/**
 * Proof that an AMAGI block was merge-mined in a parent-chain block (e.g. Bitcoin).
 * Serialization follows the Namecoin AuxPoW format, so existing merged-mining pool software can produce it:
 * coinbase tx (no witness), unused block hash, coinbase Merkle branch, coinbase index (0),
 * chain Merkle branch, chain index, parent block header.
 */
class CAuxPow
{
public:
    CTransactionRef coinbaseTx;
    uint256 hashBlock;                    //!< unused, kept for format compatibility
    std::vector<uint256> vMerkleBranch;   //!< coinbase -> parent block Merkle root
    int32_t nIndex{0};                    //!< position of the coinbase in the parent block (must be 0)
    std::vector<uint256> vChainMerkleBranch; //!< AMAGI block hash -> chain Merkle root (several merged chains)
    int32_t nChainIndex{0};
    CPureBlockHeader parentBlock;

    SERIALIZE_METHODS(CAuxPow, obj)
    {
        READWRITE(TX_NO_WITNESS(obj.coinbaseTx), obj.hashBlock, obj.vMerkleBranch, obj.nIndex,
                  obj.vChainMerkleBranch, obj.nChainIndex, obj.parentBlock);
    }

    /** Check that this proof commits to aux_block_hash for chain `chain_id`. Does not check the parent's work. */
    bool Check(const uint256& aux_block_hash, int32_t chain_id, const Consensus::Params& params, std::string& error) const;

    uint256 GetParentBlockHash() const { return parentBlock.GetHash(); }

    static uint256 CheckMerkleBranch(uint256 hash, const std::vector<uint256>& branch, int32_t index);
    /** Slot of chain_id in a chain Merkle tree of height h, from the nonce in the parent coinbase. */
    static int32_t GetExpectedIndex(uint32_t nonce, int32_t chain_id, unsigned int h);
};

/** Full proof-of-work check of an AMAGI header: normal PoW, or AuxPoW with the parent block meeting our target. */
bool CheckBlockProofOfWork(const CBlockHeader& block, const Consensus::Params& params);

#endif // BITCOIN_AUXPOW_H

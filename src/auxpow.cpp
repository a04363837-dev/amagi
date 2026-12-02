// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2011 Vince Durham (original merged-mining design)
// Copyright (c) 2014-2026 Daniel Kraft and the Namecoin developers (AuxPoW format and rules followed here)
// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <auxpow.h>

#include <consensus/params.h>
#include <hash.h>
#include <logging.h>
#include <pow.h>
#include <primitives/block.h>
#include <script/script.h>

#include <algorithm>

uint256 CAuxPow::CheckMerkleBranch(uint256 hash, const std::vector<uint256>& branch, int32_t index)
{
    if (index == -1) return uint256();
    for (const uint256& other : branch) {
        if (index & 1) {
            hash = Hash(other, hash);
        } else {
            hash = Hash(hash, other);
        }
        index >>= 1;
    }
    return hash;
}

int32_t CAuxPow::GetExpectedIndex(uint32_t nonce, int32_t chain_id, unsigned int h)
{
    // Choose a pseudo-random slot in the chain Merkle tree that depends on the chain ID,
    // so one parent block cannot commit to two different blocks of the same chain.
    uint32_t rand = nonce;
    rand = rand * 1103515245 + 12345;
    rand += chain_id;
    rand = rand * 1103515245 + 12345;
    return rand % (1u << h);
}

bool CAuxPow::Check(const uint256& aux_block_hash, int32_t chain_id, const Consensus::Params& params, std::string& error) const
{
    if (!coinbaseTx || coinbaseTx->vin.empty()) { error = "auxpow has no parent coinbase"; return false; }
    if (nIndex != 0) { error = "auxpow coinbase is not at index 0 of the parent block"; return false; }
    if (params.fStrictChainId && parentBlock.nVersion >> 16 == chain_id) { error = "auxpow parent block has our chain ID"; return false; }
    if (vChainMerkleBranch.size() > 30) { error = "auxpow chain Merkle branch too long"; return false; }

    // The chain Merkle root (our block hash if we are the only merged chain) must be committed in the parent coinbase.
    const uint256 root_hash{CheckMerkleBranch(aux_block_hash, vChainMerkleBranch, nChainIndex)};
    std::vector<unsigned char> root(root_hash.begin(), root_hash.end());
    std::reverse(root.begin(), root.end()); // committed in display (big-endian) order

    // The coinbase must really be in the parent block.
    if (CheckMerkleBranch(coinbaseTx->GetHash().ToUint256(), vMerkleBranch, nIndex) != parentBlock.hashMerkleRoot) {
        error = "auxpow coinbase Merkle branch does not match the parent block"; return false;
    }

    const CScript& script{coinbaseTx->vin[0].scriptSig};
    const auto head = std::search(script.begin(), script.end(), std::begin(MERGED_MINING_HEADER), std::end(MERGED_MINING_HEADER));
    const auto pc = std::search(script.begin(), script.end(), root.begin(), root.end());
    if (pc == script.end()) { error = "auxpow chain Merkle root missing from the parent coinbase"; return false; }

    if (head != script.end()) {
        // Only one merged-mining header allowed, immediately before the root.
        if (std::search(head + 1, script.end(), std::begin(MERGED_MINING_HEADER), std::end(MERGED_MINING_HEADER)) != script.end()) {
            error = "multiple merged-mining headers in the parent coinbase"; return false;
        }
        if (head + sizeof(MERGED_MINING_HEADER) != pc) { error = "merged-mining header is not just before the chain Merkle root"; return false; }
    } else if (pc - script.begin() > 20) {
        // Legacy form without the header: the root must be near the start of the coinbase.
        error = "auxpow chain Merkle root must start in the first 20 bytes of the parent coinbase"; return false;
    }

    // Tree size and nonce follow the root.
    auto it = pc + root.size();
    if (script.end() - it < 8) { error = "auxpow missing chain Merkle tree size and nonce"; return false; }
    const uint32_t size{uint32_t(it[0]) | uint32_t(it[1]) << 8 | uint32_t(it[2]) << 16 | uint32_t(it[3]) << 24};
    const unsigned int merkle_height{static_cast<unsigned int>(vChainMerkleBranch.size())};
    if (size != (1u << merkle_height)) { error = "auxpow chain Merkle tree size does not match the branch"; return false; }
    it += 4;
    const uint32_t nonce{uint32_t(it[0]) | uint32_t(it[1]) << 8 | uint32_t(it[2]) << 16 | uint32_t(it[3]) << 24};
    if (nChainIndex != GetExpectedIndex(nonce, chain_id, merkle_height)) { error = "auxpow wrong chain index"; return false; }
    return true;
}

bool CheckBlockProofOfWork(const CBlockHeader& block, const Consensus::Params& params)
{
    // Every block after the genesis must carry our chain ID, whatever its version
    // (protects against reusing blocks or proofs made for another chain).
    if (params.fStrictChainId && !block.hashPrevBlock.IsNull() && block.GetChainId() != params.nAuxpowChainId) {
        LogDebug(BCLog::VALIDATION, "block %s does not have our chain ID (got %d, expected %d)\n",
                 block.GetHash().ToString(), block.GetChainId(), params.nAuxpowChainId);
        return false;
    }

    if (!block.IsAuxpow()) {
        if (block.auxpow) return false;
        return CheckProofOfWork(block.GetHash(), block.nBits, params); // mined directly
    }

    if (!block.auxpow) return false;
    if (GetSerializeSize(*block.auxpow) > MAX_AUXPOW_SIZE) {
        LogDebug(BCLog::VALIDATION, "auxpow too large in block %s\n", block.GetHash().ToString());
        return false;
    }
    std::string error;
    if (!block.auxpow->Check(block.GetHash(), block.GetChainId(), params, error)) {
        LogDebug(BCLog::VALIDATION, "auxpow check failed for block %s: %s\n", block.GetHash().ToString(), error);
        return false;
    }
    // The parent block's hash must meet AMAGI's own target.
    return CheckProofOfWork(block.auxpow->GetParentBlockHash(), block.nBits, params);
}

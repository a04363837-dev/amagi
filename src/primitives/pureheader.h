// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_PUREHEADER_H
#define BITCOIN_PRIMITIVES_PUREHEADER_H

#include <hash.h>
#include <serialize.h>
#include <uint256.h>

#include <cstdint>

/** A plain 80-byte block header, as used by the parent chain (e.g. Bitcoin) inside an AuxPoW proof. */
class CPureBlockHeader
{
public:
    int32_t nVersion{0};
    uint256 hashPrevBlock;
    uint256 hashMerkleRoot;
    uint32_t nTime{0};
    uint32_t nBits{0};
    uint32_t nNonce{0};

    SERIALIZE_METHODS(CPureBlockHeader, obj) { READWRITE(obj.nVersion, obj.hashPrevBlock, obj.hashMerkleRoot, obj.nTime, obj.nBits, obj.nNonce); }

    uint256 GetHash() const { return (HashWriter{} << *this).GetHash(); }
};

#endif // BITCOIN_PRIMITIVES_PUREHEADER_H

// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POLICY_ANTISPAM_H
#define BITCOIN_POLICY_ANTISPAM_H

#include <uint256.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

struct CMutableTransaction;

/** AMAGI memory-hard anti-spam parameters (Argon2id). */
static constexpr uint32_t ANTISPAM_ARGON2_MEMORY_KIB{4096}; //!< 4 MiB per attempt
static constexpr uint32_t ANTISPAM_ARGON2_ITERATIONS{1};
static constexpr uint32_t ANTISPAM_ARGON2_LANES{1};

/** Argon2id(txid, salt "AMAGI-antispam-v1") -> 32 bytes, interpreted big-endian like a block hash. */
uint256 FreeTxPowHash(const uint256& txid);

/** True if the memory-hard hash of txid has at least `bits` leading zero bits. */
bool CheckFreeTxPow(const uint256& txid, unsigned int bits);

/** Same as CheckFreeTxPow, but remembers txids already proven (for `bits` at or below the cached value),
 *  so transactions verified on mempool entry are not recomputed when the block arrives. */
bool CheckFreeTxPowCached(const uint256& txid, unsigned int bits);

/** Leading zero bits achieved by the memory-hard proof of txid (computed once, then cached). */
unsigned int FreeTxPowBitsCached(const uint256& txid);

/** Compute missing proofs for these txids in parallel and cache them (used before connecting a block). */
void WarmFreeTxPowCache(const std::vector<uint256>& txids);

/** Grind the anti-spam proof of a free transaction by varying the nSequence of input 0:
 *  nSequence = SEQUENCE_LOCKTIME_DISABLE_FLAG | n, n = 0, 1, ... < 0x7ffffffd. Bit 31 stays set (BIP68 relative
 *  locktime disabled) and the value stays below 0xfffffffe (final, signals BIP125 replaceability).
 *  Run it on the UNSIGNED transaction: with only native segwit inputs signing does not change the txid.
 *  On success mtx holds the solution and the number of attempts is returned; std::nullopt if mtx has no
 *  inputs, the search space is exhausted, or `interrupt` returned true. Shared by grindtxpow and the wallet. */
std::optional<uint64_t> GrindFreeTxPow(CMutableTransaction& mtx, unsigned int bits, const std::function<bool()>& interrupt = {});

#endif // BITCOIN_POLICY_ANTISPAM_H

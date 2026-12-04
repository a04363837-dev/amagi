// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POLICY_ANTISPAM_H
#define BITCOIN_POLICY_ANTISPAM_H

#include <uint256.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

struct CMutableTransaction;

/** AMAGI memory-hard anti-spam parameters (Argon2id). */
static constexpr uint32_t ANTISPAM_ARGON2_MEMORY_KIB{4096}; //!< 4 MiB per attempt
static constexpr uint32_t ANTISPAM_ARGON2_ITERATIONS{1};
static constexpr uint32_t ANTISPAM_ARGON2_LANES{1};

/** Memory-hard hash of a free transaction's proof, 32 bytes, interpreted big-endian like a block hash.
 *  v1 (anchor is null): Argon2id(txid, salt "AMAGI-antispam-v1").
 *  v2 (anchor set): Argon2id(txid, salt = anchor) — the proof binds to a recent block hash, so it cannot be
 *  precomputed in bulk and expires once that block leaves the anchor window. */
uint256 FreeTxPowHash(const uint256& txid, const uint256& anchor);

/** True if the memory-hard hash of (txid, anchor) has at least `bits` leading zero bits. */
bool CheckFreeTxPow(const uint256& txid, const uint256& anchor, unsigned int bits);

/** Same as CheckFreeTxPow, but remembers (txid, anchor) pairs already proven (for `bits` at or below the cached
 *  value), so transactions verified on mempool entry are not recomputed when the block arrives. */
bool CheckFreeTxPowCached(const uint256& txid, const uint256& anchor, unsigned int bits);

/** Leading zero bits achieved by the memory-hard proof of (txid, anchor) (computed once, then cached). */
unsigned int FreeTxPowBitsCached(const uint256& txid, const uint256& anchor);

/** Compute missing proofs for these (txid, anchor) pairs in parallel and cache them (used before connecting a block). */
void WarmFreeTxPowCache(const std::vector<std::pair<uint256, uint256>>& items);

/** Proof bits for (txid, anchor) if already cached, without computing anything. */
std::optional<unsigned int> FreeTxPowBitsIfCached(const uint256& txid, const uint256& anchor);

/** Number of proof evaluations performed through the cache so far (lets net_processing charge them to peers). */
uint64_t AntispamComputeCount();

/** AMAGI relay protection (node policy, not consensus). Verifying a new free-transaction proof costs one Argon2
 *  run (~4 ms). These token buckets bound that work no matter how many peers or transactions an attacker uses:
 *  - globally: at most ANTISPAM_RELAY_RATE uncached verifications per second (bursts up to ANTISPAM_RELAY_BURST);
 *  - per peer: at most ANTISPAM_PEER_RATE per second (bursts up to ANTISPAM_PEER_BURST), so one peer cannot use
 *    up the global budget alone.
 *  A completely full free lane is ~133 tx/s (4,000 per 30 s block): it fits the global rate, and two peers relaying
 *  it in full cover it. Worst case under attack: free transactions are delayed; paid ones are never limited. */
static constexpr double ANTISPAM_RELAY_RATE{150.0};
static constexpr double ANTISPAM_RELAY_BURST{1500.0};
static constexpr double ANTISPAM_PEER_RATE{75.0};
static constexpr double ANTISPAM_PEER_BURST{750.0};

/** Take one token from the global verification bucket; false if the node is at its maximum verification rate. */
bool AntispamRelayRateAllow();

/** Grind the anti-spam proof of a free transaction by varying the nSequence of input 0:
 *  nSequence = SEQUENCE_LOCKTIME_DISABLE_FLAG | n, n = 0, 1, ... < 0x7ffffffd. Bit 31 stays set (BIP68 relative
 *  locktime disabled) and the value stays below 0xfffffffe (final, signals BIP125 replaceability).
 *  Run it on the UNSIGNED transaction: with only native segwit inputs signing does not change the txid.
 *  On success mtx holds the solution and the number of attempts is returned; std::nullopt if mtx has no
 *  inputs, the search space is exhausted, or `interrupt` returned true. Shared by grindtxpow and the wallet. */
std::optional<uint64_t> GrindFreeTxPow(CMutableTransaction& mtx, const uint256& anchor, unsigned int bits, const std::function<bool()>& interrupt = {});

#endif // BITCOIN_POLICY_ANTISPAM_H

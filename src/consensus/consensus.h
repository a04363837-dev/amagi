// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_CONSENSUS_H
#define BITCOIN_CONSENSUS_CONSENSUS_H

#include <cstddef>
#include <cstdint>

/** The maximum allowed size for a serialized block, in bytes (only for buffer size limits) */
inline constexpr unsigned int MAX_BLOCK_SERIALIZED_SIZE{4'000'000};
/** The maximum allowed weight for a block, see BIP 141 (network rule) */
inline constexpr unsigned int MAX_BLOCK_WEIGHT{4'000'000};
/** The maximum allowed number of signature check operations in a block (network rule) */
inline constexpr int64_t MAX_BLOCK_SIGOPS_COST{80'000};
/** Coinbase transaction outputs can only be spent after this number of new blocks (network rule) */
inline constexpr int COINBASE_MATURITY = 100;

inline constexpr int WITNESS_SCALE_FACTOR = 4;

inline constexpr size_t MIN_TRANSACTION_WEIGHT = WITNESS_SCALE_FACTOR * 60; // 60 is the lower bound for the size of a valid serialized CTransaction
inline constexpr size_t MIN_SERIALIZABLE_TRANSACTION_WEIGHT = WITNESS_SCALE_FACTOR * 10; // 10 is the lower bound for the size of a serialized CTransaction

/** Flags for nSequence and nLockTime locks */
/** Interpret sequence numbers as relative lock-time constraints. */
inline constexpr unsigned int LOCKTIME_VERIFY_SEQUENCE = (1 << 0);

/**
 * Maximum number of seconds that the timestamp of the first
 * block of a difficulty adjustment period is allowed to
 * be earlier than the last block of the previous period (BIP94).
 */
inline constexpr int64_t MAX_TIMEWARP = 600;

/** AMAGI consensus rules (zero-fee transactions with memory-hard anti-spam, and a priority lane). */
/** Leading zero bits required in Argon2id(txid) for a free transaction to be valid in a block. */
inline constexpr unsigned int AMAGI_FREE_TX_POW_BITS{6};
/** Maximum number of free transactions per block. Bounds the worst-case cost of verifying a block whose anti-spam
 *  proofs are not cached (about 4000 Argon2 runs, ~11 CPU-seconds) while still allowing >130 free tx per second. */
inline constexpr unsigned int AMAGI_MAX_FREE_TXS_PER_BLOCK{4000};
/** Maximum share (percent) of MAX_BLOCK_WEIGHT that priority-lane (paid) transactions may use in a block. */
inline constexpr unsigned int AMAGI_PRIORITY_MAX_BLOCK_PERCENT{30};
/** AMAGI anti-spam v2: a free transaction's anchor block (carried in nLockTime as a height) must lie within this many
 *  blocks before the block that includes it. Older anchors are expired, so proofs cannot be precomputed in bulk and an
 *  attacker is limited to their real-time hash power rather than a stockpile. ~50 min at 30 s blocks. */
inline constexpr int AMAGI_ANTISPAM_ANCHOR_WINDOW{100};
/** AMAGI anti-spam v2, adaptive difficulty: the proof bits a free transaction needs rise with recent block load.
 *  Load = average number of non-coinbase transactions per block over the last AMAGI_ANTISPAM_LOAD_WINDOW blocks
 *  (read from the block index, so every node computes the same value). Below AMAGI_ANTISPAM_LOAD_STEP the base
 *  AMAGI_FREE_TX_POW_BITS apply; each doubling of the load from there adds one bit (each bit doubles the cost of a
 *  proof), up to AMAGI_ANTISPAM_MAX_EXTRA_BITS. 250/500/1000/2000/4000+ tx per block -> +1/+2/+3/+4/+5 bits. */
inline constexpr int AMAGI_ANTISPAM_LOAD_WINDOW{12};
inline constexpr unsigned int AMAGI_ANTISPAM_LOAD_STEP{250};
inline constexpr unsigned int AMAGI_ANTISPAM_MAX_EXTRA_BITS{5};
/** A transaction is in the priority lane if it pays at least 1 satoshi per byte of its NON-WITNESS serialization.
 *  Using the non-witness size (like the txid) means a third party cannot flip a paid transaction into a
 *  "free" one, without proof, by padding its witness. The 30% quota still counts the full weight. */
inline constexpr bool AmagiIsPriorityTx(int64_t fee, int64_t stripped_size) { return fee >= stripped_size; }

#endif // BITCOIN_CONSENSUS_CONSENSUS_H

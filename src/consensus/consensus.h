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
/** AMAGI 0.2.2 (soft fork from consensus.amagiFreeTxSizeHeight; relay policy at once): free transactions are priced by
 *  size, witness included. The base proof covers AMAGI_FREE_TX_SIZE_STEP bytes; every doubling of the size above it
 *  adds one leading zero bit (each bit doubles the work), so the cost grows with the space used, as fees do. Free
 *  transactions are capped at AMAGI_FREE_TX_MAX_SIZE bytes (larger ones must pay the priority fee), and the free
 *  transactions of a block at AMAGI_MAX_FREE_TX_BYTES_PER_BLOCK bytes in total. */
inline constexpr uint64_t AMAGI_FREE_TX_MAX_SIZE{10'000};
inline constexpr uint64_t AMAGI_FREE_TX_SIZE_STEP{500};
inline constexpr uint64_t AMAGI_MAX_FREE_TX_BYTES_PER_BLOCK{1'000'000};
inline constexpr unsigned int AmagiFreeTxSizeExtraBits(uint64_t total_size)
{
    unsigned int bits{0};
    for (uint64_t covered{AMAGI_FREE_TX_SIZE_STEP}; total_size > covered; covered *= 2) ++bits;
    return bits;
}
/** AMAGI 0.2.2 (same soft fork height): coin-age pricing. A free transaction's proof needs extra bits when the coins it
 *  spends are young or small for its size. Its "coin age" is the sum over its inputs of value (satoshis) x age (blocks
 *  since the coin was created, 0 for coins created in the same block or still unconfirmed). It needs
 *  AMAGI_FREE_TX_AGE_TARGET per byte; each halving below that adds one bit, up to AMAGI_FREE_TX_AGE_MAX_BITS.
 *  Ordinary payments with coins held for a while pay nothing extra; re-spending freshly split coins (spam) costs up to
 *  2^10 times the work. The target is 1 AMG held for 60 blocks (30 minutes) per 250 bytes. Extra bits only add to the
 *  0.2.0 requirement, never lower it, so this is a soft fork. */
inline constexpr uint64_t AMAGI_FREE_TX_AGE_TARGET{100'000'000ULL * 60 / 250};
inline constexpr unsigned int AMAGI_FREE_TX_AGE_MAX_BITS{10};
/** Accumulates the coin age of a free transaction, saturating at the amount needed (no overflow). */
class AmagiCoinAge
{
    uint64_t m_need;
    uint64_t m_acc{0};
public:
    explicit AmagiCoinAge(uint64_t total_size) : m_need{AMAGI_FREE_TX_AGE_TARGET * total_size} {}
    void Add(int64_t value, int64_t age)
    {
        if (m_acc >= m_need || value <= 0 || age <= 0) return;
        const uint64_t v{static_cast<uint64_t>(value)}, a{static_cast<uint64_t>(age)}, room{m_need - m_acc};
        m_acc += (v > room / a) ? room : v * a;
    }
    unsigned int PenaltyBits() const
    {
        unsigned int bits{0};
        while (bits < AMAGI_FREE_TX_AGE_MAX_BITS && (m_acc << bits) < m_need) ++bits;
        return bits;
    }
};

/** Upper bound on the witness of one input a wallet can spend for free (P2WPKH: count + 73-byte signature + 34-byte
 *  key; P2TR key path is smaller), used to price a free transaction before it is signed. */
inline constexpr uint64_t AMAGI_FREE_TX_WITNESS_PER_INPUT_MAX{110};
/** Maximum share (percent) of MAX_BLOCK_WEIGHT that priority-lane (paid) transactions may use in a block. */
inline constexpr unsigned int AMAGI_PRIORITY_MAX_BLOCK_PERCENT{30};
/** AMAGI anti-spam v2: a free transaction's anchor block (carried in nLockTime as a height) must lie within this many
 *  blocks before the block that includes it. Older anchors are expired, so proofs cannot be precomputed in bulk and an
 *  attacker is limited to their real-time hash power rather than a stockpile. ~50 min at 30 s blocks. */
inline constexpr int AMAGI_ANTISPAM_ANCHOR_WINDOW{100};
/** Wallets bind free-transaction proofs to the block this many blocks deep (1 = the tip), so ordinary block races at
 *  the tip do not change the anchor. Policy only, not consensus: any anchor in the window stays valid. (0.2.1) */
inline constexpr int AMAGI_ANTISPAM_ANCHOR_DEPTH{6};
/** Extra verification-budget tokens charged to a peer whose free transaction's proof does not match our block at its
 *  anchor height while we cannot tell it was on another fork (0.2.1). Throttles junk without disconnecting. */
inline constexpr double AMAGI_ANTISPAM_MISMATCH_TOKENS{10.0};
/** At most this many anti-spam proof searches (grindtxpow / sendfree) run at once, so RPC workers stay free for
 *  other calls, including `stop` (0.2.1). */
inline constexpr int AMAGI_MAX_CONCURRENT_GRINDS{4};
/** 0.2.1: a proof search waits up to this long for a free slot, and gives up after AMAGI_MAX_GRIND_SECONDS. */
static constexpr int AMAGI_GRIND_SLOT_WAIT_SECONDS{30};
static constexpr int AMAGI_MAX_GRIND_SECONDS{600};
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

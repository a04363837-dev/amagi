// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POW_ASERT_H
#define BITCOIN_POW_ASERT_H

#include <arith_uint256.h>

#include <cstdint>

/**
 * ASERT (aserti3-2d, as specified for Bitcoin Cash): the target for the block after `prev`, computed as
 *   anchor_target * 2^((prev_time - anchor_parent_time - spacing * (prev_height - anchor_height + 1)) / half_life)
 * with a 16.16 fixed-point exponent and the reference cubic approximation of 2^x, so results are bit-identical.
 */
uint32_t CalculateASERT(uint32_t anchor_bits, int64_t anchor_parent_time, int64_t anchor_height,
                        int64_t prev_time, int64_t prev_height,
                        int64_t spacing, int64_t half_life, const arith_uint256& pow_limit);

#endif // BITCOIN_POW_ASERT_H

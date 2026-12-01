// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow_asert.h>

#include <cassert>
#include <cstdlib>

// The algorithm relies on arithmetic (sign-extending) right shifts of negative numbers (guaranteed since C++20).
static_assert(int64_t{-1} >> 1 == int64_t{-1}, "ASERT needs arithmetic right shift");

uint32_t CalculateASERT(uint32_t anchor_bits, int64_t anchor_parent_time, int64_t anchor_height,
                        int64_t prev_time, int64_t prev_height,
                        int64_t spacing, int64_t half_life, const arith_uint256& pow_limit)
{
    arith_uint256 anchor_target;
    anchor_target.SetCompact(anchor_bits);
    // Preconditions of the specification (they depend only on chain parameters and the anchor, never on peers' data):
    // a valid anchor target, and at least 17 spare high bits in powLimit so that anchor_target * factor (factor < 2^17)
    // cannot overflow 256 bits. Bitcoin Cash Node asks for 32 spare bits; AMAGI's powLimit (2^236) leaves 20.
    assert(anchor_target > 0 && anchor_target <= pow_limit);
    assert((pow_limit >> 239) == 0);
    assert(half_life > 0 && spacing > 0);
    const int64_t time_diff{prev_time - anchor_parent_time};
    const int64_t height_diff{prev_height - anchor_height};
    assert(height_diff >= 0);
    // Block times are 32-bit and heights are below 2^31, so the 16.16 exponent below stays far from int64 overflow
    // (the specification's bound is |time_diff - spacing * height_diff| < 2^47).
    assert(std::llabs(time_diff - spacing * height_diff) < (int64_t{1} << 47));

    // 16.16 fixed-point exponent. C++ division truncates toward zero, exactly as the specification requires.
    const int64_t exponent{((time_diff - spacing * (height_diff + 1)) * 65536) / half_life};
    int64_t shifts{exponent >> 16}; // arithmetic shift: floor(exponent / 65536)
    const uint64_t frac{uint64_t(uint16_t(exponent))}; // exponent - shifts * 65536, in [0, 65535]
    // 65536 * 2^(frac/65536) with the specification's cubic approximation; computed in unsigned 64-bit arithmetic
    // (the sum reaches ~1.844e19, just below 2^64, and would overflow a signed type).
    const uint32_t factor{65536 + uint32_t((195766423245049ULL * frac + 971821376ULL * frac * frac +
                                            5127ULL * frac * frac * frac + (1ULL << 47)) >> 48)};
    arith_uint256 next_target{anchor_target};
    next_target *= factor; // < 2^239 * 2^17: no overflow (see precondition above)
    shifts -= 16;          // divide by the 65536 of the fixed-point factor
    if (shifts <= 0) {
        next_target >>= -shifts; // shifts >= 256 simply give 0, handled below
    } else {
        // Detect lost high bits: an unbounded computation would exceed 2^256 > powLimit, so the result is powLimit.
        const arith_uint256 shifted{next_target << shifts};
        next_target = ((shifted >> shifts) != next_target) ? pow_limit : shifted;
    }
    if (next_target == 0) next_target = 1;                    // 0 is not a valid target; 1 is the hardest one
    if (next_target > pow_limit) next_target = pow_limit;     // easiest allowed target
    return next_target.GetCompact();
}

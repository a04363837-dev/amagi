// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef AMAGI_WALLET_PQ_H
#define AMAGI_WALLET_PQ_H

#include <serialize.h>
#include <uint256.h>

#include <cstdint>
#include <vector>

namespace wallet {

/** A post-quantum key of the wallet (AMAGI 0.3.0).
 *
 *  Only public data is stored. The secret key is re-derived when signing from the
 *  wallet's own HD key (the descriptor identified by root_id): a wallet backup or an
 *  encrypted wallet protects post-quantum keys exactly like its other keys, and no
 *  new secret ever has to be written to disk. */
struct AmagiPQEntry {
    uint8_t alg{0};                      //!< pq::Alg
    uint32_t index{0};                   //!< derivation index for (alg, internal)
    bool internal{false};                //!< change key
    bool used{false};                    //!< handed out (address shown to the user or used as change)
    uint256 root_id;                     //!< id of the descriptor whose HD key derives the secret
    std::vector<unsigned char> keydata;  //!< alg || public key (what the witness reveals when spending)

    SERIALIZE_METHODS(AmagiPQEntry, obj)
    {
        READWRITE(obj.alg, obj.index, obj.internal, obj.used, obj.root_id, obj.keydata);
    }
};

/** How many unused keys per (algorithm, internal) the wallet keeps ready, so new
 *  post-quantum addresses can be given out even while the wallet is locked. */
static constexpr uint32_t AMAGI_PQ_KEYPOOL{10};

} // namespace wallet

#endif // AMAGI_WALLET_PQ_H

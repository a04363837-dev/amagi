// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef AMAGI_CRYPTO_PQ_PQSIG_H
#define AMAGI_CRYPTO_PQ_PQSIG_H

#include <support/allocators/secure.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

/** Post-quantum signatures used by AMAGI witness version 2 outputs.
 *
 *  FALCON512: Falcon-padded-512 (fixed-size signatures).
 *  MLDSA44:   ML-DSA-44 (NIST FIPS 204), pure mode, empty context.
 *  HYBRID:    both of the above over the same message; a spend is valid only
 *             if BOTH signatures are valid, so breaking one scheme is not enough.
 */
namespace pq {

enum class Alg : uint8_t {
    FALCON512 = 0x01,
    MLDSA44 = 0x02,
    HYBRID = 0x03,
};

static constexpr size_t FALCON512_PUBKEY_SIZE{897};
static constexpr size_t FALCON512_SECKEY_SIZE{1281};
static constexpr size_t FALCON512_SIG_SIZE{666};
static constexpr size_t MLDSA44_PUBKEY_SIZE{1312};
static constexpr size_t MLDSA44_SECKEY_SIZE{2560};
static constexpr size_t MLDSA44_SIG_SIZE{2420};

using SecretKey = std::vector<unsigned char, secure_allocator<unsigned char>>;

/** Returns true and sets alg if b names a known algorithm. */
bool AlgFromByte(uint8_t b, Alg& alg);
const char* AlgName(Alg alg);
size_t PubKeySize(Alg alg);
size_t SecKeySize(Alg alg);
size_t SigSize(Alg alg);

/** Verify sig (exactly SigSize bytes) by pubkey (exactly PubKeySize bytes) over a 32-byte message. */
bool Verify(Alg alg, std::span<const unsigned char> pubkey, std::span<const unsigned char> sig, std::span<const unsigned char> msg32);

/** Deterministically derive a key pair from a 32-byte secret seed. */
bool KeyGen(Alg alg, std::span<const unsigned char> seed32, std::vector<unsigned char>& pubkey, SecretKey& seckey);

/** Sign a 32-byte message. entropy32 is fresh randomness mixed with the key and
 *  message (hedged signing): a weak entropy source does not leak the key. */
bool Sign(Alg alg, std::span<const unsigned char> seckey, std::span<const unsigned char> msg32, std::span<const unsigned char> entropy32, std::vector<unsigned char>& sig);

} // namespace pq

#endif // AMAGI_CRYPTO_PQ_PQSIG_H

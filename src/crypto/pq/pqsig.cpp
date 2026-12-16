// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/pq/pqsig.h>

#include <crypto/pq/common/amagi_pq_stream.h>
extern "C" {
#include <crypto/pq/falcon512/api.h>
#include <crypto/pq/mldsa44/api.h>
}
#include <crypto/sha256.h>
#include <support/cleanse.h>

#include <array>

static_assert(pq::FALCON512_PUBKEY_SIZE == PQCLEAN_FALCONPADDED512_CLEAN_CRYPTO_PUBLICKEYBYTES);
static_assert(pq::FALCON512_SECKEY_SIZE == PQCLEAN_FALCONPADDED512_CLEAN_CRYPTO_SECRETKEYBYTES);
static_assert(pq::FALCON512_SIG_SIZE == PQCLEAN_FALCONPADDED512_CLEAN_CRYPTO_BYTES);
static_assert(pq::MLDSA44_PUBKEY_SIZE == PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES);
static_assert(pq::MLDSA44_SECKEY_SIZE == PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES);
static_assert(pq::MLDSA44_SIG_SIZE == PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES);

namespace pq {
namespace {

/** RAII guard: the randomness stream exists only for the duration of one call. */
class StreamGuard
{
public:
    explicit StreamGuard(std::span<const unsigned char> seed) { amagi_pq_stream_begin(seed.data(), seed.size()); }
    ~StreamGuard() { amagi_pq_stream_end(); }
    StreamGuard(const StreamGuard&) = delete;
    StreamGuard& operator=(const StreamGuard&) = delete;
};

/** Domain-separated 32-byte sub-seed: SHA256(label || 0x00 || data...). */
std::array<unsigned char, 32> SubSeed(const char* label, std::span<const unsigned char> a, std::span<const unsigned char> b = {}, std::span<const unsigned char> c = {})
{
    std::array<unsigned char, 32> out;
    static const unsigned char zero{0};
    CSHA256 h;
    h.Write(reinterpret_cast<const unsigned char*>(label), std::char_traits<char>::length(label));
    h.Write(&zero, 1);
    h.Write(a.data(), a.size());
    h.Write(b.data(), b.size());
    h.Write(c.data(), c.size());
    h.Finalize(out.data());
    return out;
}

bool FalconVerify(std::span<const unsigned char> pk, std::span<const unsigned char> sig, std::span<const unsigned char> msg)
{
    if (pk.size() != FALCON512_PUBKEY_SIZE || sig.size() != FALCON512_SIG_SIZE) return false;
    return PQCLEAN_FALCONPADDED512_CLEAN_crypto_sign_verify(sig.data(), sig.size(), msg.data(), msg.size(), pk.data()) == 0;
}

bool MldsaVerify(std::span<const unsigned char> pk, std::span<const unsigned char> sig, std::span<const unsigned char> msg)
{
    if (pk.size() != MLDSA44_PUBKEY_SIZE || sig.size() != MLDSA44_SIG_SIZE) return false;
    return PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig.data(), sig.size(), msg.data(), msg.size(), pk.data()) == 0;
}

bool FalconKeyGen(std::span<const unsigned char> seed, unsigned char* pk, unsigned char* sk)
{
    auto s{SubSeed("AMAGI/PQ/keygen/falcon512", seed)};
    StreamGuard g{s};
    memory_cleanse(s.data(), s.size());
    return PQCLEAN_FALCONPADDED512_CLEAN_crypto_sign_keypair(pk, sk) == 0;
}

bool MldsaKeyGen(std::span<const unsigned char> seed, unsigned char* pk, unsigned char* sk)
{
    auto s{SubSeed("AMAGI/PQ/keygen/mldsa44", seed)};
    StreamGuard g{s};
    memory_cleanse(s.data(), s.size());
    return PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk) == 0;
}

bool FalconSign(std::span<const unsigned char> sk, std::span<const unsigned char> msg, std::span<const unsigned char> entropy, unsigned char* sig)
{
    if (sk.size() != FALCON512_SECKEY_SIZE) return false;
    auto s{SubSeed("AMAGI/PQ/sign/falcon512", sk, msg, entropy)};
    StreamGuard g{s};
    memory_cleanse(s.data(), s.size());
    size_t len{0};
    if (PQCLEAN_FALCONPADDED512_CLEAN_crypto_sign_signature(sig, &len, msg.data(), msg.size(), sk.data()) != 0) return false;
    return len == FALCON512_SIG_SIZE;
}

bool MldsaSign(std::span<const unsigned char> sk, std::span<const unsigned char> msg, std::span<const unsigned char> entropy, unsigned char* sig)
{
    if (sk.size() != MLDSA44_SECKEY_SIZE) return false;
    auto s{SubSeed("AMAGI/PQ/sign/mldsa44", sk, msg, entropy)};
    StreamGuard g{s};
    memory_cleanse(s.data(), s.size());
    size_t len{0};
    if (PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(sig, &len, msg.data(), msg.size(), sk.data()) != 0) return false;
    return len == MLDSA44_SIG_SIZE;
}

} // namespace

bool AlgFromByte(uint8_t b, Alg& alg)
{
    switch (b) {
    case 0x01: alg = Alg::FALCON512; return true;
    case 0x02: alg = Alg::MLDSA44; return true;
    case 0x03: alg = Alg::HYBRID; return true;
    }
    return false;
}

const char* AlgName(Alg alg)
{
    switch (alg) {
    case Alg::FALCON512: return "falcon512";
    case Alg::MLDSA44: return "mldsa44";
    case Alg::HYBRID: return "hybrid";
    }
    return "unknown";
}

size_t PubKeySize(Alg alg)
{
    switch (alg) {
    case Alg::FALCON512: return FALCON512_PUBKEY_SIZE;
    case Alg::MLDSA44: return MLDSA44_PUBKEY_SIZE;
    case Alg::HYBRID: return FALCON512_PUBKEY_SIZE + MLDSA44_PUBKEY_SIZE;
    }
    return 0;
}

size_t SecKeySize(Alg alg)
{
    switch (alg) {
    case Alg::FALCON512: return FALCON512_SECKEY_SIZE;
    case Alg::MLDSA44: return MLDSA44_SECKEY_SIZE;
    case Alg::HYBRID: return FALCON512_SECKEY_SIZE + MLDSA44_SECKEY_SIZE;
    }
    return 0;
}

size_t SigSize(Alg alg)
{
    switch (alg) {
    case Alg::FALCON512: return FALCON512_SIG_SIZE;
    case Alg::MLDSA44: return MLDSA44_SIG_SIZE;
    case Alg::HYBRID: return FALCON512_SIG_SIZE + MLDSA44_SIG_SIZE;
    }
    return 0;
}

bool Verify(Alg alg, std::span<const unsigned char> pubkey, std::span<const unsigned char> sig, std::span<const unsigned char> msg32)
{
    if (msg32.size() != 32) return false;
    if (pubkey.size() != PubKeySize(alg) || sig.size() != SigSize(alg)) return false;
    switch (alg) {
    case Alg::FALCON512: return FalconVerify(pubkey, sig, msg32);
    case Alg::MLDSA44: return MldsaVerify(pubkey, sig, msg32);
    case Alg::HYBRID:
        return FalconVerify(pubkey.first(FALCON512_PUBKEY_SIZE), sig.first(FALCON512_SIG_SIZE), msg32) &&
               MldsaVerify(pubkey.subspan(FALCON512_PUBKEY_SIZE), sig.subspan(FALCON512_SIG_SIZE), msg32);
    }
    return false;
}

bool KeyGen(Alg alg, std::span<const unsigned char> seed32, std::vector<unsigned char>& pubkey, SecretKey& seckey)
{
    if (seed32.size() != 32) return false;
    pubkey.assign(PubKeySize(alg), 0);
    seckey.assign(SecKeySize(alg), 0);
    bool ok{false};
    switch (alg) {
    case Alg::FALCON512: ok = FalconKeyGen(seed32, pubkey.data(), seckey.data()); break;
    case Alg::MLDSA44: ok = MldsaKeyGen(seed32, pubkey.data(), seckey.data()); break;
    case Alg::HYBRID:
        ok = FalconKeyGen(seed32, pubkey.data(), seckey.data()) &&
             MldsaKeyGen(seed32, pubkey.data() + FALCON512_PUBKEY_SIZE, seckey.data() + FALCON512_SECKEY_SIZE);
        break;
    }
    if (!ok) {
        pubkey.clear();
        seckey.clear();
    }
    return ok;
}

bool Sign(Alg alg, std::span<const unsigned char> seckey, std::span<const unsigned char> msg32, std::span<const unsigned char> entropy32, std::vector<unsigned char>& sig)
{
    if (msg32.size() != 32 || entropy32.size() != 32 || seckey.size() != SecKeySize(alg)) return false;
    sig.assign(SigSize(alg), 0);
    bool ok{false};
    switch (alg) {
    case Alg::FALCON512: ok = FalconSign(seckey, msg32, entropy32, sig.data()); break;
    case Alg::MLDSA44: ok = MldsaSign(seckey, msg32, entropy32, sig.data()); break;
    case Alg::HYBRID:
        ok = FalconSign(seckey.first(FALCON512_SECKEY_SIZE), msg32, entropy32, sig.data()) &&
             MldsaSign(seckey.subspan(FALCON512_SECKEY_SIZE), msg32, entropy32, sig.data() + FALCON512_SIG_SIZE);
        break;
    }
    if (!ok) sig.clear();
    return ok;
}

} // namespace pq

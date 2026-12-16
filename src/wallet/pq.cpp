// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/pq.h>

#include <addresstype.h>
#include <coins.h>
#include <crypto/pq/pqsig.h>
#include <crypto/sha256.h>
#include <key.h>
#include <key_io.h>
#include <policy/antispam.h>
#include <policy/policy.h>
#include <random.h>
#include <script/interpreter.h>
#include <support/cleanse.h>
#include <util/translation.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <algorithm>

namespace wallet {
namespace {

CScript PQScript(const std::vector<unsigned char>& keydata)
{
    const uint256 program{AmagiPQProgram(keydata)};
    CScript script;
    script << OP_2 << std::vector<unsigned char>(program.begin(), program.end());
    return script;
}

/** The first extended private key in a descriptor string with private keys. */
std::optional<CExtKey> FirstExtKey(const std::string& desc)
{
    std::string token;
    auto flush = [&]() -> std::optional<CExtKey> {
        if (token.size() >= 100) {
            CExtKey key{DecodeExtKey(token)};
            if (key.key.IsValid()) return key;
        }
        token.clear();
        return std::nullopt;
    };
    for (char c : desc) {
        if (std::isalnum(static_cast<unsigned char>(c))) {
            token.push_back(c);
        } else if (auto k{flush()}) {
            return k;
        }
    }
    return flush();
}

} // namespace

void CWallet::LoadAmagiPQEntry(const CScript& script, const AmagiPQEntry& entry)
{
    AssertLockHeld(cs_wallet);
    m_pq_entries[script] = entry;
    uint32_t& next{m_pq_next_index[{entry.root_id, entry.alg, entry.internal}]};
    next = std::max(next, entry.index + 1);
}

const AmagiPQEntry* CWallet::GetAmagiPQEntry(const CScript& script) const
{
    AssertLockHeld(cs_wallet);
    const auto it{m_pq_entries.find(script)};
    return it == m_pq_entries.end() ? nullptr : &it->second;
}

std::optional<uint64_t> CWallet::AmagiPQWitnessSize(const CScript& script) const
{
    AssertLockHeld(cs_wallet);
    const AmagiPQEntry* entry{GetAmagiPQEntry(script)};
    if (!entry) return std::nullopt;
    const uint64_t size{::AmagiPQWitnessSize(entry->alg)};
    if (size == 0) return std::nullopt;
    return size;
}

util::Result<uint256> CWallet::DeriveAmagiPQSeed(const uint256& root_id, uint8_t alg, bool internal, uint32_t index) const
{
    AssertLockHeld(cs_wallet);
    if (IsLocked()) return util::Error{_("Unlock the wallet first (post-quantum keys are derived from the wallet's own keys)")};
    const auto* desc_spkm{dynamic_cast<const DescriptorScriptPubKeyMan*>(GetScriptPubKeyMan(root_id))};
    if (!desc_spkm) return util::Error{Untranslated("The wallet key that derives this post-quantum key is missing")};
    std::string desc_str;
    if (!desc_spkm->GetDescriptorString(desc_str, /*priv=*/true)) return util::Error{Untranslated("Cannot read the wallet's private key")};
    std::optional<CExtKey> root{FirstExtKey(desc_str)};
    memory_cleanse(desc_str.data(), desc_str.size());
    if (!root) return util::Error{Untranslated("The wallet has no HD private key to derive post-quantum keys from")};
    // m/<root>/'AMG'/alg'/internal'/index' (hardened): independent of every address the wallet already uses.
    CExtKey k1, k2, k3, k4;
    if (!root->Derive(k1, 0x80000000U | 0x414D47U) || !k1.Derive(k2, 0x80000000U | alg) ||
        !k2.Derive(k3, 0x80000000U | (internal ? 1U : 0U)) || !k3.Derive(k4, 0x80000000U | index)) {
        return util::Error{Untranslated("Post-quantum key derivation failed")};
    }
    static const char tag[]{"AMAGI/PQ/wallet-seed"};
    uint256 seed;
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(tag), sizeof(tag) - 1)
        .Write(UCharCast(k4.key.begin()), k4.key.size())
        .Write(k4.chaincode.begin(), k4.chaincode.size())
        .Finalize(seed.begin());
    return seed;
}

util::Result<void> CWallet::TopUpAmagiPQ(uint8_t alg_byte, bool internal)
{
    AssertLockHeld(cs_wallet);
    pq::Alg alg;
    if (!pq::AlgFromByte(alg_byte, alg)) return util::Error{Untranslated("Unknown post-quantum algorithm")};
    const auto* root_spkm{GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/false)};
    if (!root_spkm) return util::Error{Untranslated("The wallet has no active native segwit keys to derive post-quantum keys from")};
    const uint256 root_id{root_spkm->GetID()};
    // Keep AMAGI_PQ_KEYPOOL unused keys beyond the highest used one of this root (a gap limit, like descriptors):
    // a restored wallet rescanning the chain finds every key it ever used, as each found key extends the window.
    uint32_t unused{0};
    for (const auto& [_, e] : m_pq_entries) {
        if (e.root_id == root_id && e.alg == alg_byte && e.internal == internal && !e.used) ++unused;
    }
    if (unused >= AMAGI_PQ_KEYPOOL) return {};
    WalletBatch batch{GetDatabase()};
    for (; unused < AMAGI_PQ_KEYPOOL; ++unused) {
        uint32_t& next{m_pq_next_index[{root_id, alg_byte, internal}]};
        auto seed{DeriveAmagiPQSeed(root_id, alg_byte, internal, next)};
        if (!seed) return util::Error{util::ErrorString(seed)};
        std::vector<unsigned char> pubkey;
        pq::SecretKey seckey;
        const bool keygen_ok{pq::KeyGen(alg, *seed, pubkey, seckey)};
        memory_cleanse(seed->begin(), seed->size());
        if (!keygen_ok) return util::Error{Untranslated("Post-quantum key generation failed")};
        AmagiPQEntry entry;
        entry.alg = alg_byte;
        entry.index = next;
        entry.internal = internal;
        entry.root_id = root_id;
        entry.keydata.reserve(1 + pubkey.size());
        entry.keydata.push_back(alg_byte);
        entry.keydata.insert(entry.keydata.end(), pubkey.begin(), pubkey.end());
        const CScript script{PQScript(entry.keydata)};
        if (!batch.WriteAmagiPQEntry(script, entry)) return util::Error{Untranslated("Failed to write the post-quantum key to the wallet file")};
        LoadAmagiPQEntry(script, entry);
    }
    return {};
}

std::vector<CScript> CWallet::GetAmagiPQScripts() const
{
    LOCK(cs_wallet);
    std::vector<CScript> out;
    out.reserve(m_pq_entries.size());
    for (const auto& [script, _] : m_pq_entries) out.push_back(script);
    return out;
}

void CWallet::MarkAmagiPQUsed(const CScript& script)
{
    AssertLockHeld(cs_wallet);
    const auto it{m_pq_entries.find(script)};
    if (it == m_pq_entries.end()) return;
    if (!it->second.used) {
        it->second.used = true;
        WalletBatch batch{GetDatabase()};
        batch.WriteAmagiPQEntry(it->first, it->second);
    }
    // Extend the lookahead past this key (needs the wallet unlocked; otherwise the next unlock does it).
    if (!IsLocked() && !IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        const auto* root_spkm{GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/false)};
        if (root_spkm && root_spkm->GetID() == it->second.root_id) (void)TopUpAmagiPQ(it->second.alg, it->second.internal);
    }
}

util::Result<CTxDestination> CWallet::PeekAmagiPQChangeDestination(uint8_t alg_byte)
{
    LOCK(cs_wallet);
    pq::Alg alg;
    if (!pq::AlgFromByte(alg_byte, alg)) return util::Error{Untranslated("Unknown post-quantum algorithm")};
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) return util::Error{Untranslated("No private keys")};
    const std::optional<int> height{chain().getHeight()};
    if (!height || *height + 1 < chain().amagiPQHeight()) return util::Error{Untranslated("Post-quantum outputs are not enforced yet")};
    if (!IsLocked()) (void)TopUpAmagiPQ(alg_byte, /*internal=*/true);
    const auto* root_spkm{GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/false)};
    const std::pair<const CScript, AmagiPQEntry>* best{nullptr};
    for (const auto& item : m_pq_entries) {
        const AmagiPQEntry& e{item.second};
        if (e.alg != alg_byte || !e.internal || e.used) continue;
        if (root_spkm && e.root_id != root_spkm->GetID()) continue;
        if (!best || e.index < best->second.index) best = &item;
    }
    if (!best) return util::Error{Untranslated("No post-quantum change key is ready")};
    CTxDestination dest;
    if (!ExtractDestination(best->first, dest)) return util::Error{Untranslated("Internal error: post-quantum script has no address")};
    return dest;
}

void CWallet::TopUpAmagiPQAll()
{
    AssertLockHeld(cs_wallet);
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) return;
    // Only once post-quantum outputs are (about to be) enforced, so wallets do not do this work for nothing.
    const std::optional<int> height{chain().getHeight()};
    if (!height || *height + 1 + 2880 < chain().amagiPQHeight()) return;
    for (uint8_t alg : {uint8_t{0x01}, uint8_t{0x02}, uint8_t{0x03}}) {
        for (bool internal : {false, true}) {
            (void)TopUpAmagiPQ(alg, internal);
        }
    }
}

util::Result<CTxDestination> CWallet::GetNewAmagiPQDestination(uint8_t alg_byte, bool internal, const std::string& label)
{
    LOCK(cs_wallet);
    pq::Alg alg;
    if (!pq::AlgFromByte(alg_byte, alg)) return util::Error{Untranslated("Unknown post-quantum algorithm (use falcon512, mldsa44 or hybrid)")};
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) return util::Error{_("This wallet has no private keys, so it cannot have post-quantum keys")};
    const std::optional<int> height{chain().getHeight()};
    if (!height || *height + 1 < chain().amagiPQHeight()) {
        return util::Error{Untranslated(strprintf("Post-quantum addresses can be used from block %d (the network does not protect them before)", chain().amagiPQHeight()))};
    }
    if (!IsLocked()) {
        if (auto res{TopUpAmagiPQ(alg_byte, internal)}; !res) return util::Error{util::ErrorString(res)};
        TopUpAmagiPQAll(); // every (algorithm, change) pool, so a restored wallet recognises all its keys
    }
    // Lowest unused index first (of the current root: keys of an older root stay valid but are not handed out).
    const auto* root_spkm{GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/false)};
    std::pair<const CScript, AmagiPQEntry>* best{nullptr};
    for (auto& item : m_pq_entries) {
        const AmagiPQEntry& e{item.second};
        if (e.alg != alg_byte || e.internal != internal || e.used) continue;
        if (root_spkm && e.root_id != root_spkm->GetID()) continue;
        if (!best || e.index < best->second.index) best = &item;
    }
    if (!best) return util::Error{_("No post-quantum key is ready; unlock the wallet once so it can prepare some")};
    best->second.used = true;
    WalletBatch batch{GetDatabase()};
    if (!batch.WriteAmagiPQEntry(best->first, best->second)) return util::Error{Untranslated("Failed to write the post-quantum key to the wallet file")};
    CTxDestination dest;
    if (!ExtractDestination(best->first, dest)) return util::Error{Untranslated("Internal error: post-quantum script has no address")};
    if (!internal) SetAddressBook(dest, label, AddressPurpose::RECEIVE);
    // Refill in the background of this call when possible, so a locked wallet keeps having keys ready.
    if (!IsLocked()) (void)TopUpAmagiPQ(alg_byte, internal);
    return dest;
}

bool CWallet::SignAmagiPQInputs(CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, std::map<int, bilingual_str>& input_errors) const
{
    AssertLockHeld(cs_wallet);
    std::vector<CTxOut> spent_outputs;
    spent_outputs.reserve(tx.vin.size());
    bool any_pq{false};
    for (const CTxIn& txin : tx.vin) {
        const auto it{coins.find(txin.prevout)};
        if (it == coins.end() || it->second.IsSpent()) return false;
        spent_outputs.push_back(it->second.out);
        any_pq = any_pq || GetAmagiPQEntry(it->second.out.scriptPubKey) != nullptr;
    }
    if (!any_pq) return true;
    const CTransaction unsigned_tx{tx}; // sighashes do not depend on witnesses
    PrecomputedTransactionData txdata;
    txdata.Init(unsigned_tx, std::vector<CTxOut>{spent_outputs}, /*force=*/true);
    bool ok{true};
    for (size_t i{0}; i < tx.vin.size(); ++i) {
        const AmagiPQEntry* entry{GetAmagiPQEntry(spent_outputs[i].scriptPubKey)};
        if (!entry) continue;
        pq::Alg alg;
        if (!pq::AlgFromByte(entry->alg, alg)) { input_errors[i] = Untranslated("Unknown post-quantum algorithm"); ok = false; continue; }
        auto seed{DeriveAmagiPQSeed(entry->root_id, entry->alg, entry->internal, entry->index)};
        if (!seed) { input_errors[i] = util::ErrorString(seed); ok = false; continue; }
        std::vector<unsigned char> pubkey;
        pq::SecretKey seckey;
        const bool keygen_ok{pq::KeyGen(alg, *seed, pubkey, seckey)};
        memory_cleanse(seed->begin(), seed->size());
        if (!keygen_ok || entry->keydata.size() != 1 + pubkey.size() ||
            !std::equal(pubkey.begin(), pubkey.end(), entry->keydata.begin() + 1)) {
            input_errors[i] = Untranslated("Post-quantum key derivation does not match the stored key");
            ok = false;
            continue;
        }
        uint256 sighash;
        if (!AmagiPQSignatureHash(sighash, tx, i, entry->alg, txdata, MissingDataBehavior::FAIL)) {
            input_errors[i] = Untranslated("Cannot compute the post-quantum signature hash");
            ok = false;
            continue;
        }
        const uint256 entropy{GetRandHash()};
        std::vector<unsigned char> sig;
        if (!pq::Sign(alg, seckey, sighash, entropy, sig)) {
            input_errors[i] = Untranslated("Post-quantum signing failed");
            ok = false;
            continue;
        }
        tx.vin[i].scriptWitness.stack = {std::move(sig), entry->keydata};
        // Check our own work before anything leaves the wallet.
        ScriptError serror{SCRIPT_ERR_OK};
        const CTransaction check_tx{tx};
        if (!VerifyScript(tx.vin[i].scriptSig, spent_outputs[i].scriptPubKey, &tx.vin[i].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS,
                          TransactionSignatureChecker(&check_tx, i, spent_outputs[i].nValue, txdata, MissingDataBehavior::FAIL), &serror)) {
            input_errors[i] = Untranslated(strprintf("Post-quantum signature check failed: %s", ScriptErrorString(serror)));
            tx.vin[i].scriptWitness.SetNull();
            ok = false;
            continue;
        }
        input_errors.erase(i);
    }
    return ok;
}

} // namespace wallet

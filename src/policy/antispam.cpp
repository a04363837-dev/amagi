// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/antispam.h>

#include <arith_uint256.h>
#include <primitives/transaction.h>
#include <random.h>
#include <consensus/consensus.h>
#include <crypto/pq/pqsig.h>
#include <script/interpreter.h>
#include <serialize.h>

#include <sync.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <map>
#include <optional>
#include <stdexcept>
#include <thread>
#include <tinyformat.h>
#include <utility>
#include <vector>

extern "C" {
#include <argon2.h>
}

static const char ANTISPAM_SALT[] = "AMAGI-antispam-v1";

uint256 FreeTxPowHash(const uint256& txid, const uint256& anchor)
{
    uint256 out;
    // v1 (anchor null): fixed salt. v2 (anchor set): the anchor block hash is the salt, binding the proof to a
    // recent block so it cannot be precomputed and expires with that block. Argon2's salt minimum is 8 bytes; an
    // anchor is 32. Both branches keep the same message (the txid) and the same memory/iteration cost.
    const unsigned char* salt{anchor.IsNull() ? reinterpret_cast<const unsigned char*>(ANTISPAM_SALT) : anchor.begin()};
    const size_t salt_len{anchor.IsNull() ? sizeof(ANTISPAM_SALT) - 1 : anchor.size()};
    const int rc = argon2id_hash_raw(ANTISPAM_ARGON2_ITERATIONS, ANTISPAM_ARGON2_MEMORY_KIB, ANTISPAM_ARGON2_LANES,
                                     txid.begin(), txid.size(),
                                     salt, salt_len,
                                     out.begin(), out.size());
    if (rc != ARGON2_OK) throw std::runtime_error(argon2_error_message(rc));
    return out;
}

bool CheckFreeTxPow(const uint256& txid, const uint256& anchor, unsigned int bits)
{
    if (bits == 0) return true;
    if (bits > 255) return false;
    const arith_uint256 target{~arith_uint256{0} >> bits};
    return UintToArith256(FreeTxPowHash(txid, anchor)) <= target;
}

using AntispamKey = std::pair<uint256, uint256>; // (txid, anchor); anchor null = v1

static Mutex g_antispam_cache_mutex;
static std::map<AntispamKey, unsigned int> g_antispam_cache GUARDED_BY(g_antispam_cache_mutex);
static constexpr size_t ANTISPAM_CACHE_MAX{200'000};

// 0.2.1: when the cache is full, evict a quarter of it instead of clearing it all at once. A full clear made the next
// block template recompute every free mempool proof under cs_main (seconds of createauxblock stall for pools).
static void AntispamCacheMakeRoom(size_t needed) EXCLUSIVE_LOCKS_REQUIRED(g_antispam_cache_mutex)
{
    if (g_antispam_cache.size() + needed <= ANTISPAM_CACHE_MAX) return;
    const size_t target{ANTISPAM_CACHE_MAX - ANTISPAM_CACHE_MAX / 4};
    if (needed >= target) {
        g_antispam_cache.clear();
        return;
    }
    // Start at a random key (keys are hashes) so no class of txids is systematically kept or evicted.
    auto it{g_antispam_cache.lower_bound(AntispamKey{GetRandHash(), uint256{}})};
    while (g_antispam_cache.size() + needed > target) {
        if (it == g_antispam_cache.end()) it = g_antispam_cache.begin();
        it = g_antispam_cache.erase(it);
    }
}

static Mutex g_antispam_mempool_mutex;
static std::map<uint256, std::pair<uint256, unsigned int>> g_antispam_mempool_proofs GUARDED_BY(g_antispam_mempool_mutex);
static constexpr size_t ANTISPAM_MEMPOOL_PROOFS_MAX{1'000'000};

void AntispamRecordMempoolProof(const uint256& txid, const uint256& anchor, unsigned int bits)
{
    LOCK(g_antispam_mempool_mutex);
    if (g_antispam_mempool_proofs.size() >= ANTISPAM_MEMPOOL_PROOFS_MAX && !g_antispam_mempool_proofs.count(txid)) return;
    g_antispam_mempool_proofs[txid] = {anchor, bits};
}

std::optional<unsigned int> AntispamMempoolProofBits(const uint256& txid, const uint256& anchor)
{
    LOCK(g_antispam_mempool_mutex);
    const auto it{g_antispam_mempool_proofs.find(txid)};
    if (it == g_antispam_mempool_proofs.end() || it->second.first != anchor) return std::nullopt;
    return it->second.second;
}

void AntispamPruneMempoolProofs(const std::vector<uint256>& keep)
{
    std::map<uint256, std::pair<uint256, unsigned int>> kept;
    LOCK(g_antispam_mempool_mutex);
    for (const uint256& txid : keep) {
        const auto it{g_antispam_mempool_proofs.find(txid)};
        if (it != g_antispam_mempool_proofs.end()) kept.emplace(*it);
    }
    g_antispam_mempool_proofs.swap(kept);
}

static std::atomic<uint64_t> g_antispam_compute_count{0};

static unsigned int ComputeFreeTxPowBits(const uint256& txid, const uint256& anchor)
{
    ++g_antispam_compute_count;
    const arith_uint256 h{UintToArith256(FreeTxPowHash(txid, anchor))};
    return 256u - h.bits();
}

uint64_t AntispamComputeCount() { return g_antispam_compute_count.load(); }

std::optional<unsigned int> FreeTxPowBitsIfCached(const uint256& txid, const uint256& anchor)
{
    LOCK(g_antispam_cache_mutex);
    const auto it{g_antispam_cache.find(AntispamKey{txid, anchor})};
    if (it == g_antispam_cache.end()) return std::nullopt;
    return it->second;
}

static Mutex g_antispam_rate_mutex;
static double g_antispam_rate_tokens GUARDED_BY(g_antispam_rate_mutex){ANTISPAM_RELAY_BURST};
static std::chrono::steady_clock::time_point g_antispam_rate_last GUARDED_BY(g_antispam_rate_mutex){std::chrono::steady_clock::now()};

static thread_local bool g_antispam_loading_mempool{false};
void AntispamSetLoadingMempool(bool loading) { g_antispam_loading_mempool = loading; }
bool AntispamLoadingMempool() { return g_antispam_loading_mempool; }

static std::atomic<int> g_antispam_grinds{0};
AntispamGrindSlot::AntispamGrindSlot()
{
    // Wait briefly for a slot (batch senders), then give up rather than queueing without bound.
    const auto deadline{std::chrono::steady_clock::now() + std::chrono::seconds{AMAGI_GRIND_SLOT_WAIT_SECONDS}};
    while (true) {
        int now{g_antispam_grinds.load()};
        while (now < AMAGI_MAX_CONCURRENT_GRINDS) {
            if (g_antispam_grinds.compare_exchange_weak(now, now + 1)) { m_ok = true; return; }
        }
        if (std::chrono::steady_clock::now() >= deadline) { m_ok = false; return; }
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
}
AntispamGrindSlot::~AntispamGrindSlot() { if (m_ok) --g_antispam_grinds; }

static thread_local bool g_antispam_peer_budget_exhausted{false};
void AntispamSetPeerBudgetExhausted(bool exhausted) { g_antispam_peer_budget_exhausted = exhausted; }
bool AntispamPeerBudgetExhausted() { return g_antispam_peer_budget_exhausted; }

bool AntispamRelayRateAllow()
{
    LOCK(g_antispam_rate_mutex);
    const auto now{std::chrono::steady_clock::now()};
    const double elapsed{std::chrono::duration<double>(now - g_antispam_rate_last).count()};
    g_antispam_rate_last = now;
    g_antispam_rate_tokens = std::min(ANTISPAM_RELAY_BURST, g_antispam_rate_tokens + elapsed * ANTISPAM_RELAY_RATE);
    if (g_antispam_rate_tokens < 1.0) return false;
    g_antispam_rate_tokens -= 1.0;
    return true;
}

unsigned int FreeTxPowBitsCached(const uint256& txid, const uint256& anchor)
{
    const AntispamKey key{txid, anchor};
    {
        LOCK(g_antispam_cache_mutex);
        auto it = g_antispam_cache.find(key);
        if (it != g_antispam_cache.end()) return it->second;
    }
    const unsigned int achieved{ComputeFreeTxPowBits(txid, anchor)};
    // 0.2.1: only valid proofs are cached, so a stream of junk cannot evict the honest mempool entries.
    if (achieved >= AMAGI_FREE_TX_POW_BITS) {
        LOCK(g_antispam_cache_mutex);
        AntispamCacheMakeRoom(1);
        g_antispam_cache[key] = achieved;
    }
    return achieved;
}

bool CheckFreeTxPowCached(const uint256& txid, const uint256& anchor, unsigned int bits)
{
    if (bits == 0) return true;
    return FreeTxPowBitsCached(txid, anchor) >= bits;
}

void WarmFreeTxPowCache(const std::vector<std::pair<uint256, uint256>>& items)
{
    std::vector<AntispamKey> todo;
    {
        LOCK(g_antispam_cache_mutex);
        for (const auto& item : items) {
            if (!g_antispam_cache.contains(item)) todo.push_back(item);
        }
    }
    if (todo.empty()) return;
    const size_t workers{std::max<size_t>(1, std::min<size_t>(std::thread::hardware_concurrency(), 16))};
    std::vector<std::optional<unsigned int>> results(todo.size());
    std::atomic<size_t> next{0};
    const auto work = [&] {
        for (size_t i = next++; i < todo.size(); i = next++) {
            // Never let an exception escape a worker thread; a failed entry is simply recomputed later.
            try { results[i] = ComputeFreeTxPowBits(todo[i].first, todo[i].second); } catch (const std::exception&) {}
        }
    };
    // The calling thread is one of the workers. If a thread cannot be created (resource exhaustion), carry on
    // with fewer: an exception here would otherwise destroy joinable std::thread objects (std::terminate).
    std::vector<std::thread> threads;
    threads.reserve(workers - 1);
    for (size_t w = 1; w < workers && w < todo.size(); ++w) {
        try {
            threads.emplace_back(work);
        } catch (const std::exception&) {
            break;
        }
    }
    work();
    for (auto& t : threads) t.join();
    LOCK(g_antispam_cache_mutex);
    AntispamCacheMakeRoom(todo.size());
    for (size_t i = 0; i < todo.size(); ++i) {
        if (results[i] && *results[i] >= AMAGI_FREE_TX_POW_BITS) g_antispam_cache[todo[i]] = *results[i];
    }
}

std::optional<uint64_t> GrindFreeTxPow(CMutableTransaction& mtx, const uint256& anchor, unsigned int bits, const std::function<bool()>& interrupt)
{
    if (mtx.vin.empty()) return std::nullopt;
    const AntispamGrindSlot slot;
    if (!slot.ok()) throw std::runtime_error("too many anti-spam proof searches are already running; try again in a moment");
    uint64_t attempts{0};
    const auto deadline{std::chrono::steady_clock::now() + std::chrono::seconds{AMAGI_MAX_GRIND_SECONDS}};
    for (uint32_t n = 0; n < 0x7ffffffd; ++n) {
        if (interrupt && interrupt()) return std::nullopt;
        if ((n & 15) == 0 && std::chrono::steady_clock::now() > deadline) {
            throw std::runtime_error(strprintf("anti-spam proof search gave up after %d seconds; use fewer bits or pay the priority fee", AMAGI_MAX_GRIND_SECONDS));
        }
        mtx.vin[0].nSequence = CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG | n;
        ++attempts;
        if (CheckFreeTxPow(mtx.GetHash().ToUint256(), anchor, bits)) return attempts;
    }
    return std::nullopt;
}

uint64_t AmagiPQWitnessSize(uint8_t alg_byte)
{
    pq::Alg alg;
    if (!pq::AlgFromByte(alg_byte, alg)) return 0;
    const uint64_t sig{pq::SigSize(alg)};
    const uint64_t key{1 + pq::PubKeySize(alg)};
    return GetSizeOfCompactSize(2) + GetSizeOfCompactSize(sig) + sig + GetSizeOfCompactSize(key) + key;
}

uint64_t AmagiPQWitnessSizeMax()
{
    return AmagiPQWitnessSize(static_cast<uint8_t>(pq::Alg::HYBRID));
}

uint64_t AmagiFreeTxSizeEstimate(const CMutableTransaction& mtx, const std::function<uint64_t(size_t)>& witness_size)
{
    const CTransaction tx{mtx};
    uint64_t size{::GetSerializeSize(TX_NO_WITNESS(tx)) + 2 /* segwit marker and flag */};
    for (size_t i{0}; i < tx.vin.size(); ++i) {
        size += tx.vin[i].scriptWitness.IsNull() ? witness_size(i) : ::GetSerializeSize(tx.vin[i].scriptWitness.stack);
    }
    return size;
}

unsigned int AmagiLegacyFreeTxBits(const CTransaction& tx, int spend_height, int pq_height, const std::function<bool(size_t)>& input_is_pq)
{
    if (spend_height < pq_height || spend_height - pq_height < AMAGI_PQ_LEGACY_STEP) return 0;
    bool any_legacy{false};
    for (size_t i{0}; i < tx.vin.size() && !any_legacy; ++i) any_legacy = !input_is_pq(i);
    if (!any_legacy) return 0;
    bool all_outputs_pq{!tx.vout.empty()};
    for (const CTxOut& out : tx.vout) all_outputs_pq = all_outputs_pq && IsAmagiPQScript(out.scriptPubKey);
    if (all_outputs_pq) return 0; // moving coins to post-quantum keys is always free of this charge
    const int steps{(spend_height - pq_height) / AMAGI_PQ_LEGACY_STEP};
    return std::min<unsigned int>(AMAGI_PQ_LEGACY_MAX_BITS, static_cast<unsigned int>(steps));
}

uint64_t AmagiFreeTxSizeEstimate(const CMutableTransaction& mtx)
{
    const CTransaction tx{mtx};
    if (tx.HasWitness()) return tx.ComputeTotalSize();
    return ::GetSerializeSize(TX_NO_WITNESS(tx)) + 2 /* segwit marker and flag */ + AMAGI_FREE_TX_WITNESS_PER_INPUT_MAX * tx.vin.size();
}

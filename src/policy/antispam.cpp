// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/antispam.h>

#include <arith_uint256.h>
#include <primitives/transaction.h>

#include <sync.h>

#include <algorithm>
#include <atomic>
#include <map>
#include <optional>
#include <stdexcept>
#include <thread>
#include <vector>

extern "C" {
#include <argon2.h>
}

static const char ANTISPAM_SALT[] = "AMAGI-antispam-v1";

uint256 FreeTxPowHash(const uint256& txid)
{
    uint256 out;
    const int rc = argon2id_hash_raw(ANTISPAM_ARGON2_ITERATIONS, ANTISPAM_ARGON2_MEMORY_KIB, ANTISPAM_ARGON2_LANES,
                                     txid.begin(), txid.size(),
                                     ANTISPAM_SALT, sizeof(ANTISPAM_SALT) - 1,
                                     out.begin(), out.size());
    if (rc != ARGON2_OK) throw std::runtime_error(argon2_error_message(rc));
    return out;
}

bool CheckFreeTxPow(const uint256& txid, unsigned int bits)
{
    if (bits == 0) return true;
    if (bits > 255) return false;
    const arith_uint256 target{~arith_uint256{0} >> bits};
    return UintToArith256(FreeTxPowHash(txid)) <= target;
}

static Mutex g_antispam_cache_mutex;
static std::map<uint256, unsigned int> g_antispam_cache GUARDED_BY(g_antispam_cache_mutex);
static constexpr size_t ANTISPAM_CACHE_MAX{200'000};

static unsigned int ComputeFreeTxPowBits(const uint256& txid)
{
    const arith_uint256 h{UintToArith256(FreeTxPowHash(txid))};
    return 256u - h.bits();
}

unsigned int FreeTxPowBitsCached(const uint256& txid)
{
    {
        LOCK(g_antispam_cache_mutex);
        auto it = g_antispam_cache.find(txid);
        if (it != g_antispam_cache.end()) return it->second;
    }
    const unsigned int achieved{ComputeFreeTxPowBits(txid)};
    LOCK(g_antispam_cache_mutex);
    if (g_antispam_cache.size() >= ANTISPAM_CACHE_MAX) g_antispam_cache.clear();
    g_antispam_cache[txid] = achieved;
    return achieved;
}

bool CheckFreeTxPowCached(const uint256& txid, unsigned int bits)
{
    if (bits == 0) return true;
    return FreeTxPowBitsCached(txid) >= bits;
}

void WarmFreeTxPowCache(const std::vector<uint256>& txids)
{
    std::vector<uint256> todo;
    {
        LOCK(g_antispam_cache_mutex);
        for (const auto& txid : txids) {
            if (!g_antispam_cache.contains(txid)) todo.push_back(txid);
        }
    }
    if (todo.empty()) return;
    const size_t workers{std::max<size_t>(1, std::min<size_t>(std::thread::hardware_concurrency(), 16))};
    std::vector<std::optional<unsigned int>> results(todo.size());
    std::atomic<size_t> next{0};
    const auto work = [&] {
        for (size_t i = next++; i < todo.size(); i = next++) {
            // Never let an exception escape a worker thread; a failed entry is simply recomputed later.
            try { results[i] = ComputeFreeTxPowBits(todo[i]); } catch (const std::exception&) {}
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
    if (g_antispam_cache.size() + todo.size() > ANTISPAM_CACHE_MAX) g_antispam_cache.clear();
    for (size_t i = 0; i < todo.size(); ++i) {
        if (results[i]) g_antispam_cache[todo[i]] = *results[i];
    }
}

std::optional<uint64_t> GrindFreeTxPow(CMutableTransaction& mtx, unsigned int bits, const std::function<bool()>& interrupt)
{
    if (mtx.vin.empty()) return std::nullopt;
    uint64_t attempts{0};
    for (uint32_t n = 0; n < 0x7ffffffd; ++n) {
        if (interrupt && interrupt()) return std::nullopt;
        mtx.vin[0].nSequence = CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG | n;
        ++attempts;
        if (CheckFreeTxPow(mtx.GetHash().ToUint256(), bits)) return attempts;
    }
    return std::nullopt;
}

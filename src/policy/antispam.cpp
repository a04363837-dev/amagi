// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/antispam.h>

#include <arith_uint256.h>
#include <primitives/transaction.h>

#include <sync.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <map>
#include <optional>
#include <stdexcept>
#include <thread>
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
    LOCK(g_antispam_cache_mutex);
    if (g_antispam_cache.size() >= ANTISPAM_CACHE_MAX) g_antispam_cache.clear();
    g_antispam_cache[key] = achieved;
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
    if (g_antispam_cache.size() + todo.size() > ANTISPAM_CACHE_MAX) g_antispam_cache.clear();
    for (size_t i = 0; i < todo.size(); ++i) {
        if (results[i]) g_antispam_cache[todo[i]] = *results[i];
    }
}

std::optional<uint64_t> GrindFreeTxPow(CMutableTransaction& mtx, const uint256& anchor, unsigned int bits, const std::function<bool()>& interrupt)
{
    if (mtx.vin.empty()) return std::nullopt;
    uint64_t attempts{0};
    for (uint32_t n = 0; n < 0x7ffffffd; ++n) {
        if (interrupt && interrupt()) return std::nullopt;
        mtx.vin[0].nSequence = CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG | n;
        ++attempts;
        if (CheckFreeTxPow(mtx.GetHash().ToUint256(), anchor, bits)) return attempts;
    }
    return std::nullopt;
}

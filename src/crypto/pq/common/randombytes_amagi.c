/* AMAGI: randomness for the PQClean signature code.
 *
 * Consensus code (verification) never draws randomness. Key generation and
 * signing draw it only from a SHAKE256 stream that the caller seeds first
 * (amagi_pq_stream_begin): key generation is therefore deterministic from the
 * wallet seed, and signing is hedged (secret key + message + fresh entropy
 * supplied by the caller). Drawing randomness with no stream set is a
 * programming error and aborts instead of silently using weak randomness.
 */
#include <stdlib.h>
#include <string.h>
#include "fips202.h"
#include "randombytes.h"
#include "amagi_pq_stream.h"

#if defined(_MSC_VER)
#define AMAGI_TLS __declspec(thread)
#else
#define AMAGI_TLS _Thread_local
#endif

static AMAGI_TLS shake256incctx g_stream;
static AMAGI_TLS int g_stream_active = 0;

void amagi_pq_stream_begin(const uint8_t *seed, size_t seedlen) {
    if (g_stream_active) {
        shake256_inc_ctx_release(&g_stream);
    }
    shake256_inc_init(&g_stream);
    static const uint8_t tag[] = "AMAGI/PQ/stream";
    shake256_inc_absorb(&g_stream, tag, sizeof(tag) - 1);
    shake256_inc_absorb(&g_stream, seed, seedlen);
    shake256_inc_finalize(&g_stream);
    g_stream_active = 1;
}

void amagi_pq_stream_end(void) {
    if (g_stream_active) {
        shake256_inc_ctx_release(&g_stream);
        g_stream_active = 0;
    }
}

int randombytes(uint8_t *output, size_t n) {
    if (!g_stream_active) {
        abort();
    }
    shake256_inc_squeeze(output, n, &g_stream);
    return 0;
}

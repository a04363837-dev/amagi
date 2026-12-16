#ifndef AMAGI_PQ_STREAM_H
#define AMAGI_PQ_STREAM_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Seed the per-thread randomness stream used by PQ key generation/signing. */
void amagi_pq_stream_begin(const uint8_t *seed, size_t seedlen);
/* Drop the stream; any further randomness request aborts. */
void amagi_pq_stream_end(void);
#ifdef __cplusplus
}
#endif
#endif

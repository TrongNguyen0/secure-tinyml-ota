/* A/B model store that survives power loss at any point.
 *
 * A new model is written to the slot NOT in use and hashed while written. Only after it is complete, hashed and
 * self-tested does store_commit() persist the new state in a single atomic write (an NVS blob on the device).
 * Before that write the old model stays active; after it the new one is. On boot the active slot is re-hashed and,
 * if it is corrupt, the previous slot is used. Flash and state persistence are injected (store_hal_t) so the exact
 * same logic runs in the host power-cut test. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "mbedtls/sha256.h"

typedef struct {
    uint8_t valid, slot;
    uint32_t seq, len;
    uint8_t sha256[32];
    char version[24];
} store_slot_t;

typedef struct {
    store_slot_t active, prev;
} store_state_t;

typedef struct {
    int (*erase)(void *ctx, int slot, uint32_t len);
    int (*write)(void *ctx, int slot, uint32_t off, const void *buf, size_t len);
    int (*read)(void *ctx, int slot, uint32_t off, void *buf, size_t len);
    int (*load)(void *ctx, store_state_t *st);        /* 0 = loaded, else no state yet */
    int (*save)(void *ctx, const store_state_t *st);  /* must be atomic */
    void *ctx;
    uint32_t slot_size;
    /* optional: write out anything buffered (flash encryption needs 16-byte aligned writes, so the device's HAL
     * collects data into 16-byte blocks; store_finish calls this before declaring the image complete) */
    int (*flush)(void *ctx, int slot);
} store_hal_t;

typedef struct {
    const store_hal_t *hal;
    int slot;
    uint32_t len, written;
    uint8_t expect[32];
    mbedtls_sha256_context sha;
} store_writer_t;

/* The slot to run: active if its hash still matches, else prev, else none (returns -1, *out zeroed). */
int store_active(const store_hal_t *h, store_slot_t *out);

/* Highest installed model seq (0 if none); used for the "only newer" rule. */
uint32_t store_installed_seq(const store_hal_t *h);

/* running: what store_active() returned (valid=0 if none). The other slot is written, never the running one. */
int store_begin(const store_hal_t *h, store_writer_t *w, const store_slot_t *running, uint32_t len,
                const uint8_t sha256[32]);
int store_write(store_writer_t *w, const void *buf, size_t len);
int store_finish(store_writer_t *w);  /* 0 if exactly len bytes were written and the hash matches */
void store_abort(store_writer_t *w);
/* Atomically makes the new slot active and keeps the running one as fallback. */
int store_commit(const store_hal_t *h, const store_writer_t *w, const store_slot_t *running, uint32_t seq,
                 const char *version);

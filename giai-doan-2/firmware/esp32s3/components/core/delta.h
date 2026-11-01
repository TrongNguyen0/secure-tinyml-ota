/* Streaming application of a detools patch: old image (random access) + patch bytes as they arrive -> new image
 * written sequentially. The caller hashes what is written and compares with the manifest, exactly as for a full
 * download, so a wrong base or a corrupt patch can never be committed. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "detools.h"

typedef int (*delta_read_t)(void *ctx, uint32_t off, void *buf, size_t len);  /* old image */
typedef int (*delta_write_t)(void *ctx, const uint8_t *buf, size_t len);      /* new image, in order */

typedef struct {
    struct detools_apply_patch_t ap;
    delta_read_t read;
    delta_write_t write;
    void *ctx;
    uint32_t pos, old_size;
} delta_t;

int delta_begin(delta_t *d, uint32_t old_size, uint32_t patch_size, delta_read_t read, delta_write_t write,
                void *ctx);
int delta_feed(delta_t *d, const uint8_t *patch, size_t len);  /* 0 or a negative detools error */
int delta_finish(delta_t *d);                                  /* size of the new image, or negative */

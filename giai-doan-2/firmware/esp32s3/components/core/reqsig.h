/* Device-signed API requests (replaces bearer tokens). Each request carries
 *   X-Device-Id: <id>   X-Counter: <n>   X-Signature: base64(DER ECDSA-P256-SHA256 over the canonical string)
 * canonical = "<METHOD>\n<path below the server base, e.g. /api/v1/telemetry>\n<counter>\n<hex sha256(body)>"
 * The server keeps the last counter per device and accepts only larger ones: a captured request cannot be replayed.
 * The private key is generated on the device and never leaves it (encrypted NVS in the secure build profile).
 * server/fota/app/reqsig.py is the verifying side. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "mbedtls/pk.h"

typedef int (*reqsig_rng_t)(void *ctx, unsigned char *out, size_t len);

/* Writes the canonical string into out (NUL-terminated). Returns its length or -1 if it does not fit. */
int reqsig_canonical(const char *method, const char *path, uint64_t counter, const uint8_t *body, size_t body_len,
                     char *out, size_t cap);

/* Signs and writes base64(DER) into sig_b64 (NUL-terminated, needs ~100 bytes). 0 on success. */
int reqsig_sign(mbedtls_pk_context *key, reqsig_rng_t rng, void *rng_ctx, const char *method, const char *path,
                uint64_t counter, const uint8_t *body, size_t body_len, char *sig_b64, size_t cap);

/* Monotonic counter that survives reboots without writing flash on every request: the persisted value is a
 * reservation; after a reboot counting resumes above it, skipping at most RESERVE values. */
#define REQSIG_RESERVE 256
typedef struct {
    uint64_t next, reserved;
    int (*persist)(void *ctx, uint64_t reserved);  /* must be durable before returning 0 */
    void *ctx;
} reqsig_counter_t;

void reqsig_counter_init(reqsig_counter_t *c, uint64_t persisted, int (*persist)(void *, uint64_t), void *ctx);
int reqsig_counter_next(reqsig_counter_t *c, uint64_t *value);  /* -1 if the reservation could not be saved */

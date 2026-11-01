#include "reqsig.h"

#include <stdio.h>
#include <string.h>

#include "mbedtls/base64.h"
#include "mbedtls/sha256.h"

int reqsig_canonical(const char *method, const char *path, uint64_t counter, const uint8_t *body, size_t body_len,
                     char *out, size_t cap)
{
    uint8_t h[32];
    char hex[65];
    if (mbedtls_sha256(body, body_len, h, 0))
        return -1;
    for (int i = 0; i < 32; i++)
        sprintf(hex + 2 * i, "%02x", h[i]);
    int n = snprintf(out, cap, "%s\n%s\n%llu\n%s", method, path, (unsigned long long)counter, hex);
    return n < 0 || (size_t)n >= cap ? -1 : n;
}

int reqsig_sign(mbedtls_pk_context *key, reqsig_rng_t rng, void *rng_ctx, const char *method, const char *path,
                uint64_t counter, const uint8_t *body, size_t body_len, char *sig_b64, size_t cap)
{
    char canon[320];
    uint8_t h[32], der[MBEDTLS_PK_SIGNATURE_MAX_SIZE];
    size_t der_len, b64_len;
    int n = reqsig_canonical(method, path, counter, body, body_len, canon, sizeof canon);
    if (n < 0 || mbedtls_sha256((const uint8_t *)canon, (size_t)n, h, 0))
        return -1;
    if (mbedtls_pk_sign(key, MBEDTLS_MD_SHA256, h, sizeof h, der, sizeof der, &der_len, rng, rng_ctx))
        return -1;
    return mbedtls_base64_encode((unsigned char *)sig_b64, cap, &b64_len, der, der_len) ? -1 : 0;
}

void reqsig_counter_init(reqsig_counter_t *c, uint64_t persisted, int (*persist)(void *, uint64_t), void *ctx)
{
    c->next = persisted + 1;  /* everything up to the old reservation may have been used */
    c->reserved = persisted;
    c->persist = persist;
    c->ctx = ctx;
}

int reqsig_counter_next(reqsig_counter_t *c, uint64_t *value)
{
    if (c->next > c->reserved) {
        uint64_t r = c->next + REQSIG_RESERVE;
        if (c->persist(c->ctx, r))
            return -1;  /* never hand out a value that a reboot could repeat */
        c->reserved = r;
    }
    *value = c->next++;
    return 0;
}

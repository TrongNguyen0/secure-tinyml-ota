#include "cose.h"

#include <string.h>

#include "cbor.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"

/* DER INTEGER from a 32-byte big-endian unsigned value: strip leading zeros, add 0x00 if the top bit is set. */
static size_t der_int(uint8_t *out, const uint8_t v[32])
{
    int i = 0;
    while (i < 31 && v[i] == 0)
        i++;
    int pad = v[i] & 0x80 ? 1 : 0;
    size_t n = (size_t)(32 - i + pad);
    out[0] = 0x02;
    out[1] = (uint8_t)n;
    out[2] = 0;
    memcpy(out + 2 + pad, v + i, (size_t)(32 - i));
    return 2 + n;
}

int ecdsa_p256_verify_raw(const char *pub_pem, const uint8_t hash[32], const uint8_t sig[64])
{
    uint8_t der[72];
    size_t n = der_int(der + 2, sig);
    n += der_int(der + 2 + n, sig + 32);
    der[0] = 0x30;
    der[1] = (uint8_t)n;
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    int ok = mbedtls_pk_parse_public_key(&pk, (const unsigned char *)pub_pem, strlen(pub_pem) + 1) == 0 &&
             mbedtls_pk_can_do(&pk, MBEDTLS_PK_ECKEY) &&
             mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, 32, der, n + 2) == 0;
    mbedtls_pk_free(&pk);
    return ok ? 0 : -1;
}

/* Protected header must be exactly {1: -7} plus optional harmless entries; "crit" (2) is not supported. */
static int alg_is_es256(const uint8_t *prot, size_t len)
{
    cbor_r_t r;
    size_t n;
    int64_t key, alg = 0;
    cbor_reader(&r, prot, len);
    if (!cbor_map(&r, &n))
        return 0;
    for (size_t i = 0; i < n; i++) {
        if (!cbor_int(&r, &key))
            return 0;
        if (key == 1) {
            if (!cbor_int(&r, &alg))
                return 0;
        } else if (key == 2 || !cbor_skip(&r)) {
            return 0;
        }
    }
    return cbor_done(&r) && alg == -7;
}

static void hash_head(mbedtls_sha256_context *c, int major, uint64_t v)
{
    uint8_t b[9];
    cbor_w_t w;
    cbor_writer(&w, b, sizeof b);
    cbor_put_head(&w, major, v);
    mbedtls_sha256_update(c, b, cbor_len(&w));
}

int cose_verify_es256(const char *pub_pem, const uint8_t *buf, size_t len, const uint8_t **payload, size_t *plen)
{
    cbor_r_t r;
    size_t n, prot_len, sig_len, pl;
    const uint8_t *prot, *sig, *pay;
    uint64_t tag;
    cbor_reader(&r, buf, len);
    if (cbor_peek(&r) == CBOR_TAG && (!cbor_tag(&r, &tag) || tag != 18))
        return -1;
    if (!cbor_array(&r, &n) || n != 4 || !cbor_bstr(&r, &prot, &prot_len) || !cbor_skip(&r) ||
        !cbor_bstr(&r, &pay, &pl) || !cbor_bstr(&r, &sig, &sig_len) || !cbor_done(&r) || sig_len != 64 ||
        !alg_is_es256(prot, prot_len))
        return -1;

    /* Sig_structure = ["Signature1", protected, external_aad = h'', payload], hashed without materialising it */
    uint8_t hash[32];
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    mbedtls_sha256_starts(&c, 0);
    hash_head(&c, CBOR_ARRAY, 4);
    hash_head(&c, CBOR_TSTR, 10);
    mbedtls_sha256_update(&c, (const uint8_t *)"Signature1", 10);
    hash_head(&c, CBOR_BSTR, prot_len);
    mbedtls_sha256_update(&c, prot, prot_len);
    hash_head(&c, CBOR_BSTR, 0);
    hash_head(&c, CBOR_BSTR, pl);
    mbedtls_sha256_update(&c, pay, pl);
    mbedtls_sha256_finish(&c, hash);
    mbedtls_sha256_free(&c);
    if (ecdsa_p256_verify_raw(pub_pem, hash, sig))
        return -2;
    *payload = pay;
    *plen = pl;
    return 0;
}

/* COSE_Sign1 (RFC 9052) verification, ES256 only (ECDSA P-256 / SHA-256, signature = r || s, 64 bytes). */
#pragma once

#include <stddef.h>
#include <stdint.h>

/* Returns 0 and points *payload into buf if the envelope (optionally CBOR tag 18) is well-formed, its protected
 * header says alg = ES256 and the signature verifies with pub_pem. */
int cose_verify_es256(const char *pub_pem, const uint8_t *buf, size_t len, const uint8_t **payload, size_t *plen);

/* ECDSA P-256 verification of a raw r||s signature over sha256 (shared with request signing). */
int ecdsa_p256_verify_raw(const char *pub_pem, const uint8_t hash[32], const uint8_t sig[64]);

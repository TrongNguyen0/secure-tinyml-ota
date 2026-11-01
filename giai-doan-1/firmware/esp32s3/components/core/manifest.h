/* Signed update manifest: "key=value" lines, ECDSA P-256 signature (DER) over SHA-256 of the exact bytes.
 * Written by tools/release.py. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define MANIFEST_MAX 1024
#define MANIFEST_SIG_MAX 80  /* DER ECDSA P-256 is at most 72 bytes */

typedef enum { MF_FIRMWARE = 1, MF_MODEL = 2 } mf_type_t;

typedef struct {
    mf_type_t type;
    char dev_class[24];
    uint32_t seq;          /* monotonic, the device only accepts seq > installed */
    char version[24];
    uint32_t size;
    uint8_t sha256[32];
    uint32_t min_fw_seq;   /* model: firmware it needs */
    uint32_t feature_ver;  /* model: feature spec it was trained on */
    float max_err;         /* model: self-test tolerance */
} manifest_t;

enum {
    MF_OK = 0,
    MF_E_SIG,      /* signature invalid: forged or tampered */
    MF_E_FORMAT,   /* malformed manifest */
    MF_E_TYPE,
    MF_E_CLASS,    /* for another device class */
    MF_E_OLD,      /* seq not newer than installed: nothing to do, or a downgrade attempt */
    MF_E_FW,       /* model needs a newer firmware */
    MF_E_FEAT,     /* model trained on another feature spec */
    MF_E_SIZE,
};

/* Verify the signature first, then parse. Nothing is parsed from unauthenticated bytes. */
int manifest_verify_parse(const char *pub_pem, const uint8_t *text, size_t len,
                          const uint8_t *sig, size_t sig_len, manifest_t *out);

/* Install policy for an authenticated manifest. */
int manifest_check(const manifest_t *m, mf_type_t want, const char *dev_class,
                   uint32_t installed_seq, uint32_t fw_seq, uint32_t feature_ver, uint32_t max_size);

const char *manifest_err(int e);

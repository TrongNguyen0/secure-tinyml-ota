/* Signed update manifest, format 2: a CBOR map inside a COSE_Sign1 envelope (RFC 9052), algorithm ES256,
 * modelled on IETF SUIT (RFC 9019/9124): integer keys, one file "<class>/<type>.cose" holding manifest + signature.
 * Written by tools/release.py.
 *
 *   1 format=2   2 type (1 firmware, 2 model, 3 node firmware)   3 class (tstr)   4 seq (uint)   5 version (tstr)
 *   6 size        7 sha256 (bstr 32) of the final image
 *   8 min_fw_seq  9 feature_ver  10 max_err in ppm                    (model only, all three required)
 *  11 delta {1: from_sha256, 2: from_size, 3: patch_size, 4: patch_sha256}   (optional: detools patch)
 *  12 secure_version (firmware: eFuse anti-rollback counter, optional)
 * Unknown keys are skipped (forward compatibility); duplicate keys are rejected. */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MANIFEST_MAX 1024

typedef enum { MF_FIRMWARE = 1, MF_MODEL = 2, MF_NODE = 3 } mf_type_t;

typedef struct {
    bool present;
    uint8_t from_sha256[32];
    uint32_t from_size, patch_size;
    uint8_t patch_sha256[32];
} mf_delta_t;

typedef struct {
    mf_type_t type;
    char dev_class[24];
    uint32_t seq;
    char version[24];
    uint32_t size;
    uint8_t sha256[32];
    uint32_t min_fw_seq, feature_ver;
    float max_err;
    mf_delta_t delta;
    uint32_t secure_version;
} manifest_t;

enum {
    MF_OK = 0,
    MF_E_SIG,      /* signature invalid: forged or tampered */
    MF_E_FORMAT,   /* malformed envelope or manifest */
    MF_E_TYPE,
    MF_E_CLASS,
    MF_E_OLD,      /* seq not newer than installed */
    MF_E_FW,       /* model needs a newer firmware */
    MF_E_FEAT,     /* model trained on another feature spec */
    MF_E_SIZE,
    MF_E_SECVER,   /* secure_version below the device's anti-rollback counter */
};

/* Verifies the COSE_Sign1 signature first (nothing unauthenticated is interpreted), then parses the manifest. */
int manifest_verify_parse(const char *pub_pem, const uint8_t *cose, size_t len, manifest_t *out);

/* Install policy for an authenticated manifest. min_secure_version: the device's eFuse counter (0 if unused). */
int manifest_check(const manifest_t *m, mf_type_t want, const char *dev_class, uint32_t installed_seq,
                   uint32_t fw_seq, uint32_t feature_ver, uint32_t max_size, uint32_t min_secure_version);

const char *manifest_err(int e);

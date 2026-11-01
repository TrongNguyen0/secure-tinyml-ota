/* Device identity: an ECDSA P-256 key generated on the chip at first boot, kept in NVS (encrypted with an eFuse
 * HMAC key in the secure build profile), never exported. The public key is read over BLE (identity
 * characteristic) and enrolled on the server; every API request is then signed (core/reqsig.h). */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

esp_err_t identity_init(void);
const char *identity_pubkey_pem(void);  /* for enrollment */
const char *identity_fingerprint(void); /* first 8 bytes of sha256(public key DER), hex: shown in logs and BLE */

/* Fills the X-Counter / X-Signature header values for a request. path: below the server base URL. */
esp_err_t identity_sign(const char *method, const char *path, const uint8_t *body, size_t len, char *counter,
                        size_t counter_cap, char *sig_b64, size_t sig_cap);

/* BLE OTA transfer: the same signed manifest + payload as the Wi-Fi path, carried over two GATT characteristics.
 *
 *   ctrl write  'B' u8 kind (1 firmware, 2 model) u16 cose_len u32 blob_len   begin (little-endian, 8 bytes)
 *               'E'                                                          end: finish, verify, install
 *               'A'                                                          abort
 *   data write  u32 offset | bytes                                            stream = manifest then payload
 *
 * Offsets must be contiguous: a lost or repeated write is detected instead of corrupting the image. The manifest
 * is verified as soon as it is complete, before a single payload byte is accepted. tools/ble_update.py is the
 * sending side. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "manifest.h"

typedef struct {
    int (*on_manifest)(void *ctx, int kind, const uint8_t *cose, size_t len, uint32_t blob_len);  /* 0 = accept */
    int (*on_data)(void *ctx, const uint8_t *data, size_t len);
    int (*on_end)(void *ctx);  /* 0 = installed */
    void (*on_abort)(void *ctx);
    void *ctx;
} blexfer_cb_t;

enum { BX_IDLE, BX_MANIFEST, BX_BLOB, BX_DONE };
enum { BX_OK = 0, BX_E_STATE = -1, BX_E_FORMAT = -2, BX_E_OFFSET = -3, BX_E_REJECTED = -4, BX_E_LENGTH = -5 };

typedef struct {
    blexfer_cb_t cb;
    int state, kind;
    uint16_t cose_len;
    uint32_t blob_len, off;  /* off counts the whole stream (manifest + payload) */
    uint8_t cose[MANIFEST_MAX];
} blexfer_t;

void blexfer_init(blexfer_t *x, const blexfer_cb_t *cb);
int blexfer_ctrl(blexfer_t *x, const uint8_t *msg, size_t len);
int blexfer_data(blexfer_t *x, const uint8_t *msg, size_t len);

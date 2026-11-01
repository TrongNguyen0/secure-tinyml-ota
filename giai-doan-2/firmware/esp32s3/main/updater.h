/* Secure updates of firmware, model (via install.c) and the STM32 node (via node.c), driven by COSE-signed
 * manifests the server selects for this device (GET /api/v1/update/<type>, a signed request). */
#pragma once

#include <stdint.h>

#include "manifest.h"
#include "net.h"

uint32_t app_fw_seq(void);  /* = version.txt of the running image */
void updater_start(void);   /* validates a freshly updated firmware, then checks periodically */
void updater_kick(void);    /* check now (BLE "cmd=check") */

/* shared with node.c and ble_ota.c */
const char *updater_pubkey(void);
int updater_fetch_manifest(const char *type, manifest_t *m);
int updater_download(const uint8_t sha256[32], uint32_t size, net_sink_t sink, void *ctx);
void updater_reject(int idx, const char *kind, int rc, uint32_t seq);

/* One install path for firmware and model updates, whatever carries the bytes (Wi-Fi download or BLE writes)
 * and whether they are the full image or a detools patch against the running one.
 *
 * Integrity: the incoming bytes are hashed against the signed manifest (sha256, or delta.patch_sha256), and so is
 * the reconstructed image (sha256). A patch applied to the wrong base, or corrupted, can never be installed. */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "manifest.h"

/* true if m carries a delta whose base is exactly the running image of its type */
bool install_delta_possible(const manifest_t *m);

/* m must already be authenticated and policy-checked. delta: the bytes that follow are m->delta's patch. */
int install_begin(const manifest_t *m, bool delta);
int install_write(const uint8_t *data, size_t len);
void install_abort(void);

/* NULL on success, else the reason. *rejected: the update itself is bad (do not retry this seq).
 * Firmware: on success the new image is the boot partition and the outcome is reported after the reboot
 * (*reboot = true; the caller restarts once it has answered whoever asked). */
const char *install_finish(bool *rejected, float *selftest_err, uint32_t *ms, bool *reboot);

/* After a firmware update: the pending record { seq, duration_ms } (cleared once reported). */
typedef struct {
    uint32_t seq, duration_ms, delta;
} install_pending_t;
bool install_pending_get(install_pending_t *p);
void install_pending_clear(void);

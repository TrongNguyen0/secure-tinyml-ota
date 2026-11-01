/* The running models: A/B flash slots (core/store), execute-in-place via mmap, TFLite Micro (infer): anomaly
 * autoencoder + fault classifier, on-device threshold calibration and drift detection (core/adapt). */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "manifest.h"

/* Loads the active slot (falls back to the previous one if corrupt). Returns true if a model runs. */
bool model_init(void);

typedef struct {
    float score, threshold;
    bool anomaly;
    int cls;      /* fault class of an anomalous window, -1 = unknown / no classifier / not anomalous */
} model_result_t;

#define MODEL_CONFIDENCE 0.6f  /* below this a flagged window is "unknown" (same as ml/train.py) */

int model_run(const float *features, model_result_t *r);  /* 0 if a model is loaded */

uint32_t model_installed_seq(void);
void model_info(uint32_t *seq, char *version, size_t cap, float *threshold, bool *calibrated);
int model_labels(char labels[][16], int max);  /* copies the fault names; returns their count */

/* Streaming install into the inactive slot (install.c drives it; full image or delta output). */
int model_install_begin(const manifest_t *m);
int model_install_write(const uint8_t *data, size_t len);
/* Hash, parse, self-test, atomic commit, switch. NULL on success, else the reason; *rejected = the update itself
 * is bad (do not retry the same seq). */
const char *model_install_finish(const manifest_t *m, bool *rejected, float *selftest_err);
void model_install_abort(void);

/* Delta base: true if the running package is exactly (sha256, size); then model_base_read serves its bytes. */
bool model_base_matches(const uint8_t sha256[32], uint32_t size);
int model_base_read(void *ctx, uint32_t off, void *buf, size_t len);

/* Re-derive the threshold from the next MODEL_CALIB_WINDOWS scores (machine known healthy): BLE "cmd=calibrate". */
#define MODEL_CALIB_WINDOWS 300
void model_calibrate_start(void);

/* One pending adaptation event for the server ("calibration"/"drift"), if any. */
bool model_poll_event(char *kind, size_t kcap, char *reason, size_t rcap, uint32_t *seq);

/* The running model: A/B flash slots (core/store), execute-in-place via mmap, TFLite Micro (infer). */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "manifest.h"

/* Loads the active slot (falls back to the previous one if corrupt). Returns true if a model runs. */
bool model_init(void);

/* Scores one raw feature vector. Returns 0 if a model is loaded. */
int model_score(const float *features, float *score, float *threshold);

uint32_t model_installed_seq(void);
void model_info(uint32_t *seq, char *version, size_t cap, float *threshold);

typedef int (*model_fetch_t)(void *ctx, int (*write)(void *w, const uint8_t *data, size_t len), void *w);

/* Installs an authenticated, policy-checked manifest: download into the inactive slot, verify hash, parse, self-test,
 * then commit atomically and switch. On failure the running model is untouched. Returns NULL on success, or the
 * reason ("download", "hash_mismatch", "bad_package", "selftest", ...); *rejected says whether the update itself was
 * bad (vs. a transient failure worth retrying). */
const char *model_install(const manifest_t *m, model_fetch_t fetch, void *fetch_ctx, bool *rejected,
                          float *selftest_err);

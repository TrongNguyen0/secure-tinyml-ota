/* TinyML anomaly scoring with TensorFlow Lite Micro. Portable C++ (no ESP-IDF APIs): test/host runs the same file.
 *
 * score = mean((dequant(model(quant(x))) - x)^2) over the normalised features x, the same formula ml/train.py uses
 * to compute threshold and golden scores. Not thread-safe: callers serialise access.
 *
 * The model buffer must stay valid (mapped) until infer_unload() or the next infer_load(): TFLite Micro reads it
 * even while tearing the interpreter down. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "package.h"

#ifdef __cplusplus
extern "C" {
#endif

int infer_load(const uint8_t *model, size_t len, int n_features);  /* 0 = ready */
void infer_unload(void);
int infer_score(const float *x_norm, float *score);
size_t infer_arena_used(void);  /* tensor arena bytes the loaded model needs */

/* Loads p's model and runs it on every golden vector. Passes (0) when each score is within max_err of the score
 * computed on the PC, relative to max(|expected|, 1). *worst = the largest such error. The model stays loaded. */
int infer_selftest(const package_t *p, float max_err, float *worst);

#ifdef __cplusplus
}
#endif

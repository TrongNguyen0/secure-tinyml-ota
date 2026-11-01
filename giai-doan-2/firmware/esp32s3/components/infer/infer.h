/* TinyML with TensorFlow Lite Micro: two independent int8 models, each with its own arena.
 *   INFER_AE   anomaly autoencoder: score = mean((dequant(model(quant(x))) - x)^2) over normalised features x
 *   INFER_CLF  fault classifier: argmax / max of the dequantised softmax
 * Same formulas as ml/train.py, which computes the threshold and the golden expectations.
 * Portable C++ (no ESP-IDF APIs): test/host runs this file. Not thread-safe: callers serialise access.
 *
 * A model buffer must stay valid (mapped) until infer_unload() or the next infer_load() of its slot: TFLite Micro
 * reads it even while tearing the interpreter down. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "package.h"

#ifdef __cplusplus
extern "C" {
#endif

enum { INFER_AE = 0, INFER_CLF = 1, INFER_SLOTS = 2 };

int infer_load(int slot, const uint8_t *model, size_t len, int n_in, int n_out);  /* 0 = ready */
void infer_unload(int slot);
int infer_score(const float *x_norm, float *score);
int infer_classify(const float *x_norm, int *cls, float *prob);
size_t infer_arena_used(int slot);

/* Loads both models of p and runs every golden vector: each autoencoder score must be within max_err of the PC's
 * (relative to max(|expected|, 1)) and, with a classifier, each argmax must equal the expected class.
 * Returns 0 on success; *worst = the largest score error. Models stay loaded. */
int infer_selftest(const package_t *p, float max_err, float *worst);

/* Loads both models of p without checking (boot of an already verified package). */
int infer_load_package(const package_t *p);

#ifdef __cplusplus
}
#endif

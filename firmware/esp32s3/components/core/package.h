/* Model package (little-endian), written by ml/package.py:
 *
 *   0  char[4] "TMPK"
 *   4  u16 format (=1)       6  u16 n_features
 *   8  u16 n_golden         10  u16 reserved
 *  12  f32 threshold        16  u32 model_off       20  u32 model_len
 *  24  f32 mean[n_features], f32 std[n_features]
 *      f32 golden_x[n_golden][n_features]   raw features (before normalisation)
 *      f32 golden_score[n_golden]           scores of the int8 model, computed on the PC
 *      model_off (16-byte aligned): .tflite flatbuffer
 *
 * Normalisation, threshold and self-test vectors travel with the model they belong to, under one signature. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define PKG_MAX_GOLDEN 64

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint16_t n_features, n_golden;
    float threshold;
    const float *mean, *std, *golden_x, *golden_score;  /* point into the buffer */
    const uint8_t *model;
    uint32_t model_len;
} package_t;

/* buf must be 4-byte aligned and stay valid while the package is used. Returns 0 if well-formed. */
int package_parse(const uint8_t *buf, size_t len, package_t *out);

/* (raw - mean) / std */
void package_normalize(const package_t *p, const float *raw, float *out);

#ifdef __cplusplus
}
#endif

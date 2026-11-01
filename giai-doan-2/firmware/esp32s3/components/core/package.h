/* Model package format 2 (little-endian), written by ml/package.py:
 *
 *   0  char[4] "TMPK"     4  u16 format (=2)     6  u16 n_features     8  u16 n_golden     10 u16 n_classes
 *  12  f32 threshold     16  u32 model_off      20  u32 model_len     24  u32 clf_off     28 u32 clf_len
 *  32  f32 mean[nf], std[nf], golden_x[ng][nf], golden_score[ng], golden_class[ng] (only if n_classes > 0)
 *      char labels[n_classes][16]   zero padded fault names
 *      model_off (16-aligned): anomaly autoencoder .tflite
 *      clf_off   (16-aligned): fault classifier .tflite (only if n_classes > 0)
 *
 * Normalisation, threshold, labels and self-test vectors travel with the models they belong to, under one
 * signature. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define PKG_MAX_GOLDEN 64
#define PKG_MAX_CLASSES 16
#define PKG_LABEL 16

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint16_t n_features, n_golden, n_classes;
    float threshold;
    const float *mean, *std, *golden_x, *golden_score, *golden_class;  /* point into the buffer */
    const char *labels;                                                /* n_classes x PKG_LABEL */
    const uint8_t *model, *classifier;
    uint32_t model_len, classifier_len;
} package_t;

/* buf must be 4-byte aligned and stay valid while the package is used. Returns 0 if well-formed. */
int package_parse(const uint8_t *buf, size_t len, package_t *out);

/* (raw - mean) / std */
void package_normalize(const package_t *p, const float *raw, float *out);

static inline const char *package_label(const package_t *p, int i) { return p->labels + i * PKG_LABEL; }

#ifdef __cplusplus
}
#endif

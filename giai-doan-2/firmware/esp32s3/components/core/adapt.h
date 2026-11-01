/* Model adaptation on the device:
 *  - calib: re-derive the anomaly threshold from scores observed on the installed machine (known healthy), the
 *    same rule as ml/train.py (quantile x margin, numpy's linear interpolation);
 *  - drift: Page-Hinkley test on log(score) of normal-looking windows, raising one alarm when the level creeps up
 *    (wear, mounting change, new operating point) so the server can ask for retraining. */
#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    float *buf;
    uint16_t cap, n;
} calib_t;

void calib_init(calib_t *c, float *buf, uint16_t cap);
void calib_add(calib_t *c, float score);  /* ignores non-finite scores */
static inline bool calib_full(const calib_t *c) { return c->n == c->cap; }
float calib_quantile(calib_t *c, float q);  /* sorts the buffer in place; c->n must be > 0 */
float calib_threshold(calib_t *c, float quantile, float margin);

typedef struct {
    double mean, cum, min_cum;
    uint32_t n;
    float delta, lambda;  /* tolerated drift per sample, alarm level (both in log-score units) */
    uint32_t warmup;      /* samples used to learn the baseline before testing */
    bool alarmed;
} drift_t;

void drift_init(drift_t *d, float delta, float lambda, uint32_t warmup);
bool drift_update(drift_t *d, float score);  /* true exactly once, when the alarm fires */

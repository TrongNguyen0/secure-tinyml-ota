#include "adapt.h"

#include <math.h>
#include <stdlib.h>

void calib_init(calib_t *c, float *buf, uint16_t cap)
{
    c->buf = buf;
    c->cap = cap;
    c->n = 0;
}

void calib_add(calib_t *c, float score)
{
    if (c->n < c->cap && isfinite(score))
        c->buf[c->n++] = score;
}

static int cmp(const void *a, const void *b)
{
    float x = *(const float *)a, y = *(const float *)b;
    return (x > y) - (x < y);
}

float calib_quantile(calib_t *c, float q)
{
    qsort(c->buf, c->n, sizeof(float), cmp);
    float pos = q * (float)(c->n - 1);
    int lo = (int)floorf(pos);
    int hi = lo + 1 < c->n ? lo + 1 : lo;
    return c->buf[lo] + (pos - (float)lo) * (c->buf[hi] - c->buf[lo]);
}

float calib_threshold(calib_t *c, float quantile, float margin) { return calib_quantile(c, quantile) * margin; }

void drift_init(drift_t *d, float delta, float lambda, uint32_t warmup)
{
    *d = (drift_t){.delta = delta, .lambda = lambda, .warmup = warmup};
}

bool drift_update(drift_t *d, float score)
{
    if (d->alarmed || !isfinite(score) || score <= 0)
        return false;
    double x = log(score);
    d->n++;
    d->mean += (x - d->mean) / d->n;
    if (d->n <= d->warmup)
        return false;  /* learning the baseline */
    d->cum += x - d->mean - d->delta;
    if (d->cum < d->min_cum)
        d->min_cum = d->cum;
    if (d->cum - d->min_cum > d->lambda) {
        d->alarmed = true;
        return true;
    }
    return false;
}

#include "package.h"

#include <math.h>
#include <string.h>

static uint16_t u16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t u32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

int package_parse(const uint8_t *buf, size_t len, package_t *out)
{
    if (len < 24 || ((uintptr_t)buf & 3) || memcmp(buf, "TMPK", 4) || u16(buf + 4) != 1)
        return -1;
    uint16_t nf = u16(buf + 6), ng = u16(buf + 8);
    uint32_t model_off = u32(buf + 16), model_len = u32(buf + 20);
    float threshold;
    memcpy(&threshold, buf + 12, 4);
    if (nf == 0 || nf > 1024 || ng == 0 || ng > PKG_MAX_GOLDEN || !isfinite(threshold) || threshold <= 0)
        return -1;

    size_t floats = 2u * nf + (size_t)ng * nf + ng;
    size_t tables_end = 24 + 4 * floats;
    if (model_off < tables_end || model_off % 16 || model_len == 0 || model_off > len || model_len > len - model_off)
        return -1;

    const float *f = (const float *)(buf + 24);
    for (size_t i = 0; i < floats; i++)
        if (!isfinite(f[i]))
            return -1;
    for (int i = 0; i < nf; i++)
        if (!(f[nf + i] > 0))
            return -1;  /* std must be positive */

    out->n_features = nf;
    out->n_golden = ng;
    out->threshold = threshold;
    out->mean = f;
    out->std = f + nf;
    out->golden_x = f + 2 * nf;
    out->golden_score = f + 2 * nf + (size_t)ng * nf;
    out->model = buf + model_off;
    out->model_len = model_len;
    return 0;
}

void package_normalize(const package_t *p, const float *raw, float *out)
{
    for (int i = 0; i < p->n_features; i++)
        out[i] = (raw[i] - p->mean[i]) / p->std[i];
}

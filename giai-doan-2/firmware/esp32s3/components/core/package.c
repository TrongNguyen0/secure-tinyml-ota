#include "package.h"

#include <ctype.h>
#include <math.h>
#include <string.h>

static uint16_t u16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t u32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

static int region_ok(size_t len, uint32_t off, uint32_t n, size_t not_before)
{
    return off >= not_before && off % 16 == 0 && n > 0 && off <= len && n <= len - off;
}

int package_parse(const uint8_t *buf, size_t len, package_t *out)
{
    if (len < 32 || ((uintptr_t)buf & 3) || memcmp(buf, "TMPK", 4) || u16(buf + 4) != 2)
        return -1;
    uint16_t nf = u16(buf + 6), ng = u16(buf + 8), nc = u16(buf + 10);
    uint32_t model_off = u32(buf + 16), model_len = u32(buf + 20), clf_off = u32(buf + 24), clf_len = u32(buf + 28);
    float threshold;
    memcpy(&threshold, buf + 12, 4);
    if (nf == 0 || nf > 1024 || ng == 0 || ng > PKG_MAX_GOLDEN || nc > PKG_MAX_CLASSES || nc == 1 ||
        !isfinite(threshold) || threshold <= 0)
        return -1;

    size_t floats = 2u * nf + (size_t)ng * nf + ng + (nc ? ng : 0);
    size_t labels_off = 32 + 4 * floats, tables_end = labels_off + (size_t)nc * PKG_LABEL;
    if (tables_end > len || !region_ok(len, model_off, model_len, tables_end))
        return -1;
    if (nc ? !region_ok(len, clf_off, clf_len, (size_t)model_off + model_len) : (clf_off || clf_len))
        return -1;

    const float *f = (const float *)(buf + 32);
    for (size_t i = 0; i < floats; i++)
        if (!isfinite(f[i]))
            return -1;
    for (int i = 0; i < nf; i++)
        if (!(f[nf + i] > 0))
            return -1;  /* std must be positive */
    const float *gc = f + 2 * nf + (size_t)ng * nf + ng;
    for (int g = 0; nc && g < ng; g++)
        if (gc[g] < 0 || gc[g] >= nc || gc[g] != floorf(gc[g]))
            return -1;  /* golden classes are label indices */
    const char *labels = (const char *)buf + labels_off;
    for (int c = 0; c < nc; c++) {
        const char *l = labels + c * PKG_LABEL;
        size_t n = strnlen(l, PKG_LABEL);
        if (n == 0 || n == PKG_LABEL)
            return -1;  /* empty or not terminated */
        for (size_t i = 0; i < n; i++)
            if (!isalnum((unsigned char)l[i]) && !strchr("._-", l[i]))
                return -1;  /* labels end up in JSON and HTML */
    }

    out->n_features = nf;
    out->n_golden = ng;
    out->n_classes = nc;
    out->threshold = threshold;
    out->mean = f;
    out->std = f + nf;
    out->golden_x = f + 2 * nf;
    out->golden_score = f + 2 * nf + (size_t)ng * nf;
    out->golden_class = nc ? gc : NULL;
    out->labels = labels;
    out->model = buf + model_off;
    out->model_len = model_len;
    out->classifier = nc ? buf + clf_off : NULL;
    out->classifier_len = nc ? clf_len : 0;
    return 0;
}

void package_normalize(const package_t *p, const float *raw, float *out)
{
    for (int i = 0; i < p->n_features; i++)
        out[i] = (raw[i] - p->mean[i]) / p->std[i];
}

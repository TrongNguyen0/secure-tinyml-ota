// Host test of the device's inference path with the SAME TensorFlow Lite Micro sources the firmware uses
// (managed_components/espressif__esp-tflite-micro, reference kernels instead of ESP-NN):
//   raw samples -> vibe_features.c -> package normalisation -> infer.cc -> score,
// compared with the scores ml/train.py computed for the same windows, plus the golden self-test and what it
// catches when a correctly signed model is broken.
//   ./test_infer <fixtures dir>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

extern "C" {
#include "package.h"
#include "vibe_features.h"
}
#include "infer.h"

static int failures, checks;
#define CHECK(cond, ...)                                  \
    do {                                                  \
        checks++;                                         \
        if (!(cond)) {                                    \
            failures++;                                   \
            printf("  FAIL %s:%d: ", __FILE__, __LINE__); \
            printf(__VA_ARGS__);                          \
            printf("\n");                                 \
        }                                                 \
    } while (0)

static std::vector<uint8_t> slurp(const char *dir, const char *name)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) {
        printf("missing fixture %s (train a model, then tests/fixtures/make_fixtures.py)\n", path);
        exit(2);
    }
    std::vector<uint8_t> buf;
    uint8_t chunk[4096];
    size_t n;
    while ((n = fread(chunk, 1, sizeof chunk, f)) > 0)
        buf.insert(buf.end(), chunk, chunk + n);
    fclose(f);
    return buf;
}

// package_parse needs 4-byte alignment and the model 16-byte alignment: copy into an aligned buffer.
struct Aligned {
    uint8_t *p;
    size_t n;
    explicit Aligned(const std::vector<uint8_t> &v) : p((uint8_t *)aligned_alloc(16, (v.size() + 15) & ~15ul)), n(v.size())
    {
        memcpy(p, v.data(), n);
    }
    ~Aligned() { free(p); }
};

int main(int argc, char **argv)
{
    const char *dir = argc > 1 ? argv[1] : "tests/fixtures/out";
    Aligned buf(slurp(dir, "model.pkg"));
    package_t pkg;
    CHECK(package_parse(buf.p, buf.n, &pkg) == 0, "model.pkg parses");
    CHECK(pkg.n_features == FEAT_COUNT, "feature count");

    // 1. Golden self-test passes with the tolerance releases use.
    float worst;
    CHECK(infer_selftest(&pkg, 0.02f, &worst) == 0, "self-test of a good model (worst err %.5f)", worst);
    printf("golden self-test: %d vectors, worst relative error %.2e, arena %zu bytes, model %u bytes\n",
           pkg.n_golden, worst, infer_arena_used(), pkg.model_len);

    // 2. Full pipeline on raw samples: C features + TFLM == Python features + TFLite, window by window.
    std::vector<uint8_t> raw_b = slurp(dir, "raw.bin"), exp_b = slurp(dir, "scores.bin");
    const int16_t *raw = (const int16_t *)raw_b.data();
    const float *expect = (const float *)exp_b.data();
    size_t n = raw_b.size() / 6, windows = exp_b.size() / 4, w = 0;
    static float win[FEAT_AXES][FEAT_N], feat[FEAT_COUNT], x[FEAT_COUNT];
    float max_err = 0;
    int flagged = 0;
    features_init();
    for (size_t start = 0; start + FEAT_N <= n; start += FEAT_HOP, w++) {
        for (int i = 0; i < FEAT_N; i++)
            for (int a = 0; a < FEAT_AXES; a++)
                win[a][i] = (float)raw[(start + i) * 3 + a] * 0.0039f;
        features_compute(win, feat);
        package_normalize(&pkg, feat, x);
        float s;
        CHECK(infer_score(x, &s) == 0, "inference window %zu", w);
        float err = fabsf(s - expect[w]) / fmaxf(fabsf(expect[w]), 1.0f);
        max_err = fmaxf(max_err, err);
        CHECK(err <= 0.02f, "window %zu: device score %.5f vs Python %.5f", w, s, expect[w]);
        flagged += s > pkg.threshold;
    }
    CHECK(w == windows, "%zu windows vs %zu scores", w, windows);
    printf("pipeline: %zu windows, device scores match Python (worst %.2e), %d over threshold %.3f\n", w, max_err,
           flagged, pkg.threshold);

    // 3. A model that is correctly signed but broken must fail the self-test, never crash.
    int caught = 0, tried = 0;
    for (uint32_t off = 64; off < pkg.model_len; off += pkg.model_len / 40) {
        Aligned bad(slurp(dir, "model.pkg"));
        package_t bp;
        package_parse(bad.p, bad.n, &bp);
        ((uint8_t *)bp.model)[off] ^= 0x5A;
        float e;
        caught += infer_selftest(&bp, 0.02f, &e) != 0;
        infer_unload();  // before `bad` is freed: the interpreter references it
        tried++;
    }
    printf("corrupted models: %d of %d byte flips caught by verifier or self-test (others hit unused bytes)\n",
           caught, tried);
    CHECK(caught > 0, "corruption must be detectable");

    {  // wrong golden expectations (e.g. package built from another model) -> rejected
        Aligned bad(slurp(dir, "model.pkg"));
        package_t bp;
        package_parse(bad.p, bad.n, &bp);
        float *g = (float *)bp.golden_score;
        for (int i = 0; i < bp.n_golden; i++)
            g[i] *= 1.5f;
        CHECK(infer_selftest(&bp, 0.02f, &worst) != 0, "mismatched golden scores rejected (err %.3f)", worst);
        infer_unload();
    }
    {  // model built for a different feature count -> refused at load
        CHECK(infer_load(pkg.model, pkg.model_len, FEAT_COUNT - 1) != 0, "feature-count mismatch refused");
        std::vector<uint8_t> junk(256, 0xAB);
        CHECK(infer_load(junk.data(), junk.size(), FEAT_COUNT) != 0, "garbage refused by the flatbuffer verifier");
    }
    printf("%d checks, %d failures\n", checks, failures);
    return failures != 0;
}

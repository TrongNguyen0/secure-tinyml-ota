// Host test of the device's inference path with the SAME TensorFlow Lite Micro sources the firmware uses
// (managed_components/espressif__esp-tflite-micro, reference kernels instead of ESP-NN):
//   raw samples -> vibe_features.c -> package normalisation -> infer.cc (autoencoder + fault classifier),
// compared window by window with what ml/train.py computes, plus the golden self-test and what it catches when a
// correctly signed model is broken.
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

static const char *dir;

static std::vector<uint8_t> slurp(const char *name)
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

// package_parse needs 4-byte alignment and the models 16-byte alignment: copy into an aligned buffer.
struct Aligned {
    uint8_t *p;
    size_t n;
    explicit Aligned(const std::vector<uint8_t> &v)
        : p((uint8_t *)aligned_alloc(16, (v.size() + 15) & ~15ul)), n(v.size())
    {
        memcpy(p, v.data(), n);
    }
    ~Aligned() { free(p); }
};

int main(int argc, char **argv)
{
    dir = argc > 1 ? argv[1] : "tests/fixtures/out";
    Aligned buf(slurp("model.pkg"));
    package_t pkg;
    CHECK(package_parse(buf.p, buf.n, &pkg) == 0, "model.pkg parses");
    CHECK(pkg.n_features == FEAT_COUNT && pkg.n_classes >= 2, "features and classifier present");

    float worst;
    CHECK(infer_selftest(&pkg, 0.02f, &worst) == 0, "self-test of a good package (worst err %.5f)", worst);
    printf("golden self-test: %d vectors, worst score error %.2e, classes reproduced; arenas %zu + %zu bytes; "
           "models %u + %u bytes\n",
           pkg.n_golden, worst, infer_arena_used(INFER_AE), infer_arena_used(INFER_CLF), pkg.model_len,
           pkg.classifier_len);

    // Full pipeline on raw samples, window by window.
    std::vector<uint8_t> raw_b = slurp("raw.bin"), exp_b = slurp("scores.bin"), cls_b = slurp("classes.bin");
    const int16_t *raw = (const int16_t *)raw_b.data();
    const float *expect = (const float *)exp_b.data();
    const int32_t *expect_cls = (const int32_t *)cls_b.data();
    size_t n = raw_b.size() / 6, windows = exp_b.size() / 4, w = 0;
    static float win[FEAT_AXES][FEAT_N], feat[FEAT_COUNT], x[FEAT_COUNT];
    float max_err = 0;
    int flagged = 0, cls_match = 0;
    features_init();
    for (size_t start = 0; start + FEAT_N <= n; start += FEAT_HOP, w++) {
        for (int i = 0; i < FEAT_N; i++)
            for (int a = 0; a < FEAT_AXES; a++)
                win[a][i] = (float)raw[(start + i) * 3 + a] * 0.0039f;
        features_compute(win, feat);
        package_normalize(&pkg, feat, x);
        float s, prob;
        int cls;
        CHECK(infer_score(x, &s) == 0 && infer_classify(x, &cls, &prob) == 0, "inference window %zu", w);
        float err = fabsf(s - expect[w]) / fmaxf(fabsf(expect[w]), 1.0f);
        max_err = fmaxf(max_err, err);
        CHECK(err <= 0.02f, "window %zu: device score %.5f vs Python %.5f", w, s, expect[w]);
        cls_match += cls == expect_cls[w];
        flagged += s > pkg.threshold;
    }
    CHECK(w == windows, "%zu windows vs %zu scores", w, windows);
    CHECK(cls_match == (int)w, "classifier agrees with Python on %d/%zu windows", cls_match, w);
    printf("pipeline: %zu windows, scores match Python (worst %.2e), classes match %d/%zu, %d over threshold\n", w,
           max_err, cls_match, w, flagged);

    // A model that is correctly signed but broken must fail the self-test, never crash.
    int caught = 0, tried = 0;
    for (uint32_t off = 64; off < pkg.model_len; off += pkg.model_len / 40, tried++) {
        Aligned bad(slurp("model.pkg"));
        package_t bp;
        package_parse(bad.p, bad.n, &bp);
        ((uint8_t *)bp.model)[off] ^= 0x5A;
        caught += infer_selftest(&bp, 0.02f, &worst) != 0;
        infer_unload(INFER_AE);  // before `bad` is freed: the interpreter references it
        infer_unload(INFER_CLF);
    }
    printf("corrupted autoencoders: %d of %d byte flips caught (others hit unused bytes)\n", caught, tried);
    CHECK(caught > 0, "autoencoder corruption detectable");
    {  // golden classes that do not match the classifier (package assembled from mismatched parts)
        Aligned bad(slurp("model.pkg"));
        package_t bp;
        package_parse(bad.p, bad.n, &bp);
        float *gc = (float *)bp.golden_class;
        for (int i = 0; i < bp.n_golden; i++)
            gc[i] = (float)(((int)gc[i] + 1) % bp.n_classes);
        CHECK(infer_selftest(&bp, 0.02f, &worst) == -4, "classifier disagreement rejected");
        infer_unload(INFER_AE);
        infer_unload(INFER_CLF);
    }
    {  // shape mismatches and garbage are refused at load
        CHECK(infer_load(INFER_AE, pkg.model, pkg.model_len, FEAT_COUNT - 1, FEAT_COUNT) != 0, "wrong input size");
        CHECK(infer_load(INFER_CLF, pkg.classifier, pkg.classifier_len, FEAT_COUNT, pkg.n_classes + 1) != 0,
              "wrong class count");
        std::vector<uint8_t> junk(256, 0xAB);
        CHECK(infer_load(INFER_AE, junk.data(), junk.size(), FEAT_COUNT, FEAT_COUNT) != 0, "garbage refused");
        CHECK(infer_load(7, pkg.model, pkg.model_len, FEAT_COUNT, FEAT_COUNT) != 0, "bad slot refused");
    }
    printf("%d checks, %d failures\n", checks, failures);
    return failures != 0;
}

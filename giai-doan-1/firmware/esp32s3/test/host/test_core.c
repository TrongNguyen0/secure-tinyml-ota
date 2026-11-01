/* Host tests for components/core, against fixtures produced by the real Python tools (tests/fixtures).
 *   ./test_core <fixtures dir> */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vibe_features.h"
#include "manifest.h"
#include "mbedtls/sha256.h"
#include "package.h"
#include "store.h"

static int failures, checks;
static const char *dir;

#define CHECK(cond, ...)                                                   \
    do {                                                                   \
        checks++;                                                          \
        if (!(cond)) {                                                     \
            failures++;                                                    \
            printf("  FAIL %s:%d: ", __FILE__, __LINE__);                  \
            printf(__VA_ARGS__);                                           \
            printf("\n");                                                  \
        }                                                                  \
    } while (0)

static uint8_t *slurp(const char *name, size_t *len)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) {
        printf("missing fixture %s (run tests/fixtures/make_fixtures.py)\n", path);
        exit(2);
    }
    fseek(f, 0, SEEK_END);
    *len = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc(*len + 1);
    if (fread(buf, 1, *len, f) != *len)
        exit(2);
    buf[*len] = 0;
    fclose(f);
    return buf;
}

/* ---------------------------------------------------------------- features: C == ml/features.py */

static void test_features(void)
{
    size_t rl, fl;
    int16_t *raw = (int16_t *)slurp("raw.bin", &rl);
    float *expect = (float *)slurp("features.bin", &fl);
    size_t n = rl / 6, expected_windows = fl / (4 * FEAT_COUNT), w = 0;
    static float win[FEAT_AXES][FEAT_N], out[FEAT_COUNT];
    double worst = 0;
    features_init();
    for (size_t start = 0; start + FEAT_N <= n; start += FEAT_HOP, w++) {
        for (int i = 0; i < FEAT_N; i++)
            for (int a = 0; a < FEAT_AXES; a++)
                win[a][i] = (float)raw[(start + i) * 3 + a] * 0.0039f;
        features_compute(win, out);
        for (int k = 0; k < FEAT_COUNT; k++) {
            double e = expect[w * FEAT_COUNT + k];
            double err = fabs(out[k] - e) / (1e-3 + fabs(e));
            if (err > worst)
                worst = err;
            CHECK(fabs(out[k] - e) <= 1e-4 + 1e-3 * fabs(e), "window %zu feature %d: C %.6f vs Python %.6f", w, k,
                  out[k], e);
        }
    }
    CHECK(w == expected_windows, "%zu windows vs %zu", w, expected_windows);
    printf("features: %zu windows x %d features match Python (worst relative error %.2e)\n", w, FEAT_COUNT, worst);
    free(raw);
    free(expect);
}

/* ---------------------------------------------------------------- manifests: signature + parser */

static void test_manifests(void)
{
    size_t len, cases_len;
    char *pub = (char *)slurp("test_pub.pem", &len);
    char *cases = (char *)slurp("manifest_cases.txt", &cases_len);
    int n = 0;
    char *save;
    for (char *line = strtok_r(cases, "\n", &save); line; line = strtok_r(NULL, "\n", &save), n++) {
        char name[64], file[80];
        int expect;
        if (sscanf(line, "%63s %d", name, &expect) != 2)
            continue;
        size_t tl, sl;
        snprintf(file, sizeof file, "%s.txt", name);
        uint8_t *text = slurp(file, &tl);
        snprintf(file, sizeof file, "%s.sig", name);
        uint8_t *sig = slurp(file, &sl);
        manifest_t m;
        int rc = manifest_verify_parse(pub, text, tl, sig, sl, &m);
        CHECK(rc == expect, "%s: got %s, expected %s", name, manifest_err(rc), manifest_err(expect));
        if (!strcmp(name, "mf_model_ok") && rc == MF_OK) {
            CHECK(m.type == MF_MODEL && m.seq == 5 && m.size == 110 && m.min_fw_seq == 2 && m.feature_ver == 1,
                  "model fields");
            CHECK(!strcmp(m.dev_class, "vibe-s3") && !strcmp(m.version, "ae-v5"), "model names");
            CHECK(fabsf(m.max_err - 0.02f) < 1e-6f && m.sha256[0] != 0, "max_err/sha");
        }
        if (!strcmp(name, "mf_fw_ok") && rc == MF_OK)
            CHECK(m.type == MF_FIRMWARE && m.seq == 7, "firmware fields");
        free(text);
        free(sig);
    }
    printf("manifests: %d signed/tampered/malformed cases\n", n);
    free(pub);
    free(cases);
}

static void test_policy(void)
{
    manifest_t m = {.type = MF_MODEL, .seq = 5, .size = 1000, .min_fw_seq = 2, .feature_ver = 1, .max_err = 0.02f};
    strcpy(m.dev_class, "vibe-s3");
    CHECK(manifest_check(&m, MF_MODEL, "vibe-s3", 4, 2, 1, 4096) == MF_OK, "newer model accepted");
    CHECK(manifest_check(&m, MF_MODEL, "vibe-s3", 5, 2, 1, 4096) == MF_E_OLD, "same seq is not newer");
    CHECK(manifest_check(&m, MF_MODEL, "vibe-s3", 9, 2, 1, 4096) == MF_E_OLD, "downgrade refused");
    CHECK(manifest_check(&m, MF_FIRMWARE, "vibe-s3", 4, 2, 1, 4096) == MF_E_TYPE, "type");
    CHECK(manifest_check(&m, MF_MODEL, "other", 4, 2, 1, 4096) == MF_E_CLASS, "class");
    CHECK(manifest_check(&m, MF_MODEL, "vibe-s3", 4, 1, 1, 4096) == MF_E_FW, "needs newer firmware");
    CHECK(manifest_check(&m, MF_MODEL, "vibe-s3", 4, 2, 2, 4096) == MF_E_FEAT, "feature version");
    CHECK(manifest_check(&m, MF_MODEL, "vibe-s3", 4, 2, 1, 999) == MF_E_SIZE, "too large for the slot");
    m.type = MF_FIRMWARE;
    CHECK(manifest_check(&m, MF_FIRMWARE, "vibe-s3", 4, 4, 0, 4096) == MF_OK, "firmware ignores model fields");
    printf("policy: ok\n");
}

/* ---------------------------------------------------------------- packages */

static void test_packages(void)
{
    size_t cases_len;
    char *cases = (char *)slurp("package_cases.txt", &cases_len);
    char *save;
    int n = 0;
    for (char *line = strtok_r(cases, "\n", &save); line; line = strtok_r(NULL, "\n", &save), n++) {
        char name[64], file[80];
        int expect;
        if (sscanf(line, "%63s %d", name, &expect) != 2)
            continue;
        size_t len;
        snprintf(file, sizeof file, "%s.bin", name);
        uint8_t *buf = slurp(file, &len);
        package_t p;
        int rc = package_parse(buf, len, &p);
        CHECK(rc == expect, "%s: got %d, expected %d", name, rc, expect);
        if (!strcmp(name, "pkg_ok") && rc == 0) {
            CHECK(p.n_features == FEAT_COUNT && p.n_golden == 4 && fabsf(p.threshold - 1.25f) < 1e-6f,
                  "header fields");
            CHECK(p.model_len == 208 && !memcmp(p.model + 4, "TFL3", 4) && ((uintptr_t)p.model & 15) == 0,
                  "model located and 16-byte aligned");
            uint8_t *shifted = malloc(len + 1);
            memcpy(shifted + 1, buf, len);
            CHECK(package_parse(shifted + 1, len, &p) == -1, "unaligned buffer refused");
            free(shifted);
        }
        free(buf);
    }
    printf("packages: %d cases\n", n);
    free(cases);
}

/* ---------------------------------------------------------------- A/B store under power loss */

#define SLOT_SIZE 65536

typedef struct {
    uint8_t flash[2][SLOT_SIZE];
    store_state_t state;
    int has_state;
    int ops, crash_at, crashed, crash_after_save;
    int forbidden_slot, forbidden_hits;
} fake_t;

/* 0 = run, 1 = already dead, 2 = power dies during this operation */
static int tick(fake_t *f)
{
    if (f->crashed)
        return 1;
    if (f->ops++ == f->crash_at) {
        f->crashed = 1;
        return 2;
    }
    return 0;
}

static int f_erase(void *ctx, int slot, uint32_t len)
{
    fake_t *f = ctx;
    int t = tick(f);
    if (t == 1)
        return -1;
    if (slot == f->forbidden_slot)
        f->forbidden_hits++;
    memset(f->flash[slot], 0xFF, t == 2 ? len / 2 : len);
    return t ? -1 : 0;
}

static int f_write(void *ctx, int slot, uint32_t off, const void *buf, size_t len)
{
    fake_t *f = ctx;
    int t = tick(f);
    if (t == 1)
        return -1;
    if (slot == f->forbidden_slot)
        f->forbidden_hits++;
    if (off + len > SLOT_SIZE)
        return -1;
    memcpy(f->flash[slot] + off, buf, t == 2 ? len / 2 : len);  /* torn write */
    return t ? -1 : 0;
}

static int f_read(void *ctx, int slot, uint32_t off, void *buf, size_t len)
{
    fake_t *f = ctx;
    if (off + len > SLOT_SIZE)
        return -1;
    memcpy(buf, f->flash[slot] + off, len);
    return 0;
}

static int f_load(void *ctx, store_state_t *st)
{
    fake_t *f = ctx;
    if (!f->has_state)
        return -1;
    *st = f->state;
    return 0;
}

static int f_save(void *ctx, const store_state_t *st)
{
    fake_t *f = ctx;
    int t = tick(f);
    if (t == 1)
        return -1;
    if (t == 0 || f->crash_after_save) {  /* NVS: the entry is either fully written or not at all */
        f->state = *st;
        f->has_state = 1;
    }
    return t ? -1 : 0;
}

static store_hal_t hal_for(fake_t *f)
{
    return (store_hal_t){f_erase, f_write, f_read, f_load, f_save, f, SLOT_SIZE};
}

/* The device's sequence: find what runs, write the other slot in chunks, verify, commit. */
static int install(fake_t *f, const uint8_t *payload, uint32_t len, uint32_t seq, const char *version)
{
    store_hal_t h = hal_for(f);
    store_slot_t running;
    store_active(&h, &running);
    uint8_t sha[32];
    mbedtls_sha256(payload, len, sha, 0);
    f->forbidden_slot = running.valid ? running.slot : -1;
    store_writer_t w;
    if (store_begin(&h, &w, &running, len, sha))
        return -1;
    for (uint32_t off = 0; off < len; off += 4096) {
        uint32_t n = len - off < 4096 ? len - off : 4096;
        if (store_write(&w, payload + off, n)) {
            store_abort(&w);
            return -1;
        }
    }
    if (store_finish(&w))
        return -1;
    int rc = store_commit(&h, &w, &running, seq, version);
    f->forbidden_slot = -1;
    return rc;
}

static void fill(uint8_t *buf, uint32_t len, uint32_t seed)
{
    for (uint32_t i = 0; i < len; i++) {
        seed = seed * 1103515245u + 12345u;
        buf[i] = (uint8_t)(seed >> 16);
    }
}

static void test_store(void)
{
    static fake_t base, f;
    static uint8_t v1[40000], v2[50000], v3[30000];
    fill(v1, sizeof v1, 1);
    fill(v2, sizeof v2, 2);
    fill(v3, sizeof v3, 3);
    store_hal_t h;
    store_slot_t s;

    memset(&base, 0xFF, sizeof base.flash);
    base.has_state = 0;
    base.crash_at = -1;
    base.forbidden_slot = -1;
    h = hal_for(&base);
    CHECK(store_active(&h, &s) == -1 && !s.valid, "fresh device has no model");
    CHECK(install(&base, v1, sizeof v1, 1, "v1") == 0, "first install");
    CHECK(store_active(&h, &s) >= 0 && s.seq == 1, "v1 active");

    /* Kill the power at every single flash/state operation of the v2 update, in both NVS outcomes. */
    int points = 0, became_v2 = 0;
    for (int k = 0;; k++) {
        int completed = 0;
        for (int after_save = 0; after_save < 2; after_save++) {
            f = base;
            f.ops = 0;
            f.crash_at = k;
            f.crash_after_save = after_save;
            int rc = install(&f, v2, sizeof v2, 2, "v2");
            completed |= !f.crashed;
            f.crashed = 0;  /* reboot */
            f.crash_at = -1;
            h = hal_for(&f);
            int slot = store_active(&h, &s);
            CHECK(slot >= 0, "power cut at op %d (after_save=%d) left no valid model", k, after_save);
            if (slot < 0)
                continue;
            CHECK(f.forbidden_hits == 0, "op %d: the running slot was written", k);
            if (s.seq == 2) {
                became_v2++;
                CHECK(!memcmp(f.flash[slot], v2, sizeof v2), "op %d: v2 active but content differs", k);
            } else {
                CHECK(s.seq == 1 && !memcmp(f.flash[slot], v1, sizeof v1), "op %d: neither v1 nor v2", k);
                CHECK(rc != 0, "op %d: install reported success but v1 is active", k);
            }
            points++;
        }
        if (completed)
            break;  /* k is past the last operation: nothing left to interrupt */
    }
    printf("store: power cut at %d points of an update: always exactly v1 or v2 (v2 in %d cases)\n", points,
           became_v2);

    /* Corrupt active slot -> previous one runs; the next update must not overwrite what runs. */
    f = base;
    h = hal_for(&f);
    CHECK(install(&f, v2, sizeof v2, 2, "v2") == 0, "v2 install");
    int active = store_active(&h, &s);
    f.flash[active][100] ^= 0x01;  /* bit flip */
    CHECK(store_active(&h, &s) >= 0 && s.seq == 1, "falls back to v1 when v2 is corrupt");
    CHECK(store_installed_seq(&h) == 2, "anti-rollback still remembers seq 2");
    CHECK(install(&f, v3, sizeof v3, 3, "v3") == 0 && f.forbidden_hits == 0, "v3 written beside running v1");
    CHECK(store_active(&h, &s) >= 0 && s.seq == 3 && !strcmp(s.version, "v3"), "v3 active");
    CHECK(f.state.prev.valid && f.state.prev.seq == 1, "v1 kept as fallback");

    /* A payload that does not match the signed hash never becomes active. */
    uint8_t wrong[32] = {0};
    store_writer_t w;
    store_slot_t running;
    store_active(&h, &running);
    CHECK(store_begin(&h, &w, &running, sizeof v1, wrong) == 0, "begin");
    CHECK(store_write(&w, v1, sizeof v1) == 0, "write");
    CHECK(store_finish(&w) != 0, "hash mismatch detected");
    CHECK(store_active(&h, &s) >= 0 && s.seq == 3, "state untouched");
    CHECK(store_begin(&h, &w, &running, 10, wrong) == 0, "begin");
    CHECK(store_write(&w, v1, 11) != 0, "more bytes than announced refused");
    store_abort(&w);
    CHECK(store_begin(&h, &w, &running, SLOT_SIZE + 1, wrong) != 0, "larger than a slot refused");
}

int main(int argc, char **argv)
{
    dir = argc > 1 ? argv[1] : "tests/fixtures/out";
    test_features();
    test_manifests();
    test_policy();
    test_packages();
    test_store();
    printf("%d checks, %d failures\n", checks, failures);
    return failures != 0;
}

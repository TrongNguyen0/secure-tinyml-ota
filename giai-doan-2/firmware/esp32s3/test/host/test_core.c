/* Host tests for components/core (phase 2), against fixtures produced by the real Python tools
 * (tests/fixtures/make_fixtures.py). Run under AddressSanitizer + UBSan by run.sh.
 *   ./test_core <fixtures dir> */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "adapt.h"
#include "blexfer.h"
#include "cbor.h"
#include "delta.h"
#include "manifest.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"
#include "package.h"
#include "reqsig.h"
#include "smp.h"
#include "store.h"
#include "vibe_features.h"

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

static void spit(const char *name, const void *data, size_t len)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    fwrite(data, 1, len, f);
    fclose(f);
}

static uint32_t rnd_state = 12345;
static uint32_t rnd(void) { return rnd_state = rnd_state * 1103515245u + 12345u, rnd_state >> 8; }

/* ---------------------------------------------------------------- features: C == ml/features.py */

static void test_features(void)
{
    size_t rl, fl;
    int16_t *raw = (int16_t *)slurp("raw.bin", &rl);
    float *expect = (float *)slurp("features.bin", &fl);
    size_t n = rl / 6, w = 0;
    static float win[FEAT_AXES][FEAT_N], out[FEAT_COUNT];
    double worst = 0;
    features_init();
    for (size_t start = 0; start + FEAT_N <= n; start += FEAT_HOP, w++) {
        for (int i = 0; i < FEAT_N; i++)
            for (int a = 0; a < FEAT_AXES; a++)
                win[a][i] = (float)raw[(start + i) * 3 + a] * 0.0039f;
        features_compute(win, out);
        for (int k = 0; k < FEAT_COUNT; k++) {
            double e = expect[w * FEAT_COUNT + k], err = fabs(out[k] - e) / (1e-3 + fabs(e));
            worst = err > worst ? err : worst;
            CHECK(fabs(out[k] - e) <= 1e-4 + 1e-3 * fabs(e), "window %zu feature %d: %.6f vs %.6f", w, k, out[k], e);
        }
    }
    CHECK(w == fl / (4 * FEAT_COUNT), "window count");
    printf("features: %zu windows x %d match Python (worst relative error %.2e)\n", w, FEAT_COUNT, worst);
    free(raw);
    free(expect);
}

/* ---------------------------------------------------------------- CBOR */

static void test_cbor(void)
{
    uint8_t buf[64];
    cbor_w_t w;
    cbor_writer(&w, buf, sizeof buf);
    cbor_put_head(&w, CBOR_MAP, 3);
    cbor_put_int(&w, -7);
    cbor_put_uint(&w, 1000000);
    cbor_put_tstr(&w, "k");
    cbor_put_bstr(&w, "\x01\x02", 2);
    cbor_put_uint(&w, 23);
    cbor_put_bool(&w, true);
    CHECK(!w.err && cbor_len(&w) == 14, "writer length %zu", cbor_len(&w));  /* 1000000 takes 5 bytes */
    cbor_r_t r;
    size_t n, len;
    int64_t i;
    uint64_t u;
    const char *s;
    const uint8_t *b;
    bool t;
    cbor_reader(&r, buf, cbor_len(&w));
    CHECK(cbor_map(&r, &n) && n == 3 && cbor_int(&r, &i) && i == -7 && cbor_uint(&r, &u) && u == 1000000 &&
              cbor_tstr(&r, &s, &len) && len == 1 && *s == 'k' && cbor_bstr(&r, &b, &len) && len == 2 &&
              cbor_uint(&r, &u) && u == 23 && cbor_bool(&r, &t) && t && cbor_done(&r),
          "round trip");
    cbor_writer(&w, buf, 4);
    cbor_put_bstr(&w, "12345", 5);
    CHECK(w.err, "writer overflow detected");
    const uint8_t huge_str[] = {0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00};
    cbor_reader(&r, huge_str, sizeof huge_str);
    CHECK(!cbor_bstr(&r, &b, &len) && r.err, "string longer than input refused");
    const uint8_t indefinite[] = {0x5f, 0x41, 0x00, 0xff};
    cbor_reader(&r, indefinite, sizeof indefinite);
    CHECK(!cbor_skip(&r), "indefinite length refused");
    uint8_t deep[40];
    memset(deep, 0x81, sizeof deep);
    deep[39] = 0x00;
    cbor_reader(&r, deep, sizeof deep);
    CHECK(!cbor_skip(&r), "nesting depth limited");
    const uint8_t sticky[] = {0x18};
    cbor_reader(&r, sticky, 1);
    CHECK(!cbor_uint(&r, &u) && !cbor_uint(&r, &u) && r.err, "errors are sticky");
    printf("cbor: ok\n");
}

/* ---------------------------------------------------------------- manifests: COSE + parser */

static char *pub;

static void test_manifests(void)
{
    size_t len, cases_len;
    pub = (char *)slurp("test_pub.pem", &len);
    char *cases = (char *)slurp("manifest_cases.txt", &cases_len), *save;
    int n = 0;
    for (char *line = strtok_r(cases, "\n", &save); line; line = strtok_r(NULL, "\n", &save), n++) {
        char name[64], file[80];
        int expect;
        if (sscanf(line, "%63s %d", name, &expect) != 2)
            continue;
        snprintf(file, sizeof file, "%s.cose", name);
        uint8_t *cose = slurp(file, &len);
        manifest_t m;
        int rc = manifest_verify_parse(pub, cose, len, &m);
        CHECK(rc == expect, "%s: got %s, expected %s", name, manifest_err(rc), manifest_err(expect));
        if (!strcmp(name, "mf_model_ok") && rc == MF_OK) {
            CHECK(m.type == MF_MODEL && m.seq == 5 && m.size == 110 && m.min_fw_seq == 2 && m.feature_ver == 1,
                  "model fields");
            CHECK(!strcmp(m.dev_class, "vibe-s3") && !strcmp(m.version, "ae-v5"), "model names");
            CHECK(fabsf(m.max_err - 0.02f) < 1e-6f, "max_err from ppm");
            CHECK(m.delta.present && m.delta.from_size == 1000 && m.delta.patch_size == 50 &&
                      m.delta.from_sha256[1] == 1 && m.delta.patch_sha256[0] == 32,
                  "delta fields");
        }
        if (!strcmp(name, "mf_fw_ok") && rc == MF_OK)
            CHECK(m.type == MF_FIRMWARE && m.seq == 7 && m.secure_version == 3 && !m.delta.present, "fw fields");
        if (!strcmp(name, "mf_node_ok") && rc == MF_OK)
            CHECK(m.type == MF_NODE && !strcmp(m.dev_class, "stm32-l476"), "node fields");
        free(cose);
    }
    printf("manifests: %d COSE cases (valid, tampered, foreign key, malformed envelope or content)\n", n);
    free(cases);
}

static void test_policy(void)
{
    manifest_t m = {.type = MF_MODEL, .seq = 5, .size = 1000, .min_fw_seq = 2, .feature_ver = 1, .max_err = 0.02f};
    strcpy(m.dev_class, "vibe-s3");
    CHECK(manifest_check(&m, MF_MODEL, "vibe-s3", 4, 2, 1, 4096, 0) == MF_OK, "newer model accepted");
    CHECK(manifest_check(&m, MF_MODEL, "vibe-s3", 5, 2, 1, 4096, 0) == MF_E_OLD, "same seq is not newer");
    CHECK(manifest_check(&m, MF_MODEL, "vibe-s3", 9, 2, 1, 4096, 0) == MF_E_OLD, "downgrade refused");
    CHECK(manifest_check(&m, MF_FIRMWARE, "vibe-s3", 4, 2, 1, 4096, 0) == MF_E_TYPE, "type");
    CHECK(manifest_check(&m, MF_MODEL, "other", 4, 2, 1, 4096, 0) == MF_E_CLASS, "class");
    CHECK(manifest_check(&m, MF_MODEL, "vibe-s3", 4, 1, 1, 4096, 0) == MF_E_FW, "needs newer firmware");
    CHECK(manifest_check(&m, MF_MODEL, "vibe-s3", 4, 2, 2, 4096, 0) == MF_E_FEAT, "feature version");
    CHECK(manifest_check(&m, MF_MODEL, "vibe-s3", 4, 2, 1, 999, 0) == MF_E_SIZE, "too large");
    m.type = MF_FIRMWARE;
    m.secure_version = 2;
    CHECK(manifest_check(&m, MF_FIRMWARE, "vibe-s3", 4, 4, 0, 4096, 2) == MF_OK, "secure_version equal ok");
    CHECK(manifest_check(&m, MF_FIRMWARE, "vibe-s3", 4, 4, 0, 4096, 3) == MF_E_SECVER, "below eFuse counter");
    printf("policy: ok\n");
}

/* ---------------------------------------------------------------- packages v2 */

static void test_packages(void)
{
    size_t cases_len;
    char *cases = (char *)slurp("package_cases.txt", &cases_len), *save;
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
            CHECK(p.n_features == FEAT_COUNT && p.n_golden == 4 && p.n_classes == 2 &&
                      fabsf(p.threshold - 1.25f) < 1e-6f,
                  "header");
            CHECK(!strcmp(package_label(&p, 0), "imbalance") && !strcmp(package_label(&p, 1), "loose"), "labels");
            CHECK(p.golden_class[1] == 1.0f && p.classifier_len == 108 && !memcmp(p.classifier + 4, "TFL3", 4) &&
                      ((uintptr_t)p.classifier & 15) == 0 && ((uintptr_t)p.model & 15) == 0,
                  "classifier located and aligned");
        }
        if (!strcmp(name, "pkg_ok_no_classifier") && rc == 0)
            CHECK(p.n_classes == 0 && !p.classifier && !p.golden_class, "no classifier");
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
    int has_state, ops, crash_at, crashed, crash_after_save, forbidden_slot, forbidden_hits;
} fake_t;

static int tick(fake_t *f)
{
    if (f->crashed)
        return 1;
    if (f->ops++ == f->crash_at)
        return f->crashed = 1, 2;
    return 0;
}

static int f_erase(void *ctx, int slot, uint32_t len)
{
    fake_t *f = ctx;
    int t = tick(f);
    if (t == 1)
        return -1;
    f->forbidden_hits += slot == f->forbidden_slot;
    memset(f->flash[slot], 0xFF, t == 2 ? len / 2 : len);
    return t ? -1 : 0;
}

static int f_write(void *ctx, int slot, uint32_t off, const void *buf, size_t len)
{
    fake_t *f = ctx;
    int t = tick(f);
    if (t == 1 || off + len > SLOT_SIZE)
        return -1;
    f->forbidden_hits += slot == f->forbidden_slot;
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
    if (t == 0 || f->crash_after_save) {  /* NVS: the entry is written completely or not at all */
        f->state = *st;
        f->has_state = 1;
    }
    return t ? -1 : 0;
}

static int f_flush(void *ctx, int slot)
{
    fake_t *f = ctx;
    f->forbidden_hits += slot == f->forbidden_slot;
    return tick(f) ? -1 : 0;  /* power can also die while the buffered tail is written */
}

static store_hal_t hal_for(fake_t *f)
{
    return (store_hal_t){f_erase, f_write, f_read, f_load, f_save, f, SLOT_SIZE, f_flush};
}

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
    for (uint32_t i = 0; i < len; i++)
        buf[i] = (uint8_t)((seed = seed * 1103515245u + 12345u) >> 16);
}

static void test_store(void)
{
    static fake_t base, f;
    static uint8_t v1[40000], v2[50000];
    fill(v1, sizeof v1, 1);
    fill(v2, sizeof v2, 2);
    store_slot_t s;
    memset(&base, 0xFF, sizeof base.flash);
    base.crash_at = base.forbidden_slot = -1;
    store_hal_t h = hal_for(&base);
    CHECK(store_active(&h, &s) == -1 && install(&base, v1, sizeof v1, 1, "v1") == 0, "first install");
    int points = 0;
    for (int k = 0;; k++) {
        int completed = 0;
        for (int after_save = 0; after_save < 2; after_save++) {
            f = base;
            f.ops = 0;
            f.crash_at = k;
            f.crash_after_save = after_save;
            int rc = install(&f, v2, sizeof v2, 2, "v2");
            completed |= !f.crashed;
            f.crashed = 0;
            f.crash_at = -1;
            h = hal_for(&f);
            int slot = store_active(&h, &s);
            CHECK(slot >= 0 && f.forbidden_hits == 0, "cut at op %d: no valid model or running slot written", k);
            if (slot >= 0 && s.seq == 2)
                CHECK(!memcmp(f.flash[slot], v2, sizeof v2), "op %d: v2 content", k);
            else if (slot >= 0)
                CHECK(s.seq == 1 && !memcmp(f.flash[slot], v1, sizeof v1) && rc != 0, "op %d: v1 content", k);
            points++;
        }
        if (completed)
            break;
    }
    printf("store: power cut at %d points: always exactly v1 or v2\n", points);
}

/* ---------------------------------------------------------------- delta (detools) */

typedef struct {
    const uint8_t *old;
    size_t old_len;
    uint8_t *out;
    size_t out_len, cap;
} delta_io_t;

static int d_read(void *ctx, uint32_t off, void *buf, size_t len)
{
    delta_io_t *io = ctx;
    if (off + len > io->old_len)
        return -1;
    memcpy(buf, io->old + off, len);
    return 0;
}

static int d_write(void *ctx, const uint8_t *buf, size_t len)
{
    delta_io_t *io = ctx;
    if (len > io->cap - io->out_len)
        return -1;
    memcpy(io->out + io->out_len, buf, len);
    io->out_len += len;
    return 0;
}

/* Applies a patch fed in uneven chunks (like network reads). Returns new size or negative. */
static int apply(const uint8_t *old, size_t old_len, const uint8_t *patch, size_t patch_len, delta_io_t *io)
{
    delta_t d;
    io->old = old;
    io->old_len = old_len;
    io->out_len = 0;
    if (delta_begin(&d, (uint32_t)old_len, (uint32_t)patch_len, d_read, d_write, io))
        return -1;
    for (size_t off = 0; off < patch_len;) {
        size_t n = 1 + rnd() % 700;
        n = n > patch_len - off ? patch_len - off : n;
        if (delta_feed(&d, patch + off, n))
            return -2;
        off += n;
    }
    return delta_finish(&d);
}

static void test_delta(void)
{
    size_t cl;
    char *cases = (char *)slurp("delta_cases.txt", &cl), *save;
    for (char *line = strtok_r(cases, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char a[64], b[64], c[64];
        if (sscanf(line, "%63s %63s %63s", a, b, c) != 3)
            continue;
        size_t ol, nl, pl;
        uint8_t *old = slurp(a, &ol), *new = slurp(b, &nl), *patch = slurp(c, &pl);
        delta_io_t io = {.out = malloc(nl + 4096), .cap = nl + 4096};
        int rc = apply(old, ol, patch, pl, &io);
        CHECK(rc == (int)nl && io.out_len == nl && !memcmp(io.out, new, nl), "%s: patch reproduces the new image", c);
        printf("delta: %s -> %zu bytes from a %zu-byte patch (%.1f%%)\n", b, nl, pl, 100.0 * pl / nl);

        uint8_t *wrong = malloc(ol);  /* patch applied to a different base: output must not match */
        memcpy(wrong, old, ol);
        for (size_t i = 0; i < ol; i += 97)
            wrong[i] ^= 0xA5;
        rc = apply(wrong, ol, patch, pl, &io);
        CHECK(rc < 0 || io.out_len != nl || memcmp(io.out, new, nl), "%s: wrong base is detectable", c);

        /* Corrupt patches: an error, a different image (the device's SHA-256 check rejects it) or, when the
         * flipped bit carries no information (padding), the exact image. Never a crash (ASan). */
        int errors = 0, different = 0, same = 0;
        for (int t = 0; t < 200; t++) {
            uint8_t *bad = malloc(pl);
            memcpy(bad, patch, pl);
            bad[rnd() % pl] ^= (uint8_t)(1 + rnd() % 255);
            rc = apply(old, ol, bad, pl, &io);
            if (rc < 0)
                errors++;
            else if (io.out_len != nl || memcmp(io.out, new, nl))
                different++;
            else
                same++;
            free(bad);
        }
        CHECK(errors + different + same == 200 && errors + different > 0, "%s: corruption visible", c);
        printf("       200 corrupted patches: %d errors, %d wrong images (hash-rejected), %d harmless\n", errors,
               different, same);
        CHECK(apply(old, ol, patch, pl / 2, &io) < 0 || io.out_len != nl, "%s: truncated patch fails", c);
        free(old), free(new), free(patch), free(wrong), free(io.out);
    }
    free(cases);
}

/* ---------------------------------------------------------------- BLE OTA receiver */

typedef struct {
    int manifests, ends, aborts, accept;
    size_t data;
} bx_mock_t;

static int m_manifest(void *ctx, int kind, const uint8_t *cose, size_t len, uint32_t blob_len)
{
    bx_mock_t *m = ctx;
    m->manifests++;
    manifest_t mf;
    return m->accept && manifest_verify_parse(pub, cose, len, &mf) == MF_OK ? 0 : -1;
}
static int m_data(void *ctx, const uint8_t *d, size_t n) { return ((bx_mock_t *)ctx)->data += n, 0; }
static int m_end(void *ctx) { return ((bx_mock_t *)ctx)->ends++, 0; }
static void m_abort(void *ctx) { ((bx_mock_t *)ctx)->aborts++; }

static int bx_send(blexfer_t *x, const uint8_t *stream, uint32_t from, uint32_t len, size_t chunk)
{
    uint8_t pkt[600];
    for (uint32_t off = from; off < from + len;) {
        size_t n = from + len - off < chunk ? from + len - off : chunk;
        pkt[0] = (uint8_t)off, pkt[1] = (uint8_t)(off >> 8), pkt[2] = (uint8_t)(off >> 16), pkt[3] = (uint8_t)(off >> 24);
        memcpy(pkt + 4, stream + off, n);
        int rc = blexfer_data(x, pkt, n + 4);
        if (rc)
            return rc;
        off += (uint32_t)n;
    }
    return 0;
}

static void test_blexfer(void)
{
    size_t cl;
    uint8_t *cose = slurp("mf_model_ok.cose", &cl);
    uint8_t stream[4000], begin[8] = {'B', MF_MODEL};
    uint32_t blob = 3000;
    memcpy(stream, cose, cl);
    fill(stream + cl, blob, 9);
    begin[2] = (uint8_t)cl, begin[3] = (uint8_t)(cl >> 8);
    memcpy(begin + 4, &blob, 4);
    bx_mock_t m = {.accept = 1};
    blexfer_cb_t cb = {m_manifest, m_data, m_end, m_abort, &m};
    static blexfer_t x;
    blexfer_init(&x, &cb);

    CHECK(blexfer_ctrl(&x, begin, 8) == BX_OK && bx_send(&x, stream, 0, (uint32_t)cl + blob, 240) == BX_OK &&
              blexfer_ctrl(&x, (const uint8_t *)"E", 1) == BX_OK,
          "complete transfer");
    CHECK(m.manifests == 1 && m.data == blob && m.ends == 1 && m.aborts == 0, "callbacks in order");

    m = (bx_mock_t){.accept = 1};  /* a lost write: offsets no longer contiguous */
    blexfer_ctrl(&x, begin, 8);
    bx_send(&x, stream, 0, 500, 100);
    CHECK(bx_send(&x, stream, 600, 100, 100) == BX_E_OFFSET && m.aborts == 1, "gap detected, install aborted");
    CHECK(blexfer_ctrl(&x, (const uint8_t *)"E", 1) == BX_E_LENGTH && m.ends == 0, "end after a gap refused");

    m = (bx_mock_t){.accept = 0};  /* manifest refused: no payload byte is accepted */
    blexfer_ctrl(&x, begin, 8);
    CHECK(bx_send(&x, stream, 0, (uint32_t)cl + 200, 64) == BX_E_REJECTED && m.data == 0, "bad manifest stops it");

    m = (bx_mock_t){.accept = 1};  /* more data than announced */
    blexfer_ctrl(&x, begin, 8);
    bx_send(&x, stream, 0, (uint32_t)cl + blob, 200);
    CHECK(bx_send(&x, stream, (uint32_t)cl + blob, 10, 10) == BX_E_LENGTH, "overflow refused");

    m = (bx_mock_t){.accept = 1};  /* early end */
    blexfer_ctrl(&x, begin, 8);
    bx_send(&x, stream, 0, (uint32_t)cl + 100, 200);
    CHECK(blexfer_ctrl(&x, (const uint8_t *)"E", 1) == BX_E_LENGTH && m.aborts == 1, "short transfer refused");

    uint8_t bad_begin[8] = {'B', 9, 1, 0, 1, 0, 0, 0}, too_big[8] = {'B', MF_MODEL, 0xFF, 0xFF, 1, 0, 0, 0};
    CHECK(blexfer_ctrl(&x, bad_begin, 8) == BX_E_FORMAT && blexfer_ctrl(&x, too_big, 8) == BX_E_FORMAT &&
              blexfer_ctrl(&x, begin, 3) == BX_E_FORMAT,
          "malformed begin refused");
    CHECK(blexfer_data(&x, stream, 50) == BX_E_STATE, "data without begin refused");
    printf("ble transfer: ok\n");
    free(cose);
}

/* ---------------------------------------------------------------- request signing + counter */

static uint64_t persisted;
static int persist_ok(void *ctx, uint64_t v) { return persisted = v, 0; }
static int persist_fail(void *ctx, uint64_t v) { return -1; }

static void test_reqsig(void)
{
    size_t len;
    char *expect = (char *)slurp("reqsig_canonical.txt", &len), canon[320];
    int n = reqsig_canonical("POST", "/api/v1/telemetry", 1234567890123ull, (const uint8_t *)"{\"uptime_s\":5}", 14,
                             canon, sizeof canon);
    CHECK(n == (int)len && !strcmp(canon, expect), "canonical string matches the server's");
    free(expect);

    /* counter: monotonic across simulated reboots, flash written once per REQSIG_RESERVE requests */
    reqsig_counter_t c;
    uint64_t v, last = 0;
    int writes = 0, ok = 1;
    persisted = 0;
    for (int boot = 0; boot < 5; boot++) {
        reqsig_counter_init(&c, persisted, persist_ok, NULL);
        for (int i = 0; i < 300; i++) {
            uint64_t before = persisted;
            ok &= reqsig_counter_next(&c, &v) == 0 && v > last;
            writes += persisted != before;
            last = v;
        }
    }
    CHECK(ok && writes <= 5 * (300 / REQSIG_RESERVE + 1), "counter monotonic across reboots (%d flash writes)", writes);
    reqsig_counter_init(&c, persisted, persist_fail, NULL);
    CHECK(reqsig_counter_next(&c, &v) != 0, "no value handed out if the reservation cannot be saved");

    /* sign with a fresh key; run.sh verifies these with server/fota/app/reqsig.py */
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_pk_context key;
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_pk_init(&key);
    CHECK(mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, NULL, 0) == 0 &&
              mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) == 0 &&
              mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key), mbedtls_ctr_drbg_random, &drbg) == 0,
          "device key generated");
    char out[2048], sig[128];
    unsigned char pem[256];
    mbedtls_pk_write_pubkey_pem(&key, pem, sizeof pem);
    int o = snprintf(out, sizeof out, "%s", pem);
    const char *bodies[] = {"{\"uptime_s\":5}", "{\"kind\":\"boot\"}", ""};
    for (int i = 0; i < 3; i++) {
        CHECK(reqsig_sign(&key, mbedtls_ctr_drbg_random, &drbg, "POST", "/api/v1/events", 100 + i,
                          (const uint8_t *)bodies[i], strlen(bodies[i]), sig, sizeof sig) == 0,
              "sign %d", i);
        o += snprintf(out + o, sizeof out - o, "SIG %d %s %s\n", 100 + i, sig, bodies[i]);
    }
    spit("reqsig_from_c.txt", out, (size_t)o);
    mbedtls_pk_free(&key);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&ent);
    printf("request signing: canonical form, counter, signatures written for cross-check\n");
}

/* ---------------------------------------------------------------- SMP */

static void test_smp(void)
{
    uint8_t msg[SMP_MSG_MAX], framed[2048], data[300], sha[32];
    fill(data, sizeof data, 5);
    for (int i = 0; i < 32; i++)
        sha[i] = (uint8_t)i;
    size_t n = smp_req_upload(msg, sizeof msg, 7, 0, data, sizeof data, 70000, sha);
    size_t fl = smp_frame(msg, n, framed, sizeof framed);
    CHECK(n > 0 && fl > 0, "upload request framed");
    spit("smp_req_upload.bin", framed, fl);  /* run.sh decodes these with the Python smp package */
    n = smp_req_state_test(msg, sizeof msg, 8, sha);
    spit("smp_req_test.bin", framed, smp_frame(msg, n, framed, sizeof framed));

    int lines_ok = 1;  /* every line short enough for the Zephyr serial transport */
    for (size_t i = 0, start = 0; i < fl; i++)
        if (framed[i] == '\n') {
            lines_ok &= i + 1 - start <= SMP_LINE_MAX;
            start = i + 1;
        }
    CHECK(lines_ok, "lines <= 127 bytes");

    smp_rx_t rx;  /* our own frame decodes back to the same message */
    smp_rx_init(&rx);
    n = smp_req_upload(msg, sizeof msg, 7, 0, data, sizeof data, 70000, sha);
    fl = smp_frame(msg, n, framed, sizeof framed);
    int got = 0;
    for (size_t i = 0; i < fl; i++)
        got = smp_rx_feed(&rx, framed[i]) > 0 ? (int)i : got;
    CHECK(got && !memcmp(rx.msg, msg, n), "own frame decodes");

    size_t len;  /* responses produced by the Python smp package, wrapped in console noise */
    uint8_t *rsp = slurp("smp_rsp_upload.bin", &len);
    int mlen = 0, rc;
    uint32_t off;
    uint8_t op, seq, id;
    uint16_t group;
    smp_rx_init(&rx);
    for (size_t i = 0; i < len && mlen <= 0; i++)
        mlen = smp_rx_feed(&rx, rsp[i]);
    CHECK(mlen > 0 && smp_rsp_header(rx.msg, mlen, &op, &group, &seq, &id) == 0 && op == 3 &&
              group == SMP_GRP_IMAGE && seq == 7 && id == SMP_ID_UPLOAD &&
              smp_rsp_upload(rx.msg, mlen, &rc, &off) == 0 && rc == 0 && off == 1536,
          "upload response");
    free(rsp);
    rsp = slurp("smp_rsp_state.bin", &len);
    smp_image_t imgs[4];
    int count;
    mlen = 0;
    smp_rx_init(&rx);
    for (size_t i = 0; i < len && mlen <= 0; i++)
        mlen = smp_rx_feed(&rx, rsp[i]);
    CHECK(mlen > 0 && smp_rsp_state(rx.msg, mlen, imgs, 4, &count) == 0 && count == 2, "state response");
    CHECK(imgs[0].slot == 0 && imgs[0].active && imgs[0].confirmed && imgs[0].build == 4 && imgs[1].slot == 1 &&
              imgs[1].pending && !imgs[1].confirmed && imgs[1].build == 5 && imgs[1].hash[0] == 100,
          "image states");
    free(rsp);
    printf("smp: requests framed, responses from the Python smp package parsed\n");
}

/* ---------------------------------------------------------------- calibration and drift */

static void test_adapt(void)
{
    size_t len, tl;
    float *scores = (float *)slurp("calib_scores.bin", &len);
    char *txt = (char *)slurp("calib.txt", &tl);
    float q995, q50;
    sscanf(txt, "%f %f", &q995, &q50);
    static float buf[300];
    calib_t c;
    calib_init(&c, buf, 300);
    calib_add(&c, NAN);
    for (size_t i = 0; i < len / 4; i++)
        calib_add(&c, scores[i]);
    CHECK(calib_full(&c), "300 scores collected, NaN ignored");
    CHECK(fabsf(calib_quantile(&c, 0.995f) - q995) < 1e-4f * q995 && fabsf(calib_quantile(&c, 0.5f) - q50) < 1e-4f,
          "quantiles match numpy (%.5f vs %.5f)", calib_quantile(&c, 0.995f), q995);
    CHECK(fabsf(calib_threshold(&c, 0.995f, 1.5f) - 1.5f * q995) < 1e-3f, "threshold = quantile x margin");
    free(scores);
    free(txt);

    /* drift: lognormal-ish noise around a level, then the level creeps up by 30 % */
    drift_t d;
    drift_init(&d, 0.05f, 5.0f, 200);
    int false_alarm = 0, detected_at = -1;
    for (int i = 0; i < 20000; i++) {
        float noise = ((float)(rnd() % 1000) / 1000.0f - 0.5f) * 0.4f;
        float level = i < 10000 ? 0.3f : 0.3f * 1.3f;
        if (drift_update(&d, level * expf(noise))) {
            if (i < 10000)
                false_alarm = 1;
            else if (detected_at < 0)
                detected_at = i - 10000;
        }
    }
    CHECK(!false_alarm, "no alarm on a stationary signal (10000 windows)");
    CHECK(detected_at >= 0 && detected_at < 500, "30 %% drift detected after %d windows", detected_at);
    printf("adaptation: calibration matches numpy, drift detected after %d windows (~%.0f s)\n", detected_at,
           detected_at * 0.16);
}

/* ---------------------------------------------------------------- fuzz: random mutations never crash */

static void test_fuzz(void)
{
    size_t ml, pl;
    uint8_t *cose = slurp("mf_model_ok.cose", &ml), *pkg = slurp("pkg_ok.bin", &pl);
    manifest_t ref, m;
    manifest_verify_parse(pub, cose, ml, &ref);
    uint8_t *buf = malloc(pl + 64);
    int verified_changed = 0, runs = 0;
    for (int i = 0; i < 20000; i++, runs++) {
        size_t n = ml;
        memcpy(buf, cose, ml);
        for (int k = 1 + (int)(rnd() % 4); k > 0; k--) {
            switch (rnd() % 3) {
            case 0: buf[rnd() % n] ^= (uint8_t)(1 + rnd() % 255); break;
            case 1: n = 1 + rnd() % n; break;            /* truncate */
            default: buf[rnd() % n] = (uint8_t)rnd();    /* overwrite */
            }
        }
        if (manifest_verify_parse(pub, buf, n, &m) == MF_OK)  /* only unprotected-header changes can pass */
            verified_changed += memcmp(&m, &ref, sizeof m) != 0;
    }
    CHECK(verified_changed == 0, "no mutated manifest verified with different content");
    for (int i = 0; i < 100000; i++, runs++) {
        memcpy(buf, pkg, pl);
        size_t n = pl;
        for (int k = 1 + (int)(rnd() % 3); k > 0; k--)
            if (rnd() % 4 == 0 && n > 33)
                n = 32 + rnd() % (n - 32);
            else
                buf[rnd() % 96] ^= (uint8_t)(1 + rnd() % 255);  /* the header and first table values */
        package_t p;
        if (package_parse(buf, n, &p) == 0) {  /* if accepted, every pointer must be inside the buffer */
            CHECK(p.model >= buf && p.model + p.model_len <= buf + n, "model inside buffer");
            if (p.n_classes)
                CHECK(p.classifier + p.classifier_len <= buf + n, "classifier inside buffer");
        }
    }
    uint8_t line[200];
    for (int i = 0; i < 100000; i++, runs++) {  /* garbage on the SMP serial line */
        smp_rx_t rx;
        smp_rx_init(&rx);
        size_t n = rnd() % sizeof line;
        for (size_t k = 0; k < n; k++)
            line[k] = rnd() % 5 == 0 ? "\x06\x09\x04\x14\n="[rnd() % 6] : (uint8_t)("ABCDabcd0189+/"[rnd() % 14]);
        for (size_t k = 0; k < n; k++)
            if (smp_rx_feed(&rx, line[k]) > 0) {
                uint8_t op, seq, id;
                uint16_t g;
                int rc;
                uint32_t off;
                smp_image_t imgs[2];
                int count;
                smp_rsp_header(rx.msg, 8, &op, &g, &seq, &id);
                smp_rsp_upload(rx.msg, 8, &rc, &off);
                smp_rsp_state(rx.msg, 8, imgs, 2, &count);
            }
    }
    printf("fuzz: %d mutated manifests/packages/serial streams, no crash, no forged content accepted\n", runs);
    free(cose), free(pkg), free(buf);
}

int main(int argc, char **argv)
{
    dir = argc > 1 ? argv[1] : "tests/fixtures/out";
    test_features();
    test_cbor();
    test_manifests();
    test_policy();
    test_packages();
    test_store();
    test_delta();
    test_blexfer();
    test_reqsig();
    test_smp();
    test_adapt();
    test_fuzz();
    free(pub);
    printf("%d checks, %d failures\n", checks, failures);
    return failures != 0;
}

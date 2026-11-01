#include "model.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

#include "adapt.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "infer.h"
#include "nvs.h"
#include "package.h"
#include "store.h"
#include "vibe_features.h"

static const char *TAG = "model";
static const esp_partition_t *parts[2];
static SemaphoreHandle_t mu;

static struct {
    bool loaded;
    store_slot_t slot;
    package_t pkg;
    esp_partition_mmap_handle_t map;
    float threshold;  /* package threshold, or the calibrated one */
    bool calibrated;
    char labels[PKG_MAX_CLASSES][PKG_LABEL];
} cur;

/* adaptation state, used only by the dsp task (under mu) */
static float calib_buf[MODEL_CALIB_WINDOWS];
static calib_t calib;
static bool calibrating;
static drift_t drift;
static struct {
    bool pending;
    char kind[16], reason[48];
    uint32_t seq;
} event;

/* ---- store HAL: flash partitions + one NVS blob. Writes are gathered into 16-byte blocks because encrypted
 * partitions (secure build profile) only accept 16-byte aligned writes. ---- */

static uint8_t wbuf[16];
static size_t wlen;
static uint32_t wbase;

static int hal_erase(void *ctx, int slot, uint32_t len)
{
    wlen = 0;
    wbase = 0;
    return esp_partition_erase_range(parts[slot], 0, (len + 4095) & ~4095u) == ESP_OK ? 0 : -1;
}

static int hal_write(void *ctx, int slot, uint32_t off, const void *data, size_t len)
{
    const uint8_t *p = data;
    if (off != wbase + wlen)
        return -1;  /* the store writes sequentially */
    while (len) {
        if (wlen || len < 16) {
            size_t n = 16 - wlen < len ? 16 - wlen : len;
            memcpy(wbuf + wlen, p, n);
            wlen += n, p += n, len -= n;
            if (wlen == 16) {
                if (esp_partition_write(parts[slot], wbase, wbuf, 16) != ESP_OK)
                    return -1;
                wbase += 16;
                wlen = 0;
            }
        } else {
            size_t n = len & ~(size_t)15;
            if (esp_partition_write(parts[slot], wbase, p, n) != ESP_OK)
                return -1;
            wbase += n, p += n, len -= n;
        }
    }
    return 0;
}

static int hal_flush(void *ctx, int slot)
{
    if (!wlen)
        return 0;
    memset(wbuf + wlen, 0xFF, 16 - wlen);  /* beyond the image length: not hashed, never read */
    int rc = esp_partition_write(parts[slot], wbase, wbuf, 16) == ESP_OK ? 0 : -1;
    wbase += 16;
    wlen = 0;
    return rc;
}

static int hal_read(void *ctx, int slot, uint32_t off, void *buf, size_t len)
{
    return esp_partition_read(parts[slot], off, buf, len) == ESP_OK ? 0 : -1;
}

static int hal_load(void *ctx, store_state_t *st)
{
    nvs_handle_t h;
    size_t len = sizeof *st;
    if (nvs_open("store", NVS_READONLY, &h) != ESP_OK)
        return -1;
    esp_err_t e = nvs_get_blob(h, "state", st, &len);
    nvs_close(h);
    return e == ESP_OK && len == sizeof *st ? 0 : -1;
}

static int hal_save(void *ctx, const store_state_t *st)
{
    nvs_handle_t h;
    esp_err_t e = nvs_open("store", NVS_READWRITE, &h);
    if (e == ESP_OK) {
        e = nvs_set_blob(h, "state", st, sizeof *st);
        if (e == ESP_OK)
            e = nvs_commit(h);
        nvs_close(h);
    }
    return e == ESP_OK ? 0 : -1;
}

static store_hal_t hal = {hal_erase, hal_write, hal_read, hal_load, hal_save, NULL, 0, hal_flush};

/* ---- activation ---- */

typedef struct {
    uint32_t seq;
    float threshold;
} calib_rec_t;

static void activate(void)  /* under mu, cur.pkg/slot set: labels, calibrated threshold, fresh drift detector */
{
    memset(cur.labels, 0, sizeof cur.labels);
    for (int i = 0; i < cur.pkg.n_classes; i++)
        strlcpy(cur.labels[i], package_label(&cur.pkg, i), PKG_LABEL);
    cur.threshold = cur.pkg.threshold;
    cur.calibrated = false;
    nvs_handle_t h;
    calib_rec_t rec;
    size_t len = sizeof rec;
    if (nvs_open("model", NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_blob(h, "calib", &rec, &len) == ESP_OK && len == sizeof rec && rec.seq == cur.slot.seq &&
            isfinite(rec.threshold) && rec.threshold > 0) {
            cur.threshold = rec.threshold;  /* calibration belongs to the model it was measured with */
            cur.calibrated = true;
        }
        nvs_close(h);
    }
    drift_init(&drift, 0.05f, 5.0f, 200);
    calibrating = false;
    cur.loaded = true;
}

static int map_and_parse(const store_slot_t *s, package_t *pkg, esp_partition_mmap_handle_t *map)
{
    const void *ptr;
    if (esp_partition_mmap(parts[s->slot], 0, s->len, ESP_PARTITION_MMAP_DATA, &ptr, map) != ESP_OK)
        return -1;
    if (package_parse(ptr, s->len, pkg) || pkg->n_features != FEAT_COUNT) {
        esp_partition_munmap(*map);
        return -1;
    }
    return 0;
}

bool model_init(void)
{
    mu = xSemaphoreCreateMutex();
    parts[0] = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, 0x40, "model_a");
    parts[1] = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, 0x41, "model_b");
    if (!parts[0] || !parts[1]) {
        ESP_LOGE(TAG, "model partitions missing: flash the partition table");
        return false;
    }
    hal.slot_size = parts[0]->size < parts[1]->size ? parts[0]->size : parts[1]->size;
    store_slot_t s;
    if (store_active(&hal, &s) < 0) {
        ESP_LOGW(TAG, "no model installed yet: publish one (tools/release.py model ...)");
        return false;
    }
    float worst;
    if (map_and_parse(&s, &cur.pkg, &cur.map) == 0) {
        if (infer_selftest(&cur.pkg, 0.05f, &worst) == 0) {
            cur.slot = s;
            activate();
            ESP_LOGI(TAG, "model seq %lu (%s) slot %d, %d fault classes, self-test err %.4f, arenas %u+%u bytes",
                     (unsigned long)s.seq, s.version, s.slot, cur.pkg.n_classes, worst,
                     (unsigned)infer_arena_used(INFER_AE), (unsigned)infer_arena_used(INFER_CLF));
            return true;
        }
        infer_unload(INFER_AE);  /* the interpreters read the model while being destroyed: before unmapping */
        infer_unload(INFER_CLF);
        esp_partition_munmap(cur.map);
    }
    ESP_LOGE(TAG, "installed model unusable (seq %lu): running without a model", (unsigned long)s.seq);
    return false;
}

static void set_event(const char *kind, const char *reason)
{
    strlcpy(event.kind, kind, sizeof event.kind);
    strlcpy(event.reason, reason, sizeof event.reason);
    event.seq = cur.slot.seq;
    event.pending = true;
}

static void finish_calibration(void)  /* under mu */
{
    float thr = calib_threshold(&calib, 0.995f, 1.5f);
    char reason[48];
    calibrating = false;
    calib_rec_t rec = {cur.slot.seq, thr};
    nvs_handle_t h;
    if (thr > 0 && isfinite(thr) && nvs_open("model", NVS_READWRITE, &h) == ESP_OK) {
        if (nvs_set_blob(h, "calib", &rec, sizeof rec) == ESP_OK && nvs_commit(h) == ESP_OK) {
            snprintf(reason, sizeof reason, "threshold %.4f -> %.4f", cur.threshold, thr);
            cur.threshold = thr;
            cur.calibrated = true;
            drift_init(&drift, 0.05f, 5.0f, 200);  /* new baseline */
            set_event("calibration", reason);
        }
        nvs_close(h);
    }
}

int model_run(const float *features, model_result_t *r)
{
    static float x[FEAT_COUNT];
    int rc = -1;
    xSemaphoreTake(mu, portMAX_DELAY);
    if (cur.loaded) {
        package_normalize(&cur.pkg, features, x);
        rc = infer_score(x, &r->score);
        r->threshold = cur.threshold;
        r->anomaly = r->score > cur.threshold;
        r->cls = -1;
        float prob;
        if (rc == 0 && r->anomaly && cur.pkg.n_classes && infer_classify(x, &r->cls, &prob) == 0 &&
            prob < MODEL_CONFIDENCE)
            r->cls = -1;  /* a fault the classifier was not trained on */
        if (rc == 0 && calibrating) {
            calib_add(&calib, r->score);
            if (calib_full(&calib))
                finish_calibration();
        } else if (rc == 0 && !r->anomaly && drift_update(&drift, r->score)) {
            set_event("drift", "normal scores rising: retrain or recalibrate");
        }
    }
    xSemaphoreGive(mu);
    return rc;
}

void model_calibrate_start(void)
{
    xSemaphoreTake(mu, portMAX_DELAY);
    calib_init(&calib, calib_buf, MODEL_CALIB_WINDOWS);
    calibrating = cur.loaded;
    xSemaphoreGive(mu);
}

bool model_poll_event(char *kind, size_t kcap, char *reason, size_t rcap, uint32_t *seq)
{
    xSemaphoreTake(mu, portMAX_DELAY);
    bool p = event.pending;
    if (p) {
        strlcpy(kind, event.kind, kcap);
        strlcpy(reason, event.reason, rcap);
        *seq = event.seq;
        event.pending = false;
    }
    xSemaphoreGive(mu);
    return p;
}

uint32_t model_installed_seq(void) { return parts[0] ? store_installed_seq(&hal) : 0; }

void model_info(uint32_t *seq, char *version, size_t cap, float *threshold, bool *calibrated)
{
    xSemaphoreTake(mu, portMAX_DELAY);
    *seq = cur.loaded ? cur.slot.seq : 0;
    strlcpy(version, cur.loaded ? cur.slot.version : "", cap);
    *threshold = cur.loaded ? cur.threshold : 0;
    *calibrated = cur.loaded && cur.calibrated;
    xSemaphoreGive(mu);
}

int model_labels(char labels[][16], int max)
{
    xSemaphoreTake(mu, portMAX_DELAY);
    int n = cur.loaded ? cur.pkg.n_classes : 0;
    n = n < max ? n : max;
    memcpy(labels, cur.labels, (size_t)n * 16);
    xSemaphoreGive(mu);
    return n;
}

/* ---- installing (driven by install.c) ---- */

static store_writer_t writer;
static store_slot_t running;
static bool writing;

bool model_base_matches(const uint8_t sha256[32], uint32_t size)
{
    xSemaphoreTake(mu, portMAX_DELAY);
    bool ok = cur.loaded && cur.slot.len == size && !memcmp(cur.slot.sha256, sha256, 32);
    xSemaphoreGive(mu);
    return ok;
}

int model_base_read(void *ctx, uint32_t off, void *buf, size_t len)
{
    return off + len <= running.len && esp_partition_read(parts[running.slot], off, buf, len) == ESP_OK ? 0 : -1;
}

int model_install_begin(const manifest_t *m)
{
    if (!parts[0] || writing)
        return -1;
    xSemaphoreTake(mu, portMAX_DELAY);
    running = cur.loaded ? cur.slot : (store_slot_t){0};
    xSemaphoreGive(mu);
    if (store_begin(&hal, &writer, &running, m->size, m->sha256))
        return -1;
    writing = true;
    return 0;
}

int model_install_write(const uint8_t *data, size_t len) { return writing ? store_write(&writer, data, len) : -1; }

void model_install_abort(void)
{
    if (writing)
        store_abort(&writer);
    writing = false;
}

const char *model_install_finish(const manifest_t *m, bool *rejected, float *selftest_err)
{
    *rejected = false;
    *selftest_err = 0;
    if (!writing)
        return "not_started";
    writing = false;
    if (store_finish(&writer)) {
        *rejected = true;  /* the bytes are not what the signed manifest describes */
        return "hash_mismatch";
    }
    store_slot_t fresh = {.valid = 1, .slot = (uint8_t)writer.slot, .seq = m->seq, .len = m->size};
    memcpy(fresh.sha256, m->sha256, 32);
    strlcpy(fresh.version, m->version, sizeof fresh.version);
    package_t pkg;
    esp_partition_mmap_handle_t map;
    if (map_and_parse(&fresh, &pkg, &map)) {
        *rejected = true;
        return "bad_package";
    }
    const char *err = NULL;
    xSemaphoreTake(mu, portMAX_DELAY);  /* inference pauses for the self-test (~8 x 2 inferences) */
    if (infer_selftest(&pkg, m->max_err, selftest_err)) {
        *rejected = true;
        err = "selftest";
    } else if (store_commit(&hal, &writer, &running, m->seq, m->version)) {
        err = "commit";
    }
    if (err) {
        if (!cur.loaded || infer_load_package(&cur.pkg)) {  /* back to the running models */
            infer_unload(INFER_AE);
            infer_unload(INFER_CLF);
        }
        esp_partition_munmap(map);
    } else {
        if (cur.loaded)
            esp_partition_munmap(cur.map);
        cur.pkg = pkg;
        cur.map = map;
        cur.slot = fresh;
        activate();
    }
    xSemaphoreGive(mu);
    return err;
}

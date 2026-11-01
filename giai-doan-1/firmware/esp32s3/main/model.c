#include "model.h"

#include <string.h>

#include "esp_log.h"
#include "esp_partition.h"
#include "vibe_features.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "infer.h"
#include "nvs.h"
#include "package.h"
#include "store.h"

static const char *TAG = "model";
static const esp_partition_t *parts[2];
static SemaphoreHandle_t mu;

static struct {
    bool loaded;
    store_slot_t slot;
    package_t pkg;
    esp_partition_mmap_handle_t map;
} cur;

/* ---- store HAL: flash partitions + one NVS blob (NVS writes of a single entry are atomic) ---- */

static int hal_erase(void *ctx, int slot, uint32_t len)
{
    uint32_t sz = (len + 4095) & ~4095u;
    return esp_partition_erase_range(parts[slot], 0, sz) == ESP_OK ? 0 : -1;
}

static int hal_write(void *ctx, int slot, uint32_t off, const void *buf, size_t len)
{
    return esp_partition_write(parts[slot], off, buf, len) == ESP_OK ? 0 : -1;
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

static store_hal_t hal = {hal_erase, hal_write, hal_read, hal_load, hal_save, NULL, 0};

/* ---- loading ---- */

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
            cur.loaded = true;
            ESP_LOGI(TAG, "model seq %lu (%s) from slot %d, self-test err %.4f, arena %u bytes", (unsigned long)s.seq,
                     s.version, s.slot, worst, (unsigned)infer_arena_used());
            return true;
        }
        infer_unload();  /* the interpreter reads the model while being destroyed: before unmapping it */
        esp_partition_munmap(cur.map);
    }
    ESP_LOGE(TAG, "installed model unusable (seq %lu): running without a model", (unsigned long)s.seq);
    return false;
}

int model_score(const float *features, float *score, float *threshold)
{
    static float x[FEAT_COUNT];
    int rc = -1;
    xSemaphoreTake(mu, portMAX_DELAY);
    if (cur.loaded) {
        package_normalize(&cur.pkg, features, x);
        rc = infer_score(x, score);
        *threshold = cur.pkg.threshold;
    }
    xSemaphoreGive(mu);
    return rc;
}

uint32_t model_installed_seq(void) { return parts[0] ? store_installed_seq(&hal) : 0; }

void model_info(uint32_t *seq, char *version, size_t cap, float *threshold)
{
    xSemaphoreTake(mu, portMAX_DELAY);
    *seq = cur.loaded ? cur.slot.seq : 0;
    strlcpy(version, cur.loaded ? cur.slot.version : "", cap);
    *threshold = cur.loaded ? cur.pkg.threshold : 0;
    xSemaphoreGive(mu);
}

/* ---- installing ---- */

static int write_cb(void *w, const uint8_t *data, size_t len) { return store_write(w, data, len); }

const char *model_install(const manifest_t *m, model_fetch_t fetch, void *fetch_ctx, bool *rejected,
                          float *selftest_err)
{
    *rejected = false;
    *selftest_err = 0;
    if (!parts[0])
        return "no_partitions";

    store_slot_t running;
    xSemaphoreTake(mu, portMAX_DELAY);
    running = cur.loaded ? cur.slot : (store_slot_t){0};
    xSemaphoreGive(mu);

    store_writer_t w;
    if (store_begin(&hal, &w, &running, m->size, m->sha256))
        return "flash_erase";
    if (fetch(fetch_ctx, write_cb, &w)) {
        store_abort(&w);
        return "download";
    }
    if (store_finish(&w)) {
        *rejected = true;  /* the payload is not what the signed manifest describes */
        return "hash_mismatch";
    }

    store_slot_t fresh = {.valid = 1, .slot = (uint8_t)w.slot, .seq = m->seq, .len = m->size};
    package_t pkg;
    esp_partition_mmap_handle_t map;
    if (map_and_parse(&fresh, &pkg, &map)) {
        *rejected = true;
        return "bad_package";
    }

    const char *err = NULL;
    xSemaphoreTake(mu, portMAX_DELAY);  /* inference pauses for the self-test (~8 inferences) */
    if (infer_selftest(&pkg, m->max_err, selftest_err)) {
        *rejected = true;
        err = "selftest";
    } else if (store_commit(&hal, &w, &running, m->seq, m->version)) {
        err = "commit";
    }
    if (err) {
        if (cur.loaded)
            infer_load(cur.pkg.model, cur.pkg.model_len, cur.pkg.n_features);  /* back to the running model */
        else
            infer_unload();
        esp_partition_munmap(map);
    } else {
        if (cur.loaded)
            esp_partition_munmap(cur.map);
        cur.pkg = pkg;
        cur.map = map;
        cur.slot = fresh;
        memcpy(cur.slot.sha256, m->sha256, 32);
        strlcpy(cur.slot.version, m->version, sizeof cur.slot.version);
        cur.loaded = true;
    }
    xSemaphoreGive(mu);
    return err;
}

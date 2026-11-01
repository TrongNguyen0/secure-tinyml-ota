#include "updater.h"

#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "vibe_features.h"
#include "manifest.h"
#include "mbedtls/sha256.h"
#include "model.h"
#include "net.h"
#include "nvs.h"
#include "sensor.h"
#include "telemetry.h"

extern const char update_pub_pem[] asm("_binary_update_pub_pem_start");

static const char *TAG = "updater";
static TaskHandle_t task_handle;

/* Report each rejection once per boot instead of every check interval. */
static struct {
    int rc;
    uint32_t seq;
} last_reject[2];

typedef struct {
    uint32_t seq, duration_ms;
} pending_t;

uint32_t app_fw_seq(void)
{
    return (uint32_t)strtoul(esp_app_get_description()->version, NULL, 10);
}

void updater_kick(void)
{
    if (task_handle)
        xTaskNotifyGive(task_handle);
}

static void url_for(char *out, size_t cap, const char *type, const char *ext)
{
    snprintf(out, cap, "%s/artifacts/%s/%s.%s", cfg.url, CONFIG_APP_DEVICE_CLASS, type, ext);
}

/* < 0: not published (-404) or network error; else an MF_* code from signature check + parse. */
static int fetch_manifest(const char *type, manifest_t *m)
{
    static uint8_t text[MANIFEST_MAX], sig[MANIFEST_SIG_MAX];
    char url[192];
    size_t tl, sl;
    url_for(url, sizeof url, type, "txt");
    int st = net_get_buf(url, text, sizeof text - 1, &tl);
    if (st == -2)
        return MF_E_FORMAT;  /* oversized */
    if (st != 200)
        return st == 404 ? -404 : -1;
    url_for(url, sizeof url, type, "sig");
    st = net_get_buf(url, sig, sizeof sig, &sl);
    if (st != 200)
        return st == 404 ? MF_E_SIG : -1;  /* manifest without signature = unauthenticated */
    return manifest_verify_parse(update_pub_pem, text, tl, sig, sl, m);
}

static bool report_reject_once(int idx, const char *kind, int rc, uint32_t seq)
{
    if (last_reject[idx].rc == rc && last_reject[idx].seq == seq)
        return false;
    last_reject[idx].rc = rc;
    last_reject[idx].seq = seq;
    telemetry_event(kind, seq, "rejected", manifest_err(rc), 0);
    return true;
}

/* ---- download plumbing: the blob URL is derived from the signed hash, never from server input ---- */

typedef struct {
    const manifest_t *m;
} fetch_ctx_t;

typedef struct {
    int (*write)(void *w, const uint8_t *data, size_t len);
    void *w;
} sink_ctx_t;

static int sink(void *ctx, const uint8_t *data, size_t len)
{
    sink_ctx_t *s = ctx;
    return s->write(s->w, data, len);
}

static int fetch_blob(void *ctx, int (*write)(void *w, const uint8_t *data, size_t len), void *w)
{
    const manifest_t *m = ((fetch_ctx_t *)ctx)->m;
    char hex[65], url[256];
    for (int i = 0; i < 32; i++)
        sprintf(hex + 2 * i, "%02x", m->sha256[i]);
    snprintf(url, sizeof url, "%s/artifacts/blobs/%s.bin", cfg.url, hex);
    sink_ctx_t s = {write, w};
    return net_get(url, sink, &s, m->size) == 200 ? 0 : -1;
}

/* ---- firmware ---- */

typedef struct {
    esp_ota_handle_t h;
    mbedtls_sha256_context sha;
    uint32_t written;
} fw_writer_t;

static int fw_write(void *w, const uint8_t *data, size_t len)
{
    fw_writer_t *f = w;
    f->written += len;
    return esp_ota_write(f->h, data, len) != ESP_OK || mbedtls_sha256_update(&f->sha, data, len) != 0;
}

static void check_firmware(void)
{
    manifest_t m;
    const esp_partition_t *next = esp_ota_get_next_update_partition(NULL);
    int rc = fetch_manifest("firmware", &m);
    if (rc < 0 || !next)
        return;
    if (rc == MF_OK)
        rc = manifest_check(&m, MF_FIRMWARE, CONFIG_APP_DEVICE_CLASS, app_fw_seq(), app_fw_seq(), 0, next->size);
    if (rc == MF_E_OLD)
        return;  /* up to date */
    if (rc != MF_OK) {
        report_reject_once(0, "fw_update", rc, rc == MF_E_SIG || rc == MF_E_FORMAT ? 0 : m.seq);
        return;
    }

    ESP_LOGI(TAG, "firmware seq %lu (%s): downloading %lu bytes", (unsigned long)m.seq, m.version,
             (unsigned long)m.size);
    status_set_update("fw downloading");
    int64_t t0 = esp_timer_get_time();
    fw_writer_t f = {0};
    if (esp_ota_begin(next, m.size, &f.h) != ESP_OK) {
        telemetry_event("fw_update", m.seq, "failed", "ota_begin", 0);
        return;
    }
    mbedtls_sha256_init(&f.sha);
    mbedtls_sha256_starts(&f.sha, 0);
    fetch_ctx_t fc = {&m};
    int dl = fetch_blob(&fc, fw_write, &f);
    uint8_t hash[32];
    mbedtls_sha256_finish(&f.sha, hash);
    mbedtls_sha256_free(&f.sha);
    const char *err = dl ? "download"
                      : f.written != m.size || memcmp(hash, m.sha256, 32) ? "hash_mismatch" : NULL;
    if (err) {
        esp_ota_abort(f.h);
        telemetry_event("fw_update", m.seq, strcmp(err, "download") ? "rejected" : "failed", err, 0);
        return;
    }
    if (esp_ota_end(f.h) != ESP_OK) {  /* image header / checksum validation */
        telemetry_event("fw_update", m.seq, "rejected", "image_invalid", 0);
        return;
    }
    pending_t p = {m.seq, (uint32_t)((esp_timer_get_time() - t0) / 1000)};
    nvs_handle_t h;
    if (nvs_open("upd", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_blob(h, "fw_pending", &p, sizeof p);
        nvs_commit(h);
        nvs_close(h);
    }
    if (esp_ota_set_boot_partition(next) != ESP_OK) {
        telemetry_event("fw_update", m.seq, "failed", "set_boot", 0);
        return;
    }
    ESP_LOGI(TAG, "firmware written in %lu ms, rebooting into it", (unsigned long)p.duration_ms);
    esp_restart();
}

/* Reports the outcome of the last firmware update (after the reboot), once the server has stored it. */
static void report_pending_fw(void)
{
    nvs_handle_t h;
    pending_t p;
    size_t len = sizeof p;
    if (nvs_open("upd", NVS_READWRITE, &h) != ESP_OK)
        return;
    if (nvs_get_blob(h, "fw_pending", &p, &len) == ESP_OK && len == sizeof p) {
        bool ok = p.seq == app_fw_seq();
        if (telemetry_event("fw_update", p.seq, ok ? "ok" : "rolled_back", ok ? "" : "boot_failed_or_selfcheck",
                            p.duration_ms)) {
            nvs_erase_key(h, "fw_pending");
            nvs_commit(h);
        }
    }
    nvs_close(h);
}

/* A new image runs in PENDING_VERIFY until it proves it works; if it resets first, the bootloader rolls back. */
static void validate_new_firmware(void)
{
    esp_ota_img_states_t st;
    if (esp_ota_get_state_partition(esp_ota_get_running_partition(), &st) != ESP_OK ||
        st != ESP_OTA_IMG_PENDING_VERIFY)
        return;
    manifest_t m;
    bool sensor = sensor_ok();
    bool server = net_wait_connected(CONFIG_APP_BOOT_VALIDATE_TIMEOUT_S * 1000) &&
                  fetch_manifest("firmware", &m) != -1;  /* reachable: published, 404 or bad sig all count */
    ESP_LOGI(TAG, "self-check: sensor=%d model_seq=%lu server=%d", sensor, (unsigned long)model_installed_seq(),
             server);
    if (sensor && server) {  /* no model yet is acceptable: it arrives by OTA */
        esp_ota_mark_app_valid_cancel_rollback();
    } else {
        ESP_LOGE(TAG, "self-check failed: rolling back");
        esp_ota_mark_app_invalid_rollback_and_reboot();
    }
}

/* ---- model ---- */

static void check_model(void)
{
    static uint32_t skip_seq;  /* a model that failed its self-test is not downloaded again until a newer one */
    manifest_t m;
    int rc = fetch_manifest("model", &m);
    if (rc < 0)
        return;
    if (rc == MF_OK)
        rc = manifest_check(&m, MF_MODEL, CONFIG_APP_DEVICE_CLASS, model_installed_seq(), app_fw_seq(),
                            FEAT_VERSION, 0x100000);
    if (rc == MF_E_OLD || (rc == MF_OK && m.seq == skip_seq))
        return;
    if (rc != MF_OK) {
        report_reject_once(1, "model_update", rc, rc == MF_E_SIG || rc == MF_E_FORMAT ? 0 : m.seq);
        return;
    }
    ESP_LOGI(TAG, "model seq %lu (%s): installing %lu bytes", (unsigned long)m.seq, m.version, (unsigned long)m.size);
    status_set_update("model installing");
    int64_t t0 = esp_timer_get_time();
    fetch_ctx_t fc = {&m};
    bool rejected;
    float err_val;
    const char *err = model_install(&m, fetch_blob, &fc, &rejected, &err_val);
    uint32_t ms = (uint32_t)((esp_timer_get_time() - t0) / 1000);
    if (err && rejected)
        skip_seq = m.seq;
    char reason[48];
    if (err)
        snprintf(reason, sizeof reason, "%s err=%.4f", err, err_val);
    else
        snprintf(reason, sizeof reason, "selftest_err=%.4f", err_val);
    telemetry_event("model_update", m.seq, err ? (rejected ? "rejected" : "failed") : "ok", reason, ms);
}

static void task(void *arg)
{
    validate_new_firmware();
    for (;;) {
        if (net_wait_connected(30000)) {
            report_pending_fw();
            check_firmware();  /* reboots on success */
            check_model();
        }
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(CONFIG_APP_UPDATE_INTERVAL_S * 1000));
    }
}

void updater_start(void)
{
    xTaskCreate(task, "updater", 8192, NULL, 4, &task_handle);
}

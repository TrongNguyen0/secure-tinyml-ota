#include "updater.h"

#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "esp_app_desc.h"
#include "esp_efuse.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "install.h"
#include "manifest.h"
#include "model.h"
#include "net.h"
#include "node.h"
#include "sensor.h"
#include "telemetry.h"
#include "vibe_features.h"

extern const char update_pub_pem[] asm("_binary_update_pub_pem_start");

static const char *TAG = "updater";
static TaskHandle_t task_handle;
static struct {
    int rc;
    uint32_t seq;
} last_reject[3];  /* report each rejection once per boot, not every interval */

uint32_t app_fw_seq(void) { return (uint32_t)strtoul(esp_app_get_description()->version, NULL, 10); }
const char *updater_pubkey(void) { return update_pub_pem; }

void updater_kick(void)
{
    if (task_handle)
        xTaskNotifyGive(task_handle);
}

/* The server picks the manifest for this device (staged rollouts); its signature is verified here, so a
 * compromised server can withhold updates but never forge one. < 0: nothing offered or network error. */
int updater_fetch_manifest(const char *type, manifest_t *m)
{
    static uint8_t cose[MANIFEST_MAX];
    char path[48];
    size_t len;
    snprintf(path, sizeof path, "/api/v1/update/%s", type);
    int st = net_api("GET", path, NULL, cose, sizeof cose, &len);
    if (st == 204 || st == 404)
        return -404;
    if (st == -2)
        return MF_E_FORMAT;  /* oversized */
    if (st != 200)
        return -1;
    return manifest_verify_parse(update_pub_pem, cose, len, m);
}

void updater_reject(int idx, const char *kind, int rc, uint32_t seq)
{
    if (last_reject[idx].rc == rc && last_reject[idx].seq == seq)
        return;
    last_reject[idx].rc = rc;
    last_reject[idx].seq = seq;
    telemetry_event(kind, seq, "rejected", manifest_err(rc), 0);
}

static int to_install(void *ctx, const uint8_t *data, size_t len) { return install_write(data, len); }

/* Downloads the blob (patch or full image) by the hash the signed manifest names: never a server-chosen URL. */
int updater_download(const uint8_t sha256[32], uint32_t size, net_sink_t sink, void *ctx)
{
    char hex[65], url[256];
    for (int i = 0; i < 32; i++)
        sprintf(hex + 2 * i, "%02x", sha256[i]);
    snprintf(url, sizeof url, "%s/artifacts/blobs/%s.bin", cfg.url, hex);
    return net_get(url, sink, ctx, size) == 200 ? 0 : -1;
}

static void check(mf_type_t type)
{
    static uint32_t skip_seq[3];  /* a bad update is not downloaded again until a newer one is offered */
    const char *name = type == MF_MODEL ? "model" : "firmware", *kind = type == MF_MODEL ? "model_update" : "fw_update";
    manifest_t m;
    int rc = updater_fetch_manifest(name, &m);
    if (rc < 0)
        return;
    uint32_t installed = type == MF_MODEL ? model_installed_seq() : app_fw_seq();
    uint32_t max = type == MF_MODEL ? 0x100000 : 0x300000;  /* partitions.csv */
    if (rc == MF_OK)
        rc = manifest_check(&m, type, CONFIG_APP_DEVICE_CLASS, installed, app_fw_seq(), FEAT_VERSION, max,
                            esp_efuse_read_secure_version());
    if (rc == MF_E_OLD || (rc == MF_OK && m.seq == skip_seq[type]))
        return;
    if (rc != MF_OK) {
        updater_reject(type, kind, rc, rc == MF_E_SIG || rc == MF_E_FORMAT ? 0 : m.seq);
        return;
    }
    bool delta = install_delta_possible(&m);
    status_set_update(type == MF_MODEL ? "model installing" : "fw downloading");
    if (install_begin(&m, delta)) {
        telemetry_event(kind, m.seq, "failed", "begin", 0);
        return;
    }
    if (updater_download(delta ? m.delta.patch_sha256 : m.sha256, delta ? m.delta.patch_size : m.size,
                         to_install, NULL)) {
        install_abort();
        telemetry_event(kind, m.seq, "failed", "download", 0);
        return;
    }
    bool rejected, reboot;
    float err_val;
    uint32_t ms;
    const char *err = install_finish(&rejected, &err_val, &ms, &reboot);
    if (err && rejected)
        skip_seq[type] = m.seq;
    char reason[48];
    if (err)
        snprintf(reason, sizeof reason, "%s%s", err, delta ? " (delta)" : "");
    else
        snprintf(reason, sizeof reason, "%s selftest_err=%.4f", delta ? "delta" : "full", err_val);
    if (reboot) {
        ESP_LOGI(TAG, "firmware written in %lu ms, rebooting into it", (unsigned long)ms);
        esp_restart();
    }
    telemetry_event(kind, m.seq, err ? (rejected ? "rejected" : "failed") : "ok", reason, ms);
}

static void report_pending_fw(void)
{
    install_pending_t p;
    if (!install_pending_get(&p))
        return;
    bool ok = p.seq == app_fw_seq();
    if (telemetry_event("fw_update", p.seq, ok ? "ok" : "rolled_back",
                        ok ? (p.delta ? "delta" : "full") : "boot_failed_or_selfcheck", p.duration_ms))
        install_pending_clear();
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
                  updater_fetch_manifest("firmware", &m) != -1;  /* signed request answered = server reachable */
    ESP_LOGI(TAG, "self-check: sensor=%d model_seq=%lu server=%d", sensor, (unsigned long)model_installed_seq(),
             server);
    if (sensor && server)
        esp_ota_mark_app_valid_cancel_rollback();
    else
        esp_ota_mark_app_invalid_rollback_and_reboot();
}

static void task(void *arg)
{
    validate_new_firmware();
    for (;;) {
        if (net_wait_connected(30000)) {
            report_pending_fw();
            check(MF_FIRMWARE);  /* reboots on success */
            check(MF_MODEL);
            node_check();
        }
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(CONFIG_APP_UPDATE_INTERVAL_S * 1000));
    }
}

void updater_start(void) { xTaskCreate(task, "updater", 8192, NULL, 4, &task_handle); }

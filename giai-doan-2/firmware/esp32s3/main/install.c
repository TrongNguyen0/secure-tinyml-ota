#include "install.h"

#include <string.h>

#include "delta.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_timer.h"
#include "mbedtls/sha256.h"
#include "model.h"
#include "nvs.h"

static const char *TAG = "install";

static struct {
    bool active, delta;
    manifest_t m;
    int64_t t0;
    uint32_t in_count, out_count;
    mbedtls_sha256_context in_sha, out_sha;  /* incoming bytes, reconstructed image */
    delta_t d;
    /* firmware target */
    esp_ota_handle_t ota;
    const esp_partition_t *next, *running;
} s;

static void marker(int level)  /* energy measurement: the STM32 node timestamps this pin (README, energy) */
{
#if CONFIG_APP_PIN_ENERGY_MARKER >= 0
    static bool init;
    if (!init) {
        gpio_reset_pin(CONFIG_APP_PIN_ENERGY_MARKER);
        gpio_set_direction(CONFIG_APP_PIN_ENERGY_MARKER, GPIO_MODE_OUTPUT);
        init = true;
    }
    gpio_set_level(CONFIG_APP_PIN_ENERGY_MARKER, level);
#endif
}

static bool firmware_base_matches(const uint8_t sha[32], uint32_t size)
{
    const esp_partition_t *run = esp_ota_get_running_partition();
    uint8_t buf[1024], h[32];
    if (!run || size > run->size)
        return false;
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    mbedtls_sha256_starts(&c, 0);
    bool ok = true;
    for (uint32_t off = 0; ok && off < size; off += sizeof buf) {
        size_t n = size - off < sizeof buf ? size - off : sizeof buf;
        ok = esp_partition_read(run, off, buf, n) == ESP_OK && mbedtls_sha256_update(&c, buf, n) == 0;
    }
    mbedtls_sha256_finish(&c, h);
    mbedtls_sha256_free(&c);
    return ok && !memcmp(h, sha, 32);
}

static int firmware_base_read(void *ctx, uint32_t off, void *buf, size_t len)
{
    return esp_partition_read(s.running, off, buf, len) == ESP_OK ? 0 : -1;
}

bool install_delta_possible(const manifest_t *m)
{
    if (!m->delta.present)
        return false;
    if (m->type == MF_MODEL)
        return model_base_matches(m->delta.from_sha256, m->delta.from_size);
    return m->type == MF_FIRMWARE && firmware_base_matches(m->delta.from_sha256, m->delta.from_size);
}

/* reconstructed image bytes -> target */
static int out_write(void *ctx, const uint8_t *data, size_t len)
{
    if (len > s.m.size - s.out_count)
        return -1;
    s.out_count += len;
    mbedtls_sha256_update(&s.out_sha, data, len);
    if (s.m.type == MF_MODEL)
        return model_install_write(data, len);
    return esp_ota_write(s.ota, data, len) == ESP_OK ? 0 : -1;
}

int install_begin(const manifest_t *m, bool delta)
{
    if (s.active)
        install_abort();
    memset(&s, 0, sizeof s);
    s.m = *m;
    s.delta = delta;
    s.t0 = esp_timer_get_time();
    mbedtls_sha256_init(&s.in_sha);
    mbedtls_sha256_init(&s.out_sha);
    mbedtls_sha256_starts(&s.in_sha, 0);
    mbedtls_sha256_starts(&s.out_sha, 0);
    int rc;
    if (m->type == MF_MODEL) {
        rc = model_install_begin(m);
    } else if (m->type == MF_FIRMWARE) {
        s.running = esp_ota_get_running_partition();
        s.next = esp_ota_get_next_update_partition(NULL);
        /* erase as we go: erasing 1.3 MB up front would stall the BLE host for seconds and drop the link */
        rc = s.next && esp_ota_begin(s.next, OTA_WITH_SEQUENTIAL_WRITES, &s.ota) == ESP_OK ? 0 : -1;
    } else {
        rc = -1;
    }
    if (rc == 0 && delta)
        rc = delta_begin(&s.d, m->delta.from_size, m->delta.patch_size,
                         m->type == MF_MODEL ? model_base_read : firmware_base_read, out_write, NULL);
    if (rc) {
        mbedtls_sha256_free(&s.in_sha);
        mbedtls_sha256_free(&s.out_sha);
        if (m->type == MF_MODEL)
            model_install_abort();
        else if (s.ota)
            esp_ota_abort(s.ota);
        return -1;
    }
    s.active = true;
    marker(1);
    ESP_LOGI(TAG, "%s seq %lu: %s, %lu bytes", m->type == MF_MODEL ? "model" : "firmware", (unsigned long)m->seq,
             delta ? "delta" : "full", (unsigned long)(delta ? m->delta.patch_size : m->size));
    return 0;
}

int install_write(const uint8_t *data, size_t len)
{
    uint32_t expect = s.delta ? s.m.delta.patch_size : s.m.size;
    if (!s.active || len > expect - s.in_count)
        return -1;
    s.in_count += len;
    mbedtls_sha256_update(&s.in_sha, data, len);
    return s.delta ? delta_feed(&s.d, data, len) : out_write(NULL, data, len);
}

void install_abort(void)
{
    if (!s.active)
        return;
    s.active = false;
    mbedtls_sha256_free(&s.in_sha);
    mbedtls_sha256_free(&s.out_sha);
    if (s.m.type == MF_MODEL)
        model_install_abort();
    else
        esp_ota_abort(s.ota);
    marker(0);
}

static void pending_set(uint32_t ms)
{
    install_pending_t p = {s.m.seq, ms, s.delta};
    nvs_handle_t h;
    if (nvs_open("upd", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_blob(h, "fw_pending", &p, sizeof p);
        nvs_commit(h);
        nvs_close(h);
    }
}

const char *install_finish(bool *rejected, float *selftest_err, uint32_t *ms, bool *reboot)
{
    uint8_t in_h[32], out_h[32];
    *rejected = false;
    *selftest_err = 0;
    *reboot = false;
    if (!s.active)
        return "not_started";
    if (s.delta && delta_finish(&s.d) < 0) {
        install_abort();
        *rejected = true;
        return "bad_patch";
    }
    mbedtls_sha256_finish(&s.in_sha, in_h);
    mbedtls_sha256_finish(&s.out_sha, out_h);
    const uint8_t *in_expect = s.delta ? s.m.delta.patch_sha256 : s.m.sha256;
    uint32_t in_size = s.delta ? s.m.delta.patch_size : s.m.size;
    if (s.in_count != in_size || memcmp(in_h, in_expect, 32) || s.out_count != s.m.size ||
        memcmp(out_h, s.m.sha256, 32)) {
        install_abort();
        *rejected = true;
        return "hash_mismatch";
    }
    s.active = false;
    mbedtls_sha256_free(&s.in_sha);
    mbedtls_sha256_free(&s.out_sha);
    const char *err = NULL;
    if (s.m.type == MF_MODEL) {
        err = model_install_finish(&s.m, rejected, selftest_err);
    } else if (esp_ota_end(s.ota) != ESP_OK) {  /* image format; with secure boot also its signature */
        *rejected = true;
        err = "image_invalid";
    } else if (esp_ota_set_boot_partition(s.next) != ESP_OK) {
        err = "set_boot";
    } else {
        *reboot = true;
    }
    *ms = (uint32_t)((esp_timer_get_time() - s.t0) / 1000);
    if (*reboot)
        pending_set(*ms);
    marker(0);
    return err;
}

bool install_pending_get(install_pending_t *p)
{
    nvs_handle_t h;
    size_t len = sizeof *p;
    if (nvs_open("upd", NVS_READONLY, &h) != ESP_OK)
        return false;
    bool ok = nvs_get_blob(h, "fw_pending", p, &len) == ESP_OK && len == sizeof *p;
    nvs_close(h);
    return ok;
}

void install_pending_clear(void)
{
    nvs_handle_t h;
    if (nvs_open("upd", NVS_READWRITE, &h) == ESP_OK) {
        nvs_erase_key(h, "fw_pending");
        nvs_commit(h);
        nvs_close(h);
    }
}

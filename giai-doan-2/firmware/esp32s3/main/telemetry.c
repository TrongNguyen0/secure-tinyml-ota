#include "telemetry.h"

#include <stdio.h>
#include <string.h>

#include "ble.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "identity.h"
#include "net.h"
#include "package.h"
#include "updater.h"

static const char *TAG = "telemetry";
static SemaphoreHandle_t mu;
static struct {
    uint32_t windows, anomalies, dropped, faults[PKG_MAX_CLASSES + 1];  /* last slot: unknown */
    uint64_t proc_us;
    double sum;
    float max, last;
} acc;
static char last_update[48] = "none";

void telemetry_record(const model_result_t *r, uint32_t proc_us)
{
    xSemaphoreTake(mu, portMAX_DELAY);
    acc.windows++;
    acc.proc_us += proc_us;
    acc.sum += r->score;
    if (r->score > acc.max)
        acc.max = r->score;
    acc.last = r->score;
    if (r->anomaly) {
        acc.anomalies++;
        acc.faults[r->cls >= 0 && r->cls < PKG_MAX_CLASSES ? r->cls : PKG_MAX_CLASSES]++;
    }
    xSemaphoreGive(mu);
}

void telemetry_dropped(uint32_t samples)
{
    if (!mu)
        return;
    xSemaphoreTake(mu, portMAX_DELAY);
    acc.dropped += samples;
    xSemaphoreGive(mu);
}

int telemetry_event(const char *kind, uint32_t seq, const char *result, const char *reason, uint32_t duration_ms)
{
    char json[220];
    snprintf(json, sizeof json, "{\"kind\":\"%s\",\"seq\":%lu,\"result\":\"%s\",\"reason\":\"%s\",\"duration_ms\":%lu}",
             kind, (unsigned long)seq, result, reason, (unsigned long)duration_ms);
    int status = net_post_json("/api/v1/events", json);
    ESP_LOGI(TAG, "event %s seq=%lu %s %s (%d)", kind, (unsigned long)seq, result, reason, status);
    snprintf(last_update, sizeof last_update, "%s %lu %s", kind, (unsigned long)seq, result);
    ble_status_changed();
    return status == 200;
}

void status_set_update(const char *text) { strlcpy(last_update, text, sizeof last_update); }

void status_text(char *buf, size_t cap)
{
    uint32_t seq;
    char ver[24];
    float thr;
    bool cal;
    model_info(&seq, ver, sizeof ver, &thr, &cal);
    xSemaphoreTake(mu, portMAX_DELAY);
    float last = acc.last;
    xSemaphoreGive(mu);
    snprintf(buf, cap, "id=%s fw=%lu model=%lu/%s score=%.3f thr=%.3f%s wifi=%d rssi=%d up=%llus last=%s",
             identity_fingerprint(), (unsigned long)app_fw_seq(), (unsigned long)seq, ver, last, thr,
             cal ? "(cal)" : "", net_connected(), net_rssi(), esp_timer_get_time() / 1000000, last_update);
}

static void task(void *arg)
{
    static char json[640];
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(CONFIG_APP_TELEMETRY_INTERVAL_S * 1000));
        ble_status_changed();
        if (!net_connected())
            continue;
        char kind[16], reason[48];
        uint32_t ev_seq;
        while (model_poll_event(kind, sizeof kind, reason, sizeof reason, &ev_seq))
            telemetry_event(kind, ev_seq, "ok", reason, 0);

        xSemaphoreTake(mu, portMAX_DELAY);
        typeof(acc) snap = acc;
        memset(&acc, 0, sizeof acc);
        acc.last = snap.last;
        xSemaphoreGive(mu);

        uint32_t seq;
        char ver[24], labels[PKG_MAX_CLASSES][16];
        float thr;
        bool cal;
        model_info(&seq, ver, sizeof ver, &thr, &cal);
        int nl = model_labels(labels, PKG_MAX_CLASSES);
        int o = snprintf(json, sizeof json,
                         "{\"uptime_s\":%llu,\"fw_seq\":%lu,\"model_seq\":%lu,\"model_version\":\"%s\",\"windows\":%lu,"
                         "\"anomalies\":%lu,\"score_avg\":%.5f,\"score_max\":%.5f,\"threshold\":%.5f,\"rssi\":%d,"
                         "\"heap\":%lu,\"dropped\":%lu,\"proc_us\":%lu,\"calibrated\":%s,\"faults\":{",
                         esp_timer_get_time() / 1000000, (unsigned long)app_fw_seq(), (unsigned long)seq, ver,
                         (unsigned long)snap.windows, (unsigned long)snap.anomalies,
                         snap.windows ? snap.sum / snap.windows : 0.0, snap.max, thr, net_rssi(),
                         (unsigned long)esp_get_free_heap_size(), (unsigned long)snap.dropped,
                         (unsigned long)(snap.windows ? snap.proc_us / snap.windows : 0), cal ? "true" : "false");
        for (int i = 0; i < nl && o < (int)sizeof json - 40; i++)  /* labels are [A-Za-z0-9._-] (package.c) */
            o += snprintf(json + o, sizeof json - o, "\"%s\":%lu,", labels[i], (unsigned long)snap.faults[i]);
        snprintf(json + o, sizeof json - o, "\"unknown\":%lu}}", (unsigned long)snap.faults[PKG_MAX_CLASSES]);
        int status = net_post_json("/api/v1/telemetry", json);
        if (status != 200)
            ESP_LOGW(TAG, "telemetry -> %d", status);
    }
}

void telemetry_init(void) { mu = xSemaphoreCreateMutex(); }

void telemetry_start(void) { xTaskCreate(task, "telemetry", 6144, NULL, 3, NULL); }

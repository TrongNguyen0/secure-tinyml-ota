#include "sensor.h"

#include <math.h>
#include <string.h>

#include "adxl345.h"
#include "driver/uart.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "vibe_features.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "model.h"
#include "telemetry.h"

#define BATCH 32

typedef struct {
    int16_t xyz[BATCH][3];
    uint8_t n;
} batch_t;

static const char *TAG = "sensor";
static QueueHandle_t q;
static bool ok;

bool sensor_ok(void) { return ok; }

static void send_frame(uint32_t seq, int16_t xyz[][3], int n)
{
    uint8_t f[2 + 4 + 2 + BATCH * 6 + 2];
    size_t len = 0;
    f[len++] = FRAME_MAGIC0;
    f[len++] = FRAME_MAGIC1;
    memcpy(f + len, &seq, 4), len += 4;
    uint16_t n16 = (uint16_t)n;
    memcpy(f + len, &n16, 2), len += 2;
    memcpy(f + len, xyz, (size_t)n * 6);
    uint16_t sum = 0;
    for (int i = 0; i < n * 6; i++)
        sum += f[len + i];
    len += (size_t)n * 6;
    memcpy(f + len, &sum, 2), len += 2;
    uart_write_bytes(UART_NUM_0, f, len);  /* raw bytes: bypasses the console's newline translation */
}

static void sample_task(void *arg)
{
    bool collect = (bool)(intptr_t)arg;
    uint32_t seq = 0;
    batch_t b;
    for (;;) {
        bool overrun;
        b.n = (uint8_t)adxl345_read(b.xyz, BATCH, &overrun, 20);
        if (overrun)
            telemetry_dropped(1);  /* FIFO overflowed: at least one sample lost */
        if (!b.n)
            continue;
        if (collect)
            send_frame(seq++, b.xyz, b.n);  /* a gap in seq on the PC = frames lost on the link */
        else if (xQueueSend(q, &b, 0) != pdTRUE)
            telemetry_dropped(b.n);  /* processing fell behind */
    }
}

/* Keeps the last FEAT_N samples per axis; every FEAT_HOP new samples scores one window. */
static void dsp_task(void *arg)
{
    static float ring[FEAT_AXES][FEAT_N], win[FEAT_AXES][FEAT_N], feat[FEAT_COUNT];
    int head = 0, filled = 0, since = 0;
    batch_t b;
    for (;;) {
        xQueueReceive(q, &b, portMAX_DELAY);
        for (int i = 0; i < b.n; i++) {
            for (int a = 0; a < FEAT_AXES; a++)
                ring[a][head] = (float)b.xyz[i][a] * ADXL345_LSB_G;
            head = (head + 1) % FEAT_N;
            if (filled < FEAT_N)
                filled++;
            if (++since < FEAT_HOP || filled < FEAT_N)
                continue;
            since = 0;
            for (int a = 0; a < FEAT_AXES; a++) {  /* oldest sample first, as in ml/features.py */
                memcpy(win[a], ring[a] + head, (FEAT_N - head) * sizeof(float));
                memcpy(win[a] + FEAT_N - head, ring[a], head * sizeof(float));
            }
            int64_t t0 = esp_timer_get_time();
            features_compute(win, feat);
            float score, threshold;
            if (model_score(feat, &score, &threshold) == 0 && isfinite(score))
                telemetry_record(score, threshold, (uint32_t)(esp_timer_get_time() - t0));
        }
    }
}

bool sensor_start(bool collect)
{
    adxl345_pins_t pins = {CONFIG_APP_PIN_SCLK, CONFIG_APP_PIN_MOSI, CONFIG_APP_PIN_MISO, CONFIG_APP_PIN_CS,
                           CONFIG_APP_PIN_INT1};
    if (adxl345_init(&pins) != ESP_OK) {
        ESP_LOGE(TAG, "accelerometer not found");
        return false;
    }
    ok = true;
    if (collect) {
        ESP_ERROR_CHECK(uart_driver_install(UART_NUM_0, 1024, 8192, 0, NULL, 0));
        esp_log_level_set("*", ESP_LOG_NONE);  /* the console now carries binary frames */
    } else {
        q = xQueueCreate(16, sizeof(batch_t));
        xTaskCreatePinnedToCore(dsp_task, "dsp", 6144, NULL, 5, NULL, 1);
    }
    xTaskCreatePinnedToCore(sample_task, "sample", 4096, (void *)(intptr_t)collect, 10, NULL, 1);
    return true;
}

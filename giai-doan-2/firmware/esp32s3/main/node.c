#include "node.h"

#include <string.h>

#include "sdkconfig.h"

#if CONFIG_APP_NODE_ENABLE

#include "driver/uart.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "manifest.h"
#include "mbedtls/sha256.h"
#include "smp.h"
#include "telemetry.h"
#include "updater.h"

#define NODE_UART UART_NUM_1
#define CHUNK 256        /* image bytes per SMP upload request; fits the node's netbuf (prj.conf) */
#define MAX_IMAGE (512 * 1024)

static const char *TAG = "node";
static uint8_t seq_no;
static smp_rx_t rx;

void node_init(void)
{
    uart_config_t c = {.baud_rate = CONFIG_APP_NODE_BAUD, .data_bits = UART_DATA_8_BITS, .parity = UART_PARITY_DISABLE,
                       .stop_bits = UART_STOP_BITS_1, .flow_ctrl = UART_HW_FLOWCTRL_DISABLE, .source_clk = UART_SCLK_DEFAULT};
    ESP_ERROR_CHECK(uart_driver_install(NODE_UART, 4096, 4096, 0, NULL, 0));
    ESP_ERROR_CHECK(uart_param_config(NODE_UART, &c));
    ESP_ERROR_CHECK(uart_set_pin(NODE_UART, CONFIG_APP_NODE_TX, CONFIG_APP_NODE_RX, -1, -1));
}

/* Sends one request and waits for the response with the same sequence number. Returns its length or -1. */
static int transact(const uint8_t *req, size_t len, int timeout_ms)
{
    static uint8_t framed[2048];
    size_t fl = smp_frame(req, len, framed, sizeof framed);
    if (!fl)
        return -1;
    uart_flush_input(NODE_UART);
    smp_rx_init(&rx);
    uart_write_bytes(NODE_UART, framed, fl);
    int64_t end = esp_timer_get_time() + (int64_t)timeout_ms * 1000;
    uint8_t b;
    while (esp_timer_get_time() < end) {
        if (uart_read_bytes(NODE_UART, &b, 1, pdMS_TO_TICKS(20)) != 1)
            continue;
        int n = smp_rx_feed(&rx, b);
        uint8_t op, s, id;
        uint16_t g;
        if (n > 0 && smp_rsp_header(rx.msg, n, &op, &g, &s, &id) == 0 && s == req[6])
            return n;
    }
    return -1;
}

static int read_state(smp_image_t *imgs, int *count)
{
    uint8_t req[16];
    size_t n = smp_req_state_read(req, sizeof req, seq_no++);
    int len = transact(req, n, 2000);
    return len > 0 ? smp_rsp_state(rx.msg, len, imgs, 4, count) : -1;
}

static const smp_image_t *slot_of(const smp_image_t *imgs, int count, int slot)
{
    for (int i = 0; i < count; i++)
        if (imgs[i].slot == slot)
            return &imgs[i];
    return NULL;
}

typedef struct {
    uint8_t *buf;
    uint32_t len, cap;
} dl_t;

static int to_buf(void *ctx, const uint8_t *data, size_t n)
{
    dl_t *d = ctx;
    if (n > d->cap - d->len)
        return 1;
    memcpy(d->buf + d->len, data, n);
    d->len += n;
    return 0;
}

static const char *upload(const uint8_t *img, uint32_t len, const uint8_t sha[32])
{
    static uint8_t req[SMP_MSG_MAX];
    for (uint32_t off = 0; off < len;) {
        uint32_t n = len - off < CHUNK ? len - off : CHUNK;
        size_t rl = smp_req_upload(req, sizeof req, seq_no++, off, img + off, n, len, off == 0 ? sha : NULL);
        int tries = 0, got;
        int rc;
        uint32_t next;
        while ((got = transact(req, rl, 3000)) <= 0 || smp_rsp_upload(rx.msg, got, &rc, &next) || rc)
            if (++tries == 3)
                return "upload";
        if (next <= off || next > len)
            return "upload_offset";
        off = next;  /* the node says where to continue */
    }
    return NULL;
}

void node_check(void)
{
    static uint32_t skip_seq;
    manifest_t m;
    int rc = updater_fetch_manifest("node", &m);
    if (rc < 0)
        return;
    smp_image_t imgs[4];
    int count;
    if (read_state(imgs, &count) || !slot_of(imgs, count, 0)) {
        updater_reject(0, "node_update", MF_E_FORMAT, 0);  /* reported once: node not answering */
        ESP_LOGW(TAG, "node not answering on UART1");
        return;
    }
    uint32_t current = slot_of(imgs, count, 0)->build;
    if (rc == MF_OK)
        rc = manifest_check(&m, MF_NODE, CONFIG_APP_NODE_CLASS, current, 0, 0, MAX_IMAGE, 0);
    if (rc == MF_E_OLD || (rc == MF_OK && m.seq == skip_seq))
        return;
    if (rc != MF_OK) {
        updater_reject(0, "node_update", rc, rc == MF_E_SIG || rc == MF_E_FORMAT ? 0 : m.seq);
        return;
    }
    int64_t t0 = esp_timer_get_time();
    dl_t d = {heap_caps_malloc(m.size, MALLOC_CAP_SPIRAM), 0, m.size};
    const char *err = NULL;
    const char *result = "failed";
    uint8_t h[32];
    if (!d.buf) {
        err = "no_memory";
    } else if (updater_download(m.sha256, m.size, to_buf, &d) || d.len != m.size) {
        err = "download";
    } else if (mbedtls_sha256(d.buf, d.len, h, 0) || memcmp(h, m.sha256, 32)) {
        err = "hash_mismatch";
        result = "rejected";
        skip_seq = m.seq;
    } else if ((err = upload(d.buf, d.len, m.sha256)) == NULL) {
        const smp_image_t *s1;
        uint8_t req[64];
        if (read_state(imgs, &count) || !(s1 = slot_of(imgs, count, 1)) || s1->build != m.seq) {
            err = "not_in_slot1";  /* MCUboot did not accept the image (bad imgtool signature?) */
            result = "rejected";
            skip_seq = m.seq;
        } else if (transact(req, smp_req_state_test(req, sizeof req, seq_no++, s1->hash), 3000) <= 0 ||
                   transact(req, smp_req_reset(req, sizeof req, seq_no++), 3000) <= 0) {
            err = "test_or_reset";
        } else {
            vTaskDelay(pdMS_TO_TICKS(8000));  /* MCUboot swaps the slots, the node boots and confirms itself */
            const smp_image_t *s0 = NULL;
            for (int i = 0; i < 10 && !s0; i++) {
                if (read_state(imgs, &count) == 0)
                    s0 = slot_of(imgs, count, 0);
                if (!s0)
                    vTaskDelay(pdMS_TO_TICKS(2000));
            }
            if (s0 && s0->build == m.seq && s0->confirmed)
                result = "ok";
            else if (s0 && s0->build == m.seq)
                err = "not_confirmed";  /* reverts at the next node reset */
            else
                result = "rolled_back", err = "node_reverted";
        }
    }
    free(d.buf);
    uint32_t ms = (uint32_t)((esp_timer_get_time() - t0) / 1000);
    telemetry_event("node_update", m.seq, result, err ? err : "", ms);
}

#else

void node_init(void) {}
void node_check(void) {}

#endif

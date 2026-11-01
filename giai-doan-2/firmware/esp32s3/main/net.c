#include "net.h"

#include <string.h>

#include "config.h"
#include "esp_crt_bundle.h"
#include "esp_event.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "identity.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"

static const char *TAG = "net";
static EventGroupHandle_t ev;
#define CONNECTED BIT0

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        xEventGroupClearBits(ev, CONNECTED);
        esp_wifi_connect();  /* the driver paces its own retries */
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = data;
        ESP_LOGI(TAG, "ip " IPSTR, IP2STR(&e->ip_info.ip));
        xEventGroupSetBits(ev, CONNECTED);
    }
}

void net_start(void)
{
    ev = xEventGroupCreate();
    if (!cfg.ssid[0]) {
        ESP_LOGW(TAG, "no Wi-Fi configured: provision over BLE (tools/provision.py)");
        return;
    }
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL));
    wifi_config_t wc = {0};
    strlcpy((char *)wc.sta.ssid, cfg.ssid, sizeof wc.sta.ssid);
    strlcpy((char *)wc.sta.password, cfg.pass, sizeof wc.sta.password);
    wc.sta.threshold.authmode = cfg.pass[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());
}

bool net_wait_connected(uint32_t timeout_ms)
{
    return ev && (xEventGroupWaitBits(ev, CONNECTED, pdFALSE, pdTRUE, pdMS_TO_TICKS(timeout_ms)) & CONNECTED);
}

bool net_connected(void) { return ev && (xEventGroupGetBits(ev) & CONNECTED); }

int net_rssi(void)
{
    wifi_ap_record_t ap;
    return net_connected() && esp_wifi_sta_get_ap_info(&ap) == ESP_OK ? ap.rssi : -127;
}

bool net_url_allowed(const char *url)
{
#if CONFIG_APP_ALLOW_HTTP
    if (!strncmp(url, "http://", 7))
        return true;
#endif
    return !strncmp(url, "https://", 8);
}

static esp_http_client_handle_t client(const char *url, esp_http_client_method_t method)
{
    if (!net_url_allowed(url))
        return NULL;
    esp_http_client_config_t c = {
        .url = url, .method = method, .timeout_ms = 15000, .buffer_size = 2048, .buffer_size_tx = 1024,
        .crt_bundle_attach = esp_crt_bundle_attach,
    };
    return esp_http_client_init(&c);
}

int net_get(const char *url, net_sink_t sink, void *ctx, size_t max_len)
{
    esp_http_client_handle_t c = client(url, HTTP_METHOD_GET);
    if (!c)
        return -1;
    int status = -1;
    if (esp_http_client_open(c, 0) == ESP_OK) {
        int64_t announced = esp_http_client_fetch_headers(c);
        status = esp_http_client_get_status_code(c);
        if (status == 200 && announced > (int64_t)max_len) {
            status = -2;
        } else if (status == 200) {
            uint8_t buf[1024];
            size_t total = 0;
            int n;
            while ((n = esp_http_client_read(c, (char *)buf, sizeof buf)) > 0) {
                total += n;
                if (total > max_len || sink(ctx, buf, n)) {
                    status = -2;
                    break;
                }
            }
            if (n < 0)
                status = -1;
        }
    }
    esp_http_client_close(c);
    esp_http_client_cleanup(c);
    return status;
}

typedef struct {
    uint8_t *buf;
    size_t cap, len;
} buf_sink_t;

static int to_buf(void *ctx, const uint8_t *data, size_t len)
{
    buf_sink_t *b = ctx;
    if (len > b->cap - b->len)
        return 1;
    memcpy(b->buf + b->len, data, len);
    b->len += len;
    return 0;
}

int net_get_buf(const char *url, uint8_t *buf, size_t cap, size_t *len)
{
    buf_sink_t b = {buf, cap, 0};
    int status = net_get(url, to_buf, &b, cap);
    *len = b.len;
    return status;
}

int net_api(const char *method, const char *path, const char *body, uint8_t *out, size_t cap, size_t *out_len)
{
    char url[192], ctr[24], sig[128];
    size_t blen = body ? strlen(body) : 0;
    if (out_len)
        *out_len = 0;
    if (!cfg.url[0] || !cfg.id[0])
        return -1;
    snprintf(url, sizeof url, "%s%s", cfg.url, path);
    esp_http_client_handle_t c = client(url, strcmp(method, "POST") ? HTTP_METHOD_GET : HTTP_METHOD_POST);
    if (!c)
        return -1;
    int status = -1;
    if (identity_sign(method, path, (const uint8_t *)(body ? body : ""), blen, ctr, sizeof ctr, sig, sizeof sig) ==
        ESP_OK) {
        esp_http_client_set_header(c, "X-Device-Id", cfg.id);
        esp_http_client_set_header(c, "X-Counter", ctr);
        esp_http_client_set_header(c, "X-Signature", sig);
        if (blen)
            esp_http_client_set_header(c, "Content-Type", "application/json");
        if (esp_http_client_open(c, (int)blen) == ESP_OK && (!blen || esp_http_client_write(c, body, (int)blen) == (int)blen)) {
            esp_http_client_fetch_headers(c);
            status = esp_http_client_get_status_code(c);
            int n;
            size_t got = 0;
            while (out && status == 200 && (n = esp_http_client_read(c, (char *)out + got, cap - got)) > 0) {
                got += n;
                if (got == cap) {
                    status = -2;  /* response larger than expected */
                    break;
                }
            }
            if (out_len)
                *out_len = got;
        }
    }
    esp_http_client_close(c);
    esp_http_client_cleanup(c);
    return status;
}

int net_post_json(const char *path, const char *json) { return net_api("POST", path, json, NULL, 0, NULL); }

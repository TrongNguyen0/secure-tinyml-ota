#include "config.h"

#include <ctype.h>
#include <stddef.h>
#include <string.h>

#include "esp_log.h"
#include "net.h"
#include "nvs.h"

static const char *TAG = "config";
app_config_t cfg;

static const struct {
    const char *key;
    size_t off, cap;
} fields[] = {
    {"ssid", offsetof(app_config_t, ssid), sizeof cfg.ssid},
    {"pass", offsetof(app_config_t, pass), sizeof cfg.pass},
    {"url", offsetof(app_config_t, url), sizeof cfg.url},
    {"id", offsetof(app_config_t, id), sizeof cfg.id},
    {"token", offsetof(app_config_t, token), sizeof cfg.token},
    {"mode", offsetof(app_config_t, mode), sizeof cfg.mode},
};

void config_load(void)
{
    strlcpy(cfg.ssid, CONFIG_APP_WIFI_SSID, sizeof cfg.ssid);
    strlcpy(cfg.pass, CONFIG_APP_WIFI_PASSWORD, sizeof cfg.pass);
    strlcpy(cfg.url, CONFIG_APP_SERVER_URL, sizeof cfg.url);
    strlcpy(cfg.id, CONFIG_APP_DEVICE_ID, sizeof cfg.id);
    strlcpy(cfg.token, CONFIG_APP_DEVICE_TOKEN, sizeof cfg.token);
    strlcpy(cfg.mode, "run", sizeof cfg.mode);
    nvs_handle_t h;
    if (nvs_open("cfg", NVS_READONLY, &h) != ESP_OK)
        return;
    for (size_t i = 0; i < sizeof fields / sizeof *fields; i++) {
        size_t len = fields[i].cap;
        nvs_get_str(h, fields[i].key, (char *)&cfg + fields[i].off, &len);  /* missing key keeps the default */
    }
    nvs_close(h);
    ESP_LOGI(TAG, "id=%s url=%s ssid=%s mode=%s", cfg.id, cfg.url, cfg.ssid, cfg.mode);
}

static int token_chars(const char *v, const char *extra)
{
    for (; *v; v++)
        if (!isalnum((unsigned char)*v) && !strchr(extra, *v))
            return 0;
    return 1;
}

static int valid(const char *key, const char *v)
{
    size_t n = strlen(v);
    if (!strcmp(key, "url"))
        return n > 0 && v[n - 1] != '/' && net_url_allowed(v) && token_chars(v, ":/._-~%");
    if (!strcmp(key, "id"))
        return n > 0 && token_chars(v, "._-");
    if (!strcmp(key, "token"))
        return n > 0 && token_chars(v, "-_");  /* secrets.token_urlsafe alphabet */
    if (!strcmp(key, "mode"))
        return !strcmp(v, "run") || !strcmp(v, "collect");
    return 1;  /* ssid, pass: any bytes, length checked by the caller */
}

esp_err_t config_set(const char *key, const char *value)
{
    for (size_t i = 0; i < sizeof fields / sizeof *fields; i++) {
        if (strcmp(key, fields[i].key))
            continue;
        if (strlen(value) >= fields[i].cap || !valid(key, value))
            return ESP_ERR_INVALID_ARG;
        nvs_handle_t h;
        esp_err_t e = nvs_open("cfg", NVS_READWRITE, &h);
        if (e == ESP_OK) {
            e = nvs_set_str(h, key, value);
            if (e == ESP_OK)
                e = nvs_commit(h);
            nvs_close(h);
        }
        ESP_LOGI(TAG, "set %s: %s", key, esp_err_to_name(e));  /* never log the value: may be a secret */
        return e;
    }
    return ESP_ERR_NOT_FOUND;
}

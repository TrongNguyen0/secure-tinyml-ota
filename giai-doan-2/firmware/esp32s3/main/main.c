#include <string.h>

#include "ble.h"
#include "config.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "identity.h"
#include "node.h"
#include "vibe_features.h"
#include "model.h"
#include "net.h"
#include "nvs_flash.h"
#include "sensor.h"
#include "telemetry.h"
#include "updater.h"

static const char *TAG = "main";

void app_main(void)
{
    esp_err_t e = nvs_flash_init();
    if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGE(TAG, "NVS unreadable (%s): erasing; configuration and model state are lost", esp_err_to_name(e));
        ESP_ERROR_CHECK(nvs_flash_erase());
        e = nvs_flash_init();
    }
    ESP_ERROR_CHECK(e);
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    config_load();
    bool collect = !strcmp(cfg.mode, "collect");
    ESP_LOGI(TAG, "firmware seq %lu, mode %s", (unsigned long)app_fw_seq(), cfg.mode);

    ESP_ERROR_CHECK(identity_init());  /* generates the device key on first boot */
    features_init();
    telemetry_init();
    if (!collect)
        model_init();
    sensor_start(collect);
    ble_start();  /* also in collect mode: the only way back is mode=run over BLE */
    if (collect)
        return;
    net_start();
    node_init();
    telemetry_start();
    updater_start();
}

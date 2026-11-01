/* Runtime configuration in NVS, written over BLE (key=value), defaults from menuconfig. */
#pragma once

#include "esp_err.h"

typedef struct {
    char ssid[33], pass[65], url[129], id[33], mode[8];
} app_config_t;

extern app_config_t cfg;

void config_load(void);

/* Validates and persists one key (ssid, pass, url, id, mode). Takes effect after reboot.
 * Phase 2 has no token: requests are signed with the device key (identity.h). */
esp_err_t config_set(const char *key, const char *value);

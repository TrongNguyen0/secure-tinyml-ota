#include "identity.h"

#include <stdio.h>
#include <string.h>

#include "esp_check.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"
#include "nvs.h"
#include "reqsig.h"

static const char *TAG = "identity";
static mbedtls_pk_context key;
static mbedtls_entropy_context entropy;
static mbedtls_ctr_drbg_context drbg;
static reqsig_counter_t counter;
static SemaphoreHandle_t mu;
static char pem[256], fingerprint[17];

static int persist(void *ctx, uint64_t reserved)
{
    nvs_handle_t h;
    esp_err_t e = nvs_open("ident", NVS_READWRITE, &h);
    if (e == ESP_OK) {
        e = nvs_set_u64(h, "ctr", reserved);
        if (e == ESP_OK)
            e = nvs_commit(h);
        nvs_close(h);
    }
    return e == ESP_OK ? 0 : -1;
}

esp_err_t identity_init(void)
{
    mu = xSemaphoreCreateMutex();
    mbedtls_pk_init(&key);
    mbedtls_entropy_init(&entropy);  /* backed by the hardware RNG */
    mbedtls_ctr_drbg_init(&drbg);
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, (const unsigned char *)"vibe-id", 7))
        return ESP_FAIL;

    nvs_handle_t h;
    ESP_RETURN_ON_ERROR(nvs_open("ident", NVS_READWRITE, &h), TAG, "nvs");
    uint8_t der[160];
    size_t len = sizeof der;
    uint64_t reserved = 0;
    nvs_get_u64(h, "ctr", &reserved);
    if (nvs_get_blob(h, "key", der, &len) == ESP_OK &&
        mbedtls_pk_parse_key(&key, der, len, NULL, 0, mbedtls_ctr_drbg_random, &drbg) == 0) {
        ESP_LOGI(TAG, "device key loaded");
    } else {
        ESP_LOGW(TAG, "no device key: generating one (first boot)");
        mbedtls_pk_free(&key);
        mbedtls_pk_init(&key);
        int n;
        if (mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) ||
            mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key), mbedtls_ctr_drbg_random, &drbg) ||
            (n = mbedtls_pk_write_key_der(&key, der, sizeof der)) <= 0 ||
            nvs_set_blob(h, "key", der + sizeof der - n, (size_t)n) != ESP_OK || nvs_commit(h) != ESP_OK) {
            nvs_close(h);
            return ESP_FAIL;
        }
        memset(der, 0, sizeof der);
    }
    nvs_close(h);
    reqsig_counter_init(&counter, reserved, persist, NULL);

    uint8_t pub[100], hash[32];
    int n = mbedtls_pk_write_pubkey_der(&key, pub, sizeof pub);
    mbedtls_pk_write_pubkey_pem(&key, (unsigned char *)pem, sizeof pem);
    mbedtls_sha256(pub + sizeof pub - n, (size_t)n, hash, 0);
    for (int i = 0; i < 8; i++)
        sprintf(fingerprint + 2 * i, "%02x", hash[i]);
    ESP_LOGI(TAG, "device key fingerprint %s", fingerprint);
    return ESP_OK;
}

const char *identity_pubkey_pem(void) { return pem; }
const char *identity_fingerprint(void) { return fingerprint; }

esp_err_t identity_sign(const char *method, const char *path, const uint8_t *body, size_t len, char *ctr,
                        size_t ctr_cap, char *sig, size_t sig_cap)
{
    uint64_t value;
    xSemaphoreTake(mu, portMAX_DELAY);
    int rc = reqsig_counter_next(&counter, &value) ||
             reqsig_sign(&key, mbedtls_ctr_drbg_random, &drbg, method, path, value, body, len, sig, sig_cap);
    xSemaphoreGive(mu);
    snprintf(ctr, ctr_cap, "%llu", (unsigned long long)value);
    return rc ? ESP_FAIL : ESP_OK;
}

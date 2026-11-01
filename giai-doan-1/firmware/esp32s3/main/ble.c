#include "ble.h"

#include <stdio.h>
#include <string.h>

#include "config.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "telemetry.h"
#include "updater.h"

void ble_store_config_init(void);

#define UUID(n) BLE_UUID128_INIT(0x01, 0x9d, 0x0e, 0x1f, 0x2a, 0x3c, 0x8e, 0x9b, 0x3c, 0x4f, 0x1d, 0x5a, n, 0x00, \
                                 0x1e, 0x7b)

static const char *TAG = "ble";
static const ble_uuid128_t svc_uuid = UUID(0x01), status_uuid = UUID(0x02), config_uuid = UUID(0x03);
static uint16_t status_handle;
static uint8_t own_addr_type;
static char name[16];
static bool started;

static void reboot(void *arg) { esp_restart(); }

static int handle_write(const char *key, const char *value)
{
    if (!strcmp(key, "cmd")) {
        if (!strcmp(value, "check")) {
            updater_kick();
            return 0;
        }
        if (!strcmp(value, "reboot")) {  /* after the write response has gone out */
            static esp_timer_handle_t t;
            esp_timer_create_args_t a = {.callback = reboot, .name = "reboot"};
            if (!t && esp_timer_create(&a, &t) != ESP_OK)
                return BLE_ATT_ERR_UNLIKELY;
            esp_timer_start_once(t, 500 * 1000);
            return 0;
        }
        return BLE_ATT_ERR_UNLIKELY;
    }
    esp_err_t e = config_set(key, value);
    return e == ESP_OK ? 0 : BLE_ATT_ERR_UNLIKELY;
}

static int access(uint16_t conn, uint16_t attr, struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        char buf[200];
        status_text(buf, sizeof buf);
        return os_mbuf_append(ctxt->om, buf, strlen(buf)) ? BLE_ATT_ERR_INSUFFICIENT_RES : 0;
    }
    if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR)
        return BLE_ATT_ERR_UNLIKELY;
    if (esp_timer_get_time() / 1000000 > CONFIG_APP_BLE_CONFIG_WINDOW_S) {
        ESP_LOGW(TAG, "config write refused: window closed (power-cycle the device)");
        return BLE_ATT_ERR_WRITE_NOT_PERMITTED;
    }
    char buf[160];
    uint16_t len;
    if (ble_hs_mbuf_to_flat(ctxt->om, buf, sizeof buf - 1, &len))
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    buf[len] = 0;
    char *eq = strchr(buf, '=');
    if (!eq)
        return BLE_ATT_ERR_UNLIKELY;
    *eq = 0;
    return handle_write(buf, eq + 1);
}

static const struct ble_gatt_svc_def services[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &svc_uuid.u,
        .characteristics = (struct ble_gatt_chr_def[]){
            {.uuid = &status_uuid.u, .access_cb = access, .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_NOTIFY,
             .val_handle = &status_handle},
            {.uuid = &config_uuid.u, .access_cb = access, .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC},
            {0},
        },
    },
    {0},
};

static void advertise(void);

static int gap_event(struct ble_gap_event *e, void *arg)
{
    switch (e->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (e->connect.status != 0)
            advertise();
        break;
    case BLE_GAP_EVENT_DISCONNECT:
    case BLE_GAP_EVENT_ADV_COMPLETE:
        advertise();
        break;
    case BLE_GAP_EVENT_REPEAT_PAIRING: {  /* the phone forgot the bond: drop ours and pair again */
        struct ble_gap_conn_desc d;
        if (ble_gap_conn_find(e->repeat_pairing.conn_handle, &d) == 0)
            ble_store_util_delete_peer(&d.peer_id_addr);
        return BLE_GAP_REPEAT_PAIRING_RETRY;
    }
    default:
        break;
    }
    return 0;
}

static void advertise(void)
{
    struct ble_hs_adv_fields f = {0};
    f.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    f.name = (uint8_t *)name;
    f.name_len = strlen(name);
    f.name_is_complete = 1;
    struct ble_gap_adv_params p = {.conn_mode = BLE_GAP_CONN_MODE_UND, .disc_mode = BLE_GAP_DISC_MODE_GEN};
    if (ble_gap_adv_set_fields(&f) || ble_gap_adv_start(own_addr_type, NULL, BLE_HS_FOREVER, &p, gap_event, NULL))
        ESP_LOGE(TAG, "advertising failed");
}

static void on_sync(void)
{
    ble_hs_util_ensure_addr(0);
    ble_hs_id_infer_auto(0, &own_addr_type);
    advertise();
    ESP_LOGI(TAG, "advertising as %s", name);
}

static void host_task(void *arg)
{
    nimble_port_run();
    nimble_port_freertos_deinit();
}

void ble_start(void)
{
    uint8_t mac[6];
    esp_read_mac(mac, ESP_MAC_BT);
    snprintf(name, sizeof name, "vibe-%02x%02x", mac[4], mac[5]);
    ESP_ERROR_CHECK(nimble_port_init());
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_NO_IO;  /* Just Works + LE Secure Connections; window limits exposure */
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_our_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_svc_gap_init();
    ble_svc_gatt_init();
    ESP_ERROR_CHECK(ble_gatts_count_cfg(services));
    ESP_ERROR_CHECK(ble_gatts_add_svcs(services));
    ble_svc_gap_device_name_set(name);
    ble_store_config_init();
    nimble_port_freertos_init(host_task);
    started = true;
}

void ble_status_changed(void)
{
    if (started && status_handle)
        ble_gatts_chr_updated(status_handle);
}

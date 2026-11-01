#include "ble.h"

#include <stdio.h>
#include <string.h>

#include "blexfer.h"
#include "config.h"
#include "esp_efuse.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "identity.h"
#include "install.h"
#include "model.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "telemetry.h"
#include "updater.h"
#include "vibe_features.h"

void ble_store_config_init(void);

#define UUID(n) BLE_UUID128_INIT(0x01, 0x9d, 0x0e, 0x1f, 0x2a, 0x3c, 0x8e, 0x9b, 0x3c, 0x4f, 0x1d, 0x5a, n, 0x00, \
                                 0x1e, 0x7b)

static const char *TAG = "ble";
static const ble_uuid128_t svc_uuid = UUID(0x01), status_uuid = UUID(0x02), config_uuid = UUID(0x03),
                           ident_uuid = UUID(0x04), ota_svc_uuid = UUID(0x10), ota_ctrl_uuid = UUID(0x11),
                           ota_data_uuid = UUID(0x12), ota_stat_uuid = UUID(0x13);
static uint16_t status_handle, ota_stat_handle;
static uint8_t own_addr_type;
static char name[16], ota_status[64] = "idle";
static bool started;
static esp_timer_handle_t reboot_timer;
static blexfer_t xfer;
static manifest_t ota_m;

static void reboot(void *arg) { esp_restart(); }

static void reboot_later(int ms)  /* after the GATT response has gone out */
{
    esp_timer_create_args_t a = {.callback = reboot, .name = "reboot"};
    if (reboot_timer || esp_timer_create(&a, &reboot_timer) == ESP_OK)
        esp_timer_start_once(reboot_timer, (uint64_t)ms * 1000);
}

static void ota_set_status(const char *s)
{
    strlcpy(ota_status, s, sizeof ota_status);
    ESP_LOGI(TAG, "ota: %s", s);
    if (ota_stat_handle)
        ble_gatts_chr_updated(ota_stat_handle);
}

/* ---- OTA over BLE: same verification and install path as Wi-Fi ---- */

static int ota_on_manifest(void *ctx, int kind, const uint8_t *cose, size_t len, uint32_t blob_len)
{
    char msg[64];
    int rc = manifest_verify_parse(updater_pubkey(), cose, len, &ota_m);
    uint32_t installed = kind == MF_MODEL ? model_installed_seq() : app_fw_seq();
    if (rc == MF_OK)
        rc = manifest_check(&ota_m, kind, CONFIG_APP_DEVICE_CLASS, installed, app_fw_seq(), FEAT_VERSION,
                            kind == MF_MODEL ? 0x100000 : 0x300000, esp_efuse_read_secure_version());
    if (rc != MF_OK) {
        snprintf(msg, sizeof msg, "rejected %s", manifest_err(rc));
        ota_set_status(msg);
        telemetry_event(kind == MF_MODEL ? "model_update" : "fw_update", ota_m.seq, "rejected", manifest_err(rc), 0);
        return -1;
    }
    bool delta = ota_m.delta.present && blob_len == ota_m.delta.patch_size && install_delta_possible(&ota_m);
    if (!delta && blob_len != ota_m.size) {
        ota_set_status("rejected size");  /* neither the full image nor a usable patch */
        return -1;
    }
    if (install_begin(&ota_m, delta)) {
        ota_set_status("failed begin");
        return -1;
    }
    snprintf(msg, sizeof msg, "receiving seq %lu (%s)", (unsigned long)ota_m.seq, delta ? "delta" : "full");
    ota_set_status(msg);
    return 0;
}

static int ota_on_data(void *ctx, const uint8_t *data, size_t len) { return install_write(data, len); }

static int ota_on_end(void *ctx)
{
    bool rejected, rb;
    float err_val;
    uint32_t ms;
    char msg[64];
    const char *err = install_finish(&rejected, &err_val, &ms, &rb);
    snprintf(msg, sizeof msg, "%s seq %lu %lu ms%s", err ? err : "ok", (unsigned long)ota_m.seq, (unsigned long)ms,
             rb ? ", rebooting" : "");
    ota_set_status(msg);
    if (!rb && ota_m.type == MF_MODEL)
        telemetry_event("model_update", ota_m.seq, err ? (rejected ? "rejected" : "failed") : "ok", "ble", ms);
    if (rb)
        reboot_later(1000);  /* the outcome is reported after the reboot (install pending record) */
    return err ? -1 : 0;
}

static void ota_on_abort(void *ctx)
{
    install_abort();
    ota_set_status("aborted");
}

/* ---- GATT access ---- */

static int read_text(struct ble_gatt_access_ctxt *ctxt, const char *s)
{
    return os_mbuf_append(ctxt->om, s, strlen(s)) ? BLE_ATT_ERR_INSUFFICIENT_RES : 0;
}

static int config_write(const char *key, const char *value)
{
    if (!strcmp(key, "cmd")) {
        if (!strcmp(value, "check"))
            updater_kick();
        else if (!strcmp(value, "reboot"))
            reboot_later(500);
        else if (!strcmp(value, "calibrate"))
            model_calibrate_start();  /* next MODEL_CALIB_WINDOWS windows, machine must be healthy */
        else
            return BLE_ATT_ERR_UNLIKELY;
        return 0;
    }
    return config_set(key, value) == ESP_OK ? 0 : BLE_ATT_ERR_UNLIKELY;
}

static int access(uint16_t conn, uint16_t attr, struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    const ble_uuid_t *u = ctxt->chr->uuid;
    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        if (!ble_uuid_cmp(u, &ident_uuid.u))
            return read_text(ctxt, identity_pubkey_pem());
        if (!ble_uuid_cmp(u, &ota_stat_uuid.u))
            return read_text(ctxt, ota_status);
        char buf[220];
        status_text(buf, sizeof buf);
        return read_text(ctxt, buf);
    }
    if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR)
        return BLE_ATT_ERR_UNLIKELY;
    uint8_t buf[520];
    uint16_t len;
    if (ble_hs_mbuf_to_flat(ctxt->om, buf, sizeof buf - 1, &len))
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    if (!ble_uuid_cmp(u, &ota_ctrl_uuid.u))
        return blexfer_ctrl(&xfer, buf, len) == BX_OK ? 0 : BLE_ATT_ERR_UNLIKELY;
    if (!ble_uuid_cmp(u, &ota_data_uuid.u)) {
        int rc = blexfer_data(&xfer, buf, len);
        if (rc == BX_E_OFFSET)
            ota_set_status("aborted: lost data (offset gap)");
        return rc == BX_OK ? 0 : BLE_ATT_ERR_UNLIKELY;
    }
    if (esp_timer_get_time() / 1000000 > CONFIG_APP_BLE_CONFIG_WINDOW_S) {
        ESP_LOGW(TAG, "config write refused: window closed (power-cycle the device)");
        return BLE_ATT_ERR_WRITE_NOT_PERMITTED;
    }
    buf[len] = 0;
    char *eq = strchr((char *)buf, '=');
    if (!eq)
        return BLE_ATT_ERR_UNLIKELY;
    *eq = 0;
    return config_write((char *)buf, eq + 1);
}

static const struct ble_gatt_svc_def services[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &svc_uuid.u,
        .characteristics = (struct ble_gatt_chr_def[]){
            {.uuid = &status_uuid.u, .access_cb = access, .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_NOTIFY,
             .val_handle = &status_handle},
            {.uuid = &config_uuid.u, .access_cb = access, .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC},
            {.uuid = &ident_uuid.u, .access_cb = access, .flags = BLE_GATT_CHR_F_READ},
            {0},
        },
    },
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &ota_svc_uuid.u,
        .characteristics = (struct ble_gatt_chr_def[]){
            {.uuid = &ota_ctrl_uuid.u, .access_cb = access, .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC},
            {.uuid = &ota_data_uuid.u, .access_cb = access,
             .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP | BLE_GATT_CHR_F_WRITE_ENC},
            {.uuid = &ota_stat_uuid.u, .access_cb = access, .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_NOTIFY,
             .val_handle = &ota_stat_handle},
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
        blexfer_ctrl(&xfer, (const uint8_t *)"A", 1);  /* a dropped link ends any transfer in progress */
        advertise();
        break;
    case BLE_GAP_EVENT_ADV_COMPLETE:
        advertise();
        break;
    case BLE_GAP_EVENT_REPEAT_PAIRING: {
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
    blexfer_cb_t cb = {ota_on_manifest, ota_on_data, ota_on_end, ota_on_abort, NULL};
    blexfer_init(&xfer, &cb);
    ESP_ERROR_CHECK(nimble_port_init());
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_NO_IO;  /* Just Works + LE Secure Connections; window limits config */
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

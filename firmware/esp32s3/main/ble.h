/* BLE GATT service "vibe-XXXX" (NimBLE):
 *   status  7b1e0002-5a1d-4f3c-9b8e-3c2a1f0e9d01  read/notify  one status line
 *   config  7b1e0003-5a1d-4f3c-9b8e-3c2a1f0e9d01  write (encrypted link)  "key=value":
 *           ssid, pass, url, id, token, mode=run|collect, cmd=check|reboot
 * Writes are refused after CONFIG_APP_BLE_CONFIG_WINDOW_S from boot: reconfiguring needs a power cycle, i.e.
 * physical access. Tool: tools/provision.py. */
#pragma once

void ble_start(void);
void ble_status_changed(void);

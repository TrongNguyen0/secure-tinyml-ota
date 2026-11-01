/* BLE GATT (NimBLE), device name "vibe-XXXX". UUIDs 7b1e00NN-5a1d-4f3c-9b8e-3c2a1f0e9d01:
 *
 *  service 01  status    02  read/notify   one status line
 *              config    03  write (encrypted link): ssid, pass, url, id, mode=run|collect,
 *                                                     cmd=check|reboot|calibrate
 *              identity  04  read           device public key (PEM) to enroll on the server
 *  service 10  ota ctrl  11  write (enc.)   'B' kind cose_len blob_len | 'E' | 'A'   (core/blexfer.h)
 *              ota data  12  write, with or without response (enc.): u32 offset | bytes
 *              ota stat  13  read/notify    progress / result text
 *
 * Config writes are refused after CONFIG_APP_BLE_CONFIG_WINDOW_S from boot (physical presence). OTA is accepted at
 * any time: the manifest signature, not the link, is what makes an update trustworthy.
 * Tools: tools/provision.py, tools/ble_update.py. */
#pragma once

void ble_start(void);
void ble_status_changed(void);

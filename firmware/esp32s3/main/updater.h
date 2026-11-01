/* Secure update of firmware (ota_0/ota_1 + bootloader rollback) and model (core/store A/B), driven by signed
 * manifests fetched from <server>/artifacts/<class>/{firmware,model}.{txt,sig}. */
#pragma once

#include <stdint.h>

uint32_t app_fw_seq(void);  /* = version.txt of the running image */
void updater_start(void);   /* validates a freshly updated firmware, then checks periodically */
void updater_kick(void);    /* check now (BLE "cmd=check") */

/* Gateway for the STM32 node (firmware/stm32-node: Zephyr + MCUboot): fetches the node's signed manifest, checks
 * it like any other update, then drives MCUboot over SMP on UART1: upload to slot 1, mark "test", reset, and
 * read back whether the node booted the new image and confirmed it (MCUboot reverts an unconfirmed image).
 * Enabled with CONFIG_APP_NODE_ENABLE. */
#pragma once

void node_init(void);
void node_check(void);  /* called by the updater task */

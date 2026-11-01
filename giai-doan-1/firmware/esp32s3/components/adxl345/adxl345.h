/* ADXL345 over 4-wire SPI: 3200 Hz, +-16 g full resolution, FIFO in stream mode with a watermark interrupt. */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#define ADXL345_LSB_G 0.0039f  /* full resolution: 3.9 mg/LSB (same constant as ml/features.py) */
#define ADXL345_ODR_HZ 3200

typedef struct {
    int sclk, mosi, miso, cs, int1;
} adxl345_pins_t;

esp_err_t adxl345_init(const adxl345_pins_t *pins);

/* Waits for the FIFO watermark (or timeout_ms) and drains the FIFO into xyz (max 32 samples).
 * *overrun is set when the FIFO overflowed since the last call, i.e. samples were lost. Returns the count. */
int adxl345_read(int16_t xyz[][3], int max, bool *overrun, uint32_t timeout_ms);

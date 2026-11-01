/* Sampling (ADXL345 3200 Hz) -> sliding window -> features -> model score -> telemetry.
 * In collect mode the raw samples are streamed over the console UART instead (ml/collect.py). */
#pragma once

#include <stdbool.h>

/* Collect-mode frame: A5 5A | u32 seq | u16 n | n x (i16 x, y, z) | u16 sum of the data bytes. Little-endian. */
#define FRAME_MAGIC0 0xA5
#define FRAME_MAGIC1 0x5A

bool sensor_start(bool collect);  /* false if the accelerometer is missing */
bool sensor_ok(void);

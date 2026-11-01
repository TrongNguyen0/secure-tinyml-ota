/* Aggregates scores and reports them to the server every CONFIG_APP_TELEMETRY_INTERVAL_S; update events. */
#pragma once

#include <stddef.h>
#include <stdint.h>

void telemetry_init(void);   /* before anything records */
void telemetry_start(void);  /* reporting task */
/* proc_us: time to compute features + run the model for this window (reported as an average). */
void telemetry_record(float score, float threshold, uint32_t proc_us);
void telemetry_dropped(uint32_t samples);

/* POST /api/v1/events. Returns 1 if the server stored it. */
int telemetry_event(const char *kind, uint32_t seq, const char *result, const char *reason, uint32_t duration_ms);

/* One line for the BLE status characteristic. */
void status_text(char *buf, size_t cap);
void status_set_update(const char *text);

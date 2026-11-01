/* Wi-Fi station and small HTTPS helpers (certificate bundle; plain http only with CONFIG_APP_ALLOW_HTTP). */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void net_start(void);
bool net_wait_connected(uint32_t timeout_ms);
bool net_connected(void);
int net_rssi(void);
bool net_url_allowed(const char *url);

/* Return 0 to continue, nonzero to abort the download. */
typedef int (*net_sink_t)(void *ctx, const uint8_t *data, size_t len);

/* Streams a GET body into sink. Returns the HTTP status, -1 on transport error, -2 if the body exceeds max_len
 * or the sink aborted. The caller still checks length and hash: a short body is not an error here. */
int net_get(const char *url, net_sink_t sink, void *ctx, size_t max_len);
int net_get_buf(const char *url, uint8_t *buf, size_t cap, size_t *len);

/* POST JSON to <server url><path> with the device's id and bearer token. Returns the HTTP status or -1. */
int net_post_json(const char *path, const char *json);

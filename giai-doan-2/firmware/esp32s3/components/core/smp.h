/* SMP (Simple Management Protocol, Zephyr mcumgr) client over a serial line, enough to update an MCUboot node:
 * image upload, image state read/test, reset. Messages: 8-byte header (op, flags, len BE, group BE, seq, id) + CBOR.
 * Serial transport: base64(len BE16 | message | CRC-16/XMODEM BE) in lines of at most 127 bytes, the first starting
 * with 06 09, the following with 04 14, each ending in '\n' (same as smp.packet in Python, cross-checked by tests). */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SMP_LINE_MAX 127
#define SMP_MSG_MAX 1024

enum { SMP_OP_READ = 0, SMP_OP_WRITE = 2 };
enum { SMP_GRP_OS = 0, SMP_GRP_IMAGE = 1 };
enum { SMP_ID_RESET = 5, SMP_ID_STATE = 0, SMP_ID_UPLOAD = 1 };

size_t smp_req_upload(uint8_t *buf, size_t cap, uint8_t seq, uint32_t off, const uint8_t *data, size_t n,
                      uint32_t total, const uint8_t sha256[32]);  /* total + sha only in the first chunk (off 0) */
size_t smp_req_state_read(uint8_t *buf, size_t cap, uint8_t seq);
size_t smp_req_state_test(uint8_t *buf, size_t cap, uint8_t seq, const uint8_t hash[32]);  /* boot it once */
size_t smp_req_reset(uint8_t *buf, size_t cap, uint8_t seq);

/* Serial framing of one message into out (all lines concatenated). Returns the length, 0 if it does not fit. */
size_t smp_frame(const uint8_t *msg, size_t len, uint8_t *out, size_t cap);

typedef struct {
    char b64[SMP_MSG_MAX * 4 / 3 + 8];
    size_t b64_len;
    uint8_t line[SMP_LINE_MAX + 1];
    size_t line_len;
    uint8_t msg[SMP_MSG_MAX];
} smp_rx_t;

void smp_rx_init(smp_rx_t *rx);
/* Feed received bytes one at a time. Returns the message length (> 0, in rx->msg) when one is complete and its CRC
 * matches, 0 while incomplete, -1 when garbage was dropped (console text between frames is normal). */
int smp_rx_feed(smp_rx_t *rx, uint8_t byte);

/* Response parsing (rx->msg). 0 on success. */
int smp_rsp_header(const uint8_t *msg, size_t len, uint8_t *op, uint16_t *group, uint8_t *seq, uint8_t *id);
int smp_rsp_upload(const uint8_t *msg, size_t len, int *rc, uint32_t *off);

typedef struct {
    int slot;
    uint32_t build;  /* last field of "major.minor.revision.build" */
    uint8_t hash[32];
    bool active, confirmed, pending;
} smp_image_t;

int smp_rsp_state(const uint8_t *msg, size_t len, smp_image_t *imgs, int max, int *count);

#include "smp.h"

#include <stdlib.h>
#include <string.h>

#include "cbor.h"
#include "mbedtls/base64.h"

static uint16_t crc16_xmodem(const uint8_t *p, size_t n)
{
    uint16_t crc = 0;
    while (n--) {
        crc ^= (uint16_t)(*p++ << 8);
        for (int i = 0; i < 8; i++)
            crc = crc & 0x8000 ? (uint16_t)(crc << 1 ^ 0x1021) : (uint16_t)(crc << 1);
    }
    return crc;
}

/* Header with SMP version 1, then the CBOR body written by fill(). */
static size_t message(uint8_t *buf, size_t cap, uint8_t op, uint16_t group, uint8_t seq, uint8_t id,
                      void (*fill)(cbor_w_t *, const void *), const void *arg)
{
    cbor_w_t w;
    if (cap < 8)
        return 0;
    cbor_writer(&w, buf + 8, cap - 8);
    fill(&w, arg);
    if (w.err)
        return 0;
    size_t body = cbor_len(&w);
    buf[0] = (uint8_t)(1 << 3 | op);
    buf[1] = 0;
    buf[2] = (uint8_t)(body >> 8);
    buf[3] = (uint8_t)body;
    buf[4] = (uint8_t)(group >> 8);
    buf[5] = (uint8_t)group;
    buf[6] = seq;
    buf[7] = id;
    return 8 + body;
}

typedef struct {
    uint32_t off, total;
    const uint8_t *data, *sha;
    size_t n;
} upload_t;

static void fill_upload(cbor_w_t *w, const void *arg)
{
    const upload_t *u = arg;
    cbor_put_head(w, CBOR_MAP, u->off == 0 ? (u->sha ? 5 : 4) : 2);
    cbor_put_tstr(w, "off");
    cbor_put_uint(w, u->off);
    cbor_put_tstr(w, "data");
    cbor_put_bstr(w, u->data, u->n);
    if (u->off == 0) {
        cbor_put_tstr(w, "image");
        cbor_put_uint(w, 0);
        cbor_put_tstr(w, "len");
        cbor_put_uint(w, u->total);
        if (u->sha) {
            cbor_put_tstr(w, "sha");
            cbor_put_bstr(w, u->sha, 32);
        }
    }
}

size_t smp_req_upload(uint8_t *buf, size_t cap, uint8_t seq, uint32_t off, const uint8_t *data, size_t n,
                      uint32_t total, const uint8_t sha256[32])
{
    upload_t u = {off, total, data, sha256, n};
    return message(buf, cap, SMP_OP_WRITE, SMP_GRP_IMAGE, seq, SMP_ID_UPLOAD, fill_upload, &u);
}

static void fill_empty(cbor_w_t *w, const void *arg) { cbor_put_head(w, CBOR_MAP, 0); }

static void fill_test(cbor_w_t *w, const void *hash)
{
    cbor_put_head(w, CBOR_MAP, 2);
    cbor_put_tstr(w, "hash");
    cbor_put_bstr(w, hash, 32);
    cbor_put_tstr(w, "confirm");
    cbor_put_bool(w, false);
}

size_t smp_req_state_read(uint8_t *buf, size_t cap, uint8_t seq)
{
    return message(buf, cap, SMP_OP_READ, SMP_GRP_IMAGE, seq, SMP_ID_STATE, fill_empty, NULL);
}

size_t smp_req_state_test(uint8_t *buf, size_t cap, uint8_t seq, const uint8_t hash[32])
{
    return message(buf, cap, SMP_OP_WRITE, SMP_GRP_IMAGE, seq, SMP_ID_STATE, fill_test, hash);
}

size_t smp_req_reset(uint8_t *buf, size_t cap, uint8_t seq)
{
    return message(buf, cap, SMP_OP_WRITE, SMP_GRP_OS, seq, SMP_ID_RESET, fill_empty, NULL);
}

size_t smp_frame(const uint8_t *msg, size_t len, uint8_t *out, size_t cap)
{
    uint8_t raw[SMP_MSG_MAX + 4];
    unsigned char b64[sizeof raw * 4 / 3 + 8];
    size_t b64_len, o = 0;
    if (len > SMP_MSG_MAX)
        return 0;
    uint16_t crc = crc16_xmodem(msg, len);
    raw[0] = (uint8_t)((len + 2) >> 8);
    raw[1] = (uint8_t)(len + 2);
    memcpy(raw + 2, msg, len);
    raw[2 + len] = (uint8_t)(crc >> 8);
    raw[3 + len] = (uint8_t)crc;
    if (mbedtls_base64_encode(b64, sizeof b64, &b64_len, raw, len + 4))
        return 0;
    const size_t per_line = (SMP_LINE_MAX - 4) / 4 * 4;
    for (size_t i = 0; i < b64_len; i += per_line) {
        size_t n = b64_len - i < per_line ? b64_len - i : per_line;
        if (cap - o < n + 3)
            return 0;
        out[o++] = i == 0 ? 0x06 : 0x04;
        out[o++] = i == 0 ? 0x09 : 0x14;
        memcpy(out + o, b64 + i, n);
        o += n;
        out[o++] = '\n';
    }
    return o;
}

void smp_rx_init(smp_rx_t *rx) { memset(rx, 0, sizeof *rx); }

/* A complete line: start or continue a frame, and try to decode once enough base64 has arrived. */
static int line_done(smp_rx_t *rx)
{
    uint8_t *l = rx->line;
    size_t n = rx->line_len;
    rx->line_len = 0;
    if (n >= 2 && l[0] == 0x06 && l[1] == 0x09) {
        rx->b64_len = 0;  /* new frame: anything half-received is dropped */
    } else if (!(n >= 2 && l[0] == 0x04 && l[1] == 0x14 && rx->b64_len > 0)) {
        return -1;  /* console text */
    }
    if (rx->b64_len + n - 2 >= sizeof rx->b64) {
        rx->b64_len = 0;
        return -1;
    }
    memcpy(rx->b64 + rx->b64_len, l + 2, n - 2);
    rx->b64_len += n - 2;

    uint8_t raw[SMP_MSG_MAX + 4];
    size_t raw_len;
    if (rx->b64_len % 4)
        return 0;  /* lines carry multiples of 4 characters, except possibly the last: wait */
    if (mbedtls_base64_decode(raw, sizeof raw, &raw_len, (unsigned char *)rx->b64, rx->b64_len)) {
        rx->b64_len = 0;
        return -1;  /* not base64 */
    }
    if (raw_len < 2)
        return 0;
    size_t want = (size_t)(raw[0] << 8 | raw[1]);  /* message + CRC */
    if (want < 8 + 2 || want > SMP_MSG_MAX + 2 || raw_len - 2 > want) {
        rx->b64_len = 0;
        return -1;
    }
    if (raw_len - 2 < want)
        return 0;  /* more lines to come */
    size_t len = want - 2;
    uint16_t crc = (uint16_t)(raw[2 + len] << 8 | raw[3 + len]);
    rx->b64_len = 0;
    if (crc16_xmodem(raw + 2, len) != crc)
        return -1;
    memcpy(rx->msg, raw + 2, len);
    return (int)len;
}

int smp_rx_feed(smp_rx_t *rx, uint8_t byte)
{
    if (byte == '\n')
        return line_done(rx);
    if (rx->line_len < sizeof rx->line)
        rx->line[rx->line_len++] = byte;
    return 0;
}

int smp_rsp_header(const uint8_t *msg, size_t len, uint8_t *op, uint16_t *group, uint8_t *seq, uint8_t *id)
{
    if (len < 8 || (size_t)(msg[2] << 8 | msg[3]) != len - 8)
        return -1;
    *op = msg[0] & 7;
    *group = (uint16_t)(msg[4] << 8 | msg[5]);
    *seq = msg[6];
    *id = msg[7];
    return 0;
}

static bool key_is(const char *k, size_t n, const char *want) { return n == strlen(want) && !memcmp(k, want, n); }

int smp_rsp_upload(const uint8_t *msg, size_t len, int *rc, uint32_t *off)
{
    cbor_r_t r;
    size_t n;
    *rc = 0;
    *off = UINT32_MAX;
    if (len < 8)
        return -1;
    cbor_reader(&r, msg + 8, len - 8);
    if (!cbor_map(&r, &n))
        return -1;
    for (size_t i = 0; i < n; i++) {
        const char *k;
        size_t kl;
        uint64_t v;
        if (!cbor_tstr(&r, &k, &kl))
            return -1;
        if ((key_is(k, kl, "rc") || key_is(k, kl, "off")) && cbor_peek(&r) == CBOR_UINT) {
            if (!cbor_uint(&r, &v))
                return -1;
            if (key_is(k, kl, "rc"))
                *rc = (int)v;
            else
                *off = (uint32_t)v;
        } else if (!cbor_skip(&r)) {
            return -1;
        }
    }
    return cbor_done(&r) && (*rc != 0 || *off != UINT32_MAX) ? 0 : -1;
}

static uint32_t build_of(const char *v, size_t n)
{
    char tmp[32];
    if (n >= sizeof tmp)
        return 0;
    memcpy(tmp, v, n);
    tmp[n] = 0;
    char *last = strrchr(tmp, '.');
    int dots = 0;
    for (size_t i = 0; i < n; i++)
        dots += tmp[i] == '.';
    return dots == 3 && last ? (uint32_t)strtoul(last + 1, NULL, 10) : 0;
}

int smp_rsp_state(const uint8_t *msg, size_t len, smp_image_t *imgs, int max, int *count)
{
    cbor_r_t r;
    size_t n, arr;
    *count = 0;
    if (len < 8)
        return -1;
    cbor_reader(&r, msg + 8, len - 8);
    if (!cbor_map(&r, &n))
        return -1;
    for (size_t i = 0; i < n; i++) {
        const char *k;
        size_t kl;
        if (!cbor_tstr(&r, &k, &kl))
            return -1;
        if (!key_is(k, kl, "images")) {
            if (!cbor_skip(&r))
                return -1;
            continue;
        }
        if (!cbor_array(&r, &arr))
            return -1;
        for (size_t j = 0; j < arr; j++) {
            size_t fields;
            smp_image_t img = {.slot = -1};
            if (!cbor_map(&r, &fields))
                return -1;
            for (size_t f = 0; f < fields; f++) {
                const char *fk, *s;
                size_t fl, sl;
                uint64_t u = 0;
                const uint8_t *h;
                if (!cbor_tstr(&r, &fk, &fl))
                    return -1;
                bool ok = true;
                if (key_is(fk, fl, "slot"))
                    ok = cbor_uint(&r, &u), img.slot = (int)u;
                else if (key_is(fk, fl, "version"))
                    ok = cbor_tstr(&r, &s, &sl), img.build = ok ? build_of(s, sl) : 0;
                else if (key_is(fk, fl, "hash"))
                    ok = cbor_bstr(&r, &h, &sl) && sl == 32 && memcpy(img.hash, h, 32);
                else if (key_is(fk, fl, "active"))
                    ok = cbor_bool(&r, &img.active);
                else if (key_is(fk, fl, "confirmed"))
                    ok = cbor_bool(&r, &img.confirmed);
                else if (key_is(fk, fl, "pending"))
                    ok = cbor_bool(&r, &img.pending);
                else
                    ok = cbor_skip(&r);
                if (!ok)
                    return -1;
            }
            if (*count < max)
                imgs[(*count)++] = img;
        }
    }
    return cbor_done(&r) ? 0 : -1;
}

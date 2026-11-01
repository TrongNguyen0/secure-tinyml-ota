#include "blexfer.h"

#include <string.h>

void blexfer_init(blexfer_t *x, const blexfer_cb_t *cb)
{
    memset(x, 0, sizeof *x);
    x->cb = *cb;
}

static void reset(blexfer_t *x, int abort)
{
    if (abort && (x->state == BX_BLOB || x->state == BX_DONE) && x->cb.on_abort)
        x->cb.on_abort(x->cb.ctx);
    x->state = BX_IDLE;
    x->off = 0;
}

static uint32_t le32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

int blexfer_ctrl(blexfer_t *x, const uint8_t *msg, size_t len)
{
    if (len == 0)
        return BX_E_FORMAT;
    switch (msg[0]) {
    case 'B':
        if (len != 8 || (msg[1] != MF_FIRMWARE && msg[1] != MF_MODEL))
            return BX_E_FORMAT;
        reset(x, 1);  /* a new begin cancels any transfer in progress */
        x->kind = msg[1];
        x->cose_len = (uint16_t)(msg[2] | msg[3] << 8);
        x->blob_len = le32(msg + 4);
        if (x->cose_len == 0 || x->cose_len > MANIFEST_MAX || x->blob_len == 0)
            return BX_E_FORMAT;
        x->state = BX_MANIFEST;
        return BX_OK;
    case 'E': {
        if (x->state != BX_BLOB || x->off != x->cose_len + x->blob_len) {
            reset(x, 1);
            return BX_E_LENGTH;
        }
        x->state = BX_DONE;
        int rc = x->cb.on_end(x->cb.ctx);
        x->state = BX_IDLE;
        x->off = 0;
        return rc ? BX_E_REJECTED : BX_OK;
    }
    case 'A':
        reset(x, 1);
        return BX_OK;
    default:
        return BX_E_FORMAT;
    }
}

int blexfer_data(blexfer_t *x, const uint8_t *msg, size_t len)
{
    if (x->state != BX_MANIFEST && x->state != BX_BLOB)
        return BX_E_STATE;
    if (len < 5)
        return BX_E_FORMAT;
    if (le32(msg) != x->off) {
        reset(x, 1);
        return BX_E_OFFSET;
    }
    const uint8_t *p = msg + 4;
    size_t n = len - 4;
    if (n > (uint64_t)x->cose_len + x->blob_len - x->off) {
        reset(x, 1);
        return BX_E_LENGTH;
    }
    if (x->state == BX_MANIFEST) {
        size_t take = x->cose_len - x->off < n ? x->cose_len - x->off : n;
        memcpy(x->cose + x->off, p, take);
        x->off += (uint32_t)take;
        p += take;
        n -= take;
        if (x->off == x->cose_len) {
            if (x->cb.on_manifest(x->cb.ctx, x->kind, x->cose, x->cose_len, x->blob_len)) {
                reset(x, 0);
                return BX_E_REJECTED;
            }
            x->state = BX_BLOB;
        }
    }
    if (n) {
        if (x->cb.on_data(x->cb.ctx, p, n)) {
            reset(x, 1);
            return BX_E_REJECTED;
        }
        x->off += (uint32_t)n;
    }
    return BX_OK;
}

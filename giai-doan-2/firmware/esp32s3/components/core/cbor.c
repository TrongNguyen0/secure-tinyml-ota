#include "cbor.h"

#include <string.h>

void cbor_reader(cbor_r_t *r, const uint8_t *buf, size_t len)
{
    r->p = buf;
    r->end = buf + len;
    r->err = false;
}

/* Decodes the head of the next item. Fails on indefinite lengths and reserved encodings. */
static bool head(cbor_r_t *r, int *major, uint64_t *val, bool consume)
{
    if (r->err || r->p >= r->end)
        return r->err = true, false;
    const uint8_t *p = r->p;
    *major = *p >> 5;
    unsigned ai = *p++ & 0x1F;
    if (ai < 24) {
        *val = ai;
    } else if (ai <= 27) {
        size_t n = (size_t)1 << (ai - 24);
        if ((size_t)(r->end - p) < n)
            return r->err = true, false;
        *val = 0;
        for (size_t i = 0; i < n; i++)
            *val = *val << 8 | *p++;
    } else {
        return r->err = true, false;  /* 28-30 reserved, 31 indefinite */
    }
    if (consume)
        r->p = p;
    return true;
}

int cbor_peek(const cbor_r_t *r)
{
    cbor_r_t c = *r;
    int major;
    uint64_t v;
    return head(&c, &major, &v, false) ? major : -1;
}

static bool expect(cbor_r_t *r, int want, uint64_t *v)
{
    int major;
    if (!head(r, &major, v, true))
        return false;
    if (major != want)
        return r->err = true, false;
    return true;
}

bool cbor_uint(cbor_r_t *r, uint64_t *v) { return expect(r, CBOR_UINT, v); }

bool cbor_int(cbor_r_t *r, int64_t *v)
{
    int major;
    uint64_t u;
    if (!head(r, &major, &u, true) || (major != CBOR_UINT && major != CBOR_NINT) || u > INT64_MAX)
        return r->err = true, false;
    *v = major == CBOR_UINT ? (int64_t)u : -1 - (int64_t)u;
    return true;
}

static bool str(cbor_r_t *r, int major, const uint8_t **data, size_t *len)
{
    uint64_t n;
    if (!expect(r, major, &n))
        return false;
    if (n > (uint64_t)(r->end - r->p))
        return r->err = true, false;
    *data = r->p;
    *len = (size_t)n;
    r->p += n;
    return true;
}

bool cbor_bstr(cbor_r_t *r, const uint8_t **data, size_t *len) { return str(r, CBOR_BSTR, data, len); }

bool cbor_tstr(cbor_r_t *r, const char **data, size_t *len)
{
    return str(r, CBOR_TSTR, (const uint8_t **)data, len);
}

static bool container(cbor_r_t *r, int major, size_t *n, uint64_t min_bytes_per_item)
{
    uint64_t v;
    if (!expect(r, major, &v))
        return false;
    if (v > (uint64_t)(r->end - r->p) / min_bytes_per_item)  /* cannot fit: avoids huge loop counts */
        return r->err = true, false;
    *n = (size_t)v;
    return true;
}

bool cbor_array(cbor_r_t *r, size_t *n) { return container(r, CBOR_ARRAY, n, 1); }
bool cbor_map(cbor_r_t *r, size_t *n) { return container(r, CBOR_MAP, n, 2); }
bool cbor_tag(cbor_r_t *r, uint64_t *tag) { return expect(r, CBOR_TAG, tag); }

bool cbor_bool(cbor_r_t *r, bool *v)
{
    uint64_t s;
    if (!expect(r, CBOR_SIMPLE, &s) || (s != 20 && s != 21))
        return r->err = true, false;
    *v = s == 21;
    return true;
}

static bool skip(cbor_r_t *r, int depth)
{
    int major;
    uint64_t v;
    if (depth > 8)
        return r->err = true, false;
    cbor_r_t save = *r;
    if (!head(r, &major, &v, true))
        return false;
    switch (major) {
    case CBOR_UINT:
    case CBOR_NINT:
        return true;
    case CBOR_BSTR:
    case CBOR_TSTR: {
        const uint8_t *d;
        size_t n;
        *r = save;
        return str(r, major, &d, &n);
    }
    case CBOR_ARRAY:
    case CBOR_MAP: {
        uint64_t items = major == CBOR_MAP ? v * 2 : v;
        if (v > (uint64_t)(r->end - r->p) || items > (uint64_t)(r->end - r->p))
            return r->err = true, false;
        for (uint64_t i = 0; i < items; i++)
            if (!skip(r, depth + 1))
                return false;
        return true;
    }
    case CBOR_TAG:
        return skip(r, depth + 1);
    default:  /* simple: false/true/null/undefined, and floats (their bytes were consumed as the "value") */
        return true;
    }
}

bool cbor_skip(cbor_r_t *r) { return skip(r, 0); }

void cbor_writer(cbor_w_t *w, uint8_t *buf, size_t cap)
{
    w->p = w->start = buf;
    w->end = buf + cap;
    w->err = false;
}

static void put(cbor_w_t *w, const void *d, size_t n)
{
    if (w->err || (size_t)(w->end - w->p) < n) {
        w->err = true;
        return;
    }
    memcpy(w->p, d, n);
    w->p += n;
}

void cbor_put_head(cbor_w_t *w, int major, uint64_t v)
{
    uint8_t b[9];
    size_t n;
    if (v < 24) {
        b[0] = (uint8_t)(major << 5 | v);
        n = 1;
    } else {
        int bytes = v <= 0xFF ? 1 : v <= 0xFFFF ? 2 : v <= 0xFFFFFFFF ? 4 : 8;
        b[0] = (uint8_t)(major << 5 | (bytes == 1 ? 24 : bytes == 2 ? 25 : bytes == 4 ? 26 : 27));
        for (int i = 0; i < bytes; i++)
            b[1 + i] = (uint8_t)(v >> (8 * (bytes - 1 - i)));
        n = 1 + (size_t)bytes;
    }
    put(w, b, n);
}

void cbor_put_uint(cbor_w_t *w, uint64_t v) { cbor_put_head(w, CBOR_UINT, v); }

void cbor_put_int(cbor_w_t *w, int64_t v)
{
    if (v >= 0)
        cbor_put_head(w, CBOR_UINT, (uint64_t)v);
    else
        cbor_put_head(w, CBOR_NINT, (uint64_t)(-1 - v));
}

void cbor_put_bstr(cbor_w_t *w, const void *data, size_t len)
{
    cbor_put_head(w, CBOR_BSTR, len);
    put(w, data, len);
}

void cbor_put_tstr(cbor_w_t *w, const char *s)
{
    size_t len = strlen(s);
    cbor_put_head(w, CBOR_TSTR, len);
    put(w, s, len);
}

void cbor_put_bool(cbor_w_t *w, bool v) { cbor_put_head(w, CBOR_SIMPLE, v ? 21 : 20); }

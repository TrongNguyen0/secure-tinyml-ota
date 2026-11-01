/* Minimal CBOR (RFC 8949) reader/writer for manifests (COSE), SMP and request signing.
 * Reader: definite lengths only, every length checked against the remaining input, nesting depth limited.
 * Indefinite-length items and unknown simple values are rejected: inputs here are small and machine-made. */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { CBOR_UINT = 0, CBOR_NINT = 1, CBOR_BSTR = 2, CBOR_TSTR = 3, CBOR_ARRAY = 4, CBOR_MAP = 5, CBOR_TAG = 6,
       CBOR_SIMPLE = 7 };

typedef struct {
    const uint8_t *p, *end;
    bool err;  /* sticky: once set, every call fails */
} cbor_r_t;

void cbor_reader(cbor_r_t *r, const uint8_t *buf, size_t len);

/* Type of the next item without consuming it, or -1. */
int cbor_peek(const cbor_r_t *r);

bool cbor_uint(cbor_r_t *r, uint64_t *v);
bool cbor_int(cbor_r_t *r, int64_t *v);  /* major 0 or 1, within int64 */
bool cbor_bstr(cbor_r_t *r, const uint8_t **data, size_t *len);
bool cbor_tstr(cbor_r_t *r, const char **data, size_t *len);  /* not NUL-terminated */
bool cbor_array(cbor_r_t *r, size_t *n);
bool cbor_map(cbor_r_t *r, size_t *n);
bool cbor_tag(cbor_r_t *r, uint64_t *tag);
bool cbor_bool(cbor_r_t *r, bool *v);
bool cbor_skip(cbor_r_t *r);  /* one complete item, any type, max depth 8 */
static inline bool cbor_done(const cbor_r_t *r) { return !r->err && r->p == r->end; }

typedef struct {
    uint8_t *p, *start, *end;
    bool err;  /* sticky overflow */
} cbor_w_t;

void cbor_writer(cbor_w_t *w, uint8_t *buf, size_t cap);
void cbor_put_head(cbor_w_t *w, int major, uint64_t v);
void cbor_put_uint(cbor_w_t *w, uint64_t v);
void cbor_put_int(cbor_w_t *w, int64_t v);
void cbor_put_bstr(cbor_w_t *w, const void *data, size_t len);
void cbor_put_tstr(cbor_w_t *w, const char *s);
void cbor_put_bool(cbor_w_t *w, bool v);
static inline size_t cbor_len(const cbor_w_t *w) { return (size_t)(w->p - w->start); }

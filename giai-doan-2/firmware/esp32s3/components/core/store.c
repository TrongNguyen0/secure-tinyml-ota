#include "store.h"

#include <string.h>

static int slot_ok(const store_hal_t *h, const store_slot_t *s)
{
    if (!s->valid || s->slot > 1 || s->len == 0 || s->len > h->slot_size)
        return 0;
    uint8_t buf[256], hash[32];
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    int ok = mbedtls_sha256_starts(&c, 0) == 0;
    for (uint32_t off = 0; ok && off < s->len; off += sizeof buf) {
        size_t n = s->len - off < sizeof buf ? s->len - off : sizeof buf;
        ok = h->read(h->ctx, s->slot, off, buf, n) == 0 && mbedtls_sha256_update(&c, buf, n) == 0;
    }
    ok = ok && mbedtls_sha256_finish(&c, hash) == 0 && memcmp(hash, s->sha256, 32) == 0;
    mbedtls_sha256_free(&c);
    return ok;
}

int store_active(const store_hal_t *h, store_slot_t *out)
{
    store_state_t st;
    memset(out, 0, sizeof *out);
    if (h->load(h->ctx, &st))
        return -1;
    if (slot_ok(h, &st.active)) {
        *out = st.active;
        return st.active.slot;
    }
    if (slot_ok(h, &st.prev)) {
        *out = st.prev;
        return st.prev.slot;
    }
    return -1;
}

uint32_t store_installed_seq(const store_hal_t *h)
{
    store_state_t st;
    if (h->load(h->ctx, &st))
        return 0;
    uint32_t a = st.active.valid ? st.active.seq : 0, p = st.prev.valid ? st.prev.seq : 0;
    return a > p ? a : p;
}

int store_begin(const store_hal_t *h, store_writer_t *w, const store_slot_t *running, uint32_t len,
                const uint8_t sha256[32])
{
    if (len == 0 || len > h->slot_size)
        return -1;
    memset(w, 0, sizeof *w);
    w->hal = h;
    w->slot = running && running->valid && running->slot == 0 ? 1 : 0;  /* never touch the running slot */
    w->len = len;
    memcpy(w->expect, sha256, 32);
    mbedtls_sha256_init(&w->sha);
    if (mbedtls_sha256_starts(&w->sha, 0) || h->erase(h->ctx, w->slot, len)) {
        mbedtls_sha256_free(&w->sha);
        return -1;
    }
    return 0;
}

int store_write(store_writer_t *w, const void *buf, size_t len)
{
    if (len > w->len - w->written)
        return -1;  /* more data than the manifest announced */
    if (w->hal->write(w->hal->ctx, w->slot, w->written, buf, len) || mbedtls_sha256_update(&w->sha, buf, len))
        return -1;
    w->written += (uint32_t)len;
    return 0;
}

int store_finish(store_writer_t *w)
{
    uint8_t hash[32];
    if (w->hal->flush && w->hal->flush(w->hal->ctx, w->slot)) {
        mbedtls_sha256_free(&w->sha);
        return -1;
    }
    int rc = w->written == w->len && mbedtls_sha256_finish(&w->sha, hash) == 0 && memcmp(hash, w->expect, 32) == 0
                 ? 0 : -1;
    mbedtls_sha256_free(&w->sha);
    return rc;
}

void store_abort(store_writer_t *w)
{
    mbedtls_sha256_free(&w->sha);
}

int store_commit(const store_hal_t *h, const store_writer_t *w, const store_slot_t *running, uint32_t seq,
                 const char *version)
{
    store_state_t st;
    memset(&st, 0, sizeof st);
    if (running && running->valid)
        st.prev = *running;
    st.active.valid = 1;
    st.active.slot = (uint8_t)w->slot;
    st.active.seq = seq;
    st.active.len = w->len;
    memcpy(st.active.sha256, w->expect, 32);
    strncpy(st.active.version, version, sizeof st.active.version - 1);
    return h->save(h->ctx, &st);
}

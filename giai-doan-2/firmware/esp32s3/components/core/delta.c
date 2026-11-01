#include "delta.h"

static int from_read(void *arg, uint8_t *buf, size_t size)
{
    delta_t *d = arg;
    if (size > d->old_size - d->pos)
        return -1;  /* patch refers past the end of the old image: wrong base */
    if (d->read(d->ctx, d->pos, buf, size))
        return -1;
    d->pos += (uint32_t)size;
    return 0;
}

static int from_seek(void *arg, int offset)
{
    delta_t *d = arg;
    int64_t pos = (int64_t)d->pos + offset;
    if (pos < 0 || pos > d->old_size)
        return -1;
    d->pos = (uint32_t)pos;
    return 0;
}

static int to_write(void *arg, const uint8_t *buf, size_t size)
{
    delta_t *d = arg;
    return d->write(d->ctx, buf, size);
}

int delta_begin(delta_t *d, uint32_t old_size, uint32_t patch_size, delta_read_t read, delta_write_t write,
                void *ctx)
{
    d->read = read;
    d->write = write;
    d->ctx = ctx;
    d->pos = 0;
    d->old_size = old_size;
    return detools_apply_patch_init(&d->ap, from_read, from_seek, patch_size, to_write, d);
}

int delta_feed(delta_t *d, const uint8_t *patch, size_t len)
{
    int rc = detools_apply_patch_process(&d->ap, patch, len);
    return rc < 0 ? rc : 0;
}

int delta_finish(delta_t *d) { return detools_apply_patch_finalize(&d->ap); }

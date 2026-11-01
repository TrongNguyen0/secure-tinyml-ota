#include "manifest.h"

#include <ctype.h>
#include <string.h>

#include "cbor.h"
#include "cose.h"

const char *manifest_err(int e)
{
    static const char *names[] = {"ok", "bad_signature", "bad_format", "wrong_type", "wrong_class", "not_newer",
                                  "needs_newer_firmware", "feature_mismatch", "too_large", "secure_version_too_low"};
    return (e >= 0 && e < (int)(sizeof names / sizeof *names)) ? names[e] : "unknown";
}

static bool name(cbor_r_t *r, char *out, size_t cap)
{
    const char *s;
    size_t n;
    if (!cbor_tstr(r, &s, &n) || n == 0 || n >= cap)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)s[i]) && !strchr("._-", s[i]))
            return false;
    memcpy(out, s, n);
    out[n] = 0;
    return true;
}

static bool u32(cbor_r_t *r, uint32_t *out)
{
    uint64_t v;
    if (!cbor_uint(r, &v) || v > UINT32_MAX)
        return false;
    *out = (uint32_t)v;
    return true;
}

static bool hash32(cbor_r_t *r, uint8_t out[32])
{
    const uint8_t *d;
    size_t n;
    if (!cbor_bstr(r, &d, &n) || n != 32)
        return false;
    memcpy(out, d, 32);
    return true;
}

static bool delta(cbor_r_t *r, mf_delta_t *d)
{
    size_t n;
    unsigned seen = 0;
    if (!cbor_map(r, &n))
        return false;
    for (size_t i = 0; i < n; i++) {
        uint64_t k;
        bool ok;
        if (!cbor_uint(r, &k) || k < 1 || k > 4 || (seen & (1u << k)))
            return false;
        seen |= 1u << k;
        switch (k) {
        case 1: ok = hash32(r, d->from_sha256); break;
        case 2: ok = u32(r, &d->from_size); break;
        case 3: ok = u32(r, &d->patch_size); break;
        default: ok = hash32(r, d->patch_sha256);
        }
        if (!ok)
            return false;
    }
    d->present = true;
    return seen == 0x1E && d->from_size > 0 && d->patch_size > 0;
}

enum { K_FORMAT = 1, K_TYPE, K_CLASS, K_SEQ, K_VERSION, K_SIZE, K_SHA, K_MINFW, K_FEAT, K_MAXERR, K_DELTA, K_SECVER };
#define BIT(k) (1u << (k))
#define REQUIRED (BIT(K_FORMAT) | BIT(K_TYPE) | BIT(K_CLASS) | BIT(K_SEQ) | BIT(K_VERSION) | BIT(K_SIZE) | BIT(K_SHA))
#define MODEL_REQUIRED (BIT(K_MINFW) | BIT(K_FEAT) | BIT(K_MAXERR))

static bool parse(const uint8_t *buf, size_t len, manifest_t *m)
{
    cbor_r_t r;
    size_t n;
    unsigned seen = 0;
    memset(m, 0, sizeof *m);
    cbor_reader(&r, buf, len);
    if (!cbor_map(&r, &n))
        return false;
    for (size_t i = 0; i < n; i++) {
        uint64_t k;
        uint32_t v = 0;
        bool ok;
        if (!cbor_uint(&r, &k))
            return false;
        if (k == 0 || k > K_SECVER) {  /* unknown key: authenticated, so skip it */
            if (!cbor_skip(&r))
                return false;
            continue;
        }
        if (seen & BIT(k))
            return false;
        seen |= BIT(k);
        switch (k) {
        case K_FORMAT: ok = u32(&r, &v) && v == 2; break;
        case K_TYPE: ok = u32(&r, &v) && v >= MF_FIRMWARE && v <= MF_NODE, m->type = (mf_type_t)v; break;
        case K_CLASS: ok = name(&r, m->dev_class, sizeof m->dev_class); break;
        case K_SEQ: ok = u32(&r, &m->seq); break;
        case K_VERSION: ok = name(&r, m->version, sizeof m->version); break;
        case K_SIZE: ok = u32(&r, &m->size) && m->size > 0; break;
        case K_SHA: ok = hash32(&r, m->sha256); break;
        case K_MINFW: ok = u32(&r, &m->min_fw_seq); break;
        case K_FEAT: ok = u32(&r, &m->feature_ver); break;
        case K_MAXERR: ok = u32(&r, &v) && v > 0 && v <= 1000000, m->max_err = v / 1e6f; break;
        case K_DELTA: ok = delta(&r, &m->delta); break;
        default: ok = u32(&r, &m->secure_version);  /* K_SECVER */
        }
        if (!ok)
            return false;
    }
    if (!cbor_done(&r) || (seen & REQUIRED) != REQUIRED)
        return false;
    return m->type != MF_MODEL || (seen & MODEL_REQUIRED) == MODEL_REQUIRED;
}

int manifest_verify_parse(const char *pub_pem, const uint8_t *cose, size_t len, manifest_t *out)
{
    const uint8_t *payload;
    size_t plen;
    if (len == 0 || len > MANIFEST_MAX)
        return MF_E_FORMAT;
    int rc = cose_verify_es256(pub_pem, cose, len, &payload, &plen);
    if (rc == -1)
        return MF_E_FORMAT;  /* envelope malformed: nothing to verify */
    if (rc)
        return MF_E_SIG;
    return parse(payload, plen, out) ? MF_OK : MF_E_FORMAT;
}

int manifest_check(const manifest_t *m, mf_type_t want, const char *dev_class, uint32_t installed_seq,
                   uint32_t fw_seq, uint32_t feature_ver, uint32_t max_size, uint32_t min_secure_version)
{
    if (m->type != want)
        return MF_E_TYPE;
    if (strcmp(m->dev_class, dev_class))
        return MF_E_CLASS;
    if (m->seq <= installed_seq)
        return MF_E_OLD;
    if (m->size > max_size)
        return MF_E_SIZE;
    if (want == MF_FIRMWARE && m->secure_version < min_secure_version)
        return MF_E_SECVER;
    if (want == MF_MODEL) {
        if (m->min_fw_seq > fw_seq)
            return MF_E_FW;
        if (m->feature_ver != feature_ver)
            return MF_E_FEAT;
    }
    return MF_OK;
}

#include "manifest.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"

const char *manifest_err(int e)
{
    static const char *names[] = {"ok", "bad_signature", "bad_format", "wrong_type", "wrong_class",
                                  "not_newer", "needs_newer_firmware", "feature_mismatch", "too_large"};
    return (e >= 0 && e < (int)(sizeof names / sizeof *names)) ? names[e] : "unknown";
}

static int verify(const char *pub_pem, const uint8_t *text, size_t len, const uint8_t *sig, size_t sig_len)
{
    uint8_t hash[32];
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    int ok = mbedtls_sha256(text, len, hash, 0) == 0 &&
             mbedtls_pk_parse_public_key(&pk, (const unsigned char *)pub_pem, strlen(pub_pem) + 1) == 0 &&
             mbedtls_pk_can_do(&pk, MBEDTLS_PK_ECKEY) &&
             mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, sizeof hash, sig, sig_len) == 0;
    mbedtls_pk_free(&pk);
    return ok;
}

static int parse_u32(const char *v, uint32_t *out)
{
    if (!isdigit((unsigned char)*v))
        return 0;
    char *end;
    errno = 0;
    unsigned long x = strtoul(v, &end, 10);
    if (*end || errno || x > UINT32_MAX)
        return 0;
    *out = (uint32_t)x;
    return 1;
}

static int parse_name(const char *v, char *out, size_t cap)
{
    size_t n = strlen(v);
    if (n == 0 || n >= cap)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)v[i]) && !strchr("._-", v[i]))
            return 0;
    memcpy(out, v, n + 1);
    return 1;
}

static int parse_hex32(const char *v, uint8_t out[32])
{
    if (strlen(v) != 64)
        return 0;
    for (int i = 0; i < 32; i++) {
        char b[3] = {v[2 * i], v[2 * i + 1], 0};
        if (!isxdigit((unsigned char)b[0]) || !isxdigit((unsigned char)b[1]))
            return 0;
        out[i] = (uint8_t)strtoul(b, NULL, 16);
    }
    return 1;
}

enum { K_FORMAT, K_TYPE, K_CLASS, K_SEQ, K_VERSION, K_SIZE, K_SHA, K_MINFW, K_FEAT, K_MAXERR, K_COUNT };
static const char *keys[K_COUNT] = {"format", "type", "class", "seq", "version", "size",
                                    "sha256", "min_fw_seq", "feature_ver", "max_err"};
#define REQUIRED ((1u << K_FORMAT) | (1u << K_TYPE) | (1u << K_CLASS) | (1u << K_SEQ) | \
                  (1u << K_VERSION) | (1u << K_SIZE) | (1u << K_SHA))

static int parse(char *buf, manifest_t *m)
{
    memset(m, 0, sizeof *m);
    unsigned seen = 0;
    char *save;
    for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        size_t n = strlen(line);
        if (n && line[n - 1] == '\r')
            line[n - 1] = 0;
        if (!*line)
            continue;
        char *eq = strchr(line, '=');
        if (!eq)
            return 0;
        *eq = 0;
        const char *v = eq + 1;
        int k = 0;
        while (k < K_COUNT && strcmp(line, keys[k]))
            k++;
        if (k == K_COUNT)
            continue;  /* unknown keys are allowed: the manifest is already authenticated */
        if (seen & (1u << k))
            return 0;  /* duplicate key */
        seen |= 1u << k;
        uint32_t u;
        int ok;
        switch (k) {
        case K_FORMAT: ok = parse_u32(v, &u) && u == 1; break;
        case K_TYPE:
            ok = 1;
            if (!strcmp(v, "firmware")) m->type = MF_FIRMWARE;
            else if (!strcmp(v, "model")) m->type = MF_MODEL;
            else ok = 0;
            break;
        case K_CLASS: ok = parse_name(v, m->dev_class, sizeof m->dev_class); break;
        case K_SEQ: ok = parse_u32(v, &m->seq); break;
        case K_VERSION: ok = parse_name(v, m->version, sizeof m->version); break;
        case K_SIZE: ok = parse_u32(v, &m->size) && m->size > 0; break;
        case K_SHA: ok = parse_hex32(v, m->sha256); break;
        case K_MINFW: ok = parse_u32(v, &m->min_fw_seq); break;
        case K_FEAT: ok = parse_u32(v, &m->feature_ver); break;
        default: {  /* K_MAXERR */
            char *end;
            m->max_err = strtof(v, &end);
            ok = *v && !*end && isfinite(m->max_err) && m->max_err > 0 && m->max_err <= 1;
        }
        }
        if (!ok)
            return 0;
    }
    if ((seen & REQUIRED) != REQUIRED)
        return 0;
    if (m->type == MF_MODEL && !((seen >> K_FEAT) & 1 && (seen >> K_MAXERR) & 1))
        return 0;
    return 1;
}

int manifest_verify_parse(const char *pub_pem, const uint8_t *text, size_t len,
                          const uint8_t *sig, size_t sig_len, manifest_t *out)
{
    if (len == 0 || len >= MANIFEST_MAX || sig_len == 0 || sig_len > MANIFEST_SIG_MAX)
        return MF_E_FORMAT;
    if (!verify(pub_pem, text, len, sig, sig_len))
        return MF_E_SIG;
    char buf[MANIFEST_MAX];
    memcpy(buf, text, len);
    buf[len] = 0;
    if (strlen(buf) != len)
        return MF_E_FORMAT;  /* embedded NUL */
    return parse(buf, out) ? MF_OK : MF_E_FORMAT;
}

int manifest_check(const manifest_t *m, mf_type_t want, const char *dev_class,
                   uint32_t installed_seq, uint32_t fw_seq, uint32_t feature_ver, uint32_t max_size)
{
    if (m->type != want)
        return MF_E_TYPE;
    if (strcmp(m->dev_class, dev_class))
        return MF_E_CLASS;
    if (m->seq <= installed_seq)
        return MF_E_OLD;
    if (m->size > max_size)
        return MF_E_SIZE;
    if (want == MF_MODEL) {
        if (m->min_fw_seq > fw_seq)
            return MF_E_FW;
        if (m->feature_ver != feature_ver)
            return MF_E_FEAT;
    }
    return MF_OK;
}

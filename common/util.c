#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ADP_GUID_MAX 48

int adp_guid_valid(const char *s)
{
    size_t i, n;
    int hex = 0, dashes = 0;

    if (!s)
        return 0;
    n = strlen(s);
    if (n < 8 || n >= ADP_GUID_MAX)
        return 0;
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (c == '{' || c == '}')
            continue;
        if (c == '-') {
            dashes++;
            continue;
        }
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return 0;
        hex++;
    }
    return hex == 32 && dashes == 4;
}

static int utf8_enc(uint32_t cp, char *out)
{
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    if (cp <= 0x10FFFF) {
        out[0] = (char)(0xF0 | (cp >> 18));
        out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[3] = (char)(0x80 | (cp & 0x3F));
        return 4;
    }
    return 0;
}

static int utf8_next(const char *s, size_t len, size_t *pos, uint32_t *cp)
{
    unsigned char c;
    size_t i = *pos, n;
    uint32_t v;

    if (i >= len)
        return 0;
    c = (unsigned char)s[i];
    if (c < 0x80) {
        *cp = c;
        *pos = i + 1;
        return 1;
    }
    if ((c & 0xE0) == 0xC0) { n = 2; v = c & 0x1F; }
    else if ((c & 0xF0) == 0xE0) { n = 3; v = c & 0x0F; }
    else if ((c & 0xF8) == 0xF0) { n = 4; v = c & 0x07; }
    else { *cp = 0xFFFD; *pos = i + 1; return 1; }
    if (i + n > len) {
        *cp = 0xFFFD;
        *pos = i + 1;
        return 1;
    }
    for (size_t k = 1; k < n; k++) {
        unsigned char cc = (unsigned char)s[i + k];
        if ((cc & 0xC0) != 0x80) {
            *cp = 0xFFFD;
            *pos = i + 1;
            return 1;
        }
        v = (v << 6) | (cc & 0x3F);
    }
    if ((n == 2 && v < 0x80) || (n == 3 && v < 0x800) || (n == 4 && v < 0x10000) || v > 0x10FFFF)
        v = 0xFFFD;
    *cp = v;
    *pos = i + n;
    return 1;
}

int adp_utf16_to_utf8(const uint16_t *src, size_t src_units, char **out, size_t *out_len)
{
    size_t cap = src_units * 4 + 1, used = 0, i = 0;
    char *buf;

    if (!out || !out_len)
        return -1;
    buf = (char *)malloc(cap);
    if (!buf)
        return -1;
    while (i < src_units) {
        uint32_t cp = src[i++];
        if (cp >= 0xD800 && cp <= 0xDBFF && i < src_units && src[i] >= 0xDC00 && src[i] <= 0xDFFF) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (src[i] - 0xDC00);
            i++;
        } else if (cp >= 0xD800 && cp <= 0xDFFF) {
            cp = 0xFFFD;
        }
        if (used + 4 >= cap)
            break;
        used += (size_t)utf8_enc(cp, buf + used);
    }
    buf[used] = '\0';
    *out = buf;
    *out_len = used;
    return 0;
}

int adp_utf8_to_utf16(const char *src, size_t src_bytes, uint16_t **out, size_t *out_units)
{
    size_t cap = src_bytes * 2 + 2, used = 0, pos = 0;
    uint16_t *buf;
    uint32_t cp;

    if (!out || !out_units)
        return -1;
    buf = (uint16_t *)malloc(cap * sizeof(uint16_t));
    if (!buf)
        return -1;
    while (utf8_next(src, src_bytes, &pos, &cp)) {
        if (cp >= 0x10000) {
            cp -= 0x10000;
            buf[used++] = (uint16_t)(0xD800 + (cp >> 10));
            buf[used++] = (uint16_t)(0xDC00 + (cp & 0x3FF));
        } else {
            buf[used++] = (uint16_t)cp;
        }
        if (used + 2 >= cap)
            break;
    }
    buf[used] = 0;
    *out = buf;
    *out_units = used;
    return 0;
}

static char ci_fold(char c)
{
    if (c >= 'A' && c <= 'Z')
        return (char)(c + 32);
    return c;
}

int adp_ci_eq(const char *a, const char *b)
{
    while (*a && *b) {
        if (ci_fold(*a) != ci_fold(*b))
            return 0;
        a++;
        b++;
    }
    return *a == *b;
}

void adp_unique_name(const char *base, adp_exists_fn exists, void *user,
                     char *out, size_t cap)
{
    unsigned n = 1;

    if (!base || !exists || !out || cap == 0)
        return;
    if (!exists(user, base)) {
        snprintf(out, cap, "%s", base);
        return;
    }
    for (;;) {
        char cand[256];
        int cw = snprintf(cand, sizeof(cand), "%s-%u", base, n);
        n++;
        if (cw < 0 || (size_t)cw >= sizeof(cand) || (size_t)cw >= cap || n > 10000) {
            snprintf(out, cap, "%s", base);
            return;
        }
        if (!exists(user, cand)) {
            snprintf(out, cap, "%s", cand);
            return;
        }
    }
}

int adp_dn_endswith(const char *dn, const char *suffix)
{
    size_t ln, ls;

    if (!dn || !suffix)
        return 0;
    ln = strlen(dn);
    ls = strlen(suffix);
    if (ls == 0 || ls > ln)
        return 0;
    if (!adp_ci_eq(dn + (ln - ls), suffix))
        return 0;
    if (ls == ln)
        return 1;
    return dn[ln - ls - 1] == ',';
}

const char *adp_dn_parent(const char *dn)
{
    const char *p;

    if (!dn)
        return NULL;
    p = strchr(dn, ',');
    return p ? p + 1 : NULL;
}

int adp_contains_ci(const char *hay, const char *needle)
{
    size_t nh, nn, i;

    if (!hay || !needle)
        return 0;
    nh = strlen(hay);
    nn = strlen(needle);
    if (nn == 0 || nn > nh)
        return 0;
    for (i = 0; i + nn <= nh; i++) {
        size_t k;
        int ok = 1;
        for (k = 0; k < nn; k++) {
            if (ci_fold(hay[i + k]) != ci_fold(needle[k])) {
                ok = 0;
                break;
            }
        }
        if (ok)
            return 1;
    }
    return 0;
}

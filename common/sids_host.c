#include "sids.h"

#include <stdlib.h>
#include <string.h>

#ifndef _WIN32

int adp_sid_from_string(const char *s, adp_sid *out)
{
    const char *p;
    unsigned long long auth;
    uint32_t subs[15];
    int n = 0, i;
    size_t total;

    if (!s || !out)
        return -1;
    out->bytes = NULL;
    out->len = 0;
    if (s[0] != 'S' || s[1] != '-')
        return -1;
    p = s + 2;
    if (*p++ != '1')
        return -1;
    if (*p++ != '-')
        return -1;
    auth = 0;
    while (*p >= '0' && *p <= '9') {
        auth = auth * 10 + (unsigned long long)(*p - '0');
        if (auth > 0xFFFFFFFFFFFFull)
            return -1;
        p++;
    }
    if (*p == '-') {
        p++;
        for (;;) {
            unsigned long long v = 0;
            if (n >= 15)
                return -1;
            while (*p >= '0' && *p <= '9') {
                v = v * 10 + (unsigned long long)(*p - '0');
                if (v > 0xFFFFFFFFull)
                    return -1;
                p++;
            }
            subs[n++] = (uint32_t)v;
            if (*p != '-')
                break;
            p++;
        }
    }
    if (*p != '\0' || n < 1)
        return -1;
    total = 8 + 4 * (size_t)n;
    out->bytes = (uint8_t *)malloc(total);
    if (!out->bytes)
        return -1;
    out->len = (uint32_t)total;
    out->bytes[0] = 1;
    out->bytes[1] = (uint8_t)n;
    for (i = 0; i < 6; i++)
        out->bytes[2 + i] = (uint8_t)((auth >> (8 * (5 - i))) & 0xFF);
    for (i = 0; i < n; i++) {
        out->bytes[8 + 4 * i] = (uint8_t)(subs[i] & 0xFF);
        out->bytes[8 + 4 * i + 1] = (uint8_t)((subs[i] >> 8) & 0xFF);
        out->bytes[8 + 4 * i + 2] = (uint8_t)((subs[i] >> 16) & 0xFF);
        out->bytes[8 + 4 * i + 3] = (uint8_t)((subs[i] >> 24) & 0xFF);
    }
    return 0;
}

int adp_sid_from_binary(const uint8_t *p, uint32_t len, adp_sid *out)
{
    if (!p || !out || len < 8 || len > 68)
        return -1;
    if (p[0] != 1 || (uint32_t)p[1] * 4 + 8 != len)
        return -1;
    out->bytes = (uint8_t *)malloc(len);
    if (!out->bytes)
        return -1;
    memcpy(out->bytes, p, len);
    out->len = len;
    return 0;
}

int adp_sid_from_domain_rid(const adp_sid *domain, uint32_t rid, adp_sid *out)
{
    unsigned int subs;

    if (!domain || !domain->bytes || !out)
        return -1;
    if (domain->len < 8 || (domain->len - 8) % 4 != 0)
        return -1;
    subs = (domain->len - 8) / 4;
    if (subs >= 15)
        return -1;
    out->len = domain->len + 4;
    out->bytes = (uint8_t *)malloc(out->len);
    if (!out->bytes)
        return -1;
    memcpy(out->bytes, domain->bytes, domain->len);
    out->bytes[1] = (uint8_t)(subs + 1);
    out->bytes[out->len - 4] = (uint8_t)(rid & 0xFF);
    out->bytes[out->len - 3] = (uint8_t)((rid >> 8) & 0xFF);
    out->bytes[out->len - 2] = (uint8_t)((rid >> 16) & 0xFF);
    out->bytes[out->len - 1] = (uint8_t)((rid >> 24) & 0xFF);
    return 0;
}

void adp_sid_free(adp_sid *s)
{
    if (s) {
        free(s->bytes);
        s->bytes = NULL;
        s->len = 0;
    }
}

int adp_sid_equal(const adp_sid *a, const adp_sid *b)
{
    if (!a || !b || a->len != b->len)
        return 0;
    return memcmp(a->bytes, b->bytes, a->len) == 0;
}

void adp_sid_array_free(adp_sid *arr, int n)
{
    int i;

    if (!arr)
        return;
    for (i = 0; i < n; i++)
        adp_sid_free(&arr[i]);
    free(arr);
}

#endif

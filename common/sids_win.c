#include "sids.h"

#include <windows.h>
#include <sddl.h>
#include <stdlib.h>
#include <string.h>

int adp_sid_from_string(const char *s, adp_sid *out)
{
    PSID psid = NULL;
    DWORD len;

    if (!s || !out)
        return -1;
    out->bytes = NULL;
    out->len = 0;
    if (!ConvertStringSidToSidA(s, &psid))
        return -1;
    len = GetSidLengthRequired((UCHAR)(*GetSidSubAuthorityCount(psid)));
    out->bytes = (uint8_t *)malloc(len);
    if (!out->bytes) {
        LocalFree(psid);
        return -1;
    }
    memcpy(out->bytes, psid, len);
    out->len = len;
    LocalFree(psid);
    return 0;
}

int adp_sid_from_binary(const uint8_t *p, uint32_t len, adp_sid *out)
{
    if (!p || !out || len < 8 || len > 68)
        return -1;
    /* structural check: revision 1, subauthority count consistent with
       the buffer length - protects ConvertSidToStringSidA from reading
       past the block on malformed LDAP values (tokenGroups debris) */
    if (p[0] != 1)
        return -1;
    if ((uint32_t)p[1] * 4 + 8 != len)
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

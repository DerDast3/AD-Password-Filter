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
    out->bytes = (uint8_t *)malloc(len);
    if (!out->bytes)
        return -1;
    memcpy(out->bytes, p, len);
    out->len = len;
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

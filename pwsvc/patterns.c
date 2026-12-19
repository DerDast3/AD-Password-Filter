#include <windows.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../common/rex.h"
#include "../common/util.h"
#include "patterns.h"
#include "events.h"
#include "messages.h"

#define ADP_PATTERNS_ROOT L"SOFTWARE\\madeByDast\\ADpassSvc\\patterns"
#define ADP_MAX_PATTERNS 512

typedef struct {
    char group[64];
    char value[64];
    rex_t *re;
} adp_pattern;

struct adp_pattern_set {
    adp_pattern p[ADP_MAX_PATTERNS];
    int n;
};

static void wide_to_utf8(const wchar_t *w, char *out, size_t cap)
{
    size_t i, n = wcslen(w);

    if (n >= cap)
        n = cap - 1;
    for (i = 0; i < n; i++)
        out[i] = (char)(w[i] & 0xFF);
    out[n] = '\0';
}

DWORD adp_patterns_stamp(void)
{
    HKEY k;
    FILETIME ft;
    DWORD stamp = 0;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ADP_PATTERNS_ROOT, 0, KEY_READ, &k) == ERROR_SUCCESS) {
        if (RegQueryInfoKeyW(k, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &ft) == ERROR_SUCCESS)
            stamp = (DWORD)((ft.dwHighDateTime << 16) ^ ft.dwLowDateTime ^ (ft.dwHighDateTime >> 16));
        RegCloseKey(k);
    }
    return stamp;
}

adp_pattern_set *adp_patterns_load(void)
{
    HKEY root = NULL, group_key = NULL;
    adp_pattern_set *set;
    wchar_t gname[64];
    DWORD gname_len;
    int gidx = 0;

    set = (adp_pattern_set *)calloc(1, sizeof(adp_pattern_set));
    if (!set)
        return NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ADP_PATTERNS_ROOT, 0, KEY_READ, &root) != ERROR_SUCCESS)
        return set;
    while (gidx < 128) {
        gname_len = 64;
        if (RegEnumKeyExW(root, gidx, gname, &gname_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
            break;
        wchar_t vname[64];
        DWORD vname_len, vidx = 0;
        char g8[64];

        gidx++;
        wide_to_utf8(gname, g8, sizeof(g8));
        if (RegOpenKeyExW(root, gname, 0, KEY_READ, &group_key) == ERROR_SUCCESS) {
            while (vidx < 128) {
                vname_len = 64;
                if (RegEnumValueW(group_key, vidx, vname, &vname_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                    break;
                BYTE data[1024];
                DWORD size = sizeof(data), type;

                vidx++;
                if (RegQueryValueExW(group_key, vname, NULL, &type, data, &size) == ERROR_SUCCESS &&
                    (type == REG_SZ || type == REG_EXPAND_SZ) && size >= 2) {
                    wchar_t *wre = (wchar_t *)data;
                    char re8[512], v8[64];
                    rex_t *re;
                    size_t i, n = size / sizeof(wchar_t);

                    if (n > 0 && wre[n - 1] == 0)
                        n--;
                    if (n >= 512)
                        n = 511;
                    for (i = 0; i < n; i++)
                        re8[i] = (char)(wre[i] & 0xFF);
                    re8[n] = '\0';
                    wide_to_utf8(vname, v8, sizeof(v8));
                    re = rex_compile(re8, REX_NOCASE, NULL, 0);
                    if (!re) {
                        wchar_t msg[256];
                        _snwprintf(msg, 256, L"group '%s', value '%s': regex error", gname, vname);
                        adp_events_log(EVENTLOG_WARNING_TYPE, ADP_MSG_PATTERNS, msg, NULL, NULL);
                        continue;
                    }
                    if (set->n < ADP_MAX_PATTERNS) {
                        snprintf(set->p[set->n].group, sizeof(set->p[set->n].group), "%s", g8);
                        snprintf(set->p[set->n].value, sizeof(set->p[set->n].value), "%s", v8);
                        set->p[set->n].re = re;
                        set->n++;
                    } else {
                        rex_free(re);
                    }
                }
            }
            RegCloseKey(group_key);
        }
    }
    RegCloseKey(root);
    return set;
}

int adp_patterns_check(adp_pattern_set *set, const char *group, const char *pwd_utf8, const char **matched_value)
{
    int i;

    if (!set || !group || !pwd_utf8)
        return 0;
    for (i = 0; i < set->n; i++) {
        if (adp_ci_eq(set->p[i].group, group)) {
            if (rex_search(set->p[i].re, pwd_utf8, (int)strlen(pwd_utf8))) {
                if (matched_value)
                    *matched_value = set->p[i].value;
                return 1;
            }
        }
    }
    return 0;
}

void adp_patterns_free(adp_pattern_set *set)
{
    int i;

    if (!set)
        return;
    for (i = 0; i < set->n; i++)
        rex_free(set->p[i].re);
    free(set);
}

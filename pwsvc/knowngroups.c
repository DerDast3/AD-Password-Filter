#include <windows.h>
#include <sddl.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../common/sids.h"
#include "../common/util.h"
#include "knowngroups.h"
#include "adquery.h"
#include "events.h"
#include "messages.h"

#define KG_ROOT L"SOFTWARE\\madeByDast\\ADpassSvc\\KnownGroups"
#define KG_CFG_ROOT L"SOFTWARE\\madeByDast\\ADpassSvc"
#define KG_MAX 64
#define KG_CACHE_VALUE L"DomainSid"

typedef struct {
    char alias[64];
    int is_rid;
    uint32_t rid;
    adp_sid sid;
} kg_entry;

static kg_entry g_entries[KG_MAX];
static int g_count = 0;
static adp_sid g_domain_sid;
static int g_domain_ok = 0;
static DWORD g_stamp = 0;

typedef struct {
    const char *name;
    const char *value;
} kg_seed;

static const kg_seed kg_builtin[] = {
    { "Domain Admins", "512" },
    { "Domain Users", "513" },
    { "Domain Guests", "514" },
    { "Domain Computers", "515" },
    { "Domain Controllers", "516" },
    { "Schema Admins", "518" },
    { "Enterprise Admins", "519" },
    { "Group Policy Creator Owners", "520" },
    { "Read-Only Domain Controllers", "521" },
    { "Administrators", "S-1-5-32-544" },
    { "Users", "S-1-5-32-545" },
    { "Guests", "S-1-5-32-546" },
    { "Account Operators", "S-1-5-32-548" },
    { "Server Operators", "S-1-5-32-549" },
    { "Print Operators", "S-1-5-32-550" },
    { "Backup Operators", "S-1-5-32-551" },
};

static void wide_to_utf8kg(const wchar_t *w, char *out, size_t cap)
{
    size_t i, n = wcslen(w);

    if (n >= cap)
        n = cap - 1;
    for (i = 0; i < n; i++)
        out[i] = (char)(w[i] & 0xFF);
    out[n] = '\0';
}

static void kg_seed_registry(void)
{
    HKEY root = NULL, sub = NULL;
    DWORD disp;
    size_t i;

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, KG_CFG_ROOT, 0, NULL,
                        REG_OPTION_NON_VOLATILE, KEY_CREATE_SUB_KEY, NULL, &root, &disp) != ERROR_SUCCESS)
        return;
    if (RegCreateKeyExW(root, L"KnownGroups", 0, NULL,
                        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE | KEY_QUERY_VALUE, NULL, &sub, &disp) == ERROR_SUCCESS) {
        for (i = 0; i < sizeof(kg_builtin) / sizeof(kg_builtin[0]); i++) {
            wchar_t wname[64], wvalue[128];
            size_t k, n;

            n = strlen(kg_builtin[i].name);
            for (k = 0; k < n && k < 63; k++)
                wname[k] = (wchar_t)(unsigned char)kg_builtin[i].name[k];
            wname[k] = 0;
            n = strlen(kg_builtin[i].value);
            for (k = 0; k < n && k < 127; k++)
                wvalue[k] = (wchar_t)(unsigned char)kg_builtin[i].value[k];
            wvalue[k] = 0;

            if (RegQueryValueExW(sub, wname, NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND)
                RegSetValueExW(sub, wname, 0, REG_SZ, (const BYTE *)wvalue, (DWORD)((n + 1) * sizeof(wchar_t)));
        }
        RegCloseKey(sub);
    }
    RegCloseKey(root);
}

static void kg_free_entries(void)
{
    int i;

    for (i = 0; i < g_count; i++)
        adp_sid_free(&g_entries[i].sid);
    g_count = 0;
}

static DWORD kg_read_stamp(void)
{
    HKEY root, k;
    FILETIME ft;
    DWORD stamp = 0;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, KG_CFG_ROOT, 0, KEY_READ, &root) == ERROR_SUCCESS) {
        if (RegOpenKeyExW(root, L"KnownGroups", 0, KEY_READ, &k) == ERROR_SUCCESS) {
            if (RegQueryInfoKeyW(k, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &ft) == ERROR_SUCCESS)
                stamp = (DWORD)((ft.dwHighDateTime << 16) ^ ft.dwLowDateTime ^ (ft.dwHighDateTime >> 16));
            RegCloseKey(k);
        }
        RegCloseKey(root);
    }
    return stamp;
}

static void kg_load(void)
{
    HKEY root = NULL, sub = NULL;
    wchar_t name[64];
    DWORD name_len, size, type;
    int idx = 0;

    kg_free_entries();
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, KG_CFG_ROOT, 0, KEY_READ, &root) != ERROR_SUCCESS)
        return;
    if (RegOpenKeyExW(root, L"KnownGroups", 0, KEY_READ, &sub) == ERROR_SUCCESS) {
        while (g_count < KG_MAX) {
            BYTE data[256];
            wchar_t vwide[128];
            char a8[64], v8[128];
            size_t i, n;
            uint32_t rid;
            adp_sid parsed;

            name_len = 64;
            if (RegEnumValueW(sub, idx, name, &name_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            idx++;
            size = sizeof(data);
            if (RegQueryValueExW(sub, name, NULL, &type, data, &size) != ERROR_SUCCESS)
                continue;
            if ((type != REG_SZ && type != REG_EXPAND_SZ) || size < 2 || name[0] == 0)
                continue;
            wide_to_utf8kg(name, a8, sizeof(a8));
            {
                wchar_t *w = (wchar_t *)data;
                n = size / sizeof(wchar_t);
                if (n > 0 && w[n - 1] == 0)
                    n--;
                if (n >= 128)
                    n = 127;
                for (i = 0; i < n; i++)
                    vwide[i] = w[i];
                vwide[n] = 0;
            }
            wide_to_utf8kg(vwide, v8, sizeof(v8));

            if (kg_is_rid_string(v8, &rid)) {
                if (!g_domain_ok) {
                    wchar_t msg[256];
                    _snwprintf(msg, 256, L"alias '%s' uses a RID but the domain SID is unavailable - entry skipped", name);
                    adp_events_log(EVENTLOG_WARNING_TYPE, ADP_MSG_INTERNAL, msg, NULL, NULL);
                    continue;
                }
                snprintf(g_entries[g_count].alias, sizeof(g_entries[g_count].alias), "%s", a8);
                g_entries[g_count].is_rid = 1;
                g_entries[g_count].rid = rid;
                memset(&g_entries[g_count].sid, 0, sizeof(adp_sid));
                g_count++;
            } else if (adp_sid_from_string(v8, &parsed) == 0) {
                snprintf(g_entries[g_count].alias, sizeof(g_entries[g_count].alias), "%s", a8);
                g_entries[g_count].is_rid = 0;
                g_entries[g_count].rid = 0;
                g_entries[g_count].sid = parsed;
                g_count++;
            } else {
                wchar_t msg[256];
                _snwprintf(msg, 256, L"alias '%s' has an invalid value (neither RID nor SID) - entry skipped", name);
                adp_events_log(EVENTLOG_WARNING_TYPE, ADP_MSG_INTERNAL, msg, NULL, NULL);
            }
        }
        RegCloseKey(sub);
    }
    RegCloseKey(root);
}

int kg_maybe_reload(void)
{
    DWORD stamp = kg_read_stamp();

    if (stamp == g_stamp)
        return 0;
    g_stamp = stamp;
    kg_load();
    {
        wchar_t count[16];
        _snwprintf(count, 16, L"%d", g_count);
        adp_events_log(EVENTLOG_INFORMATION_TYPE, ADP_MSG_KNOWNGROUPS, count, NULL, NULL);
    }
    return 1;
}

int kg_resolve_alias(const char *alias, adp_sid *out)
{
    int i;

    if (!alias || !out)
        return -1;
    for (i = 0; i < g_count; i++) {
        if (adp_ci_eq(g_entries[i].alias, alias)) {
            if (g_entries[i].is_rid) {
                if (!g_domain_ok)
                    return -1;
                return adp_sid_from_domain_rid(&g_domain_sid, g_entries[i].rid, out);
            }
            return adp_sid_from_binary(g_entries[i].sid.bytes, g_entries[i].sid.len, out);
        }
    }
    return -1;
}

int kg_is_rid_string(const char *s, uint32_t *rid)
{
    unsigned long long v = 0;

    if (!s || !*s || !rid)
        return 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return 0;
        v = v * 10ull + (unsigned long long)(*s - '0');
        if (v > 0xFFFFFFFFull)
            return 0;
    }
    *rid = (uint32_t)v;
    return 1;
}

void kg_init(void)
{
    LPSTR s = NULL;
    HKEY cache = NULL;
    DWORD disp;

    kg_seed_registry();

    g_domain_ok = (adq_domain_sid(&g_domain_sid) == 0);
    if (g_domain_ok && ConvertSidToStringSidA((PSID)g_domain_sid.bytes, &s)) {
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, KG_CFG_ROOT L"\\Cache", 0, NULL,
                            REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &cache, &disp) == ERROR_SUCCESS) {
            wchar_t w[128];
            size_t i, n = strlen(s);
            for (i = 0; i < n && i < 127; i++)
                w[i] = (wchar_t)(unsigned char)s[i];
            w[i] = 0;
            RegSetValueExW(cache, KG_CACHE_VALUE, 0, REG_SZ, (const BYTE *)w, (DWORD)((i + 1) * sizeof(wchar_t)));
            RegCloseKey(cache);
        }
        LocalFree(s);
    }

    g_stamp = kg_read_stamp();
    kg_load();
}

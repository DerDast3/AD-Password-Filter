#include <windows.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../common/util.h"
#include "cache.h"
#include "adquery.h"
#include "events.h"
#include "messages.h"

#define ADP_CACHE_SUBKEY L"Cache\\Ou\\"
#define ADP_EPOCH_VALUE L"Epoch"
#define ADP_DN_VALUE L"Dn"
#define ADP_RESOLVED_VALUE L"ResolvedAt"
#define ADP_MAX_GUID 48
#define ADP_MAX_ENTRIES 512

typedef struct {
    char guid[ADP_MAX_GUID];
    char *dn;
    time_t resolved_at;
} cache_entry;

static cache_entry g_entries[ADP_MAX_ENTRIES];
static int g_count = 0;
static CRITICAL_SECTION g_lock;
static int g_lock_init = 0;
static uint32_t g_refresh_sec = 900;
static time_t g_epoch = 0;
static volatile LONG g_refreshing = 0;

static const wchar_t *cache_root_key(void)
{
    return L"SOFTWARE\\madeByDast\\ADpassSvc";
}

static int valid_guid(const char *g)
{
    size_t i, n;
    int hex = 0, dashes = 0;

    if (!g)
        return 0;
    n = strlen(g);
    if (n < 8 || n >= ADP_MAX_GUID)
        return 0;
    for (i = 0; i < n; i++) {
        char c = g[i];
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

static HKEY open_config_key(REGSAM access)
{
    HKEY k = NULL;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, cache_root_key(), 0, access, &k) != ERROR_SUCCESS)
        return NULL;
    return k;
}

static cache_entry *entry_find(const char *guid)
{
    int i;

    for (i = 0; i < g_count; i++)
        if (adp_ci_eq(g_entries[i].guid, guid))
            return &g_entries[i];
    return NULL;
}

static int guid_to_wpath(const char *guid, wchar_t *out, size_t out_cap)
{
    size_t i, n = strlen(guid);

    if (n + wcslen(ADP_CACHE_SUBKEY) + 1 > out_cap)
        return -1;
    wcscpy(out, ADP_CACHE_SUBKEY);
    for (i = 0; i < n; i++)
        out[wcslen(ADP_CACHE_SUBKEY) + i] = (wchar_t)(unsigned char)guid[i];
    out[wcslen(ADP_CACHE_SUBKEY) + n] = 0;
    return 0;
}

static void cache_persist(const char *guid, const char *dn)
{
    HKEY root, sub;
    wchar_t path[128];
    DWORD t = (DWORD)time(NULL);

    root = open_config_key(KEY_CREATE_SUB_KEY);
    if (!root)
        return;
    if (guid_to_wpath(guid, path, 128) == 0 &&
        RegCreateKeyExW(root, path, 0, NULL, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &sub, NULL) == ERROR_SUCCESS) {
        wchar_t wdn[2048];
        size_t i, n = strlen(dn);
        if (n >= 2048)
            n = 2047;
        for (i = 0; i < n; i++)
            wdn[i] = (wchar_t)(unsigned char)dn[i];
        wdn[n] = 0;
        RegSetValueExW(sub, ADP_DN_VALUE, 0, REG_SZ, (const BYTE *)wdn, (DWORD)((n + 1) * sizeof(wchar_t)));
        RegSetValueExW(sub, ADP_RESOLVED_VALUE, 0, REG_DWORD, (const BYTE *)&t, sizeof(DWORD));
        RegCloseKey(sub);
    }
    RegCloseKey(root);
}

static void entry_store(const char *guid, const char *dn, int persist)
{
    cache_entry *e;

    if (!valid_guid(guid) || !dn)
        return;
    EnterCriticalSection(&g_lock);
    e = entry_find(guid);
    if (!e) {
        if (g_count >= ADP_MAX_ENTRIES) {
            LeaveCriticalSection(&g_lock);
            return;
        }
        e = &g_entries[g_count++];
        snprintf(e->guid, ADP_MAX_GUID, "%s", guid);
    }
    free(e->dn);
    e->dn = strdup(dn);
    e->resolved_at = time(NULL);
    g_epoch = e->resolved_at;
    LeaveCriticalSection(&g_lock);
    if (persist)
        cache_persist(guid, dn);
}

static void cache_load_from_registry(void)
{
    HKEY root, sub;
    wchar_t name[64];
    DWORD name_len, idx = 0;

    root = open_config_key(KEY_READ);
    if (!root)
        return;
    if (RegOpenKeyExW(root, L"Cache", 0, KEY_READ, &sub) == ERROR_SUCCESS) {
        DWORD epoch = 0, size = sizeof(DWORD), type;
        if (RegQueryValueExW(sub, ADP_EPOCH_VALUE, NULL, &type, (BYTE *)&epoch, &size) == ERROR_SUCCESS && type == REG_DWORD)
            g_epoch = (time_t)epoch;
        RegCloseKey(sub);
    }
    if (RegOpenKeyExW(root, L"Cache\\Ou", 0, KEY_READ, &sub) == ERROR_SUCCESS) {
        while (idx < ADP_MAX_ENTRIES) {
            HKEY e;

            name_len = 64;
            if (RegEnumKeyExW(sub, idx, name, &name_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            idx++;
            if (RegOpenKeyExW(sub, name, 0, KEY_READ, &e) == ERROR_SUCCESS) {
                wchar_t dn[2048];
                DWORD size = sizeof(dn), type;
                if (RegQueryValueExW(e, ADP_DN_VALUE, NULL, &type, (BYTE *)dn, &size) == ERROR_SUCCESS && type == REG_SZ) {
                    char adn[2048];
                    size_t k;
                    for (k = 0; k < 2047 && dn[k]; k++)
                        adn[k] = (char)(dn[k] & 0xFF);
                    adn[k] = '\0';
                    entry_store(name[0] ? adn : NULL, adn, 0);
                }
                RegCloseKey(e);
            }
        }
        RegCloseKey(sub);
    }
    RegCloseKey(root);
}

static DWORD WINAPI refresh_thread(LPVOID arg)
{
    int i;

    (void)arg;
    EnterCriticalSection(&g_lock);
    for (i = 0; i < g_count; i++) {
        char *dn = NULL;
        if (adq_dn_from_guid(g_entries[i].guid, &dn) == 0 && dn) {
            free(g_entries[i].dn);
            g_entries[i].dn = dn;
            g_entries[i].resolved_at = time(NULL);
            cache_persist(g_entries[i].guid, dn);
        }
    }
    g_epoch = time(NULL);
    LeaveCriticalSection(&g_lock);
    {
        HKEY root = open_config_key(KEY_SET_VALUE);
        DWORD t = (DWORD)g_epoch;
        if (root) {
            RegSetValueExW(root, ADP_EPOCH_VALUE, 0, REG_DWORD, (const BYTE *)&t, sizeof(DWORD));
            RegCloseKey(root);
        }
    }
    InterlockedExchange(&g_refreshing, 0);
    return 0;
}

void adp_cache_init(uint32_t refresh_sec)
{
    if (!g_lock_init) {
        InitializeCriticalSection(&g_lock);
        g_lock_init = 1;
    }
    g_refresh_sec = refresh_sec ? refresh_sec : 900;
    cache_load_from_registry();
}

const char *adp_cache_resolve(const char *guid)
{
    cache_entry *e;

    if (!valid_guid(guid))
        return NULL;
    EnterCriticalSection(&g_lock);
    e = entry_find(guid);
    if (e && e->dn) {
        const char *dn = e->dn;
        LeaveCriticalSection(&g_lock);
        return dn;
    }
    LeaveCriticalSection(&g_lock);

    {
        char *dn = NULL;
        if (adq_dn_from_guid(guid, &dn) == 0 && dn) {
            entry_store(guid, dn, 1);
            return dn;
        }
    }
    return NULL;
}

void adp_cache_maybe_refresh(void)
{
    time_t now = time(NULL);

    if (g_epoch != 0 && (uint32_t)(now - g_epoch) < g_refresh_sec)
        return;
    if (InterlockedCompareExchange(&g_refreshing, 1, 0) != 0)
        return;
    if (!CreateThread(NULL, 0, refresh_thread, NULL, 0, NULL))
        InterlockedExchange(&g_refreshing, 0);
}

void adp_cache_shutdown(void)
{
    int i;

    if (!g_lock_init)
        return;
    EnterCriticalSection(&g_lock);
    for (i = 0; i < g_count; i++) {
        free(g_entries[i].dn);
        g_entries[i].dn = NULL;
    }
    g_count = 0;
    LeaveCriticalSection(&g_lock);
    DeleteCriticalSection(&g_lock);
    g_lock_init = 0;
}

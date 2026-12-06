#include <windows.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../common/util.h"
#include "knownou.h"
#include "events.h"
#include "messages.h"

#define OU_ROOT L"SOFTWARE\\madeByDast\\ADpassSvc"
#define OU_CFG_KEY L"SOFTWARE\\madeByDast\\ADpassSvc\\KnownOUs"
#define OU_MAX 64
#define OU_GUID_MAX 48

typedef struct {
    char name[64];
    char guid[OU_GUID_MAX];
} ou_entry;

static ou_entry g_entries[OU_MAX];
static int g_count = 0;
static DWORD g_stamp = 0;

static void wide_to_utf8ou(const wchar_t *w, char *out, size_t cap)
{
    size_t i, n = wcslen(w);

    if (n >= cap)
        n = cap - 1;
    for (i = 0; i < n; i++)
        out[i] = (char)(w[i] & 0xFF);
    out[n] = '\0';
}

static DWORD ou_read_stamp(void)
{
    HKEY root, k;
    FILETIME ft;
    DWORD stamp = 0;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, OU_ROOT, 0, KEY_READ, &root) == ERROR_SUCCESS) {
        if (RegOpenKeyExW(root, L"KnownOUs", 0, KEY_READ, &k) == ERROR_SUCCESS) {
            if (RegQueryInfoKeyW(k, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &ft) == ERROR_SUCCESS)
                stamp = (DWORD)((ft.dwHighDateTime << 16) ^ ft.dwLowDateTime ^ (ft.dwHighDateTime >> 16));
            RegCloseKey(k);
        }
        RegCloseKey(root);
    }
    return stamp;
}

static void ou_load(void)
{
    HKEY root = NULL, sub = NULL;
    wchar_t name[64];
    DWORD name_len, size, type;
    int idx = 0;

    g_count = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, OU_ROOT, 0, KEY_READ, &root) != ERROR_SUCCESS)
        return;
    if (RegOpenKeyExW(root, L"KnownOUs", 0, KEY_READ, &sub) == ERROR_SUCCESS) {
        while (g_count < OU_MAX) {
            BYTE data[256];
            wchar_t vwide[128];
            char n8[64], v8[128];
            size_t i, n;

            name_len = 64;
            if (RegEnumValueW(sub, idx, name, &name_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            idx++;
            size = sizeof(data);
            if (RegQueryValueExW(sub, name, NULL, &type, data, &size) != ERROR_SUCCESS)
                continue;
            if ((type != REG_SZ && type != REG_EXPAND_SZ) || size < 2 || name[0] == 0)
                continue;
            wide_to_utf8ou(name, n8, sizeof(n8));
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
            wide_to_utf8ou(vwide, v8, sizeof(v8));

            if (adp_guid_valid(v8)) {
                size_t vn = strlen(v8);
                if (vn >= sizeof(g_entries[g_count].guid))
                    vn = sizeof(g_entries[g_count].guid) - 1;
                snprintf(g_entries[g_count].name, sizeof(g_entries[g_count].name), "%s", n8);
                memcpy(g_entries[g_count].guid, v8, vn);
                g_entries[g_count].guid[vn] = '\0';
                g_count++;
            } else {
                wchar_t msg[256];
                _snwprintf(msg, 256, L"known OU '%s' has an invalid GUID value - entry skipped", name);
                adp_events_log(EVENTLOG_WARNING_TYPE, ADP_MSG_INTERNAL, msg, NULL, NULL);
            }
        }
        RegCloseKey(sub);
    }
    RegCloseKey(root);
}

int ou_maybe_reload(void)
{
    DWORD stamp = ou_read_stamp();

    if (stamp == g_stamp)
        return 0;
    g_stamp = stamp;
    ou_load();
    {
        wchar_t count[16];
        _snwprintf(count, 16, L"%d", g_count);
        adp_events_log(EVENTLOG_INFORMATION_TYPE, ADP_MSG_KNOWNOU, count, NULL, NULL);
    }
    return 1;
}

int ou_resolve(const char *name, const char **guid_out)
{
    int i;

    if (!name || !guid_out)
        return -1;
    for (i = 0; i < g_count; i++) {
        if (adp_ci_eq(g_entries[i].name, name)) {
            *guid_out = g_entries[i].guid;
            return 0;
        }
    }
    return -1;
}

void ou_init(void)
{
    g_stamp = ou_read_stamp();
    ou_load();
}

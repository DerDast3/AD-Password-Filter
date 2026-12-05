#include <windows.h>

#include <stdio.h>
#include <stdlib.h>

#include "events.h"

#define ADP_EVENT_SOURCE L"ADpassSvc"
#define ADP_EVENTLOG_KEY L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\ADpassSvc"

static HANDLE g_source = NULL;

void adp_events_init(void)
{
    HKEY key;
    wchar_t path[MAX_PATH];
    DWORD types = EVENTLOG_ERROR_TYPE | EVENTLOG_WARNING_TYPE | EVENTLOG_INFORMATION_TYPE;

    if (!RegCreateKeyExW(HKEY_LOCAL_MACHINE, ADP_EVENTLOG_KEY, 0, NULL,
                         REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &key, NULL)) {
        if (GetModuleFileNameW(NULL, path, MAX_PATH)) {
            RegSetValueExW(key, L"EventMessageFile", 0, REG_EXPAND_SZ,
                           (const BYTE *)path, (DWORD)((wcslen(path) + 1) * sizeof(wchar_t)));
        }
        RegSetValueExW(key, L"TypesSupported", 0, REG_DWORD, (const BYTE *)&types, sizeof(DWORD));
        RegCloseKey(key);
    }
    g_source = RegisterEventSourceW(NULL, ADP_EVENT_SOURCE);
}

void adp_events_log(WORD type, DWORD event_id, const wchar_t *a, const wchar_t *b, const wchar_t *c)
{
    const wchar_t *strings[3];
    WORD n = 0;

    if (!g_source)
        return;
    if (a)
        strings[n++] = a;
    if (b)
        strings[n++] = b;
    if (c)
        strings[n++] = c;
    ReportEventW(g_source, type, 0, event_id, NULL, n, 0, strings, NULL);
}

void adp_events_shutdown(void)
{
    if (g_source) {
        DeregisterEventSource(g_source);
        g_source = NULL;
    }
}

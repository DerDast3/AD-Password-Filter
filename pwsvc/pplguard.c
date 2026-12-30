#include <windows.h>
#include <winevt.h>
#include <tlhelp32.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "events.h"
#include "messages.h"
#include "pplguard.h"

#define ADP_FILTER_TOKEN L"dastsPwdFilter"
#define ADP_LSA_KEY L"SYSTEM\\CurrentControlSet\\Control\\Lsa"
#define ADP_LSA_VALUE L"Notification Packages"
#define ADP_DLL_MARKER L"dastsPwdFilter initialized (password filter loaded)"

static int entry_is_token(const wchar_t *s)
{
    size_t n;
    size_t tn = wcslen(ADP_FILTER_TOKEN);

    while (*s == L' ' || *s == L'\t')
        s++;
    n = wcslen(s);
    while (n && (s[n - 1] == L' ' || s[n - 1] == L'\t'))
        n--;
    return n == tn && _wcsnicmp(s, ADP_FILTER_TOKEN, tn) == 0;
}

static int filetime_ull(const FILETIME *ft, ULONGLONG *out)
{
    ULARGE_INTEGER v;

    v.LowPart = ft->dwLowDateTime;
    v.HighPart = ft->dwHighDateTime;
    *out = v.QuadPart;
    return 1;
}

static int boot_cutoff(ULONGLONG *cutoff)
{
    FILETIME now;
    ULARGE_INTEGER now_ull;
    ULONGLONG uptime;

    GetSystemTimeAsFileTime(&now);
    if (!filetime_ull(&now, &now_ull.QuadPart))
        return 0;
    uptime = GetTickCount64() * 10000ULL;
    if (uptime >= now_ull.QuadPart)
        return 0;
    *cutoff = now_ull.QuadPart - uptime - (ULONGLONG)120 * 10000000ULL;
    return 1;
}

static int xml_time(const wchar_t *xml, FILETIME *ft)
{
    const wchar_t *key = wcsstr(xml, L"SystemTime=\"");
    const wchar_t *p;
    const wchar_t *end;
    SYSTEMTIME st;
    unsigned long values[6] = {0, 0, 0, 0, 0, 0};
    int index = 0;
    unsigned long fraction = 0;

    if (!key)
        return 0;
    p = key + wcslen(L"SystemTime=\"");
    end = wcschr(p, L'"');
    if (!end)
        return 0;
    while (p < end && index < 6) {
        unsigned long v = 0;
        while (p < end && *p >= L'0' && *p <= L'9') {
            v = v * 10 + (unsigned long)(*p - L'0');
            p++;
        }
        values[index++] = v;
        if (p < end && (*p == L'-' || *p == L'T' || *p == L':'))
            p++;
        else
            break;
    }
    if (index != 6 || p >= end || *p != L'.')
        return 0;
    p++;
    for (int i = 0; i < 3 && p < end && *p >= L'0' && *p <= L'9'; i++)
        fraction = fraction * 10 + (unsigned long)(*p++ - L'0');
    memset(&st, 0, sizeof(st));
    st.wYear = (WORD)values[0];
    st.wMonth = (WORD)values[1];
    st.wDay = (WORD)values[2];
    st.wHour = (WORD)values[3];
    st.wMinute = (WORD)values[4];
    st.wSecond = (WORD)values[5];
    st.wMilliseconds = (WORD)fraction;
    if (!SystemTimeToFileTime(&st, ft))
        return 0;
    return 1;
}

static int render_xml(EVT_HANDLE event, wchar_t **out)
{
    DWORD size = 0;
    DWORD used = 0;
    DWORD count = 0;
    wchar_t *buffer = NULL;

    *out = NULL;
    if (!EvtRender(NULL, event, EvtRenderEventXml, 0, NULL, &used, &count) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return 0;
    if (!used)
        return 0;
    buffer = (wchar_t *)malloc(used + sizeof(wchar_t));
    if (!buffer)
        return 0;
    if (!EvtRender(NULL, event, EvtRenderEventXml, used, buffer, &size, &count)) {
        free(buffer);
        return 0;
    }
    buffer[used / sizeof(wchar_t)] = 0;
    *out = buffer;
    return 1;
}

static int event_find(const wchar_t *channel, const wchar_t *query,
                      const wchar_t *needle, ULONGLONG cutoff)
{
    EVT_HANDLE query_handle = NULL;
    EVT_HANDLE events[16];
    DWORD returned = 0;
    int result = 0;
    BOOL more = TRUE;

    query_handle = EvtQuery(NULL, channel, query,
                            EvtQueryChannelPath | EvtQueryReverseDirection |
                            EvtQueryTolerateQueryErrors);
    if (!query_handle)
        return -1;
    while (more) {
        if (!EvtNext(query_handle, sizeof(events) / sizeof(events[0]), events,
                     1000, 0, &returned)) {
            if (GetLastError() != ERROR_NO_MORE_ITEMS)
                result = -1;
            break;
        }
        if (!returned)
            break;
        for (DWORD i = 0; i < returned; i++) {
            wchar_t *xml = NULL;
            FILETIME ft;
            ULONGLONG when = 0;
            int have_time;

            if (!render_xml(events[i], &xml)) {
                result = -1;
                EvtClose(events[i]);
                continue;
            }
            have_time = xml_time(xml, &ft) && filetime_ull(&ft, &when);
            if (have_time && when < cutoff) {
                free(xml);
                EvtClose(events[i]);
                more = FALSE;
                break;
            }
            if (!needle || wcsstr(xml, needle) != NULL)
                result = 1;
            free(xml);
            EvtClose(events[i]);
            if (result == 1) {
                more = FALSE;
                break;
            }
        }
    }
    EvtClose(query_handle);
    return result;
}

static int token_registered(int *found)
{
    HKEY key = NULL;
    DWORD type = 0;
    DWORD bytes = 0;
    wchar_t *data = NULL;
    wchar_t *p;
    wchar_t *end;
    LONG rc;

    *found = 0;
    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, ADP_LSA_KEY, 0, KEY_READ, &key);
    if (rc != ERROR_SUCCESS)
        return 0;
    rc = RegQueryValueExW(key, ADP_LSA_VALUE, NULL, &type, NULL, &bytes);
    if (rc != ERROR_SUCCESS || type != REG_MULTI_SZ || !bytes) {
        RegCloseKey(key);
        return 0;
    }
    data = (wchar_t *)malloc(bytes);
    if (!data) {
        RegCloseKey(key);
        return 0;
    }
    if (RegQueryValueExW(key, ADP_LSA_VALUE, NULL, NULL, (BYTE *)data, &bytes) != ERROR_SUCCESS) {
        free(data);
        RegCloseKey(key);
        return 0;
    }
    if (bytes % sizeof(wchar_t) != 0 || bytes < sizeof(wchar_t) * 2) {
        free(data);
        RegCloseKey(key);
        return 0;
    }
    p = data;
    end = data + bytes / sizeof(wchar_t) - 1;
    while (p < end && *p) {
        if (entry_is_token(p))
            *found = 1;
        p += wcslen(p) + 1;
    }
    free(data);
    RegCloseKey(key);
    return 0;
}

static int runasppl_explicit(DWORD *value)
{
    HKEY key = NULL;
    DWORD type = 0;
    DWORD bytes = sizeof(DWORD);
    DWORD data = 0;
    LONG rc;

    *value = 0;
    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, ADP_LSA_KEY, 0, KEY_READ, &key);
    if (rc != ERROR_SUCCESS)
        return -1;
    rc = RegQueryValueExW(key, L"RunAsPPL", NULL, &type, (BYTE *)&data, &bytes);
    RegCloseKey(key);
    if (rc == ERROR_FILE_NOT_FOUND)
        return 0;
    if (rc != ERROR_SUCCESS || type != REG_DWORD || bytes != sizeof(DWORD))
        return -1;
    *value = data;
    return 1;
}

static int runasppl_configured(DWORD *value)
{
    int rc = runasppl_explicit(value);

    if (rc != 1 || (*value != 1 && *value != 2)) {
        *value = 0;
        return 0;
    }
    return 1;
}

static int os_installation_type(wchar_t *out, size_t cap)
{
    HKEY key = NULL;
    DWORD type = 0;
    DWORD bytes = (DWORD)(cap * sizeof(wchar_t));
    LONG rc;

    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                       L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                       0, KEY_READ, &key);
    if (rc != ERROR_SUCCESS)
        return 0;
    rc = RegQueryValueExW(key, L"InstallationType", NULL, &type, (BYTE *)out, &bytes);
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS || type != REG_SZ || !bytes)
        return 0;
    out[cap - 1] = 0;
    return 1;
}

static int ppl_os_default_on(void)
{
    typedef LONG (WINAPI *pRtlGetVersion)(PRTL_OSVERSIONINFOW);
    pRtlGetVersion rtl;
    RTL_OSVERSIONINFOW vi;
    wchar_t inst[64];
    int server;

    rtl = (pRtlGetVersion)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                 "RtlGetVersion");
    if (!rtl)
        return -1;
    memset(&vi, 0, sizeof(vi));
    vi.dwOSVersionInfoSize = sizeof(vi);
    if (rtl(&vi) != 0)
        return -1;
    if (!os_installation_type(inst, sizeof(inst) / sizeof(inst[0])))
        return -1;
    server = wcsstr(inst, L"Server") != NULL;
    if (server)
        return vi.dwBuildNumber >= 26100;
    return vi.dwBuildNumber >= 22621;
}

static int ppl_lsass_protected_now(void)
{
    typedef LONG (WINAPI *pNtQueryInformationProcess)(HANDLE, ULONG, PVOID,
                                                      ULONG, PULONG);
    pNtQueryInformationProcess query;
    HANDLE snap;
    PROCESSENTRY32W pe;
    HANDLE proc = NULL;
    UCHAR info[16] = {0};
    LONG rc;
    int found = 0;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return -1;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"lsass.exe") == 0) {
                found = 1;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    if (!found)
        return -1;
    query = (pNtQueryInformationProcess)(void *)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    if (!query)
        return -1;
    proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
    if (!proc)
        return -1;
    rc = query(proc, 61, info, sizeof(info), NULL);
    CloseHandle(proc);
    if (rc != 0)
        return -1;
    return (info[0] & 0x07) != 0;
}

ADP_PPL_STATE ppl_attach_state(DWORD *ppl_value)
{
    int explicit_rc, live, default_on;
    DWORD value = 0;

    *ppl_value = 0;
    live = ppl_lsass_protected_now();
    if (live == 1)
        return ADP_PPL_ON_LIVE;
    explicit_rc = runasppl_explicit(&value);
    if (explicit_rc == 1 && (value == 1 || value == 2)) {
        *ppl_value = value;
        return ADP_PPL_ON_CONFIGURED;
    }
    if (explicit_rc == 1 && value == 0) {
        *ppl_value = value;
        return ADP_PPL_OFF;
    }
    default_on = ppl_os_default_on();
    if (explicit_rc == 0 && default_on == 1)
        return ADP_PPL_ON_DEFAULT;
    return ADP_PPL_OFF;
}

int ppl_guard_should_stop(void)
{
    int registered = 0;
    int ppl;
    int marker;
    int integrity;
    DWORD configured = 0;
    ULONGLONG cutoff = 0;

    if (token_registered(&registered) != 0 || !registered)
        return 0;
    if (!boot_cutoff(&cutoff))
        return 0;
    ppl = event_find(L"System",
                     L"*[System/Provider[@Name='Microsoft-Windows-Wininit'] and EventID=12]",
                     NULL, cutoff);
    if (ppl != 1) {
        if (runasppl_configured(&configured))
            adp_events_log(EVENTLOG_WARNING_TYPE, ADP_MSG_PPL_PENDING,
                           configured == 1 ? L"RunAsPPL=1 (UEFI lock where supported)"
                                           : L"RunAsPPL=2 (no UEFI lock)",
                           NULL, NULL);
        return 0;
    }
    marker = event_find(L"Application",
                        L"*[System/Provider[@Name='ADpassSvc']]",
                        ADP_DLL_MARKER, cutoff);
    if (marker != 0)
        return 0;
    integrity = event_find(L"Microsoft-Windows-CodeIntegrity/Operational",
                           L"*[System[(EventID=3033 or EventID=3063)]]",
                           L"dastsPwdFilter.dll", cutoff);
    if (integrity == 1)
        adp_events_log(EVENTLOG_ERROR_TYPE, ADP_MSG_PPL_BLOCKED,
                       L"CodeIntegrity 3033/3063 reported dastsPwdFilter.dll.",
                       NULL, NULL);
    else
        adp_events_log(EVENTLOG_ERROR_TYPE, ADP_MSG_PPL_BLOCKED,
                       L"no CodeIntegrity 3033/3063 event was found.",
                       NULL, NULL);
    return 1;
}

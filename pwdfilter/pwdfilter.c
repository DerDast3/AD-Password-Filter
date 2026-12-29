#include "../common/protocol.h"
#include "pipeclient.h"

#include <windows.h>
#include <ntsecapi.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#define ADPASS_SAFE_PAYLOAD_MAX (ADPASS_MAX_PAYLOAD - 1024u)
#define ADP_DLL_MSG_INTERNAL 0xC0000106u
#define ADP_DLL_MSG_ACCEPT 0x4000010Bu
#define ADP_DLL_MSG_LOADED 0x4000010Cu

static HANDLE g_event_source = NULL;

static void dll_event(WORD type, DWORD id, const wchar_t *a, const wchar_t *b)
{
    const wchar_t *strings[2];
    WORD n = 0;

    if (!g_event_source)
        return;
    if (a)
        strings[n++] = a;
    if (b)
        strings[n++] = b;
    ReportEventW(g_event_source, type, 0, id, NULL, n, 0, strings, NULL);
}

static void dll_event_log(const wchar_t *msg)
{
    dll_event(EVENTLOG_ERROR_TYPE, ADP_DLL_MSG_INTERNAL, msg, NULL);
}

static int dbg_enabled(void)
{
    HKEY k;
    DWORD v = 0, size = sizeof(DWORD), type;
    static int env_checked = -1;
    static int env_on = 0;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\madeByDast\\ADpassSvc",
                      0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExW(k, L"Debug", NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS &&
            type == REG_DWORD && v) {
            RegCloseKey(k);
            return 1;
        }
        RegCloseKey(k);
    }
    if (env_checked < 0) {
        env_on = GetEnvironmentVariableA("ADPASS_DEBUG", NULL, 0) > 0;
        env_checked = 1;
    }
    return env_on;
}

static void dbg_trace(const char *msg)
{
    HANDLE h;
    DWORD written, mode;

    OutputDebugStringA(msg);
    h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode))
        WriteFile(h, msg, (DWORD)strlen(msg), &written, NULL);
}

static void dbg_tracef(const char *fmt, ...)
{
    char buf[512];
    va_list ap;

    va_start(ap, fmt);
    _vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
    va_end(ap);
    strcat(buf, "\n");
    dbg_trace(buf);
}

BOOL WINAPI InitializeChangeNotify(void)
{
    g_event_source = RegisterEventSourceW(NULL, L"ADpassSvc");
    dll_event(EVENTLOG_INFORMATION_TYPE, ADP_DLL_MSG_LOADED, NULL, NULL);
    if (dbg_enabled())
        dbg_trace("[dbg] dastsPwdFilter: InitializeChangeNotify");
    return TRUE;
}

static BOOL verdict_to_result(uint32_t v)
{
    return v == ADPASS_VERDICT_ACCEPT || v == ADPASS_VERDICT_BUSY;
}

BOOL WINAPI PasswordFilter(PUNICODE_STRING AccountName, PUNICODE_STRING FullName,
                           PUNICODE_STRING Password, BOOL SetOperation)
{
    uint32_t al, fl, pl, payload_len, frame_len, verdict = ADPASS_VERDICT_ACCEPT;
    uint8_t *buf;
    uint8_t *payload;
    HANDLE heap;
    BOOL result;

    if (!AccountName || !Password)
        return TRUE;

    al = (uint32_t)AccountName->Length;
    fl = FullName ? (uint32_t)FullName->Length : 0;
    pl = (uint32_t)Password->Length;

    if ((al && !AccountName->Buffer) || (fl && FullName && !FullName->Buffer) || (pl && !Password->Buffer))
        return TRUE;

    if (dbg_enabled()) {
        char acct[128];
        int n;
        acct[0] = 0;
        n = 0;
        if (al && AccountName->Buffer)
            n = WideCharToMultiByte(CP_UTF8, 0, AccountName->Buffer, al / (int)sizeof(wchar_t),
                                    acct, (int)sizeof(acct) - 1, NULL, NULL);
        if (n < 0)
            n = 0;
        acct[n] = 0;
        dbg_tracef("[dbg] dastsPwdFilter: account='%s' set=%d len=%u/%u/%u",
                   acct, SetOperation ? 1 : 0, (unsigned)al, (unsigned)fl, (unsigned)pl);
    }

    if (al >= sizeof(wchar_t) && AccountName->Buffer &&
        AccountName->Buffer[al / sizeof(wchar_t) - 1] == L'$') {
        if (dbg_enabled()) {
            wchar_t wname[128];
            size_t cn = al / sizeof(wchar_t), i;
            for (i = 0; i < cn && i < 127; i++)
                wname[i] = AccountName->Buffer[i];
            wname[i] = 0;
            dbg_tracef("[dbg] dastsPwdFilter: machine account -> TRUE (exempt)");
            dll_event(EVENTLOG_INFORMATION_TYPE, ADP_DLL_MSG_ACCEPT, wname, L"machine account");
        }
        return TRUE;
    }

    payload_len = adp_payload_len(al, fl, pl);
    if (payload_len == 0 || payload_len > ADPASS_SAFE_PAYLOAD_MAX)
        return TRUE;

    heap = GetProcessHeap();
    buf = (uint8_t *)HeapAlloc(heap, 0, ADPASS_HEADER_SIZE + payload_len);
    if (!buf)
        return TRUE;
    payload = buf + ADPASS_HEADER_SIZE;

    if (al)
        memcpy(payload, AccountName->Buffer, al);
    if (fl)
        memcpy(payload + al, FullName->Buffer, fl);
    if (pl)
        memcpy(payload + al + fl, Password->Buffer, pl);

    if (adp_frame_build(ADPASS_MSG_VALIDATE, SetOperation ? ADPASS_FLAG_SET_OPERATION : 0u,
                        al, fl, pl, payload, payload_len,
                        buf, ADPASS_HEADER_SIZE + payload_len, &frame_len) == 0) {
        uint32_t perr = 0;
        if (dbg_enabled())
            dbg_tracef("[dbg] dastsPwdFilter: frame built (%u bytes), calling pipe client", (unsigned)frame_len);
        if (adp_pipe_call(buf, frame_len, &verdict, &perr) == 0) {
            result = verdict_to_result(verdict);
            if (dbg_enabled())
                dbg_tracef("[dbg] dastsPwdFilter: verdict=%u -> %s", (unsigned)verdict,
                           result ? "TRUE (accept)" : "FALSE (reject)");
        } else {
            wchar_t msg[160];
            result = TRUE;
            _snwprintf(msg, 160, L"password filter fail-open (os_err=%lu)", (unsigned long)perr);
            dll_event_log(msg);
            if (dbg_enabled())
                dbg_tracef("[dbg] dastsPwdFilter: pipe call failed (os_err=%lu) -> fail-open TRUE",
                           (unsigned long)perr);
        }
    } else {
        result = TRUE;
        dll_event_log(L"password filter fail-open (frame build)");
        if (dbg_enabled()) dbg_tracef("[dbg] dastsPwdFilter: frame build failed -> fail-open TRUE");
    }

    SecureZeroMemory(buf, frame_len);
    HeapFree(heap, 0, buf);
    return result;
}

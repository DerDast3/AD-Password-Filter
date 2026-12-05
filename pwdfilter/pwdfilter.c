#include "../common/protocol.h"
#include "pipeclient.h"

#include <windows.h>
#include <ntsecapi.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#define ADPASS_SAFE_PAYLOAD_MAX (ADPASS_MAX_PAYLOAD - 1024u)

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
        acct[0] = 0;
        if (al && AccountName->Buffer)
            WideCharToMultiByte(CP_UTF8, 0, AccountName->Buffer, al / (int)sizeof(wchar_t),
                                acct, (int)sizeof(acct) - 1, NULL, NULL);
        acct[sizeof(acct) - 1] = 0;
        dbg_tracef("[dbg] dastsPwdFilter: account='%s' set=%d len=%u/%u/%u",
                   acct, SetOperation ? 1 : 0, (unsigned)al, (unsigned)fl, (unsigned)pl);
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
        if (dbg_enabled())
            dbg_tracef("[dbg] dastsPwdFilter: frame built (%u bytes), calling pipe client", (unsigned)frame_len);
        if (adp_pipe_call(buf, frame_len, &verdict) == 0) {
            result = verdict_to_result(verdict);
            if (dbg_enabled())
                dbg_tracef("[dbg] dastsPwdFilter: verdict=%u -> %s", (unsigned)verdict,
                           result ? "TRUE (accept)" : "FALSE (reject)");
        } else {
            result = TRUE;
            if (dbg_enabled()) dbg_tracef("[dbg] dastsPwdFilter: pipe call failed -> fail-open TRUE");
        }
    } else {
        result = TRUE;
        if (dbg_enabled()) dbg_tracef("[dbg] dastsPwdFilter: frame build failed -> fail-open TRUE");
    }

    SecureZeroMemory(buf, frame_len);
    HeapFree(heap, 0, buf);
    return result;
}

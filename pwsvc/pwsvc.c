#include <winsock2.h>
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <bcrypt.h>
#include <sddl.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../common/protocol.h"
#include "../common/util.h"
#include "../common/sids.h"
#include "adquery.h"
#include "cache.h"
#include "knowngroups.h"
#include "patterns.h"
#include "rules.h"
#include "events.h"
#include "messages.h"

#define ADP_SERVICE_NAME L"ADpassSvc"
#define ADP_CONFIG_KEY L"SOFTWARE\\madeByDast\\ADpassSvc"
#define ADP_PATTERNS_ROOT L"SOFTWARE\\madeByDast\\patterns"
#define ADP_SDDL_PIPE L"D:(A;;FA;;;SY)(A;;FA;;;BA)"
#define ADP_CLIENT_STACK (4u * 1024u * 1024u)

static SERVICE_STATUS g_status;
static SERVICE_STATUS_HANDLE g_status_handle = NULL;
static volatile LONG g_keep_running = 1;
static volatile LONG g_active_clients = 0;
static HANDLE g_stop_event = NULL;
static HANDLE g_connect_event = NULL;
static HANDLE g_slots = NULL;
static char g_stop_token[ADPASS_STOP_TOKEN_CHARS + 1];
static adp_rule *g_rules = NULL;
static adp_pattern_set *g_patterns = NULL;
static DWORD g_patterns_stamp = 0;
static CRITICAL_SECTION g_rules_lock;
static int g_rules_lock_init = 0;
static uint32_t g_max_clients = 32;
static uint32_t g_connect_timeout_ms = ADPASS_CONNECT_TIMEOUT_MS;
static uint32_t g_io_timeout_ms = ADPASS_IO_TIMEOUT_MS;
static uint32_t g_cache_refresh_sec = 900;

static void set_status(DWORD state, DWORD wait)
{
    g_status.dwCurrentState = state;
    g_status.dwWaitHint = wait;
    if (g_status_handle)
        SetServiceStatus(g_status_handle, &g_status);
    else
        (void)wait;
}

static uint32_t read_config_dw(const wchar_t *name, uint32_t def, uint32_t min, uint32_t max)
{
    HKEY k;
    DWORD v = def, size = sizeof(DWORD), type;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ADP_CONFIG_KEY, 0, KEY_READ, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExW(k, name, NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS && type == REG_DWORD) {
            if (v < min)
                v = min;
            if (v > max)
                v = max;
        } else {
            v = def;
        }
        RegCloseKey(k);
    }
    return v;
}

static void load_rules(void)
{
    HKEY root;
    wchar_t name[16];
    DWORD name_len, idx = 0;

    adp_rules_free(g_rules);
    g_rules = NULL;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ADP_CONFIG_KEY L"\\Rules", 0, KEY_READ, &root) != ERROR_SUCCESS)
        return;
    while (idx < ADP_MAX_RULES) {
        name_len = 16;
        if (RegEnumKeyExW(root, idx, name, &name_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
            break;
        HKEY rk;
        DWORD weight = 0, size, type;
        wchar_t wcond[4096], wpol[64];
        char cond[8192], full[12288], id[32];

        idx++;
        if (RegOpenKeyExW(root, name, 0, KEY_READ, &rk) != ERROR_SUCCESS)
            continue;
        size = sizeof(wcond);
        if (RegQueryValueExW(rk, L"Condition", NULL, &type, (BYTE *)wcond, &size) != ERROR_SUCCESS ||
            (type != REG_SZ && type != REG_EXPAND_SZ)) {
            wcond[0] = 0;
        } else {
            if (size > sizeof(wcond) - sizeof(wchar_t))
                size = sizeof(wcond) - sizeof(wchar_t);
            wcond[size / sizeof(wchar_t)] = 0;
        }
        size = sizeof(weight);
        if (RegQueryValueExW(rk, L"Weight", NULL, &type, (BYTE *)&weight, &size) != ERROR_SUCCESS || type != REG_DWORD)
            weight = 0;
        size = sizeof(wpol);
        if (RegQueryValueExW(rk, L"Policy", NULL, &type, (BYTE *)wpol, &size) != ERROR_SUCCESS ||
            (type != REG_SZ && type != REG_EXPAND_SZ) || size < sizeof(wchar_t)) {
            wpol[0] = 0;
        } else {
            if (size > sizeof(wpol) - sizeof(wchar_t))
                size = sizeof(wpol) - sizeof(wchar_t);
            wpol[size / sizeof(wchar_t)] = 0;
        }
        RegCloseKey(rk);

        {
            size_t i, n = wcslen(wcond);
            if (n >= sizeof(cond))
                n = sizeof(cond) - 1;
            for (i = 0; i < n; i++)
                cond[i] = (char)(wcond[i] & 0xFF);
            cond[n] = '\0';
        }
        snprintf(full, sizeof(full), "%s", cond);
        if (wpol[0]) {
            HKEY pk;
            char pol8[64];
            size_t i, n = wcslen(wpol);
            if (n >= sizeof(pol8))
                n = sizeof(pol8) - 1;
            for (i = 0; i < n; i++)
                pol8[i] = (char)(wpol[i] & 0xFF);
            pol8[n] = '\0';
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ADP_CONFIG_KEY L"\\Policies", 0, KEY_READ, &pk) == ERROR_SUCCESS) {
                HKEY psub;
                if (RegOpenKeyExW(pk, wpol, 0, KEY_READ, &psub) == ERROR_SUCCESS) {
                    struct { const wchar_t *name; const char *term; } macros[] = {
                        { L"MinLength", NULL },
                        { L"RequireUpper", "PwdMatch(\"[A-Z]\")" },
                        { L"RequireLower", "PwdMatch(\"[a-z]\")" },
                        { L"RequireDigit", "PwdMatch(\"[0-9]\")" },
                        { L"RequireSpecial", "PwdMatch(\"[^A-Za-z0-9]\")" },
                        { L"ForbidAccountName", "NameNotIn(\"account\")" },
                        { L"ForbidFullName", "NameNotIn(\"fullname\")" },
                    };
                    size_t mi;
                    for (mi = 0; mi < sizeof(macros) / sizeof(macros[0]); mi++) {
                        DWORD v = 0, vs = sizeof(DWORD), vt;
                        if (RegQueryValueExW(psub, macros[mi].name, NULL, &vt, (BYTE *)&v, &vs) == ERROR_SUCCESS && vt == REG_DWORD && v) {
                            char term[96];
                            if (macros[mi].term) {
                                snprintf(term, sizeof(term), "%s", macros[mi].term);
                            } else {
                                snprintf(term, sizeof(term), "PwdMinLen(%lu)", (unsigned long)v);
                            }
                            if (strlen(full) + strlen(term) + 6 < sizeof(full))
                                strcat(full, " AND ");
                            if (strlen(full) + strlen(term) + 1 < sizeof(full))
                                strcat(full, term);
                        }
                    }
                    RegCloseKey(psub);
                } else {
                    wchar_t msg[256];
                    _snwprintf(msg, 256, L"rule %s references missing policy '%s'", name, wpol);
                    adp_events_log(EVENTLOG_WARNING_TYPE, ADP_MSG_RULE_SKIP, name, msg, NULL);
                }
                RegCloseKey(pk);
            }
        }
        { size_t ci; for (ci = 0; ci < wcslen(name) && ci < sizeof(id) - 1; ci++) id[ci] = (char)(name[ci] & 0xFF); id[ci] = 0; }
        {
            char perr[128];
            adp_node *ast = adp_parse_condition(full, perr, sizeof(perr));
            if (!ast) {
                wchar_t werr[128];
                size_t i, n = strlen(perr);
                for (i = 0; i < n && i < 127; i++)
                    werr[i] = (wchar_t)(unsigned char)perr[i];
                werr[i] = 0;
                adp_events_log(EVENTLOG_WARNING_TYPE, ADP_MSG_RULE_SKIP, name, werr, NULL);
                continue;
            }
            if (adp_rules_add(&g_rules, id, weight, ast) != 0) {
                adp_node_free(ast);
                continue;
            }
        }
    }
    RegCloseKey(root);
}

static void reload_patterns_if_changed(void)
{
    DWORD stamp = adp_patterns_stamp();

    if (stamp != g_patterns_stamp) {
        g_patterns_stamp = stamp;
        adp_patterns_free(g_patterns);
        g_patterns = adp_patterns_load();
    }
}

static int cb_resolve_guid(void *user, const char *guid, const char **dn)
{
    (void)user;
    *dn = adp_cache_resolve(guid);
    return *dn ? 0 : -1;
}

static int cb_notlike(void *user, const char *group, const char *pwd_utf8, const char **matched_value)
{
    (void)user;
    if (!g_patterns)
        return 0;
    return adp_patterns_check(g_patterns, group, pwd_utf8, matched_value);
}

static void validate_process(const wchar_t *account, const wchar_t *fullname,
                             const wchar_t *password, uint32_t *verdict)
{
    char *acc8 = NULL, *full8 = NULL, *pwd8 = NULL;
    size_t acc8_len = 0, full8_len = 0, pwd8_len = 0;
    adp_sid *sid = NULL;
    adp_sid *groups = NULL;
    int ngroups = 0;
    char *dn = NULL;
    const char *parent = NULL;
    adp_eval_ctx ctx;
    const adp_rule *rule;

    *verdict = ADPASS_VERDICT_ACCEPT;

    if (adp_utf16_to_utf8((const uint16_t *)account, wcslen(account), &acc8, &acc8_len) != 0)
        goto accept;
    if (fullname && adp_utf16_to_utf8((const uint16_t *)fullname, wcslen(fullname), &full8, &full8_len) != 0)
        goto accept;
    if (password && adp_utf16_to_utf8((const uint16_t *)password, wcslen(password), &pwd8, &pwd8_len) != 0)
        goto accept;

    if (adq_lookup_account(account, &sid) != 0 || !sid) {
        wchar_t msg[256];
        _snwprintf(msg, 256, L"account lookup failed for '%s'", account);
        adp_events_log(EVENTLOG_ERROR_TYPE, ADP_MSG_INTERNAL, msg, NULL, NULL);
        goto accept;
    }
    if (adq_read_account(sid, &dn, &groups, &ngroups) != 0) {
        wchar_t msg[256];
        _snwprintf(msg, 256, L"AD read failed for '%s'", account);
        adp_events_log(EVENTLOG_ERROR_TYPE, ADP_MSG_INTERNAL, msg, NULL, NULL);
        goto accept;
    }
    parent = adp_dn_parent(dn);

    adp_cache_maybe_refresh();
    reload_patterns_if_changed();

    memset(&ctx, 0, sizeof(ctx));
    ctx.dn = dn;
    ctx.parent_dn = parent;
    ctx.groups = groups;
    ctx.ngroups = ngroups;
    ctx.account = acc8;
    ctx.fullname = full8;
    ctx.password = pwd8;
    ctx.resolve_guid = cb_resolve_guid;
    ctx.notlike = cb_notlike;

    EnterCriticalSection(&g_rules_lock);
    if (kg_maybe_reload())
        load_rules();

    rule = adp_rule_select(g_rules, &ctx);
    if (rule && adp_rule_evaluate(rule, &ctx) == 0) {
        wchar_t wreason[ADP_MAX_REASON];
        size_t i, n = strlen(ctx.reason);
        for (i = 0; i < n && i < ADP_MAX_REASON - 1; i++)
            wreason[i] = (wchar_t)(unsigned char)ctx.reason[i];
        wreason[i] = 0;
        adp_events_log(EVENTLOG_WARNING_TYPE, ADP_MSG_REJECT, account, (const wchar_t *)rule->id, wreason);
        *verdict = ADPASS_VERDICT_REJECT;
    } else if (rule && ctx.reason[0] && strstr(ctx.reason, "equal weight")) {
        wchar_t wreason[ADP_MAX_REASON];
        size_t i, n = strlen(ctx.reason);
        for (i = 0; i < n && i < ADP_MAX_REASON - 1; i++)
            wreason[i] = (wchar_t)(unsigned char)ctx.reason[i];
        wreason[i] = 0;
        adp_events_log(EVENTLOG_WARNING_TYPE, ADP_MSG_WEIGHT_TIE, wreason, NULL, NULL);
    }
    LeaveCriticalSection(&g_rules_lock);
    goto cleanup;

accept:
    *verdict = ADPASS_VERDICT_ACCEPT;

cleanup:
    if (pwd8) {
        SecureZeroMemory(pwd8, pwd8_len);
        free(pwd8);
    }
    free(acc8);
    free(full8);
    adp_sid_free(sid);
    adp_sid_array_free(groups, ngroups);
    free(dn);
}

static int read_full_ev(HANDLE pipe, HANDLE ev, void *buf, uint32_t len)
{
    uint8_t *p = (uint8_t *)buf;
    uint32_t got = 0;

    while (got < len) {
        OVERLAPPED ov;
        DWORD n = 0;

        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        ResetEvent(ev);
        if (!ReadFile(pipe, p + got, len - got, NULL, &ov)) {
            if (GetLastError() != ERROR_IO_PENDING)
                return -1;
            if (WaitForSingleObject(ev, g_io_timeout_ms) != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &ov);
                return -1;
            }
            if (!GetOverlappedResult(pipe, &ov, &n, FALSE))
                return -1;
        } else if (!GetOverlappedResult(pipe, &ov, &n, FALSE)) {
            return -1;
        }
        if (n == 0)
            return -1;
        got += n;
    }
    return 0;
}

static int write_full_ev(HANDLE pipe, HANDLE ev, const void *buf, uint32_t len)
{
    OVERLAPPED ov;
    DWORD n = 0;

    memset(&ov, 0, sizeof(ov));
    ov.hEvent = ev;
    ResetEvent(ev);
    if (!WriteFile(pipe, buf, len, NULL, &ov)) {
        if (GetLastError() != ERROR_IO_PENDING)
            return -1;
        if (WaitForSingleObject(ev, g_io_timeout_ms) != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &ov);
            return -1;
        }
        if (!GetOverlappedResult(pipe, &ov, &n, FALSE))
            return -1;
    } else if (!GetOverlappedResult(pipe, &ov, &n, FALSE)) {
        return -1;
    }
    return n == len ? 0 : -1;
}

static DWORD WINAPI client_thread(LPVOID arg)
{
    HANDLE pipe = (HANDLE)arg;
    HANDLE ev;
    uint8_t *frame = NULL;
    adp_frame_header hdr;
    const uint8_t *payload;
    uint32_t payload_len;
    DWORD verdict;

    InterlockedIncrement(&g_active_clients);

    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    frame = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, ADPASS_HEADER_SIZE + ADPASS_MAX_PAYLOAD);
    if (!ev || !frame)
        goto out;

    if (read_full_ev(pipe, ev, frame, ADPASS_HEADER_SIZE) != 0)
        goto out;
    if (adp_frame_parse(frame, ADPASS_HEADER_SIZE, &hdr, &payload, &payload_len) != 0)
        goto out;
    if (read_full_ev(pipe, ev, frame + ADPASS_HEADER_SIZE, payload_len) != 0)
        goto out;
    if (adp_frame_parse(frame, ADPASS_HEADER_SIZE + payload_len, &hdr, &payload, &payload_len) != 0)
        goto out;

    if (hdr.msg_type == ADPASS_MSG_STOP) {
        char token[ADPASS_STOP_TOKEN_CHARS + 1];
        size_t i;
        int match = 1;

        if (payload_len != ADPASS_STOP_TOKEN_CHARS)
            goto out;
        memcpy(token, payload, ADPASS_STOP_TOKEN_CHARS);
        token[ADPASS_STOP_TOKEN_CHARS] = '\0';
        for (i = 0; i < ADPASS_STOP_TOKEN_CHARS; i++) {
            char a = g_stop_token[i], b = token[i];
            if (a >= 'A' && a <= 'Z')
                a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z')
                b = (char)(b + 32);
            if (a != b)
                match = 0;
        }
        if (match) {
            InterlockedExchange(&g_keep_running, 0);
            SetEvent(g_stop_event);
        }
        goto out;
    }

    if (hdr.msg_type == ADPASS_MSG_VALIDATE) {
        const wchar_t *account = (const wchar_t *)(payload);
        const wchar_t *fullname = (const wchar_t *)(payload + hdr.account_len);
        const wchar_t *password = (const wchar_t *)(payload + hdr.account_len + hdr.fullname_len);
        uint32_t verdict32;

        if ((hdr.account_len % 2) || (hdr.fullname_len % 2) || (hdr.pwd_len % 2))
            goto out;
        validate_process(account, hdr.fullname_len ? fullname : NULL,
                         hdr.pwd_len ? password : NULL, &verdict32);
        verdict = verdict32;
    } else {
        goto out;
    }

    {
        uint32_t v = verdict;
        write_full_ev(pipe, ev, &v, sizeof(v));
        FlushFileBuffers(pipe);
    }

out:
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    if (frame)
        HeapFree(GetProcessHeap(), 0, frame);
    if (ev)
        CloseHandle(ev);
    ReleaseSemaphore(g_slots, 1, NULL);
    InterlockedDecrement(&g_active_clients);
    return 0;
}

static void send_stop_token(void)
{
    uint8_t frame[ADPASS_HEADER_SIZE + ADPASS_STOP_TOKEN_CHARS];
    uint32_t frame_len = 0;
    HANDLE pipe, ev;
    OVERLAPPED ov;
    DWORD n = 0;

    if (adp_frame_build(ADPASS_MSG_STOP, 0, 0, 0, ADPASS_STOP_TOKEN_CHARS,
                        (const uint8_t *)g_stop_token, ADPASS_STOP_TOKEN_CHARS,
                        frame, sizeof(frame), &frame_len) != 0)
        return;
    pipe = CreateFileW(ADPASS_PIPE_NAME_W, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                       OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (pipe == INVALID_HANDLE_VALUE)
        return;
    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev) {
        CloseHandle(pipe);
        return;
    }
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = ev;
    if (!WriteFile(pipe, frame, frame_len, NULL, &ov)) {
        if (GetLastError() == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ev, 1000) != WAIT_OBJECT_0)
                CancelIoEx(pipe, &ov);
            else
                GetOverlappedResult(pipe, &ov, &n, FALSE);
        }
    }
    FlushFileBuffers(pipe);
    CloseHandle(ev);
    CloseHandle(pipe);
}

static void listener_loop(void)
{
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR sd = NULL;

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(ADP_SDDL_PIPE, SDDL_REVISION_1, &sd, NULL)) {
        adp_events_log(EVENTLOG_ERROR_TYPE, ADP_MSG_INTERNAL, L"pipe DACL creation failed", NULL, NULL);
        return;
    }
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    while (g_keep_running) {
        static LONG first_created = 0;
        HANDLE pipe;
        OVERLAPPED ov;
        DWORD wait, transferred = 0;
        HANDLE hs[2];
        DWORD open_flags = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;

        if (InterlockedCompareExchange(&first_created, 0, 0) == 0)
            open_flags |= FILE_FLAG_FIRST_PIPE_INSTANCE;

        pipe = CreateNamedPipeW(ADPASS_PIPE_NAME_W,
                                open_flags,
                                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                PIPE_UNLIMITED_INSTANCES,
                                ADPASS_HEADER_SIZE + ADPASS_MAX_PAYLOAD,
                                ADPASS_HEADER_SIZE + ADPASS_MAX_PAYLOAD,
                                0, &sa);
        if (pipe == INVALID_HANDLE_VALUE) {
            DWORD err = GetLastError();
            if (err == ERROR_ACCESS_DENIED && InterlockedCompareExchange(&first_created, 0, 0) == 0) {
                static LONG squat_warned = 0;
                if (InterlockedCompareExchange(&squat_warned, 1, 0) == 0) {
                    adp_events_log(EVENTLOG_ERROR_TYPE, ADP_MSG_INTERNAL,
                                   L"pipe name already in use before service created it"
                                   L" (possible impostor/squatting); refusing to bind, retrying",
                                   NULL, NULL);
                }
            }
            Sleep(500);
            continue;
        }
        InterlockedExchange(&first_created, 1);

        memset(&ov, 0, sizeof(ov));
        ov.hEvent = g_connect_event;
        ResetEvent(g_connect_event);
        if (!ConnectNamedPipe(pipe, &ov)) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                hs[0] = g_connect_event;
                hs[1] = g_stop_event;
                wait = WaitForMultipleObjects(2, hs, FALSE, INFINITE);
                if (wait != WAIT_OBJECT_0) {
                    CancelIoEx(pipe, &ov);
                    CloseHandle(pipe);
                    break;
                }
                if (!GetOverlappedResult(pipe, &ov, &transferred, FALSE) && GetLastError() != ERROR_PIPE_CONNECTED) {
                    CloseHandle(pipe);
                    continue;
                }
            } else if (err != ERROR_PIPE_CONNECTED) {
                CloseHandle(pipe);
                continue;
            }
        }

        if (WaitForSingleObject(g_slots, 2000) != WAIT_OBJECT_0) {
            HANDLE bev = CreateEventW(NULL, TRUE, FALSE, NULL);
            uint32_t busy = ADPASS_VERDICT_BUSY;
            if (bev) {
                write_full_ev(pipe, bev, &busy, sizeof(busy));
                CloseHandle(bev);
            }
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
            continue;
        }
        if (!CreateThread(NULL, ADP_CLIENT_STACK, client_thread, pipe, 0, NULL)) {
            ReleaseSemaphore(g_slots, 1, NULL);
            CloseHandle(pipe);
            continue;
        }
    }
    LocalFree(sd);
}

static void generate_stop_token(void)
{
    uint8_t raw[32];
    int i;
    static const char hex[] = "0123456789abcdef";

    if (BCryptGenRandom(NULL, raw, sizeof(raw), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        for (i = 0; i < (int)sizeof(raw); i++)
            raw[i] = (uint8_t)(GetTickCount() ^ (i * 167));
    }
    for (i = 0; i < (int)sizeof(raw); i++) {
        g_stop_token[i * 2] = hex[raw[i] >> 4];
        g_stop_token[i * 2 + 1] = hex[raw[i] & 0x0F];
    }
    g_stop_token[ADPASS_STOP_TOKEN_CHARS] = '\0';
    SecureZeroMemory(raw, sizeof(raw));
}

static int kg_resolve_alias_wrapper(void *user, const char *alias, adp_sid *out)
{
    (void)user;
    return kg_resolve_alias(alias, out);
}

static int service_init(void)
{
    adp_events_init();
    g_max_clients = read_config_dw(L"MaxClients", 32, 1, 1024);
    g_connect_timeout_ms = read_config_dw(L"ConnectTimeoutMs", ADPASS_CONNECT_TIMEOUT_MS, 100, 60000);
    g_io_timeout_ms = read_config_dw(L"IoTimeoutMs", ADPASS_IO_TIMEOUT_MS, 100, 60000);
    g_cache_refresh_sec = read_config_dw(L"CacheRefreshSec", 900, 30, 86400);

    adp_cache_init(g_cache_refresh_sec);
    kg_init();
    g_patterns_stamp = adp_patterns_stamp();
    g_patterns = adp_patterns_load();
    InitializeCriticalSection(&g_rules_lock);
    g_rules_lock_init = 1;
    adp_set_group_alias_resolver(kg_resolve_alias_wrapper, NULL);
    load_rules();
    generate_stop_token();

    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_connect_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_slots = CreateSemaphoreW(NULL, (LONG)g_max_clients, (LONG)g_max_clients, NULL);
    if (!g_stop_event || !g_connect_event || !g_slots)
        return -1;
    return 0;
}

static void service_shutdown(void)
{
    if (g_rules_lock_init)
        EnterCriticalSection(&g_rules_lock);
    adp_rules_free(g_rules);
    g_rules = NULL;
    adp_patterns_free(g_patterns);
    g_patterns = NULL;
    if (g_rules_lock_init) {
        LeaveCriticalSection(&g_rules_lock);
        DeleteCriticalSection(&g_rules_lock);
        g_rules_lock_init = 0;
    }
    adp_cache_shutdown();
    if (g_stop_event)
        CloseHandle(g_stop_event);
    if (g_connect_event)
        CloseHandle(g_connect_event);
    if (g_slots)
        CloseHandle(g_slots);
    adp_events_log(EVENTLOG_INFORMATION_TYPE, ADP_MSG_STOPPED, NULL, NULL, NULL);
    adp_events_shutdown();
}

static DWORD WINAPI ctrl_stop_sender(LPVOID arg)
{
    (void)arg;
    send_stop_token();
    return 0;
}

static VOID WINAPI ctrl_handler(DWORD ctl)
{
    switch (ctl) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        set_status(SERVICE_STOP_PENDING, 5000);
        {
            HANDLE t = CreateThread(NULL, 0, ctrl_stop_sender, NULL, 0, NULL);
            if (t) {
                WaitForSingleObject(t, 1500);
                CloseHandle(t);
            }
        }
        InterlockedExchange(&g_keep_running, 0);
        SetEvent(g_stop_event);
        break;
    case SERVICE_CONTROL_INTERROGATE:
    default:
        set_status(g_status.dwCurrentState, 0);
        break;
    }
}

static VOID WINAPI service_main(DWORD argc, LPWSTR *argv)
{
    (void)argc;
    (void)argv;

    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = SERVICE_START_PENDING;
    g_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_status.dwWin32ExitCode = 0;
    g_status.dwServiceSpecificExitCode = 0;
    g_status.dwCheckPoint = 0;
    g_status.dwWaitHint = 5000;

    g_status_handle = RegisterServiceCtrlHandlerW(ADP_SERVICE_NAME, ctrl_handler);
    if (!g_status_handle)
        return;
    set_status(SERVICE_START_PENDING, 5000);

    if (service_init() != 0) {
        g_status.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        g_status.dwServiceSpecificExitCode = 1;
        set_status(SERVICE_STOPPED, 0);
        return;
    }
    adp_events_log(EVENTLOG_INFORMATION_TYPE, ADP_MSG_STARTED, NULL, NULL, NULL);
    set_status(SERVICE_RUNNING, 0);

    listener_loop();

    {
        int waited = 0;
        while (g_active_clients > 0 && waited < 5000) {
            Sleep(100);
            waited += 100;
        }
    }
    service_shutdown();
    set_status(SERVICE_STOPPED, 0);
}

static BOOL WINAPI console_ctrl(DWORD type)
{
    (void)type;
    send_stop_token();
    InterlockedExchange(&g_keep_running, 0);
    SetEvent(g_stop_event);
    return TRUE;
}

static int console_run(void)
{
    if (service_init() != 0)
        return 1;
    SetConsoleCtrlHandler(console_ctrl, TRUE);
    wprintf(L"ADpassSvc console mode. Stop token: %hs\n", g_stop_token);
    wprintf(L"Listening on %s\n", ADPASS_PIPE_NAME_W);
    listener_loop();
    {
        int waited = 0;
        while (g_active_clients > 0 && waited < 5000) {
            Sleep(100);
            waited += 100;
        }
    }
    service_shutdown();
    return 0;
}

int wmain(int argc, wchar_t **argv)
{
    SERVICE_TABLE_ENTRYW table[2];

    if (argc > 1) {
        if (wcscmp(argv[1], L"--console") == 0 || _wcsicmp(argv[1], L"RUN") == 0)
            return console_run();
        if (_wcsicmp(argv[1], L"--help") == 0 || wcscmp(argv[1], L"/?") == 0) {
            wprintf(L"madeByDast ADpassSvc\n");
            wprintf(L"  ADpassSvc.exe            run as a service (started via SCM, e.g. sc start ADpassSvc)\n");
            wprintf(L"  ADpassSvc.exe RUN        run interactively on this console (Ctrl+C stops)\n");
            wprintf(L"  ADpassSvc.exe --help     this help\n");
            return 0;
        }
    }

    memset(table, 0, sizeof(table));
    table[0].lpServiceName = ADP_SERVICE_NAME;
    table[0].lpServiceProc = service_main;
    if (!StartServiceCtrlDispatcherW(table)) {
        if (GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            wprintf(L"Not started by the service control manager.\n");
            wprintf(L"Run as a service (sc start ADpassSvc) or interactively with: ADpassSvc.exe RUN\n");
            return 1;
        }
        return 1;
    }
    return 0;
}

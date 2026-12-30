#include <windows.h>
#include <winver.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "dllattach.h"
#include "pplguard.h"

#define ADP_FILTER_DLL L"dastsPwdFilter.dll"
#define ADP_FILTER_TOKEN L"dastsPwdFilter"
#define ADP_SERVICE_NAME L"ADpassSvc"
#define ADP_LSA_KEY L"SYSTEM\\CurrentControlSet\\Control\\Lsa"
#define ADP_LSA_VALUE L"Notification Packages"

static int fail(const wchar_t *fmt, ...)
{
    va_list ap;

    fputws(L"ERROR: ", stderr);
    va_start(ap, fmt);
    vfwprintf(stderr, fmt, ap);
    va_end(ap);
    fputwc(L'\n', stderr);
    return 1;
}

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

static int version_field_matches(const BYTE *block, const wchar_t *name,
                                 const wchar_t *expected)
{
    wchar_t path[160];
    const wchar_t *value = NULL;
    UINT len = 0;
    struct {
        WORD language;
        WORD code_page;
    } *translation = NULL;
    UINT translation_len = 0;

    if (!VerQueryValueW(block, L"\\VarFileInfo\\Translation", (LPVOID *)&translation,
                        &translation_len) || !translation ||
        translation_len < sizeof(*translation))
        return 0;
    _snwprintf(path, sizeof(path) / sizeof(path[0]) - 1,
               L"\\StringFileInfo\\%04x%04x\\%ls",
               translation->language, translation->code_page, name);
    path[sizeof(path) / sizeof(path[0]) - 1] = 0;
    if (!VerQueryValueW(block, path, (LPVOID *)&value, &len) || !value)
        return 0;
    return wcscmp(value, expected) == 0;
}

static int dll_identity_ok(const wchar_t *path)
{
    DWORD handle = 0;
    DWORD size = GetFileVersionInfoSizeW(path, &handle);
    BYTE *block = NULL;
    int ok = 0;

    if (!size)
        return 0;
    block = (BYTE *)malloc(size);
    if (!block)
        return 0;
    if (GetFileVersionInfoW(path, 0, size, block) &&
        version_field_matches(block, L"CompanyName", L"madeByDast") &&
        version_field_matches(block, L"ProductName", L"madeByDast ADpass") &&
        version_field_matches(block, L"FileDescription", L"madeByDast ADpass password filter") &&
        version_field_matches(block, L"InternalName", L"dastsPwdFilter") &&
        version_field_matches(block, L"OriginalFilename", ADP_FILTER_DLL))
        ok = 1;
    free(block);
    return ok;
}

static int self_in_system32(const wchar_t *self)
{
    wchar_t system32[MAX_PATH];
    size_t n;

    if (!GetSystemDirectoryW(system32, MAX_PATH))
        return 0;
    n = wcslen(system32);
    while (n && system32[n - 1] == L'\\')
        system32[--n] = 0;
    if (!n || _wcsnicmp(self, system32, n) != 0 || self[n] != L'\\')
        return 0;
    return wcschr(self + n + 1, L'\\') == NULL;
}

static int command_executable(const wchar_t *command, wchar_t *out, size_t cap)
{
    wchar_t expanded[2048];
    const wchar_t *p;

    if (!ExpandEnvironmentStringsW(command, expanded, sizeof(expanded) / sizeof(expanded[0])))
        return 0;
    p = expanded;
    if (*p == L'"') {
        const wchar_t *end = wcschr(p + 1, L'"');
        size_t n;

        if (!end)
            return 0;
        n = (size_t)(end - p - 1);
        if (n + 1 > cap)
            return 0;
        memcpy(out, p + 1, n * sizeof(wchar_t));
        out[n] = 0;
        return 1;
    }
    {
        const wchar_t *end = wcschr(p, L' ');
        size_t n = end ? (size_t)(end - p) : wcslen(p);

        if (n + 1 > cap)
            return 0;
        memcpy(out, p, n * sizeof(wchar_t));
        out[n] = 0;
        return 1;
    }
}

static int service_binary_path(wchar_t *out, size_t cap, int *found)
{
    SC_HANDLE manager = NULL;
    SC_HANDLE service = NULL;
    LPQUERY_SERVICE_CONFIGW config = NULL;
    DWORD needed = 0;
    int rc = 0;

    *found = 0;
    out[0] = 0;
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!manager)
        return -1;
    service = OpenServiceW(manager, ADP_SERVICE_NAME, SERVICE_QUERY_CONFIG);
    if (!service) {
        if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST)
            goto done;
        rc = -1;
        goto done;
    }
    if (!QueryServiceConfigW(service, NULL, 0, &needed) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        rc = -1;
        goto done;
    }
    config = (LPQUERY_SERVICE_CONFIGW)malloc(needed);
    if (!config) {
        rc = -1;
        goto done;
    }
    if (!QueryServiceConfigW(service, config, needed, &needed)) {
        rc = -1;
        goto done;
    }
    if (command_executable(config->lpBinaryPathName, out, cap)) {
        *found = 1;
    } else {
        rc = -1;
    }
done:
    free(config);
    if (service)
        CloseServiceHandle(service);
    if (manager)
        CloseServiceHandle(manager);
    return rc;
}

static int self_path_allowed(const wchar_t *self, const wchar_t **reason)
{
    wchar_t service_path[1024];
    int found = 0;
    int rc;

    if (self_in_system32(self))
        return 1;
    rc = service_binary_path(service_path, sizeof(service_path) / sizeof(service_path[0]), &found);
    if (rc == 0 && !found) {
        *reason = L"ADpassSvc.exe is not in System32 and service ADpassSvc is not installed";
        return 0;
    }
    if (rc != 0) {
        *reason = L"cannot query the installed ADpassSvc service path";
        return 0;
    }
    if (found && _wcsicmp(self, service_path) == 0)
        return 1;
    *reason = L"ADpassSvc.exe is neither in System32 nor the installed service binary";
    return 0;
}

static wchar_t **parse_entries(const wchar_t *data, DWORD bytes, size_t *count)
{
    size_t units = bytes / sizeof(wchar_t);
    size_t capacity = 8, n = 0;
    wchar_t *limit;
    wchar_t *p;
    wchar_t **entries;

    *count = 0;
    if (bytes % sizeof(wchar_t) != 0 || units < 2 || data[units - 1] != 0)
        return NULL;
    entries = (wchar_t **)malloc(capacity * sizeof(*entries));
    if (!entries)
        return NULL;
    limit = (wchar_t *)data + units;
    p = (wchar_t *)data;
    while (p < limit && *p) {
        wchar_t *next = p + wcslen(p) + 1;
        if (n == capacity) {
            wchar_t **grown;
            capacity *= 2;
            grown = (wchar_t **)realloc(entries, capacity * sizeof(*entries));
            if (!grown) {
                free(entries);
                return NULL;
            }
            entries = grown;
        }
        entries[n++] = p;
        p = next;
    }
    if (*p != 0) {
        free(entries);
        return NULL;
    }
    for (wchar_t *check = p; check < limit; check++) {
        if (*check != 0) {
            free(entries);
            return NULL;
        }
    }
    *count = n;
    return entries;
}

static int write_entries(HKEY key, wchar_t **entries, size_t count)
{
    size_t chars = 0;
    wchar_t *buffer = NULL;
    wchar_t *out;
    LONG rc;

    for (size_t i = 0; i < count; i++)
        chars += wcslen(entries[i]) + 1;
    buffer = (wchar_t *)malloc((chars + 1) * sizeof(wchar_t));
    if (!buffer)
        return fail(L"out of memory while building Notification Packages");
    out = buffer;
    for (size_t i = 0; i < count; i++) {
        size_t n = wcslen(entries[i]) + 1;
        memcpy(out, entries[i], n * sizeof(wchar_t));
        out += n;
    }
    out[0] = 0;
    rc = RegSetValueExW(key, ADP_LSA_VALUE, 0, REG_MULTI_SZ,
                        (const BYTE *)buffer, (DWORD)((chars + 1) * sizeof(wchar_t)));
    free(buffer);
    if (rc != ERROR_SUCCESS)
        return fail(L"cannot write Notification Packages (error %lu)", (unsigned long)rc);
    return 0;
}

static int attach_dll(int force)
{
    wchar_t self[1024];
    wchar_t dll[MAX_PATH];
    wchar_t system32[MAX_PATH];
    wchar_t *data = NULL;
    wchar_t **entries = NULL;
    size_t count = 0;
    DWORD type = 0, bytes = 0, self_len;
    HKEY key = NULL;
    LONG rc;
    int result;
    const wchar_t *reason = NULL;

    self_len = GetModuleFileNameW(NULL, self, sizeof(self) / sizeof(self[0]));
    if (!self_len || self_len >= sizeof(self) / sizeof(self[0]))
        return fail(L"cannot determine the ADpassSvc.exe path");
    if (!self_path_allowed(self, &reason))
        return fail(L"%ls", reason);
    if (!GetSystemDirectoryW(system32, MAX_PATH))
        return fail(L"cannot determine the System32 directory (error %lu)",
                    (unsigned long)GetLastError());
    if (_snwprintf(dll, MAX_PATH - 1, L"%ls\\%ls", system32, ADP_FILTER_DLL) < 0)
        return fail(L"cannot build the dastsPwdFilter.dll path");
    dll[MAX_PATH - 1] = 0;
    if (GetFileAttributesW(dll) == INVALID_FILE_ATTRIBUTES)
        return fail(L"dastsPwdFilter.dll was not found in System32 (%ls)", dll);
    if (!dll_identity_ok(dll))
        return fail(L"dastsPwdFilter.dll does not have the madeByDast ADpass version resource (%ls)", dll);

    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, ADP_LSA_KEY, 0,
                       KEY_READ | KEY_SET_VALUE, &key);
    if (rc != ERROR_SUCCESS)
        return fail(L"cannot open the LSA registry key (error %lu). Run elevated as Administrator.",
                    (unsigned long)rc);
    rc = RegQueryValueExW(key, ADP_LSA_VALUE, NULL, &type, NULL, &bytes);
    if (rc == ERROR_FILE_NOT_FOUND) {
        data = NULL;
        bytes = 0;
    } else if (rc != ERROR_SUCCESS) {
        result = fail(L"cannot read Notification Packages (error %lu)", (unsigned long)rc);
        goto done;
    } else {
        if (type != REG_MULTI_SZ) {
            result = fail(L"Notification Packages is not REG_MULTI_SZ (type %lu); refusing to edit",
                          (unsigned long)type);
            goto done;
        }
        data = (wchar_t *)malloc(bytes ? bytes : sizeof(wchar_t) * 2);
        if (!data) {
            result = fail(L"out of memory while reading Notification Packages");
            goto done;
        }
        if (!bytes) {
            data[0] = 0;
            data[1] = 0;
            bytes = sizeof(wchar_t) * 2;
        } else if (RegQueryValueExW(key, ADP_LSA_VALUE, NULL, NULL,
                                    (BYTE *)data, &bytes) != ERROR_SUCCESS) {
            result = fail(L"cannot read Notification Packages (error %lu)", (unsigned long)GetLastError());
            goto done;
        }
        entries = parse_entries(data, bytes, &count);
        if (!entries) {
            result = fail(L"Notification Packages is malformed; refusing to edit");
            goto done;
        }
        for (size_t i = 0; i < count; i++) {
            if (entry_is_token(entries[i])) {
                wprintf(L"dastsPwdFilter is already listed in Notification Packages.\n");
                free(entries);
                result = 0;
                goto done;
            }
        }
    }

    if (!force) {
        ADP_PPL_STATE state;
        DWORD ppl_value = 0;

        state = ppl_attach_state(&ppl_value);
        if (state == ADP_PPL_ON_CONFIGURED) {
            fwprintf(stderr,
                     L"ERROR: ATTACHDLL refused: RunAsPPL=%lu is configured - after the next "
                     L"reboot LSASS runs as a protected process and dastsPwdFilter.dll (not signed "
                     L"for protected processes) will NOT load, so password rules would not be enforced.\n",
                     (unsigned long)ppl_value);
            fwprintf(stderr,
                     L"Remedies: set RunAsPPL=0 and reboot (a UEFI lock requires physical presence "
                     L"confirmation at boot to clear), or deploy a filter DLL signed for protected "
                     L"processes. Re-run 'ADpassSvc.exe ATTACHDLL FORCE' to attach anyway.\n");
            result = 2;
            goto done;
        }
        if (state == ADP_PPL_ON_LIVE) {
            fwprintf(stderr,
                     L"ERROR: ATTACHDLL refused: LSASS currently runs as a protected process and "
                     L"dastsPwdFilter.dll is not signed for protected processes - it will not load "
                     L"and password rules would not be enforced (a UEFI lock keeps protection "
                     L"active even with RunAsPPL=0).\n");
            fwprintf(stderr,
                     L"Remedies: disable LSA protection (RunAsPPL=0; an existing UEFI lock requires "
                     L"physical presence confirmation at the next boot) and reboot, or deploy a "
                     L"filter DLL signed for protected processes. Re-run 'ADpassSvc.exe ATTACHDLL "
                     L"FORCE' to attach anyway.\n");
            result = 2;
            goto done;
        }
        if (state == ADP_PPL_ON_DEFAULT) {
            fwprintf(stderr,
                     L"WARNING: RunAsPPL is not set and this Windows version enables LSA protection "
                     L"by default on new installations. If this machine was installed (not upgraded) "
                     L"with this version, dastsPwdFilter.dll will NOT load after reboot and password "
                     L"rules will not be enforced.\n");
            fwprintf(stderr,
                     L"Continuing - after reboot verify event 0x4000010C (dastsPwdFilter initialized), "
                     L"or set RunAsPPL=0 explicitly to make this unambiguous.\n");
        } else if (state == ADP_PPL_OFF) {
            wprintf(L"LSA protection (RunAsPPL) is disabled - dastsPwdFilter will load.\n");
        }
    }

    if (!data) {
        wchar_t *initial[1];
        initial[0] = (wchar_t *)ADP_FILTER_TOKEN;
        result = write_entries(key, initial, 1);
    } else {
        wchar_t **all = (wchar_t **)malloc((count + 1) * sizeof(*all));
        if (!all) {
            result = fail(L"out of memory while attaching dastsPwdFilter");
            goto done;
        }
        for (size_t i = 0; i < count; i++)
            all[i] = entries[i];
        all[count] = (wchar_t *)ADP_FILTER_TOKEN;
        result = write_entries(key, all, count + 1);
        free(all);
    }
    if (result == 0)
        wprintf(L"dastsPwdFilter attached to Notification Packages. Reboot required before LSASS loads it.\n");

done:
    free(data);
    if (key)
        RegCloseKey(key);
    return result;
}

static int detach_dll(void)
{
    wchar_t self[1024];
    wchar_t dll[MAX_PATH];
    wchar_t system32[MAX_PATH];
    wchar_t *data = NULL;
    wchar_t **entries = NULL;
    wchar_t **kept = NULL;
    size_t count = 0, kept_count = 0, removed = 0;
    DWORD type = 0, bytes = 0, self_len;
    HKEY key = NULL;
    LONG rc;
    int result = 0;

    self_len = GetModuleFileNameW(NULL, self, sizeof(self) / sizeof(self[0]));
    (void)self_len;
    if (!GetSystemDirectoryW(system32, MAX_PATH))
        return fail(L"cannot determine the System32 directory (error %lu)",
                    (unsigned long)GetLastError());
    if (_snwprintf(dll, MAX_PATH - 1, L"%ls\\%ls", system32, ADP_FILTER_DLL) < 0)
        return fail(L"cannot build the dastsPwdFilter.dll path");
    dll[MAX_PATH - 1] = 0;
    if (GetFileAttributesW(dll) == INVALID_FILE_ATTRIBUTES)
        return fail(L"dastsPwdFilter.dll was not found in System32 (%ls)", dll);
    if (!dll_identity_ok(dll))
        return fail(L"dastsPwdFilter.dll does not have the madeByDast ADpass version resource (%ls)", dll);

    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, ADP_LSA_KEY, 0,
                       KEY_READ | KEY_SET_VALUE, &key);
    if (rc != ERROR_SUCCESS)
        return fail(L"cannot open the LSA registry key (error %lu). Run elevated as Administrator.",
                    (unsigned long)rc);
    rc = RegQueryValueExW(key, ADP_LSA_VALUE, NULL, &type, NULL, &bytes);
    if (rc == ERROR_FILE_NOT_FOUND) {
        wprintf(L"dastsPwdFilter is not listed in Notification Packages.\n");
        goto done;
    }
    if (rc != ERROR_SUCCESS) {
        result = fail(L"cannot read Notification Packages (error %lu)", (unsigned long)rc);
        goto done;
    }
    if (type != REG_MULTI_SZ) {
        result = fail(L"Notification Packages is not REG_MULTI_SZ (type %lu); refusing to edit",
                      (unsigned long)type);
        goto done;
    }
    data = (wchar_t *)malloc(bytes ? bytes : sizeof(wchar_t) * 2);
    if (!data) {
        result = fail(L"out of memory while reading Notification Packages");
        goto done;
    }
    if (!bytes) {
        data[0] = 0;
        data[1] = 0;
        bytes = sizeof(wchar_t) * 2;
    } else if (RegQueryValueExW(key, ADP_LSA_VALUE, NULL, NULL,
                                (BYTE *)data, &bytes) != ERROR_SUCCESS) {
        result = fail(L"cannot read Notification Packages (error %lu)", (unsigned long)GetLastError());
        goto done;
    }
    entries = parse_entries(data, bytes, &count);
    if (!entries) {
        result = fail(L"Notification Packages is malformed; refusing to edit");
        goto done;
    }
    kept = (wchar_t **)malloc((count ? count : 1) * sizeof(*kept));
    if (!kept) {
        result = fail(L"out of memory while detaching dastsPwdFilter");
        goto done;
    }
    for (size_t i = 0; i < count; i++) {
        if (entry_is_token(entries[i]))
            removed++;
        else
            kept[kept_count++] = entries[i];
    }
    if (!removed) {
        wprintf(L"dastsPwdFilter is not listed in Notification Packages.\n");
        result = 0;
        goto done;
    }
    result = write_entries(key, kept, kept_count);
    if (result == 0)
        wprintf(L"dastsPwdFilter removed from Notification Packages. Reboot required before LSASS stops loading it.\n");

done:
    free(kept);
    free(entries);
    free(data);
    if (key)
        RegCloseKey(key);
    return result;
}

int svc_attach_dll(int force)
{
    return attach_dll(force);
}

int svc_detach_dll(void)
{
    return detach_dll();
}

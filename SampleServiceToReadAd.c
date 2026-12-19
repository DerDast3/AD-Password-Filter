/*

cl /W4 /O2 ad_service.c /link advapi32.lib ole32.lib oleaut32.lib activeds.lib adsiid.lib


sc.exe create AdQuerySvc binPath= "C:\Path\To\ad_service.exe" obj= "LocalSystem" start= demand
sc.exe start AdQuerySvc




*/


#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <oleauto.h>
#include <activeds.h>
#include <stdio.h>
#include <wchar.h>

#define SERVICE_NAME L"AdQuerySvc"
#define LOG_PATH     L"C:\\ProgramData\\AdQuerySvc\\query.log"

static SERVICE_STATUS_HANDLE g_status_handle = NULL;
static SERVICE_STATUS        g_service_status = {0};
static HANDLE                g_stop_event = NULL;

static void LogLine(const wchar_t *msg) {
    CreateDirectoryW(L"C:\\ProgramData\\AdQuerySvc", NULL);
    FILE *fp = NULL;
    if (_wfopen_s(&fp, LOG_PATH, L"a, ccs=UTF-8") == 0 && fp) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        fwprintf(fp, L"[%04u-%02u-%02u %02u:%02u:%02u] %s\n",
                 st.wYear, st.wMonth, st.wDay,
                 st.wHour, st.wMinute, st.wSecond, msg);
        fclose(fp);
    }
}

static void SetServiceState(DWORD state, DWORD win32_exit_code, DWORD wait_hint) {
    static DWORD check_point = 1;
    g_service_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_service_status.dwCurrentState = state;
    g_service_status.dwWin32ExitCode = win32_exit_code;
    g_service_status.dwWaitHint = wait_hint;
    g_service_status.dwControlsAccepted =
        (state == SERVICE_START_PENDING) ? 0 : SERVICE_ACCEPT_STOP;
    g_service_status.dwCheckPoint =
        (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : check_point++;

    if (g_status_handle) {
        SetServiceStatus(g_status_handle, &g_service_status);
    }
}

static void QueryActiveDirectory(void) {
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr)) {
        LogLine(L"CoInitializeEx failed.");
        return;
    }

    IADs *p_root = NULL;
    IDirectorySearch *p_search = NULL;
    ADS_SEARCH_HANDLE h_search = NULL;
    VARIANT var_dn;
    VariantInit(&var_dn);

    hr = ADsOpenObject(L"LDAP://rootDSE", NULL, NULL,
                       ADS_SECURE_AUTHENTICATION,
                       &IID_IADs, (void **)&p_root);
    if (FAILED(hr) || !p_root) {
        LogLine(L"Failed to bind to LDAP://rootDSE.");
        goto cleanup;
    }

    BSTR bstr_attr = SysAllocString(L"defaultNamingContext");
    hr = p_root->lpVtbl->Get(p_root, bstr_attr, &var_dn);
    SysFreeString(bstr_attr);
    if (FAILED(hr) || var_dn.vt != VT_BSTR || !var_dn.bstrVal) {
        LogLine(L"Failed to read defaultNamingContext.");
        goto cleanup;
    }

    wchar_t ldap_path[512];
    swprintf(ldap_path, _countof(ldap_path), L"LDAP://%s", var_dn.bstrVal);

    hr = ADsOpenObject(ldap_path, NULL, NULL,
                       ADS_SECURE_AUTHENTICATION,
                       &IID_IDirectorySearch, (void **)&p_search);
    if (FAILED(hr) || !p_search) {
        LogLine(L"Failed to bind to domain container with IDirectorySearch.");
        goto cleanup;
    }

    ADS_SEARCHPREF_INFO pref;
    pref.dwSearchPref = ADS_SEARCHPREF_SEARCH_SCOPE;
    pref.vValue.dwType = ADSTYPE_INTEGER;
    pref.vValue.Integer = ADS_SCOPE_SUBTREE;
    p_search->lpVtbl->SetSearchPreference(p_search, &pref, 1);

    LPWSTR attrs[] = { L"sAMAccountName", L"distinguishedName" };
    hr = p_search->lpVtbl->ExecuteSearch(
        p_search,
        L"(&(objectCategory=person)(objectClass=user))",
        attrs,
        _countof(attrs),
        &h_search
    );
    if (FAILED(hr)) {
        LogLine(L"ExecuteSearch failed.");
        goto cleanup;
    }

    DWORD count = 0;
    while (p_search->lpVtbl->GetNextRow(p_search, h_search) != S_ADS_NOMORE_ROWS) {
        ADS_SEARCH_COLUMN col;
        if (SUCCEEDED(p_search->lpVtbl->GetColumn(p_search, h_search, L"sAMAccountName", &col))) {
            if (col.dwADsType == ADSTYPE_CASE_IGNORE_STRING && col.pADsValues) {
                wchar_t line[512];
                swprintf(line, _countof(line), L"User: %s", col.pADsValues->CaseIgnoreString);
                LogLine(line);
            }
            p_search->lpVtbl->FreeColumn(p_search, &col);
        }
        if (++count >= 25) {
            break; /* Keep sample log bounded */
        }
    }

cleanup:
    if (h_search && p_search) {
        p_search->lpVtbl->CloseSearchHandle(p_search, h_search);
    }
    if (p_search) {
        p_search->lpVtbl->Release(p_search);
    }
    VariantClear(&var_dn);
    if (p_root) {
        p_root->lpVtbl->Release(p_root);
    }
    CoUninitialize();
}

static DWORD WINAPI ServiceCtrlHandler(DWORD control, DWORD event_type,
                                       LPVOID event_data, LPVOID context) {
    (void)event_type;
    (void)event_data;
    (void)context;

    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        SetServiceState(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        if (g_stop_event) {
            SetEvent(g_stop_event);
        }
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static VOID WINAPI ServiceMain(DWORD argc, LPWSTR *argv) {
    (void)argc;
    (void)argv;

    g_status_handle = RegisterServiceCtrlHandlerExW(SERVICE_NAME, ServiceCtrlHandler, NULL);
    if (!g_status_handle) {
        return;
    }

    SetServiceState(SERVICE_START_PENDING, NO_ERROR, 3000);
    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_stop_event) {
        SetServiceState(SERVICE_STOPPED, GetLastError(), 0);
        return;
    }

    SetServiceState(SERVICE_RUNNING, NO_ERROR, 0);
    LogLine(L"Service started; querying Active Directory.");
    QueryActiveDirectory();

    WaitForSingleObject(g_stop_event, INFINITE);

    CloseHandle(g_stop_event);
    g_stop_event = NULL;
    SetServiceState(SERVICE_STOPPED, NO_ERROR, 0);
}

int wmain(void) {
    SERVICE_TABLE_ENTRYW table[] = {
        { SERVICE_NAME, ServiceMain },
        { NULL, NULL }
    };

    if (!StartServiceCtrlDispatcherW(table)) {
        return (int)GetLastError();
    }
    return 0;
}

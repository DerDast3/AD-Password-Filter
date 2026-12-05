#include "../common/protocol.h"

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>

static BOOL is_trusted_server(HANDLE pipe)
{
    static const WCHAR expected[] = L"adpasssvc.exe";
    ULONG pid = 0;
    HANDLE proc;
    WCHAR path[MAX_PATH];
    DWORD size = MAX_PATH;
    size_t elen, plen, off, i;
    BOOL ok = FALSE;

    if (!GetNamedPipeServerProcessId(pipe, &pid))
        return FALSE;
    proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    if (!proc)
        return FALSE;
    if (QueryFullProcessImageNameW(proc, 0, path, &size) && size > 0) {
        elen = (sizeof(expected) / sizeof(expected[0])) - 1;
        plen = (size_t)size;
        if (plen >= elen) {
            off = plen - elen;
            ok = TRUE;
            for (i = 0; i < elen; i++) {
                WCHAR a = path[off + i];
                WCHAR b = expected[i];
                if (a >= L'A' && a <= L'Z')
                    a += 32;
                if (a != b) {
                    ok = FALSE;
                    break;
                }
            }
        }
    }
    CloseHandle(proc);
    return ok;
}

int adp_pipe_call(const uint8_t *frame, uint32_t frame_len, uint32_t *verdict)
{
    HANDLE h = INVALID_HANDLE_VALUE;
    HANDLE ev = NULL;
    OVERLAPPED ov;
    DWORD transferred = 0;
    int attempt;
    int rc = -1;

    if (!frame || frame_len < ADPASS_HEADER_SIZE || !verdict)
        return -1;

    for (attempt = 0; attempt < 3; attempt++) {
        h = CreateFileW(ADPASS_PIPE_NAME_W, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                        OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (h != INVALID_HANDLE_VALUE)
            break;
        if (GetLastError() != ERROR_PIPE_BUSY)
            return -1;
        if (!WaitNamedPipeW(ADPASS_PIPE_NAME_W, ADPASS_CONNECT_TIMEOUT_MS))
            return -1;
    }
    if (h == INVALID_HANDLE_VALUE)
        return -1;
    if (!is_trusted_server(h)) {
        CloseHandle(h);
        return -1;
    }
    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev) {
        CloseHandle(h);
        return -1;
    }

    memset(&ov, 0, sizeof(ov));
    ov.hEvent = ev;
    if (!WriteFile(h, frame, frame_len, NULL, &ov)) {
        if (GetLastError() != ERROR_IO_PENDING)
            goto out;
        if (WaitForSingleObject(ev, ADPASS_IO_TIMEOUT_MS) != WAIT_OBJECT_0) {
            CancelIoEx(h, &ov);
            goto out;
        }
        if (!GetOverlappedResult(h, &ov, &transferred, FALSE) || transferred != frame_len)
            goto out;
    }

    ResetEvent(ev);
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = ev;
    if (!ReadFile(h, verdict, sizeof(uint32_t), NULL, &ov)) {
        if (GetLastError() != ERROR_IO_PENDING)
            goto out;
        if (WaitForSingleObject(ev, ADPASS_IO_TIMEOUT_MS) != WAIT_OBJECT_0) {
            CancelIoEx(h, &ov);
            goto out;
        }
        if (!GetOverlappedResult(h, &ov, &transferred, FALSE) || transferred != sizeof(uint32_t))
            goto out;
    }
    rc = 0;

out:
    CloseHandle(ev);
    CloseHandle(h);
    return rc;
}

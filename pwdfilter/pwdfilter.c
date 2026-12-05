#include "../common/protocol.h"
#include "pipeclient.h"

#include <windows.h>
#include <ntsecapi.h>

#define ADPASS_SAFE_PAYLOAD_MAX (ADPASS_MAX_PAYLOAD - 1024u)

BOOL WINAPI InitializeChangeNotify(void)
{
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
        if (adp_pipe_call(buf, frame_len, &verdict) == 0)
            result = verdict_to_result(verdict);
        else
            result = TRUE;
    } else {
        result = TRUE;
    }

    SecureZeroMemory(buf, frame_len);
    HeapFree(heap, 0, buf);
    return result;
}

/* Dialog scaling for ADpassGui, adapted from the SampleDialogZeug pattern:
   RC dialogs are designed on a 1920x1080 reference (Arial 12pt). The
   reference resolution lives in the registry (seed-if-missing, admin
   adjustable) and the scale factor = screen / reference is applied by
   patching the point size in the dialog template BEFORE the dialog is
   created - the dialog manager then lays out everything (positions,
   sizes, controls) with the scaled font. */

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "dialogscale.h"

#define DSZ_ROOT L"SOFTWARE\\madeByDast\\ADpassGui"
#define DSZ_REF_W_DEFAULT 1920u
#define DSZ_REF_H_DEFAULT 1080u
#define DSZ_BASE_PT 11

static float dsz_scale = 1.0f;

static DWORD dsz_reg_dword(const wchar_t *name, DWORD def, DWORD min)
{
    HKEY cfg = NULL;
    DWORD v = def, size = sizeof(DWORD), type;
    DWORD disp;

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, DSZ_ROOT, 0, NULL,
                        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE | KEY_QUERY_VALUE, NULL, &cfg, &disp) == ERROR_SUCCESS) {
        if (RegQueryValueExW(cfg, name, NULL, &type, (BYTE *)&v, &size) != ERROR_SUCCESS || type != REG_DWORD)
            v = def;
        RegSetValueExW(cfg, name, 0, REG_DWORD, (const BYTE *)&v, sizeof(DWORD));
        RegCloseKey(cfg);
    }
    if (v < min)
        v = min;
    return v;
}

void DszInit(void)
{
    DWORD w = dsz_reg_dword(L"DesignWidth", DSZ_REF_W_DEFAULT, 320);
    DWORD h = dsz_reg_dword(L"DesignHeight", DSZ_REF_H_DEFAULT, 320);
    DWORD fs = dsz_reg_dword(L"FontSize", 0, 0);
    float sx, sy;

    /* FontSize override: 0 (default, seeded when missing) = compute the
       scale from DesignWidth/DesignHeight; 4..96 = use that point size
       directly instead of the relative computation. */
    if (fs > 3 && fs < 97) {
        dsz_scale = (float)fs / (float)DSZ_BASE_PT;
        return;
    }

    sx = (float)GetSystemMetrics(SM_CXSCREEN) / (float)w;
    sy = (float)GetSystemMetrics(SM_CYSCREEN) / (float)h;
    dsz_scale = sx < sy ? sx : sy;
    if (dsz_scale < 0.5f)
        dsz_scale = 0.5f;
    if (dsz_scale > 4.0f)
        dsz_scale = 4.0f;
}

/* Walk one "name or ordinal" field (0x0000 = none, 0xFFFF + WORD = ordinal id,
   otherwise NUL-terminated wide string). */
static WORD *dsz_skip_name_id(WORD *p)
{
    if (*p == 0x0000)
        p++;
    else if (*p == 0xFFFF)
        p += 2;
    else {
        while (*p)
            p++;
        p++;
    }
    return p;
}

/* Patch the template point size (in place in the WRITABLE COPY of the
   locked resource - MSVC linkers map .rsrc read-only, writing into the
   locked resource itself faults there; see HANDOFF.md bug list):
   classic DLGTEMPLATE header is 18 bytes (9 WORDs), DIALOGEX header
   26 bytes (13 WORDs); style DWORD at offset 0 (classic) resp. 12
   (DIALOGEX, after dlgver+signature+helpID). */
static void dsz_patch(DLGTEMPLATE *tpl)
{
    WORD *w = (WORD *)tpl, *p;
    int is_ex;
    DWORD style;
    WORD oldsz;

    if (!tpl)
        return;
    is_ex = (w[0] == 1 && w[1] == 0xFFFF);
    style = is_ex ? *(const DWORD *)((const BYTE *)tpl + 12) : tpl->style;
    if (!(style & DS_SETFONT))
        return;

    p = (WORD *)tpl + (is_ex ? 13 : 9);
    p = dsz_skip_name_id(p); /* menu */
    p = dsz_skip_name_id(p); /* class */
    p = dsz_skip_name_id(p); /* title */

    oldsz = *p;
    {
        WORD newsz = (WORD)((float)oldsz * dsz_scale + 0.5f);
        *p = newsz;
        if (is_ex)
            p += 2; /* weight, italic+charset */
        else
            p += 1;
        while (*p)
            p++;
        p++;

        if (GetEnvironmentVariableA("ADPASS_DEBUG", NULL, 0) > 0) {
            char m[160];
            snprintf(m, sizeof(m), "[dbg] dsz: %s pointsize %u -> %u (scale %.2f)",
                     is_ex ? "DIALOGEX" : "DIALOG", (unsigned)oldsz, (unsigned)newsz, dsz_scale);
            OutputDebugStringA(m);
            fprintf(stderr, "%s\n", m);
        }
    }
}

HWND GuiCreateDialogParam(HINSTANCE hInst, const wchar_t *templateName,
                          HWND hWndParent, DLGPROC dlgProc, LPARAM initParam)
{
    HRSRC hr = FindResourceW(hInst, templateName, (LPCWSTR)RT_DIALOG);
    HGLOBAL hg = hr ? LoadResource(hInst, hr) : NULL;
    void *copy = NULL;
    HWND result = NULL;

    if (hg) {
        DWORD size = SizeofResource(hInst, hr);
        const void *src = LockResource(hg);
        if (src && size) {
            copy = HeapAlloc(GetProcessHeap(), 0, size);
            if (copy) {
                memcpy(copy, src, size);
                dsz_patch((DLGTEMPLATE *)copy);
                result = CreateDialogIndirectParamW(hInst, (LPCDLGTEMPLATEW)copy,
                                                    hWndParent, dlgProc, initParam);
            }
        }
    }
    if (copy)
        HeapFree(GetProcessHeap(), 0, copy);
    if (result)
        PostMessageW(result, DSZ_WM_POSTINIT, 0, 0);
    return result;
}

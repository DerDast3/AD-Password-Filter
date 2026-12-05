/* Dialog scaling for ADpassGui, based on the SampleDialogZeug pattern:
   RC dialogs are designed on a 1920x1080 reference (Arial 12pt). The
   reference resolution is stored in the registry (seed-if-missing) and
   the scale factor = screen/reference sizes the dialog font. Because
   DS_CONTROL child dialogs do not get the template font, the font is
   set explicitly via WM_SETFONT and every control is repositioned from
   the dialog template (DLU x font metrics -> pixels). */

#include <windows.h>
#include <stdio.h>
#include "dialogscale.h"

#define DSZ_ROOT L"SOFTWARE\\madeByDast\\ADpassGui"
#define DSZ_REF_W_DEFAULT 1920u
#define DSZ_REF_H_DEFAULT 1080u
#define DSZ_BASE_PT 12

static float dsz_scale = 1.0f;
static HFONT dsz_font = NULL;

static DWORD dsz_reg_dword(const wchar_t *name, DWORD def)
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
    if (v < 320)
        v = 320;
    return v;
}

void DszInit(void)
{
    DWORD w = dsz_reg_dword(L"DesignWidth", DSZ_REF_W_DEFAULT);
    DWORD h = dsz_reg_dword(L"DesignHeight", DSZ_REF_H_DEFAULT);
    float sx, sy;
    HDC hdc;

    sx = (float)GetSystemMetrics(SM_CXSCREEN) / (float)w;
    sy = (float)GetSystemMetrics(SM_CYSCREEN) / (float)h;
    dsz_scale = sx < sy ? sx : sy;
    if (dsz_scale < 0.5f)
        dsz_scale = 0.5f;
    if (dsz_scale > 4.0f)
        dsz_scale = 4.0f;

    hdc = GetDC(NULL);
    {
        int px = -MulDiv((int)(DSZ_BASE_PT * dsz_scale + 0.5f), GetDeviceCaps(hdc, LOGPIXELSY), 72);
        dsz_font = CreateFontW(px, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Arial");
    }
    ReleaseDC(NULL, hdc);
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

/* Reposition all controls of a dialog according to the dialog template
   (DLU coordinates converted with the dialog's current font). */
static void dsz_relayout(HWND dlg, HGLOBAL hg)
{
    DLGTEMPLATE *tpl = (DLGTEMPLATE *)LockResource(hg);
    WORD *w = (WORD *)tpl;
    WORD *p;
    WORD cdit, i;
    DWORD style;
    TEXTMETRICW tm;
    int dlux, dluy;
    HDC hdc;
    HFONT of;

    if (!tpl)
        return;
    if (w[0] == 1 && w[1] == 0xFFFF) {
        /* DIALOGEX: dlgver, signature (2 WORDs), then helpID, exStyle, style
           (3 DWORDs) - cdit follows at WORD index 8 */
        style = *(const DWORD *)((const BYTE *)tpl + 12);
        p = (WORD *)tpl + 8;
    } else {
        /* classic: style DWORD at offset 0 - cdit at WORD index 2 */
        style = tpl->style;
        p = (WORD *)tpl + 2;
    }
    cdit = *p++;
    p += 4; /* x, y, cx, cy */

    p = dsz_skip_name_id(p); /* menu */
    p = dsz_skip_name_id(p); /* class */
    p = dsz_skip_name_id(p); /* title */
    if (style & DS_SETFONT) {
        if (w[0] == 1 && w[1] == 0xFFFF)
            p += 2; /* pointsize, weight */
        else
            p += 1; /* pointsize */
        if (w[0] == 1 && w[1] == 0xFFFF)
            p += 1; /* italic + charset (2 BYTEs) */
        while (*p)
            p++;
        p++;
    }

    hdc = GetDC(dlg);
    of = (HFONT)SelectObject(hdc, dsz_font);
    GetTextMetricsW(hdc, &tm);
    dlux = tm.tmAveCharWidth / 4;
    dluy = tm.tmHeight / 8;
    SelectObject(hdc, of);
    ReleaseDC(dlg, hdc);
    if (dlux < 1)
        dlux = 1;
    if (dluy < 1)
        dluy = 1;

    p = (WORD *)(((uintptr_t)p + 3) & ~(uintptr_t)3);
    for (i = 0; i < cdit; i++) {
        WORD ix, iy, icx, icy, id;
        HWND ctrl;
        RECT r;

        p += 4; /* style, exStyle (DWORDs) */
        ix = *p++;
        iy = *p++;
        icx = *p++;
        icy = *p++;
        id = *p++;
        p = dsz_skip_name_id(p); /* class */
        p = dsz_skip_name_id(p); /* title */
        {
            WORD extra = *p++;
            if (extra)
                p += extra;
        }
        p = (WORD *)(((uintptr_t)p + 3) & ~(uintptr_t)3);

        ctrl = GetDlgItem(dlg, id);
        if (!ctrl)
            continue;
        r.left = ix * dlux;
        r.top = iy * dluy;
        r.right = r.left + icx * dlux;
        r.bottom = r.top + icy * dluy;
        SetWindowPos(ctrl, NULL, r.left, r.top, r.right - r.left, r.bottom - r.top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
    }
}

HWND GuiCreateDialogParam(HINSTANCE hInst, const wchar_t *templateName,
                          HWND hWndParent, DLGPROC dlgProc, LPARAM initParam)
{
    HRSRC hr = FindResourceW(hInst, templateName, (LPCWSTR)RT_DIALOG);
    HGLOBAL hg = hr ? LoadResource(hInst, hr) : NULL;
    HWND result;

    if (!hg)
        return NULL;
    result = CreateDialogParamW(hInst, templateName, hWndParent, dlgProc, initParam);
    if (result && dsz_font) {
        SendMessageW(result, WM_SETFONT, (WPARAM)dsz_font, MAKELPARAM(TRUE, 0));
        dsz_relayout(result, hg);
        PostMessageW(result, DSZ_WM_POSTINIT, 0, 0);
    }
    return result;
}

HFONT DszFont(void)
{
    return dsz_font;
}

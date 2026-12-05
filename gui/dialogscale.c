/* Dialog font scaling, adapted from the SampleDialogZeug.c pattern:
   the RC templates are designed on a 1920x1080 reference (Arial 12pt);
   before the dialog is created, the point size in the locked resource
   is patched with reference size / actual screen size. */

#include <windows.h>
#include <stdio.h>

#define DSZ_ROOT L"SOFTWARE\\madeByDast\\ADpassGui"

static float dsz_scale = 1.0f;

static DWORD dsz_reg_dword(const wchar_t *name, DWORD def)
{
    HKEY cfg = NULL;
    DWORD v = def, size = sizeof(DWORD), type;
    DWORD disp;
    (void)disp;

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, DSZ_ROOT, 0, NULL,
                        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE | KEY_QUERY_VALUE, NULL, &cfg, &disp) == ERROR_SUCCESS) {
        (void)0;
        if (RegQueryValueExW(cfg, name, NULL, &type, (BYTE *)&v, &size) != ERROR_SUCCESS || type != REG_DWORD)
            v = def;
        RegSetValueExW(cfg, name, 0, REG_DWORD, (const BYTE *)&v, sizeof(DWORD));
        RegCloseKey(cfg);
    }
    return v;
}

void DszInit(void)
{
    DWORD w = dsz_reg_dword(L"DesignWidth", 1920);
    DWORD h = dsz_reg_dword(L"DesignHeight", 1080);
    float sx, sy;

    if (w < 640) w = 640;
    if (h < 480) h = 480;
    sx = (float)GetSystemMetrics(SM_CXSCREEN) / (float)w;
    sy = (float)GetSystemMetrics(SM_CYSCREEN) / (float)h;
    dsz_scale = sx < sy ? sx : sy;
    if (dsz_scale < 0.5f)
        dsz_scale = 0.5f;
    if (dsz_scale > 4.0f)
        dsz_scale = 4.0f;
}

static LPWORD dsz_skip_name_id(LPWORD lpw)
{
    if (*lpw == 0x0000)
        lpw++;
    else if (*lpw == 0xFFFF)
        lpw += 2;
    else {
        while (*lpw)
            lpw++;
        lpw++;
    }
    return lpw;
}

static void dsz_patch(HGLOBAL hg)
{
    DLGTEMPLATE *tpl;
    WORD *p;

    tpl = (DLGTEMPLATE *)LockResource(hg);
    if (!tpl)
        return;
    if (!(tpl->style & DS_SETFONT))
        return;
    p = (WORD *)(tpl + 1);
    p = dsz_skip_name_id(p);
    p = dsz_skip_name_id(p);
    p = dsz_skip_name_id(p);
    *p = (WORD)((float)(*p) * dsz_scale + 0.5f);
}

HWND GuiCreateDialogParam(HINSTANCE hInst, const wchar_t *templateName,
                          HWND hWndParent, DLGPROC dlgProc, LPARAM initParam)
{
    HRSRC hr = FindResourceA(hInst, (LPCSTR)templateName, (LPCSTR)RT_DIALOG);
    HGLOBAL hg = hr ? LoadResource(hInst, hr) : NULL;
    HWND result = NULL;

    if (!hg)
        return NULL;
    dsz_patch(hg);
    result = CreateDialogIndirectParamW(hInst, (LPCDLGTEMPLATEW)LockResource(hg),
                                        hWndParent, dlgProc, initParam);
    return result;
}

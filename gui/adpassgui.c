/* madeByDast ADpassGui - registry editor for the ADpassSvc rule structure.
   Dialog-based (CreateDialog + RC templates), no custom window class.
   All edits happen in an in-memory model; only Apply writes to the
   registry (HKLM\SOFTWARE\madeByDast\ADpassSvc - elevated via manifest). */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <commctrl.h>
#include <richedit.h>
#include <ntsecapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "resource.h"
#include "dialogscale.h"
#include "adbrowse.h"
#include "../pwsvc/adquery.h"
#include "../common/util.h"
#include "../common/sids.h"
#include "../common/rex.h"
#include "../common/pwdstrength.h"
#include "../pwsvc/rules.h"

#ifdef __GNUC__
__attribute__((format(printf, 1, 0)))
#endif
static void dbg_logf(const char *fmt, ...);

#define APP_REG_ROOT L"SOFTWARE\\madeByDast\\ADpassSvc"
#include "../common/knowngroups_seed.h"

#ifdef __GNUC__
#pragma GCC diagnostic ignored "-Wdangling-pointer"
#endif

#define APP_REG_ROOT L"SOFTWARE\\madeByDast\\ADpassSvc"
#define APP_REG_RULES L"SOFTWARE\\madeByDast\\ADpassSvc\\Rules"
#define APP_REG_POLICIES L"SOFTWARE\\madeByDast\\ADpassSvc\\Policies"
#define APP_REG_PATTERNS L"SOFTWARE\\madeByDast\\ADpassSvc\\patterns"
#define APP_REG_KG L"SOFTWARE\\madeByDast\\ADpassSvc\\KnownGroups"
#define APP_REG_KNOWNOU L"SOFTWARE\\madeByDast\\ADpassSvc\\KnownOUs"
#define APP_REG_CACHE L"SOFTWARE\\madeByDast\\ADpassSvc\\Cache"

#define MAX_RULES 256
#define MAX_POLICIES 64
#define MAX_PATGROUPS 32
#define MAX_PATVALS 128
#define MAX_KG 64
#define MAX_OU 64
#define NTAB 8

typedef struct {
    char id[32];
    char condition[4096];
    uint32_t weight;
    char policy[64];
} GUI_RULE;

typedef struct {
    char name[64];
    uint32_t minlength;
    uint32_t minbits;
    int upper, lower, digit, special, forbidacc, forbidfull;
} GUI_POLICY;

typedef struct {
    char name[64];
    char regex[512];
} GUI_PATTERN;

typedef struct {
    char group[64];
    int n;
    GUI_PATTERN vals[MAX_PATVALS];
} GUI_PATGROUP;

typedef struct {
    char alias[64];
    char value[128];
} GUI_KG;

typedef struct {
    char name[64];
    char guid[48];
} GUI_OU;

static GUI_RULE g_rules[MAX_RULES];
static int g_nrules = 0;
static GUI_POLICY g_policies[MAX_POLICIES];
static int g_npolicies = 0;
static GUI_PATGROUP g_groups[MAX_PATGROUPS];
static int g_ngroups = 0;
static GUI_KG g_known[MAX_KG];
static int g_nknown = 0;
static GUI_OU g_ous[MAX_OU];
static int g_nous = 0;
static DWORD g_maxclients = 32, g_connto = 1000, g_ioto = 2000, g_cacheref = 900;

static int g_dirty = 0;
static HWND g_main, g_tab;
static HWND g_tabWnd[NTAB];
static HINSTANCE g_hInst;
static HFONT g_title_font, g_mono_font;
static int g_suppressEdit = 0;

static int g_selRules = -1, g_selPolicies = -1, g_selGroup = -1, g_selVal = -1, g_selKG = -1, g_selOU = -1;

static adp_sid g_domsid;
static int g_domsid_ok = 0;

/* ---------------- small helpers ---------------- */

static void lv_add_column(HWND lv, const wchar_t *text, int width, int sub)
{
    LVCOLUMNW c;

    memset(&c, 0, sizeof(c));
    c.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    c.pszText = (LPWSTR)text;
    c.cx = width;
    c.iSubItem = sub;
    ListView_InsertColumn(lv, sub, &c);
}

/* Stretch two columns proportionally (pct_first %) over the full client
   width, reserving a vertical-scrollbar width only when the item count
   actually needs one (re-run after every list rebuild). */
static void lv_set_columns(HWND lv, int pct_first)
{
    RECT r;
    int items, spacing, w, w0, sub = 0;

    if (!GetClientRect(lv, &r) || r.right <= 0)
        return;
    items = ListView_GetItemCount(lv);
    spacing = HIWORD(ListView_GetItemSpacing(lv, FALSE));
    if (items > 0 && items * spacing >= r.bottom - r.top)
        sub = GetSystemMetrics(SM_CXVSCROLL);
    w = r.right - sub;
    w0 = w * pct_first / 100;
    ListView_SetColumnWidth(lv, 0, w0);
    ListView_SetColumnWidth(lv, 1, w - w0);
    dbg_logf("lv_set_columns: client=%d sub=%d col0=%d col1=%d items=%d",
             r.right, sub, w0, w - w0, ListView_GetItemCount(lv));
}

static int dbg_enabled(void)
{
    HKEY k;
    DWORD v = 0, size = sizeof(DWORD), type;
    static int env_checked = -1;
    static int env_on = 0;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, APP_REG_ROOT, 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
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

static void dbg_logf(const char *fmt, ...)
{
    static FILE *f = NULL;
    static int opened = 0;
    char buf[1024];
    va_list ap;

    if (!dbg_enabled())
        return;
    if (!opened) {
        wchar_t dir[MAX_PATH], path[MAX_PATH];
        DWORD n = GetEnvironmentVariableW(L"ProgramData", dir, MAX_PATH);
        if (n && n < MAX_PATH - 32) {
            CreateDirectoryW(dir, NULL);
            wcscat(dir, L"\\madeByDast");
            CreateDirectoryW(dir, NULL);
            _snwprintf(path, MAX_PATH, L"%s\\ADpassGui.log", dir);
            f = _wfopen(path, L"ab");
        }
        opened = 1;
    }
    if (!f)
        return;
    va_start(ap, fmt);
    _vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
    va_end(ap);
    strcat(buf, "\n");
    fputs(buf, f);
    fflush(f);
    OutputDebugStringA(buf);
    {
        HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode;
        if (h && h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode)) {
            DWORD written = 0;
            WriteFile(h, buf, (DWORD)strlen(buf), &written, NULL);
        }
    }
}

static void Statusf(const wchar_t *fmt, ...)
{
    wchar_t buf[1024];
    va_list ap;

    va_start(ap, fmt);
    _vsnwprintf(buf, 1023, fmt, ap);
    va_end(ap);
    buf[1023] = 0;
    SetDlgItemTextW(g_main, IDC_STATUS, buf);
}

/* mingw _vsnwprintf does not reliably support %hs - narrow strings are
   converted at the call site and passed as %ls instead. */
static wchar_t *widen(const char *s)
{
    uint16_t *w = NULL;
    size_t n = 0;

    if (adp_utf8_to_utf16(s, strlen(s), &w, &n) == 0 && w)
        return (wchar_t *)w;
    {
        wchar_t *empty = (wchar_t *)malloc(sizeof(wchar_t));
        if (empty)
            empty[0] = 0;
        return empty;
    }
}

/* Edit controls deliver programmatic EN_CHANGE asynchronously (queued):
   after a load sequence with g_suppressEdit the queued notifications fire
   with the flag already cleared and spuriously mark the model dirty
   (close prompt despite Apply). Purge them while suppression is active. */
static void purge_queued_edit_commands(void)
{
    MSG m;

    g_suppressEdit = 1;
    Sleep(30);   /* the EN_CHANGE posts of SetDlgItemText arrive late */
    while (PeekMessageW(&m, NULL, WM_COMMAND, WM_COMMAND, PM_REMOVE))
        ;
    g_suppressEdit = 0;
}

static void MarkDirty(void)
{
    if (!g_dirty) {
        g_dirty = 1;
        dbg_logf("MarkDirty fired");
        Statusf(L"Unsaved changes - use Apply to write them to the registry.");
    }
}

static HWND Dlg(int tab, int id)
{
    return GetDlgItem(g_tabWnd[tab], id);
}

static HFONT derive_dialog_font(HWND h, int height_pct, LONG weight, const wchar_t *face)
{
    HFONT base = (HFONT)SendMessageW(h, WM_GETFONT, 0, 0);
    LOGFONTW lf;
    LONG height;
    int negative;

    if (!base || GetObjectW(base, sizeof(lf), &lf) != sizeof(lf))
        return NULL;
    if (height_pct != 100) {
        negative = lf.lfHeight < 0;
        height = negative ? -lf.lfHeight : lf.lfHeight;
        height = (LONG)(((LONGLONG)height * height_pct + 50) / 100);
        if (height < 1)
            height = 1;
        lf.lfHeight = negative ? -height : height;
    }
    if (weight > 0)
        lf.lfWeight = weight;
    if (face) {
        wcsncpy(lf.lfFaceName, face, LF_FACESIZE - 1);
        lf.lfFaceName[LF_FACESIZE - 1] = 0;
    }
    return CreateFontIndirectW(&lf);
}

static void set_derived_font(int tab, int id, HFONT font)
{
    if (font)
        SendMessageW(Dlg(tab, id), WM_SETFONT, (WPARAM)font, TRUE);
}

static BOOL CALLBACK decorative_group_back(HWND child, LPARAM lp)
{
    wchar_t cls[16];
    LONG style;

    (void)lp;
    GetClassNameW(child, cls, 16);
    style = (LONG)GetWindowLongPtrW(child, GWL_STYLE);
    if (wcscmp(cls, L"Button") == 0 && (style & BS_TYPEMASK) == BS_GROUPBOX)
        SetWindowPos(child, HWND_BOTTOM, 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    return TRUE;
}

static void visual_styles_init(HWND h)
{
    const DWORD list_style = LVS_EX_DOUBLEBUFFER | LVS_EX_FULLROWSELECT;
    int i;

    for (i = 0; i < NTAB; i++)
        if (g_tabWnd[i])
            EnumChildWindows(g_tabWnd[i], decorative_group_back, 0);
    g_title_font = derive_dialog_font(h, 125, FW_SEMIBOLD, NULL);
    if (g_title_font)
        SendMessageW(GetDlgItem(h, IDC_BRAND_TITLE), WM_SETFONT,
                     (WPARAM)g_title_font, TRUE);
    g_mono_font = derive_dialog_font(Dlg(0, IDC_R_COND), 100, 0, L"Consolas");
    set_derived_font(0, IDC_R_COND, g_mono_font);
    set_derived_font(2, IDC_V_REGEX, g_mono_font);
    set_derived_font(6, IDC_T_COND, g_mono_font);
    set_derived_font(6, IDC_T_OUT, g_mono_font);
    ListView_SetExtendedListViewStyle(Dlg(2, IDC_V_LIST), list_style);
    ListView_SetExtendedListViewStyle(Dlg(3, IDC_OU_LIST),
                                      list_style | LVS_EX_GRIDLINES);
    ListView_SetExtendedListViewStyle(Dlg(4, IDC_K_LIST),
                                      list_style | LVS_EX_GRIDLINES);
}

static void visual_styles_destroy(void)
{
    if (g_title_font)
        DeleteObject(g_title_font);
    if (g_mono_font)
        DeleteObject(g_mono_font);
    g_title_font = NULL;
    g_mono_font = NULL;
}

static void get_edit_utf8(HWND parent, int id, char *out, size_t cap)
{
    wchar_t buf[4096];
    char *u8 = NULL;
    size_t n = 0;

    GetDlgItemTextW(parent, id, buf, 4096);
    out[0] = '\0';
    if (adp_utf16_to_utf8((const uint16_t *)buf, wcslen(buf), &u8, &n) == 0 && u8) {
        strncpy(out, u8, cap - 1);
        out[cap - 1] = '\0';
        free(u8);
    }
}

static void set_edit_utf8(HWND parent, int id, const char *utf8)
{
    uint16_t *w = NULL;
    size_t n = 0;

    if (adp_utf8_to_utf16(utf8, strlen(utf8), &w, &n) == 0 && w) {
        g_suppressEdit = 1;
        SetDlgItemTextW(parent, id, (const wchar_t *)w);
        g_suppressEdit = 0;
        free(w);
    }
}

static int get_edit_uint(HWND parent, int id, uint32_t *out)
{
    wchar_t buf[64];
    unsigned long long v = 0;

    GetDlgItemTextW(parent, id, buf, 64);
    if (!buf[0])
        return -1;
    for (wchar_t *p = buf; *p; p++) {
        if (*p < L'0' || *p > L'9')
            return -1;
        v = v * 10ull + (unsigned long long)(*p - L'0');
        if (v > 0xFFFFFFFFull)
            return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

/* ---------------- registry helpers ---------------- */

static HKEY reg_open_cfg(DWORD access)
{
    HKEY k = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, APP_REG_ROOT, 0, access, &k) != ERROR_SUCCESS)
        return NULL;
    return k;
}

static int reg_get_string(const wchar_t *sub, const wchar_t *value, char *out, size_t cap)
{
    HKEY k = NULL;
    wchar_t buf[2048];
    DWORD size = sizeof(buf), type;
    char *u8 = NULL;
    size_t n = 0;
    int rc = -1;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExW(k, value, NULL, &type, (BYTE *)buf, &size) == ERROR_SUCCESS &&
            (type == REG_SZ || type == REG_EXPAND_SZ) && size >= 2) {
            wchar_t *w = buf;
            if (size / sizeof(wchar_t) > 0 && w[size / sizeof(wchar_t) - 1] == 0)
                size -= sizeof(wchar_t);
            if (adp_utf16_to_utf8((const uint16_t *)w, size / sizeof(wchar_t), &u8, &n) == 0 && u8) {
                strncpy(out, u8, cap - 1);
                out[cap - 1] = '\0';
                rc = 0;
                free(u8);
            }
        }
        RegCloseKey(k);
    }
    return rc;
}

static int reg_write_string(HKEY hk, const wchar_t *value, const char *utf8)
{
    uint16_t *w = NULL;
    size_t n = 0;
    int rc = -1;

    if (adp_utf8_to_utf16(utf8, strlen(utf8), &w, &n) == 0 && w) {
        rc = RegSetValueExW(hk, value, 0, REG_SZ, (const BYTE *)w, (DWORD)((n + 1) * sizeof(uint16_t))) == ERROR_SUCCESS ? 0 : -1;
        free(w);
    }
    return rc;
}

static int reg_write_dword(HKEY hk, const wchar_t *value, DWORD v)
{
    return RegSetValueExW(hk, value, 0, REG_DWORD, (const BYTE *)&v, sizeof(DWORD)) == ERROR_SUCCESS ? 0 : -1;
}


/* ---------------- model load ---------------- */

static void gui_load_all(void)
{
    HKEY root, sub;
    wchar_t name[64];
    DWORD name_len, idx;

    g_nrules = g_npolicies = g_ngroups = g_nknown = g_nous = 0;

    if ((root = reg_open_cfg(KEY_READ)) == NULL)
        return;

    if (RegOpenKeyExW(root, L"Rules", 0, KEY_READ, &sub) == ERROR_SUCCESS) {
        idx = 0;
        while (g_nrules < MAX_RULES) {
            HKEY rk;
            name_len = 64;
            if (RegEnumKeyExW(sub, idx, name, &name_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            idx++;
            if (RegOpenKeyExW(sub, name, 0, KEY_READ, &rk) == ERROR_SUCCESS) {
                wchar_t wcond[4096], wpol[64];
                DWORD size, type, weight = 0;
                GUI_RULE *r = &g_rules[g_nrules];

                memset(r, 0, sizeof(GUI_RULE));
                snprintf(r->id, sizeof(r->id), "%.31ls", name);
                size = sizeof(wcond);
                if (RegQueryValueExW(rk, L"Condition", NULL, &type, (BYTE *)wcond, &size) == ERROR_SUCCESS &&
                    (type == REG_SZ || type == REG_EXPAND_SZ)) {
                    if (size > sizeof(wcond) - sizeof(wchar_t))
                        size = sizeof(wcond) - sizeof(wchar_t);
                    wcond[size / sizeof(wchar_t)] = 0;
                    {
                        char *u8 = NULL;
                        size_t n = 0;
                        if (adp_utf16_to_utf8((const uint16_t *)wcond, wcslen(wcond), &u8, &n) == 0 && u8) {
                            strncpy(r->condition, u8, sizeof(r->condition) - 1);
                            free(u8);
                        }
                    }
                }
                size = sizeof(weight);
                if (RegQueryValueExW(rk, L"Weight", NULL, &type, (BYTE *)&weight, &size) == ERROR_SUCCESS && type == REG_DWORD)
                    r->weight = weight;
                size = sizeof(wpol);
                if (RegQueryValueExW(rk, L"Policy", NULL, &type, (BYTE *)wpol, &size) == ERROR_SUCCESS &&
                    (type == REG_SZ || type == REG_EXPAND_SZ) && wpol[0]) {
                    if (size > sizeof(wpol) - sizeof(wchar_t))
                        size = sizeof(wpol) - sizeof(wchar_t);
                    wpol[size / sizeof(wchar_t)] = 0;
                    {
                        char *u8 = NULL;
                        size_t n = 0;
                        if (adp_utf16_to_utf8((const uint16_t *)wpol, wcslen(wpol), &u8, &n) == 0 && u8) {
                            strncpy(r->policy, u8, sizeof(r->policy) - 1);
                            free(u8);
                        }
                    }
                }
                RegCloseKey(rk);
                g_nrules++;
            }
        }
        RegCloseKey(sub);
    }

    if (RegOpenKeyExW(root, L"Policies", 0, KEY_READ, &sub) == ERROR_SUCCESS) {
        idx = 0;
        while (g_npolicies < MAX_POLICIES) {
            HKEY pk;
            name_len = 64;
            if (RegEnumKeyExW(sub, idx, name, &name_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            idx++;
            if (RegOpenKeyExW(sub, name, 0, KEY_READ, &pk) == ERROR_SUCCESS) {
                GUI_POLICY *p = &g_policies[g_npolicies];
                DWORD v = 0, size = sizeof(DWORD), type;

                memset(p, 0, sizeof(GUI_POLICY));
                snprintf(p->name, sizeof(p->name), "%.63ls", name);
                if (RegQueryValueExW(pk, L"MinLength", NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS && type == REG_DWORD)
                    p->minlength = v;
                size = sizeof(DWORD);
                if (RegQueryValueExW(pk, L"MinBits", NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS && type == REG_DWORD)
                    p->minbits = v;
                size = sizeof(DWORD);
                p->upper = RegQueryValueExW(pk, L"RequireUpper", NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS ? v != 0 : 0;
                size = sizeof(DWORD);
                p->lower = RegQueryValueExW(pk, L"RequireLower", NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS ? v != 0 : 0;
                size = sizeof(DWORD);
                p->digit = RegQueryValueExW(pk, L"RequireDigit", NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS ? v != 0 : 0;
                size = sizeof(DWORD);
                p->special = RegQueryValueExW(pk, L"RequireSpecial", NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS ? v != 0 : 0;
                size = sizeof(DWORD);
                p->forbidacc = RegQueryValueExW(pk, L"ForbidAccountName", NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS ? v != 0 : 0;
                size = sizeof(DWORD);
                p->forbidfull = RegQueryValueExW(pk, L"ForbidFullName", NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS ? v != 0 : 0;
                RegCloseKey(pk);
                g_npolicies++;
            }
        }
        RegCloseKey(sub);
    }

    if (RegOpenKeyExW(root, L"patterns", 0, KEY_READ, &sub) == ERROR_SUCCESS) {
        wchar_t gname[64];
        DWORD gname_len;
        int gidx = 0;

        while (g_ngroups < MAX_PATGROUPS) {
            HKEY gk;
            gname_len = 64;
            if (RegEnumKeyExW(sub, gidx, gname, &gname_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            gidx++;
            if (RegOpenKeyExW(sub, gname, 0, KEY_READ, &gk) == ERROR_SUCCESS) {
                GUI_PATGROUP *g = &g_groups[g_ngroups];
                wchar_t vname[64];
                DWORD vname_len;
                int vidx = 0;

                memset(g, 0, sizeof(GUI_PATGROUP));
                snprintf(g->group, sizeof(g->group), "%.63ls", gname);
                while (g->n < MAX_PATVALS) {
                    BYTE data[1024];
                    DWORD vtype, vsize = sizeof(data);

                    vname_len = 64;
                    if (RegEnumValueW(gk, vidx, vname, &vname_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                        break;
                    vidx++;
                    if (RegQueryValueExW(gk, vname, NULL, &vtype, data, &vsize) == ERROR_SUCCESS &&
                        (vtype == REG_SZ || vtype == REG_EXPAND_SZ) && vsize >= 2) {
                        wchar_t vwide[512];
                        size_t wn = vsize / sizeof(wchar_t);
                        char *u8 = NULL;
                        size_t un = 0;
                        GUI_PATTERN *pt = &g->vals[g->n];
                        size_t k;

                        if (wn > 511)
                            wn = 511;
                        for (k = 0; k < wn; k++)
                            vwide[k] = ((wchar_t *)data)[k];
                        vwide[wn] = 0;
                        memset(pt, 0, sizeof(GUI_PATTERN));
                        snprintf(pt->name, sizeof(pt->name), "%.63ls", vname);
                        if (adp_utf16_to_utf8((const uint16_t *)vwide, wn, &u8, &un) == 0 && u8) {
                            strncpy(pt->regex, u8, sizeof(pt->regex) - 1);
                            pt->regex[sizeof(pt->regex) - 1] = '\0';
                            free(u8);
                            g->n++;
                        }
                    }
                }
                RegCloseKey(gk);
                g_ngroups++;
            }
        }
        RegCloseKey(sub);
    }

    if (RegOpenKeyExW(root, L"KnownGroups", 0, KEY_READ, &sub) == ERROR_SUCCESS) {
        idx = 0;
        while (g_nknown < MAX_KG) {
            BYTE data[256];
            DWORD vtype, vsize = sizeof(data);

            name_len = 64;
            if (RegEnumValueW(sub, idx, name, &name_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            idx++;
            if (RegQueryValueExW(sub, name, NULL, &vtype, data, &vsize) == ERROR_SUCCESS &&
                (vtype == REG_SZ || vtype == REG_EXPAND_SZ) && vsize >= 2 && name[0]) {
                wchar_t *w = (wchar_t *)data;
                size_t wn = vsize / sizeof(wchar_t);
                char *u8 = NULL;
                size_t un = 0;
                GUI_KG *kg = &g_known[g_nknown];
                wchar_t vwide[128];
                size_t k;

                if (wn > 127)
                    wn = 127;
                for (k = 0; k < wn; k++)
                    vwide[k] = w[k];
                vwide[wn] = 0;
                memset(kg, 0, sizeof(GUI_KG));
                snprintf(kg->alias, sizeof(kg->alias), "%.63ls", name);
                if (adp_utf16_to_utf8((const uint16_t *)vwide, wn, &u8, &un) == 0 && u8) {
                    strncpy(kg->value, u8, sizeof(kg->value) - 1);
                    kg->value[sizeof(kg->value) - 1] = '\0';
                    free(u8);
                    g_nknown++;
                }
            }
        }
        RegCloseKey(sub);
    }

    if (RegOpenKeyExW(root, L"KnownOUs", 0, KEY_READ, &sub) == ERROR_SUCCESS) {
        idx = 0;
        while (g_nous < MAX_OU) {
            BYTE data[256];
            DWORD vtype, vsize = sizeof(data);

            name_len = 64;
            if (RegEnumValueW(sub, idx, name, &name_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            idx++;
            if (RegQueryValueExW(sub, name, NULL, &vtype, data, &vsize) == ERROR_SUCCESS &&
                (vtype == REG_SZ || vtype == REG_EXPAND_SZ) && vsize >= 2 && name[0]) {
                wchar_t *w = (wchar_t *)data;
                size_t wn = vsize / sizeof(wchar_t);
                char *u8 = NULL;
                size_t un = 0;
                GUI_OU *ou = &g_ous[g_nous];
                wchar_t vwide[128];
                size_t k;

                if (wn > 127)
                    wn = 127;
                for (k = 0; k < wn; k++)
                    vwide[k] = w[k];
                vwide[wn] = 0;
                memset(ou, 0, sizeof(GUI_OU));
                snprintf(ou->name, sizeof(ou->name), "%.63ls", name);
                if (adp_utf16_to_utf8((const uint16_t *)vwide, wn, &u8, &un) == 0 && u8) {
                    strncpy(ou->guid, u8, sizeof(ou->guid) - 1);
                    ou->guid[sizeof(ou->guid) - 1] = '\0';
                    free(u8);
                    g_nous++;
                }
            }
        }
        RegCloseKey(sub);
    }

    {
        HKEY cfg = reg_open_cfg(KEY_READ);
        if (cfg) {
            DWORD v = 0, size = sizeof(DWORD), type;
            if (RegQueryValueExW(cfg, L"MaxClients", NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS && type == REG_DWORD)
                g_maxclients = v;
            size = sizeof(DWORD);
            if (RegQueryValueExW(cfg, L"ConnectTimeoutMs", NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS && type == REG_DWORD)
                g_connto = v;
            size = sizeof(DWORD);
            if (RegQueryValueExW(cfg, L"IoTimeoutMs", NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS && type == REG_DWORD)
                g_ioto = v;
            size = sizeof(DWORD);
            if (RegQueryValueExW(cfg, L"CacheRefreshSec", NULL, &type, (BYTE *)&v, &size) == ERROR_SUCCESS && type == REG_DWORD)
                g_cacheref = v;
            RegCloseKey(cfg);
        }
    }

    RegCloseKey(root);
    dbg_logf("model loaded: rules=%d policies=%d pattern-groups=%d knowngroups=%d knownou=%d "
             "maxclients=%u connto=%u ioto=%u cacheref=%u",
             g_nrules, g_npolicies, g_ngroups, g_nknown, g_nous,
             (unsigned)g_maxclients, (unsigned)g_connto, (unsigned)g_ioto, (unsigned)g_cacheref);
}

/* ---------------- callbacks for the rule engine ---------------- */

static int gui_alias_resolver(void *user, const char *alias, adp_sid *out)
{
    int i;
    (void)user;
    for (i = 0; i < g_nknown; i++) {
        if (adp_ci_eq(g_known[i].alias, alias)) {
            if (g_known[i].value[0] == 'S')
                return adp_sid_from_string(g_known[i].value, out);
            {
                uint32_t rid = 0;
                const char *p;
                if (!g_domsid_ok)
                    return -1;
                for (p = g_known[i].value; *p; p++)
                    rid = rid * 10 + (uint32_t)(*p - '0');
                return adp_sid_from_domain_rid(&g_domsid, rid, out);
            }
        }
    }
    return -1;
}

/* GUID -> DN resolution for the Test tab's IsLocated* predicates; uses the
   same LDAP path as the service (host set by "Load from AD", else the DC
   discovery). Returns -1 without AD - IsLocated* evaluates FALSE then.
   The allocated DNs are collected and freed by the Evaluate handler. */
static char *g_test_dns[32];
static int g_test_dn_count = 0;
static int g_test_host_set = 0;

static void gui_test_set_host(void)
{
    char host[256];

    if (g_test_host_set)
        return;
    if (adbrowse_find_dc(host, sizeof(host)))
        adq_set_ldap_host(host);
    g_test_host_set = 1;
}

static int gui_test_resolve_guid(void *user, const char *guid, const char **dn)
{
    char *d = NULL;
    (void)user;
    if (adq_dn_from_guid(guid, &d) != 0 || !d)
        return -1;
    if (g_test_dn_count >= 32) {
        free(d);
        return -1;
    }
    g_test_dns[g_test_dn_count++] = d;
    *dn = d;
    return 0;
}

static void gui_test_free_dns(void)
{
    while (g_test_dn_count > 0)
        free(g_test_dns[--g_test_dn_count]);
}

static int gui_notlike_cb(void *user, const char *group, const char *pwd, const char **matched)
{    int i, k;
    (void)user;
    for (i = 0; i < g_ngroups; i++) {
        if (!adp_ci_eq(g_groups[i].group, group))
            continue;
        for (k = 0; k < g_groups[i].n; k++) {
            char err[128];
            rex_t *r = rex_compile(g_groups[i].vals[k].regex, REX_NOCASE, err, sizeof(err));
            int hit;
            if (!r)
                continue;
            hit = rex_search(r, pwd, (int)strlen(pwd));
            rex_free(r);
            if (hit) {
                if (matched)
                    *matched = g_groups[i].vals[k].name;
                return 1;
            }
        }
    }
    return 0;
}

static int gui_ou_resolver(void *user, const char *name, const char **guid_out)
{
    int i;
    (void)user;
    for (i = 0; i < g_nous; i++) {
        if (adp_ci_eq(g_ous[i].name, name)) {
            *guid_out = g_ous[i].guid;
            return 0;
        }
    }
    return -1;
}

static void gui_load_domain_sid(void)
{
    char s[128];

    if (reg_get_string(APP_REG_CACHE, L"DomainSid", s, sizeof(s)) == 0 &&
        adp_sid_from_string(s, &g_domsid) == 0) {
        g_domsid_ok = 1;
        return;
    }
    {
        LSA_OBJECT_ATTRIBUTES oa;
        LSA_HANDLE policy = NULL;
        PPOLICY_ACCOUNT_DOMAIN_INFO info = NULL;
        NTSTATUS status;
        DWORD len;

        memset(&oa, 0, sizeof(oa));
        status = LsaOpenPolicy(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION, &policy);
        if (status == 0) {
            /* Primary (joined) domain - Account domain would be the local
               SAM domain on member machines (machine SID, wrong for
               KnownGroups RID composition) */
            status = LsaQueryInformationPolicy(policy, PolicyPrimaryDomainInformation, (PVOID *)&info);
            if (status == 0 && info && info->DomainSid) {
                len = GetSidLengthRequired((UCHAR)(*GetSidSubAuthorityCount(info->DomainSid)));
                if (adp_sid_from_binary((const uint8_t *)info->DomainSid, len, &g_domsid) == 0)
                    g_domsid_ok = 1;
            }
            if (info)
                LsaFreeMemory(info);
            LsaClose(policy);
        }
    }
}

/* KnownGroups INIT (same semantics as the service startup job):
   seed the well-known aliases, write-only-if-missing. */
static int gui_seed_knowngroups(void)
{
    HKEY sub = NULL;
    DWORD disp;
    size_t i;
    int seeded = 0;

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, APP_REG_KG, 0, NULL,
                        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE | KEY_QUERY_VALUE, NULL, &sub, &disp) != ERROR_SUCCESS)
        return -1;
    for (i = 0; i < (int)(sizeof(kg_seed_table) / sizeof(kg_seed_table[0])); i++) {
        wchar_t wname[64], wvalue[128];
        size_t k, n;

        n = strlen(kg_seed_table[i].name);
        for (k = 0; k < n && k < 63; k++)
            wname[k] = (wchar_t)(unsigned char)kg_seed_table[i].name[k];
        wname[k] = 0;
        n = strlen(kg_seed_table[i].value);
        for (k = 0; k < n && k < 127; k++)
            wvalue[k] = (wchar_t)(unsigned char)kg_seed_table[i].value[k];
        wvalue[k] = 0;

        if (RegQueryValueExW(sub, wname, NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND) {
            if (RegSetValueExW(sub, wname, 0, REG_SZ, (const BYTE *)wvalue, (DWORD)((n + 1) * sizeof(wchar_t))) == ERROR_SUCCESS)
                seeded++;
        }
    }
    RegCloseKey(sub);
    return seeded;
}

/* ---------------- apply (validation + write) ---------------- */

static void rules_list_rebuild(void);
static void patterns_name_button_update(HWND h);
static void policies_list_rebuild(void);
static void patterns_rebuild(void);
static void kg_list_rebuild(void);
static void ou_list_rebuild(void);
static void select_first_entries(void);
static void clamp_selections(void);
static void help_fill(HWND edit);
static void service_fields_load(void);
static void rules_load_ui(int idx);

static int gui_validate(char *err, size_t errsz)
{
    int i, k;
    char perr[128];

    for (i = 0; i < g_nrules; i++) {
        adp_node *ast;
        if (g_rules[i].weight > 0xFFFFFFFFu)
            { snprintf(err, errsz, "rule %s: invalid weight", g_rules[i].id); return -1; }
        ast = adp_parse_condition(g_rules[i].condition, perr, sizeof(perr));
        if (!ast) {
            snprintf(err, errsz, "rule %s: %s", g_rules[i].id, perr);
            return -1;
        }
        adp_node_free(ast);
        if (g_rules[i].policy[0]) {
            int found = 0;
            for (k = 0; k < g_npolicies; k++)
                if (adp_ci_eq(g_policies[k].name, g_rules[i].policy))
                    found = 1;
            if (!found) {
                snprintf(err, errsz, "rule %s references missing policy '%s'", g_rules[i].id, g_rules[i].policy);
                return -1;
            }
        }
    }
    for (i = 0; i < g_npolicies; i++) {
        if (g_policies[i].minlength > 65535) {
            snprintf(err, errsz, "policy %s: MinLength > 65535", g_policies[i].name);
            return -1;
        }
        if (g_policies[i].minbits > 1024) {
            snprintf(err, errsz, "policy %s: MinBits > 1024", g_policies[i].name);
            return -1;
        }
    }
    for (i = 0; i < g_ngroups; i++) {
        for (k = 0; k < g_groups[i].n; k++) {
            char rerr[128];
            rex_t *r = rex_compile(g_groups[i].vals[k].regex, REX_NOCASE, rerr, sizeof(rerr));
            if (!r) {
                snprintf(err, errsz, "pattern %s/%s: %s", g_groups[i].group, g_groups[i].vals[k].name, rerr);
                return -1;
            }
            rex_free(r);
        }
    }
    for (i = 0; i < g_nknown; i++) {
        if (strchr(g_known[i].value, 'S') == g_known[i].value) {
            adp_sid tmp;
            if (adp_sid_from_string(g_known[i].value, &tmp) != 0) {
                snprintf(err, errsz, "known group %s: invalid SID", g_known[i].alias);
                return -1;
            }
            adp_sid_free(&tmp);
        } else {
            for (const char *p = g_known[i].value; *p; p++)
                if (*p < '0' || *p > '9') {
                    snprintf(err, errsz, "known group %s: value must be a RID (digits) or full SID", g_known[i].alias);
                    return -1;
                }
        }
    }
    for (i = 0; i < g_nous; i++) {
        if (!adp_guid_valid(g_ous[i].guid)) {
            snprintf(err, errsz, "known OU %s: value must be an objectGUID (32 hex digits with dashes)", g_ous[i].name);
            return -1;
        }
    }
    if (g_maxclients < 1 || g_maxclients > 1024) {
        snprintf(err, errsz, "MaxClients out of range (1-1024)");
        return -1;
    }
    if (g_connto < 100 || g_connto > 60000 || g_ioto < 100 || g_ioto > 60000) {
        snprintf(err, errsz, "timeouts out of range (100-60000)");
        return -1;
    }
    if (g_cacheref < 30 || g_cacheref > 86400) {
        snprintf(err, errsz, "CacheRefreshSec out of range (30-86400)");
        return -1;
    }
    if (g_nrules == 0) {
        snprintf(err, errsz, "WARNING: no rules defined - the service will fail open (stock AD applies)");
    }
    return 0;
}

static void reg_write_all(void)
{
    HKEY root;
    DWORD disp;
    int i, k;
    wchar_t keyname[64];

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, APP_REG_RULES, 0, NULL,
                        REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL, &root, &disp) == ERROR_SUCCESS) {
        RegDeleteTreeW(root, NULL);
        for (i = 0; i < g_nrules; i++) {
            HKEY rk;
            _snwprintf(keyname, 64, L"%02u", (unsigned)(i + 1));
            if (RegCreateKeyExW(root, keyname, 0, NULL, REG_OPTION_NON_VOLATILE,
                                KEY_SET_VALUE, NULL, &rk, &disp) == ERROR_SUCCESS) {
                reg_write_string(rk, L"Condition", g_rules[i].condition);
                reg_write_dword(rk, L"Weight", g_rules[i].weight);
                if (g_rules[i].policy[0])
                    reg_write_string(rk, L"Policy", g_rules[i].policy);
                RegCloseKey(rk);
            }
        }
        RegCloseKey(root);
    }

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, APP_REG_POLICIES, 0, NULL,
                        REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL, &root, &disp) == ERROR_SUCCESS) {
        RegDeleteTreeW(root, NULL);
        for (i = 0; i < g_npolicies; i++) {
            HKEY pk;
            {
                uint16_t *w = NULL;
                size_t n = 0;
                if (adp_utf8_to_utf16(g_policies[i].name, strlen(g_policies[i].name), &w, &n) == 0 && w) {
                    RegCreateKeyExW(root, (const wchar_t *)w, 0, NULL, REG_OPTION_NON_VOLATILE,
                                    KEY_SET_VALUE, NULL, &pk, &disp);
                    free(w);
                } else
                    continue;
            }
            reg_write_dword(pk, L"MinLength", g_policies[i].minlength);
            reg_write_dword(pk, L"MinBits", g_policies[i].minbits);
            reg_write_dword(pk, L"RequireUpper", g_policies[i].upper ? 1 : 0);
            reg_write_dword(pk, L"RequireLower", g_policies[i].lower ? 1 : 0);
            reg_write_dword(pk, L"RequireDigit", g_policies[i].digit ? 1 : 0);
            reg_write_dword(pk, L"RequireSpecial", g_policies[i].special ? 1 : 0);
            reg_write_dword(pk, L"ForbidAccountName", g_policies[i].forbidacc ? 1 : 0);
            reg_write_dword(pk, L"ForbidFullName", g_policies[i].forbidfull ? 1 : 0);
            RegCloseKey(pk);
        }
        RegCloseKey(root);
    }

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, APP_REG_PATTERNS, 0, NULL,
                        REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL, &root, &disp) == ERROR_SUCCESS) {
        RegDeleteTreeW(root, NULL);
        for (i = 0; i < g_ngroups; i++) {
            HKEY gk;
            uint16_t *gw = NULL;
            size_t gn = 0;
            if (adp_utf8_to_utf16(g_groups[i].group, strlen(g_groups[i].group), &gw, &gn) != 0 || !gw)
                continue;
            if (RegCreateKeyExW(root, (const wchar_t *)gw, 0, NULL, REG_OPTION_NON_VOLATILE,
                                KEY_SET_VALUE, NULL, &gk, &disp) == ERROR_SUCCESS) {
                for (k = 0; k < g_groups[i].n; k++) {
                    uint16_t *nw = NULL;
                    size_t nn = 0;
                    if (adp_utf8_to_utf16(g_groups[i].vals[k].name, strlen(g_groups[i].vals[k].name), &nw, &nn) == 0 && nw) {
                        reg_write_string(gk, (const wchar_t *)nw, g_groups[i].vals[k].regex);
                        free(nw);
                    }
                }
                RegCloseKey(gk);
            }
            free(gw);
        }
        RegCloseKey(root);
    }

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, APP_REG_KG, 0, NULL,
                        REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL, &root, &disp) == ERROR_SUCCESS) {
        RegDeleteTreeW(root, NULL);
        for (i = 0; i < g_nknown; i++) {
            uint16_t *aw = NULL, *vw = NULL;
            size_t an = 0, vn = 0;
            if (adp_utf8_to_utf16(g_known[i].alias, strlen(g_known[i].alias), &aw, &an) == 0 && aw &&
                adp_utf8_to_utf16(g_known[i].value, strlen(g_known[i].value), &vw, &vn) == 0 && vw)
                RegSetValueExW(root, (const wchar_t *)aw, 0, REG_SZ, (const BYTE *)vw, (DWORD)((vn + 1) * sizeof(uint16_t)));
            free(aw);
            free(vw);
        }
        RegCloseKey(root);
    }

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, APP_REG_KNOWNOU, 0, NULL,
                        REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL, &root, &disp) == ERROR_SUCCESS) {
        RegDeleteTreeW(root, NULL);
        for (i = 0; i < g_nous; i++) {
            uint16_t *aw = NULL, *vw = NULL;
            size_t an = 0, vn = 0;
            if (adp_utf8_to_utf16(g_ous[i].name, strlen(g_ous[i].name), &aw, &an) == 0 && aw &&
                adp_utf8_to_utf16(g_ous[i].guid, strlen(g_ous[i].guid), &vw, &vn) == 0 && vw)
                RegSetValueExW(root, (const wchar_t *)aw, 0, REG_SZ, (const BYTE *)vw, (DWORD)((vn + 1) * sizeof(uint16_t)));
            free(aw);
            free(vw);
        }
        RegCloseKey(root);
    }

    if ((root = reg_open_cfg(KEY_SET_VALUE)) != NULL) {
        reg_write_dword(root, L"MaxClients", g_maxclients);
        reg_write_dword(root, L"ConnectTimeoutMs", g_connto);
        reg_write_dword(root, L"IoTimeoutMs", g_ioto);
        reg_write_dword(root, L"CacheRefreshSec", g_cacheref);
        RegCloseKey(root);
    }
}

/* ---------------- tabs: list rebuild + UI sync ---------------- */

static wchar_t *rule_display(int i)
{
    static wchar_t buf[512];
    char head[96];
    size_t n = strlen(g_rules[i].condition);

    strncpy(head, g_rules[i].condition, sizeof(head) - 1);
    head[sizeof(head) - 1] = '\0';
    if (n > 60)
        strcpy(head + 57, "...");
    {
        wchar_t *w = widen(head);
        _snwprintf(buf, 512, L"%02u  W=%-6u %ls", (unsigned)(i + 1), g_rules[i].weight, w);
        free(w);
    }
    buf[511] = 0;
    return buf;
}

static void rules_list_rebuild(void)
{
    int i;
    HWND lb = Dlg(0, IDC_R_LIST);

    g_suppressEdit = 1;
    SendMessageW(lb, LB_RESETCONTENT, 0, 0);
    for (i = 0; i < g_nrules; i++)
        SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)rule_display(i));
    if (g_selRules >= 0 && g_selRules < g_nrules)
        SendMessageW(lb, LB_SETCURSEL, g_selRules, 0);
    g_suppressEdit = 0;
}

static void rules_load_ui(int idx)
{
    g_suppressEdit = 1;
    if (idx < 0 || idx >= g_nrules) {
        SetWindowTextW(Dlg(0, IDC_R_COND), L"");
        SetWindowTextW(Dlg(0, IDC_R_WEIGHT), L"");
        SendMessageW(Dlg(0, IDC_R_POLICY), CB_SETCURSEL, (WPARAM)-1, 0);
    } else {
        set_edit_utf8(g_tabWnd[0], IDC_R_COND, g_rules[idx].condition);
        wchar_t w[32];
        _snwprintf(w, 32, L"%u", g_rules[idx].weight);
        SetWindowTextW(Dlg(0, IDC_R_WEIGHT), w);
        {
            HWND cb = Dlg(0, IDC_R_POLICY);
            if (g_rules[idx].policy[0]) {
                uint16_t *w = NULL;
                size_t n = 0;
                if (adp_utf8_to_utf16(g_rules[idx].policy, strlen(g_rules[idx].policy), &w, &n) == 0 && w) {
                    SendMessageW(cb, WM_SETTEXT, 0, (LPARAM)w);
                    free(w);
                }
            } else
                SendMessageW(cb, WM_SETTEXT, 0, (LPARAM)L"");
        }
    }
    g_suppressEdit = 0;
}

static void rules_save_ui(int idx)
{
    char cond[4096], pol[64];
    uint32_t w = 0;

    if (idx < 0 || idx >= g_nrules)
        return;
    get_edit_utf8(g_tabWnd[0], IDC_R_COND, cond, sizeof(cond));
    snprintf(g_rules[idx].condition, sizeof(g_rules[idx].condition), "%s", cond);
    if (get_edit_uint(g_tabWnd[0], IDC_R_WEIGHT, &w) == 0)
        g_rules[idx].weight = w;
    {
        wchar_t txt[128];
        char *u8 = NULL;
        size_t n = 0;
        GetDlgItemTextW(g_tabWnd[0], IDC_R_POLICY, txt, 128);
        pol[0] = '\0';
        if (txt[0] && _wcsicmp(txt, L"(none)") != 0 &&
            adp_utf16_to_utf8((const uint16_t *)txt, wcslen(txt), &u8, &n) == 0 && u8) {
            snprintf(pol, sizeof(pol), "%s", u8);
            free(u8);
        }
        snprintf(g_rules[idx].policy, sizeof(g_rules[idx].policy), "%s", pol);
    }
}

static void policy_combo_rebuild(void)
{
    HWND cb = Dlg(0, IDC_R_POLICY);
    int i;

    g_suppressEdit = 1;
    SendMessageW(cb, CB_RESETCONTENT, 0, 0);
    SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"(none)");
    for (i = 0; i < g_npolicies; i++) {
        uint16_t *w = NULL;
        size_t n = 0;
        if (adp_utf8_to_utf16(g_policies[i].name, strlen(g_policies[i].name), &w, &n) == 0 && w) {
            SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)w);
            free(w);
        }
    }
    g_suppressEdit = 0;
}

static void policies_list_rebuild(void)
{
    int i;
    HWND lb = Dlg(1, IDC_P_LIST);

    g_suppressEdit = 1;
    SendMessageW(lb, LB_RESETCONTENT, 0, 0);
    for (i = 0; i < g_npolicies; i++) {
        uint16_t *w = NULL;
        size_t n = 0;
        if (adp_utf8_to_utf16(g_policies[i].name, strlen(g_policies[i].name), &w, &n) == 0 && w) {
            SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)w);
            free(w);
        }
    }
    if (g_selPolicies >= 0 && g_selPolicies < g_npolicies)
        SendMessageW(lb, LB_SETCURSEL, g_selPolicies, 0);
    g_suppressEdit = 0;
}

static void policies_load_ui(int idx)
{
    g_suppressEdit = 1;
    if (idx < 0 || idx >= g_npolicies) {
        set_edit_utf8(g_tabWnd[1], IDC_P_MINLEN, "");
        set_edit_utf8(g_tabWnd[1], IDC_P_MINBITS, "");
        CheckDlgButton(g_tabWnd[1], IDC_P_UPPER, BST_UNCHECKED);
        CheckDlgButton(g_tabWnd[1], IDC_P_LOWER, BST_UNCHECKED);
        CheckDlgButton(g_tabWnd[1], IDC_P_DIGIT, BST_UNCHECKED);
        CheckDlgButton(g_tabWnd[1], IDC_P_SPECIAL, BST_UNCHECKED);
        CheckDlgButton(g_tabWnd[1], IDC_P_FACC, BST_UNCHECKED);
        CheckDlgButton(g_tabWnd[1], IDC_P_FFULL, BST_UNCHECKED);
    } else {
        GUI_POLICY *p = &g_policies[idx];
        wchar_t w[32];
        set_edit_utf8(g_tabWnd[1], IDC_P_MINLEN, "");
        _snwprintf(w, 32, L"%u", p->minlength);
        SetWindowTextW(Dlg(1, IDC_P_MINLEN), w);
        set_edit_utf8(g_tabWnd[1], IDC_P_MINBITS, "");
        _snwprintf(w, 32, L"%u", p->minbits);
        SetWindowTextW(Dlg(1, IDC_P_MINBITS), w);
        CheckDlgButton(g_tabWnd[1], IDC_P_UPPER, p->upper ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(g_tabWnd[1], IDC_P_LOWER, p->lower ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(g_tabWnd[1], IDC_P_DIGIT, p->digit ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(g_tabWnd[1], IDC_P_SPECIAL, p->special ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(g_tabWnd[1], IDC_P_FACC, p->forbidacc ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(g_tabWnd[1], IDC_P_FFULL, p->forbidfull ? BST_CHECKED : BST_UNCHECKED);
    }
    g_suppressEdit = 0;
}

static void policies_save_ui(int idx)
{
    GUI_POLICY *p;
    uint32_t v = 0;

    if (idx < 0 || idx >= g_npolicies)
        return;
    p = &g_policies[idx];
    if (get_edit_uint(g_tabWnd[1], IDC_P_MINLEN, &v) == 0)
        p->minlength = v;
    if (get_edit_uint(g_tabWnd[1], IDC_P_MINBITS, &v) == 0)
        p->minbits = v;
    p->upper = IsDlgButtonChecked(g_tabWnd[1], IDC_P_UPPER) == BST_CHECKED;
    p->lower = IsDlgButtonChecked(g_tabWnd[1], IDC_P_LOWER) == BST_CHECKED;
    p->digit = IsDlgButtonChecked(g_tabWnd[1], IDC_P_DIGIT) == BST_CHECKED;
    p->special = IsDlgButtonChecked(g_tabWnd[1], IDC_P_SPECIAL) == BST_CHECKED;
    p->forbidacc = IsDlgButtonChecked(g_tabWnd[1], IDC_P_FACC) == BST_CHECKED;
    p->forbidfull = IsDlgButtonChecked(g_tabWnd[1], IDC_P_FFULL) == BST_CHECKED;
}

static void kg_list_rebuild(void);

static void patterns_load_values(void)
{
    HWND lv = Dlg(2, IDC_V_LIST);
    int i;

    g_suppressEdit = 1;
    ListView_DeleteAllItems(lv);
    if (g_selGroup >= 0 && g_selGroup < g_ngroups) {
        for (i = 0; i < g_groups[g_selGroup].n; i++) {
            LVITEMW it;
            uint16_t *nw = NULL, *rw = NULL;
            size_t nn = 0, rn = 0;
            memset(&it, 0, sizeof(it));
            it.mask = LVIF_TEXT;
            it.iItem = i;
            if (adp_utf8_to_utf16(g_groups[g_selGroup].vals[i].name, strlen(g_groups[g_selGroup].vals[i].name), &nw, &nn) == 0 && nw) {
                int r;
                it.pszText = nw;
                r = (int)ListView_InsertItem(lv, &it);
                dbg_logf("  insert item %d -> %d", i, r);
                free(nw);
            }
            if (adp_utf8_to_utf16(g_groups[g_selGroup].vals[i].regex, strlen(g_groups[g_selGroup].vals[i].regex), &rw, &rn) == 0 && rw) {
                ListView_SetItemText(lv, i, 1, rw);
                free(rw);
            }
        }
    }
    if (g_selVal >= 0 && g_selVal < ListView_GetItemCount(lv)) {
        ListView_SetItemState(lv, g_selVal, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    }
    g_suppressEdit = 0;
    dbg_logf("patterns_load_values: group '%s' -> %d item(s) inserted, sel=%d, count_now=%d",
             (g_selGroup >= 0 && g_selGroup < g_ngroups) ? g_groups[g_selGroup].group : "?",
             (g_selGroup >= 0 && g_selGroup < g_ngroups) ? g_groups[g_selGroup].n : 0, g_selVal,
             (int)ListView_GetItemCount(lv));
    lv_set_columns(lv, 30);
}

/* Debug aid for scripted UI tests: dump the pattern tab's control rects
   (window-relative) once the layout has settled - run on WM_TIMER because
   the DSZ font relayout moves controls after WM_INITDIALOG. */
static void patterns_dump_rects(HWND h)
{
    int ids[6] = { IDC_V_LIST, IDC_V_NAME, IDC_V_REGEX, IDC_V_SAMPLE, IDC_V_SET, IDC_V_DEL };
    const char *nm[6] = { "list", "name", "regex", "sample", "set", "del" };
    RECT rw;
    int k;

    GetWindowRect(g_main, &rw);
    for (k = 0; k < 6; k++) {
        RECT rc;
        HWND c = GetDlgItem(h, ids[k]);
        if (c && GetWindowRect(c, &rc))
            dbg_logf("patterns rect %s: rel %ld,%ld .. %ld,%ld",
                     nm[k], (long)(rc.left - rw.left), (long)(rc.top - rw.top),
                     (long)(rc.right - rw.left), (long)(rc.bottom - rw.top));
    }
}

/* Live test of the regex edit against the sample password edit; called on
   EN_CHANGE of both (the sample is test-only and never marks the model). */
static void patterns_regex_status(HWND h)
{
    char rx[512], sample[512];
    char rerr[128];
    rex_t *r;

    get_edit_utf8(h, IDC_V_REGEX, rx, sizeof(rx));
    get_edit_utf8(h, IDC_V_SAMPLE, sample, sizeof(sample));
    if (!rx[0]) {
        Statusf(L"Regex empty.");
        return;
    }
    r = rex_compile(rx, REX_NOCASE, rerr, sizeof(rerr));
    if (!r) {
        { wchar_t *w = widen(rerr); Statusf(L"Regex error: %ls", w); free(w); }
        return;
    }
    if (sample[0])
        Statusf(L"Regex OK - %ls the sample password.",
                rex_search(r, sample, (int)strlen(sample)) ? L"MATCHES" : L"does NOT match");
    else
        Statusf(L"Regex OK.");
    rex_free(r);
}

static void patterns_rebuild(void)
{
    int i;
    HWND lb = Dlg(2, IDC_G_LIST);

    g_suppressEdit = 1;
    SendMessageW(lb, LB_RESETCONTENT, 0, 0);
    for (i = 0; i < g_ngroups; i++) {
        uint16_t *w = NULL;
        size_t n = 0;
        if (adp_utf8_to_utf16(g_groups[i].group, strlen(g_groups[i].group), &w, &n) == 0 && w) {
            SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)w);
            free(w);
        }
    }
    if (g_selGroup >= 0 && g_selGroup < g_ngroups)
        SendMessageW(lb, LB_SETCURSEL, g_selGroup, 0);
    g_suppressEdit = 0;
    patterns_load_values();
}

static void kg_list_rebuild(void)
{
    HWND lv = Dlg(4, IDC_K_LIST);
    int i;

    g_suppressEdit = 1;
    ListView_DeleteAllItems(lv);
    for (i = 0; i < g_nknown; i++) {
        LVITEMW it;
        uint16_t *aw = NULL, *vw = NULL;
        size_t an = 0, vn = 0;
        memset(&it, 0, sizeof(it));
        it.mask = LVIF_TEXT;
        it.iItem = i;
        if (adp_utf8_to_utf16(g_known[i].alias, strlen(g_known[i].alias), &aw, &an) == 0 && aw) {
            it.pszText = aw;
            ListView_InsertItem(lv, &it);
            free(aw);
        }
        if (adp_utf8_to_utf16(g_known[i].value, strlen(g_known[i].value), &vw, &vn) == 0 && vw) {
            ListView_SetItemText(lv, i, 1, vw);
            free(vw);
        }
    }
    if (g_selKG >= 0 && g_selKG < g_nknown)
        ListView_SetItemState(lv, g_selKG, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    g_suppressEdit = 0;
    dbg_logf("kg_list_rebuild: %d item(s), sel=%d, count_now=%d", g_nknown, g_selKG,
             (int)ListView_GetItemCount(lv));
    lv_set_columns(lv, 50);
}

static void service_fields_load(void)
{
    wchar_t w[32];
    g_suppressEdit = 1;
    _snwprintf(w, 32, L"%u", g_maxclients);
    SetWindowTextW(Dlg(5, IDC_S_MAXCLIENTS), w);
    _snwprintf(w, 32, L"%u", g_connto);
    SetWindowTextW(Dlg(5, IDC_S_CONNTIMEOUT), w);
    _snwprintf(w, 32, L"%u", g_ioto);
    SetWindowTextW(Dlg(5, IDC_S_IOTIMEOUT), w);
    _snwprintf(w, 32, L"%u", g_cacheref);
    SetWindowTextW(Dlg(5, IDC_S_CACHEREF), w);
    g_suppressEdit = 0;
}

static void test_tab_load(void)
{
    wchar_t w[128];
    g_suppressEdit = 1;
    if (g_domsid_ok) {
        LPSTR s = NULL;
        if (ConvertSidToStringSidA((PSID)g_domsid.bytes, &s)) {
            {
                size_t i, n = strlen(s);
                for (i = 0; i < n && i < 127; i++)
                    w[i] = (wchar_t)(unsigned char)s[i];
                w[i] = 0;
            }
            SetWindowTextW(Dlg(6, IDC_T_DOMAIN), w);
            LocalFree(s);
        }
    }
    g_suppressEdit = 0;
}

static void rules_selection_changed(int newIdx)
{
    rules_save_ui(g_selRules);
    g_selRules = newIdx;
    rules_load_ui(g_selRules);
    purge_queued_edit_commands();
}

static void policies_selection_changed(int newIdx)
{
    policies_save_ui(g_selPolicies);
    g_selPolicies = newIdx;
    policies_load_ui(g_selPolicies);
    purge_queued_edit_commands();
}

static void patterns_group_changed(int newIdx)
{
    g_selGroup = newIdx;
    g_selVal = -1;
    patterns_rebuild();
    set_edit_utf8(g_tabWnd[2], IDC_V_NAME, "");
    set_edit_utf8(g_tabWnd[2], IDC_V_REGEX, "");
    patterns_name_button_update(g_tabWnd[2]);
    purge_queued_edit_commands();
}

static void kg_selection_changed(int newIdx)
{
    g_selKG = newIdx;
    kg_list_rebuild();
    if (newIdx >= 0 && newIdx < g_nknown) {
        set_edit_utf8(g_tabWnd[4], IDC_K_NAME, g_known[newIdx].alias);
        set_edit_utf8(g_tabWnd[4], IDC_K_VALUE, g_known[newIdx].value);
    } else {
        set_edit_utf8(g_tabWnd[4], IDC_K_NAME, "");
        set_edit_utf8(g_tabWnd[4], IDC_K_VALUE, "");
    }
    purge_queued_edit_commands();
}

static void ou_selection_changed(int newIdx)
{
    g_selOU = newIdx;
    ou_list_rebuild();
    if (newIdx >= 0 && newIdx < g_nous) {
        set_edit_utf8(g_tabWnd[3], IDC_OU_NAME, g_ous[newIdx].name);
        set_edit_utf8(g_tabWnd[3], IDC_OU_VALUE, g_ous[newIdx].guid);
    } else {
        set_edit_utf8(g_tabWnd[3], IDC_OU_NAME, "");
        set_edit_utf8(g_tabWnd[3], IDC_OU_VALUE, "");
    }
    purge_queued_edit_commands();
}

static void ou_list_rebuild(void)
{
    HWND lv = Dlg(3, IDC_OU_LIST);
    int i;

    g_suppressEdit = 1;
    ListView_DeleteAllItems(lv);
    for (i = 0; i < g_nous; i++) {
        LVITEMW it;
        uint16_t *nw = NULL, *vw = NULL;
        size_t nn = 0, vn = 0;
        memset(&it, 0, sizeof(it));
        it.mask = LVIF_TEXT;
        it.iItem = i;
        if (adp_utf8_to_utf16(g_ous[i].name, strlen(g_ous[i].name), &nw, &nn) == 0 && nw) {
            it.pszText = nw;
            ListView_InsertItem(lv, &it);
            free(nw);
        }
        if (adp_utf8_to_utf16(g_ous[i].guid, strlen(g_ous[i].guid), &vw, &vn) == 0 && vw) {
            ListView_SetItemText(lv, i, 1, vw);
            free(vw);
        }
    }
    if (g_selOU >= 0 && g_selOU < g_nous)
        ListView_SetItemState(lv, g_selOU, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    g_suppressEdit = 0;
    lv_set_columns(lv, 50);
}

/* ---------------- apply ---------------- */

static void gui_save_all_ui(void)
{
    rules_save_ui(g_selRules);
    policies_save_ui(g_selPolicies);
}

static void gui_apply(void)
{
    char err[256];

    gui_save_all_ui();
    if (gui_validate(err, sizeof(err)) != 0) {
        dbg_logf("apply: validation failed: %s", err);
        { wchar_t *w = widen(err); Statusf(L"NOT applied: %ls", w); free(w); }
        return;
    }
    reg_write_all();
    dbg_logf("apply: written (rules=%d policies=%d pattern-groups=%d knowngroups=%d knownou=%d)",
             g_nrules, g_npolicies, g_ngroups, g_nknown, g_nous);
    g_dirty = 0;
    clamp_selections();
    rules_list_rebuild();
    policy_combo_rebuild();
    policies_list_rebuild();
    patterns_rebuild();
    ou_list_rebuild();
    kg_list_rebuild();
    rules_load_ui(g_selRules);
    policies_load_ui(g_selPolicies);
    patterns_name_button_update(g_tabWnd[2]);
    purge_queued_edit_commands();
    dbg_logf("apply: selection kept (rules=%d policies=%d)", g_selRules, g_selPolicies);
    Statusf(L"Applied - ADpassSvc picks the changes up live (no restart needed).");
}

/* ---------------- tab switching ---------------- */

static void select_first_entries(void)
{
    if (g_nrules > 0) {
        g_selRules = 0;
        SendMessageW(Dlg(0, IDC_R_LIST), LB_SETCURSEL, 0, 0);
        rules_load_ui(0);
    }
    if (g_npolicies > 0) {
        g_selPolicies = 0;
        SendMessageW(Dlg(1, IDC_P_LIST), LB_SETCURSEL, 0, 0);
        policies_load_ui(0);
    }
    if (g_ngroups > 0)
        patterns_group_changed(0);
    if (g_nous > 0)
        ou_selection_changed(0);
    if (g_nknown > 0)
        kg_selection_changed(0);
}

/* Keep the user's selections across Apply/Refresh: clamp the indices to
   the reloaded model (a deleted entry falls back to the last remaining
   one, empty lists deselect). The *_list_rebuild calls then show the
   selection and the *_load_ui calls fill the editors with the SAME
   entry - editor and list stay consistent. */
static void clamp_selections(void)
{
    if (g_selRules >= g_nrules)
        g_selRules = g_nrules - 1;
    if (g_selPolicies >= g_npolicies)
        g_selPolicies = g_npolicies - 1;
    if (g_selGroup >= g_ngroups) {
        g_selGroup = g_ngroups - 1;
        g_selVal = -1;
    }
    if (g_selVal >= 0 && g_selGroup >= 0 && g_selVal >= g_groups[g_selGroup].n)
        g_selVal = -1;
    if (g_selOU >= g_nous)
        g_selOU = g_nous - 1;
    if (g_selKG >= g_nknown)
        g_selKG = g_nknown - 1;
}

static void switch_tab(int n)
{
    int i;
    static int help_filled = 0;

    /* the Help tab renders ~1300 rich-edit inserts - fill lazily on first
       view so startup and the queued tab postinits stay fast */
    if (n == 7 && !help_filled) {
        help_filled = 1;
        help_fill(Dlg(7, IDC_HELP_EDIT));
    }
    for (i = 0; i < NTAB; i++)
        ShowWindow(g_tabWnd[i], i == n ? SW_SHOW : SW_HIDE);
    TabCtrl_SetCurSel(g_tab, n);
}

/* ---------------- AD browse insertion ---------------- */

static int name_exists_cb(void *user, const char *name)
{
    int i;
    (void)user;
    for (i = 0; i < g_nknown; i++)
        if (adp_ci_eq(g_known[i].alias, name))
            return 1;
    for (i = 0; i < g_nous; i++)
        if (adp_ci_eq(g_ous[i].name, name))
            return 1;
    return 0;
}

static void knownou_add_from_ad(HWND parent)
{
    char name[64], guid[48];
    int i, found = -1;

    if (!adbrowse_pick(parent, g_hInst, ADB_MODE_OU, name, sizeof(name), guid, sizeof(guid)))
        return;
    for (i = 0; i < g_nous; i++)
        if (adp_ci_eq(g_ous[i].guid, guid))
            found = i;
    if (found >= 0) {
        ou_selection_changed(found);
        MarkDirty();
        dbg_logf("knownou add: GUID already present, selected existing '%s'", g_ous[found].name);
        { wchar_t *w = widen(g_ous[found].name); Statusf(L"'%ls' is already present - existing entry selected.", w); free(w); }
        return;
    }
    if (g_nous >= MAX_OU) {
        Statusf(L"KnownOUs limit (%d) reached.", MAX_OU);
        return;
    }
    adp_unique_name(name, name_exists_cb, NULL, g_ous[g_nous].name, sizeof(g_ous[g_nous].name));
    snprintf(g_ous[g_nous].guid, sizeof(g_ous[g_nous].guid), "%s", guid);
    g_nous++;
    g_selOU = -1;
    ou_selection_changed(g_nous - 1);
    MarkDirty();
    dbg_logf("knownou add: added '%s' -> %s", g_ous[g_selOU].name, g_ous[g_selOU].guid);
    {
        wchar_t *wn = widen(g_ous[g_selOU].name), *wv = widen(g_ous[g_selOU].guid);
        Statusf(L"Added known OU '%ls' -> %ls. Edit the nice name if needed, then Apply.", wn, wv);
        free(wn);
        free(wv);
    }
}

static void knowngroups_add_from_ad(HWND parent)
{
    char alias[64], sid[128];
    int i, found = -1;

    if (!adbrowse_pick(parent, g_hInst, ADB_MODE_GROUP, alias, sizeof(alias), sid, sizeof(sid)))
        return;
    for (i = 0; i < g_nknown; i++)
        if (adp_ci_eq(g_known[i].value, sid))
            found = i;
    if (found >= 0) {
        kg_selection_changed(found);
        MarkDirty();
        dbg_logf("knowngroups add: SID already present, selected existing '%s'", g_known[found].alias);
        { wchar_t *w = widen(g_known[found].value); Statusf(L"Group %ls is already present - existing entry selected.", w); free(w); }
        return;
    }
    if (g_nknown >= MAX_KG) {
        Statusf(L"KnownGroups limit (%d) reached.", MAX_KG);
        return;
    }
    adp_unique_name(alias, name_exists_cb, NULL, g_known[g_nknown].alias, sizeof(g_known[g_nknown].alias));
    snprintf(g_known[g_nknown].value, sizeof(g_known[g_nknown].value), "%s", sid);
    g_nknown++;
    g_selKG = -1;
    kg_selection_changed(g_nknown - 1);
    MarkDirty();
    dbg_logf("knowngroups add: added '%s' -> %s", g_known[g_selKG].alias, g_known[g_selKG].value);
    {
        wchar_t *wa = widen(g_known[g_selKG].alias), *wv = widen(g_known[g_selKG].value);
        Statusf(L"Added known group '%ls' -> %ls. Edit the nice name if needed, then Apply.", wa, wv);
        free(wa);
        free(wv);
    }
}

/* ---------------- rule scan: names that cannot be resolved ---------------- */

static int check_node(const adp_node *n, char *tmp, size_t cap, size_t *used)
{
    int cnt = 0;

    if (!n)
        return 0;
    cnt += check_node(n->l, tmp, cap, used);
    cnt += check_node(n->r, tmp, cap, used);
    cnt += check_node(n->next, tmp, cap, used);
    if (n->kind != ADP_N_FUNC)
        return cnt;
    switch (n->func) {
    case ADP_F_ISMEMBEROF: {
        adp_sid tmpsid;
        int ok;
        if (adp_sid_from_string(n->str, &tmpsid) == 0) {
            adp_sid_free(&tmpsid);
            ok = 1;
        } else {
            int i;
            ok = 0;
            for (i = 0; i < g_nknown && !ok; i++)
                if (adp_ci_eq(g_known[i].alias, n->str))
                    ok = 1;
        }
        if (!ok) {
            cnt++;
            if (*used < cap) {
                *used += (size_t)snprintf(tmp + *used, cap - *used,
                                          "  IsMemberOf(\"%.60s\"): unknown group alias\n", n->str);
                tmp[*used] = '\0';
            }
        }
        break;
    }
    case ADP_F_ISLOCATEDIN:
    case ADP_F_ISLOCATEDBELOW: {
        const char *g = NULL;
        if (!adp_guid_valid(n->str) && gui_ou_resolver(NULL, n->str, &g) != 0) {
            cnt++;
            if (*used < cap) {
                *used += (size_t)snprintf(tmp + *used, cap - *used,
                                          "  %s(\"%.60s\"): unknown OU name\n",
                                          n->func == ADP_F_ISLOCATEDIN ? "IsLocatedIn" : "IsLocatedBelow", n->str);
                tmp[*used] = '\0';
            }
        }
        break;
    }
    case ADP_F_NOTLIKE: {
        int i, ok = 0;
        for (i = 0; i < g_ngroups; i++)
            if (adp_ci_eq(g_groups[i].group, n->str))
                ok = 1;
        if (!ok) {
            cnt++;
            if (*used < cap) {
                *used += (size_t)snprintf(tmp + *used, cap - *used,
                                          "  NotLike(\"%.60s\"): unknown pattern group\n", n->str);
                tmp[*used] = '\0';
            }
        }
        break;
    }
    default:
        break;
    }
    return cnt;
}

static void rules_check_all(HWND parent)
{
    char issues[4096];
    size_t used = 0;
    int i, problems = 0;

    issues[0] = '\0';
    for (i = 0; i < g_nrules; i++) {
        char perr[128], tmp[1024];
        adp_node *ast;
        size_t tused = 0;
        int cnt;

        ast = adp_parse_condition(g_rules[i].condition, perr, sizeof(perr));
        if (!ast) {
            problems++;
            if (used < sizeof(issues) - 1) {
                used += (size_t)snprintf(issues + used, sizeof(issues) - used,
                                         "Rule %s: parse error: %.100s\n", g_rules[i].id, perr);
                issues[used] = '\0';
            }
            continue;
        }
        tmp[0] = '\0';
        cnt = check_node(ast, tmp, sizeof(tmp) - 1, &tused);
        tmp[tused] = '\0';
        adp_node_free(ast);
        if (cnt > 0) {
            problems += cnt;
            if (used < sizeof(issues) - 1) {
                used += (size_t)snprintf(issues + used, sizeof(issues) - used,
                                         "Rule %s:\n%s", g_rules[i].id, tmp);
                issues[used] = '\0';
            }
        }
    }
    if (problems == 0) {
        MessageBoxW(parent, L"All rules OK - every referenced name resolves.", L"Check rules", MB_ICONINFORMATION);
        Statusf(L"Check rules: all %d rule(s) OK.", g_nrules);
    } else {
        wchar_t *w = widen(issues);
        MessageBoxW(parent, w, L"Check rules - unresolved names", MB_ICONWARNING);
        free(w);
        Statusf(L"Check rules: %d problem(s) found.", problems);
    }
}


/* ---------------- dialog procedures ---------------- */

/* The service compiles the referenced policy into the condition as AND
   terms at load time - the Test tab must evaluate the SAME thing, so the
   checkbox requirements are appended here as well (minlength first, like
   the service's load_rules). */
static void gui_append_policy_terms(int ruleIdx, char *full, size_t cap)
{
    GUI_POLICY *p = NULL;
    char term[96];
    int i;

    if (ruleIdx < 0 || ruleIdx >= g_nrules)
        return;
    if (!g_rules[ruleIdx].policy[0])
        return;
    for (i = 0; i < g_npolicies && !p; i++)
        if (adp_ci_eq(g_policies[i].name, g_rules[ruleIdx].policy))
            p = &g_policies[i];
    if (!p)
        return;
    if (p->minlength > 0) {
        snprintf(term, sizeof(term), " AND PwdMinLen(%u)", p->minlength);
        strncat(full, term, cap - strlen(full) - 1);
    }
    if (p->minbits > 0) {
        snprintf(term, sizeof(term), " AND PwdMinBits(%u)", p->minbits);
        strncat(full, term, cap - strlen(full) - 1);
    }
    if (p->upper) {
        strncat(full, " AND PwdMatch(\"[A-Z]\")", cap - strlen(full) - 1);
    }
    if (p->lower) {
        strncat(full, " AND PwdMatch(\"[a-z]\")", cap - strlen(full) - 1);
    }
    if (p->digit) {
        strncat(full, " AND PwdMatch(\"[0-9]\")", cap - strlen(full) - 1);
    }
    if (p->special) {
        strncat(full, " AND PwdMatch(\"[^A-Za-z0-9]\")", cap - strlen(full) - 1);
    }
    if (p->forbidacc) {
        strncat(full, " AND NameNotIn(\"account\")", cap - strlen(full) - 1);
    }
    if (p->forbidfull) {
        strncat(full, " AND NameNotIn(\"fullname\")", cap - strlen(full) - 1);
    }
}

static void gui_test_sample_block(char *sample, size_t cap,
                                  const char *acc, const char *full,
                                  const char *dn, const char *groups,
                                  const char *domain, const char *pwd)
{
    char abuf[64] = "-", fbuf[128] = "-", dbuf[512] = "-", sbuf[128] = "-";
    int bits;

    if (acc[0]) {
        snprintf(abuf, sizeof(abuf), "%s", acc);
        snprintf(fbuf, sizeof(fbuf), "%s", full);
    }
    if (dn[0])
        snprintf(dbuf, sizeof(dbuf), "%s", dn);
    if (domain[0])
        snprintf(sbuf, sizeof(sbuf), "%s", domain);
    bits = adp_pwd_bits(pwd, strlen(pwd));
    _snprintf(sample, cap - 1,
              "Sample data:\r\n  Account:     %s\r\n  Fullname:    %s\r\n  DN:          %s\r\n"
              "  Groups:      %s\r\n  Domain SID:  %s\r\n  Password:    <length %d, not shown>\r\n"
              "  Bits:        %d (estimate)\r\n",
              abuf, fbuf, dbuf, groups[0] ? groups : "-", sbuf,
              pwd[0] ? (int)strlen(pwd) : 0, bits);
    sample[cap - 1] = 0;
}

static INT_PTR CALLBACK rules_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (msg) {
    case WM_COMMAND:
        if (g_suppressEdit)
            break;
        switch (LOWORD(wp)) {
        case IDC_R_COND:
            if (HIWORD(wp) == EN_CHANGE) {
                char cond[4096];
                get_edit_utf8(h, IDC_R_COND, cond, sizeof(cond));
                if (g_selRules >= 0 && g_selRules < g_nrules &&
                    strcmp(cond, g_rules[g_selRules].condition) == 0)
                    break;
                MarkDirty();
            }
            break;
        case IDC_R_WEIGHT:
            if (HIWORD(wp) == EN_CHANGE) {
                uint32_t v;
                if (get_edit_uint(h, IDC_R_WEIGHT, &v) == 0 && g_selRules >= 0 &&
                    g_selRules < g_nrules && v == g_rules[g_selRules].weight)
                    break;
                MarkDirty();
                if (get_edit_uint(h, IDC_R_WEIGHT, &v) != 0)
                    Statusf(L"Weight must be a decimal number (0-4294967295).");
            }
            break;
        case IDC_R_POLICY:
            if (HIWORD(wp) == CBN_SELCHANGE || HIWORD(wp) == CBN_EDITCHANGE) {
                wchar_t txt[128];
                char pol[64] = "";
                int match = 0;
                GetDlgItemTextW(h, IDC_R_POLICY, txt, 128);
                if (adp_utf16_to_utf8((const uint16_t *)txt, wcslen(txt), (char **)&pol[0], NULL) == 0) {}
                if (g_selRules >= 0 && g_selRules < g_nrules) {
                    char cur[64];
                    snprintf(cur, sizeof(cur), "%s", g_rules[g_selRules].policy);
                    match = strcmp(pol, cur) == 0;
                }
                if (!match)
                    MarkDirty();
            }
            break;
        case IDC_R_ADD:
            if (g_nrules < MAX_RULES) {
                memset(&g_rules[g_nrules], 0, sizeof(GUI_RULE));
                snprintf(g_rules[g_nrules].id, sizeof(g_rules[g_nrules].id), "%02u", (unsigned)(g_nrules + 1));
                g_nrules++;
                g_selRules = g_nrules - 1;
                rules_list_rebuild();
                rules_load_ui(g_selRules);
                MarkDirty();
            } else
                Statusf(L"Rule limit (%d) reached.", MAX_RULES);
            break;
        case IDC_R_DEL:
            if (g_selRules >= 0 && g_selRules < g_nrules) {
                memmove(&g_rules[g_selRules], &g_rules[g_selRules + 1],
                        sizeof(GUI_RULE) * (size_t)(g_nrules - g_selRules - 1));
                g_nrules--;
                if (g_selRules >= g_nrules)
                    g_selRules = g_nrules - 1;
                rules_list_rebuild();
                rules_load_ui(g_selRules);
                MarkDirty();
            }
            break;
        case IDC_R_UP:
            if (g_selRules > 0) {
                GUI_RULE t = g_rules[g_selRules];
                g_rules[g_selRules] = g_rules[g_selRules - 1];
                g_rules[g_selRules - 1] = t;
                g_selRules--;
                rules_list_rebuild();
                MarkDirty();
            }
            break;
        case IDC_R_DOWN:
            if (g_selRules >= 0 && g_selRules < g_nrules - 1) {
                GUI_RULE t = g_rules[g_selRules];
                g_rules[g_selRules] = g_rules[g_selRules + 1];
                g_rules[g_selRules + 1] = t;
                g_selRules++;
                rules_list_rebuild();
                MarkDirty();
            }
            break;
        case IDC_R_LIST:
            if (HIWORD(wp) == LBN_SELCHANGE) {
                int sel = (int)SendMessageW(Dlg(0, IDC_R_LIST), LB_GETCURSEL, 0, 0);
                if (sel != LB_ERR && sel != g_selRules)
                    rules_selection_changed(sel);
            }
            break;
        case IDC_R_CHECK: {
            char cond[4096], perr[128];
            adp_node *ast;
            get_edit_utf8(h, IDC_R_COND, cond, sizeof(cond));
            ast = adp_parse_condition(cond, perr, sizeof(perr));
            if (ast) {
                adp_node_free(ast);
                Statusf(L"Condition syntax OK.");
            } else
                { wchar_t *w = widen(perr); Statusf(L"Condition error: %ls", w); free(w); }
            break;
        }
        case IDC_R_TOTEST: {
            char cond[4096];
            rules_save_ui(g_selRules);
            get_edit_utf8(h, IDC_R_COND, cond, sizeof(cond));
            gui_append_policy_terms(g_selRules, cond, sizeof(cond));
            set_edit_utf8(g_tabWnd[6], IDC_T_COND, cond);
            switch_tab(6);
            if (g_selRules >= 0 && g_selRules < g_nrules && g_rules[g_selRules].policy[0]) {
                wchar_t *w = widen(g_rules[g_selRules].policy);
                Statusf(L"Condition copied to the Test tab - policy '%ls' compiled in.", w);
                free(w);
            } else
                Statusf(L"Condition copied to the Test tab (no policy).");
            break;
        }
        case IDC_R_CHECKALL:
            rules_save_ui(g_selRules);
            rules_check_all(g_main);
            break;
        }
        break;
    }
    return 0;
}

static INT_PTR CALLBACK policies_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    (void)h;
    switch (msg) {
    case WM_COMMAND:
        if (g_suppressEdit)
            break;
        switch (LOWORD(wp)) {
        case IDC_P_LIST:
            if (HIWORD(wp) == LBN_SELCHANGE) {
                int sel = (int)SendMessageW(Dlg(1, IDC_P_LIST), LB_GETCURSEL, 0, 0);
                if (sel != LB_ERR && sel != g_selPolicies)
                    policies_selection_changed(sel);
            }
            break;
        case IDC_P_MINLEN:
            if (HIWORD(wp) == EN_CHANGE) {
                uint32_t v;
                if (get_edit_uint(h, IDC_P_MINLEN, &v) == 0 && g_selPolicies >= 0 &&
                    g_selPolicies < g_npolicies && v == g_policies[g_selPolicies].minlength)
                    break;
                MarkDirty();
            }
            break;
        case IDC_P_MINBITS:
            if (HIWORD(wp) == EN_CHANGE) {
                uint32_t v;
                if (get_edit_uint(h, IDC_P_MINBITS, &v) == 0 && g_selPolicies >= 0 &&
                    g_selPolicies < g_npolicies && v == g_policies[g_selPolicies].minbits)
                    break;
                MarkDirty();
            }
            break;
        case IDC_P_UPPER: case IDC_P_LOWER: case IDC_P_DIGIT:
        case IDC_P_SPECIAL: case IDC_P_FACC: case IDC_P_FFULL:
            if (HIWORD(wp) == BN_CLICKED)
                MarkDirty();
            break;
        case IDC_P_ADD: {
            char name[64];
            int i, exists = 0;
            get_edit_utf8(h, IDC_P_NAME, name, sizeof(name));
            if (!name[0]) {
                Statusf(L"Enter a policy name first.");
                break;
            }
            for (i = 0; i < g_npolicies; i++)
                if (adp_ci_eq(g_policies[i].name, name))
                    exists = 1;
            if (exists) {
                { wchar_t *w = widen(name); Statusf(L"Policy '%ls' already exists.", w); free(w); }
                break;
            }
            if (g_npolicies < MAX_POLICIES) {
                memset(&g_policies[g_npolicies], 0, sizeof(GUI_POLICY));
                snprintf(g_policies[g_npolicies].name, sizeof(g_policies[g_npolicies].name), "%s", name);
                g_npolicies++;
                g_selPolicies = g_npolicies - 1;
                policies_list_rebuild();
                policies_load_ui(g_selPolicies);
                policy_combo_rebuild();
                MarkDirty();
            } else
                Statusf(L"Policy limit (%d) reached.", MAX_POLICIES);
            break;
        }
        case IDC_P_DEL: {
            int i, refs = 0;
            if (g_selPolicies < 0 || g_selPolicies >= g_npolicies)
                break;
            for (i = 0; i < g_nrules; i++)
                if (g_rules[i].policy[0] && adp_ci_eq(g_rules[i].policy, g_policies[g_selPolicies].name))
                    refs++;
            if (refs > 0) {
                Statusf(L"Policy is still referenced by %d rule(s) - remove the references first.", refs);
                break;
            }
            memmove(&g_policies[g_selPolicies], &g_policies[g_selPolicies + 1],
                    sizeof(GUI_POLICY) * (size_t)(g_npolicies - g_selPolicies - 1));
            g_npolicies--;
            if (g_selPolicies >= g_npolicies)
                g_selPolicies = g_npolicies - 1;
            policies_list_rebuild();
            policies_load_ui(g_selPolicies);
            policy_combo_rebuild();
            MarkDirty();
            break;
        }
        }
        break;
    }
    return 0;
}

/* HELP tab: load the embedded DOKU.md rendered as RTF (gui/doku.rtf,
   generated from DOKU.md with md2rtf/mdconvert) from the RCDATA resource
   into the read-only RichEdit - the RTF carries its own fonts, colors
   and table layout. */
static void help_fill(HWND edit)
{
    HRSRC hr = FindResourceW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDR_DOKU_RTF), RT_RCDATA);
    HGLOBAL hg = hr ? LoadResource(GetModuleHandleW(NULL), hr) : NULL;
    const char *rtf = hg ? (const char *)LockResource(hg) : NULL;
    DWORD size = hr ? SizeofResource(GetModuleHandleW(NULL), hr) : 0;
    char *buf;

    if (!rtf || size == 0) {
        dbg_logf("help: RCDATA resource doku.rtf not found");
        return;
    }
    buf = (char *)malloc(size + 1);
    if (!buf)
        return;
    memcpy(buf, rtf, size);
    buf[size] = '\0';
    SendMessageW(edit, WM_SETTEXT, 0, (LPARAM)buf);
    free(buf);
    SendMessageW(edit, EM_SETREADONLY, TRUE, 0);
    dbg_logf("help fill end (%lu rtf bytes)", (unsigned long)size);
}

static INT_PTR CALLBACK help_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    (void)wp;
    switch (msg) {
    case DSZ_WM_POSTINIT: {
        HWND edit = GetDlgItem(h, IDC_HELP_EDIT);
        dbg_logf("help postinit: edit=%p", (void *)edit);
        return TRUE;
    }
    }
    return 0;
}

static int pattern_name_exists(void *user, const char *name)
{
    int gi = (int)(intptr_t)user;
    int i;

    if (gi < 0 || gi >= g_ngroups)
        return 0;
    for (i = 0; i < g_groups[gi].n; i++)
        if (adp_ci_eq(g_groups[gi].vals[i].name, name))
            return 1;
    return 0;
}

/* The single Add/Set button follows the pattern name edit: disabled when
   the name is empty, "Set" when a pattern of that name exists in the
   selected group (overwrite), "Add" otherwise (create). */
static void patterns_name_button_update(HWND h)
{
    char name[64];
    HWND btn = GetDlgItem(h, IDC_V_SET);
    int exists = 0;

    get_edit_utf8(h, IDC_V_NAME, name, sizeof(name));
    if (!name[0]) {
        EnableWindow(btn, FALSE);
        SetWindowTextW(btn, L"Add");
        dbg_logf("patterns name button: name='' -> Add (disabled)");
        return;
    }
    exists = pattern_name_exists((void *)(intptr_t)g_selGroup, name);
    EnableWindow(btn, TRUE);
    SetWindowTextW(btn, exists ? L"Set" : L"Add");
    dbg_logf("patterns name button: name='%s' -> %s", name, exists ? "Set" : "Add");
}

static INT_PTR CALLBACK patterns_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (msg) {
    case DSZ_WM_POSTINIT: {
        HWND lv = Dlg(2, IDC_V_LIST);
        lv_add_column(lv, L"Value name", 130, 0);
        lv_add_column(lv, L"Regex", 300, 1);
        dbg_logf("patterns listview columns initialized (post-relayout), items=%d",
                 (int)ListView_GetItemCount(lv));
        SetTimer(h, 7, 3000, NULL);
        patterns_load_values();
        patterns_name_button_update(h);
        return TRUE;
    }
    case WM_TIMER:
        if (wp == 7) {
            KillTimer(h, 7);
            patterns_dump_rects(h);
        }
        break;
    case WM_NOTIFY: {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->idFrom == IDC_V_LIST && nm->code == LVN_ITEMCHANGED) {
            NMLISTVIEW *nml = (NMLISTVIEW *)lp;
            if (nml->uNewState & LVIS_SELECTED) {
                g_selVal = nml->iItem;
                dbg_logf("patterns list select row=%d group=%d", g_selVal, g_selGroup);
                if (g_selGroup >= 0 && g_selVal < g_groups[g_selGroup].n) {
                    set_edit_utf8(h, IDC_V_NAME, g_groups[g_selGroup].vals[g_selVal].name);
                    set_edit_utf8(h, IDC_V_REGEX, g_groups[g_selGroup].vals[g_selVal].regex);
                }
                patterns_name_button_update(h);
            }
        }
        break;
    }
    case WM_COMMAND:
        if (g_suppressEdit)
            break;
        switch (LOWORD(wp)) {
        case IDC_V_REGEX:
            if (HIWORD(wp) == EN_CHANGE) {
                char rx[512];
                get_edit_utf8(h, IDC_V_REGEX, rx, sizeof(rx));
                if (g_selGroup >= 0 && g_selGroup < g_ngroups && g_selVal >= 0 &&
                    g_selVal < g_groups[g_selGroup].n &&
                    strcmp(rx, g_groups[g_selGroup].vals[g_selVal].regex) == 0)
                    break;
                patterns_regex_status(h);
                MarkDirty();
            }
            break;
        case IDC_V_SAMPLE:
            if (HIWORD(wp) == EN_CHANGE)
                patterns_regex_status(h);
            break;
        case IDC_V_NAME:
            if (HIWORD(wp) == EN_CHANGE) {
                char name[64];
                get_edit_utf8(h, IDC_V_NAME, name, sizeof(name));
                if (g_selGroup >= 0 && g_selGroup < g_ngroups && g_selVal >= 0 &&
                    g_selVal < g_groups[g_selGroup].n &&
                    strcmp(name, g_groups[g_selGroup].vals[g_selVal].name) == 0)
                    break;
                patterns_name_button_update(h);
                MarkDirty();
            }
            break;
        case IDC_V_SET: {
            char name[64], rx[512];
            GUI_PATTERN *pt;
            int i, found = -1, added;
            get_edit_utf8(h, IDC_V_NAME, name, sizeof(name));
            get_edit_utf8(h, IDC_V_REGEX, rx, sizeof(rx));
            if (!name[0] || !rx[0]) {
                Statusf(L"Value name and regex are both required.");
                break;
            }
            if (g_selGroup < 0 || g_selGroup >= g_ngroups) {
                Statusf(L"Select a pattern group first.");
                break;
            }
            {
                char rerr[128];
                rex_t *r = rex_compile(rx, REX_NOCASE, rerr, sizeof(rerr));
                if (!r) {
                    { wchar_t *w = widen(rerr); Statusf(L"Regex error: %ls", w); free(w); }
                    break;
                }
                rex_free(r);
            }
            for (i = 0; i < g_groups[g_selGroup].n; i++)
                if (adp_ci_eq(g_groups[g_selGroup].vals[i].name, name))
                    found = i;
            if (found < 0 && g_groups[g_selGroup].n >= MAX_PATVALS) {
                Statusf(L"Pattern limit (%d) reached for this group.", MAX_PATVALS);
                break;
            }
            added = found < 0;
            if (found < 0) {
                pt = &g_groups[g_selGroup].vals[g_groups[g_selGroup].n];
                g_groups[g_selGroup].n++;
                g_selVal = g_groups[g_selGroup].n - 1;
            } else {
                pt = &g_groups[g_selGroup].vals[found];
                g_selVal = found;
            }
            memset(pt, 0, sizeof(GUI_PATTERN));
            snprintf(pt->name, sizeof(pt->name), "%s", name);
            snprintf(pt->regex, sizeof(pt->regex), "%s", rx);
            patterns_load_values();
            MarkDirty();
            dbg_logf("patterns set: %s '%s' in group '%s'",
                     added ? "added" : "updated", pt->name, g_groups[g_selGroup].group);
            { wchar_t *w = widen(pt->name);
              Statusf(L"Pattern '%ls' %ls.", w, added ? L"added" : L"updated");
              free(w); }
            patterns_name_button_update(h);
            break;
        }
        case IDC_V_DEL:
            if (g_selGroup >= 0 && g_selGroup < g_ngroups && g_selVal >= 0 && g_selVal < g_groups[g_selGroup].n) {
                memmove(&g_groups[g_selGroup].vals[g_selVal], &g_groups[g_selGroup].vals[g_selVal + 1],
                        sizeof(GUI_PATTERN) * (size_t)(g_groups[g_selGroup].n - g_selVal - 1));
                g_groups[g_selGroup].n--;
                g_selVal = -1;
                patterns_load_values();
                set_edit_utf8(h, IDC_V_NAME, "");
                set_edit_utf8(h, IDC_V_REGEX, "");
                set_edit_utf8(h, IDC_V_SAMPLE, "");
                patterns_name_button_update(h);
                MarkDirty();
            }
            break;
        case IDC_G_ADD: {
            char name[64];
            int i, exists = 0;
            get_edit_utf8(h, IDC_G_NAME, name, sizeof(name));
            if (!name[0]) {
                Statusf(L"Enter a pattern group name first.");
                break;
            }
            for (i = 0; i < g_ngroups; i++)
                if (adp_ci_eq(g_groups[i].group, name))
                    exists = 1;
            if (exists) {
                { wchar_t *w = widen(name); Statusf(L"Group '%ls' already exists.", w); free(w); }
                break;
            }
            if (g_ngroups < MAX_PATGROUPS) {
                memset(&g_groups[g_ngroups], 0, sizeof(GUI_PATGROUP));
                snprintf(g_groups[g_ngroups].group, sizeof(g_groups[g_ngroups].group), "%s", name);
                g_ngroups++;
                patterns_group_changed(g_ngroups - 1);
                MarkDirty();
            } else
                Statusf(L"Pattern group limit (%d) reached.", MAX_PATGROUPS);
            break;
        }
        case IDC_G_DEL:
            if (g_selGroup >= 0 && g_selGroup < g_ngroups) {
                memmove(&g_groups[g_selGroup], &g_groups[g_selGroup + 1],
                        sizeof(GUI_PATGROUP) * (size_t)(g_ngroups - g_selGroup - 1));
                g_ngroups--;
                g_selGroup = -1;
                g_selVal = -1;
                patterns_rebuild();
                MarkDirty();
            }
            break;
        case IDC_G_LIST:
            if (HIWORD(wp) == LBN_SELCHANGE) {
                int sel = (int)SendMessageW(Dlg(2, IDC_G_LIST), LB_GETCURSEL, 0, 0);
                if (sel != LB_ERR && sel != g_selGroup)
                    patterns_group_changed(sel);
            }
            break;
        case IDC_V_LIST:
            if (HIWORD(wp) == LBN_SELCHANGE)
                g_selVal = -1;
            break;
        }
        break;
    }
    return 0;
}

static INT_PTR CALLBACK knowngroups_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (msg) {
    case DSZ_WM_POSTINIT:
        lv_add_column(Dlg(4, IDC_K_LIST), L"Nice name", 140, 0);
        lv_add_column(Dlg(4, IDC_K_LIST), L"RID or full SID", 180, 1);
        dbg_logf("knowngroups listview columns initialized (post-relayout), items=%d",
                 (int)ListView_GetItemCount(Dlg(4, IDC_K_LIST)));
        kg_list_rebuild();
        return TRUE;
    case WM_APP + 2:
        kg_selection_changed((int)wp);
        break;
    case WM_NOTIFY: {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->idFrom == IDC_K_LIST && nm->code == LVN_ITEMCHANGED) {
            NMLISTVIEW *nml = (NMLISTVIEW *)lp;
            if ((nml->uNewState & LVIS_SELECTED) && nml->iItem != g_selKG)
                PostMessageW(h, WM_APP + 2, (WPARAM)nml->iItem, 0);   /* deferred: rebuild inside the notify is re-entrant */
        }
        break;
    }
    case WM_COMMAND:
        if (g_suppressEdit)
            break;
        switch (LOWORD(wp)) {
        case IDC_K_VALUE:
            if (HIWORD(wp) == EN_CHANGE) {
                char v[128];
                get_edit_utf8(h, IDC_K_VALUE, v, sizeof(v));
                if (g_selKG >= 0 && g_selKG < g_nknown &&
                    strcmp(v, g_known[g_selKG].value) == 0)
                    break;
                if (!v[0]) {
                    Statusf(L"Value empty.");
                    break;
                }
                if (v[0] == 'S') {
                    adp_sid tmp;
                    if (adp_sid_from_string(v, &tmp) == 0) {
                        adp_sid_free(&tmp);
                        Statusf(L"Full SID OK.");
                    } else
                        Statusf(L"Invalid SID string.");
                } else {
                    const char *p;
                    int digits = 1;
                    unsigned long long rid = 0;
                    for (p = v; *p; p++)
                        if (*p < '0' || *p > '9')
                            digits = 0;
                        else {
                            rid = rid * 10 + (unsigned long long)(*p - '0');
                            if (rid > 0xFFFFFFFFull)
                                digits = 0;
                        }
                    if (!digits) {
                        Statusf(L"Value must be a RID (digits) or a full SID (S-1-...).");
                        break;
                    }
                    if (g_domsid_ok) {
                        adp_sid full;
                        LPSTR s = NULL;
                        if (adp_sid_from_domain_rid(&g_domsid, (uint32_t)rid, &full) == 0 &&
                            ConvertSidToStringSidA((PSID)full.bytes, &s)) {
                            { wchar_t *w = widen(s); Statusf(L"RID OK - group SID: %ls", w); free(w); }
                            LocalFree(s);
                            adp_sid_free(&full);
                        }
                    } else
                        Statusf(L"RID accepted (domain SID unknown - composed SID not shown).");
                }
                MarkDirty();
            }
            break;
        case IDC_K_NAME:
            if (HIWORD(wp) == EN_CHANGE) {
                char n[64];
                get_edit_utf8(h, IDC_K_NAME, n, sizeof(n));
                if (g_selKG >= 0 && g_selKG < g_nknown &&
                    strcmp(n, g_known[g_selKG].alias) == 0)
                    break;
                MarkDirty();
            }
            break;
        case IDC_K_SET: {
            char alias[64], value[128];
            int i, found = -1;
            get_edit_utf8(h, IDC_K_NAME, alias, sizeof(alias));
            get_edit_utf8(h, IDC_K_VALUE, value, sizeof(value));
            if (!alias[0] || !value[0]) {
                Statusf(L"Nice name and value are both required.");
                break;
            }
            for (i = 0; i < g_nknown; i++)
                if (adp_ci_eq(g_known[i].alias, alias))
                    found = i;
            if (g_selKG >= 0 && g_selKG < g_nknown)
                found = g_selKG;
            if (found < 0 && g_nknown >= MAX_KG) {
                Statusf(L"KnownGroups limit (%d) reached.", MAX_KG);
                break;
            }
            if (found < 0) {
                memset(&g_known[g_nknown], 0, sizeof(GUI_KG));
                found = g_nknown;
                g_nknown++;
            }
            snprintf(g_known[found].alias, sizeof(g_known[found].alias), "%s", alias);
            snprintf(g_known[found].value, sizeof(g_known[found].value), "%s", value);
            kg_list_rebuild();
            MarkDirty();
            break;
        }
        case IDC_K_ADD:
            knowngroups_add_from_ad(g_main);
            break;
        case IDC_K_DEL:
            if (g_selKG >= 0 && g_selKG < g_nknown) {
                { wchar_t *w = widen(g_known[g_selKG].alias); Statusf(L"Deleted '%ls'. Note: built-in entries are re-seeded by the service at its next start.", w); free(w); }
                memmove(&g_known[g_selKG], &g_known[g_selKG + 1],
                        sizeof(GUI_KG) * (size_t)(g_nknown - g_selKG - 1));
                g_nknown--;
                g_selKG = -1;
                kg_list_rebuild();
                set_edit_utf8(h, IDC_K_NAME, "");
                set_edit_utf8(h, IDC_K_VALUE, "");
                MarkDirty();
            }
            break;
        }
        break;
    }
    return 0;
}

static INT_PTR CALLBACK knownou_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (msg) {
    case DSZ_WM_POSTINIT:
        lv_add_column(Dlg(3, IDC_OU_LIST), L"Nice name", 140, 0);
        lv_add_column(Dlg(3, IDC_OU_LIST), L"ObjectGUID", 180, 1);
        dbg_logf("knownou listview columns initialized (post-relayout), items=%d",
                 (int)ListView_GetItemCount(Dlg(3, IDC_OU_LIST)));
        ou_list_rebuild();
        return TRUE;
    case WM_APP + 2:
        ou_selection_changed((int)wp);
        break;
    case WM_NOTIFY: {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->idFrom == IDC_OU_LIST && nm->code == LVN_ITEMCHANGED) {
            NMLISTVIEW *nml = (NMLISTVIEW *)lp;
            if ((nml->uNewState & LVIS_SELECTED) && nml->iItem != g_selOU)
                PostMessageW(h, WM_APP + 2, (WPARAM)nml->iItem, 0);   /* deferred: rebuild inside the notify is re-entrant */
        }
        break;
    }
    case WM_COMMAND:
        if (g_suppressEdit)
            break;
        switch (LOWORD(wp)) {
        case IDC_OU_VALUE:
            if (HIWORD(wp) == EN_CHANGE) {
                char v[48];
                get_edit_utf8(h, IDC_OU_VALUE, v, sizeof(v));
                if (g_selOU >= 0 && g_selOU < g_nous &&
                    strcmp(v, g_ous[g_selOU].guid) == 0)
                    break;
                if (!v[0])
                    Statusf(L"Value empty.");
                else if (adp_guid_valid(v))
                    Statusf(L"GUID OK.");
                else
                    Statusf(L"Invalid GUID (expected 32 hex digits with dashes, braces optional).");
                MarkDirty();
            }
            break;
        case IDC_OU_NAME:
            if (HIWORD(wp) == EN_CHANGE) {
                char n[64];
                get_edit_utf8(h, IDC_OU_NAME, n, sizeof(n));
                if (g_selOU >= 0 && g_selOU < g_nous &&
                    strcmp(n, g_ous[g_selOU].name) == 0)
                    break;
                MarkDirty();
            }
            break;
        case IDC_OU_ADD:
            knownou_add_from_ad(g_main);
            break;
        case IDC_OU_SET: {
            char name[64], guid[48];
            int i, found = -1;
            get_edit_utf8(h, IDC_OU_NAME, name, sizeof(name));
            get_edit_utf8(h, IDC_OU_VALUE, guid, sizeof(guid));
            if (!name[0] || !guid[0]) {
                Statusf(L"Nice name and GUID are both required.");
                break;
            }
            if (!adp_guid_valid(guid)) {
                Statusf(L"Invalid GUID (expected 32 hex digits with dashes, braces optional).");
                break;
            }
            for (i = 0; i < g_nous; i++)
                if (adp_ci_eq(g_ous[i].name, name))
                    found = i;
            if (g_selOU >= 0 && g_selOU < g_nous)
                found = g_selOU;
            if (found < 0 && g_nous >= MAX_OU) {
                Statusf(L"KnownOUs limit (%d) reached.", MAX_OU);
                break;
            }
            if (found < 0) {
                memset(&g_ous[g_nous], 0, sizeof(GUI_OU));
                found = g_nous;
                g_nous++;
            }
            snprintf(g_ous[found].name, sizeof(g_ous[found].name), "%s", name);
            snprintf(g_ous[found].guid, sizeof(g_ous[found].guid), "%s", guid);
            ou_list_rebuild();
            MarkDirty();
            break;
        }
        case IDC_OU_DEL:
            if (g_selOU >= 0 && g_selOU < g_nous) {
                { wchar_t *w = widen(g_ous[g_selOU].name); Statusf(L"Deleted '%ls'.", w); free(w); }
                memmove(&g_ous[g_selOU], &g_ous[g_selOU + 1],
                        sizeof(GUI_OU) * (size_t)(g_nous - g_selOU - 1));
                g_nous--;
                g_selOU = -1;
                ou_list_rebuild();
                set_edit_utf8(h, IDC_OU_NAME, "");
                set_edit_utf8(h, IDC_OU_VALUE, "");
                MarkDirty();
            }
            break;
        }
        break;
    }
    return 0;
}

static INT_PTR CALLBACK service_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    (void)h;
    switch (msg) {
    case WM_COMMAND:
        if (g_suppressEdit)
            break;
        switch (LOWORD(wp)) {
        case IDC_S_MAXCLIENTS:
            if (HIWORD(wp) == EN_CHANGE) {
                uint32_t v;
                if (get_edit_uint(h, IDC_S_MAXCLIENTS, &v) == 0 && v == g_maxclients)
                    break;
                MarkDirty();
                if (get_edit_uint(h, IDC_S_MAXCLIENTS, &v) == 0 && (v < 1 || v > 1024))
                    Statusf(L"MaxClients out of range (1-1024).");
            }
            break;
        case IDC_S_CONNTIMEOUT:
            if (HIWORD(wp) == EN_CHANGE) {
                uint32_t v;
                if (get_edit_uint(h, IDC_S_CONNTIMEOUT, &v) == 0 && v == g_connto)
                    break;
                MarkDirty();
                if (get_edit_uint(h, IDC_S_CONNTIMEOUT, &v) == 0 && (v < 100 || v > 60000))
                    Statusf(L"ConnectTimeoutMs out of range (100-60000).");
            }
            break;
        case IDC_S_IOTIMEOUT:
            if (HIWORD(wp) == EN_CHANGE) {
                uint32_t v;
                if (get_edit_uint(h, IDC_S_IOTIMEOUT, &v) == 0 && v == g_ioto)
                    break;
                MarkDirty();
                if (get_edit_uint(h, IDC_S_IOTIMEOUT, &v) == 0 && (v < 100 || v > 60000))
                    Statusf(L"IoTimeoutMs out of range (100-60000).");
            }
            break;
        case IDC_S_CACHEREF:
            if (HIWORD(wp) == EN_CHANGE) {
                uint32_t v;
                if (get_edit_uint(h, IDC_S_CACHEREF, &v) == 0 && v == g_cacheref)
                    break;
                MarkDirty();
                if (get_edit_uint(h, IDC_S_CACHEREF, &v) == 0 && (v < 30 || v > 86400))
                    Statusf(L"CacheRefreshSec out of range (30-86400).");
            }
            break;
        }
        break;
    }
    return 0;
}

static INT_PTR CALLBACK test_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (msg) {
    case WM_COMMAND:
        if (g_suppressEdit)
            break;
        switch (LOWORD(wp)) {
        case IDC_T_COPY: {
            char cond[4096];
            if (g_selRules >= 0 && g_selRules < g_nrules) {
                rules_save_ui(g_selRules);
                snprintf(cond, sizeof(cond), "%s", g_rules[g_selRules].condition);
                gui_append_policy_terms(g_selRules, cond, sizeof(cond));
                set_edit_utf8(h, IDC_T_COND, cond);
                {
                    wchar_t *w = widen(g_rules[g_selRules].id);
                    wchar_t *p = widen(g_rules[g_selRules].policy);
                    Statusf(L"Condition of rule %ls copied - policy '%ls' compiled in.", w, p[0] ? p : L"(none)");
                    free(w);
                    free(p);
                }
            } else {
                get_edit_utf8(g_tabWnd[0], IDC_R_COND, cond, sizeof(cond));
                set_edit_utf8(h, IDC_T_COND, cond);
                Statusf(L"Current condition editor content copied.");
            }
            break;
        }
        case IDC_T_LOADAD: {
            char acc[64] = "", host[256], dom[256] = "", *dn = NULL, *display = NULL;
            const char *slash = NULL;
            wchar_t wacc[128];
            adp_sid *sid = NULL;
            adp_sid *groups = NULL;
            int ngroups = 0, i, lookup_done = 0;

            get_edit_utf8(h, IDC_T_ACC, acc, sizeof(acc));
            if (!acc[0]) {
                Statusf(L"Enter an account name (sAMAccountName) first.");
                break;
            }
            if (!adbrowse_find_dc(host, sizeof(host))) {
                Statusf(L"Not domain-joined - no DC found (Load from AD needs a domain machine).");
                break;
            }
            /* DOMAIN\user: the local LSA resolves the plain name to the LOCAL
               machine account when one shares the name (local 'dast' vs
               'etzel31\dast') - resolve the DC of the NAMED domain instead */
            if (slash && (size_t)(slash - acc) < sizeof(dom) - 1) {
                char dchost[256];
                size_t dl = (size_t)(slash - acc);
                memcpy(dom, acc, dl);
                dom[dl] = '\0';
                dom[dl + 1] = '\0';
                if (adbrowse_find_dc_for_domain(dom, dchost, sizeof(dchost))) {
                    strncpy(host, dchost, sizeof(host) - 1);
                    host[sizeof(host) - 1] = '\0';
                }
            }
            adq_set_ldap_host(host);
            g_test_host_set = 1;

            /* primary: direct LDAP (sAMAccountName=...) search */
            if (adq_lookup_samaccount(host, acc, &sid, &display) == 0 && sid) {
                lookup_done = 1;
            } else {
                /* fallback: LSA (accepts DOMAIN\user and user@upn forms);
                   convert the name UTF-8 -> UTF-16 properly (umlauts!) */
                uint16_t *w = NULL;
                size_t n = 0;
                if (adp_utf8_to_utf16(acc, strlen(acc), &w, &n) == 0 && w) {
                    for (i = 0; i < (int)n && i < 63; i++)
                        wacc[i] = (wchar_t)w[i];
                    wacc[i] = 0;
                    free(w);
                    if (adq_lookup_account(wacc, &sid) == 0 && sid)
                        lookup_done = 1;
                }
            }
            if (!lookup_done) {
                { wchar_t *w = widen(acc); Statusf(L"Account '%ls' not found in the AD (is it a local machine account?).", w); free(w); }
                break;
            }
            if (adq_read_account(sid, &dn, &groups, &ngroups, &display) != 0) {
                adp_sid_free(sid);
                {
                    wchar_t *wa = widen(acc), *wh = widen(host);
                    Statusf(L"AD read failed for '%ls' (LDAP: %ls).", wa, wh);
                    free(wa);
                    free(wh);
                }
                break;
            }
            adp_sid_free(sid);
            if (dn) {
                set_edit_utf8(h, IDC_T_DN, dn);
                free(dn);
            }
            if (display) {
                set_edit_utf8(h, IDC_T_FULL, display);
                free(display);
            }
            {
                char gid[128], list[1024];
                LPSTR s = NULL;
                int nbad = 0;
                list[0] = '\0';
                for (i = 0; i < ngroups && i < 32; i++) {
                    if (!groups[i].bytes || groups[i].len < 8 ||
                        groups[i].bytes[0] != 1 ||
                        (uint32_t)groups[i].bytes[1] * 4 + 8 != groups[i].len) {
                        dbg_logf("load-ad: group %d not a valid SID structure (len=%u)",
                                 i, groups[i].bytes ? (unsigned)groups[i].len : 0u);
                        nbad++;
                        continue;
                    }
                    if (!ConvertSidToStringSidA((PSID)groups[i].bytes, &s))
                        continue;
                    snprintf(gid, sizeof(gid), "%s", s);
                    LocalFree(s);
                    if (strncmp(gid, "S-1-", 4) != 0) {
                        dbg_logf("load-ad: group %d ConvertSidToStringSidA garbage '%s'", i, gid);
                        nbad++;
                        continue;
                    }
                    if (list[0])
                        strncat(list, ", ", sizeof(list) - strlen(list) - 1);
                    strncat(list, gid, sizeof(list) - strlen(list) - 1);
                }
                /* adp_sid_array_free frees ALL entries - no adp_sid_free in
                   the loop above (double free corrupted the heap, the
                   Groups field showed garbage) */
                adp_sid_array_free(groups, ngroups);
                set_edit_utf8(h, IDC_T_GROUPS, list);
                if (nbad)
                    dbg_logf("load-ad: %d invalid group SID(s) skipped - is common/sids_win.c current? (bug #26 fix required)", nbad);
            }
            dbg_logf("test tab: loaded '%s' from %s (%d group(s))", acc, host, ngroups);
            { wchar_t *w = widen(acc); Statusf(L"Loaded '%ls' from the AD - %d group(s). Press Evaluate.", w, ngroups); free(w); }
            break;
        }
        case IDC_T_EVAL:
            {
            char cond[4096], pwd[512], groups[1024], dn[512], acc[64], full[128], domain[128];
            char perr[128], out[2048];
            adp_node *ast;
            adp_eval_ctx ctx;
            adp_rule *rules = NULL;
            const adp_rule *sel;
            adp_sid sids[32];
            int nsids = 0, result;

            get_edit_utf8(h, IDC_T_COND, cond, sizeof(cond));
            get_edit_utf8(h, IDC_T_PWD, pwd, sizeof(pwd));
            get_edit_utf8(h, IDC_T_GROUPS, groups, sizeof(groups));
            get_edit_utf8(h, IDC_T_DN, dn, sizeof(dn));
            get_edit_utf8(h, IDC_T_ACC, acc, sizeof(acc));
            get_edit_utf8(h, IDC_T_FULL, full, sizeof(full));
            get_edit_utf8(h, IDC_T_DOMAIN, domain, sizeof(domain));

            if (groups[0]) {
                char buf[1024], *p;
                snprintf(buf, sizeof(buf), "%s", groups);
                for (p = strtok(buf, ","); p && nsids < 32; p = strtok(NULL, ",")) {
                    while (*p == ' ')
                        p++;
                    if (adp_sid_from_string(p, &sids[nsids]) == 0)
                        nsids++;
                }
            }
            memset(&ctx, 0, sizeof(ctx));
            ctx.dn = dn;
            ctx.parent_dn = dn[0] ? adp_dn_parent(dn) : NULL;
            ctx.groups = sids;
            ctx.ngroups = nsids;
            ctx.account = acc;
            ctx.fullname = full;
            ctx.password = pwd;
            gui_test_set_host();
            gui_test_free_dns();
            ctx.resolve_guid = gui_test_resolve_guid;
            ctx.notlike = gui_notlike_cb;
            ctx.user = NULL;

            if (!cond[0]) {
                /* empty condition: test ALL rules exactly like the service -
                   policy terms compiled in, account match per rule, max
                   weight wins (lower subkey number on ties) */
                adp_rule *r;
                adp_rule *built[256];
                char fullcond[4608], detail[8192], line[256], tie[256], sample[1024];
                size_t dlen = 0;
                int i, neval = 0, nskip = 0;

                detail[0] = '\0';
                tie[0] = '\0';
                for (i = 0; i < g_nrules; i++) {
                    snprintf(fullcond, sizeof(fullcond), "%s", g_rules[i].condition);
                    gui_append_policy_terms(i, fullcond, sizeof(fullcond));
                    ast = adp_parse_condition(fullcond, perr, sizeof(perr));
                    built[i] = NULL;
                    if (!ast) {
                        _snprintf(line, sizeof(line), "  rule %s: SKIPPED - %s\r\n", g_rules[i].id, perr);
                        line[sizeof(line) - 1] = '\0';
                        nskip++;
                    } else if ((built[i] = adp_rules_add(&rules, g_rules[i].id, g_rules[i].weight, ast)) == NULL) {
                        adp_node_free(ast);
                        continue;
                    } else {
                        neval++;
                        line[0] = '\0';
                    }
                    dlen += strlen(line);
                    if (dlen < sizeof(detail) - 1)
                        strncat(detail, line, sizeof(detail) - dlen - 1);
                    else
                        dlen = sizeof(detail) - 1;
                }
                /* per-rule detail lines in REGISTRY order - each line its own
                   rule (a single adp_rules_add return was the head pointer,
                   which made every line evaluate the first rule) */
                for (i = 0; i < g_nrules; i++) {
                    if (!built[i])
                        continue;
                    _snprintf(line, sizeof(line), "  rule %s (weight %u): %s\r\n",
                              g_rules[i].id, (unsigned)g_rules[i].weight,
                              adp_rule_account_match(built[i], &ctx) ? "account match" : "no account match");
                    line[sizeof(line) - 1] = '\0';
                    dlen += strlen(line);
                    if (dlen < sizeof(detail) - 1)
                        strncat(detail, line, sizeof(detail) - dlen - 1);
                }
                gui_test_sample_block(sample, sizeof(sample), acc, full, dn, groups, domain, pwd);
                if (g_nrules == 0) {
                    snprintf(out, sizeof(out), "No rules defined - the service would ACCEPT (fail-open).");
                } else {
                    int nmatch = 0;
                    sel = adp_rule_select(rules, &ctx);
                    for (r = rules; r; r = r->next)
                        if (adp_rule_account_match(r, &ctx))
                            nmatch++;
                    if (sel) {
                        result = adp_rule_evaluate(sel, &ctx);
                        if (strstr(ctx.reason, "equal weight") != NULL)
                            _snprintf(tie, sizeof(tie), "NOTE: %s\r\n", ctx.reason), tie[sizeof(tie) - 1] = '\0';
                        _snprintf(out, sizeof(out), "%s\r\n"
                                  "Tested %d rule(s): %d account match(es), %d skipped.\r\n%s\r\n"
                                  "Winner: rule %s (weight %u)\r\nVerdict: %s\r\n%s%s",
                                  sample,
                                  neval, nmatch, nskip, detail,
                                  sel->id, (unsigned)sel->weight,
                                  result == 1 ? "TRUE" : "FALSE",
                                  result == 0 ? "Failed predicate: " : "",
                                  result == 0 ? ctx.reason : "");
                        {
                            char tail[128];
                            snprintf(tail, sizeof(tail), "\r\nThe service would %s this password.\r\n",
                                     result == 1 ? "ACCEPT" : "REJECT");
                            strncat(out, tail, sizeof(out) - strlen(out) - 1);
                        }
                        if (tie[0])
                            strncat(out, tie, sizeof(out) - strlen(out) - 1);
                    } else {
                        _snprintf(out, sizeof(out), "%s\r\n"
                                  "Tested %d rule(s): %d account match(es), %d skipped.\r\n%s\r\n"
                                  "No rule matches this account - the service would ACCEPT (fail-open).\r\n"
                                  "Press 'Load from AD' to fill the real account data.",
                                  sample, neval, nmatch, nskip, detail);
                    }
                    adp_rules_free(rules);
                }
                dbg_logf("test all-rules result:\r\n%s", out);
                gui_test_free_dns();
                {
                    uint16_t *w = NULL;
                    size_t n = 0;
                    if (adp_utf8_to_utf16(out, strlen(out), &w, &n) == 0 && w) {
                        SetWindowTextW(Dlg(6, IDC_T_OUT), (const wchar_t *)w);
                        free(w);
                    }
                }
                while (nsids > 0)
                    adp_sid_free(&sids[--nsids]);
                break;
            }

            ast = adp_parse_condition(cond, perr, sizeof(perr));
            {
                char sample[1024];

                gui_test_sample_block(sample, sizeof(sample), acc, full, dn, groups, domain, pwd);

                if (!ast) {
                    _snprintf(out, sizeof(out), "%s\r\nParse error: %s\r\n", sample, perr);
                } else {
                    adp_rule *rule = adp_rules_add(&rules, "test", 0, ast);
                    int result;

                    if (!rule) {
                        adp_node_free(ast);
                        _snprintf(out, sizeof(out), "%s\r\nInternal error: could not build the test rule.\r\n", sample);
                    } else {
                        result = adp_rule_evaluate(rule, &ctx);
                        _snprintf(out, sizeof(out),
                                  "%s\r\nCondition result: %s\r\n%s%s\r\nThe service would %s this password.\r\n",
                                  sample,
                                  result == 1 ? "TRUE" : "FALSE",
                                  result == 0 ? "Failed predicate: " : "",
                                  result == 0 ? ctx.reason : "",
                                  result == 1 ? "ACCEPT" : "REJECT");
                        adp_rules_free(rules);
                        rules = NULL;
                    }
                }
                dbg_logf("test single-condition result:\r\n%s", out);
                gui_test_free_dns();
                {
                    uint16_t *w = NULL;
                    size_t n = 0;
                    if (adp_utf8_to_utf16(out, strlen(out), &w, &n) == 0 && w) {
                        SetWindowTextW(Dlg(6, IDC_T_OUT), (const wchar_t *)w);
                        free(w);
                    }
                }
                while (nsids > 0)
                    adp_sid_free(&sids[--nsids]);
                break;
            }
        }
        }
        break;
    }
    return 0;
}

/* ---------------- main dialog ---------------- */

static INT_PTR CALLBACK main_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (msg) {
    case WM_INITDIALOG: {
        TCITEMW ti;
        static const wchar_t *names[NTAB] = {
            L"Rules", L"Policies", L"Patterns", L"KnownOU", L"KnownGroups", L"Service", L"Test", L"Help"
        };
        int i;
        RECT r;

        g_main = h;
        g_tab = GetDlgItem(h, IDC_MAINTAB);
        for (i = 0; i < NTAB; i++) {
            memset(&ti, 0, sizeof(ti));
            ti.mask = TCIF_TEXT;
            ti.pszText = (LPWSTR)names[i];
            TabCtrl_InsertItem(g_tab, i, &ti);
        }
        g_tabWnd[0] = GuiCreateDialogParam(g_hInst, MAKEINTRESOURCEW(IDD_RULES), h, rules_proc, 0);
        g_tabWnd[1] = GuiCreateDialogParam(g_hInst, MAKEINTRESOURCEW(IDD_POLICIES), h, policies_proc, 0);
        g_tabWnd[2] = GuiCreateDialogParam(g_hInst, MAKEINTRESOURCEW(IDD_PATTERNS), h, patterns_proc, 0);
        g_tabWnd[3] = GuiCreateDialogParam(g_hInst, MAKEINTRESOURCEW(IDD_KNOWNOU), h, knownou_proc, 0);
        g_tabWnd[4] = GuiCreateDialogParam(g_hInst, MAKEINTRESOURCEW(IDD_KNOWNGROUPS), h, knowngroups_proc, 0);
        g_tabWnd[5] = GuiCreateDialogParam(g_hInst, MAKEINTRESOURCEW(IDD_SERVICE), h, service_proc, 0);
        g_tabWnd[6] = GuiCreateDialogParam(g_hInst, MAKEINTRESOURCEW(IDD_TEST), h, test_proc, 0);
        g_tabWnd[7] = GuiCreateDialogParam(g_hInst, MAKEINTRESOURCEW(IDD_HELP), h, help_proc, 0);
        visual_styles_init(h);
        {
            /* scripted test hook: run the Test tab's Evaluate with an empty
               condition (= all rules) after startup */
            char autoeval[8];
            if (GetEnvironmentVariableA("ADPASS_GUI_AUTOEVAL", autoeval, sizeof(autoeval)) > 0 && autoeval[0] != '0') {
                dbg_logf("autoeval: sending to test tab");
                SendMessageW(g_tabWnd[6], WM_COMMAND, MAKEWPARAM(IDC_T_EVAL, 0), 0);
            }
        }

        GetClientRect(g_tab, &r);
        TabCtrl_AdjustRect(g_tab, FALSE, &r);
        MapWindowPoints(g_tab, h, (POINT *)&r, 2);
        for (i = 0; i < NTAB; i++)
            SetWindowPos(g_tabWnd[i], HWND_TOP, r.left, r.top,
                         r.right - r.left, r.bottom - r.top, SWP_NOACTIVATE);

        rules_list_rebuild();
        policy_combo_rebuild();
        policies_list_rebuild();
        patterns_rebuild();
        ou_list_rebuild();
        kg_list_rebuild();
        service_fields_load();
        test_tab_load();
        switch_tab(0);
        rules_load_ui(g_selRules);
        select_first_entries();
        purge_queued_edit_commands();
        {
            char evalcond[512];
            if (GetEnvironmentVariableA("ADPASS_GUI_EVAL_COND", evalcond, sizeof(evalcond)) > 0 && evalcond[0]) {
                char evalpwd[512];
                if (GetEnvironmentVariableA("ADPASS_GUI_EVAL_PWD", evalpwd, sizeof(evalpwd)) > 0)
                    set_edit_utf8(g_tabWnd[6], IDC_T_PWD, evalpwd);
                set_edit_utf8(g_tabWnd[6], IDC_T_COND, evalcond);
                SendMessageW(g_tabWnd[6], WM_COMMAND, MAKEWPARAM(IDC_T_EVAL, 0), 0);
            }
        }
        {
            wchar_t tabenv[16];
            if (GetEnvironmentVariableW(L"ADPASS_GUI_TAB", tabenv, 16) > 0) {
                int t = _wtoi(tabenv);
                if (t >= 0 && t < NTAB)
                    switch_tab(t);
            }
        }
        {
            HICON hi = LoadImageW(g_hInst, MAKEINTRESOURCEW(1), IMAGE_ICON,
                                  GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR);
            if (hi)
                SendMessageW(h, WM_SETICON, ICON_SMALL, (LPARAM)hi);
            hi = LoadImageW(g_hInst, MAKEINTRESOURCEW(1), IMAGE_ICON,
                            GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR);
            if (hi)
                SendMessageW(h, WM_SETICON, ICON_BIG, (LPARAM)hi);
        }
        return TRUE;
    }
    case WM_NOTIFY: {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->idFrom == IDC_MAINTAB && nm->code == TCN_SELCHANGE) {
            rules_save_ui(g_selRules);
            policies_save_ui(g_selPolicies);
            switch_tab(TabCtrl_GetCurSel(g_tab));
        }
        break;
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_APPLY:
            gui_apply();
            break;
        case IDC_REFRESH:
            if (g_dirty &&
                MessageBoxW(h, L"Discard unsaved changes and reload from the registry?",
                            L"ADpassGui", MB_YESNO | MB_ICONQUESTION) != IDYES)
                break;
            g_dirty = 0;
            gui_load_all();
            gui_load_domain_sid();
            clamp_selections();
            rules_list_rebuild();
            policy_combo_rebuild();
            policies_list_rebuild();
            patterns_rebuild();
            ou_list_rebuild();
            kg_list_rebuild();
            service_fields_load();
            test_tab_load();
            rules_load_ui(g_selRules);
            policies_load_ui(g_selPolicies);
            purge_queued_edit_commands();
            Statusf(L"Reloaded from the registry.");
            break;
        case IDC_CANCEL:
            if (g_dirty &&
                MessageBoxW(h, L"Discard unsaved changes?", L"ADpassGui", MB_YESNO | MB_ICONQUESTION) != IDYES)
                break;
            DestroyWindow(h);
            break;
        }
        break;
    case WM_CLOSE:
        if (g_dirty &&
            MessageBoxW(h, L"Discard unsaved changes?", L"ADpassGui", MB_YESNO | MB_ICONQUESTION) != IDYES)
            break;
        DestroyWindow(h);
        break;
    case WM_DESTROY:
        PostQuitMessage(0);
        break;
    case WM_NCDESTROY:
        visual_styles_destroy();
        break;
    }
    return 0;
}

/* ---------------- entry point ---------------- */

static void set_dpi_aware(void)
{
    HMODULE sh = LoadLibraryW(L"shcore.dll");
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    HRESULT (WINAPI *pSetProcessDpiAwareness)(int) = NULL;
    BOOL (WINAPI *pSetThreadDpiAwarenessContext)(HANDLE) = NULL;

    if (sh) {
        pSetProcessDpiAwareness = (HRESULT (WINAPI *)(int))(void *)GetProcAddress(sh, "SetProcessDpiAwareness");
        if (pSetProcessDpiAwareness)
            pSetProcessDpiAwareness(2); /* PROCESS_PER_MONITOR_DPI_AWARE */
    }
    if (u32) {
        pSetThreadDpiAwarenessContext = (BOOL (WINAPI *)(HANDLE))(void *)GetProcAddress(u32, "SetThreadDpiAwarenessContext");
        if (pSetThreadDpiAwarenessContext)
            pSetThreadDpiAwarenessContext((HANDLE)-4); /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */
    }
}

int APIENTRY wWinMain(HINSTANCE hInst, HINSTANCE hPrev, PWSTR cmdLine, int show)
{
    INITCOMMONCONTROLSEX icc;
    MSG loopmsg;
    HWND mainwnd;

    (void)hPrev;
    (void)cmdLine;
    (void)show;

    set_dpi_aware();
    LoadLibraryW(L"MsftEdit.dll");   /* RichEdit 4.1+ (RICHEDIT50W) for the Help tab */
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    DszInit();
    dbg_logf("=== ADpassGui started ===");
    {
        int seeded = gui_seed_knowngroups();
        gui_load_all();
        if (seeded >= 0)
            dbg_logf("knowngroups init: %d alias(es) seeded", seeded);
        if (seeded > 0)
            Statusf(L"KnownGroups initialized: %d well-known alias(es) seeded.", seeded);
    }
    gui_load_domain_sid();
    adp_set_group_alias_resolver(gui_alias_resolver, NULL);
    adp_set_guid_resolver(gui_ou_resolver, NULL);

    g_hInst = hInst;
    mainwnd = GuiCreateDialogParam(hInst, MAKEINTRESOURCEW(IDD_MAIN), NULL, main_proc, 0);
    if (!mainwnd) {
        MessageBoxW(NULL, L"Cannot create the main dialog.", L"ADpassGui", MB_ICONERROR);
        return 1;
    }
    {
        /* Fenster auf die vom gepatchten Font resultierende Groesse bringen und zentrieren */
        {
            RECT rc;
            int wx, wy;
            GetWindowRect(mainwnd, &rc);
            wx = (GetSystemMetrics(SM_CXSCREEN) - (rc.right - rc.left)) / 2;
            wy = (GetSystemMetrics(SM_CYSCREEN) - (rc.bottom - rc.top)) / 2;
            if (wx < 0) wx = 0;
            if (wy < 0) wy = 0;
            SetWindowPos(mainwnd, NULL, wx, wy, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
        }
    }
    ShowWindow(mainwnd, SW_SHOW);
    {
        /* scripted UI-test hooks (debug): ADPASS_GUI_AUTOADD=ou|group runs the
           real Add flow (AD browser incl. mock mode), AUTOAPPLY=1 applies,
           AUTOCHECK=1 runs the rule scan. See test/wine_gui_test.sh. */
        char autoadd[16], flag[8];
        if (GetEnvironmentVariableA("ADPASS_GUI_AUTOADD", autoadd, sizeof(autoadd)) > 0 && autoadd[0]) {
            if (adp_ci_eq(autoadd, "ou"))
                knownou_add_from_ad(mainwnd);
            else if (adp_ci_eq(autoadd, "group"))
                knowngroups_add_from_ad(mainwnd);
            if (GetEnvironmentVariableA("ADPASS_GUI_AUTOAPPLY", flag, sizeof(flag)) > 0 && flag[0] != '0')
                gui_apply();
        }
        if (GetEnvironmentVariableA("ADPASS_GUI_AUTOCHECK", flag, sizeof(flag)) > 0 && flag[0] != '0') {
            gui_save_all_ui();
            rules_check_all(mainwnd);
        }
    }

    while (GetMessageW(&loopmsg, NULL, 0, 0) > 0) {
        if (!IsDialogMessageW(mainwnd, &loopmsg)) {
            TranslateMessage(&loopmsg);
            DispatchMessageW(&loopmsg);
        }
    }
    return 0;
}


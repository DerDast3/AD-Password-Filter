/* madeByDast ADpass - Active Directory tree browser dialog.
   Shows the AD tree (OUs + containers, optionally groups with a distinct
   icon) via LDAP, bound as the logged-on user. The DC is discovered with
   DsGetDcName (works on member servers too); a connection to localhost is
   tried as fallback. Enumeration runs in worker threads: the dialog opens
   immediately with an empty tree, results arrive via SendMessage and are
   inserted on the UI thread. The caller decides which node types may be
   selected (OK button stays disabled otherwise). On OK, the display name
   and either the objectGUID (OU mode) or the objectSid (group mode) of
   the selected object are returned.
   Debug mode ADPASS_MOCKAD=1 replaces the LDAP backend with a built-in
   sample tree (no AD needed, e.g. under Wine; synchronous, instant);
   ADPASS_MOCKAD_PICK=<name> then auto-expands and selects that node for
   scripted UI tests. */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <windows.h>
#include <commctrl.h>
#include <dsgetdc.h>
#include <lmcons.h>
#include <lmapibuf.h>
#define LDAP_UNICODE 0
#include <winldap.h>
#include <winber.h>
#include <sddl.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "resource.h"
#include "dialogscale.h"
#include "adbrowse.h"
#include "../common/util.h"

#define ADB_DN_MAX 2048
#define ADB_NAME_MAX 64
#define ADB_GUID_MAX 48
#define ADB_SID_MAX 128

#define ADB_TYPE_CONTAINER 0
#define ADB_TYPE_OU 1
#define ADB_TYPE_GROUP 2

#define ADB_WM_FILL (WM_APP + 10)

typedef struct {
    char dn[ADB_DN_MAX];
    char name[ADB_NAME_MAX];
    int type;
    int expanded;
    char guid[ADB_GUID_MAX];
    char sid[ADB_SID_MAX];
} ab_item;

typedef struct {
    int group_mode;
    int mock;
    char host[256];
    char root_dn[ADB_DN_MAX];
    int ok;
    ab_item sel;
} ab_ctx;

typedef struct {
    HWND hwnd;
    HTREEITEM parent;
    int group_mode;
    char host[256];
    char dn[ADB_DN_MAX];
    int is_root;
} ab_job;

typedef struct {
    HTREEITEM parent;
    ab_item *items;
    int n;
    int err;
} ab_batch;

static const struct {
    const char *parent;
    const char *dn;
    const char *name;
    int type;
    const char *guid;
    const char *sid;
} ab_mock_table[] = {
    { NULL, "DC=corp,DC=local", "corp.local", ADB_TYPE_CONTAINER,
      "{a1b2c3d4-0000-0000-0000-0000000000f0}", "S-1-5-21-100-200-300" },
    { "DC=corp,DC=local", "OU=Corp,DC=corp,DC=local", "Corp", ADB_TYPE_OU,
      "{a1b2c3d4-0000-0000-0000-000000000001}", "S-1-5-21-100-200-300" },
    { "DC=corp,DC=local", "CN=Users,DC=corp,DC=local", "Users", ADB_TYPE_CONTAINER,
      "{a1b2c3d4-0000-0000-0000-000000000003}", "" },
    { "DC=corp,DC=local", "CN=Builtin,DC=corp,DC=local", "Builtin", ADB_TYPE_CONTAINER,
      "{a1b2c3d4-0000-0000-0000-000000000004}", "" },
    { "OU=Corp,DC=corp,DC=local", "OU=IT,OU=Corp,DC=corp,DC=local", "IT", ADB_TYPE_OU,
      "{a1b2c3d4-0000-0000-0000-000000000002}", "" },
    { "OU=Corp,DC=corp,DC=local", "OU=Sales,OU=Corp,DC=corp,DC=local", "Sales", ADB_TYPE_OU,
      "{a1b2c3d4-0000-0000-0000-000000000007}", "" },
    { "OU=IT,OU=Corp,DC=corp,DC=local", "CN=IT-Admins,OU=IT,OU=Corp,DC=corp,DC=local", "IT-Admins", ADB_TYPE_GROUP,
      "", "S-1-5-21-100-200-300-1100" },
    { "OU=Sales,OU=Corp,DC=corp,DC=local", "CN=Sales-Team,OU=Sales,OU=Corp,DC=corp,DC=local", "Sales-Team", ADB_TYPE_GROUP,
      "", "S-1-5-21-100-200-300-1101" },
    { "CN=Users,DC=corp,DC=local", "CN=Domain Users,CN=Users,DC=corp,DC=local", "Domain Users", ADB_TYPE_GROUP,
      "", "S-1-5-21-100-200-300-513" },
    { "CN=Users,DC=corp,DC=local", "CN=Domain Admins,CN=Users,DC=corp,DC=local", "Domain Admins", ADB_TYPE_GROUP,
      "", "S-1-5-21-100-200-300-512" },
    { "CN=Builtin,DC=corp,DC=local", "CN=Administrators,CN=Builtin,DC=corp,DC=local", "Administrators", ADB_TYPE_GROUP,
      "", "S-1-5-32-544" },
    { "CN=Builtin,DC=corp,DC=local", "CN=Guests,CN=Builtin,DC=corp,DC=local", "Guests", ADB_TYPE_GROUP,
      "", "S-1-5-32-546" },
    { NULL, NULL, NULL, 0, NULL, NULL }
};

static void ab_dbg(const char *fmt, ...)
{
    FILE *f;
    wchar_t dir[MAX_PATH], path[MAX_PATH];
    char buf[512];
    va_list ap;
    DWORD n;

    n = GetEnvironmentVariableW(L"ProgramData", dir, MAX_PATH);
    if (!n || n >= MAX_PATH - 32)
        return;
    wcscat(dir, L"\\madeByDast");
    CreateDirectoryW(dir, NULL);
    _snwprintf(path, MAX_PATH, L"%s\\ADpassGui.log", dir);
    f = _wfopen(path, L"ab");
    if (!f)
        return;
    va_start(ap, fmt);
    _vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
    va_end(ap);
    strcat(buf, "\n");
    fputs(buf, f);
    fclose(f);
    OutputDebugStringA(buf);
}

static int ab_mock_enabled(void)
{
    char v[8];
    return GetEnvironmentVariableA("ADPASS_MOCKAD", v, sizeof(v)) > 0 && v[0] != '0';
}

static wchar_t *ab_widen(const char *s)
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

static int ab_item_image(int type)
{
    return type == ADB_TYPE_GROUP ? 1 : 0;
}

static void ab_guid_from_berval(const struct berval *bv, char *out, size_t cap)
{
    const unsigned char *b;

    out[0] = '\0';
    if (!bv || bv->bv_len != 16 || cap < 40)
        return;
    b = (const unsigned char *)bv->bv_val;
    snprintf(out, cap,
             "{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

static void ab_sid_from_berval(const struct berval *bv, char *out, size_t cap)
{
    LPSTR s = NULL;

    out[0] = '\0';
    if (!bv || bv->bv_len < 8 || !ConvertSidToStringSidA((PSID)bv->bv_val, &s))
        return;
    strncpy(out, s, cap - 1);
    out[cap - 1] = '\0';
    LocalFree(s);
}

static void ab_rdn_name(const char *dn, char *out, size_t cap)
{
    const char *c = strchr(dn, ',');
    size_t n = c ? (size_t)(c - dn) : strlen(dn);

    if (n > 3 && (strncmp(dn, "OU=", 3) == 0 || strncmp(dn, "CN=", 3) == 0)) {
        n -= 3;
        if (n >= cap)
            n = cap - 1;
        memcpy(out, dn + 3, n);
        out[n] = '\0';
        return;
    }
    strncpy(out, dn, cap - 1);
    out[cap - 1] = '\0';
}

static void ab_read_entry(LDAP *ld, LDAPMessage *entry, const char *dn, ab_item *it)
{
    PCHAR *vals;
    struct berval **bvals;
    int i, n;

    memset(it, 0, sizeof(ab_item));
    strncpy(it->dn, dn, ADB_DN_MAX - 1);
    ab_rdn_name(dn, it->name, sizeof(it->name));

    vals = ldap_get_values(ld, entry, (PCHAR)"name");
    if (vals && ldap_count_values(vals) > 0)
        strncpy(it->name, vals[0], ADB_NAME_MAX - 1);
    if (vals)
        ldap_value_free(vals);

    vals = ldap_get_values(ld, entry, (PCHAR)"objectClass");
    if (vals) {
        n = ldap_count_values(vals);
        for (i = 0; i < n; i++) {
            if (_stricmp(vals[i], "group") == 0)
                it->type = ADB_TYPE_GROUP;
            else if (_stricmp(vals[i], "organizationalUnit") == 0 && it->type != ADB_TYPE_GROUP)
                it->type = ADB_TYPE_OU;
        }
        ldap_value_free(vals);
    }
    if (it->type == ADB_TYPE_CONTAINER && strncmp(dn, "OU=", 3) == 0)
        it->type = ADB_TYPE_OU;

    bvals = ldap_get_values_len(ld, entry, (PCHAR)"objectGUID");
    if (bvals) {
        ab_guid_from_berval(bvals[0], it->guid, sizeof(it->guid));
        ldap_value_free_len(bvals);
    }
    bvals = ldap_get_values_len(ld, entry, (PCHAR)"objectSid");
    if (bvals) {
        ab_sid_from_berval(bvals[0], it->sid, sizeof(it->sid));
        ldap_value_free_len(bvals);
    }
}

static int ab_cmp_items(const void *a, const void *b)
{
    const ab_item *ia = (const ab_item *)a, *ib = (const ab_item *)b;
    int ga = ia->type == ADB_TYPE_GROUP, gb = ib->type == ADB_TYPE_GROUP;

    if (ga != gb)
        return ga - gb;
    return _stricmp(ia->name, ib->name);
}

/* DC of the logged-on user's domain (works on member servers too).
   Returns 1 and the DC name, or 0 when the machine is not domain-joined
   (no LDAP attempt is made in that case - the caller reports the error). */
int adbrowse_find_dc_for_domain(const char *domain, char *host, size_t cap)
{
    PDOMAIN_CONTROLLER_INFOA dci = NULL;
    const char *p;

    if (DsGetDcNameA(NULL, domain && domain[0] ? domain : NULL, NULL, NULL,
                     DS_DIRECTORY_SERVICE_REQUIRED | DS_WRITABLE_REQUIRED | DS_RETURN_DNS_NAME,
                     &dci) == ERROR_SUCCESS && dci && dci->DomainControllerName) {
        p = dci->DomainControllerName;
        while (*p == '\\')
            p++;
        strncpy(host, p, cap - 1);
        host[cap - 1] = '\0';
        NetApiBufferFree(dci);
        return 1;
    }
    if (dci)
        NetApiBufferFree(dci);
    if (cap)
        host[0] = '\0';
    return 0;
}

int adbrowse_find_dc(char *host, size_t cap)
{
    return adbrowse_find_dc_for_domain(NULL, host, cap);
}

static LDAP *ab_ldap_connect(const char *host)
{
    LDAP *ld;
    LDAP_TIMEVAL tv = { 5, 0 };

    ld = ldap_init((PCHAR)host, LDAP_PORT);
    if (!ld)
        return NULL;
    /* ldap_connect bounds the TCP connect - bind_s alone can hang forever
       against an unreachable/firewalled DC. No LDAP_OPT_TIMELIMIT: a search
       timeout makes wldap32 abandon the async search while its internal IO
       thread is still running (crashed in the field, see HANDOFF #14). */
    if (ldap_connect(ld, &tv) != LDAP_SUCCESS ||
        ldap_bind_s(ld, NULL, NULL, LDAP_AUTH_NEGOTIATE) != LDAP_SUCCESS) {
        ldap_unbind_s(ld);
        return NULL;
    }
    return ld;
}

/* wldap32 is used strictly serialized: one worker at a time touches LDAP
   (connect, search, unbind). Concurrent sync searches with per-job
   unbinds crashed inside wldap32 on real AD (HANDOFF #14). */
static CRITICAL_SECTION g_ldap_lock;
static INIT_ONCE g_ldap_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK ab_ldap_lock_init(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    (void)param;
    (void)ctx;
    InitializeCriticalSection(&g_ldap_lock);
    return TRUE;
}

static void ab_ldap_lock(void)
{
    InitOnceExecuteOnce(&g_ldap_once, ab_ldap_lock_init, NULL, NULL);
    EnterCriticalSection(&g_ldap_lock);
}

static void ab_ldap_unlock(void)
{
    LeaveCriticalSection(&g_ldap_lock);
}

static int ab_mock_children(const char *parent_dn, ab_item **out_items)
{
    ab_item *items = NULL;
    int n = 0, cap = 0, i;

    *out_items = NULL;
    for (i = 0; ab_mock_table[i].dn; i++) {
        const char *p = ab_mock_table[i].parent;
        const char *want = parent_dn ? parent_dn : ab_mock_table[0].dn;

        if (!p && parent_dn)
            continue;
        if (p && !parent_dn)
            continue;
        if (strcmp(p ? p : ab_mock_table[0].dn, want) != 0)
            continue;
        if (n >= cap) {
            int ncap = cap ? cap * 2 : 16;
            ab_item *ni = (ab_item *)realloc(items, (size_t)ncap * sizeof(ab_item));
            if (!ni)
                break;
            items = ni;
            cap = ncap;
        }
        memset(&items[n], 0, sizeof(ab_item));
        strncpy(items[n].dn, ab_mock_table[i].dn, ADB_DN_MAX - 1);
        snprintf(items[n].name, sizeof(items[n].name), "%s", ab_mock_table[i].name);
        items[n].type = ab_mock_table[i].type;
        snprintf(items[n].guid, sizeof(items[n].guid), "%s", ab_mock_table[i].guid);
        snprintf(items[n].sid, sizeof(items[n].sid), "%s", ab_mock_table[i].sid);
        n++;
    }
    *out_items = items;
    return n;
}

/* onelevel LDAP enumeration; caller holds g_ldap_lock; returns the item
   count or -1 on connect failure */
static int ab_ldap_children_locked(const char *host, const char *dn, int group_mode, ab_item **out_items)
{
    LDAP *ld;
    LDAPMessage *msg = NULL, *entry;
    PCHAR attrs[5];
    const char *filter;
    ab_item *items = NULL;
    int n = 0, cap = 0;

    *out_items = NULL;
    filter = group_mode
                 ? "(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=group))"
                 : "(|(objectClass=organizationalUnit)(objectClass=container))";

    ld = ab_ldap_connect(host);
    if (!ld)
        return -1;
    /* NULL-terminated attribute list - objectSid on OUs is simply not
       returned, keeping the array identical for both modes */
    attrs[0] = (PCHAR)"name";
    attrs[1] = (PCHAR)"objectClass";
    attrs[2] = (PCHAR)"objectGUID";
    attrs[3] = (PCHAR)"objectSid";
    attrs[4] = NULL;

    if (ldap_search_s(ld, (PCHAR)dn, LDAP_SCOPE_ONELEVEL, (PCHAR)filter, attrs, 0, &msg) == LDAP_SUCCESS) {
        for (entry = ldap_first_entry(ld, msg); entry; entry = ldap_next_entry(ld, entry)) {
            LPSTR edn = ldap_get_dn(ld, entry);
            if (!edn)
                continue;
            if (n >= cap) {
                int ncap = cap ? cap * 2 : 32;
                ab_item *ni = (ab_item *)realloc(items, (size_t)ncap * sizeof(ab_item));
                if (!ni) {
                    ldap_memfree(edn);
                    break;
                }
                items = ni;
                cap = ncap;
            }
            ab_read_entry(ld, entry, edn, &items[n]);
            ldap_memfree(edn);
            n++;
        }
    }
    ldap_msgfree(msg);
    ldap_unbind_s(ld);
    *out_items = items;
    return n;
}

static void ab_insert_items(HWND tree, HTREEITEM parent, ab_item *items, int n)
{
    int i;

    if (n > 1)
        qsort(items, (size_t)n, sizeof(ab_item), ab_cmp_items);
    for (i = 0; i < n; i++) {
        ab_item *it = (ab_item *)malloc(sizeof(ab_item));
        TVINSERTSTRUCTW tis;
        wchar_t *wname;

        if (!it)
            break;
        *it = items[i];
        memset(&tis, 0, sizeof(tis));
        tis.hParent = parent;
        tis.hInsertAfter = TVI_LAST;
        tis.item.mask = TVIF_TEXT | TVIF_PARAM | TVIF_IMAGE | TVIF_SELECTEDIMAGE | TVIF_CHILDREN;
        tis.item.lParam = (LPARAM)it;
        tis.item.iImage = ab_item_image(it->type);
        tis.item.iSelectedImage = ab_item_image(it->type);
        tis.item.cChildren = it->type != ADB_TYPE_GROUP;
        wname = ab_widen(it->name);
        tis.item.pszText = wname;
        TreeView_InsertItem(tree, &tis);
        free(wname);
    }
}

static void ab_insert_placeholder(HWND tree, HTREEITEM parent)
{
    TVINSERTSTRUCTW tis;

    memset(&tis, 0, sizeof(tis));
    tis.hParent = parent;
    tis.hInsertAfter = TVI_LAST;
    tis.item.mask = TVIF_TEXT;
    tis.item.pszText = (LPWSTR)L"enumerating...";
    TreeView_InsertItem(tree, &tis);
}

static void ab_delete_placeholders(HWND tree, HTREEITEM parent)
{
    HTREEITEM child = TreeView_GetChild(tree, parent), next;

    while (child) {
        TVITEMW tvi;
        next = TreeView_GetNextSibling(tree, child);
        memset(&tvi, 0, sizeof(tvi));
        tvi.hItem = child;
        tvi.mask = TVIF_PARAM;
        if (TreeView_GetItem(tree, &tvi) && !tvi.lParam)
            TreeView_DeleteItem(tree, child);
        child = next;
    }
}

static void ab_clear_placeholder_flag(HWND tree, HTREEITEM parent)
{
    TVITEMW tvi;

    memset(&tvi, 0, sizeof(tvi));
    tvi.hItem = parent;
    tvi.mask = TVIF_CHILDREN;
    tvi.cChildren = 0;
    TreeView_SetItem(tree, &tvi);
}

/* UI-thread handler for a finished enumeration batch. READ-ONLY on b:
   the tree rows own copies of the items, the batch itself stays owned by
   the worker, which frees it after SendMessage returns (destroying the
   dialog while a cross-thread SendMessage is in flight makes it return 0
   even though the handler ran - freeing on both sides was a double free,
   see HANDOFF #14). */
static void ab_handle_batch(HWND h, ab_batch *b)
{
    HWND tree = GetDlgItem(h, IDC_AB_TREE);

    if (b->err) {
        ab_delete_placeholders(tree, b->parent);
        MessageBoxW(h, L"Cannot connect to Active Directory.\n"
                       "Run this on a domain-joined machine and check your credentials.",
                    L"Browse Active Directory", MB_ICONERROR);
        ab_dbg("[adbrowse] async fill failed (err=%d, parent=%p)", b->err, (void *)b->parent);
        if (!b->parent)
            DestroyWindow(h);
    } else {
        ab_delete_placeholders(tree, b->parent);
        ab_insert_items(tree, b->parent, b->items, b->n);
        if (b->n == 0 && b->parent)
            ab_clear_placeholder_flag(tree, b->parent);
        ab_dbg("[adbrowse] async fill '%s' -> %d item(s)", b->parent ? "(node)" : "(root)", b->n);
    }
}

static DWORD WINAPI ab_worker(LPVOID arg)
{
    ab_job *j = (ab_job *)arg;
    ab_batch *b = (ab_batch *)malloc(sizeof(ab_batch));

    if (!b) {
        free(j);
        return 0;
    }
    memset(b, 0, sizeof(ab_batch));
    b->parent = j->parent;
    b->err = 1;
    if (j->is_root) {
        char nc[ADB_DN_MAX];
        LDAP *ld = NULL;
        LDAPMessage *msg = NULL, *entry;
        PCHAR attrs[2];
        PCHAR *vals;
        int ok = 0;

        if (j->host[0])
            ld = ab_ldap_connect(j->host);
        if (ld) {
            attrs[0] = (PCHAR)"defaultNamingContext";
            attrs[1] = NULL;
            if (ldap_search_s(ld, (PCHAR)"", LDAP_SCOPE_BASE, (PCHAR)"(objectClass=*)", attrs, 0, &msg) == LDAP_SUCCESS) {
                entry = ldap_first_entry(ld, msg);
                if (entry) {
                    vals = ldap_get_values(ld, entry, (PCHAR)"defaultNamingContext");
                    if (vals && ldap_count_values(vals) > 0) {
                        strncpy(nc, vals[0], sizeof(nc) - 1);
                        nc[sizeof(nc) - 1] = '\0';
                        ok = 1;
                    }
                    if (vals)
                        ldap_value_free(vals);
                }
            }
            ldap_msgfree(msg);
            ldap_unbind_s(ld);
        }
        if (ok) {
            b->err = 0;
            ab_ldap_lock();
            b->n = ab_ldap_children_locked(j->host, nc, j->group_mode, &b->items);
            ab_ldap_unlock();
            if (b->n < 0) {
                b->err = 1;
                b->items = NULL;
                b->n = 0;
            }
        }
    } else {
        ab_ldap_lock();
        b->n = ab_ldap_children_locked(j->host, j->dn, j->group_mode, &b->items);
        ab_ldap_unlock();
        if (b->n < 0) {
            b->err = 1;
            b->items = NULL;
            b->n = 0;
        } else {
            b->err = 0;
        }
    }
    /* the handler only reads b - the worker always frees after the send
       returns (delivered or not, see ab_handle_batch comment) */
    SendMessageW(j->hwnd, ADB_WM_FILL, 0, (LPARAM)b);
    if (b->items)
        free(b->items);
    free(b);
    free(j);
    return 0;
}

static void ab_start_fill(HWND h, HWND tree, ab_ctx *ctx, HTREEITEM parent, const char *dn, int is_root)
{
    ab_job *j;

    if (ctx->mock) {
        ab_item *items = NULL;
        int n = ab_mock_children(is_root ? NULL : dn, &items);
        ab_insert_items(tree, parent, items, n);
        free(items);
        ab_dbg("[adbrowse] mock fill '%s' -> %d item(s)", is_root ? "(root)" : dn, n);
        return;
    }
    ab_insert_placeholder(tree, parent);
    j = (ab_job *)malloc(sizeof(ab_job));
    if (!j)
        return;
    memset(j, 0, sizeof(ab_job));
    j->hwnd = h;
    j->parent = parent;
    j->group_mode = ctx->group_mode;
    memcpy(j->host, ctx->host, sizeof(j->host));
    if (dn)
        memcpy(j->dn, dn, strlen(dn) < sizeof(j->dn) ? strlen(dn) + 1 : sizeof(j->dn));
    j->is_root = is_root;
    if (!CreateThread(NULL, 0, ab_worker, j, 0, NULL))
        free(j);
}

static ab_item *ab_sel_item(HWND tree)
{
    HTREEITEM h = TreeView_GetSelection(tree);
    TVITEMW tvi;

    if (!h)
        return NULL;
    memset(&tvi, 0, sizeof(tvi));
    tvi.hItem = h;
    tvi.mask = TVIF_PARAM;
    if (!TreeView_GetItem(tree, &tvi) || !tvi.lParam)
        return NULL;
    return (ab_item *)tvi.lParam;
}

/* shared by the OK button and the scripted auto-pick: validates the
   selection against the mode and copies it into ctx */
static void ab_accept(HWND h, ab_ctx *ctx)
{
    ab_item *it = ab_sel_item(GetDlgItem(h, IDC_AB_TREE));
    int acceptable = 0;

    if (it) {
        if (ctx->group_mode)
            acceptable = it->type == ADB_TYPE_GROUP && it->sid[0];
        else
            acceptable = (it->type == ADB_TYPE_OU || it->type == ADB_TYPE_CONTAINER) && it->guid[0];
    }
    if (it && acceptable) {
        ctx->sel = *it;
        ctx->ok = 1;
        ab_dbg("[adbrowse] OK: name='%s' guid='%s' sid='%s'", it->name, it->guid, it->sid);
    } else if (it) {
        ab_dbg("[adbrowse] OK ignored: '%s' type=%d not acceptable in mode=%s",
               it->name, it->type, ctx->group_mode ? "group" : "ou");
    }
}

static void ab_update_ok(HWND h, ab_ctx *ctx)
{
    ab_item *it = ab_sel_item(GetDlgItem(h, IDC_AB_TREE));
    int ok = 0;

    if (it) {
        if (ctx->group_mode)
            ok = it->type == ADB_TYPE_GROUP && it->sid[0];
        else
            ok = (it->type == ADB_TYPE_OU || it->type == ADB_TYPE_CONTAINER) && it->guid[0];
    }
    EnableWindow(GetDlgItem(h, IDC_AB_OK), ok);
    ab_dbg("[adbrowse] selection '%s' type=%d -> OK %s",
           it ? it->name : "(none)", it ? it->type : -1, ok ? "enabled" : "disabled");
}

static HTREEITEM ab_find_item(HWND tree, HTREEITEM parent, ab_ctx *ctx, const char *name)
{
    HTREEITEM child = TreeView_GetChild(tree, parent);

    while (child) {
        TVITEMW tvi;
        ab_item *it;

        memset(&tvi, 0, sizeof(tvi));
        tvi.hItem = child;
        tvi.mask = TVIF_PARAM;
        if (TreeView_GetItem(tree, &tvi) && tvi.lParam) {
            it = (ab_item *)tvi.lParam;
            if (adp_ci_eq(it->name, name))
                return child;
            if (it->type != ADB_TYPE_GROUP && !it->expanded) {
                it->expanded = 1;
                ab_start_fill(NULL, tree, ctx, child, it->dn, 0);
            }
            if (it->type != ADB_TYPE_GROUP) {
                HTREEITEM found = ab_find_item(tree, child, ctx, name);
                if (found)
                    return found;
            }
        }
        child = TreeView_GetNextSibling(tree, child);
    }
    return NULL;
}

static INT_PTR CALLBACK ab_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    ab_ctx *ctx = (ab_ctx *)GetWindowLongPtrW(h, GWLP_USERDATA);

    switch (msg) {
    case WM_INITDIALOG: {
        HWND tree = GetDlgItem(h, IDC_AB_TREE);
        HIMAGELIST iml;
        HICON ic;

        SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)lp);
        ctx = (ab_ctx *)lp;
        SetWindowTextW(h, ctx->group_mode ? L"Browse Active Directory - select a group"
                                          : L"Browse Active Directory - select an OU");
        iml = ImageList_Create(16, 16, ILC_COLOR32, 2, 0);
        ic = (HICON)LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_OU),
                               IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR);
        if (ic)
            ImageList_AddIcon(iml, ic);
        ic = (HICON)LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_GROUP),
                               IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR);
        if (ic)
            ImageList_AddIcon(iml, ic);
        TreeView_SetImageList(tree, iml, TVSIL_NORMAL);
        TreeView_SetExtendedStyle(tree, TVS_EX_DOUBLEBUFFER, TVS_EX_DOUBLEBUFFER);
        ab_start_fill(h, tree, ctx, NULL, NULL, 1);
        if (ctx->mock) {
            char pick[64];
            if (GetEnvironmentVariableA("ADPASS_MOCKAD_PICK", pick, sizeof(pick)) > 0 && pick[0]) {
                HTREEITEM found = ab_find_item(tree, NULL, ctx, pick);
                if (found) {
                    TreeView_SelectItem(tree, found);
                    ab_dbg("[adbrowse] auto-pick '%s' -> selected", pick);
                    /* accept synchronously - a posted WM_COMMAND would wait
                       behind the queued tab postinits (help fill etc.) */
                    ab_accept(h, ctx);
                    DestroyWindow(h);
                } else {
                    ab_dbg("[adbrowse] auto-pick '%s' -> NOT FOUND", pick);
                }
            }
        }
        return TRUE;
    }
    case ADB_WM_FILL:
        ab_handle_batch(h, (ab_batch *)lp);
        return 1;
    case WM_NOTIFY: {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->idFrom == IDC_AB_TREE) {
            if (nm->code == TVN_ITEMEXPANDING) {
                NMTREEVIEWW *ntv = (NMTREEVIEWW *)lp;
                ab_item *it = (ab_item *)ntv->itemNew.lParam;
                if (it && it->type != ADB_TYPE_GROUP && !it->expanded) {
                    it->expanded = 1;
                    ab_start_fill(h, nm->hwndFrom, ctx, ntv->itemNew.hItem, it->dn, 0);
                }
                SetWindowLongPtrW(h, DWLP_MSGRESULT, 0);
                return TRUE;
            }
            if (nm->code == TVN_SELCHANGED)
                ab_update_ok(h, ctx);
            if (nm->code == TVN_DELETEITEM) {
                NMTREEVIEWW *ntv = (NMTREEVIEWW *)lp;
                if (ntv->itemOld.lParam)
                    free((void *)ntv->itemOld.lParam);
            }
        }
        break;
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_AB_OK:
            ab_accept(h, ctx);
            DestroyWindow(h);
            break;
        case IDC_AB_CANCEL:
            ab_dbg("[adbrowse] cancel");
            DestroyWindow(h);
            break;
        }
        break;
    case WM_CLOSE:
        DestroyWindow(h);
        break;
    }
    return 0;
}

int adbrowse_pick(HWND parent, HINSTANCE hInst, int mode,
                  char *out_name, size_t name_cap,
                  char *out_value, size_t value_cap)
{
    ab_ctx ctx;
    HWND h;
    MSG m;
    int rc = 0;

    memset(&ctx, 0, sizeof(ctx));
    ctx.group_mode = mode == ADB_MODE_GROUP;
    ctx.mock = ab_mock_enabled();

    if (ctx.mock) {
        strcpy(ctx.host, "mock");
        strcpy(ctx.root_dn, ab_mock_table[0].dn);
        ab_dbg("[adbrowse] opening in MOCK mode (mode=%s root=%s)",
               ctx.group_mode ? "group" : "ou", ctx.root_dn);
    } else {
        if (ctx.mock) {
            strcpy(ctx.host, "mock");
            strcpy(ctx.root_dn, ab_mock_table[0].dn);
            ab_dbg("[adbrowse] opening in MOCK mode (mode=%s root=%s)",
                   ctx.group_mode ? "group" : "ou", ctx.root_dn);
        } else {
            if (adbrowse_find_dc(ctx.host, sizeof(ctx.host)))
                ab_dbg("[adbrowse] opening (mode=%s host=%s)", ctx.group_mode ? "group" : "ou", ctx.host);
            else {
                ctx.host[0] = '\0';
                ab_dbg("[adbrowse] opening (mode=%s) - not domain-joined, no DC found",
                       ctx.group_mode ? "group" : "ou");
            }
        }
    }

    h = GuiCreateDialogParam(hInst, MAKEINTRESOURCEW(IDD_ADBROWSE), parent, ab_proc, (LPARAM)&ctx);
    if (!h) {
        /* the mock auto-pick accepts and destroys the dialog inside
           WM_INITDIALOG - the result is already in ctx */
        if (ctx.ok) {
            strncpy(out_name, ctx.sel.name, name_cap - 1);
            out_name[name_cap - 1] = '\0';
            strncpy(out_value, mode == ADB_MODE_GROUP ? ctx.sel.sid : ctx.sel.guid, value_cap - 1);
            out_value[value_cap - 1] = '\0';
            rc = 1;
        }
        return rc;
    }
    EnableWindow(parent, FALSE);
    ShowWindow(h, SW_SHOW);
    while (IsWindow(h) && GetMessageW(&m, NULL, 0, 0) > 0) {
        if (!IsDialogMessageW(h, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    if (IsWindow(parent))
        EnableWindow(parent, TRUE);
    SetForegroundWindow(parent);

    if (ctx.ok) {
        strncpy(out_name, ctx.sel.name, name_cap - 1);
        out_name[name_cap - 1] = '\0';
        if (mode == ADB_MODE_GROUP)
            strncpy(out_value, ctx.sel.sid, value_cap - 1);
        else
            strncpy(out_value, ctx.sel.guid, value_cap - 1);
        out_value[value_cap - 1] = '\0';
        rc = 1;
    }
    return rc;
}

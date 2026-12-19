#include <winsock2.h>
#include <windows.h>
#include <ntsecapi.h>
#define LDAP_UNICODE 0
#include <winldap.h>
#include <winber.h>
#include <sddl.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../common/sids.h"
#include "../common/util.h"
#include "adquery.h"

/* wldap32's ANSI functions (LDAP_UNICODE 0) return values converted from
   the wire UTF-8 to the local ANSI code page (CP_ACP) - umlauts arrive as
   single CP1252 bytes, which our UTF-8 paths render as U+FFFD. Convert
   ACP -> UTF-16 -> UTF-8 before handing values to the rest of the code. */
static void adq_ldap_escape_filter(const char *in, wchar_t *out, size_t cap);

static char *adq_acp_to_utf8(const char *v)
{
    int n;
    wchar_t *w;
    char *u8 = NULL;
    size_t un = 0;

    if (!v)
        return NULL;
    n = MultiByteToWideChar(CP_ACP, 0, v, -1, NULL, 0);
    if (n <= 0)
        return NULL;
    w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!w)
        return NULL;
    if (MultiByteToWideChar(CP_ACP, 0, v, -1, w, n) > 0 &&
        adp_utf16_to_utf8((const uint16_t *)w, (size_t)n - 1, &u8, &un) == 0 && u8) {
        free(w);
        return u8;
    }
    free(w);
    return NULL;
}

int adq_lookup_account(const wchar_t *account, adp_sid **out_sid)
{
    LSA_OBJECT_ATTRIBUTES oa;
    LSA_HANDLE policy = NULL;
    UNICODE_STRING name;
    PLSA_REFERENCED_DOMAIN_LIST domains = NULL;
    PLSA_TRANSLATED_SID2 translated = NULL;
    NTSTATUS status;
    adp_sid *sid = NULL;
    int rc = -1;

    if (!account || !out_sid)
        return -1;
    *out_sid = NULL;

    memset(&oa, 0, sizeof(oa));
    status = LsaOpenPolicy(NULL, &oa, POLICY_LOOKUP_NAMES, &policy);
    if (status != 0)
        return -1;

    name.Buffer = (PWSTR)account;
    name.Length = (USHORT)(wcslen(account) * sizeof(wchar_t));
    name.MaximumLength = name.Length + sizeof(wchar_t);

    status = LsaLookupNames2(policy, 0, 1, &name, &domains, &translated);
    if (status == 0 && translated && translated[0].Use != SidTypeUnknown && translated[0].Sid) {
        DWORD len = GetSidLengthRequired((UCHAR)(*GetSidSubAuthorityCount(translated[0].Sid)));
        sid = (adp_sid *)malloc(sizeof(adp_sid));
        if (sid) {
            sid->bytes = (uint8_t *)malloc(len);
            if (sid->bytes) {
                memcpy(sid->bytes, translated[0].Sid, len);
                sid->len = len;
                *out_sid = sid;
                rc = 0;
            } else {
                free(sid);
            }
        }
    }
    if (translated)
        LsaFreeMemory(translated);
    if (domains)
        LsaFreeMemory(domains);
    LsaClose(policy);
    return rc;
}

static char g_ldap_host[256] = "localhost";

static LDAP *adq_ldap_connect(void);

static void (*g_adq_dbg_fn)(const char *msg) = NULL;


void adq_set_dbg(void (*fn)(const char *msg))
{
    g_adq_dbg_fn = fn;
}

static void adq_dbg(const char *msg)
{
    if (g_adq_dbg_fn)
        g_adq_dbg_fn(msg);
}

static CRITICAL_SECTION g_conn_lock;
static volatile LONG g_conn_lock_state = 0;
static LDAP *g_conn = NULL;
static char g_conn_host[256] = "";
static wchar_t g_conn_nc[512] = L"";


static void adq_conn_lock(void)
{
    for (;;) {
        LONG prev = InterlockedCompareExchange(&g_conn_lock_state, 1, 0);
        if (prev == 2)
            break;
        if (prev == 0) {
            InitializeCriticalSection(&g_conn_lock);
            InterlockedExchange(&g_conn_lock_state, 2);
            break;
        }
        Sleep(0);
    }
    EnterCriticalSection(&g_conn_lock);
}

/* caller holds g_conn_lock; reads defaultNamingContext into out (cap wchar) */
static int adq_read_nc(LDAP *ld, wchar_t *out, size_t cap)
{
    LDAPMessage *rmsg = NULL, *rentry;
    PWSTR rattrs[2];
    PWSTR *rvals;
    int serr, ok = 0;
    char m[256];

    rattrs[0] = (PWSTR)L"defaultNamingContext";
    rattrs[1] = NULL;
    serr = ldap_search_sW(ld, (PWSTR)L"", LDAP_SCOPE_BASE, (PWSTR)L"(objectClass=*)",
                          rattrs, 0, &rmsg);
    if (serr != LDAP_SUCCESS) {
        snprintf(m, sizeof(m), "[dbg] adq: rootDSE search FAILED rc=0x%x lasterr=0x%x win32=0x%x (%s)",
                 (unsigned)serr, (unsigned)LdapGetLastError(), (unsigned)GetLastError(),
                 ldap_err2string(serr));
        adq_dbg(m);
        return 0;
    }
    rentry = ldap_first_entry(ld, rmsg);
    if (!rentry) {
        adq_dbg("[dbg] adq: rootDSE search returned NO ENTRY");
        ldap_msgfree(rmsg);
        return 0;
    }
    rvals = ldap_get_valuesW(ld, rentry, (PWSTR)L"defaultNamingContext");
    if (!rvals || ldap_count_valuesW(rvals) < 1 || wcslen(rvals[0]) >= cap) {
        adq_dbg("[dbg] adq: rootDSE entry has NO defaultNamingContext value");
        if (rvals)
            ldap_value_freeW(rvals);
        ldap_msgfree(rmsg);
        return 0;
    }
    wcscpy(out, rvals[0]);
    ok = 1;
    ldap_value_freeW(rvals);
    ldap_msgfree(rmsg);
    return ok;
}

/* Naming context WITHOUT LDAP: DNS domain labels -> DC=a,DC=b,DC=c
   (works on DCs and member machines, no lsass contact) */
static void adq_fallback_nc(wchar_t *out, size_t cap)
{
    char dns[256], dc[512];
    DWORD size = sizeof(dns);
    char *p;
    uint16_t *w = NULL;
    size_t n = 0;

    out[0] = 0;
    if (!GetComputerNameExA(ComputerNameDnsDomain, dns, &size) || dns[0] == 0)
        return;
    dc[0] = 0;
    p = dns;
    while (*p && strlen(dc) + 8 < sizeof(dc)) {
        char label[128];
        size_t i = 0;
        while (*p && *p != '.' && i < sizeof(label) - 1)
            label[i++] = *p++;
        label[i] = 0;
        if (*p == '.')
            p++;
        if (!label[0])
            continue;
        _snprintf(dc + strlen(dc), sizeof(dc) - strlen(dc), "DC=%s,", label);
    }
    if (dc[0] == 0)
        return;
    dc[strlen(dc) - 1] = 0;
    if (adp_utf8_to_utf16(dc, strlen(dc), &w, &n) == 0 && w && n < cap) {
        memcpy(out, w, n * sizeof(wchar_t));
        out[n] = 0;
    }
    free(w);
}

static LDAP *adq_conn_get_locked(void)
{
    if (g_conn && _stricmp(g_conn_host, g_ldap_host) != 0) {
        ldap_unbind_s(g_conn);
        g_conn = NULL;
        g_conn_nc[0] = 0;
    }
    if (!g_conn) {
        g_conn = adq_ldap_connect();
        if (g_conn) {
            strncpy(g_conn_host, g_ldap_host, sizeof(g_conn_host) - 1);
            g_conn_host[sizeof(g_conn_host) - 1] = '\0';
            g_conn_nc[0] = 0;
            if (adq_read_nc(g_conn, g_conn_nc, sizeof(g_conn_nc) / sizeof(wchar_t)) != 0) {
                adq_dbg("[dbg] adq: rootDSE FAILED - falling back to DNS domain NC");
                adq_fallback_nc(g_conn_nc, sizeof(g_conn_nc) / sizeof(wchar_t));
                if (g_conn_nc[0])
                    adq_dbg("[dbg] adq: fallback NC active (connection kept)");
            }
        }
    }
    return g_conn;
}

static void adq_conn_drop_locked(void)
{
    if (g_conn) {
        ldap_unbind_s(g_conn);
        g_conn = NULL;
        g_conn_nc[0] = 0;
    }
}

void adq_set_ldap_host(const char *host)
{
    if (host && *host) {
        adq_conn_lock();
        if (_stricmp(g_conn_host, host) != 0)
            adq_conn_drop_locked();
        LeaveCriticalSection(&g_conn_lock);
        strncpy(g_ldap_host, host, sizeof(g_ldap_host) - 1);
        g_ldap_host[sizeof(g_ldap_host) - 1] = '\0';
    }
}

#ifndef LDAP_OPT_SEAL
#define LDAP_OPT_SEAL 0x96
#endif

static LDAP *adq_ldap_connect_host(const char *host)
{
    LDAP *ld;
    LDAP_TIMEVAL tv = { 5, 0 };
    int rc;
    char msg[160];

    ld = ldap_init((PCHAR)host, LDAP_PORT);
    if (!ld) {
        adq_dbg("[dbg] adq: ldap_init FAILED");
        return NULL;
    }
    {
        void *on = LDAP_OPT_ON;
        ldap_set_option(ld, LDAP_OPT_SIGN, &on);
        ldap_set_option(ld, LDAP_OPT_SEAL, &on);
    }
    /* ldap_connect bounds the TCP connect - bind_s alone can hang forever
       against an unreachable/firewalled DC (see HANDOFF #13) */
    rc = ldap_connect(ld, &tv);
    if (rc != LDAP_SUCCESS) {
        snprintf(msg, sizeof(msg), "[dbg] adq: ldap_connect to %s FAILED rc=0x%x", host, (unsigned)rc);
        adq_dbg(msg);
        ldap_unbind_s(ld);
        return NULL;
    }
    rc = ldap_bind_s(ld, NULL, NULL, LDAP_AUTH_NEGOTIATE);
    if (rc != LDAP_SUCCESS) {
        snprintf(msg, sizeof(msg), "[dbg] adq: ldap_bind_s to %s FAILED rc=0x%x", host, (unsigned)rc);
        adq_dbg(msg);
        ldap_unbind_s(ld);
        return NULL;
    }
    snprintf(msg, sizeof(msg), "[dbg] adq: connected to %s", host);
    adq_dbg(msg);
    return ld;
}

static LDAP *adq_ldap_connect(void)
{
    return adq_ldap_connect_host(g_ldap_host);
}

int adq_domain_sid(adp_sid *out)
{
    LSA_OBJECT_ATTRIBUTES oa;
    LSA_HANDLE policy = NULL;
    PPOLICY_ACCOUNT_DOMAIN_INFO info = NULL;
    NTSTATUS status;
    DWORD len;
    int rc = -1;

    if (!out)
        return -1;
    out->bytes = NULL;
    out->len = 0;
    memset(&oa, 0, sizeof(oa));
    status = LsaOpenPolicy(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION, &policy);
    if (status != 0)
        return -1;
    /* PolicyPrimaryDomainInformation returns the JOINED domain on member
       machines and the AD domain on DCs - PolicyAccountDomainInformation
       would return the local SAM domain (machine SID) on member machines,
       breaking KnownGroups RID composition there */
    status = LsaQueryInformationPolicy(policy, PolicyPrimaryDomainInformation, (PVOID *)&info);
    if (status == 0 && info && info->DomainSid) {
        len = GetSidLengthRequired((UCHAR)(*GetSidSubAuthorityCount(info->DomainSid)));
        out->bytes = (uint8_t *)malloc(len);
        if (out->bytes) {
            memcpy(out->bytes, info->DomainSid, len);
            out->len = len;
            rc = 0;
        }
    }
    if (info)
        LsaFreeMemory(info);
    LsaClose(policy);
    return rc;
}

/* Verdict-path stage 0 (HANDOFF #53): account -> objectSid via ONE
   wldap32 subtree search, WITHOUT constructed attributes (tokenGroups
   requires BASE scope - HANDOFF #52) and WITHOUT LsaLookupNames2 (LSA
   RPCs into lsass recurse into the in-flight-blocked lsass and stall
   past the DLL's 2 s timeout). Search base = DNS-domain NC derived
   without LDAP (no rootDSE read - that quirk fails in the service
   context, HANDOFF #44). Fresh connection per call. */
int adq_lookup_sid_account(const wchar_t *account, adp_sid **out_sid,
                           int *out_err, int *out_lasterr, int *out_winerr)
{
    wchar_t nc[512], esc[600], filter[700];
    char *acc8 = NULL;
    size_t acc8n = 0, alen = wcslen(account);
    const char *at = NULL;
    LDAP *ld;
    LDAPMessage *msg = NULL, *entry;
    PWSTR attrs[2];
    struct berval **sidvals;
    int rc = -1, attempt, serr;
    char m[224];

    if (out_err)
        *out_err = -1;
    if (out_lasterr)
        *out_lasterr = -1;
    if (out_winerr)
        *out_winerr = -1;
    if (!account || !out_sid)
        return -1;
    *out_sid = NULL;
    if (alen == 0 || adp_utf16_to_utf8((const uint16_t *)account, alen, &acc8, &acc8n) != 0 || !acc8) {
        if (out_err)
            *out_err = -4;
        return -1;
    }
    at = strchr(acc8, '@');
    adq_fallback_nc(nc, sizeof(nc) / sizeof(wchar_t));
    if (!nc[0]) {
        snprintf(m, sizeof(m), "[dbg] adq: fallback NC EMPTY - cannot search");
        adq_dbg(m);
        free(acc8);
        if (out_err)
            *out_err = -5;
        return -1;
    }

    for (attempt = 0; attempt < 2 && rc != 0; attempt++) {
        ld = adq_ldap_connect();
        if (!ld) {
            snprintf(m, sizeof(m), "[dbg] adq: sid lookup connect FAILED (attempt %d)", attempt + 1);
            adq_dbg(m);
            if (out_err)
                *out_err = -3;
            free(acc8);
            return -1;
        }

        adq_ldap_escape_filter(acc8, esc, sizeof(esc) / sizeof(wchar_t));
        if (at)
            _snwprintf(filter, sizeof(filter) / sizeof(wchar_t), L"(userPrincipalName=%s)", esc);
        else
            _snwprintf(filter, sizeof(filter) / sizeof(wchar_t), L"(sAMAccountName=%s)", esc);
        filter[sizeof(filter) / sizeof(wchar_t) - 1] = 0;

        attrs[0] = (PWSTR)L"objectSid";
        attrs[1] = NULL;
        serr = ldap_search_sW(ld, nc, LDAP_SCOPE_SUBTREE, filter, attrs, 0, &msg);
        if (serr != LDAP_SUCCESS) {
            snprintf(m, sizeof(m),
                     "[dbg] adq: sid search FAILED rc=0x%x lasterr=0x%x win32=0x%x (attempt %d)",
                     (unsigned)serr, (unsigned)LdapGetLastError(), (unsigned)GetLastError(),
                     attempt + 1);
            adq_dbg(m);
            if (out_err)
                *out_err = serr;
            if (out_lasterr)
                *out_lasterr = (int)LdapGetLastError();
            if (out_winerr)
                *out_winerr = (int)GetLastError();
            if (msg)
                ldap_msgfree(msg);
            ldap_unbind_s(ld);
            continue;
        }
        entry = ldap_first_entry(ld, msg);
        if (!entry) {
            snprintf(m, sizeof(m), "[dbg] adq: sid lookup: no entry for '%s'", acc8);
            adq_dbg(m);
            if (out_err)
                *out_err = -2;
            if (msg)
                ldap_msgfree(msg);
            ldap_unbind_s(ld);
            break;
        }
        sidvals = ldap_get_values_lenW(ld, entry, (PWSTR)L"objectSid");
        if (sidvals) {
            if (sidvals[0] && sidvals[0]->bv_len >= 8) {
                adp_sid *sid = (adp_sid *)malloc(sizeof(adp_sid));
                if (sid && adp_sid_from_binary((const uint8_t *)sidvals[0]->bv_val,
                                               (uint32_t)sidvals[0]->bv_len, sid) == 0) {
                    *out_sid = sid;
                    rc = 0;
                } else {
                    free(sid);
                }
            }
            ldap_value_free_len(sidvals);
        }
        if (msg)
            ldap_msgfree(msg);
        ldap_unbind_s(ld);
        if (rc != 0 && *out_sid) {
            adp_sid_free(*out_sid);
            *out_sid = NULL;
        }
    }
    free(acc8);
    if (rc != 0 || !*out_sid) {
        if (*out_sid) {
            adp_sid_free(*out_sid);
            *out_sid = NULL;
        }
        rc = -1;
    }
    return rc;
}

static int adq_read_account_on(LDAP *ld, const adp_sid *sid, char **out_dn, adp_sid **out_groups,
                               int *out_ngroups, char **out_display)
{
    LDAPMessage *msg = NULL, *entry;
    char sidstr[128], base[160];
    PCHAR attrs[4];
    LPSTR sidstr_out = NULL;
    PCHAR *dnvals;
    PCHAR *dispvals;
    struct berval **gvals;
    adp_sid *groups = NULL;
    int ngroups = 0;
    int rc = -1;

    *out_dn = NULL;
    *out_groups = NULL;
    *out_ngroups = 0;
    if (out_display)
        *out_display = NULL;

    if (!ConvertSidToStringSidA((PSID)sid->bytes, &sidstr_out))
        return -1;
    snprintf(sidstr, sizeof(sidstr), "%s", sidstr_out);
    LocalFree(sidstr_out);
    snprintf(base, sizeof(base), "<SID=%s>", sidstr);

    attrs[0] = (PCHAR)"distinguishedName";
    attrs[1] = (PCHAR)"tokenGroups";
    attrs[2] = out_display ? (PCHAR)"displayName" : NULL;
    attrs[3] = NULL;

    if (ldap_search_s(ld, base, LDAP_SCOPE_BASE, (PCHAR)"(objectClass=*)", attrs, 0, &msg) != LDAP_SUCCESS) {
        char m[224];
        snprintf(m, sizeof(m), "[dbg] adq: AD read search FAILED rc=0x%x win32=0x%x",
                 (unsigned)LdapGetLastError(), (unsigned)GetLastError());
        adq_dbg(m);
        goto out;
    }
    entry = ldap_first_entry(ld, msg);
    if (!entry) {
        adq_dbg("[dbg] adq: AD read: no entry for the SID");
        goto out;
    }

    dnvals = ldap_get_values(ld, entry, (PCHAR)"distinguishedName");
    if (dnvals && ldap_count_values(dnvals) > 0) {
        *out_dn = adq_acp_to_utf8(dnvals[0]);
        if (!*out_dn)
            *out_dn = strdup(dnvals[0]);
    }
    if (dnvals)
        ldap_value_free(dnvals);

    if (out_display) {
        dispvals = ldap_get_values(ld, entry, (PCHAR)"displayName");
        if (dispvals && ldap_count_values(dispvals) > 0) {
            *out_display = adq_acp_to_utf8(dispvals[0]);
            if (!*out_display)
                *out_display = strdup(dispvals[0]);
        }
        if (dispvals)
            ldap_value_free(dispvals);
    }

    gvals = ldap_get_values_len(ld, entry, (PCHAR)"tokenGroups");
    if (gvals) {
        int n = ldap_count_values_len(gvals), i, m = 0;
        if (n > 0) {
            groups = (adp_sid *)calloc((size_t)n, sizeof(adp_sid));
            if (groups) {
                for (i = 0; i < n; i++) {
                    if (adp_sid_from_binary((const uint8_t *)gvals[i]->bv_val, (uint32_t)gvals[i]->bv_len, &groups[m]) == 0)
                        m++;
                }
                ngroups = m;
                *out_groups = groups;
                *out_ngroups = ngroups;
            }
        }
        ldap_value_free_len(gvals);
    }
    rc = (*out_dn && *out_groups) ? 0 : -1;

out:
    if (msg)
        ldap_msgfree(msg);
    if (rc != 0) {
        free(*out_dn);
        *out_dn = NULL;
        adp_sid_array_free(*out_groups, *out_ngroups);
        *out_groups = NULL;
        *out_ngroups = 0;
        if (out_display) {
            free(*out_display);
            *out_display = NULL;
        }
    }
    return rc;
}

int adq_read_account(const adp_sid *sid, char **out_dn, adp_sid **out_groups, int *out_ngroups,
                     char **out_display)
{
    int rc = -1, attempt;

    if (!sid || !out_dn || !out_groups || !out_ngroups)
        return -1;
    *out_dn = NULL;
    *out_groups = NULL;
    *out_ngroups = 0;
    if (out_display)
        *out_display = NULL;

    adq_conn_lock();
    for (attempt = 0; attempt < 2 && rc != 0; attempt++) {
        LDAP *ld = adq_conn_get_locked();
        if (!ld)
            break;
        rc = adq_read_account_on(ld, sid, out_dn, out_groups, out_ngroups, out_display);
        if (rc != 0)
            adq_conn_drop_locked();
    }
    LeaveCriticalSection(&g_conn_lock);
    return rc;
}

/* RFC 4515 escaping for filter values: * ( ) \ NUL - narrow in (UTF-8),
   wide out (converted via the util helpers so umlauts survive) */
static void adq_ldap_escape_filter(const char *in, wchar_t *out, size_t cap)
{
    char esc[600];
    size_t o = 0;
    size_t i;

    for (i = 0; in[i] && o + 8 < sizeof(esc); i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '*' || c == '(' || c == ')' || c == '\\' || c == 0)
            o += (size_t)snprintf(esc + o, sizeof(esc) - o, "\\%02x", c);
        else
            esc[o++] = (char)c;
    }
    esc[o] = 0;
    {
        uint16_t *w = NULL;
        size_t n = 0;
        if (adp_utf8_to_utf16(esc, o, &w, &n) == 0 && w) {
            size_t m = n < cap - 1 ? n : cap - 1;
            memcpy(out, w, m * sizeof(wchar_t));
            out[m] = 0;
            free(w);
            return;
        }
    }
    out[0] = 0;
}

/* Find an account DIRECTLY via LDAP - (sAMAccountName=...) by default,
   (userPrincipalName=...) for user@upn input, DOMAIN\user resolves the
   DC of DOMAIN first. This bypasses the local LSA entirely, which
   prefers the local SAM when a machine account shares the name
   (dast on the member machine vs etzel31\dast - HANDOFF #24).
   The W-variants keep umlaut names intact (no CP_ACP conversion). */
int adq_lookup_samaccount(const char *host, const char *account,
                          adp_sid **out_sid, char **out_display)
{
    wchar_t esc[600], filter[700], base[512];
    const char *slash = strchr(account, '\\');
    const char *at = strchr(account, '@');
    const char *sam = slash ? slash + 1 : account;
    LDAP *ld = NULL;
    LDAPMessage *msg = NULL, *entry;
    PWSTR attrs[3];
    struct berval **sidvals;
    PWSTR *uvals;
    int rc = -1;

    if (!host || !account || !out_sid || !out_display)
        return -1;
    *out_sid = NULL;
    *out_display = NULL;

    ld = adq_ldap_connect_host(host);
    if (!ld)
        return -1;

    /* domain root: defaultNamingContext from rootDSE (needs the W variant
       for wide DNs like DC=ad,DC=ETZEL31,DC=com) */
    {
        LDAPMessage *rmsg = NULL, *rentry;
        PWSTR rattrs[2];
        PWSTR *rvals;
        int ok = 0;

        rattrs[0] = (PWSTR)L"defaultNamingContext";
        rattrs[1] = NULL;
        if (ldap_search_sW(ld, (PWSTR)L"", LDAP_SCOPE_BASE, (PWSTR)L"(objectClass=*)", rattrs, 0, &rmsg) == LDAP_SUCCESS) {
            rentry = ldap_first_entry(ld, rmsg);
            if (rentry) {
                rvals = ldap_get_valuesW(ld, rentry, (PWSTR)L"defaultNamingContext");
                if (rvals && ldap_count_valuesW(rvals) > 0) {
                    if (wcslen(rvals[0]) < sizeof(base) / sizeof(wchar_t)) {
                        wcscpy(base, rvals[0]);
                        ok = 1;
                    }
                    ldap_value_freeW(rvals);
                }
            }
        }
        ldap_msgfree(rmsg);
        if (!ok) {
            ldap_unbind_s(ld);
            return -1;
        }
    }

    adq_ldap_escape_filter(at ? account : sam, esc, sizeof(esc) / sizeof(wchar_t));
    if (at)
        _snwprintf(filter, sizeof(filter) / sizeof(wchar_t), L"(userPrincipalName=%s)", esc);
    else
        _snwprintf(filter, sizeof(filter) / sizeof(wchar_t), L"(sAMAccountName=%s)", esc);
    filter[sizeof(filter) / sizeof(wchar_t) - 1] = 0;

    attrs[0] = (PWSTR)L"objectSid";
    attrs[1] = (PWSTR)L"displayName";
    attrs[2] = NULL;

    if (ldap_search_sW(ld, base, LDAP_SCOPE_SUBTREE, filter, attrs, 0, &msg) != LDAP_SUCCESS)
        goto out;
    entry = ldap_first_entry(ld, msg);
    if (!entry)
        goto out;

    sidvals = ldap_get_values_lenW(ld, entry, (PWSTR)L"objectSid");
    if (sidvals) {
        if (sidvals[0] && sidvals[0]->bv_len >= 8) {
            adp_sid *sid = (adp_sid *)malloc(sizeof(adp_sid));
            if (sid) {
                sid->bytes = (uint8_t *)malloc(sidvals[0]->bv_len);
                if (sid->bytes) {
                    memcpy(sid->bytes, sidvals[0]->bv_val, sidvals[0]->bv_len);
                    sid->len = (uint32_t)sidvals[0]->bv_len;
                    *out_sid = sid;
                    rc = 0;
                } else {
                    free(sid);
                }
            }
        }
        ldap_value_free_len(sidvals);
    }
    uvals = ldap_get_valuesW(ld, entry, (PWSTR)L"displayName");
    if (uvals) {
        if (ldap_count_valuesW(uvals) > 0) {
            size_t n = wcslen(uvals[0]);
            uint16_t *u8 = NULL;
            size_t un = 0;
            if (adp_utf16_to_utf8((const uint16_t *)uvals[0], n, (char **)&u8, &un) == 0 && u8) {
                *out_display = (char *)u8;
            }
        }
        ldap_value_freeW(uvals);
    }

out:
    if (msg)
        ldap_msgfree(msg);
    ldap_unbind_s(ld);
    if (rc != 0) {
        if (*out_sid) {
            free((*out_sid)->bytes);
            free(*out_sid);
            *out_sid = NULL;
        }
        if (*out_display) {
            free(*out_display);
            *out_display = NULL;
        }
    }
    return rc;
}

static int adq_dn_from_guid_on(LDAP *ld, const char *guid_utf8, char **out_dn)
{
    LDAPMessage *msg = NULL, *entry;
    char base[128];
    PCHAR attrs[2];
    PCHAR *dnvals;
    int rc = -1;

    *out_dn = NULL;
    snprintf(base, sizeof(base), "<GUID=%s>", guid_utf8);

    attrs[0] = (PCHAR)"distinguishedName";
    attrs[1] = NULL;
    if (ldap_search_s(ld, base, LDAP_SCOPE_BASE, (PCHAR)"(objectClass=*)", attrs, 0, &msg) == LDAP_SUCCESS) {
        entry = ldap_first_entry(ld, msg);
        if (entry) {
            dnvals = ldap_get_values(ld, entry, (PCHAR)"distinguishedName");
            if (dnvals && ldap_count_values(dnvals) > 0) {
                *out_dn = adq_acp_to_utf8(dnvals[0]);
                if (!*out_dn)
                    *out_dn = strdup(dnvals[0]);
                rc = 0;
            }
            if (dnvals)
                ldap_value_free(dnvals);
        }
    }
    if (msg)
        ldap_msgfree(msg);
    if (rc != 0) {
        free(*out_dn);
        *out_dn = NULL;
    }
    return rc;
}

int adq_dn_from_guid(const char *guid_utf8, char **out_dn)
{
    int rc = -1, attempt;

    if (!guid_utf8 || !out_dn)
        return -1;
    *out_dn = NULL;

    adq_conn_lock();
    for (attempt = 0; attempt < 2 && rc != 0; attempt++) {
        LDAP *ld = adq_conn_get_locked();
        if (!ld)
            break;
        rc = adq_dn_from_guid_on(ld, guid_utf8, out_dn);
        if (rc != 0)
            adq_conn_drop_locked();
    }
    LeaveCriticalSection(&g_conn_lock);
    return rc;
}

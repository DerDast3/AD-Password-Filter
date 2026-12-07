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

static void adq_ldap_cleanup(LDAP *ld, LDAPMessage *msg)
{
    if (msg)
        ldap_msgfree(msg);
    if (ld) {
        ldap_unbind_s(ld);
    }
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

void adq_set_ldap_host(const char *host)
{
    if (host && *host) {
        strncpy(g_ldap_host, host, sizeof(g_ldap_host) - 1);
        g_ldap_host[sizeof(g_ldap_host) - 1] = '\0';
    }
}

static LDAP *adq_ldap_connect(void)
{
    LDAP *ld;
    LDAP_TIMEVAL tv = { 5, 0 };

    ld = ldap_init((PCHAR)g_ldap_host, LDAP_PORT);
    if (!ld)
        return NULL;
    /* ldap_connect bounds the TCP connect - bind_s alone can hang forever
       against an unreachable/firewalled DC (see HANDOFF #13) */
    if (ldap_connect(ld, &tv) != LDAP_SUCCESS ||
        ldap_bind_s(ld, NULL, NULL, LDAP_AUTH_NEGOTIATE) != LDAP_SUCCESS) {
        ldap_unbind_s(ld);
        return NULL;
    }
    return ld;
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
    status = LsaQueryInformationPolicy(policy, PolicyAccountDomainInformation, (PVOID *)&info);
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

int adq_read_account(const adp_sid *sid, char **out_dn, adp_sid **out_groups, int *out_ngroups,
                     char **out_display)
{
    LDAP *ld;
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

    if (!sid || !out_dn || !out_groups || !out_ngroups)
        return -1;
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

    ld = adq_ldap_connect();
    if (!ld)
        return -1;

    attrs[0] = (PCHAR)"distinguishedName";
    attrs[1] = (PCHAR)"tokenGroups";
    attrs[2] = out_display ? (PCHAR)"displayName" : NULL;
    attrs[3] = NULL;

    if (ldap_search_s(ld, base, LDAP_SCOPE_BASE, (PCHAR)"(objectClass=*)", attrs, 0, &msg) != LDAP_SUCCESS)
        goto out;
    entry = ldap_first_entry(ld, msg);
    if (!entry)
        goto out;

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
    adq_ldap_cleanup(ld, msg);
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

int adq_dn_from_guid(const char *guid_utf8, char **out_dn)
{
    LDAP *ld;
    LDAPMessage *msg = NULL, *entry;
    char base[128];
    PCHAR attrs[2];
    PCHAR *dnvals;
    int rc = -1;

    if (!guid_utf8 || !out_dn)
        return -1;
    *out_dn = NULL;
    snprintf(base, sizeof(base), "<GUID=%s>", guid_utf8);

    ld = adq_ldap_connect();
    if (!ld)
        return -1;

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
    adq_ldap_cleanup(ld, msg);
    return rc;
}

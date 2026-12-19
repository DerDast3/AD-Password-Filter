#ifndef ADPASS_ADQUERY_H
#define ADPASS_ADQUERY_H

#include <wchar.h>

#include "../common/sids.h"

int adq_lookup_account(const wchar_t *account, adp_sid **out_sid);
int adq_lookup_samaccount(const char *host, const char *account,
                          adp_sid **out_sid, char **out_display);
int adq_domain_sid(adp_sid *out);
void adq_set_ldap_host(const char *host);
void adq_set_dbg(void (*fn)(const char *msg));
int adq_lookup_sid_account(const wchar_t *account, adp_sid **out_sid,
                           int *out_err, int *out_lasterr, int *out_winerr);
int adq_read_account(const adp_sid *sid, char **out_dn, adp_sid **out_groups, int *out_ngroups,
                     char **out_display);
int adq_dn_from_guid(const char *guid_utf8, char **out_dn);

#endif

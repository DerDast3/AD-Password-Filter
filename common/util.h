#ifndef ADPASS_UTIL_H
#define ADPASS_UTIL_H

#include <stddef.h>
#include <stdint.h>

int adp_utf16_to_utf8(const uint16_t *src, size_t src_units, char **out, size_t *out_len);
int adp_utf8_to_utf16(const char *src, size_t src_bytes, uint16_t **out, size_t *out_units);

int adp_ci_eq(const char *a, const char *b);
int adp_guid_valid(const char *s);
typedef int (*adp_exists_fn)(void *user, const char *name);
void adp_unique_name(const char *base, adp_exists_fn exists, void *user,
                     char *out, size_t cap);
int adp_dn_endswith(const char *dn, const char *suffix);
const char *adp_dn_parent(const char *dn);
int adp_contains_ci(const char *hay, const char *needle);

#endif

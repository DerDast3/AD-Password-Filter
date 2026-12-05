#ifndef ADPASS_SIDS_H
#define ADPASS_SIDS_H

#include <stdint.h>

typedef struct {
    uint32_t len;
    uint8_t *bytes;
} adp_sid;

int adp_sid_from_string(const char *s, adp_sid *out);
int adp_sid_from_binary(const uint8_t *p, uint32_t len, adp_sid *out);
int adp_sid_from_domain_rid(const adp_sid *domain, uint32_t rid, adp_sid *out);
void adp_sid_free(adp_sid *s);
int adp_sid_equal(const adp_sid *a, const adp_sid *b);
void adp_sid_array_free(adp_sid *arr, int n);

#endif

#ifndef ADPASS_CACHE_H
#define ADPASS_CACHE_H

#include <stdint.h>

void adp_cache_init(uint32_t refresh_sec);
const char *adp_cache_resolve(const char *guid_utf8);
void adp_cache_maybe_refresh(void);
void adp_cache_shutdown(void);

#endif

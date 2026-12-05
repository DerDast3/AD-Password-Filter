#ifndef ADPASS_KNOWNGROUPS_H
#define ADPASS_KNOWNGROUPS_H

#include "../common/sids.h"

void kg_init(void);
int kg_maybe_reload(void);
int kg_resolve_alias(const char *alias, adp_sid *out);
int kg_is_rid_string(const char *s, uint32_t *rid);

#endif

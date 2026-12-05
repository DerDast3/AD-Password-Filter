#ifndef ADPASS_PATTERNS_H
#define ADPASS_PATTERNS_H

#include <windows.h>

typedef struct adp_pattern_set adp_pattern_set;

adp_pattern_set *adp_patterns_load(void);
DWORD adp_patterns_stamp(void);
int adp_patterns_check(adp_pattern_set *set, const char *group, const char *pwd_utf8, const char **matched_value);
void adp_patterns_free(adp_pattern_set *set);

#endif

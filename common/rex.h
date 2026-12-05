#ifndef ADPASS_REX_H
#define ADPASS_REX_H

#define REX_NOCASE 1

typedef struct rex rex_t;

rex_t *rex_compile(const char *pattern_utf8, int flags, char *err, int err_sz);
int rex_search(const rex_t *r, const char *buf_utf8, int buf_len);
void rex_free(rex_t *r);

#endif

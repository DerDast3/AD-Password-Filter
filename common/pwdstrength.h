#ifndef ADPASS_PWDSTRENGTH_H
#define ADPASS_PWDSTRENGTH_H

#include <stddef.h>
#include <stdint.h>

uint32_t adp_pwd_bits(const char *utf8, size_t len);

#endif

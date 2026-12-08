#ifndef ADPASS_ADBROWSE_H
#define ADPASS_ADBROWSE_H

#include <windows.h>

#define ADB_MODE_OU 0
#define ADB_MODE_GROUP 1

int adbrowse_pick(HWND parent, HINSTANCE hInst, int mode,
                  char *out_name, size_t name_cap,
                  char *out_value, size_t value_cap);

/* DC of the logged-on user's domain (DsGetDcName); returns 1 and the DC
   name, or 0 when the machine is not domain-joined (host[0] = 0). */
int adbrowse_find_dc(char *host, size_t cap);

/* DC of a NAMED domain (child/trusted domains, DOMAIN\user input) */
int adbrowse_find_dc_for_domain(const char *domain, char *host, size_t cap);

#endif

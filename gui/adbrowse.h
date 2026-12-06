#ifndef ADPASS_ADBROWSE_H
#define ADPASS_ADBROWSE_H

#include <windows.h>

#define ADB_MODE_OU 0
#define ADB_MODE_GROUP 1

int adbrowse_pick(HWND parent, HINSTANCE hInst, int mode,
                  char *out_name, size_t name_cap,
                  char *out_value, size_t value_cap);

#endif

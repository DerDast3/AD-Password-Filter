#ifndef ADPASS_DIALOGSCALE_H
#define ADPASS_DIALOGSCALE_H

#include <windows.h>

void DszInit(void);
HWND GuiCreateDialogParam(HINSTANCE hInst, const wchar_t *templateName,
                          HWND hWndParent, DLGPROC dlgProc, LPARAM initParam);

#endif

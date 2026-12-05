#ifndef ADPASS_DIALOGSCALE_H
#define ADPASS_DIALOGSCALE_H

#include <windows.h>

#define DSZ_WM_POSTINIT (WM_APP + 3)

void DszInit(void);
HWND GuiCreateDialogParam(HINSTANCE hInst, const wchar_t *templateName,
                          HWND hWndParent, DLGPROC dlgProc, LPARAM initParam);

#endif

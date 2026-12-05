#ifndef ADPASS_DIALOGSCALE_H
#define ADPASS_DIALOGSCALE_H

#define DSZ_WM_POSTINIT (WM_APP + 3)

#include <windows.h>

void DszInit(void);
HWND GuiCreateDialogParam(HINSTANCE hInst, const wchar_t *templateName,
                          HWND hWndParent, DLGPROC dlgProc, LPARAM initParam);
HFONT DszFont(void);

#endif

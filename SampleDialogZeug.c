#include "pch.h"
#include "mydialog.h"
#include "ssimple.h"

typedef struct tagMYRESDATA
{
    HRSRC resUser;
    HGLOBAL hndUser;
    LPVOID mem;
    size_t memsize;
    char resName[512];
} MYRESDATA, *LPMYRESDATA;



int BuildMyResData(HINSTANCE hInst, LPCTSTR resName, LPCTSTR lpType, LPMYRESDATA lprd)
{
    memset(lprd, 0, sizeof(MYRESDATA));
    if (!(lprd->resUser = FindResource(hInst, resName, lpType))) return 0;
    if (!(lprd->hndUser = LoadResource(hInst, lprd->resUser))) return 0;
    if (!(lprd->mem=LockResource(lprd->hndUser))) return 0;
    if (!(lprd->memsize=SizeofResource(hInst, lprd->resUser))) return 0;
    lstrncpy(lprd->resName, resName, sizeof(lprd->resName));
    return 1;
}



static int lsnprintf(LPBYTE buff, int size, LPSTR fmt, ...)
{
    int len;
    int vlen;
    if (size<=0) return 0;
    size--;
    vlen = _vsnprintf(buff, size, fmt, (LPSTR)((&fmt)+1));
    len = min(size, vlen);
    buff[len]=0;
    return len;
}


int MyGetRegValue(LPCSTR Index, int defa)
{
    LPSTR Key = "software\\dialogika\\Util\\dialogs";
    char writestr[515];
    int resu;
    DWORD rsize;
    HKEY hk;
    DWORD kind;

    if (RegCreateKey(HKEY_CURRENT_USER, Key, &hk)!=ERROR_SUCCESS)
    {
	return defa;
    }

    rsize=sizeof(writestr); kind=REG_SZ;
    resu= RegQueryValueEx(hk, Index, 0, &kind, (LPBYTE)writestr, &rsize);
    if ((resu!=ERROR_SUCCESS) || (kind!=REG_SZ))
    {
	wsprintf(writestr, "%d", defa);
    }
    RegCloseKey(hk);

    return atoi(writestr);
}



size_t FindLength(LPVOID mem)
{
    size_t maxtry=65536;
    size_t bigtry=0xffffffff;
    size_t lasttry=0;
    size_t try=1;
    size_t trynow=0;
    int lasterg=0;
    int erg=0;
    int count=100;

    while ((count--) && (lasttry < (bigtry-1)))
    {
	erg = IsBadReadPtr(mem, trynow = try);
	if (erg)
	{
	    if (try<2) return 0;
	    if (try < bigtry) bigtry = try;
	    try = (lasttry + try)/2;
	    if (try==trynow) return try;
	    if (try==(lasttry+1)) return lasttry;
	}
	else
	{
	    if (try > lasttry) lasttry = try;
	    if (try >= maxtry) return try;
	    try = min(2*try, bigtry-1);
	}
    }
    return lasttry;
}


LPWORD JumpOverNameID(LPWORD lpw, LPWORD * name, WORD * ID)
{
    *name = NULL;
    *ID = 0;
    // SayWhat("JumpOver %I64x\r\n", lpw);
    // HexDump("JumpMem", (LPBYTE)lpw, min((DWORD)FindLength(lpw), 256));
    if (*lpw==0x0000) lpw++;
    else if (*lpw==0xffff) { *ID = lpw[1]; lpw+=2; }
    else { *name = lpw; while (*lpw) lpw++; lpw++; }
    // SayWhat(" => %I64x %04x %S\r\n", (ULONGLONG)lpw, (DWORD)*ID, *name ? *name : L"");
    return lpw;
}


int ChangeResDialog(LPMYRESDATA lprd)
{
    LPVOID mem=lprd->mem;
    size_t memsize=lprd->memsize;
    DLGTEMPLATE * lpdlg;
    DLGITEMTEMPLATE * lpitems;
    size_t Pos;
    LPWORD lpw;
    LPWORD NamePtr;
    WORD ID;
    WORD newFontSize=11;
    LPWORD FontSize=NULL;
    LPWORD FontName=NULL;
    BYTE modName[512];
    BYTE fntName[512];
    BYTE sizeName[32];
    BYTE info[2048];
    WORD NewSize;
    LPBYTE cc;


    lpdlg = (DLGTEMPLATE*)mem;
    lpw = (LPWORD)(((LPBYTE)mem) + sizeof(DLGTEMPLATE));
    // HexDump("Dialog", mem, sizeof(DLGTEMPLATE));

    // Menu
    lpw = JumpOverNameID(lpw, &NamePtr, &ID);

    // Class
    lpw = JumpOverNameID(lpw, &NamePtr, &ID);

    // Title
    lpw = JumpOverNameID(lpw, &NamePtr, &ID);

    // Font
    if (lpdlg->style & DS_SETFONT)
    {
	FontSize = lpw; lpw++;
	FontName = lpw;
	while (*lpw) lpw++; lpw++;
    }

    Pos = ((LPBYTE)lpw) - ((LPBYTE)mem);
    Pos = (Pos + 7) & ~7;   // Naechster 8er
    lpitems = (DLGITEMTEMPLATE *)(((LPBYTE)mem) + Pos);

    if ((FontSize) && (FontName))
    {
	newFontSize = *FontSize;
	// SayWhat("%u %S\r\n", (DWORD)newFontSize, FontName);
	if (GetModuleFileName(NULL, modName, sizeof(modName)))
	{
	    if (cc=strrchr(modName, 0x5c)) strcpy(modName, cc+1);
	}
	else
	    lstrcpy(modName, "AnyModule");
	if (!WideCharToMultiByte(CP_ACP, 0, FontName, -1, fntName, sizeof(fntName), NULL, NULL))
	    lstrcpy(fntName, "AnyFont");
	sprintf(sizeName, "%u", newFontSize);

	lsnprintf(info, sizeof(info), "%s", modName);
	if (NewSize = MyGetRegValue(info, 0))
	    newFontSize = NewSize;

	lsnprintf(info, sizeof(info), "%s/%s", modName, lprd->resName);
	if (NewSize = MyGetRegValue(info, 0))
	    newFontSize = NewSize;

	lsnprintf(info, sizeof(info), "%s/%s/%s", modName, lprd->resName, fntName);
	if (NewSize = MyGetRegValue(info, 0))
	    newFontSize = NewSize;

	lsnprintf(info, sizeof(info), "%s/%s/%s/%s", modName, lprd->resName, fntName, sizeName);
	if (NewSize = MyGetRegValue(info, 0))
	    newFontSize = NewSize;

	lsnprintf(info, sizeof(info), "%s/%s/%s", modName, fntName, sizeName);
	if (NewSize = MyGetRegValue(info, 0))
	    newFontSize = NewSize;

	// SayWhat("=> %u %S\r\n", (DWORD)newFontSize, FontName);
	*FontSize = newFontSize;
	// SayWhat("=> %u %S\r\n", (DWORD)*FontSize, FontName);
    }

    return 1;
}


HWND MyCreateDialog(HINSTANCE hInst, LPCTSTR lpTemplateName, HWND hWndParent, DLGPROC lpDialogFunc)
{
    HWND result=NULL;
    MYRESDATA rd;
    if (!BuildMyResData(hInst, lpTemplateName, RT_DIALOG, &rd)) return result;
    ChangeResDialog(&rd);
    result = CreateDialogIndirect(hInst, rd.hndUser, hWndParent, lpDialogFunc);
    return result;
}


HWND MyCreateDialogParam(HINSTANCE  hInst, LPCTSTR lpTemplateName, HWND hWndParent, DLGPROC lpDialogFunc, LPARAM dwInitParam)
{
    HWND result=NULL;
    MYRESDATA rd;
    if (!BuildMyResData(hInst, lpTemplateName, RT_DIALOG, &rd)) return result;
    ChangeResDialog(&rd);
    result = CreateDialogIndirectParam(hInst, rd.hndUser, hWndParent, lpDialogFunc, dwInitParam);
    return result;
}


INT_PTR MyDialogBox(HANDLE hInst, LPCTSTR lpTemplateName, HWND hWndParent, DLGPROC lpDialogFunc)
{
    INT_PTR result=0;
    MYRESDATA rd;
    if (!BuildMyResData(hInst, lpTemplateName, RT_DIALOG, &rd)) return result;
    ChangeResDialog(&rd);
    result = DialogBoxIndirect(hInst, rd.hndUser, hWndParent, lpDialogFunc);
    return result;
}


INT_PTR MyDialogBoxParam(HINSTANCE hInst, LPCTSTR lpTemplateName, HWND hWndParent, DLGPROC lpDialogFunc, LPARAM dwInitParam)
{
    INT_PTR result=0;
    MYRESDATA rd;
    if (!BuildMyResData(hInst, lpTemplateName, RT_DIALOG, &rd)) return result;
    ChangeResDialog(&rd);
    result = DialogBoxIndirectParam(hInst, rd.hndUser, hWndParent, lpDialogFunc, dwInitParam);
    return result;
}



@echo off
setlocal
cd /d "%~dp0"
if not exist build mkdir build
if not exist build\code mkdir build\code

where cl >nul 2>nul
if not errorlevel 1 goto :havecl

rem Pin VS2022: internal version 17.x (range [17.0,18.0)).
rem Overridable, e.g. set "VSWHERE_VERSION=[17.0,18.0)" before calling.
if not defined VSWHERE_VERSION set "VSWHERE_VERSION=[17.0,18.0)"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto :novs
"%VSWHERE%" -latest -version "%VSWHERE_VERSION%" -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath > "%TEMP%\adpass_vswhere.txt" 2>nul
set "VSPATH="
for /f "usebackq delims=" %%i in ("%TEMP%\adpass_vswhere.txt") do set "VSPATH=%%i"
del "%TEMP%\adpass_vswhere.txt" 2>nul
if not defined VSPATH goto :novs
echo Using VS installation: %VSPATH%
if not exist "%VSPATH%\VC\Auxiliary\Build\vcvarsall.bat" goto :novs
call "%VSPATH%\VC\Auxiliary\Build\vcvarsall.bat" x64
if errorlevel 1 goto :novs
goto :havecl

:novs
echo Visual Studio 2022 C++ tools (internal version 17.x) not found.
echo Install VS2022 with the "Desktop development with C++" workload,
echo or open the "x64 Native Tools Command Prompt for VS 2022" and run
echo this script from there.
exit /b 1

:havecl
set "FLAGS=/nologo /W3 /O2 /GS /std:c11 /utf-8 /DUNICODE /D_UNICODE /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /Zi /FAsc /Fabuild\code\"
set "COMMON=common\proto.c common\rex.c common\util.c common\pwdstrength.c"

echo [1/6] resources (mc + rc)
mc -h pwsvc -r build pwsvc\messages.mc
if errorlevel 1 exit /b 1
pushd build
rc /nologo /fo msg.res messages.rc
rc /nologo /i ..\common /fo ver_dll.res ..\common\version_dll.rc
rc /nologo /i ..\common /fo ver_app.res ..\common\version_app.rc
rc /nologo /i .. /i ..\common /fo gui.res ..\gui\gui.rc
popd
if errorlevel 1 exit /b 1

echo [2/6] build\dastsPwdFilter.dll
cl %FLAGS% /MT /LD pwdfilter\pwdfilter.c pwdfilter\pipeclient.c %COMMON% build\ver_dll.res /Fo:build\ /Fe:build\dastsPwdFilter.dll /link /DEF:pwdfilter\dastsPwdFilter.def /IMPLIB:build\dastsPwdFilter.lib /MAP:"build\dastsPwdFilter.map" /MAPINFO:EXPORTS advapi32.lib
if errorlevel 1 exit /b 1

echo [3/6] build\ADpassSvc.exe
cl %FLAGS% /MT pwsvc\pwsvc.c pwsvc\dllattach.c pwsvc\pplguard.c pwsvc\adquery.c pwsvc\cache.c pwsvc\knowngroups.c pwsvc\knownou.c pwsvc\patterns.c pwsvc\rules.c pwsvc\events.c common\sids_win.c %COMMON% build\msg.res build\ver_app.res /Fo:build\ /Fe:build\ADpassSvc.exe /link /MAP:"build\ADpassSvc.map" advapi32.lib wldap32.lib bcrypt.lib ws2_32.lib netapi32.lib version.lib wevtapi.lib
if errorlevel 1 exit /b 1

echo [4/6] build\harness.exe
cl %FLAGS% /MT test\harness.c pwdfilter\pipeclient.c common\sids_win.c pwsvc\rules.c %COMMON% build\ver_app.res /Fo:build\ /Fe:build\harness.exe /link /MAP:"build\harness.map" advapi32.lib kernel32.lib netapi32.lib
if errorlevel 1 exit /b 1

echo [5/6] build\ADpassGui.exe
cl %FLAGS% /MT gui\adpassgui.c gui\adbrowse.c gui\dialogscale.c pwsvc\adquery.c pwsvc\rules.c common\sids_win.c %COMMON% build\gui.res /Fo:build\ /Fe:build\ADpassGui.exe /link /SUBSYSTEM:WINDOWS /MAP:"build\ADpassGui.map" comctl32.lib advapi32.lib kernel32.lib gdi32.lib user32.lib wldap32.lib netapi32.lib
if errorlevel 1 exit /b 1

echo [6/6] selftest
build\harness.exe selftest
if errorlevel 1 exit /b 1

echo.
dumpbin /EXPORTS build\dastsPwdFilter.dll | findstr /i "PasswordFilter InitializeChangeNotify" >nul
if errorlevel 1 (
  echo WARNING: dastsPwdFilter.dll does not export InitializeChangeNotify/PasswordFilter!
  exit /b 1
)
echo Done:
echo   build\dastsPwdFilter.dll  build\ADpassSvc.exe  build\harness.exe  build\ADpassGui.exe
echo   asm listing: build\asm\*.asm   map files: build\*.map
exit /b 0

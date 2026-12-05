@echo off
setlocal
cd /d "%~dp0"
if not exist build mkdir build

where cl >nul 2>nul
if not errorlevel 1 goto :havecl

rem VS2022 erzwingen: interne Versionsnummer 17.x (Bereich [17.0,18.0))
rem Aenderbar, z. B. set "VSWHERE_VERSION=[17.0,18.0)" vor dem Aufruf.
if not defined VSWHERE_VERSION set "VSWHERE_VERSION=[17.0,18.0)"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto :novs
"%VSWHERE%" -latest -version "%VSWHERE_VERSION%" -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath > "%TEMP%\adpass_vswhere.txt" 2>nul
set "VSPATH="
for /f "usebackq delims=" %%i in ("%TEMP%\adpass_vswhere.txt") do set "VSPATH=%%i"
del "%TEMP%\adpass_vswhere.txt" 2>nul
if not defined VSPATH goto :novs
echo Verwendete VS-Installation: %VSPATH%
if not exist "%VSPATH%\VC\Auxiliary\Build\vcvarsall.bat" goto :novs
call "%VSPATH%\VC\Auxiliary\Build\vcvarsall.bat" x64
if errorlevel 1 goto :novs
goto :havecl

:novs
echo Visual Studio 2022 (C++-Tools, interne Version 17.x) nicht gefunden.
echo Installiert: 15, 17, 22, 26 - dieses Skript nimmt bewusst nur VS2022.
echo Entweder "x64 Native Tools Command Prompt for VS 2022" oeffnen und
echo dieses Skript dort starten, oder VS2022 mit Workload
echo "Desktopentwicklung mit C++" installieren.
exit /b 1

:havecl
set "FLAGS=/nologo /W3 /O2 /GS /std:c11 /DUNICODE /D_UNICODE /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /Zi"
set "COMMON=common\proto.c common\rex.c common\util.c"

echo [1/5] resources (mc + rc)
mc -h pwsvc -r build pwsvc\messages.mc
if errorlevel 1 exit /b 1
pushd build
rc /nologo /fo msg.res messages.rc
rc /nologo /i ..\common /fo ver_dll.res ..\common\version_dll.rc
rc /nologo /i ..\common /fo ver_app.res ..\common\version_app.rc
popd
if errorlevel 1 exit /b 1

echo [2/5] build\pwdfilter.dll
cl %FLAGS% /MT /LD pwdfilter\pwdfilter.c pwdfilter\pipeclient.c %COMMON% build\ver_dll.res /Fo:build\ /Fe:build\pwdfilter.dll /link /DEF:pwdfilter\pwdfilter.def /IMPLIB:build\pwdfilter.lib
if errorlevel 1 exit /b 1

echo [3/5] build\ADpassSvc.exe
cl %FLAGS% /MT pwsvc\pwsvc.c pwsvc\adquery.c pwsvc\cache.c pwsvc\patterns.c pwsvc\rules.c pwsvc\events.c common\sids_win.c %COMMON% build\msg.res build\ver_app.res /Fo:build\ /Fe:build\ADpassSvc.exe /link advapi32.lib wldap32.lib bcrypt.lib ws2_32.lib
if errorlevel 1 exit /b 1

echo [4/5] build\harness.exe
cl %FLAGS% /MT test\harness.c pwdfilter\pipeclient.c common\sids_win.c pwsvc\rules.c %COMMON% build\ver_app.res /Fo:build\ /Fe:build\harness.exe /link advapi32.lib kernel32.lib
if errorlevel 1 exit /b 1

echo [5/5] selftest
build\harness.exe selftest
if errorlevel 1 exit /b 1

echo.
dumpbin /EXPORTS build\pwdfilter.dll | findstr /i "PasswordFilter InitializeChangeNotify" >nul
if errorlevel 1 (
  echo WARNUNG: pwdfilter.dll exportiert nicht InitializeChangeNotify/PasswordFilter!
  exit /b 1
)
echo Fertig:
echo   build\pwdfilter.dll  build\ADpassSvc.exe  build\harness.exe
exit /b 0

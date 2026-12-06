@echo off
setlocal EnableDelayedExpansion
rem madeByDast ADpass - native Windows harness test battery.
rem Runs selftest, deterministic eval patterns and (if ADpassSvc is running)
rem the pipe tests. Informational: DLL mock + live pipe verdicts.
rem Usage: test\run_tests.bat   (finds harness.exe in Release\ or build\)

cd /d "%~dp0.."

set "H=Release\harness.exe"
if not exist "%H%" set "H=build\harness.exe"
if not exist "%H%" (
    echo harness.exe not found in Release\ or build\ - build first.
    exit /b 1
)
echo using %H%
echo.

set /a PASS=0, FAIL=0
set "T=%TEMP%\adpass_tests"
if not exist "%T%" mkdir "%T%"

echo == selftest ==
%H% selftest > "%T%\selftest.txt" 2>&1
call :check "selftest" "SELFTEST OK" "%T%\selftest.txt"

echo.
echo == eval patterns - deterministic ==
%H% eval "IsLocatedBelow(""IT"")" --dn "CN=x,OU=IT,OU=Corp,DC=corp,DC=local" --pwd x --oumap "IT={a1b2c3d4-0000-0000-0000-000000000002}" --guidmap "{a1b2c3d4-0000-0000-0000-000000000002}=OU=IT,OU=Corp,DC=corp,DC=local" > "%T%\e1.txt" 2>&1
call :check_begin "eval OU-name below is TRUE" "TRUE" "%T%\e1.txt"

%H% eval "IsLocatedIn(""Nope"")" --pwd x --oumap "IT={a1b2c3d4-0000-0000-0000-000000000002}" > "%T%\e2.txt" 2>&1
call :check_begin "eval unknown OU name is parse error" "ERROR" "%T%\e2.txt"

%H% eval "IsLocatedIn(""IT"")" --dn "CN=x,OU=IT,OU=Corp,DC=corp,DC=local" --pwd x --oumap "IT={a1b2c3d4-0000-0000-0000-000000000002}" --guidmap "{a1b2c3d4-0000-0000-0000-000000000002}=OU=IT,OU=Corp,DC=corp,DC=local" > "%T%\e3.txt" 2>&1
call :check_begin "eval IsLocatedIn parent match is TRUE" "TRUE" "%T%\e3.txt"

%H% eval "PwdMatch(""[A-Z]"") AND PwdMatch(""[0-9]"")" --pwd "Passwort123" > "%T%\e4.txt" 2>&1
call :check_begin "eval upper+digit is TRUE" "TRUE" "%T%\e4.txt"

%H% eval "PwdMatch(""[A-Z]"") AND PwdMatch(""[0-9]"")" --pwd "passwort123" > "%T%\e5.txt" 2>&1
call :check_begin "eval no upper is FALSE" "FALSE" "%T%\e5.txt"

%H% eval "NotLike(""common"")" --pwd "Sicher!789" --patterns "common:qwertz=qw;common:123=seq" > "%T%\e6.txt" 2>&1
call :check_begin "eval NotLike clean password is TRUE" "TRUE" "%T%\e6.txt"

%H% eval "NotLike(""common"")" --pwd "QWERTZ!123" --patterns "common:qwertz=qw;common:123=seq" > "%T%\e7.txt" 2>&1
call :check_begin "eval NotLike hit is FALSE" "FALSE" "%T%\e7.txt"

%H% eval "IsMemberOf(""Domain Admins"")" --groups S-1-5-21-100-200-300-512 --domain S-1-5-21-100-200-300 --pwd x > "%T%\e8.txt" 2>&1
call :check_begin "eval group alias is TRUE" "TRUE" "%T%\e8.txt"

%H% eval "IsMemberOf(""Domain Admins"")" --groups S-1-5-21-100-200-300-513 --domain S-1-5-21-100-200-300 --pwd x > "%T%\e9.txt" 2>&1
call :check_begin "eval wrong group is NO-RULE" "NO-RULE" "%T%\e9.txt"

%H% eval "NameNotIn(""account"")" --pwd "jdoePasswort1!" --account jdoe > "%T%\e10.txt" 2>&1
call :check_begin "eval NameNotIn account hit is FALSE" "FALSE" "%T%\e10.txt"

%H% rule "PwdMatch(""[A-Z]"") AND PwdMinLen(12)" > "%T%\r1.txt" 2>&1
call :check "rule syntax OK - no names" "OK" "%T%\r1.txt"

%H% rule "IsMemberOf(""X"") AND" > "%T%\r2.txt" 2>&1
call :check_begin "rule dangling AND gives error" "ERROR" "%T%\r2.txt"

echo.
echo == pipe tests - only if ADpassSvc is running ==
%H% pipe raw badmagic > "%T%\p0.txt" 2>&1
findstr /c:"CONNECT-FAILED" "%T%\p0.txt" >nul
if !errorlevel! equ 0 (
    echo   SKIP  service not running - start ADpassSvc and rerun for pipe tests.
    goto dll
)
for %%p in (badmagic badversion badmsgtype hugepayload sum-mismatch oddlen shortframe garbage stop-badtoken) do (
    %H% pipe raw %%p > "%T%\p_%%p.txt" 2>&1
    findstr /c:"NO-REPLY" "%T%\p_%%p.txt" >nul
    if !errorlevel! equ 0 (
        echo   PASS  pipe raw %%p gives no verdict
        set /a PASS+=1
    ) else (
        echo   FAIL  pipe raw %%p - service replied to garbage.
        set /a FAIL+=1
    )
)
%H% pipe validate jdoe "John Doe" "StarkesPW123!" > "%T%\pv2.txt" 2>&1
echo   INFO  live validate verdict:
findstr /c:"verdict:" "%T%\pv2.txt"
findstr /c:"verdict:" "%T%\pv2.txt" >nul
if !errorlevel! equ 0 (
    echo   PASS  service alive after malformed frames
    set /a PASS+=1
) else (
    echo   FAIL  service broken after malformed frames
    set /a FAIL+=1
)

:dll
echo.
echo == DLL mock - informational ==
set "D=Release\dastsPwdFilter.dll"
if not exist "%D%" set "D=build\dastsPwdFilter.dll"
if not exist "%D%" (
    echo   SKIP  dastsPwdFilter.dll not found
    goto summary
)
%H% dll jdoe "John Doe" "Kurz1!" --dll "%D%" 2>&1 | findstr /c:"PasswordFilter"
if !errorlevel! neq 0 echo   (no output - see notes above^)

:summary
echo.
echo RESULT: %PASS% passed, %FAIL% failed
if %FAIL% gtr 0 exit /b 1
exit /b 0

:check
findstr /c:"%~2" "%~3" >nul
if !errorlevel! equ 0 (
    echo   PASS  %~1
    set /a PASS+=1
) else (
    echo   FAIL  %~1
    set /a FAIL+=1
)
goto :eof

:check_begin
findstr /c:"%~2" "%~3" >nul
if !errorlevel! equ 0 (
    echo   PASS  %~1
    set /a PASS+=1
) else (
    echo   FAIL  %~1 - got:
    type "%~3"
    set /a FAIL+=1
)
goto :eof

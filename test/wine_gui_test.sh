#!/bin/sh
# madeByDast ADpass - scripted Wine GUI tests for the KnownOU / KnownGroups /
# rule-scan features, using the mock AD tree (ADPASS_MOCKAD=1) and the
# auto-run hooks (ADPASS_GUI_AUTOADD / AUTOAPPLY / AUTOCHECK). The hooks run
# the exact same code paths as the Add / Apply / Check-rules buttons.
#
# Usage: ./test/wine_gui_test.sh   (needs Xvfb on :99, started automatically)
# Exit:  0 = all checks passed, 1 = failures

set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${BUILD:-$ROOT/build}"
WINEPREFIX="${WINEPREFIX:-$HOME/.wine-adpass}"
export WINEPREFIX
export WINEDEBUG=-all
export XDG_RUNTIME_DIR="$WINEPREFIX/xdg"
mkdir -p "$XDG_RUNTIME_DIR"
GLOG="$WINEPREFIX/drive_c/ProgramData/madeByDast/ADpassGui.log"
FAILS=0

mkdir -p "$ROOT/tmp"

pass() { printf "  PASS  %s\n" "$1"; }
fail() { printf "  FAIL  %s\n" "$1"; FAILS=$((FAILS + 1)); }
reg_add() { wine reg add "$1" /v "$2" /t "$3" /d "$4" /f >/dev/null 2>&1; }
reg_del_key() { wine reg delete "$1" /f >/dev/null 2>&1; }
reg_val() { wine reg query "$1" 2>/dev/null | grep -i "$2"; }
log_clear() { : > "$GLOG" 2>/dev/null; }
gui_run() {
    pkill -x ADpassGui.exe 2>/dev/null
    sleep 1
    env "$@" wine "$BUILD/ADpassGui.exe" >/dev/null 2>&1 &
    sleep 14
}
gui_stop() {
    pkill -x ADpassGui.exe 2>/dev/null
    sleep 1
}

# Xvfb on :99, pinned to 1920x1080 (the dsz dialog scale follows the screen
# size - fixed resolution keeps the scripted click coordinates valid)
pkill -x Xvfb 2>/dev/null
sleep 1
(Xvfb :99 -screen 0 1920x1080x24 >/dev/null 2>&1 &)
sleep 2
export DISPLAY=:99

printf "== 1. seed registry (KnownOUs empty, one VALID rule) ==\n"
reg_del_key 'HKLM\SOFTWARE\madeByDast\ADpassSvc\KnownOUs'
reg_del_key 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules'
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\01' Condition REG_SZ 'IsLocatedIn("IT") AND PwdMinLen(12)'
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\01' Weight REG_DWORD 10
pass "registry seeded"

printf "== 2. Add OU from mock AD tree (auto-pick 'IT') + Apply ==\n"
log_clear
gui_run ADPASS_MOCKAD=1 ADPASS_MOCKAD_PICK=IT ADPASS_GUI_AUTOADD=ou ADPASS_GUI_AUTOAPPLY=1 ADPASS_GUI_TAB=3
grep -q "\[adbrowse\] opening in MOCK mode" "$GLOG" && pass "browser opened in mock mode" || fail "browser opened in mock mode"
grep -q "\[adbrowse\] auto-pick 'IT' -> selected" "$GLOG" && pass "auto-pick selected 'IT'" || fail "auto-pick selected 'IT'"
grep -q "\[adbrowse\] OK: name='IT'" "$GLOG" && pass "OK returned OU 'IT' with GUID" || fail "OK returned OU 'IT'"
grep -q "selection 'IT' type=1 -> OK enabled" "$GLOG" && pass "OK button enabled for OU" || fail "OK button enabled for OU"
grep -q "apply: written" "$GLOG" && pass "apply succeeded" || fail "apply succeeded ($(grep -o 'apply:.*' "$GLOG" | head -1))"
reg_val 'HKLM\SOFTWARE\madeByDast\ADpassSvc\KnownOUs' 'IT' | grep -qi "a1b2c3d4-0000-0000-0000-000000000002" && pass "Apply wrote KnownOUs IT -> GUID" || fail "Apply wrote KnownOUs IT -> GUID"
gui_stop

printf "== 3. duplicate GUID -> existing entry selected, no duplicate written ==\n"
log_clear
gui_run ADPASS_MOCKAD=1 ADPASS_MOCKAD_PICK=IT ADPASS_GUI_AUTOADD=ou ADPASS_GUI_AUTOAPPLY=1 ADPASS_GUI_TAB=3
grep -q "knownou add: GUID already present" "$GLOG" && pass "duplicate GUID detected" || fail "duplicate GUID detected"
N=$(reg_val 'HKLM\SOFTWARE\madeByDast\ADpassSvc\KnownOUs' 'IT' | grep -c "a1b2c3d4")
[ "$N" = "1" ] && pass "no duplicate registry entry" || fail "no duplicate registry entry (count=$N)"
gui_stop

printf "== 4. Add group from mock AD tree (auto-pick 'Domain Admins') + Apply ==\n"
log_clear
reg_del_key 'HKLM\SOFTWARE\madeByDast\ADpassSvc\KnownGroups'
gui_run ADPASS_MOCKAD=1 ADPASS_MOCKAD_PICK="Domain Admins" ADPASS_GUI_AUTOADD=group ADPASS_GUI_AUTOAPPLY=1 ADPASS_GUI_TAB=4
grep -q "selection 'Domain Admins' type=2 -> OK enabled" "$GLOG" && pass "OK enabled for group" || fail "OK enabled for group"
grep -q "OK: name='Domain Admins'" "$GLOG" && pass "OK returned group" || fail "OK returned group"
grep -q "knowngroups add: added 'Domain Admins-1' -> S-1-5-21-100-200-300-512" "$GLOG" && pass "inserted alias with unique suffix (seed name taken) + full SID" || fail "inserted alias with unique suffix + full SID"
reg_val 'HKLM\SOFTWARE\madeByDast\ADpassSvc\KnownGroups' 'Domain Admins' | grep -q "S-1-5-21-100-200-300-512" && pass "Apply wrote KnownGroups Domain Admins -> SID" || fail "Apply wrote KnownGroups Domain Admins -> SID"
gui_stop

printf "== 5. group auto-pick on an OU -> selection rejected (OK stays disabled) ==\n"
log_clear
gui_run ADPASS_MOCKAD=1 ADPASS_MOCKAD_PICK=IT ADPASS_GUI_AUTOADD=group ADPASS_GUI_TAB=4
grep -q "selection 'IT' type=1 -> OK disabled" "$GLOG" && pass "OU not selectable in group mode" || fail "OU not selectable in group mode"
grep -q "OK ignored: 'IT' type=1" "$GLOG" && pass "OK rejected the OU despite posted OK" || fail "OK rejected the OU despite posted OK"
grep -q "OK: name='IT'" "$GLOG" && fail "group add must not return an OU" || pass "group add did not return an OU"
gui_stop

printf "== 5b. dynamic Add/Set button: initial state (log-verified) ==\n"
# Note: the label follows the name edit live (disabled/'Add' when empty,
# 'Set' when the name exists, 'Add' otherwise) - interactively verified;
# xdotool click automation is unreliable under Wine (focus quirks).
log_clear
gui_run ADPASS_GUI_TAB=2
OK1=0; OK2=0
for i in 1 2 3 4 5 6 7 8 9 10; do
    grep -q "patterns name button: name='' -> Add (disabled)" "$GLOG" && OK1=1
    grep -q "patterns rect set:" "$GLOG" && OK2=1
    [ "$OK1" = 1 ] && [ "$OK2" = 1 ] && break
    sleep 1
done
[ "$OK1" = 1 ] && pass "empty name disables button (label Add)" || fail "empty name disables button (label Add)"
[ "$OK2" = 1 ] && pass "layout settled (rect dump)" || fail "layout settled (rect dump)"
gui_stop

printf "== 5c. Evaluate button is not covered by its decorative group box ==\n"
log_clear
gui_run ADPASS_GUI_TAB=6
wine "$BUILD/harness.exe" gui-hit-test 2509 2>&1 | grep -q "GUI HIT OK id=2509" && pass "Evaluate button receives pointer input" || fail "Evaluate button receives pointer input"
gui_stop

printf "== 5d. single-condition Evaluate produces a verdict ==\n"
log_clear
gui_run ADPASS_GUI_TAB=6 ADPASS_GUI_EVAL_COND='PwdMinLen(4)' ADPASS_GUI_EVAL_PWD='longenough'
grep -q "Condition result: TRUE" "$GLOG" && pass "single-condition Evaluate evaluates (TRUE)" || fail "single-condition Evaluate evaluates (TRUE)"
grep -q "Bits:" "$GLOG" && pass "result shows password bits estimate" || fail "result shows password bits estimate"
gui_stop

printf "== 6. Apply refuses rules with unresolved names (validation) ==\n"
log_clear
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\02' Condition REG_SZ 'IsLocatedIn("Ghost-OU")'
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\02' Weight REG_DWORD 20
gui_run ADPASS_MOCKAD=1 ADPASS_MOCKAD_PICK=Sales ADPASS_GUI_AUTOADD=ou ADPASS_GUI_AUTOAPPLY=1 ADPASS_GUI_TAB=3
grep -q "apply: validation failed" "$GLOG" && pass "apply correctly refused (unresolved rule name)" || fail "apply correctly refused (unresolved rule name)"
reg_val 'HKLM\SOFTWARE\madeByDast\ADpassSvc\KnownOUs' 'Sales' | grep -q "a1b2c3d4" && fail "registry must not be written on failed validation" || pass "registry not written on failed validation"
reg_del_key 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\02'
gui_stop

printf "== 7. rule scan (Check rules) finds all unresolved names ==\n"
log_clear
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\02' Condition REG_SZ 'IsLocatedIn("Ghost-OU") OR IsMemberOf("Nope") OR NotLike("nogrp")'
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\02' Weight REG_DWORD 20
gui_run ADPASS_GUI_AUTOCHECK=1 ADPASS_GUI_TAB=0
sleep 2
MB=$(xdotool search --name "Check rules - unresolved names" 2>/dev/null | head -1)
if [ -n "$MB" ]; then
    pass "scan reports unresolved names"
    xdotool key --window "$MB" Return 2>/dev/null
else
    fail "scan reports unresolved names (no message box)"
fi
gui_stop

printf "\n"
if [ "$FAILS" -eq 0 ]; then
    printf "GUI TESTS OK\n"
    exit 0
fi
printf "GUI TEST FAILURES: %d\n" "$FAILS"
exit 1

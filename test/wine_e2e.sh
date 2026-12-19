#!/bin/sh
# madeByDast ADpass - Wine end-to-end tests (no AD / no elevation needed).
#
# Plays the pipeline from the ground up in two phases:
#   A) mock ruleserver (harness pipe server): REJECT/ACCEPT/SET/BUSY verdicts
#      over the real pipe protocol with the real client (adp_pipe_call)
#   B) real ADpassSvc: rule-load traces, fail-open verdicts (no AD under
#      Wine), malformed-frame robustness, DLL mock (LSASS stand-in, DACL
#      denied -> fail-open TRUE), stop-token clean shutdown
#
# Usage: ./test/wine_e2e.sh        (uses WINEPREFIX or ~/.wine-adpass)
# Exit:  0 = all checks passed, 1 = failures (see tmp/e2e_*.txt artifacts)

set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${BUILD:-$ROOT/build}"
WINEPREFIX="${WINEPREFIX:-$HOME/.wine-adpass}"
export WINEPREFIX
export WINEDEBUG=-all
LOG="$ROOT/tmp/e2e_service.log"
RSLOG="$ROOT/tmp/e2e_ruleserver.log"
FAILS=0
SVC_PID=""

mkdir -p "$ROOT/tmp"

pass() { printf "  PASS  %s\n" "$1"; }
fail() { printf "  FAIL  %s\n" "$1"; FAILS=$((FAILS + 1)); }
expect_grep() {
    if grep -q "$2" "$1" 2>/dev/null; then pass "$3"; else fail "$3 (missing '$2' in $1)"; fi
}
verdict_of() {
    grep -o 'verdict: [A-Z]*' "$1" 2>/dev/null | head -1 | cut -d' ' -f2
}
svc_running() {
    pgrep -x ADpassSvc.exe >/dev/null
}

reg_add() {
    wine reg add "$1" /v "$2" /t "$3" /d "$4" /f >/dev/null 2>&1
}
reg_del_key() {
    wine reg delete "$1" /f >/dev/null 2>&1
}

cleanup() {
    pkill -x ADpassSvc.exe 2>/dev/null
    pkill -x harness.exe 2>/dev/null
    sleep 1
}
trap cleanup EXIT INT TERM

printf "== 1. reset + seed test data ==\n"
reg_del_key 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules'
reg_del_key 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Policies'
reg_del_key 'HKLM\SOFTWARE\madeByDast\ADpassSvc\KnownOUs'
reg_del_key 'HKLM\SOFTWARE\madeByDast\ADpassSvc\patterns'
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\KnownOUs' 'IT' REG_SZ '{a1b2c3d4-0000-0000-0000-000000000002}'
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\01' Condition REG_SZ 'IsLocatedIn("IT") AND PwdMinLen(12)'
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\01' Weight REG_DWORD 10
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\02' Condition REG_SZ 'IsLocatedIn("Ghost-OU")'
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\02' Weight REG_DWORD 20
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\03' Condition REG_SZ 'PwdMinLen(100)'
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\03' Weight REG_DWORD 5
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\patterns\common' qwertz REG_SZ 'qwertz'
reg_add 'HKLM\SOFTWARE\madeByDast\ADpassSvc\patterns\common' seq123 REG_SZ '123'
pass "registry test data written"

printf "== 2. host + wine selftest ==\n"
if [ -x "$ROOT/build/harness_host" ]; then
    if "$ROOT/build/harness_host" selftest >/dev/null 2>&1; then pass "host selftest"; else fail "host selftest"; fi
else
    printf "  SKIP  host selftest (build/harness_host not present)\n"
fi
if wine "$BUILD/harness.exe" selftest 2>&1 | grep -q "SELFTEST OK"; then pass "wine selftest"; else fail "wine selftest"; fi

printf "== 3. harness eval ground rules ==\n"
wine "$BUILD/harness.exe" eval 'IsLocatedBelow("IT")' --dn "CN=x,OU=IT,OU=Corp,DC=corp,DC=local" --pwd x \
    --oumap 'IT={a1b2c3d4-0000-0000-0000-000000000002}' \
    --guidmap '{a1b2c3d4-0000-0000-0000-000000000002}=OU=IT,OU=Corp,DC=corp,DC=local' >"$ROOT/tmp/e2e_eval1.txt" 2>&1
grep -q "^TRUE" "$ROOT/tmp/e2e_eval1.txt" && pass "eval OU-name TRUE" || fail "eval OU-name TRUE"
wine "$BUILD/harness.exe" eval 'IsLocatedIn("Nope")' --pwd x --oumap 'IT={a1b2c3d4-0000-0000-0000-000000000002}' >"$ROOT/tmp/e2e_eval2.txt" 2>&1
grep -q "unknown OU name" "$ROOT/tmp/e2e_eval2.txt" && pass "eval unknown OU name -> parse error" || fail "eval unknown OU name -> parse error"

printf "== A. mock ruleserver: verdict mapping over the pipe ==\n"
export ADPASS_TRUST_ANY_SERVER=1
(wine "$BUILD/harness.exe" pipe server 12 3000 1 >"$RSLOG" 2>&1 &)
sleep 4
wine "$BUILD/harness.exe" pipe validate jdoe "John Doe" "Kurz1!" >"$ROOT/tmp/e2e_r1.txt" 2>&1
[ "$(verdict_of "$ROOT/tmp/e2e_r1.txt")" = "REJECT" ] && pass "ruleserver: short password -> REJECT" || fail "ruleserver: short password -> REJECT (got: $(verdict_of "$ROOT/tmp/e2e_r1.txt"))"
wine "$BUILD/harness.exe" pipe validate jdoe "John Doe" "StarkesPW123!" >"$ROOT/tmp/e2e_r2.txt" 2>&1
[ "$(verdict_of "$ROOT/tmp/e2e_r2.txt")" = "ACCEPT" ] && pass "ruleserver: long password -> ACCEPT" || fail "ruleserver: long password -> ACCEPT (got: $(verdict_of "$ROOT/tmp/e2e_r2.txt"))"
wine "$BUILD/harness.exe" pipe validate jdoe "John Doe" "StarkesPW123!" set >"$ROOT/tmp/e2e_r3.txt" 2>&1
grep -q "verdict: ACCEPT" "$ROOT/tmp/e2e_r3.txt" && pass "ruleserver: SET flag roundtrip" || fail "ruleserver: SET flag roundtrip"
wine "$BUILD/harness.exe" pipe validate b1 "B" "BBBBBBBBBBBB1!" >"$ROOT/tmp/e2e_b1.txt" 2>&1 &
RJ1=$!
sleep 0.3
wine "$BUILD/harness.exe" pipe validate b2 "C" "CCCCCCCCCCCC1!" >"$ROOT/tmp/e2e_b2.txt" 2>&1 &
RJ2=$!
wait $RJ1 $RJ2 2>/dev/null
V1=$(verdict_of "$ROOT/tmp/e2e_b1.txt")
V2=$(verdict_of "$ROOT/tmp/e2e_b2.txt")
if [ "$V1$V2" = "ACCEPTBUSY" ] || [ "$V1$V2" = "BUSYACCEPT" ]; then
    pass "ruleserver: parallel validates -> one ACCEPT, one BUSY"
else
    fail "ruleserver: parallel validates -> one ACCEPT, one BUSY (got: $V1 + $V2)"
fi
pkill -x harness.exe 2>/dev/null
sleep 2
unset ADPASS_TRUST_ANY_SERVER

printf "== B1. service start, rule-load traces ==\n"
export ADPASS_DEBUG=1
(wine "$BUILD/ADpassSvc.exe" RUN >"$LOG" 2>&1 &)
sleep 8
unset ADPASS_DEBUG
if svc_running; then pass "service started"; else fail "service started"; fi
expect_grep "$LOG" "rule 01 loaded" "rule 01 (known OU name) loaded"
expect_grep "$LOG" "rule 02 SKIPPED" "rule 02 (unknown OU name) skipped"
expect_grep "$LOG" "rule 03 loaded" "rule 03 (reject rule) loaded"
expect_grep "$LOG" "stop token:" "stop token traced (debug mode)"

printf "== B2. real service: fail-open verdicts (no AD under Wine) ==\n"
wine "$BUILD/harness.exe" pipe validate jdoe "John Doe" "Kurz1!" >"$ROOT/tmp/e2e_v1.txt" 2>&1
[ "$(verdict_of "$ROOT/tmp/e2e_v1.txt")" = "ACCEPT" ] && pass "real service: account unresolvable -> ACCEPT (fail-open)" || fail "real service: fail-open ACCEPT (got: $(verdict_of "$ROOT/tmp/e2e_v1.txt"))"
wine "$BUILD/harness.exe" pipe validate svc_acc "" "StarkesPW123!" set >"$ROOT/tmp/e2e_v3.txt" 2>&1
[ "$(verdict_of "$ROOT/tmp/e2e_v3.txt")" = "ACCEPT" ] && pass "real service: SET flag -> ACCEPT" || fail "real service: SET flag -> ACCEPT"
wine "$BUILD/harness.exe" pipe validate "MACHINE01$" "" "x" >"$ROOT/tmp/e2e_v4.txt" 2>&1
[ "$(verdict_of "$ROOT/tmp/e2e_v4.txt")" = "ACCEPT" ] && pass "real service: machine account \$ -> ACCEPT (exempt)" || fail "real service: machine account exempt (got: $(verdict_of "$ROOT/tmp/e2e_v4.txt"))"
grep -q "machine account -> ACCEPT (exempt)" "$LOG" && pass "real service: machine account traced as exempt" || fail "real service: machine account exempt trace missing"

printf "== B2b. real service: serial validates, no listener gaps ==\n"
gaps=0
i=0
while [ $i -lt 30 ]; do
    wine "$BUILD/harness.exe" pipe validate jdoe "John Doe" "Kurz1!" >"$ROOT/tmp/e2e_gap.txt" 2>&1
    grep -q "verdict: ACCEPT" "$ROOT/tmp/e2e_gap.txt" || gaps=$((gaps+1))
    i=$((i+1))
done
[ "$gaps" = 0 ] && pass "real service: 30 serial validates, all answered (no listener gap)" || fail "real service: $gaps/30 serial validates unanswered (listener gap?)"

printf "== B3. malformed frames -> disconnect, service survives ==\n"
for preset in badmagic badversion badmsgtype hugepayload sum-mismatch oddlen shortframe garbage stop-badtoken; do
    wine "$BUILD/harness.exe" pipe raw "$preset" >"$ROOT/tmp/e2e_raw.txt" 2>&1
    grep -q "NO-REPLY" "$ROOT/tmp/e2e_raw.txt" && pass "raw $preset -> no verdict" || fail "raw $preset -> no verdict (got: $(tr -d '\r\n' <"$ROOT/tmp/e2e_raw.txt"))"
done
wine "$BUILD/harness.exe" pipe validate jdoe "John Doe" "StarkesPW123!" >"$ROOT/tmp/e2e_v4.txt" 2>&1
[ "$(verdict_of "$ROOT/tmp/e2e_v4.txt")" = "ACCEPT" ] && pass "service alive after malformed frames" || fail "service alive after malformed frames"

printf "== B4. DLL mock (LSASS stand-in, Wine: DACL denied -> fail-open) ==\n"
if [ -f "$BUILD/dastsPwdFilter.dll" ]; then
    cp "$BUILD/dastsPwdFilter.dll" "$WINEPREFIX/drive_c/windows/system32/dastsPwdFilter.dll" 2>/dev/null
    wine "$BUILD/harness.exe" dll jdoe "John Doe" "Kurz1!" >"$ROOT/tmp/e2e_dll1.txt" 2>&1
    grep -q "PasswordFilter(set=0, account=jdoe) -> TRUE" "$ROOT/tmp/e2e_dll1.txt" && pass "DLL mock: connect denied -> TRUE (fail-open by design)" || fail "DLL mock: fail-open TRUE (got: $(tr -d '\r\n' <"$ROOT/tmp/e2e_dll1.txt" | tail -c 100))"
    pkill -x ADpassSvc.exe; sleep 2
    wine "$BUILD/harness.exe" dll jdoe "John Doe" "Kurz1!" >"$ROOT/tmp/e2e_dll2.txt" 2>&1
    grep -q "PasswordFilter(set=0, account=jdoe) -> TRUE" "$ROOT/tmp/e2e_dll2.txt" && pass "DLL mock: service down -> TRUE (fail-open)" || fail "DLL mock: service down -> TRUE"
    (wine "$BUILD/ADpassSvc.exe" RUN >>"$LOG" 2>&1 &)
    sleep 6
else
    fail "dastsPwdFilter.dll missing"
fi

printf "== B5. stop token -> clean shutdown ==\n"
TOKEN=$(grep -o 'stop token: [0-9a-f]*' "$LOG" | tail -1 | cut -d' ' -f3)
if [ -n "${TOKEN:-}" ]; then
    wine "$BUILD/harness.exe" stop "$TOKEN" >"$ROOT/tmp/e2e_stop.txt" 2>&1
    sleep 3
    if svc_running; then
        fail "service stopped after valid stop token"
        pkill -x ADpassSvc.exe
    else
        pass "service stopped after valid stop token"
    fi
else
    fail "stop token found in service log"
fi

printf "\n"
if [ "$FAILS" -eq 0 ]; then
    printf "E2E OK (all checks passed)\n"
    exit 0
fi
printf "E2E FAILURES: %d\n" "$FAILS"
exit 1

#!/bin/sh
# compile-time-ish fence for the wide/narrow printf bug class
# (mingw gcc cannot type-check wchar_t varargs - see HANDOFF #5/#23):
#   1) wide printf calls (Statusf/_snwprintf with L"...") must not use
#      %s with a narrow char* argument
#   2) narrow printf calls (dbg_logf/snprintf) must not use %ls
# exits non-zero when a suspicious call is found.

fail=0

hits=$(grep -nE 'Statusf\(L"[^"]*%s' gui/adpassgui.c gui/adbrowse.c)
if [ -n "$hits" ]; then
    echo "FAIL: Statusf with %s and (likely) narrow argument:"
    echo "$hits"
    fail=1
fi

hits=$(grep -nE '_snwprintf\([^)]*L"[^"]*%s' gui/adpassgui.c gui/adbrowse.c)
if [ -n "$hits" ]; then
    echo "NOTE: _snwprintf %s usages (verify args are wchar_t):"
    echo "$hits"
fi

hits=$(grep -nE 'dbg_logf\([^)]*%ls' gui/adpassgui.c gui/adbrowse.c common/*.c)
if [ -n "$hits" ]; then
    echo "FAIL: dbg_logf with %ls:"
    echo "$hits"
    fail=1
fi

hits=$(grep -nE 'snprintf\([^)]*%ls' gui/*.c common/*.c pwsvc/*.c)
if [ -n "$hits" ]; then
    echo "FAIL: snprintf with %ls:"
    echo "$hits"
    fail=1
fi

[ $fail = 0 ] && echo "audit_fmt: OK"
exit $fail

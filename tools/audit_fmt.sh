#!/bin/sh
# compile-time-ish fence for the wide/narrow bug class
# (mingw gcc cannot type-check wchar_t varargs - see HANDOFF #5/#23/#29):
#   1) wide printf calls (Statusf/_snwprintf with L"...") must not use
#      %s with a narrow char* argument
#   2) narrow printf calls (dbg_logf/snprintf) must not use %ls
#   3) (const wchar_t *) casts on narrow data (bug #29: char rule->id was
#      reinterpreted as UTF-16 -> CJK glyphs). Convention: pointers to
#      UTF-16 buffers are named with a leading 'w' (wacc/wfull/wpwd/w/gw/
#      nw/aw) - casts on anything else are flagged.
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

hits=$(grep -nE '\(const wchar_t ?\*\)[a-zA-Z_]*(-(>)|\.)(id|name|alias|guid)' pwsvc/*.c gui/*.c test/*.c common/*.c)
if [ -n "$hits" ]; then
    echo "FAIL: (const wchar_t*) cast on a struct member (narrow char field?):"
    echo "$hits"
    fail=1
fi

hits=$(grep -nE '\(const wchar_t ?\*\)[a-zA-Z_]' pwsvc/*.c gui/*.c test/*.c common/*.c | grep -vE '\(const wchar_t ?\*\)w[a-z_]*')
if [ -n "$hits" ]; then
    echo "NOTE: (const wchar_t*) casts on identifiers without the 'w' prefix (verify the buffer is UTF-16):"
    echo "$hits"
fi

[ $fail = 0 ] && echo "audit_fmt: OK"
exit $fail

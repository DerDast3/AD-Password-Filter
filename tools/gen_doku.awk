BEGIN {
    print "/* generated from DOKU.md - do not edit; regenerate with: make doku */"
    print "static const char g_doku_md[] ="
}
{
    s = $0
    gsub(/\\/, "\\\\\\\\", s)
    gsub(/"/, "\\\"", s)
    printf "\"%s\\n\"\n", s
}
END {
    print ";"
}

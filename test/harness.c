#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../common/protocol.h"
#include "../common/rex.h"
#include "../common/util.h"

#ifdef _WIN32
#include <windows.h>
#include "../common/sids.h"
#include "../pwsvc/rules.h"
#include "../pwdfilter/pipeclient.h"
#else
#include "../common/sids.h"
#include "../pwsvc/rules.h"
#endif

static int g_fails = 0;

static void check(int ok, const char *what)
{
    if (!ok) {
        printf("FAIL %s\n", what);
        g_fails++;
    }
}

static int test_alias_resolver(void *user, const char *alias, adp_sid *out)
{
    static const struct { const char *name; const char *val; } map[] = {
        { "Domain Admins", "512" },
        { "Domain Users", "513" },
        { "Administrators", "S-1-5-32-544" },
        { NULL, NULL }
    };
    const char *domain = user ? (const char *)user : "S-1-5-21-100-200-300";
    int i;

    for (i = 0; map[i].name; i++) {
        if (adp_ci_eq(map[i].name, alias)) {
            if (map[i].val[0] == 'S')
                return adp_sid_from_string(map[i].val, out);
            {
                adp_sid dom;
                uint32_t rid = 0;
                const char *p;
                if (adp_sid_from_string(domain, &dom) != 0)
                    return -1;
                for (p = map[i].val; *p; p++)
                    rid = rid * 10 + (uint32_t)(*p - '0');
                return adp_sid_from_domain_rid(&dom, rid, out);
            }
        }
    }
    return -1;
}

static void test_rex(void)
{
    char err[128];
    struct { const char *pat, *s; int flags, expect; } cases[] = {
        { "abc", "xxabcxx", 0, 1 },
        { "^abc$", "abc", 0, 1 },
        { "^abc$", "xabc", 0, 0 },
        { "^a{2,4}$", "aa", 0, 1 },
        { "^a{2,4}$", "aaaaa", 0, 0 },
        { "a{2,}", "aaaa", 0, 1 },
        { "^a{3}$", "aaa", 0, 1 },
        { "^a{0,2}$", "aa", 0, 1 },
        { "(ab|cd)+e", "abcde", 0, 1 },
        { "\\d{3}-\\d{4}", "555-1234", 0, 1 },
        { "abc", "ABC", REX_NOCASE, 1 },
        { "[^A-Za-z0-9]", "ab!", 0, 1 },
        { "^.{8,}$", "short", 0, 0 },
        { "^.{8,}$", "longenough", 0, 1 },
        { "(a|b)*c", "ababc", 0, 1 },
        { "\xC3\x84\xC3\x96\xC3\x9C", "\xC3\xA4\xC3\xB6\xC3\xBC", REX_NOCASE, 1 },
        { "[\xC3\x84\xC3\x96\xC3\x9C]{2}", "\xC3\x96\xC3\x84", 0, 1 },
        { "qwertz", "Passwortqwertz1!", 0, 1 },
        { "^\\S+$", "kein leer", 0, 0 },
        { "^[a-z]+\\.[a-z]{2,3}$", "user.com", 0, 1 },
        { "^[a-z]+\\.[a-z]{2,3}$", "user.example", 0, 0 },
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        rex_t *r = rex_compile(cases[i].pat, cases[i].flags, err, sizeof(err));
        if (!r) {
            printf("FAIL rex_compile '%s': %s\n", cases[i].pat, err);
            g_fails++;
            continue;
        }
        check(rex_search(r, cases[i].s, (int)strlen(cases[i].s)) == cases[i].expect, cases[i].pat);
        rex_free(r);
    }
    check(rex_compile("a{5,2}", 0, err, sizeof(err)) == NULL, "a{5,2} rejected");
    check(rex_compile("[", 0, err, sizeof(err)) == NULL, "[ rejected");
    check(rex_compile("a{100000}", 0, err, sizeof(err)) == NULL, "a{100000} rejected");
    check(rex_compile("a**", 0, err, sizeof(err)) == NULL, "a** rejected");
    check(rex_compile("(", 0, err, sizeof(err)) == NULL, "( rejected");
    check(rex_compile("a)", 0, err, sizeof(err)) == NULL, "a) rejected");
}

static int test_guidmap_resolve(void *user, const char *guid, const char **dn)
{
    struct { const char *g; const char *d; } *map = (void *)user;
    int i;

    for (i = 0; map[i].g; i++) {
        if (adp_ci_eq(map[i].g, guid)) {
            *dn = map[i].d;
            return 0;
        }
    }
    return -1;
}

static int test_notlike(void *user, const char *group, const char *pwd, const char **matched)
{
    struct { const char *grp; const char *pat; const char *val; } *pats = (void *)user;
    int i;

    for (i = 0; pats[i].grp; i++) {
        if (!adp_ci_eq(pats[i].grp, group))
            continue;
        {
            char err[128];
            rex_t *r = rex_compile(pats[i].pat, REX_NOCASE, err, sizeof(err));
            int hit;
            if (!r)
                continue;
            hit = rex_search(r, pwd, (int)strlen(pwd));
            rex_free(r);
            if (hit) {
                if (matched)
                    *matched = pats[i].val;
                return 1;
            }
        }
    }
    return 0;
}

static int test_eval(const char *cond, const char *dn, const char *pwd,
                     const char *groups, const char *account,
                     void *guidmap, void *patterns, int expect)
{
    char err[128];
    adp_node *ast = adp_parse_condition(cond, err, sizeof(err));
    adp_eval_ctx ctx;
    adp_sid sids[16];
    int nsids = 0, result, ok;

    if (!ast) {
        printf("FAIL parse '%s': %s\n", cond, err);
        g_fails++;
        return 0;
    }
    if (groups && *groups) {
        char buf[512], *p;
        snprintf(buf, sizeof(buf), "%s", groups);
        for (p = strtok(buf, ","); p && nsids < 16; p = strtok(NULL, ","))
            if (adp_sid_from_string(p, &sids[nsids]) == 0)
                nsids++;
    }
    memset(&ctx, 0, sizeof(ctx));
    ctx.dn = dn;
    ctx.parent_dn = dn ? adp_dn_parent(dn) : NULL;
    ctx.groups = sids;
    ctx.ngroups = nsids;
    ctx.account = account;
    ctx.fullname = NULL;
    ctx.password = pwd;
    ctx.resolve_guid = test_guidmap_resolve;
    ctx.notlike = test_notlike;
    ctx.user = guidmap ? guidmap : patterns;

    {
        adp_rule *rules = NULL;
        const adp_rule *sel;
        if (adp_rules_add(&rules, "01", 10, ast) != 0) {
            printf("FAIL rules_add\n");
            g_fails++;
            adp_node_free(ast);
            return 0;
        }
        sel = adp_rule_select(rules, &ctx);
        result = sel ? adp_rule_evaluate(sel, &ctx) : 0;
        ok = (result == expect);
        if (!ok)
            printf("FAIL eval '%s' pwd='%s' got=%d want=%d reason=%s\n", cond, pwd ? pwd : "", result, expect, ctx.reason);
        adp_rules_free(rules);
    }
    if (!ok)
        g_fails++;
    while (nsids > 0)
        adp_sid_free(&sids[--nsids]);
    return ok;
}

static void test_dsl(void)
{
    static struct { const char *g, *d; } guidmap[] = {
        { "{a1b2c3d4-0000-0000-0000-000000000001}", "OU=Corp,DC=corp,DC=local" },
        { "{a1b2c3d4-0000-0000-0000-000000000002}", "OU=IT,OU=Corp,DC=corp,DC=local" },
        { NULL, NULL }
    };
    static struct { const char *grp, *pat, *val; } patterns[] = {
        { "common", "qwertz", "kbd-row" },
        { "common", "123", "digits" },
        { "common", "abc", "abc-row" },
        { NULL, NULL, NULL }
    };
    const char *adm = "S-1-5-21-100-200-300-512";

    adp_set_group_alias_resolver(test_alias_resolver, (void *)"S-1-5-21-100-200-300");
    test_eval("IsMemberOf(\"Domain Admins\")", "CN=x,DC=c", "x", adm, "x", NULL, NULL, 1);
    test_eval("IsMemberOf(\"Domain Admins\")", "CN=x,DC=c", "x", "S-1-5-21-100-200-300-513", "x", NULL, NULL, 0);
    test_eval("IsMemberOf(\"Administrators\")", "CN=x,DC=c", "x", "S-1-5-32-544", "x", NULL, NULL, 1);
    test_eval("IsMemberOf(\"S-1-5-21-100-200-300-512\")", "CN=x,DC=c", "x", adm, "x", NULL, NULL, 1);
    test_eval("IsMemberOf(\"S-1-5-21-100-200-300-513\")", "CN=x,DC=c", "x", adm, "x", NULL, NULL, 0);
    test_eval("NOT IsMemberOf(\"S-1-5-21-100-200-300-512\")", "CN=x,DC=c", "x", adm, "x", NULL, NULL, 0);
    test_eval("IsMemberOf(\"S-1-5-21-100-200-300-512\") AND PwdMinLen(8)", "CN=x,DC=c", "kurz", adm, "x", NULL, NULL, 0);
    test_eval("IsMemberOf(\"S-1-5-21-100-200-300-512\") AND PwdMinLen(8)", "CN=x,DC=c", "langespasswort", adm, "x", NULL, NULL, 1);
    test_eval("IsLocatedBelow(\"{a1b2c3d4-0000-0000-0000-000000000001}\")",
              "CN=jdoe,OU=IT,OU=Corp,DC=corp,DC=local", "x", NULL, "x", guidmap, NULL, 1);
    test_eval("IsLocatedBelow(\"{a1b2c3d4-0000-0000-0000-000000000002}\")",
              "CN=jdoe,OU=IT,OU=Corp,DC=corp,DC=local", "x", NULL, "x", guidmap, NULL, 1);
    test_eval("IsLocatedIn(\"{a1b2c3d4-0000-0000-0000-000000000001}\")",
              "CN=jdoe,OU=IT,OU=Corp,DC=corp,DC=local", "x", NULL, "x", guidmap, NULL, 0);
    test_eval("IsLocatedIn(\"{a1b2c3d4-0000-0000-0000-000000000002}\")",
              "CN=jdoe,OU=IT,OU=Corp,DC=corp,DC=local", "x", NULL, "x", guidmap, NULL, 1);
    test_eval("IsLocatedBelow(\"{a1b2c3d4-0000-0000-0000-000000000001}\")",
              "CN=jdoe,DC=corp,DC=local", "x", NULL, "x", guidmap, NULL, 0);
    test_eval("IsLocatedBelow(\"{b0000000-0000-0000-0000-000000000000}\")",
              "CN=jdoe,OU=IT,OU=Corp,DC=corp,DC=local", "x", NULL, "x", guidmap, NULL, 0);
    test_eval("(IsLocatedBelow(\"{a1b2c3d4-0000-0000-0000-000000000001}\") OR IsMemberOf(\"S-1-5-21-100-200-300-512\")) AND PwdMinLen(10)",
              "CN=jdoe,OU=IT,OU=Corp,DC=corp,DC=local", "kurz", adm, "jdoe", guidmap, NULL, 0);
    test_eval("PwdMatch(\"[A-Z]\") AND PwdMatch(\"[0-9]\")", "CN=x,DC=c", "Passwort123", NULL, "x", NULL, NULL, 1);
    test_eval("PwdMatch(\"[A-Z]\") AND PwdMatch(\"[0-9]\")", "CN=x,DC=c", "passwort", NULL, "x", NULL, NULL, 0);
    test_eval("PwdNotMatch(\"(.)\\\\1{2}\")", "CN=x,DC=c", "Aaaabc", NULL, "x", NULL, NULL, 1);
    test_eval("NotLike(\"common\")", "CN=x,DC=c", "Sicher!789", NULL, "x", NULL, patterns, 1);
    test_eval("NotLike(\"common\")", "CN=x,DC=c", "QWERTZ!123", NULL, "x", NULL, patterns, 0);
    test_eval("NotLike(\"common\")", "CN=x,DC=c", "Xyz!456abc", NULL, "x", NULL, patterns, 0);
    test_eval("NameNotIn(\"account\")", "CN=x,DC=c", "jdoePasswort1!", NULL, "jdoe", NULL, NULL, 0);
    test_eval("NameNotIn(\"account\")", "CN=x,DC=c", "Sicher!123x", NULL, "jdoe", NULL, NULL, 1);
    test_eval("NameNotIn(\"account\")", "CN=x,DC=c", "ab1!X", NULL, "ab", NULL, NULL, 1);

    {
        char err[128];
        check(adp_parse_condition("IsMemberOf(", err, sizeof(err)) == NULL, "unclosed func rejected");
        check(adp_parse_condition("Foo()", err, sizeof(err)) == NULL, "unknown func rejected");
        check(adp_parse_condition("IsMemberOf(\"nonsense\")", err, sizeof(err)) == NULL, "bad sid rejected");
        check(adp_parse_condition("IsMemberOf(\"Domain Admin\")", err, sizeof(err)) == NULL, "unknown alias rejected");
        check(adp_parse_condition("IsMemberOf(\"S-1-5-32-544\") AND", err, sizeof(err)) == NULL, "dangling AND rejected");
        check(adp_parse_condition("PwdMatch(\"[\")", err, sizeof(err)) == NULL, "bad regex rejected");
        check(adp_parse_condition("IsMemberOf(\"S-1-5-32-544\") Extra", err, sizeof(err)) == NULL, "trailing junk rejected");
        check(adp_parse_condition("(IsMemberOf(\"S-1-5-32-544\"))", err, sizeof(err)) == NULL ? 0 : 1, "parens accepted");
    }
}

static void test_proto(void)
{
    uint8_t out[256];
    uint32_t out_len;
    adp_frame_header hdr;
    const uint8_t *payload;
    uint32_t payload_len;
    const uint8_t data[10] = { '0','1','2','3','4','5','6','7','8','9' };

    check(adp_payload_len(4, 3, 3) == 10, "payload len");
    check(adp_frame_build(ADPASS_MSG_VALIDATE, 1, 4, 3, 3, data, 10, out, sizeof(out), &out_len) == 0, "frame build");
    check(out_len == ADPASS_HEADER_SIZE + 10, "frame len");
    check(adp_frame_parse(out, out_len, &hdr, &payload, &payload_len) == 0, "frame parse");
    check(hdr.msg_type == ADPASS_MSG_VALIDATE && hdr.payload_len == 10 && payload_len == 10, "frame fields");
    check(memcmp(payload, data, 10) == 0, "frame payload");
    check(adp_frame_parse(out, out_len - 1, &hdr, &payload, &payload_len) != 0, "truncated frame rejected");
    check(adp_frame_build(ADPASS_MSG_VALIDATE, 0, 0, 0, 0, data, ADPASS_MAX_PAYLOAD + 1, out, sizeof(out), &out_len) != 0, "oversize rejected");
    check(adp_frame_build(99, 0, 0, 0, 0, data, 10, out, sizeof(out), &out_len) != 0, "bad msgtype rejected");
    check(adp_frame_build(ADPASS_MSG_VALIDATE, 0, 5, 3, 3, data, 10, out, sizeof(out), &out_len) != 0, "len mismatch rejected");
    out[0] ^= 0xFF;
    check(adp_frame_parse(out, out_len, &hdr, &payload, &payload_len) != 0, "bad magic rejected");
}

static void test_util(void)
{
    check(adp_dn_endswith("CN=jdoe,OU=IT,OU=Corp,DC=corp,DC=local", "OU=Corp,DC=corp,DC=local"), "dn endswith");
    check(adp_dn_endswith("OU=Corp,DC=corp,DC=local", "OU=Corp,DC=corp,DC=local"), "dn equal");
    check(!adp_dn_endswith("CN=jdoe,DC=corp,DC=local", "OU=Corp,DC=corp,DC=local"), "dn not suffix");
    check(!adp_dn_endswith("OU=XCorp,DC=local", "OU=Corp,DC=local"), "boundary");
    {
        const char *p = adp_dn_parent("CN=jdoe,OU=IT,OU=Corp,DC=corp,DC=local");
        check(p && adp_ci_eq(p, "OU=IT,OU=Corp,DC=corp,DC=local"), "dn parent");
        check(adp_dn_parent("CN=only") == NULL, "dn parent none");
    }
    check(adp_contains_ci("HalloWelt123", "lowe"), "contains ci");
    check(!adp_contains_ci("HalloWelt123", "xyz"), "contains ci neg");
    {
        char *u8 = NULL;
        size_t n = 0;
        uint16_t w[4] = { 'A', 0x00E4, 0xD83D, 0xDE00 };
        check(adp_utf16_to_utf8(w, 4, &u8, &n) == 0, "utf16->utf8");
        check(n == 1 + 2 + 4, "utf16->utf8 len");
        free(u8);
    }
}

#ifdef _WIN32
static char *utf8_from_wide(const wchar_t *w)
{
    int need = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    char *s = (char *)malloc(need > 0 ? (size_t)need : 1);
    if (s && need > 0)
        WideCharToMultiByte(CP_UTF8, 0, w, -1, s, need, NULL, NULL);
    else if (s)
        s[0] = 0;
    return s;
}

static int cmd_validate(const char *account, const char *fullname, const char *password, int set_flag)
{
    uint16_t *acc = NULL, *full = NULL, *pwd = NULL;
    size_t al = 0, fl = 0, pl = 0;
    uint32_t alen, flen, plen, payload_len, frame_len, verdict = 0, flags = 0;
    uint8_t *frame;
    int rc = 1;

    if (adp_utf8_to_utf16((const char *)account, strlen(account), &acc, &al) != 0) {
        acc = NULL;
        al = 0;
    }
    if (fullname && *fullname) {
        if (adp_utf8_to_utf16((const char *)fullname, strlen(fullname), &full, &fl) != 0)
            fl = 0;
    }
    if (password && *password) {
        if (adp_utf8_to_utf16((const char *)password, strlen(password), &pwd, &pl) != 0)
            pl = 0;
    }
    if (set_flag)
        flags = ADPASS_FLAG_SET_OPERATION;
    alen = (uint32_t)(al * 2);
    flen = (uint32_t)(fl * 2);
    plen = (uint32_t)(pl * 2);
    payload_len = adp_payload_len(alen, flen, plen);
    if (payload_len == 0 || payload_len > ADPASS_MAX_PAYLOAD) {
        printf("invalid sizes\n");
        goto done;
    }
    frame = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, ADPASS_HEADER_SIZE + payload_len);
    if (!frame)
        goto done;
    if (alen)
        memcpy(frame + ADPASS_HEADER_SIZE, acc, alen);
    if (flen)
        memcpy(frame + ADPASS_HEADER_SIZE + alen, full, flen);
    if (plen)
        memcpy(frame + ADPASS_HEADER_SIZE + alen + flen, pwd, plen);
    if (adp_frame_build(ADPASS_MSG_VALIDATE, flags, alen, flen, plen, frame + ADPASS_HEADER_SIZE,
                        payload_len, frame, ADPASS_HEADER_SIZE + payload_len, &frame_len) != 0) {
        printf("frame build failed\n");
    } else if (adp_pipe_call(frame, frame_len, &verdict) != 0) {
        printf("pipe call failed (is ADpassSvc running?)\n");
    } else {
        printf("verdict: %s (%u)\n", verdict == ADPASS_VERDICT_ACCEPT ? "ACCEPT" :
               verdict == ADPASS_VERDICT_REJECT ? "REJECT" : "BUSY", verdict);
        rc = 0;
    }
    HeapFree(GetProcessHeap(), 0, frame);
done:
    if (pwd) {
        memset(pwd, 0, pl * 2);
        free(pwd);
    }
    free(acc);
    free(full);
    return rc;
}

static int cmd_stop(void)
{
    uint8_t frame[ADPASS_HEADER_SIZE + ADPASS_STOP_TOKEN_CHARS];
    uint32_t frame_len, verdict = 0;
    char token[128];

    printf("stop token: ");
    if (!fgets(token, sizeof(token), stdin))
        return 1;
    token[strcspn(token, "\r\n")] = 0;
    {
        uint8_t payload[ADPASS_STOP_TOKEN_CHARS];
        memset(payload, 0, sizeof(payload));
        memcpy(payload, token, strlen(token) < ADPASS_STOP_TOKEN_CHARS ? strlen(token) : ADPASS_STOP_TOKEN_CHARS);
        if (adp_frame_build(ADPASS_MSG_STOP, 0, 0, 0, ADPASS_STOP_TOKEN_CHARS,
                            payload, ADPASS_STOP_TOKEN_CHARS, frame, sizeof(frame), &frame_len) != 0)
            return 1;
    }
    if (adp_pipe_call(frame, frame_len, &verdict) != 0) {
        printf("pipe call failed (is ADpassSvc running?)\n");
        return 1;
    }
    printf("stop message sent.\n");
    return 0;
}

#endif

#ifdef _WIN32
#include <subauth.h>

typedef BOOL (WINAPI *PFN_InitializeChangeNotify)(void);
typedef BOOL (WINAPI *PFN_PasswordFilter)(PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, BOOL);

static int cmd_dll(const char *dll_path, const char *account, const char *fullname,
                   const char *password, int set_flag)
{
    uint16_t *wacc = NULL, *wfull = NULL, *wpwd = NULL;
    size_t al = 0, fl = 0, pl = 0;
    uint16_t *wpath = NULL;
    size_t pathn = 0;
    wchar_t dllw[512];
    HMODULE mod = NULL;
    PFN_InitializeChangeNotify pInit;
    PFN_PasswordFilter pFilter;
    UNICODE_STRING us_acc, us_full, us_pwd;
    BOOL r1, r2;
    int rc = 1;
    size_t i;

    if (adp_utf8_to_utf16((const char *)account, strlen(account), &wacc, &al) != 0 || !wacc)
        al = 0;
    if (fullname && *fullname) {
        if (adp_utf8_to_utf16((const char *)fullname, strlen(fullname), &wfull, &fl) != 0) {
            wfull = NULL;
            fl = 0;
        }
    }
    if (password && *password) {
        if (adp_utf8_to_utf16((const char *)password, strlen(password), &wpwd, &pl) != 0) {
            wpwd = NULL;
            pl = 0;
        }
    }
    if (adp_utf8_to_utf16((const char *)dll_path, strlen(dll_path), &wpath, &pathn) != 0 || !wpath) {
        printf("dll path conversion failed\n");
        goto done;
    }
    for (i = 0; i < pathn && i < 511; i++)
        dllw[i] = (wchar_t)wpath[i];
    dllw[i] = 0;

    mod = LoadLibraryW(dllw);
    if (!mod) {
        printf("LoadLibrary failed (error %lu): %s\n", (unsigned long)GetLastError(), dll_path);
        printf("copy pwdfilter.dll to C:\\Windows\\System32 or pass --dll <path>\n");
        goto done;
    }
    pInit = (PFN_InitializeChangeNotify)(void *)GetProcAddress(mod, "InitializeChangeNotify");
    pFilter = (PFN_PasswordFilter)(void *)GetProcAddress(mod, "PasswordFilter");
    if (!pInit || !pFilter) {
        printf("missing exports (InitializeChangeNotify=%p PasswordFilter=%p)\n", (void *)pInit, (void *)pFilter);
        goto done;
    }
    r1 = pInit();
    printf("InitializeChangeNotify -> %s\n", r1 ? "TRUE" : "FALSE");

    memset(&us_acc, 0, sizeof(us_acc));
    us_acc.Buffer = (PWSTR)wacc;
    us_acc.Length = (USHORT)(al * 2);
    us_acc.MaximumLength = (USHORT)((al + 1) * 2);
    memset(&us_full, 0, sizeof(us_full));
    if (wfull) {
        us_full.Buffer = (PWSTR)wfull;
        us_full.Length = (USHORT)(fl * 2);
        us_full.MaximumLength = (USHORT)((fl + 1) * 2);
    }
    memset(&us_pwd, 0, sizeof(us_pwd));
    if (wpwd) {
        us_pwd.Buffer = (PWSTR)wpwd;
        us_pwd.Length = (USHORT)(pl * 2);
        us_pwd.MaximumLength = (USHORT)((pl + 1) * 2);
    }
    r2 = pFilter(&us_acc, wfull ? &us_full : NULL, &us_pwd, set_flag ? TRUE : FALSE);
    printf("PasswordFilter(set=%d, account=%s) -> %s\n", set_flag, account, r2 ? "TRUE (accept)" : "FALSE (reject)");
    printf("note: real LSASS runs as SYSTEM; run this elevated so the pipe DACL admits you.\n");
    printf("note: if ADpassSvc is not running the filter fails open (TRUE by design).\n");
    rc = r2 ? 0 : 2;

done:
    if (wpwd) {
        memset(wpwd, 0, pl * 2);
        free(wpwd);
    }
    free(wacc);
    free(wfull);
    free(wpath);
    if (mod)
        FreeLibrary(mod);
    return rc;
}

#endif

#ifdef _WIN32
static int cmd_mockserver(void)
{
    HANDLE pipe;
    DWORD avail = 0;
    int i;

    pipe = CreateNamedPipeW(ADPASS_PIPE_NAME_W, PIPE_ACCESS_DUPLEX,
                            PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    if (pipe == INVALID_HANDLE_VALUE) {
        printf("CreateNamedPipe failed (error %lu)\n", (unsigned long)GetLastError());
        return 1;
    }
    printf("Impostor pipe '%ls' created (server process: harness.exe).\n", ADPASS_PIPE_NAME_W);
    printf("Waiting for a client (e.g. 'harness dll ...') to connect...\n");
    if (!ConnectNamedPipe(pipe, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
        printf("ConnectNamedPipe failed (error %lu)\n", (unsigned long)GetLastError());
        CloseHandle(pipe);
        return 1;
    }
    printf("Client connected. Waiting up to 5 seconds for data...\n");
    for (i = 0; i < 50; i++) {
        if (PeekNamedPipe(pipe, NULL, 0, NULL, &avail, NULL) && avail > 0)
            break;
        Sleep(100);
    }
    if (avail > 0)
        printf("DEFENSE FAILED: client sent %lu bytes to an impostor server!\n", (unsigned long)avail);
    else
        printf("OK: client sent nothing - server identity check works.\n");
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    return 0;
}

#endif

static void test_sid_host(void)
{
    adp_sid a, b;

    if (adp_sid_from_string("S-1-5-21-100-200-300-512", &a) != 0) {
        check(0, "sid parse");
        return;
    }
    if (adp_sid_from_string("S-1-5-21-100-200-300-513", &b) != 0) {
        check(0, "sid parse 2");
        adp_sid_free(&a);
        return;
    }
    check(a.len == 8 + 4 * 5, "sid len");
    check(!adp_sid_equal(&a, &b), "sid unequal");
    check(adp_sid_equal(&a, &a), "sid self-equal");
    adp_sid_free(&a);
    adp_sid_free(&b);
    check(a.bytes == NULL, "sid cleared after free");
}

static void selftest(void)
{
    printf("[proto]\n"); fflush(stdout);
    test_proto();
    printf("[util]\n"); fflush(stdout);
    test_util();
    printf("[sid]\n"); fflush(stdout);
    test_sid_host();
    printf("[rex]\n"); fflush(stdout);
    test_rex();
    printf("[dsl]\n"); fflush(stdout);
    test_dsl();
    if (g_fails == 0)
        printf("SELFTEST OK\n");
    else
        printf("SELFTEST FAILURES: %d\n", g_fails);
    exit(g_fails != 0);
}

static int real_main(int argc, char **argv)
{

    if (argc < 2) {
        printf("usage:\n"
               "  harness selftest\n"
               "  harness regex <pattern> <string> [nocase]\n"
               "  harness rule <condition>\n"
               "  harness eval <condition> [--dn D] [--groups S1,S2] [--pwd P] [--account A]\n"
               "                   [--fullname F] [--guidmap G=D;...] [--patterns G:P=V;...] [--domain <SID>]\n"
#ifdef _WIN32
               "  harness validate <account> <fullname> <password> [set|change]\n"
               "  harness dll <account> <fullname> <password> [set|change] [--dll <path>]\n"
               "  harness stop\n"
#ifdef _WIN32
               "  harness mockserver  (impostor pipe to verify the DLL server check)\n"
#endif

#endif
        );
        return 2;
    }
    if (strcmp(argv[1], "selftest") == 0) {
        selftest();
        return 0;
    }
    if (strcmp(argv[1], "regex") == 0) {
        char err[128];
        rex_t *r;
        if (argc < 4)
            return 2;
        r = rex_compile(argv[2], (argc > 4 && strcmp(argv[4], "nocase") == 0) ? REX_NOCASE : 0, err, sizeof(err));
        if (!r) {
            printf("compile error: %s\n", err);
            return 1;
        }
        printf("%s\n", rex_search(r, argv[3], (int)strlen(argv[3])) ? "MATCH" : "NO-MATCH");
        rex_free(r);
        return 0;
    }
    if (strcmp(argv[1], "rule") == 0) {
        char err[128];
        if (argc < 3)
            return 2;
        if (adp_parse_condition(argv[2], err, sizeof(err))) {
            printf("OK\n");
            return 0;
        }
        printf("ERROR: %s\n", err);
        return 1;
    }
    if (strcmp(argv[1], "eval") == 0) {
        char err[128];
        adp_node *ast;
        adp_eval_ctx ctx;
        adp_sid sids[16];
        int nsids = 0, i;
        const char *dn = NULL, *pwd = NULL, *groups = NULL, *account = NULL, *fullname = NULL;
        const char *domain_sid = "S-1-5-21-100-200-300";
        static struct { const char *g; const char *d; } guidmap[32];
        static struct { const char *grp, *pat, *val; } pats[32];
        int nguid = 0, npat = 0;

        if (argc < 3)
            return 2;
        for (i = 3; i + 1 < argc; i += 2) {
            if (strcmp(argv[i], "--dn") == 0) dn = argv[i + 1];
            else if (strcmp(argv[i], "--groups") == 0) groups = argv[i + 1];
            else if (strcmp(argv[i], "--pwd") == 0) pwd = argv[i + 1];
            else if (strcmp(argv[i], "--account") == 0) account = argv[i + 1];
            else if (strcmp(argv[i], "--fullname") == 0) fullname = argv[i + 1];
            else if (strcmp(argv[i], "--guidmap") == 0) {
                char *s = strdup(argv[i + 1]), *p, *next;
                for (p = s; p && nguid < 31; p = next) {
                    char *eq;
                    next = strchr(p, ';');
                    if (next)
                        *next++ = 0;
                    eq = strchr(p, '=');
                    if (eq) {
                        *eq = 0;
                        guidmap[nguid].g = p;
                        guidmap[nguid].d = eq + 1;
                        nguid++;
                    }
                }
                guidmap[nguid].g = NULL;
            } else if (strcmp(argv[i], "--domain") == 0)
                domain_sid = argv[i + 1];
            else if (strcmp(argv[i], "--patterns") == 0) {
                char *s = strdup(argv[i + 1]), *p, *next;
                for (p = s; p && npat < 31; p = next) {
                    char *eq, *col;
                    next = strchr(p, ';');
                    if (next)
                        *next++ = 0;
                    col = strchr(p, ':');
                    eq = col ? strchr(col, '=') : NULL;
                    if (col && eq) {
                        *col = 0;
                        *eq = 0;
                        pats[npat].grp = p;
                        pats[npat].pat = col + 1;
                        pats[npat].val = eq + 1;
                        npat++;
                    }
                }
                pats[npat].grp = NULL;
            }
        }
        adp_set_group_alias_resolver(test_alias_resolver, (void *)domain_sid);
        ast = adp_parse_condition(argv[2], err, sizeof(err));
        if (!ast) {
            printf("ERROR: %s\n", err);
            return 1;
        }
        if (groups && *groups) {
            char buf[1024], *p;
            snprintf(buf, sizeof(buf), "%s", groups);
            for (p = strtok(buf, ","); p && nsids < 16; p = strtok(NULL, ","))
                if (adp_sid_from_string(p, &sids[nsids]) == 0)
                    nsids++;
        }
        memset(&ctx, 0, sizeof(ctx));
        ctx.dn = dn;
        ctx.parent_dn = dn ? adp_dn_parent(dn) : NULL;
        ctx.groups = sids;
        ctx.ngroups = nsids;
        ctx.account = account;
        ctx.fullname = fullname;
        ctx.password = pwd;
        ctx.resolve_guid = test_guidmap_resolve;
        ctx.notlike = test_notlike;
        ctx.user = nguid ? (void *)guidmap : (void *)pats;
        {
            adp_rule *rules = NULL;
            const adp_rule *sel;
            int result;
            if (adp_rules_add(&rules, "01", 10, ast) != 0)
                return 1;
            sel = adp_rule_select(rules, &ctx);
            result = sel ? adp_rule_evaluate(sel, &ctx) : -1;
            printf("%s (%s)\n", result == 1 ? "TRUE" : result == 0 ? "FALSE" : "NO-RULE", ctx.reason);
            adp_rules_free(rules);
        }
        while (nsids > 0)
            adp_sid_free(&sids[--nsids]);
        return 0;
    }
#ifdef _WIN32
    if (strcmp(argv[1], "validate") == 0) {
        if (argc < 5) {
            printf("usage: harness validate <account> <fullname> <password> [set|change]\n");
            return 2;
        }
        return cmd_validate(argv[2], argc > 3 ? argv[3] : "", argc > 4 ? argv[4] : "",
                            argc > 5 && strcmp(argv[5], "set") == 0);
    }
    if (strcmp(argv[1], "dll") == 0) {
        const char *dll_path = "dastsPwdFilter.dll";
        int i, drop = 0;
        char *args[8];
        int n = 0;
        if (argc < 4) {
            printf("usage: harness dll <account> <fullname> <password> [set|change] [--dll <path>]\n");
            return 2;
        }
        for (i = 2; i < argc; i++) {
            if (drop) {
                dll_path = argv[i];
                drop = 0;
                continue;
            }
            if (strcmp(argv[i], "--dll") == 0) {
                drop = 1;
                continue;
            }
            if (n < 8)
                args[n++] = argv[i];
        }
        return cmd_dll(dll_path, n > 0 ? args[0] : "", n > 1 ? args[1] : "",
                       n > 2 ? args[2] : "", n > 3 && strcmp(args[3], "set") == 0);
    }
    if (strcmp(argv[1], "stop") == 0)
        return cmd_stop();
    if (strcmp(argv[1], "mockserver") == 0)
        return cmd_mockserver();
#endif
    printf("unknown mode %s\n", argv[1]);
    return 2;
}

#ifdef _WIN32
int wmain(int argc, wchar_t **wargv)
{
    char **argv = (char **)calloc((size_t)argc + 1, sizeof(char *));
    int rc, i;

    if (!argv)
        return 2;
    for (i = 0; i < argc; i++)
        argv[i] = utf8_from_wide(wargv[i]);
    rc = real_main(argc, argv);
    for (i = 0; i < argc; i++)
        free(argv[i]);
    free(argv);
    return rc;
}
#else
int main(int argc, char **argv)
{
    return real_main(argc, argv);
}
#endif

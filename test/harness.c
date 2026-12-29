#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../common/protocol.h"
#include "../common/rex.h"
#include "../common/util.h"
#include "../common/pwdstrength.h"

#ifdef _WIN32
#include <windows.h>
#include <lm.h>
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
        { "[^A-Za-z0-9]", "abc", 0, 0 },
        { "[^A-Za-z0-9]", "aA0", 0, 0 },
        { "[^A-Za-z0-9]", "uhuUHUuhuUHU7890", 0, 0 },
        { "[^A-Za-z0-9]", "0000000000000000", 0, 0 },
        { "[^A-Za-z0-9]", "ab!", 0, 1 },
        { "[^A-Za-z0-9]", "a b", 0, 1 },
        { "[A-Za-z0-9]", "aA0", 0, 1 },
        { "[A-Za-z0-9]", "###", 0, 0 },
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

static int test_ou_resolve(void *user, const char *name, const char **guid_out)
{
    struct { const char *n; const char *g; } *map = (void *)user;
    int i;

    if (!map)
        return -1;
    for (i = 0; map[i].n; i++) {
        if (adp_ci_eq(map[i].n, name)) {
            *guid_out = map[i].g;
            return 0;
        }
    }
    return -1;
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
        if (adp_rules_add(&rules, "01", 10, ast) == NULL) {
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
    static struct { const char *n, *g; } oumap[] = {
        { "IT-OU", "{a1b2c3d4-0000-0000-0000-000000000002}" },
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
    adp_set_guid_resolver(test_ou_resolve, (void *)oumap);
    check(adp_parse_condition("IsLocatedIn(\"IT-OU\")", NULL, 0) != NULL, "known OU name resolves");
    check(adp_parse_condition("IsLocatedIn(\"NoSuchOU\")", NULL, 0) == NULL, "unknown OU name rejected");
    check(adp_parse_condition("IsLocatedIn(\"{a1b2c3d4-0000-0000-0000-000000000002}\")", NULL, 0) != NULL, "plain GUID accepted");
    check(adp_parse_condition("IsLocatedIn(\"not-a-guid\")", NULL, 0) == NULL, "invalid GUID rejected");
    test_eval("IsLocatedBelow(\"IT-OU\")",
              "CN=jdoe,OU=IT,OU=Corp,DC=corp,DC=local", "x", NULL, "x", guidmap, NULL, 1);
    test_eval("IsLocatedIn(\"IT-OU\")",
              "CN=jdoe,OU=IT,OU=Corp,DC=corp,DC=local", "x", NULL, "x", guidmap, NULL, 1);
    test_eval("IsLocatedIn(\"IT-OU\")",
              "CN=jdoe,OU=Sales,OU=Corp,DC=corp,DC=local", "x", NULL, "x", guidmap, NULL, 0);
    adp_set_guid_resolver(test_ou_resolve, (void *)NULL);
    check(adp_parse_condition("IsLocatedIn(\"IT-OU\")", NULL, 0) == NULL, "unresolved OU name rejected without map");
    adp_set_guid_resolver(test_ou_resolve, (void *)oumap);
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
    test_eval("PwdMinBits(60)", "CN=x,DC=c", "uu HH uu HH uu", NULL, "x", NULL, NULL, 0);
    test_eval("PwdMinBits(60)", "CN=x,DC=c", "Das ist ein echter Satz!", NULL, "x", NULL, NULL, 1);
    test_eval("PwdMinBits(60)", "CN=x,DC=c", "Xy2%9qL#mZ8wR@5t", NULL, "x", NULL, NULL, 1);
    test_eval("PwdMinBits(0)", "CN=x,DC=c", "", NULL, "x", NULL, NULL, 1);
    test_eval("IsMemberOf(\"S-1-5-21-100-200-300-512\") AND PwdMinBits(200)", "CN=x,DC=c", "Xy2%9qL#mZ8wR@5t", adm, "x", NULL, NULL, 0);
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
    {
        adp_node *ast = adp_parse_condition("IsLocatedIn(\" {a1b2c3d4-0000-0000-0000-000000000002}\")", NULL, 0);
        adp_rule *rules = NULL;
        const adp_rule *sel;
        adp_eval_ctx ctx;
        char dn[] = "CN=jdoe,OU=IT,OU=Corp,DC=corp,DC=local";
        int result;

        check(ast != NULL, "leading space GUID trimmed and resolved");
        if (ast) {
            memset(&ctx, 0, sizeof(ctx));
            ctx.dn = dn;
            ctx.parent_dn = adp_dn_parent(dn);
            ctx.password = "x";
            ctx.resolve_guid = test_guidmap_resolve;
            ctx.user = (void *)guidmap;
            adp_rules_add(&rules, "01", 1, ast);
            sel = adp_rule_select(rules, &ctx);
            result = sel ? adp_rule_evaluate(sel, &ctx) : -1;
            check(result == 1, "trimmed GUID evaluates");
            adp_rules_free(rules);
        }
    }
    {
        adp_rule *rules = NULL;
        adp_node *a1 = adp_parse_condition("PwdMinLen(1)", NULL, 0);
        adp_node *a2 = adp_parse_condition("PwdMinLen(2)", NULL, 0);
        adp_node *a3 = adp_parse_condition("PwdMinLen(3)", NULL, 0);
        adp_eval_ctx ctx;
        const adp_rule *sel;

        check(adp_rules_add(&rules, "01", 10, a1) != NULL, "rules_add 1");
        check(adp_rules_add(&rules, "02", 30, a2) != NULL, "rules_add 2");
        check(adp_rules_add(&rules, "03", 20, a3) != NULL, "rules_add 3");
        check(rules && adp_ci_eq(rules->id, "02") && rules->next && adp_ci_eq(rules->next->id, "03"),
              "rules sorted by weight desc");
        memset(&ctx, 0, sizeof(ctx));
        ctx.dn = "";
        ctx.password = "abcd";
        sel = adp_rule_select(rules, &ctx);
        check(sel && adp_ci_eq(sel->id, "02"), "max weight wins");
        adp_rules_free(rules);
    }
    {
        adp_rule *rules = NULL;
        adp_node *a1 = adp_parse_condition("PwdMinLen(1)", NULL, 0);
        adp_node *a2 = adp_parse_condition("PwdMinLen(1)", NULL, 0);
        adp_eval_ctx ctx;
        const adp_rule *sel;

        adp_rules_add(&rules, "01", 5, a1);
        adp_rules_add(&rules, "02", 5, a2);
        memset(&ctx, 0, sizeof(ctx));
        ctx.dn = "";
        ctx.password = "x";
        sel = adp_rule_select(rules, &ctx);
        check(sel && adp_ci_eq(sel->id, "01"), "tie -> lower subkey number");
        check(strstr(ctx.reason, "equal weight") != NULL, "tie reason recorded");
        adp_rules_free(rules);
    }
}

static void put32_self(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static int u16_is(const uint16_t *s, const char *ascii)
{
    size_t i;

    for (i = 0; ; i++) {
        if (s[i] != (uint16_t)(unsigned char)ascii[i])
            return 0;
        if (!ascii[i])
            return 1;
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
    out[0] ^= 0xFF;
    check(adp_frame_header_check(out, out_len, &hdr) == 0, "header check ok");

    out[4] ^= 0xFF;
    check(adp_frame_header_check(out, out_len, &hdr) != 0, "bad version rejected");
    out[4] ^= 0xFF;
    out[8] = 9;
    check(adp_frame_header_check(out, out_len, &hdr) != 0, "unknown msgtype rejected");
    out[8] = (uint8_t)ADPASS_MSG_VALIDATE;
    out[28] = 0xFF;
    out[29] = 0xFF;
    check(adp_frame_header_check(out, out_len, &hdr) != 0, "oversize payload_len rejected");
    out[28] = 10;
    out[29] = 0;
    out[16] = 0;
    check(adp_frame_header_check(out, out_len, &hdr) != 0, "length sum mismatch rejected");
    out[16] = 4;
    out[24] = 0;
    check(adp_frame_header_check(out, out_len, &hdr) != 0, "pwd_len mismatch rejected");
    out[24] = 3;
    check(adp_frame_header_check(out, 31, &hdr) != 0, "short buffer rejected");
    {
        uint8_t big[ADPASS_HEADER_SIZE + 8];
        memset(big, 0, sizeof(big));
        put32_self(big, ADPASS_MAGIC);
        put32_self(big + 4, ADPASS_VERSION);
        put32_self(big + 8, ADPASS_MSG_VALIDATE);
        put32_self(big + 16, 4);
        put32_self(big + 24, 4);
        put32_self(big + 28, 8);
        check(adp_frame_parse(big, sizeof(big), &hdr, &payload, &payload_len) == 0, "max boundary ok");
        put32_self(big + 20, 4);
        check(adp_frame_parse(big, sizeof(big), &hdr, &payload, &payload_len) != 0, "payload overflow rejected");
    }
    {
        uint8_t odd[ADPASS_HEADER_SIZE + 4];
        memset(odd, 0, sizeof(odd));
        put32_self(odd, ADPASS_MAGIC);
        put32_self(odd + 4, ADPASS_VERSION);
        put32_self(odd + 8, ADPASS_MSG_VALIDATE);
        put32_self(odd + 16, 3);
        put32_self(odd + 28, 3);
        check(adp_frame_parse(odd, sizeof(odd), &hdr, &payload, &payload_len) == 0, "odd-length structurally ok");
    }

    {
        uint8_t pay[20];
        uint16_t *split = NULL, *acc = NULL, *full = NULL, *pwd = NULL;
        size_t i;

        for (i = 0; i < 3; i++) { pay[2 * i] = (uint8_t)("abc"[i]); pay[2 * i + 1] = 0; }
        for (i = 0; i < 4; i++) { pay[6 + 2 * i] = (uint8_t)("f.u."[i]); pay[7 + 2 * i] = 0; }
        for (i = 0; i < 3; i++) { pay[14 + 2 * i] = (uint8_t)("xyz"[i]); pay[15 + 2 * i] = 0; }
        check(adp_payload_split(pay, sizeof(pay), 6, 8, 6, &split, &acc, &full, &pwd) == 0, "split ok");
        check(split && acc && full && pwd, "split pointers set");
        check(u16_is(acc, "abc"), "split account");
        check(u16_is(full, "f.u."), "split fullname");
        check(u16_is(pwd, "xyz"), "split password");
        free(split);
    }
    {
        uint8_t pay[8];
        uint16_t *split = NULL, *acc = NULL, *full = NULL, *pwd = NULL;

        pay[0] = 'o'; pay[1] = 0; pay[2] = 'k'; pay[3] = 0;
        memset(pay + 4, 0, 4);
        check(adp_payload_split(pay, 8, 4, 0, 4, &split, &acc, &full, &pwd) == 0, "split empty fullname");
        check(u16_is(acc, "ok"), "split empty fullname account");
        check(full == NULL, "empty fullname -> NULL");
        check(pwd && u16_is(pwd, ""), "empty password -> empty string");
        free(split);
    }
    {
        uint16_t *split = NULL, *acc = NULL, *full = NULL, *pwd = NULL;

        check(adp_payload_split(NULL, 0, 0, 0, 0, &split, &acc, &full, &pwd) == 0, "split empty payload");
        check(split && acc && u16_is(acc, ""), "split empty payload account");
        check(full == NULL && pwd == NULL, "split empty payload others NULL");
        free(split);
    }
    {
        uint16_t *split = NULL, *acc = NULL, *full = NULL, *pwd = NULL;
        uint8_t pay[6] = { 'a', 0, 'b', 0, 'c', 0 };

        check(adp_payload_split(pay, 6, 6, 0, 0, &split, &acc, &full, &pwd) == 0, "split account only");
        check(u16_is(acc, "abc"), "split account only value");
        check(full == NULL && pwd == NULL, "split account only others NULL");
        free(split);
        check(adp_payload_split(pay, 6, 5, 1, 0, &split, &acc, &full, &pwd) != 0, "split odd length rejected");
        check(split == NULL && acc == NULL, "split failure leaves NULL");
        check(adp_payload_split(pay, 6, 4, 0, 0, &split, &acc, &full, &pwd) != 0, "split sum mismatch rejected");
    }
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
    check(adp_guid_valid("{a1b2c3d4-0000-0000-0000-000000000001}"), "guid braces");
    check(adp_guid_valid("a1b2c3d4-0000-0000-0000-000000000001"), "guid bare");
    check(adp_guid_valid("A1B2C3D4-0000-0000-0000-000000000001"), "guid uppercase");
    check(!adp_guid_valid("a1b2c3d4-0000-0000-0000-00000000001"), "guid too short");
    check(!adp_guid_valid("a1b2c3d4-0000-0000-0000-0000000000011"), "guid too long");
    check(!adp_guid_valid("a1b2c3d4_0000-0000-0000-000000000001"), "guid bad char");
    check(!adp_guid_valid("a1b2c3d4-0000-0000-0000-00000000-001"), "guid 5 dashes");
    check(!adp_guid_valid("a1b2c3d40000000000000000000000001"), "guid no dashes");
    check(!adp_guid_valid(""), "guid empty");
    check(!adp_guid_valid(NULL), "guid null");
}

static int unique_exists(void *user, const char *name)
{
    static const char *taken[] = { "IT", "IT-1", "IT-2", "LongName", NULL };
    int i;

    (void)user;
    for (i = 0; taken[i]; i++)
        if (adp_ci_eq(taken[i], name))
            return 1;
    return 0;
}

static void test_unique_name(void)
{
    char out[64];

    adp_unique_name("Sales", unique_exists, NULL, out, sizeof(out));
    check(adp_ci_eq(out, "Sales"), "unique no collision");
    adp_unique_name("IT", unique_exists, NULL, out, sizeof(out));
    check(adp_ci_eq(out, "IT-3"), "unique first free suffix");
    adp_unique_name("it", unique_exists, NULL, out, sizeof(out));
    check(adp_ci_eq(out, "IT-3"), "unique case-insensitive");
    adp_unique_name("LongName", unique_exists, NULL, out, sizeof(out));
    check(adp_ci_eq(out, "LongName-1"), "unique new name after taken");
    adp_unique_name("LongName", unique_exists, NULL, out, 6);
    check(adp_ci_eq(out, "LongName") || adp_ci_eq(out, "LongN"), "unique cap respected");
    adp_unique_name("", unique_exists, NULL, out, sizeof(out));
    check(adp_ci_eq(out, ""), "unique empty base");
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

static int pipe_call_plain(const uint8_t *frame, uint32_t frame_len, uint32_t *verdict, uint32_t *err_out);
static HANDLE pipe_open_plain(void);

static int pipe_call_plain(const uint8_t *frame, uint32_t frame_len, uint32_t *verdict, uint32_t *err_out)
{
    HANDLE h;
    OVERLAPPED ov;
    DWORD n = 0;

    (void)err_out;
    h = pipe_open_plain();
    if (!h)
        return -1;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent) {
        CloseHandle(h);
        return -1;
    }
    if (!WriteFile(h, frame, frame_len, NULL, &ov)) {
        if (GetLastError() != ERROR_IO_PENDING ||
            !GetOverlappedResult(h, &ov, &n, TRUE)) {
            CloseHandle(ov.hEvent);
            CloseHandle(h);
            return -1;
        }
    }
    ResetEvent(ov.hEvent);
    n = 0;
    if (!ReadFile(h, verdict, sizeof(uint32_t), NULL, &ov)) {
        if (GetLastError() != ERROR_IO_PENDING ||
            !GetOverlappedResult(h, &ov, &n, TRUE)) {
            CloseHandle(ov.hEvent);
            CloseHandle(h);
            return -1;
        }
    }
    CloseHandle(ov.hEvent);
    CloseHandle(h);
    return 0;
}

static HANDLE pipe_open_plain(void);

static int pipe_call_any(const uint8_t *frame, uint32_t frame_len, uint32_t *verdict, uint32_t *err_out)
{
    /* Test bypass: ADPASS_TRUST_ANY_SERVER=1 skips the server identity check
       so the mock ruleserver (harness pipe server) can be used. The DLL's
       production path (adp_pipe_call) always enforces the check. */
    char v[8];
    if (GetEnvironmentVariableA("ADPASS_TRUST_ANY_SERVER", v, sizeof(v)) > 0 && v[0] != '0')
        return pipe_call_plain(frame, frame_len, verdict, err_out);
    return adp_pipe_call(frame, frame_len, verdict, err_out);
}

static int cmd_validate(const char *account, const char *fullname, const char *password, int set_flag)
{
    uint16_t *acc = NULL, *full = NULL, *pwd = NULL;
    size_t al = 0, fl = 0, pl = 0;
    uint32_t alen, flen, plen, payload_len, frame_len, verdict = 0, flags = 0, verr = 0;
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
    } else if (pipe_call_any(frame, frame_len, &verdict, &verr) != 0) {
        printf("pipe call failed (os_err=%lu; is ADpassSvc running?)\n", (unsigned long)verr);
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

static int cmd_stop(const char *token_arg)
{
    uint8_t frame[ADPASS_HEADER_SIZE + ADPASS_STOP_TOKEN_CHARS];
    uint32_t frame_len, verdict = 0;
    char token[128];

    if (token_arg && *token_arg) {
        snprintf(token, sizeof(token), "%s", token_arg);
    } else {
        printf("stop token: ");
        if (!fgets(token, sizeof(token), stdin))
            return 1;
        token[strcspn(token, "\r\n")] = 0;
    }
    {
        uint8_t payload[ADPASS_STOP_TOKEN_CHARS];
        memset(payload, 0, sizeof(payload));
        memcpy(payload, token, strlen(token) < ADPASS_STOP_TOKEN_CHARS ? strlen(token) : ADPASS_STOP_TOKEN_CHARS);
        if (adp_frame_build(ADPASS_MSG_STOP, 0, 0, 0, ADPASS_STOP_TOKEN_CHARS,
                            payload, ADPASS_STOP_TOKEN_CHARS, frame, sizeof(frame), &frame_len) != 0)
            return 1;
    }
    if (adp_pipe_call(frame, frame_len, &verdict, NULL) != 0) {
        printf("pipe call failed (is ADpassSvc running?)\n");
        return 1;
    }
    printf("stop message sent.\n");
    return 0;
}

static HANDLE pipe_open_plain(void)
{
    HANDLE h = CreateFileW(ADPASS_PIPE_NAME_W, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        printf("CONNECT-FAILED (error %lu)\n", (unsigned long)GetLastError());
        return NULL;
    }
    return h;
}

static int pipe_write_all(HANDLE h, const uint8_t *buf, DWORD len)
{
    OVERLAPPED ov;
    DWORD n = 0;
    int ok;

    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent)
        return 0;
    ok = WriteFile(h, buf, len, NULL, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING)
        ok = (WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0) &&
             GetOverlappedResult(h, &ov, &n, FALSE);
    CloseHandle(ov.hEvent);
    return ok;
}

static int pipe_try_read_verdict(HANDLE h, uint32_t *verdict)
{
    OVERLAPPED ov;
    DWORD n = 0;
    int ok;

    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent)
        return 0;
    ok = ReadFile(h, verdict, sizeof(uint32_t), NULL, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        DWORD w = WaitForSingleObject(ov.hEvent, 4000);
        if (w != WAIT_OBJECT_0) {
            CancelIoEx(h, &ov);
            CloseHandle(ov.hEvent);
            return 0;
        }
        ok = GetOverlappedResult(h, &ov, &n, FALSE);
    }
    CloseHandle(ov.hEvent);
    return ok && n == sizeof(uint32_t);
}

static int cmd_pipe_raw(const char *preset)
{
    HANDLE h;
    uint8_t buf[ADPASS_HEADER_SIZE + 128];
    uint32_t len = 0, verdict = 0xFFFFFFFFu;
    int got;

    memset(buf, 0, sizeof(buf));
    if (strcmp(preset, "badmagic") == 0) {
        put32_self(buf, 0xDEADBEEFu);
        put32_self(buf + 4, ADPASS_VERSION);
        put32_self(buf + 8, ADPASS_MSG_VALIDATE);
        len = ADPASS_HEADER_SIZE;
    } else if (strcmp(preset, "badversion") == 0) {
        put32_self(buf, ADPASS_MAGIC);
        put32_self(buf + 4, 2);
        put32_self(buf + 8, ADPASS_MSG_VALIDATE);
        len = ADPASS_HEADER_SIZE;
    } else if (strcmp(preset, "badmsgtype") == 0) {
        put32_self(buf, ADPASS_MAGIC);
        put32_self(buf + 4, ADPASS_VERSION);
        put32_self(buf + 8, 7);
        len = ADPASS_HEADER_SIZE;
    } else if (strcmp(preset, "hugepayload") == 0) {
        put32_self(buf, ADPASS_MAGIC);
        put32_self(buf + 4, ADPASS_VERSION);
        put32_self(buf + 8, ADPASS_MSG_VALIDATE);
        put32_self(buf + 28, 0xFFFFFFFFu);
        len = ADPASS_HEADER_SIZE;
    } else if (strcmp(preset, "sum-mismatch") == 0) {
        put32_self(buf, ADPASS_MAGIC);
        put32_self(buf + 4, ADPASS_VERSION);
        put32_self(buf + 8, ADPASS_MSG_VALIDATE);
        put32_self(buf + 16, 4);
        put32_self(buf + 28, 0);
        len = ADPASS_HEADER_SIZE;
    } else if (strcmp(preset, "oddlen") == 0) {
        put32_self(buf, ADPASS_MAGIC);
        put32_self(buf + 4, ADPASS_VERSION);
        put32_self(buf + 8, ADPASS_MSG_VALIDATE);
        put32_self(buf + 16, 3);
        put32_self(buf + 28, 3);
        memcpy(buf + ADPASS_HEADER_SIZE, "abc", 3);
        len = ADPASS_HEADER_SIZE + 3;
    } else if (strcmp(preset, "shortframe") == 0) {
        put32_self(buf, ADPASS_MAGIC);
        put32_self(buf + 4, ADPASS_VERSION);
        put32_self(buf + 8, ADPASS_MSG_VALIDATE);
        put32_self(buf + 16, 4);
        put32_self(buf + 28, 4);
        len = 20;
    } else if (strcmp(preset, "garbage") == 0) {
        memset(buf, 'A', 64);
        len = 64;
    } else if (strcmp(preset, "stop-badtoken") == 0) {
        put32_self(buf, ADPASS_MAGIC);
        put32_self(buf + 4, ADPASS_VERSION);
        put32_self(buf + 8, ADPASS_MSG_STOP);
        put32_self(buf + 28, ADPASS_STOP_TOKEN_CHARS);
        memset(buf + ADPASS_HEADER_SIZE, 'z', ADPASS_STOP_TOKEN_CHARS);
        len = ADPASS_HEADER_SIZE + ADPASS_STOP_TOKEN_CHARS;
    } else {
        printf("unknown raw preset '%s'\n", preset);
        return 2;
    }

    h = pipe_open_plain();
    if (!h)
        return 1;
    if (!pipe_write_all(h, buf, len)) {
        printf("raw %s: WRITE-FAILED (error %lu)\n", preset, (unsigned long)GetLastError());
        DisconnectNamedPipe(h);
        CloseHandle(h);
        return 1;
    }
    got = pipe_try_read_verdict(h, &verdict);
    if (got)
        printf("raw %s: REPLY verdict=%u\n", preset, (unsigned)verdict);
    else
        printf("raw %s: NO-REPLY (disconnected/timeout)\n", preset);
    FlushFileBuffers(h);
    DisconnectNamedPipe(h);
    CloseHandle(h);
    return got ? 1 : 0;
}

typedef struct {
    HANDLE pipe;
    HANDLE sem;
    int minlen;
    int delay_ms;
} rulesrv_job;

static void rulesrv_read_full(HANDLE h, uint8_t *buf, DWORD len)
{
    DWORD got = 0, n = 0;

    while (got < len && ReadFile(h, buf + got, len - got, &n, NULL) && n > 0)
        got += n;
}

static DWORD WINAPI rulesrv_client(LPVOID arg)
{
    rulesrv_job *j = (rulesrv_job *)arg;
    HANDLE ev;
    OVERLAPPED ov;
    uint8_t *frame;
    adp_frame_header hdr;
    const uint8_t *payload;
    uint32_t payload_len;
    uint32_t verdict;
    DWORD transferred = 0;

    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    frame = (uint8_t *)malloc(ADPASS_HEADER_SIZE + ADPASS_MAX_PAYLOAD);
    if (!ev || !frame) {
        if (ev) CloseHandle(ev);
        if (frame) free(frame);
        free(j);
        return 0;
    }

    if (WaitForSingleObject(j->sem, 2000) != WAIT_OBJECT_0) {
        verdict = ADPASS_VERDICT_BUSY;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        ResetEvent(ev);
        if (!WriteFile(j->pipe, &verdict, sizeof(verdict), NULL, &ov) && GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(j->pipe, &ov, &transferred, TRUE);
        goto out;
    }

    rulesrv_read_full(j->pipe, frame, ADPASS_HEADER_SIZE);
    if (adp_frame_header_check(frame, ADPASS_HEADER_SIZE, &hdr) != 0)
        goto release;
    rulesrv_read_full(j->pipe, frame + ADPASS_HEADER_SIZE, hdr.payload_len);
    if (adp_frame_parse(frame, ADPASS_HEADER_SIZE + hdr.payload_len, &hdr, &payload, &payload_len) != 0)
        goto release;
    if (hdr.msg_type == ADPASS_MSG_STOP) {
        goto release;
    }
    if ((hdr.account_len % 2) || (hdr.fullname_len % 2) || (hdr.pwd_len % 2))
        goto release;
    verdict = (hdr.pwd_len / 2 >= (uint32_t)j->minlen) ? ADPASS_VERDICT_ACCEPT : ADPASS_VERDICT_REJECT;
    if (j->delay_ms)
        Sleep(j->delay_ms);
    {
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        ResetEvent(ev);
        if (!WriteFile(j->pipe, &verdict, sizeof(verdict), NULL, &ov) && GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(j->pipe, &ov, &transferred, TRUE);
    }
release:
    ReleaseSemaphore(j->sem, 1, NULL);
out:
    FlushFileBuffers(j->pipe);
    DisconnectNamedPipe(j->pipe);
    CloseHandle(j->pipe);
    CloseHandle(ev);
    free(frame);
    free(j);
    return 0;
}

static int cmd_pipe_server(int minlen, int delay_ms, int maxclients)
{
    HANDLE pipes[2] = { NULL, NULL };
    HANDLE events[2] = { NULL, NULL };
    HANDLE sem;
    int i;

    sem = CreateSemaphoreW(NULL, maxclients, maxclients, NULL);
    if (!sem) {
        printf("CreateSemaphore failed\n");
        return 1;
    }
    printf("ruleserver listening on %ls (minlen=%d delay=%d maxclients=%d)\n",
           ADPASS_PIPE_NAME_W, minlen, delay_ms, maxclients);
    fflush(stdout);
    for (;;) {
        for (i = 0; i < 2; i++) {
            if (pipes[i])
                continue;
            pipes[i] = CreateNamedPipeW(ADPASS_PIPE_NAME_W, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                        PIPE_TYPE_BYTE | PIPE_WAIT, 2, 4096, 4096, 0, NULL);
            if (pipes[i] == INVALID_HANDLE_VALUE) {
                pipes[i] = NULL;
                continue;
            }
            events[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
            {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.hEvent = events[i];
                if (!ConnectNamedPipe(pipes[i], &ov) && GetLastError() != ERROR_IO_PENDING &&
                    GetLastError() != ERROR_PIPE_CONNECTED) {
                    CloseHandle(pipes[i]);
                    CloseHandle(events[i]);
                    pipes[i] = NULL;
                    events[i] = NULL;
                }
            }
        }
        WaitForMultipleObjects(2, events, FALSE, 10000);
        for (i = 0; i < 2; i++) {
            if (pipes[i] && events[i] && WaitForSingleObject(events[i], 0) == WAIT_OBJECT_0) {
                rulesrv_job *j = (rulesrv_job *)malloc(sizeof(rulesrv_job));
                CloseHandle(events[i]);
                if (j) {
                    j->pipe = pipes[i];
                    j->sem = sem;
                    j->minlen = minlen;
                    j->delay_ms = delay_ms;
                    if (!CreateThread(NULL, 0, rulesrv_client, j, 0, NULL))
                        free(j);
                }
                pipes[i] = NULL;
                events[i] = NULL;
            }
        }
    }
}

static int cmd_pipe(int argc, char **argv)
{
    if (argc < 3) {
        printf("usage: harness pipe validate <account> <fullname> <password> [set]\n"
               "       harness pipe raw <badmagic|badversion|badmsgtype|hugepayload|sum-mismatch|oddlen|shortframe|garbage|stop-badtoken>\n"
               "       harness pipe server <minlen> [delay_ms] [maxclients]\n");
        return 2;
    }
    if (strcmp(argv[2], "validate") == 0) {
        if (argc < 6)
            return 2;
        return cmd_validate(argv[3], argv[4], argv[5], argc > 6 && strcmp(argv[6], "set") == 0);
    }
    if (strcmp(argv[2], "raw") == 0) {
        if (argc < 4)
            return 2;
        return cmd_pipe_raw(argv[3]);
    }
    if (strcmp(argv[2], "server") == 0) {
        int minlen = argc > 3 ? atoi(argv[3]) : 8;
        int delay = argc > 4 ? atoi(argv[4]) : 0;
        int maxc = argc > 5 ? atoi(argv[5]) : 2;
        if (minlen < 0 || delay < 0 || maxc < 1 || maxc > 64)
            return 2;
        return cmd_pipe_server(minlen, delay, maxc);
    }
    printf("unknown pipe subcommand '%s'\n", argv[2]);
    return 2;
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

static void print_net_status(NET_API_STATUS nas)
{
    HMODULE h;
    wchar_t *buf = NULL;
    DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS |
                  FORMAT_MESSAGE_FROM_SYSTEM;
    DWORD n;
    char *msg;

    if (nas >= NERR_BASE && nas <= MAX_NERR) {
        h = LoadLibraryExW(L"netmsg.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
        if (h)
            flags |= FORMAT_MESSAGE_FROM_HMODULE;
    } else {
        h = NULL;
    }
    n = FormatMessageW(flags, h, nas, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                       (LPWSTR)&buf, 0, NULL);
    if (h)
        FreeLibrary(h);
    if (n && buf) {
        while (n > 0 && (buf[n - 1] == '\r' || buf[n - 1] == '\n'))
            n--;
        buf[n] = 0;
        msg = utf8_from_wide(buf);
        if (msg) {
            printf(" (%lu: %s)\n", (unsigned long)nas, msg);
            free(msg);
        }
        LocalFree(buf);
    } else {
        printf(" (%lu)\n", (unsigned long)nas);
    }
}

static int cmd_changepw(const char *account, const char *oldpw, const char *newpw)
{
    uint16_t *wacc = NULL, *wold = NULL, *wnew = NULL;
    size_t al = 0, ol = 0, nl = 0;
    NET_API_STATUS nas;
    int rc = 1;

    if (adp_utf8_to_utf16(account, strlen(account), &wacc, &al) != 0 || !wacc) {
        printf("account conversion failed\n");
        return 2;
    }
    if (adp_utf8_to_utf16(oldpw, strlen(oldpw), &wold, &ol) != 0 || !wold) {
        printf("old password conversion failed\n");
        goto done;
    }
    if (adp_utf8_to_utf16(newpw, strlen(newpw), &wnew, &nl) != 0 || !wnew) {
        printf("new password conversion failed\n");
        goto done;
    }
    nas = NetUserChangePassword(NULL, (LPCWSTR)wacc, (LPCWSTR)wold, (LPCWSTR)wnew);
    SecureZeroMemory(wold, ol * 2);
    SecureZeroMemory(wnew, nl * 2);
    if (nas == NERR_Success) {
        printf("password changed for %s\n", account);
        rc = 0;
        goto done;
    }
    printf("password change failed for %s", account);
    print_net_status(nas);
    if (nas == 86)
        printf("  -> wrong old password\n");
    else if (nas == 1324)
        printf("  -> rejected (filter rule, history, complexity or password age) -\n"
               "     see Application log, source ADpassSvc, for the rule reason\n");
    else if (nas == 5)
        printf("  -> access denied (caller may not change this account)\n");
    rc = 2;

done:
    if (wold) {
        SecureZeroMemory(wold, ol * 2);
        free(wold);
    }
    if (wnew) {
        SecureZeroMemory(wnew, nl * 2);
        free(wnew);
    }
    free(wacc);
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

static void test_pwdstrength(void)
{
    check(adp_pwd_bits("", 0) == 0, "bits empty");
    check(adp_pwd_bits("a", 1) > 0, "bits single char");
    check(adp_pwd_bits("uu HH uu HH uu", 14) == 38, "bits junk tokens");
    check(adp_pwd_bits("uuuu Hhhh uuuu hhhh uuuu", 24) == 0, "bits junk words 4x");
    check(adp_pwd_bits("aaaaaaaaaaaa", 12) == 0, "bits all same char");
    check(adp_pwd_bits("abcdefgh", 8) == 9, "bits alphabet sequence");
    check(adp_pwd_bits("qwertyuiop", 10) == 14, "bits keyboard row");
    check(adp_pwd_bits("yxcvbnm,9876", 12) == 36, "bits row + digit seq");
    check(adp_pwd_bits("1994!xYz", 8) == 46, "bits year penalty");
    check(adp_pwd_bits("Tr0ub4dour&3", 12) == 78, "bits leet-ish");
    check(adp_pwd_bits("Ganz!Normal8", 12) == 78, "bits normal 12");
    check(adp_pwd_bits("uhuABCabc1234!!!!", 17) == 72, "bits mixed 17");
    check(adp_pwd_bits("Xy2%9qL#mZ8wR@5t", 16) == 105, "bits random 16");
    check(adp_pwd_bits("correcthorsebatterystaple", 25) == 112, "bits long phrase");
    check(adp_pwd_bits("Das ist ein echter Satz!", 24) == 153, "bits sentence");
    check(adp_pwd_bits("korrekt pferd batterie schrauben lampe", 38) == 223, "bits passphrase");
    check(adp_pwd_bits("Password123!", 12) == 72, "bits common pattern");
    check(adp_pwd_bits(NULL, 0) == 0, "bits NULL");
}

static void selftest(void)
{
    printf("[proto]\n"); fflush(stdout);
    test_proto();
    printf("[util]\n"); fflush(stdout);
    test_util();
    printf("[unique]\n"); fflush(stdout);
    test_unique_name();
    printf("[sid]\n"); fflush(stdout);
    test_sid_host();
    printf("[rex]\n"); fflush(stdout);
    test_rex();
    printf("[bits]\n"); fflush(stdout);
    test_pwdstrength();
    printf("[dsl]\n"); fflush(stdout);
    test_dsl();
    if (g_fails == 0)
        printf("SELFTEST OK\n");
    else
        printf("SELFTEST FAILURES: %d\n", g_fails);
    exit(g_fails != 0);
}

#ifdef _WIN32
typedef struct {
    int id;
    HWND found;
} gui_hit_find;

static BOOL CALLBACK gui_hit_find_control(HWND h, LPARAM lp)
{
    gui_hit_find *find = (gui_hit_find *)lp;

    if (GetDlgCtrlID(h) == find->id) {
        find->found = h;
        return FALSE;
    }
    return TRUE;
}

static int cmd_gui_hit_test(int id)
{
    HWND mainwnd = FindWindowW(NULL, L"madeByDast ADpass - registry editor");
    gui_hit_find find;
    RECT r;
    POINT p;
    HWND hit;
    char cls[64] = "";
    int hit_id = 0;

    if (!mainwnd) {
        printf("GUI HIT FAIL: main window not found\n");
        return 1;
    }
    find.id = id;
    find.found = NULL;
    EnumChildWindows(mainwnd, gui_hit_find_control, (LPARAM)&find);
    if (!find.found || !IsWindowVisible(find.found)) {
        printf("GUI HIT FAIL: control %d not found or not visible\n", id);
        return 1;
    }
    GetWindowRect(find.found, &r);
    p.x = (r.left + r.right) / 2;
    p.y = (r.top + r.bottom) / 2;
    hit = WindowFromPoint(p);
    if (hit) {
        hit_id = GetDlgCtrlID(hit);
        GetClassNameA(hit, cls, sizeof(cls));
    }
    if (hit != find.found) {
        printf("GUI HIT FAIL: control %d covered by id=%d class=%s\n", id, hit_id, cls);
        return 1;
    }
    printf("GUI HIT OK id=%d\n", id);
    return 0;
}
#endif

static int real_main(int argc, char **argv)
{

    if (argc < 2) {
        printf("usage:\n"
               "  harness selftest\n"
               "  harness regex <pattern> <string> [nocase]\n"
               "  harness rule <condition>\n"
                "  harness eval <condition> [--dn D] [--groups S1,S2] [--pwd P] [--account A]\n"
                "                   [--fullname F] [--guidmap G=D;...] [--oumap N=G;...]\n"
                "                   [--patterns G:P=V;...] [--domain <SID>]\n"
#ifdef _WIN32
                "  harness validate <account> <fullname> <password> [set|change]\n"
                "  harness changepw <account> <old password> <new password>\n"
                "  harness dll <account> <fullname> <password> [set|change] [--dll <path>]\n"
               "  harness pipe validate <account> <fullname> <password> [set]\n"
               "  harness pipe raw <badmagic|badversion|badmsgtype|hugepayload|sum-mismatch|oddlen|shortframe|garbage|stop-badtoken>\n"
               "  harness pipe server <minlen> [delay_ms] [maxclients]\n"
               "  harness stop [token]\n"
#ifdef _WIN32
               "  harness mockserver  (impostor pipe to verify the DLL server check)\n"
               "  harness gui-hit-test <control-id>\n"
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
        static struct { const char *n; const char *g; } oumap[32];
        static struct { const char *grp, *pat, *val; } pats[32];
        int nguid = 0, nou = 0, npat = 0;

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
            } else if (strcmp(argv[i], "--oumap") == 0) {
                char *s = strdup(argv[i + 1]), *p, *next;
                for (p = s; p && nou < 31; p = next) {
                    char *eq;
                    next = strchr(p, ';');
                    if (next)
                        *next++ = 0;
                    eq = strchr(p, '=');
                    if (eq) {
                        *eq = 0;
                        oumap[nou].n = p;
                        oumap[nou].g = eq + 1;
                        nou++;
                    }
                }
                oumap[nou].n = NULL;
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
        adp_set_guid_resolver(nou ? test_ou_resolve : NULL, (void *)oumap);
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
            if (adp_rules_add(&rules, "01", 10, ast) == NULL)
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
    if (strcmp(argv[1], "changepw") == 0) {
        if (argc < 5) {
            printf("usage: harness changepw <account> <old password> <new password>\n"
                   "       must run on the target machine (DC); changes via NetUserChangePassword\n"
                   "       and therefore pass the real LSASS password filter\n");
            return 2;
        }
        return cmd_changepw(argv[2], argv[3], argv[4]);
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
        return cmd_stop(argc > 2 ? argv[2] : NULL);
    if (strcmp(argv[1], "pipe") == 0)
        return cmd_pipe(argc, argv);
    if (strcmp(argv[1], "mockserver") == 0)
        return cmd_mockserver();
    if (strcmp(argv[1], "gui-hit-test") == 0) {
        if (argc < 3)
            return 2;
        return cmd_gui_hit_test((int)strtol(argv[2], NULL, 10));
    }
#endif
    printf("unknown mode %s\n", argv[1]);
    return 2;
}

#ifdef _WIN32
int wmain(int argc, wchar_t **wargv)
{
    char **argv = (char **)calloc((size_t)argc + 1, sizeof(char *));
    int rc, i;

    SetConsoleOutputCP(CP_UTF8);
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

#include "rules.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../common/util.h"
#include "../common/pwdstrength.h"

#define ADP_MAX_TOKEN 64

typedef enum {
    T_END,
    T_LP,
    T_RP,
    T_AND,
    T_OR,
    T_NOT,
    T_FUNC,
    T_NUM,
    T_STR,
    T_ERR
} tok_kind;

typedef struct {
    tok_kind kind;
    char text[ADP_MAX_TOKEN];
    uint32_t num;
    int pos;
} token;

typedef struct {
    const char *src;
    int pos;
    token tok;
    char err[128];
    int failed;
} P;

static void perr(P *p, const char *msg)
{
    if (!p->failed) {
        p->failed = 1;
        snprintf(p->err, sizeof(p->err), "%s at position %d", msg, p->pos);
    }
}

static int ci_cmp_n(const char *a, const char *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb + 32);
        if (ca != cb)
            return ca < cb ? -1 : 1;
    }
    return 0;
}

static const char *func_names[] = {
    "IsMemberOf", "IsLocatedIn", "IsLocatedBelow", "PwdMatch",
    "PwdNotMatch", "PwdMinLen", "PwdMinBits", "NotLike", "NameNotIn"
};

static void next_token(P *p)
{
    int c;

    while ((c = p->src[p->pos]) == ' ' || c == '\t' || c == '\r' || c == '\n')
        p->pos++;
    p->tok.pos = p->pos;
    c = p->src[p->pos];
    if (c == '\0') {
        p->tok.kind = T_END;
        return;
    }
    if (c == '(') {
        p->pos++;
        p->tok.kind = T_LP;
        return;
    }
    if (c == ')') {
        p->pos++;
        p->tok.kind = T_RP;
        return;
    }
    if (c >= '0' && c <= '9') {
        uint32_t v = 0;
        int n = 0;
        while (p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            v = v * 10u + (uint32_t)(p->src[p->pos] - '0');
            p->pos++;
            if (++n > 9) {
                perr(p, "number too long");
                p->tok.kind = T_ERR;
                return;
            }
        }
        p->tok.kind = T_NUM;
        p->tok.num = v;
        return;
    }
    if (c == '"') {
        int n = 0;
        p->pos++;
        while (p->src[p->pos] != '\0' && p->src[p->pos] != '"') {
            char ch = p->src[p->pos];
            if (ch == '\\' && (p->src[p->pos + 1] == '"' || p->src[p->pos + 1] == '\\')) {
                p->pos++;
                ch = p->src[p->pos];
            }
            if (n < ADP_MAX_TOKEN - 1)
                p->tok.text[n++] = ch;
            p->pos++;
        }
        if (p->src[p->pos] != '"') {
            perr(p, "unterminated string");
            p->tok.kind = T_ERR;
            return;
        }
        p->pos++;
        p->tok.text[n] = '\0';
        p->tok.kind = T_STR;
        return;
    }
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
        int n = 0;
        while (((p->src[p->pos] >= 'A' && p->src[p->pos] <= 'Z') ||
                (p->src[p->pos] >= 'a' && p->src[p->pos] <= 'z') ||
                (p->src[p->pos] >= '0' && p->src[p->pos] <= '9') ||
                p->src[p->pos] == '_') && n < ADP_MAX_TOKEN - 1) {
            p->tok.text[n++] = p->src[p->pos++];
        }
        p->tok.text[n] = '\0';
        if (ci_cmp_n(p->tok.text, "AND", 4) == 0)
            p->tok.kind = T_AND;
        else if (ci_cmp_n(p->tok.text, "OR", 3) == 0)
            p->tok.kind = T_OR;
        else if (ci_cmp_n(p->tok.text, "NOT", 4) == 0)
            p->tok.kind = T_NOT;
        else {
            int i;
            p->tok.kind = T_FUNC;
            for (i = 0; i < (int)(sizeof(func_names) / sizeof(func_names[0])); i++) {
                if (adp_ci_eq(p->tok.text, func_names[i])) {
                    snprintf(p->tok.text, ADP_MAX_TOKEN, "%s", func_names[i]);
                    break;
                }
            }
        }
        return;
    }
    perr(p, "unexpected character");
    p->tok.kind = T_ERR;
}

static adp_node *node_new(int kind)
{
    adp_node *n = (adp_node *)calloc(1, sizeof(adp_node));

    if (n)
        n->kind = kind;
    return n;
}

void adp_node_free(adp_node *n)
{
    if (!n)
        return;
    adp_node_free(n->l);
    adp_node_free(n->r);
    adp_node_free(n->next);
    free(n->str);
    rex_free(n->re);
    adp_sid_free(&n->sid);
    free(n);
}

static int func_arg_kind(int func)
{
    switch (func) {
    case ADP_F_ISMEMBEROF:
    case ADP_F_ISLOCATEDIN:
    case ADP_F_ISLOCATEDBELOW:
    case ADP_F_PWDMATCH:
    case ADP_F_PWDNOTMATCH:
    case ADP_F_NOTLIKE:
    case ADP_F_NAMENOTIN:
        return 1;
    case ADP_F_PWDMINLEN:
    case ADP_F_PWDMINBITS:
        return 2;
    default:
        return 0;
    }
}

static int (*g_group_alias_resolver)(void *user, const char *alias, adp_sid *out) = NULL;
static void *g_group_alias_user = NULL;

void adp_set_group_alias_resolver(int (*fn)(void *user, const char *alias, adp_sid *out), void *user)
{
    g_group_alias_resolver = fn;
    g_group_alias_user = user;
}

static int (*g_guid_resolver)(void *user, const char *name, const char **guid_out) = NULL;
static void *g_guid_resolver_user = NULL;

void adp_set_guid_resolver(int (*fn)(void *user, const char *name, const char **guid_out), void *user)
{
    g_guid_resolver = fn;
    g_guid_resolver_user = user;
}

static adp_node *p_expr(P *p);

static adp_node *p_primary(P *p)
{
    adp_node *n;
    int i, nf = (int)(sizeof(func_names) / sizeof(func_names[0]));

    if (p->tok.kind == T_LP) {
        next_token(p);
        n = p_expr(p);
        if (!n)
            return NULL;
        if (p->tok.kind != T_RP) {
            perr(p, "expected ')'");
            adp_node_free(n);
            return NULL;
        }
        next_token(p);
        return n;
    }
    if (p->tok.kind != T_FUNC) {
        perr(p, "expected function or '('");
        return NULL;
    }
    for (i = 0; i < nf; i++)
        if (strcmp(p->tok.text, func_names[i]) == 0)
            break;
    n = node_new(ADP_N_FUNC);
    if (!n) {
        perr(p, "out of memory");
        return NULL;
    }
    n->func = i;
    next_token(p);
    if (p->tok.kind != T_LP) {
        perr(p, "expected '(' after function name");
        adp_node_free(n);
        return NULL;
    }
    next_token(p);
    if (func_arg_kind(n->func) == 1) {
        if (p->tok.kind != T_STR) {
            perr(p, "expected string argument");
            adp_node_free(n);
            return NULL;
        }
        n->str = strdup(p->tok.text);
        if (!n->str) {
            perr(p, "out of memory");
            adp_node_free(n);
            return NULL;
        }
    } else {
        if (p->tok.kind != T_NUM) {
            perr(p, "expected number argument");
            adp_node_free(n);
            return NULL;
        }
        n->num = p->tok.num;
    }
    next_token(p);
    if (p->tok.kind != T_RP) {
        perr(p, "expected ')'");
        adp_node_free(n);
        return NULL;
    }
    next_token(p);

    switch (n->func) {
    case ADP_F_ISMEMBEROF:
        if (adp_sid_from_string(n->str, &n->sid) != 0) {
            int resolved = 0;
            memset(&n->sid, 0, sizeof(adp_sid));
            if (g_group_alias_resolver &&
                g_group_alias_resolver(g_group_alias_user, n->str, &n->sid) == 0)
                resolved = 1;
            if (!resolved) {
                snprintf(p->err, sizeof(p->err), "invalid SID or unknown group alias '%.60s' at position %d", n->str, p->tok.pos);
                p->failed = 1;
                adp_node_free(n);
                return NULL;
            }
        }
        break;
    case ADP_F_PWDMATCH:
    case ADP_F_PWDNOTMATCH: {
        char rerr[128];
        n->re = rex_compile(n->str, 0, rerr, sizeof(rerr));
        if (!n->re) {
            snprintf(p->err, sizeof(p->err), "bad regex '%.60s': %.40s", n->str, rerr);
            p->failed = 1;
            adp_node_free(n);
            return NULL;
        }
        break;
    }
    case ADP_F_ISLOCATEDIN:
    case ADP_F_ISLOCATEDBELOW: {
        const char *s = n->str;
        int k = 0;
        while (s[k] == ' ')
            k++;
        if (adp_guid_valid(s + k)) {
            if (k > 0) {
                char *t = strdup(s + k);
                if (!t) {
                    perr(p, "out of memory");
                    adp_node_free(n);
                    return NULL;
                }
                free(n->str);
                n->str = t;
            }
            break;
        }
        {
            const char *guid = NULL;
            if (g_guid_resolver &&
                g_guid_resolver(g_guid_resolver_user, n->str, &guid) == 0 && guid) {
                free(n->str);
                n->str = strdup(guid);
                if (!n->str) {
                    perr(p, "out of memory");
                    adp_node_free(n);
                    return NULL;
                }
            } else {
                snprintf(p->err, sizeof(p->err),
                         "invalid GUID or unknown OU name '%.40s' at position %d", n->str, p->tok.pos);
                p->failed = 1;
                adp_node_free(n);
                return NULL;
            }
        }
        break;
    }
    default:
        break;
    }
    return n;
}

static adp_node *p_unary(P *p)
{
    if (p->tok.kind == T_NOT) {
        adp_node *n, *c;
        next_token(p);
        c = p_unary(p);
        if (!c)
            return NULL;
        n = node_new(ADP_N_NOT);
        if (!n) {
            adp_node_free(c);
            perr(p, "out of memory");
            return NULL;
        }
        n->l = c;
        return n;
    }
    return p_primary(p);
}

static adp_node *p_and(P *p)
{
    adp_node *l = p_unary(p);

    if (!l)
        return NULL;
    while (p->tok.kind == T_AND) {
        adp_node *n, *r;
        next_token(p);
        r = p_unary(p);
        if (!r) {
            adp_node_free(l);
            return NULL;
        }
        n = node_new(ADP_N_AND);
        if (!n) {
            adp_node_free(l);
            adp_node_free(r);
            perr(p, "out of memory");
            return NULL;
        }
        n->l = l;
        n->r = r;
        l = n;
    }
    return l;
}

static adp_node *p_expr(P *p)
{
    adp_node *l = p_and(p);

    if (!l)
        return NULL;
    while (p->tok.kind == T_OR) {
        adp_node *n, *r;
        next_token(p);
        r = p_and(p);
        if (!r) {
            adp_node_free(l);
            return NULL;
        }
        n = node_new(ADP_N_OR);
        if (!n) {
            adp_node_free(l);
            adp_node_free(r);
            perr(p, "out of memory");
            return NULL;
        }
        n->l = l;
        n->r = r;
        l = n;
    }
    return l;
}

adp_node *adp_parse_condition(const char *expr, char *err, int err_sz)
{
    P p;
    adp_node *n;

    if (err && err_sz > 0)
        err[0] = '\0';
    if (!expr || !*expr)
        return NULL;
    p.src = expr;
    p.pos = 0;
    p.failed = 0;
    p.err[0] = '\0';
    next_token(&p);
    n = p_expr(&p);
    if (!n) {
        if (err && err_sz > 0)
            snprintf(err, (size_t)err_sz, "%s", p.err[0] ? p.err : "parse error");
        return NULL;
    }
    if (p.tok.kind != T_END) {
        if (err && err_sz > 0)
            snprintf(err, (size_t)err_sz, "unexpected trailing input at position %d", p.tok.pos);
        adp_node_free(n);
        return NULL;
    }
    return n;
}

static int eval_func(adp_node *n, adp_eval_ctx *ctx, int account_only, int *result)
{
    const char *s;

    switch (n->func) {
    case ADP_F_ISMEMBEROF: {
        int i;
        for (i = 0; i < ctx->ngroups; i++) {
            if (adp_sid_equal(&n->sid, &ctx->groups[i])) {
                *result = 1;
                return 0;
            }
        }
        *result = 0;
        if (!account_only)
            snprintf(ctx->reason, ADP_MAX_REASON, "IsMemberOf(%s)", n->str);
        return 0;
    }
    case ADP_F_ISLOCATEDIN:
    case ADP_F_ISLOCATEDBELOW: {
        const char *dn = NULL;
        if (ctx->resolve_guid && ctx->resolve_guid(ctx->user, n->str, &dn) == 0 && dn) {
            if (n->func == ADP_F_ISLOCATEDIN) {
                *result = ctx->parent_dn ? adp_ci_eq(ctx->parent_dn, dn) : 0;
            } else {
                *result = adp_dn_endswith(ctx->dn ? ctx->dn : "", dn);
            }
        } else {
            *result = 0;
            if (!account_only)
                snprintf(ctx->reason, ADP_MAX_REASON, "%s(%s) unresolvable", func_names[n->func], n->str);
            return 0;
        }
        if (!*result && !account_only)
            snprintf(ctx->reason, ADP_MAX_REASON, "%s(%s)", func_names[n->func], n->str);
        return 0;
    }
    case ADP_F_PWDMATCH:
        if (account_only) {
            *result = 1;
            return 0;
        }
        *result = rex_search(n->re, ctx->password ? ctx->password : "", ctx->password ? (int)strlen(ctx->password) : 0);
        if (!*result)
            snprintf(ctx->reason, ADP_MAX_REASON, "PwdMatch(%s)", n->str);
        return 0;
    case ADP_F_PWDNOTMATCH:
        if (account_only) {
            *result = 1;
            return 0;
        }
        *result = !rex_search(n->re, ctx->password ? ctx->password : "", ctx->password ? (int)strlen(ctx->password) : 0);
        if (!*result)
            snprintf(ctx->reason, ADP_MAX_REASON, "PwdNotMatch(%s)", n->str);
        return 0;
    case ADP_F_PWDMINLEN:
        if (account_only) {
            *result = 1;
            return 0;
        }
        *result = ctx->password && strlen(ctx->password) >= n->num;
        if (!*result)
            snprintf(ctx->reason, ADP_MAX_REASON, "PwdMinLen(%u)", (unsigned)n->num);
        return 0;
    case ADP_F_PWDMINBITS:
        if (account_only) {
            *result = 1;
            return 0;
        }
        *result = ctx->password && adp_pwd_bits(ctx->password, strlen(ctx->password)) >= n->num;
        if (!*result)
            snprintf(ctx->reason, ADP_MAX_REASON, "PwdMinBits(%u)", (unsigned)n->num);
        return 0;
    case ADP_F_NOTLIKE: {
        const char *matched = NULL;
        if (account_only) {
            *result = 1;
            return 0;
        }
        *result = 1;
        if (ctx->notlike) {
            int r = ctx->notlike(ctx->user, n->str, ctx->password, &matched);
            if (r != 0) {
                *result = 0;
                snprintf(ctx->reason, ADP_MAX_REASON, "NotLike(%s%s%s)", n->str,
                         matched ? "/" : "", matched ? matched : "");
            }
        }
        return 0;
    }
    case ADP_F_NAMENOTIN:
        if (account_only) {
            *result = 1;
            return 0;
        }
        s = (n->str && adp_ci_eq(n->str, "fullname")) ? ctx->fullname : ctx->account;
        *result = 1;
        if (s && strlen(s) >= 3 && adp_contains_ci(ctx->password ? ctx->password : "", s)) {
            *result = 0;
            snprintf(ctx->reason, ADP_MAX_REASON, "NameNotIn(%s)", n->str);
        }
        return 0;
    default:
        *result = 0;
        return -1;
    }
}

static int eval_node(adp_node *n, adp_eval_ctx *ctx, int account_only, int *result)
{
    int rl, rr;

    switch (n->kind) {
    case ADP_N_AND:
        if (eval_node(n->l, ctx, account_only, &rl) != 0)
            return -1;
        if (!rl) {
            *result = 0;
            return 0;
        }
        if (eval_node(n->r, ctx, account_only, &rr) != 0)
            return -1;
        *result = rr;
        return 0;
    case ADP_N_OR:
        if (eval_node(n->l, ctx, account_only, &rl) != 0)
            return -1;
        if (rl) {
            *result = 1;
            return 0;
        }
        if (eval_node(n->r, ctx, account_only, &rr) != 0)
            return -1;
        *result = rr;
        return 0;
    case ADP_N_NOT:
        if (eval_node(n->l, ctx, account_only, &rl) != 0)
            return -1;
        *result = !rl;
        if (!*result && !account_only)
            {
                char tmp[ADP_MAX_REASON];
                snprintf(tmp, sizeof(tmp), "%s", ctx->reason);
                snprintf(ctx->reason, ADP_MAX_REASON, "NOT(%.240s)", tmp);
            }
        return 0;
    case ADP_N_FUNC:
        return eval_func(n, ctx, account_only, result);
    default:
        return -1;
    }
}

void adp_rules_free(adp_rule *rules)
{
    while (rules) {
        adp_rule *next = rules->next;
        adp_node_free(rules->cond);
        free(rules);
        rules = next;
    }
}

adp_rule *adp_rules_add(adp_rule **rules, const char *id, uint32_t weight, adp_node *cond)
{
    adp_rule *r, *cur, *prev = NULL;

    if (!rules || !id || !cond)
        return NULL;
    r = (adp_rule *)calloc(1, sizeof(adp_rule));
    if (!r)
        return NULL;
    snprintf(r->id, sizeof(r->id), "%s", id);
    r->weight = weight;
    r->cond = cond;
    for (cur = *rules; cur; prev = cur, cur = cur->next) {
        if (cur->weight < weight)
            break;
    }
    if (prev)
        prev->next = r;
    else
        *rules = r;
    r->next = cur;
    return r;
}

const adp_rule *adp_rule_select(const adp_rule *rules, adp_eval_ctx *ctx)
{
    const adp_rule *r, *best = NULL;
    int result;

    for (r = rules; r; r = r->next) {
        if (eval_node(r->cond, ctx, 1, &result) != 0)
            continue;
        if (!result)
            continue;
        if (!best) {
            best = r;
        } else if (r->weight == best->weight) {
            snprintf(ctx->reason, ADP_MAX_REASON,
                     "equal weight %u: rules %s and %s", (unsigned)r->weight, best->id, r->id);
        }
    }
    return best;
}

int adp_rule_evaluate(const adp_rule *rule, adp_eval_ctx *ctx)
{
    int result = 0;

    ctx->reason[0] = '\0';
    if (!rule)
        return 0;
    if (eval_node(rule->cond, ctx, 0, &result) != 0)
        return 0;
    return result;
}

int adp_rule_account_match(const adp_rule *rule, adp_eval_ctx *ctx)
{
    int result = 0;

    if (!rule)
        return 0;
    if (eval_node(rule->cond, ctx, 1, &result) != 0)
        return 0;
    return result;
}

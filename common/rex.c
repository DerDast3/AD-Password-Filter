#include "rex.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REX_MAX_PROG 16384
#define REX_MAX_CLASS_RANGES 128
#define REX_MAX_DEPTH 100000
#define REX_MAX_STEPS 2000000u
#define REX_MAX_REPEAT 4096

enum { I_CHAR, I_ANY, I_CLASS, I_SPLIT, I_JMP, I_BOL, I_EOL, I_MATCH };
#define INSTR_WORDS 3

enum { A_CHAR, A_ANY, A_CLASS, A_CAT, A_ALT, A_QUEST, A_STAR, A_PLUS, A_REP, A_BOL, A_EOL };

typedef struct anode {
    int kind;
    uint32_t cp;
    int cls;
    uint32_t min, max;
    struct anode *a, *b, *next;
} anode;

typedef struct {
    uint32_t lo, hi;
} rex_range;

struct rex {
    uint32_t *prog;
    int nprog;
    int cap;
    rex_range *ranges;
    int nranges;
    int *cls_off;
    int *cls_cnt;
    int ncls;
    int anchored;
    int nocase;
};

typedef struct {
    uint32_t *pat;
    int n, i;
    rex_t *r;
    char *err;
    int err_sz;
    int failed;
} P;

static void perr(P *p, const char *msg)
{
    if (!p->failed) {
        p->failed = 1;
        if (p->err && p->err_sz > 0)
            snprintf(p->err, (size_t)p->err_sz, "%s at position %d", msg, p->i);
    }
}

static uint32_t cp_lower(uint32_t c)
{
    if (c >= 'A' && c <= 'Z')
        return c + 32;
    if (c >= 0xC0 && c <= 0xDE && c != 0xD7)
        return c + 32;
    return c;
}

static uint32_t cp_upper(uint32_t c)
{
    if (c >= 'a' && c <= 'z')
        return c - 32;
    if (c >= 0xE0 && c <= 0xFE && c != 0xF7)
        return c - 32;
    return c;
}

static int utf8_next(const char *s, int len, int *pos, uint32_t *cp)
{
    unsigned char c;
    int i = *pos, n, k;
    uint32_t v;

    if (i >= len)
        return 0;
    c = (unsigned char)s[i];
    if (c < 0x80) {
        *cp = c;
        *pos = i + 1;
        return 1;
    }
    if ((c & 0xE0) == 0xC0) { n = 2; v = c & 0x1F; }
    else if ((c & 0xF0) == 0xE0) { n = 3; v = c & 0x0F; }
    else if ((c & 0xF8) == 0xF0) { n = 4; v = c & 0x07; }
    else { *cp = 0xFFFD; *pos = i + 1; return 1; }
    if (i + n > len) {
        *cp = 0xFFFD;
        *pos = i + 1;
        return 1;
    }
    for (k = 1; k < n; k++) {
        unsigned char cc = (unsigned char)s[i + k];
        if ((cc & 0xC0) != 0x80) {
            *cp = 0xFFFD;
            *pos = i + 1;
            return 1;
        }
        v = (v << 6) | (cc & 0x3F);
    }
    if ((n == 2 && v < 0x80) || (n == 3 && v < 0x800) || (n == 4 && v < 0x10000) || v > 0x10FFFF)
        v = 0xFFFD;
    *cp = v;
    *pos = i + n;
    return 1;
}

static uint32_t *decode_utf8(const char *s, int len, int *out_n)
{
    uint32_t *cps;
    int pos = 0, n = 0;
    int cap = len + 1;

    cps = (uint32_t *)malloc((size_t)cap * sizeof(uint32_t));
    if (!cps)
        return NULL;
    while (utf8_next(s, len, &pos, &cps[n]))
        n++;
    *out_n = n;
    return cps;
}

static int class_add_range(P *p, uint32_t lo, uint32_t hi)
{
    rex_t *r = p->r;

    if (lo > hi)
        return 0;
    if (r->nranges >= REX_MAX_CLASS_RANGES) {
        perr(p, "character class too complex");
        return -1;
    }
    r->ranges[r->nranges].lo = lo;
    r->ranges[r->nranges].hi = hi;
    r->nranges++;
    return 0;
}

static void class_complement(P *p, int start)
{
    rex_t *r = p->r;
    rex_range tmp[REX_MAX_CLASS_RANGES];
    int n = r->nranges - start, i, j, cnt = 0;
    uint32_t next = 0;

    if (n <= 0)
        return;
    memcpy(tmp, r->ranges + start, (size_t)n * sizeof(rex_range));
    /* the complement walk below requires SORTED ranges - the caller adds
       class members in arbitrary order ([A-Za-z0-9]: A-Z, a-z, 0-9) and an
       unsorted pass silently swallowed out-of-order ranges, making negated
       classes match characters they exclude (digits passed [^A-Za-z0-9]) */
    for (i = 1; i < n; i++) {
        rex_range key = tmp[i];
        for (j = i - 1; j >= 0 && tmp[j].lo > key.lo; j--)
            tmp[j + 1] = tmp[j];
        tmp[j + 1] = key;
    }
    r->nranges = start;
    for (i = 0; i < n && cnt < REX_MAX_CLASS_RANGES - 1; i++) {
        if (tmp[i].lo > next)
            class_add_range(p, next, tmp[i].lo - 1);
        if (tmp[i].hi + 1 > next)
            next = tmp[i].hi + 1;
        if (next > 0x10FFFF)
            break;
    }
    if (next <= 0x10FFFF && cnt < REX_MAX_CLASS_RANGES - 1)
        class_add_range(p, next, 0x10FFFF);
}

static int is_meta(int c)
{
    return c == '^' || c == '$' || c == '.' || c == '[' || c == ']' || c == '(' ||
           c == ')' || c == '|' || c == '*' || c == '+' || c == '?' || c == '{' || c == '}';
}

static int hex_val(uint32_t c)
{
    if (c >= '0' && c <= '9')
        return (int)(c - '0');
    if (c >= 'a' && c <= 'f')
        return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F')
        return (int)(c - 'A' + 10);
    return -1;
}

static int peek(P *p)
{
    return p->i < p->n ? (int)p->pat[p->i] : -1;
}

static int getc_(P *p)
{
    int c = peek(p);

    if (c >= 0)
        p->i++;
    return c;
}

static void add_class_class(P *p, int which)
{
    switch (which) {
    case 'd':
        class_add_range(p, '0', '9');
        break;
    case 's':
        class_add_range(p, 0x09, 0x0D);
        class_add_range(p, ' ', ' ');
        break;
    case 'w':
        class_add_range(p, 'a', 'z');
        class_add_range(p, 'A', 'Z');
        class_add_range(p, '0', '9');
        class_add_range(p, '_', '_');
        break;
    default:
        break;
    }
}

static anode *p_alt(P *p);

static anode *node_new(P *p, int kind)
{
    anode *n = (anode *)calloc(1, sizeof(anode));

    if (!n) {
        perr(p, "out of memory");
        return NULL;
    }
    n->kind = kind;
    return n;
}

static int parse_escape_cp(P *p, uint32_t *cp)
{
    int c = getc_(p);

    if (c < 0) {
        perr(p, "trailing backslash");
        return -1;
    }
    switch (c) {
    case 'n':
        *cp = '\n';
        return 0;
    case 'r':
        *cp = '\r';
        return 0;
    case 't':
        *cp = '\t';
        return 0;
    case 'x': {
        int v = 0, k, d;
        for (k = 0; k < 2; k++) {
            d = hex_val((uint32_t)peek(p));
            if (d < 0)
                break;
            getc_(p);
            v = v * 16 + d;
        }
        if (k == 0) {
            perr(p, "bad \\x escape");
            return -1;
        }
        *cp = (uint32_t)v;
        return 0;
    }
    case 'u': {
        int v = 0, k, d;
        for (k = 0; k < 4; k++) {
            d = hex_val((uint32_t)peek(p));
            if (d < 0)
                break;
            getc_(p);
            v = v * 16 + d;
        }
        if (k != 4) {
            perr(p, "bad \\u escape");
            return -1;
        }
        *cp = (uint32_t)v;
        return 0;
    }
    default:
        *cp = (uint32_t)c;
        return 0;
    }
}

static int parse_class(P *p)
{
    rex_t *r = p->r;
    int neg = 0, start, c;
    int first = 1;

    getc_(p);
    start = r->nranges;
    if (peek(p) == '^') {
        getc_(p);
        neg = 1;
    }
    for (;;) {
        uint32_t lo, hi;
        anode *tmp;

        c = peek(p);
        if (c < 0) {
            perr(p, "unterminated character class");
            return -1;
        }
        if (c == ']' && !first) {
            getc_(p);
            break;
        }
        first = 0;
        if (c == '\\' && p->i + 1 < p->n) {
            int e = (int)p->pat[p->i + 1];
            if (e == 'd' || e == 's' || e == 'w' || e == 'D' || e == 'S' || e == 'W') {
                getc_(p);
                getc_(p);
                if (e >= 'A' && e <= 'Z') {
                    int save = r->nranges;
                    add_class_class(p, e + 32);
                    class_complement(p, save);
                } else {
                    add_class_class(p, e);
                }
                continue;
            }
            {
                uint32_t cp;
                getc_(p);
                if (parse_escape_cp(p, &cp) != 0)
                    return -1;
                lo = cp;
            }
        } else {
            getc_(p);
            lo = (uint32_t)c;
        }
        if (peek(p) == '-' && p->i + 1 < p->n && p->pat[p->i + 1] != (uint32_t)']') {
            getc_(p);
            if (peek(p) == '\\') {
                uint32_t cp;
                getc_(p);
                if (parse_escape_cp(p, &cp) != 0)
                    return -1;
                hi = cp;
            } else {
                int hc = getc_(p);
                if (hc < 0) {
                    perr(p, "unterminated character class");
                    return -1;
                }
                hi = (uint32_t)hc;
            }
        } else {
            hi = lo;
        }
        if (lo > hi) {
            uint32_t t = lo;
            lo = hi;
            hi = t;
        }
        if (class_add_range(p, lo, hi) != 0)
            return -1;
        (void)tmp;
    }
    if (neg)
        class_complement(p, start);
    return 0;
}

static anode *p_atom(P *p)
{
    int c = peek(p);
    anode *n;

    if (c < 0) {
        perr(p, "unexpected end of pattern");
        return NULL;
    }
    if (c == '(') {
        getc_(p);
        n = p_alt(p);
        if (!n)
            return NULL;
        if (getc_(p) != ')') {
            perr(p, "missing ')'");
            return NULL;
        }
        return n;
    }
    if (c == '[') {
        int save = p->r->nranges;
        if (parse_class(p) != 0)
            return NULL;
        n = node_new(p, A_CLASS);
        if (!n)
            return NULL;
        n->cls = save;
        return n;
    }
    if (c == '.') {
        getc_(p);
        return node_new(p, A_ANY);
    }
    if (c == '^') {
        getc_(p);
        return node_new(p, A_BOL);
    }
    if (c == '$') {
        getc_(p);
        return node_new(p, A_EOL);
    }
    if (c == '\\' && p->i + 1 < p->n) {
        int e = (int)p->pat[p->i + 1];
        if (e == 'd' || e == 's' || e == 'w' || e == 'D' || e == 'S' || e == 'W') {
            int save;
            getc_(p);
            getc_(p);
            save = p->r->nranges;
            if (e >= 'A' && e <= 'Z') {
                add_class_class(p, e + 32);
                class_complement(p, save);
            } else {
                add_class_class(p, e);
            }
            n = node_new(p, A_CLASS);
            if (!n)
                return NULL;
            n->cls = save;
            return n;
        }
        {
            uint32_t cp;
            getc_(p);
            if (parse_escape_cp(p, &cp) != 0)
                return NULL;
            n = node_new(p, A_CHAR);
            if (!n)
                return NULL;
            n->cp = cp;
            return n;
        }
    }
    if (is_meta(c)) {
        perr(p, "unexpected meta character");
        return NULL;
    }
    getc_(p);
    n = node_new(p, A_CHAR);
    if (!n)
        return NULL;
    n->cp = (uint32_t)c;
    return n;
}

static anode *p_repeat(P *p)
{
    anode *a = p_atom(p), *n;

    if (!a)
        return NULL;
    switch (peek(p)) {
    case '*':
        getc_(p);
        n = node_new(p, A_STAR);
        if (!n)
            return NULL;
        n->a = a;
        return n;
    case '+':
        getc_(p);
        n = node_new(p, A_PLUS);
        if (!n)
            return NULL;
        n->a = a;
        return n;
    case '?':
        getc_(p);
        n = node_new(p, A_QUEST);
        if (!n)
            return NULL;
        n->a = a;
        return n;
    case '{': {
        uint32_t min = 0, max = 0;
        int has_min = 0, has_comma = 0, has_max = 0, save;

        save = p->i;
        getc_(p);
        while (peek(p) >= '0' && peek(p) <= '9') {
            min = min * 10 + (uint32_t)(getc_(p) - '0');
            has_min = 1;
            if (min > REX_MAX_REPEAT) {
                perr(p, "repetition count too large");
                return NULL;
            }
        }
        if (peek(p) == ',') {
            getc_(p);
            has_comma = 1;
            while (peek(p) >= '0' && peek(p) <= '9') {
                max = max * 10 + (uint32_t)(getc_(p) - '0');
                has_max = 1;
                if (max > REX_MAX_REPEAT) {
                    perr(p, "repetition count too large");
                    return NULL;
                }
            }
        }
        if (getc_(p) != '}' || (!has_min && !has_comma)) {
            p->i = save;
            return a;
        }
        if (!has_comma) {
            max = min;
        } else if (!has_max) {
            if (!has_min) {
                p->i = save;
                return a;
            }
            max = 0xFFFFFFFFu;
        }
        if (min > max) {
            perr(p, "invalid repetition range");
            return NULL;
        }
        n = node_new(p, A_REP);
        if (!n)
            return NULL;
        n->a = a;
        n->min = min;
        n->max = max;
        return n;
    }
    default:
        return a;
    }
}

static anode *p_concat(P *p)
{
    anode *head = NULL, *tail = NULL;

    for (;;) {
        int c = peek(p);
        anode *a;

        if (c < 0 || c == '|' || c == ')')
            break;
        a = p_repeat(p);
        if (!a)
            return NULL;
        if (!head) {
            head = tail = a;
        } else {
            tail->next = a;
            tail = a;
        }
    }
    if (!head)
        return node_new(p, A_CAT);
    {
        anode *n = node_new(p, A_CAT);
        if (!n)
            return NULL;
        n->a = head;
        return n;
    }
}

static anode *p_alt(P *p)
{
    anode *l = p_concat(p), *n;

    if (!l)
        return NULL;
    if (peek(p) != '|')
        return l;
    getc_(p);
    n = node_new(p, A_ALT);
    if (!n)
        return NULL;
    n->a = l;
    n->b = p_alt(p);
    if (!n->b)
        return NULL;
    return n;
}

static int emit(P *p, int op, uint32_t a, uint32_t b)
{
    rex_t *r = p->r;
    int pc;

    if (r->nprog + INSTR_WORDS > REX_MAX_PROG * INSTR_WORDS) {
        perr(p, "program too large");
        return -1;
    }
    pc = r->nprog;
    r->prog[r->nprog] = (uint32_t)op;
    r->prog[r->nprog + 1] = a;
    r->prog[r->nprog + 2] = b;
    r->nprog += INSTR_WORDS;
    return pc;
}

static int ast_empty(const anode *n)
{
    return n == NULL || (n->kind == A_CAT && n->a == NULL);
}

static int cg(P *p, anode *n)
{
    if (p->failed)
        return -1;
    switch (n->kind) {
    case A_CHAR:
        return emit(p, I_CHAR, n->cp, 0) < 0 ? -1 : 0;
    case A_ANY:
        return emit(p, I_ANY, 0, 0) < 0 ? -1 : 0;
    case A_CLASS:
        return emit(p, I_CLASS, (uint32_t)n->cls, 0) < 0 ? -1 : 0;
    case A_BOL:
        return emit(p, I_BOL, 0, 0) < 0 ? -1 : 0;
    case A_EOL:
        return emit(p, I_EOL, 0, 0) < 0 ? -1 : 0;
    case A_CAT: {
        anode *c;
        for (c = n->a; c; c = c->next)
            if (cg(p, c) != 0)
                return -1;
        return 0;
    }
    case A_ALT: {
        int sp, j;
        sp = emit(p, I_SPLIT, 0, 0);
        if (sp < 0)
            return -1;
        if (cg(p, n->a) != 0)
            return -1;
        j = emit(p, I_JMP, 0, 0);
        if (j < 0)
            return -1;
        p->r->prog[sp + 1] = (uint32_t)(3);
        p->r->prog[sp + 2] = (uint32_t)(j + INSTR_WORDS - sp);
        if (cg(p, n->b) != 0)
            return -1;
        p->r->prog[j + 1] = (uint32_t)(p->r->nprog - j);
        return 0;
    }
    case A_QUEST: {
        int sp = emit(p, I_SPLIT, 0, 0);
        if (sp < 0)
            return -1;
        if (cg(p, n->a) != 0)
            return -1;
        p->r->prog[sp + 1] = (uint32_t)(3);
        p->r->prog[sp + 2] = (uint32_t)(p->r->nprog - sp);
        return 0;
    }
    case A_STAR: {
        int sp, j;
        if (ast_empty(n->a))
            return 0;
        sp = emit(p, I_SPLIT, 0, 0);
        if (sp < 0)
            return -1;
        p->r->prog[sp + 1] = (uint32_t)(3);
        if (cg(p, n->a) != 0)
            return -1;
        j = emit(p, I_JMP, 0, 0);
        if (j < 0)
            return -1;
        p->r->prog[j + 1] = (uint32_t)(sp - j);
        p->r->prog[sp + 2] = (uint32_t)(p->r->nprog - sp);
        return 0;
    }
    case A_PLUS: {
        int body, sp;
        if (ast_empty(n->a))
            return 0;
        body = p->r->nprog;
        if (cg(p, n->a) != 0)
            return -1;
        sp = emit(p, I_SPLIT, 0, 0);
        if (sp < 0)
            return -1;
        p->r->prog[sp + 1] = (uint32_t)(body - sp);
        p->r->prog[sp + 2] = (uint32_t)(p->r->nprog - sp);
        return 0;
    }
    case A_REP: {
        uint32_t k;
        int sps[REX_MAX_REPEAT > 4096 ? 4096 : REX_MAX_REPEAT];
        int nsps = 0;

        for (k = 0; k < n->min; k++)
            if (cg(p, n->a) != 0)
                return -1;
        if (n->max == 0xFFFFFFFFu) {
            anode star;
            memset(&star, 0, sizeof(star));
            star.kind = A_STAR;
            star.a = n->a;
            return cg(p, &star);
        }
        if (ast_empty(n->a))
            return 0;
        for (k = n->min; k < n->max; k++) {
            int sp = emit(p, I_SPLIT, 0, 0);
            if (sp < 0)
                return -1;
            p->r->prog[sp + 1] = (uint32_t)(3);
            sps[nsps++] = sp;
            if (cg(p, n->a) != 0)
                return -1;
        }
        for (k = 0; k < (uint32_t)nsps; k++)
            p->r->prog[sps[k] + 2] = (uint32_t)(p->r->nprog - sps[k]);
        return 0;
    }
    default:
        perr(p, "internal error");
        return -1;
    }
}

static int class_match(const rex_t *r, int cls, uint32_t cp)
{
    int off = r->cls_off[cls], cnt = r->cls_cnt[cls], i;

    for (i = 0; i < cnt; i++) {
        if (cp >= r->ranges[off + i].lo && cp <= r->ranges[off + i].hi)
            return 1;
    }
    if (r->nocase) {
        uint32_t alt[2];
        int k, j;
        alt[0] = cp_lower(cp);
        alt[1] = cp_upper(cp);
        for (k = 0; k < 2; k++) {
            if (alt[k] == cp)
                continue;
            for (j = 0; j < cnt; j++) {
                if (alt[k] >= r->ranges[off + j].lo && alt[k] <= r->ranges[off + j].hi)
                    return 1;
            }
        }
    }
    return 0;
}

static int cp_eq(const rex_t *r, uint32_t a, uint32_t b)
{
    if (a == b)
        return 1;
    if (!r->nocase)
        return 0;
    return cp_lower(a) == cp_lower(b) || cp_upper(a) == cp_upper(b);
}

static int vm(const rex_t *r, int pc, const uint32_t *s, int len, int pos, int depth, uint64_t *steps)
{
    if (depth > REX_MAX_DEPTH)
        return -1;
    for (;;) {
        if (++(*steps) > REX_MAX_STEPS)
            return -1;
        switch (r->prog[pc]) {
        case I_CHAR:
            if (pos < len && cp_eq(r, s[pos], r->prog[pc + 1])) {
                pos++;
                pc += INSTR_WORDS;
                break;
            }
            return 0;
        case I_ANY:
            if (pos < len && s[pos] != (uint32_t)'\n') {
                pos++;
                pc += INSTR_WORDS;
                break;
            }
            return 0;
        case I_CLASS:
            if (pos < len && class_match(r, (int)r->prog[pc + 1], s[pos])) {
                pos++;
                pc += INSTR_WORDS;
                break;
            }
            return 0;
        case I_BOL:
            if (pos == 0) {
                pc += INSTR_WORDS;
                break;
            }
            return 0;
        case I_EOL:
            if (pos == len) {
                pc += INSTR_WORDS;
                break;
            }
            return 0;
        case I_SPLIT: {
            int r1 = vm(r, (int)(pc + r->prog[pc + 1]), s, len, pos, depth + 1, steps);
            if (r1 != 0)
                return r1;
            pc = (int)(pc + r->prog[pc + 2]);
            break;
        }
        case I_JMP:
            pc = (int)(pc + r->prog[pc + 1]);
            break;
        case I_MATCH:
            return 1;
        default:
            return -1;
        }
    }
}

void rex_free(rex_t *r)
{
    if (r) {
        free(r->prog);
        free(r->ranges);
        free(r->cls_off);
        free(r->cls_cnt);
        free(r);
    }
}

rex_t *rex_compile(const char *pattern, int flags, char *err, int err_sz)
{
    P p;
    rex_t *r;
    anode *ast;
    int npat = 0, i, clsn = 0;

    if (err && err_sz > 0)
        err[0] = '\0';
    r = (rex_t *)calloc(1, sizeof(rex_t));
    if (!r)
        return NULL;
    r->nocase = (flags & REX_NOCASE) ? 1 : 0;
    r->prog = (uint32_t *)malloc(sizeof(uint32_t) * 3 * REX_MAX_PROG);
    r->ranges = (rex_range *)malloc(sizeof(rex_range) * REX_MAX_CLASS_RANGES);
    if (!r->prog || !r->ranges) {
        rex_free(r);
        return NULL;
    }
    if (!pattern) {
        if (err && err_sz > 0)
            snprintf(err, (size_t)err_sz, "empty pattern");
        rex_free(r);
        return NULL;
    }
    p.pat = decode_utf8(pattern, (int)strlen(pattern), &npat);
    if (!p.pat) {
        if (err && err_sz > 0)
            snprintf(err, (size_t)err_sz, "out of memory");
        rex_free(r);
        return NULL;
    }
    p.n = npat;
    p.i = 0;
    p.r = r;
    p.err = err;
    p.err_sz = err_sz;
    p.failed = 0;

    ast = p_alt(&p);
    if (p.failed || !ast) {
        free(p.pat);
        rex_free(r);
        return NULL;
    }
    if (p.i != p.n) {
        perr(&p, "unexpected character");
        free(p.pat);
        rex_free(r);
        return NULL;
    }
    r->anchored = (p.n > 0 && p.pat[0] == '^') ? 1 : 0;
    if (cg(&p, ast) != 0 || emit(&p, I_MATCH, 0, 0) < 0) {
        free(p.pat);
        rex_free(r);
        return NULL;
    }
    for (i = 0; i < p.r->nprog; i += INSTR_WORDS)
        if (p.r->prog[i] == I_CLASS)
            clsn++;
    r->cls_off = (int *)malloc(sizeof(int) * (size_t)(clsn > 0 ? clsn : 1));
    r->cls_cnt = (int *)malloc(sizeof(int) * (size_t)(clsn > 0 ? clsn : 1));
    if (!r->cls_off || !r->cls_cnt) {
        free(p.pat);
        rex_free(r);
        return NULL;
    }
    clsn = 0;
    for (i = 0; i < p.r->nprog; i += INSTR_WORDS) {
        if (p.r->prog[i] == I_CLASS) {
            int off = (int)p.r->prog[i + 1];
            p.r->prog[i + 1] = (uint32_t)clsn;
            r->cls_off[clsn] = off;
            r->cls_cnt[clsn] = p.r->nranges - off;
            clsn++;
        }
    }
    free(p.pat);
    return r;
}

int rex_search(const rex_t *r, const char *buf, int buf_len)
{
    uint32_t *s;
    int n = 0, start;
    uint64_t steps = 0;
    int res = 0;

    if (!r || !buf || buf_len < 0)
        return 0;
    s = decode_utf8(buf, buf_len, &n);
    if (!s)
        return 0;
    if (r->anchored) {
        res = vm(r, 0, s, n, 0, 0, &steps);
        if (res < 0)
            res = 0;
    } else {
        for (start = 0; start <= n; start++) {
            res = vm(r, 0, s, n, start, 0, &steps);
            if (res != 0)
                break;
        }
        if (res < 0)
            res = 0;
    }
    free(s);
    return res;
}

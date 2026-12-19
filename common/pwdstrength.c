#include "pwdstrength.h"

#include <string.h>

static const uint32_t log2_pool_q88[16] = {
    0, 1291, 850, 1389, 1203, 1506, 1324, 1564,
    1203, 1506, 1324, 1564, 1459, 1641, 1524, 1682
};

static const char *const kb_rows[] = {
    "qwertzuiop", "qwertyuiop", "asdfghjkl", "yxcvbnm", "zxcvbnm"
};

static int is_lower(int c)
{
    return c >= 'a' && c <= 'z';
}

static int is_upper(int c)
{
    return c >= 'A' && c <= 'Z';
}

static int is_digit(int c)
{
    return c >= '0' && c <= '9';
}

static int same_class(int a, int b)
{
    return (is_lower(a) && is_lower(b)) || (is_upper(a) && is_upper(b)) ||
           (is_digit(a) && is_digit(b));
}

static int row_pos(const char *row, int c)
{
    int i;

    if (c >= 'A' && c <= 'Z')
        c += 32;
    for (i = 0; row[i]; i++)
        if (row[i] == c)
            return i;
    return -1;
}

static size_t run_len(const char *s, size_t rem)
{
    size_t k = 1;

    while (k < rem && s[k] == s[0])
        k++;
    return k;
}

static size_t seq_run_len(const char *s, size_t rem)
{
    size_t k;
    int asc, desc;

    if (rem < 2 || !same_class((unsigned char)s[0], (unsigned char)s[1]))
        return rem ? 1 : 0;
    asc = (unsigned char)s[1] == (unsigned char)s[0] + 1;
    desc = (unsigned char)s[1] == (unsigned char)s[0] - 1;
    if (!asc && !desc)
        return 1;
    k = 2;
    while (k < rem) {
        int diff = (unsigned char)s[k] - (unsigned char)s[k - 1];

        if (!same_class((unsigned char)s[k - 1], (unsigned char)s[k]))
            break;
        if ((asc && diff == 1) || (desc && diff == -1))
            k++;
        else
            break;
    }
    return k;
}

static size_t walk_run_len(const char *s, size_t rem, const char *row, int dir)
{
    size_t k = 1;
    int pos = row_pos(row, (unsigned char)s[0]);

    if (pos < 0)
        return 0;
    while (k < rem) {
        int c = (unsigned char)s[k];
        int next;

        if (c >= 'A' && c <= 'Z')
            c += 32;
        next = pos + dir * (int)k;
        if (next < 0 || row[next] == '\0' || row[next] != c)
            break;
        k++;
    }
    return k;
}

static uint32_t penalties(const char *s, size_t len, uint32_t bpc)
{
    uint32_t pen = 0, years = 0;
    size_t i, r, d;

    for (i = 0; i < len;) {
        size_t k = run_len(s + i, len - i);

        if (k >= 3)
            pen += (uint32_t)(k - 2) * bpc;
        i += k;
    }
    for (i = 0; i < len;) {
        size_t k = seq_run_len(s + i, len - i);

        if (k >= 3) {
            pen += (uint32_t)(k - 2) * bpc;
            i += k;
        } else {
            i++;
        }
    }
    for (i = 0; i < len;) {
        size_t best = 0;

        for (r = 0; r < sizeof(kb_rows) / sizeof(kb_rows[0]); r++) {
            for (d = 0; d < 2; d++) {
                size_t k = walk_run_len(s + i, len - i, kb_rows[r], d ? -1 : 1);
                if (k > best)
                    best = k;
            }
        }
        if (best >= 4) {
            pen += (uint32_t)(best - 3) * bpc;
            i += best;
        } else {
            i++;
        }
    }
    for (i = 0; i + 3 < len; i++) {
        if (is_digit((unsigned char)s[i]) && is_digit((unsigned char)s[i + 1]) &&
            is_digit((unsigned char)s[i + 2]) && is_digit((unsigned char)s[i + 3])) {
            int v = (s[i] - '0') * 1000 + (s[i + 1] - '0') * 100 +
                    (s[i + 2] - '0') * 10 + (s[i + 3] - '0');
            if (v >= 1900 && v <= 2099) {
                if (years < 2) {
                    pen += 1536;
                    years++;
                }
                i += 3;
            }
        }
    }
    return pen;
}

uint32_t adp_pwd_bits(const char *utf8, size_t len)
{
    uint8_t seen[256];
    uint32_t mask = 0, distinct = 0, e, bpc, total, pen;
    size_t i;

    if (!utf8 || len == 0)
        return 0;
    if (len > 1024)
        len = 1024;
    memset(seen, 0, sizeof(seen));
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)utf8[i];

        if (!seen[c]) {
            seen[c] = 1;
            distinct++;
        }
        if (is_lower(c))
            mask |= 8;
        else if (is_upper(c))
            mask |= 4;
        else if (is_digit(c))
            mask |= 2;
        else
            mask |= 1;
    }
    bpc = log2_pool_q88[mask];
    e = (uint32_t)len;
    if (e > distinct * 2)
        e = distinct * 2;
    total = e * bpc;
    pen = penalties(utf8, len, bpc);
    if (pen >= total)
        return 0;
    return (total - pen) >> 8;
}

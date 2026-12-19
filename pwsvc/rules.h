#ifndef ADPASS_RULES_H
#define ADPASS_RULES_H

#include <stdint.h>

#include "../common/rex.h"
#include "../common/sids.h"

#define ADP_MAX_REASON 256
#define ADP_MAX_RULES 256
#define ADP_MAX_COND_NODES 256

enum {
    ADP_N_AND,
    ADP_N_OR,
    ADP_N_NOT,
    ADP_N_FUNC
};

enum {
    ADP_F_ISMEMBEROF,
    ADP_F_ISLOCATEDIN,
    ADP_F_ISLOCATEDBELOW,
    ADP_F_PWDMATCH,
    ADP_F_PWDNOTMATCH,
    ADP_F_PWDMINLEN,
    ADP_F_PWDMINBITS,
    ADP_F_NOTLIKE,
    ADP_F_NAMENOTIN
};

typedef struct adp_node {
    int kind;
    int func;
    char *str;
    uint32_t num;
    struct adp_node *l;
    struct adp_node *r;
    struct adp_node *next;
    rex_t *re;
    adp_sid sid;
} adp_node;

typedef struct adp_rule {
    char id[32];
    uint32_t weight;
    adp_node *cond;
    struct adp_rule *next;
} adp_rule;

typedef struct {
    const char *dn;
    const char *parent_dn;
    const adp_sid *groups;
    int ngroups;
    const char *account;
    const char *fullname;
    const char *password;
    int (*resolve_guid)(void *user, const char *guid, const char **dn);
    int (*notlike)(void *user, const char *group, const char *pwd_utf8, const char **matched_value);
    void *user;
    char reason[ADP_MAX_REASON];
} adp_eval_ctx;

void adp_set_group_alias_resolver(int (*fn)(void *user, const char *alias, adp_sid *out), void *user);
void adp_set_guid_resolver(int (*fn)(void *user, const char *name, const char **guid_out), void *user);

adp_node *adp_parse_condition(const char *expr, char *err, int err_sz);
void adp_node_free(adp_node *n);

void adp_rules_free(adp_rule *rules);
adp_rule *adp_rules_add(adp_rule **rules, const char *id, uint32_t weight, adp_node *cond);
const adp_rule *adp_rule_select(const adp_rule *rules, adp_eval_ctx *ctx);
int adp_rule_evaluate(const adp_rule *rule, adp_eval_ctx *ctx);
int adp_rule_account_match(const adp_rule *rule, adp_eval_ctx *ctx);

#endif

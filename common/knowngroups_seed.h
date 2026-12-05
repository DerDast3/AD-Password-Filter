/* Shared seed table for the KnownGroups INIT job.
   Included by pwsvc/knowngroups.c (service) and gui/adpassgui.c (GUI).
   INIT semantics: write-only-if-missing - admin changes survive, and
   future versions can add entries here. */

#ifndef ADPASS_KG_SEED_H
#define ADPASS_KG_SEED_H

typedef struct {
    const char *name;
    const char *value;   /* RID (digits) or full SID (S-1-...) */
} kg_seed_entry;

static const kg_seed_entry kg_seed_table[] = {
    { "Domain Admins", "512" },
    { "Domain Users", "513" },
    { "Domain Guests", "514" },
    { "Domain Computers", "515" },
    { "Domain Controllers", "516" },
    { "Schema Admins", "518" },
    { "Enterprise Admins", "519" },
    { "Group Policy Creator Owners", "520" },
    { "Read-Only Domain Controllers", "521" },
    { "Administrators", "S-1-5-32-544" },
    { "Users", "S-1-5-32-545" },
    { "Guests", "S-1-5-32-546" },
    { "Account Operators", "S-1-5-32-548" },
    { "Server Operators", "S-1-5-32-549" },
    { "Print Operators", "S-1-5-32-550" },
    { "Backup Operators", "S-1-5-32-551" },
};

#endif

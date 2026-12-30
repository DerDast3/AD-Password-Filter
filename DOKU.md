# madeByDast ADpass — Configuration and Rule Reference

This document describes how to configure `ADpassSvc`: registry schema, the
evaluation logic (as formulas with worked examples), the condition language
(DSL), the built-in regex engine, and **15 practical scenarios** as regedit
export blocks — from a simple OU rule to a complete corporate rule set.

Installation (build, rollout to the DCs, LSASS registration, LSASS mock test)
is covered in **[INSTALL.md](INSTALL.md)**.

---

## Contents

1. [Architecture in one picture](#1-architecture-in-one-picture)
2. [Registry schema](#2-registry-schema)
3. [Evaluation as formulas](#3-evaluation-as-formulas)
4. [DSL reference (Condition)](#4-dsl-reference-condition)
5. [Regex reference](#5-regex-reference)
6. [Scenarios S1–S14](#6-scenarios)
7. [Security of the pipe connection](#7-security-of-the-pipe-connection)
8. [Password filter API, ATTACHDLL/DETACHDLL and LSASS PPL](#8-password-filter-api-attachdlldetachdll-and-lsass-ppl)
9. [Appendix A: obtaining objectSID / objectGUID](#appendix-a-obtaining-objectsid--objectguid)
10. [Appendix B: harness cheat sheet](#appendix-b-harness-cheat-sheet)
11. [Appendix C: event log reference](#appendix-c-event-log-reference)
12. [Appendix D: troubleshooting](#appendix-d-troubleshooting)
13. [Appendix E: security model and limitations](#appendix-e-security-model-and-limitations)
14. [Appendix F: encryption — considered and rejected](#appendix-f-encryption--considered-and-rejected)

---

## 1. Architecture in one picture

```
LSASS (every writable DC)                 ADpassSvc.exe (same DC, LocalSystem)
+---------------------------+named       +---------------------------------+
| dastsPwdFilter.dll        |pipe        | multithreaded pipe server       |
|  PasswordFilter() ---     | madeByDast\|-> SID lookup    (LDAP subtree)  |
|                           | ADpassSvc  |-> <SID=..> BASE (DN, groups)    |
|                           | <--------- |-> rule evaluation (Condition)   |
+---------------------------+ACCEPT/     | -> verdict (accept/reject/busy) |
                             REJECT      +---------------------------------+
        plaintext passwords never leave the machine
```

- The DLL is deliberately "dumb": it packages account, display-name and
  password data into one frame and asks the service. The frame header
  carries the three field lengths in bytes; the payload concatenates the
  fields as UTF-16LE **without separators or NUL terminators** — receivers
  must split by header lengths (the service uses `adp_payload_split`).
  **Any** error (service
  down, timeout, protocol error, busy) yields `TRUE` = the stock AD password
  complexity applies (fail-open).
- Windows calls password filters on **both** the user-initiated change
  path (`NetUserChangePassword`, Ctrl+Alt+Del "Change password") **and**
  administrative resets (ADUC "Reset password", `NetUserSetInfo`,
  `Set-ADAccountPassword`) — verified in the field. Only password
  history and age restrictions are waived on admin resets, not the
  filters. Admin-set passwords must therefore satisfy the same rules.
- **Machine accounts are exempt.** Computer (and trust) account names
  end with `$`; the filter returns `TRUE` for them immediately — before
  any frame is sent to the service. Windows manages their passwords
  itself (random ~120-character blobs rotated every 30 days) which
  would fail almost any rule set. The service additionally short-circuits
  `$`-accounts to ACCEPT (defense in depth). Consequence to keep in
  mind: a *user* account whose sAMAccountName ends with `$` would be
  exempted from the rules as well — AD blocks `$` names for users via
  the GUI, but PowerShell/ADSI can create them; keep `$` names out of
  your user provisioning.
- All logic lives in the service, which runs on every writable DC.
- **The service always talks to its own DC.** The LDAP host is the
  machine's own FQDN (`ComputerNameDnsFullyQualified`), so each DC's
  filter chain is independent of every other DC — a down PDC or a
  remote-site DC never breaks another DC's enforcement (field lesson:
  `DsGetDcName` may return the PDC instead of the local DC, which turned
  a PDC outage into a silent fail-open on the other DC). `DsGetDcName`
  remains only as a fallback when the own FQDN cannot be determined.
  A plain FQDN keeps a valid `ldap/<fqdn>` SPN for the forced
  sign+seal session — `localhost`/short names still break the
  negotiated session (OPERATIONS_ERROR). With debug enabled the chosen
  host is logged as
  `service LDAP host: <fqdn> (self|DsGetDcName|netbios+dnsdomain)`.

---

## 2. Registry schema

### 2.1 Service configuration

Path: `HKLM\SOFTWARE\madeByDast\ADpassSvc`

| Value | Type | Default | Range | Effect |
|---|---|---|---|---|
| `MaxClients` | REG_DWORD | 32 | 1–1024 | max. concurrent pipe clients (semaphore; excess connections receive `BUSY` → DLL accepts) |
| `ConnectTimeoutMs` | REG_DWORD | 1000 | 100–60000 | time the service waits when writing to a pipe client |
| `IoTimeoutMs` | REG_DWORD | 2000 | 100–60000 | read/write timeout per client connection |
| `CacheRefreshSec` | REG_DWORD | 900 | 30–86400 | interval for the background refresh of the GUID→DN cache |

The **DLL** timeouts (waiting for the pipe / for the answer) are fixed at
build time (1 s / 2 s) — the service is tunable via registry, the DLL is
deliberately not.

### 2.2 Rules

Path: `HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\<nn>`

`<nn>` is a number (e.g. `01`, `02`, …). It serves as the **rule ID** in the
event log and as the deterministic tie-breaker for equal weights.

| Value | Type | Required | Effect |
|---|---|---|---|
| `Condition` | REG_SZ | yes | DSL expression, see section 4. Missing `Condition` = catch-all (matches every account) |
| `Weight` | REG_DWORD | no (0) | 32 bit; the **highest weight among matching rules wins** |
| `Policy` | REG_SZ | no | name of an entry under `Policies\`; its parameters are compiled into the condition as `AND` terms at load time |

### 2.3 Policy macros

Path: `HKLM\SOFTWARE\madeByDast\ADpassSvc\Policies\<name>`

Convenience shortcuts for the most common password requirements. At load
time they are compiled into the condition of the referencing rule
(section 3.4). A rule may add its own password predicates on top.

| Value | Type | becomes |
|---|---|---|
| `MinLength` | REG_DWORD | `PwdMinLen(<n>)` |
| `MinBits` | REG_DWORD | `PwdMinBits(<n>)` |
| `RequireUpper` | REG_DWORD (1) | `PwdMatch("[A-Z]")` |
| `RequireLower` | REG_DWORD (1) | `PwdMatch("[a-z]")` |
| `RequireDigit` | REG_DWORD (1) | `PwdMatch("[0-9]")` |
| `RequireSpecial` | REG_DWORD (1) | `PwdMatch("[^A-Za-z0-9]")` |
| `ForbidAccountName` | REG_DWORD (1) | `NameNotIn("account")` |
| `ForbidFullName` | REG_DWORD (1) | `NameNotIn("fullname")` |

If `Policy` references a missing policy, the service logs a warning; the
rule stays active with its own condition terms only.

### 2.4 Banned patterns (`NotLike`)

Path: `HKLM\SOFTWARE\madeByDast\ADpassSvc\patterns\<group>\<freely chosen name>`

| | |
|---|---|
| `<group>` | name referenced by the condition: `NotLike("<group>")` |
| `<freely chosen name>` | value name, only used in the event log (reason given on reject) |
| value (REG_SZ) | **regex**, matched case-insensitively as a substring of the password |

`NotLike("G")` is TRUE as long as **none** of the patterns in group G appears
in the password. A hit → rule condition FALSE → reject; the event log names
the value as the reason. A group that does not exist under
`HKLM\SOFTWARE\madeByDast\ADpassSvc\patterns` contains no patterns — `NotLike(G)` is
then silently TRUE, and the rule scan ("Check rules") does not validate
NotLike group names. Make sure the pattern keys are deployed with the
rules that reference them.

### 2.5 Cache (managed by the service)

Path: `HKLM\SOFTWARE\madeByDast\ADpassSvc\Cache`

The service creates and updates this itself:

| | |
|---|---|
| `Cache\Epoch` | REG_DWORD, UNIX time of the last full refresh |
| `Cache\Ou\<GUID>\Dn` | REG_SZ, resolved DN of the OU |
| `Cache\Ou\<GUID>\ResolvedAt` | REG_DWORD, timestamp of the resolution |

Admins may look at it; deleting entries is harmless (the service resolves
again). GUIDs that cannot be resolved (e.g. a deleted OU) make the
respective condition evaluate FALSE.

### 2.6 Known OU names (`IsLocatedIn`/`IsLocatedBelow`)

Path: `HKLM\SOFTWARE\madeByDast\ADpassSvc\KnownOUs\<nice name>`

| | |
|---|---|
| `<nice name>` | name referenced by the condition: `IsLocatedIn("<nice name>")` |
| value (REG_SZ) | **objectGUID** of the OU (32 hex digits with dashes, `{}` optional) |

OU predicates accept a **GUID or a nice name** (section 4.6). Invalid values
(non-GUID) are skipped with a warning event. The list is re-read **live**;
a change also re-parses the rules (info event with the new entry count).
There is no seed — OUs are site-specific. The GUI tab **KnownOU** maintains
the list and can fill it from an AD tree browser.

---

## 3. Evaluation as formulas

### 3.1 Selection: which rule decides?

    AccountMatch(r)  =  Condition(r)  evaluated with all password predicates = TRUE
    Winner           =  the rule r with maximum Weight(r) among all r with AccountMatch(r)

- Exactly **one** rule wins — the one with the highest weight among those
  whose *account part* matches.
- Password predicates (`PwdMatch`, `PwdNotMatch`, `PwdMinLen`, `NotLike`,
  `NameNotIn`) count as TRUE during selection but then decide the verdict.
  This lets one expression combine "who are you" and "what must your
  password do".
- `Winner = ∅` (no account match) → **ACCEPT** (stock AD complexity applies).

### 3.2 Verdict

    Verdict  =  Cond_Winner(Account, Password)  ?  ACCEPT  :  REJECT

- TRUE = "good enough" → password accepted.
- FALSE = "not good enough" → password rejected; the event log contains the
  rule ID and the **first** predicate that returned FALSE (without password
  content).

### 3.3 Error paths (fail-open throughout)

    Parse error in Cond(r)   ->  rule r is ignored + warning event
                                 (bad regex, unknown group alias, unknown OU name, …)
    GUID not resolvable      ->  predicate = FALSE (rule does not match)
    LDAP/SAM error in service->  ACCEPT + error event (stock AD applies)
    Service unreachable      ->  DLL returns TRUE (stock AD applies)

A configuration error can therefore **never** make the policy stricter than
stock AD — only softer. That is intentional: a typo should never lock
anyone out.

### 3.4 Policy macro expansion

    Cond_final(r)  =  Cond(r)  ∧  PwdMinLen(n)  ∧  PwdMatch("[A-Z]")  ∧  …

All macro terms of the referenced policy are appended as an `AND` chain to
the condition at load time. Example:

    Condition = "IsLocatedBelow(\"{g-corp}\")"
    Policy    = "standard"     with  MinLength=12, RequireUpper=1, RequireSpecial=1

becomes

    IsLocatedBelow("{g-corp}") AND PwdMinLen(12) AND PwdMatch("[A-Z]") AND PwdMatch("[^A-Za-z0-9]")

### 3.5 OU predicates

    Resolve(g)            =  objectGUID g  ->  DN of the OU  (cache, else LDAP <GUID=...>)
    IsLocatedBelow(g)     =  DN(User)  ends with  Resolve(g)   (boundary: ',' or equal)
    IsLocatedIn(g)        =  ParentDN(User)  ==  Resolve(g)

`g` may be a **GUID string** or a **nice name from `KnownOUs`** (section
4.6). A nice name is replaced by its GUID once when the rule is loaded —
after that the GUID form is what is evaluated and cached.

- `IsLocatedBelow` matches the OU itself **and** every subtree below it —
  including the "same GUID" case (then `IsLocatedIn` is also TRUE).
- `IsLocatedIn` matches only the **direct** placement (the parent OU must be
  exactly the referenced OU).
- Important: `Resolve(g)` returns the **full DN** of the OU, e.g.
  `OU=IT,OU=Corp,DC=corp,DC=local` — not just `OU=IT`.

### 3.6 Password predicates

    PwdMatch(rx)     =  Search(Pwd, rx)              (case-sensitive)
    PwdNotMatch(rx)  =  ¬Search(Pwd, rx)             (case-sensitive)
    PwdMinLen(n)     =  UTF8Length(Pwd) >= n
    PwdMinBits(n)    =  Estimate(Pwd) >= n           (see 3.6.1)
    NotLike(G)       =  ¬∃ (name,rx) ∈ Patterns(G) : Search_ci(Pwd, rx)
    NameNotIn(s)     =  ¬Contains_ci(Pwd, Name_s)   (only if |Name_s| >= 3)

- `NotLike` is case-insensitive; `PwdMatch`/`PwdNotMatch` are not — so you
  can, e.g., require the password to **start** with an uppercase letter
  (`PwdMatch("^[A-Z]")`) while QWERTZ bans are case-insensitive.
- Passwords are UTF-8 internally; `PwdMinLen` counts bytes. For ASCII this
  makes no difference; umlauts count 2 bytes.

#### 3.6.1 The `PwdMinBits` strength estimate

`PwdMinBits(n)` compares the password against a deterministic,
dictionary-free estimate of attack cost ("bits"), in the spirit of
zxcvbn but simplified to stay auditable and fast (O(length), no libm):

1. **Pool**: the character-class mix of the password determines the
   alphabet size P — lowercase 26, uppercase 26, digits 10, everything
   else (including spaces) 33 per distinct non-ASCII/punctuation class as
   a flat block. Raw cost = `E · log2(P)` where the **effective length**
   `E = min(length, 2 · distinct bytes)` — passwords built from few
   distinct characters (`uu HH uu HH uu`, `uuuu Hhhh …`) cannot buy
   length with repetition.
2. **Deductions** (each removes whole characters' worth of entropy):
   - a run of k identical characters (k ≥ 3) costs (k−2) characters,
   - an ascending/descending alphabet or digit run of length k ≥ 3
     (`abc`, `3456`) costs (k−2) characters,
   - a keyboard walk over QWERTZ/QWERTY rows (both layouts, both
     directions) of length k ≥ 4 costs (k−3) characters,
   - each embedded year 1900–2099 (max. 2) costs 6 bits.
3. The result is floored at 0. Reference values (as measured by the
   selftest): `uu HH uu HH uu` → 38, `qwertyuiop` → 14, `Password123!` →
   72, random 16 mixed → ~105, `Das ist ein echter Satz!` → 153.

Limitations: there is **no wordlist** — `Password123!` still estimates 72
bits; banned words/sequences belong into `patterns\<group>` + `NotLike`
(section 2.4). The estimate is byte-based (UTF-8), non-ASCII characters
count into the "other" pool.

### 3.7 Ties

    Weight(r1) == Weight(r2)  and both match
        ->  the rule with the lower number (subkey name) wins,
            warning event ADP_MSG_WEIGHT_TIE points this out.

Weights should be technically unique — 32 bits of space are plenty.

### 3.8 Worked example

Rule set:

| Rule | Weight | Condition (abbreviated) |
|---|---|---|
| 01 | 10 | `IsLocatedBelow("{g-corp}")` |
| 02 | 20 | `IsLocatedBelow("{g-corp-it}") AND PwdMinLen(14) AND NotLike("common")` |
| 03 | 50 | `IsMemberOf("S-1-…-512") AND PwdMinLen(20)` |

Account: `jdoe`, DN `CN=John Doe,OU=IT,OU=Corp,DC=corp,DC=local`,
member of `IT-Users` (not Domain Admins).

1. Selection (account parts only):
   - 01: below Corp ✓
   - 02: below Corp\IT ✓
   - 03: not a member ✗
   - **Winner = 02** (weight 20 > 10)
2. Verdict with password `Qwertz!2024`:
   - `PwdMinLen(14)` → 11 characters → **FALSE** → REJECT,
     event: `... rejected by rule 02: PwdMinLen(14)`
3. Verdict with password `Lampe-Hafen-42!`:
   - length 15 ✓, `NotLike("common")` ✓ (no qwertz/123/abc) → **TRUE** → ACCEPT

If `jdoe` were also a Domain Admin, rule 03 (weight 50) would win and
require 20 characters.

---

## 4. DSL reference (Condition)

### 4.1 Grammar (EBNF)

    expr     = and_expr , { "OR" , and_expr } ;
    and_expr = unary , { "AND" , unary } ;
    unary    = "NOT" , unary | primary ;
    primary  = "(" , expr , ")" | FUNC , "(" , ARG , ")" ;
    ARG      = '"' , string , '"' | number ;

Precedence (strongest first): `NOT` > `AND` > `OR`. Keywords and function
names are case-insensitive (`not`, `And`, `ismemberof` all work).

### 4.2 String arguments

Strings are enclosed in `"..."`. Inside the string:

| Escapes | Meaning |
|---|---|
| `\"` | literal double quote |
| `\\` | literal backslash |
| everything else (also `\d`, `[`, `{`) | passed through unchanged → goes 1:1 to the regex |

Because `\\` is a backslash, `\d` can also be written `\\d` — both forms
reach the regex as `\d`. Recommendation: just write `\d`.

### 4.3 Functions

| Function | Argument | Context | TRUE when … |
|---|---|---|---|
| `IsMemberOf("<objectSID>")` | SID string | account | SID is in `tokenGroups` (incl. nested groups and primary group) |
| `IsLocatedIn("<objectGUID>")` | GUID string (with/without `{}`) **or** nice name from `KnownOUs` | account | account is directly inside that OU |
| `IsLocatedBelow("<objectGUID>")` | GUID string **or** nice name from `KnownOUs` | account | account is in the OU or any subtree below |
| `PwdMatch("<regex>")` | regex | password | regex is found in the password |
| `PwdNotMatch("<regex>")` | regex | password | regex is **not** found |
| `PwdMinLen(<n>)` | number ≤ 65535 | password | UTF-8 length ≥ n |
| `PwdMinBits(<n>)` | number | password | strength estimate (3.6.1) ≥ n |
| `NotLike("<group>")` | pattern group | password | none of the group's patterns occurs |
| `NameNotIn("account")` / `NameNotIn("fullname")` | subject | password | password does not contain the account/display name (names < 3 characters are ignored) |

### 4.4 NameNotIn in detail

`"account"` and `"fullname"` are **fixed keywords** (subject selectors), not
placeholders. They choose *which* name of the account currently being
checked is tested against the password. Both names arrive with the password
in the LSASS callback and travel with it to the service:

| Keyword | Value used | Example |
|---|---|---|
| `"account"` | the **sAMAccountName** (`AccountName` from the LSASS callback) | `jdoe` |
| `"fullname"` | the **display name** (`FullName` from the LSASS callback) | `John Doe` |

Evaluation of `NameNotIn(<subject>)`:

1. if the subject is `"fullname"` (case-insensitive) → use the display
   name, otherwise → the account name
2. if that name is **shorter than 3 characters** → the check is skipped,
   predicate = TRUE (short names like `li` or `bo` would occur in almost
   any password)
3. if the password contains the name as a **case-insensitive substring** →
   predicate = FALSE → reject; the event names `NameNotIn(account)` resp.
   `NameNotIn(fullname)`

Examples (account `jdoe`, display name `John Doe`):

| Password | `NameNotIn("account")` | `NameNotIn("fullname")` |
|---|---|---|
| `Blue!Tiger42` | TRUE ✓ | TRUE ✓ |
| `JdoeSommer1!` | **FALSE** (contains `jdoe`) | TRUE (does not contain `john doe`) |
| `JohnDoe2024!` | TRUE (no `jdoe` inside!) | **FALSE** (contains `john doe`) |
| `John Doe2024!` | TRUE | **FALSE** (with the space) |

Three subtleties worth knowing:

1. **Case does not matter**: `JDOE`, `Jdoe`, `jDoE` are all caught.
2. **`fullname` and spaces**: `JohnDoe` (without the space) is **not**
   caught by `NameNotIn("fullname")`, because the name is searched
   literally with the space. Admins therefore typically combine both:
   `NameNotIn("account") AND NameNotIn("fullname")` — exactly what the
   policy macros `ForbidAccountName` + `ForbidFullName` produce.
3. **Wrong argument falls back to `account`**: a typo like
   `NameNotIn("accont")` silently checks the account name (because it is
   ≠ "fullname"). No error is logged — check the spelling if in doubt.

### 4.5 Well-known group aliases (IsMemberOf)

`IsMemberOf` accepts **three** argument forms:

1. a full SID string (as before) — `IsMemberOf("S-1-5-21-…-512")`
2. a **well-known group alias** — `IsMemberOf("Domain Admins")`
3. anything else → parse error: the rule is skipped and a warning event is
   written (typos stay visible)

Aliases are managed in the registry:

```
HKLM\SOFTWARE\madeByDast\ADpassSvc\KnownGroups
    "<nice name>" = REG_SZ "<RID or full SID>"
```

The service **seeds** the list at every startup (existing values are never
overwritten — admin changes survive):

| Nice name | Value |
|---|---|
| Domain Admins | `512` |
| Domain Users | `513` |
| Domain Guests | `514` |
| Domain Computers | `515` |
| Domain Controllers | `516` |
| Schema Admins | `518` |
| Enterprise Admins | `519` |
| Group Policy Creator Owners | `520` |
| Read-Only Domain Controllers | `521` |
| Administrators | `S-1-5-32-544` |
| Users | `S-1-5-32-545` |
| Guests | `S-1-5-32-546` |
| Account Operators | `S-1-5-32-548` |
| Server Operators | `S-1-5-32-549` |
| Print Operators | `S-1-5-32-550` |
| Backup Operators | `S-1-5-32-551` |

Resolution rules:

- value is **digits only** → it is a RID: the service composes
  `S-1-5-21-<domain>-<RID>`. The domain SID prefix is determined **once at
  service startup** (`LsaQueryInformationPolicy`, cached in RAM) and written
  to `Cache\DomainSid` for reference — no extra AD query per check.
- value is an **`S-1-…` SID** → used directly. This supports groups from
  trusted domains or other trees: enter their full SID under any nice name.
- the list is re-read **live**: registry changes take effect without a
  service restart (the rules are re-parsed; an info event names the new
  entry count).
- BUILTIN groups (S-1-5-32-…) are fixed on every system — they are seeded
  as full SIDs and need no domain prefix.
- Aliases are resolved once when the rule is loaded (binary SID stored with
  the rule) — no per-check cost. Renaming the group in AD does not matter;
  matching stays SID-based.

Example (no full SIDs needed in rules anymore):

```reg
[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules]
"Condition"="IsMemberOf("Domain Admins") OR IsMemberOf("Enterprise Admins")"
"Weight"=dword:00000032
"Policy"="admin"
```

Test:

    harness eval "IsMemberOf("Domain Admins")" --groups S-1-5-21-100-200-300-512 --domain S-1-5-21-100-200-300 --pwd x

Rules **without** a `Condition` value are catch-alls (match every account) —
useful as an explicit default rule with its own weight.

### 4.6 Known OU names (IsLocatedIn / IsLocatedBelow)

`IsLocatedIn` and `IsLocatedBelow` accept **two** argument forms:

1. a **GUID string** (with/without `{}`) — `IsLocatedBelow("{11111111-…}")`
2. a **nice name from `KnownOUs`** — `IsLocatedBelow("IT")`
3. anything else → parse error: the rule is skipped and a warning event is
   written (typos stay visible)

```
HKLM\SOFTWARE\madeByDast\ADpassSvc\KnownOUs
    "<nice name>" = REG_SZ "<objectGUID>"
```

The name is resolved to the GUID **once at rule load time** (like group
aliases). The GUID→DN lookup then runs as usual via the cache / LDAP
`<GUID=…>` (section 3.5). The list is re-read live; a change re-parses the
rules so newly added names are picked up without a restart.

Example:

```reg
[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\KnownOUs]
"IT"="{a1b2c3d4-0000-0000-0000-000000000002}"

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\02]
"Condition"="IsLocatedBelow(\"IT\") AND PwdMinLen(14)"
"Weight"=dword:00000014
```

Test (the harness needs both mapping steps):

    harness eval "IsLocatedBelow(\"IT\")" --dn "CN=x,OU=IT,OU=Corp,DC=corp,DC=local" --pwd x
        --oumap "IT={a1b2c3d4-0000-0000-0000-000000000002}"
        --guidmap "{a1b2c3d4-0000-0000-0000-000000000002}=OU=IT,OU=Corp,DC=corp,DC=local"

In the GUI the **KnownOU** tab manages these entries; the **Add** button
opens an AD tree browser (OUs and containers with their icons) and inserts
the selected object with its objectGUID. If a nice name already exists, a
unique `-1`/`-2` suffix is appended; if the GUID is already present, the
existing entry is selected instead of duplicating it.

---

## 5. Regex reference

The engine works on **Unicode code points** (the password is UTF-8 decoded),
not on bytes — `[ÄÖÜ]` works.

| Element | Meaning |
|---|---|
| `x` | literal (including Unicode) |
| `.` | any character except newline |
| `[abc]`, `[a-z0-9]` | character class, ranges allowed |
| `[^…]` | negated class |
| `^`, `$` | start/end of the password (anchors) |
| `*`, `+`, `?` | 0+, 1+, 0/1 repetitions (greedy) |
| `{m}`, `{m,n}`, `{m,}` | exactly m, m…n, at least m (max. 4096) |
| `|`, `()` | alternation, grouping |
| `\d \D \w \W \s \S` | digit / word character / whitespace (+ negation) |
| `\n \r \t` | control characters |
| `\xHH`, `\uHHHH` | byte / code point hexadecimal |
| `\.` `\(` … | escape any metacharacter |

**Important properties:**

- **Substring semantics**: `rex_search` finds patterns anywhere in the
  password. `PwdMatch("[0-9]")` = "contains a digit somewhere". `^…$` makes
  exact whole-password matches.
- **Case sensitivity**: only `NotLike` matches case-insensitively.
  `PwdMatch("[A-Z]")` really requires an uppercase letter.
- **Not supported** (by design): backreferences (`\1`), lookahead/lookbehind,
  lazy quantifiers (`*?`), `{n,m}` above 4096. To ban "three identical
  characters", list common runs in `NotLike` (S8) instead — a generic
  `(.)\1{2}` cannot be expressed without backreferences.

---

## 6. Scenarios

All blocks use the **regedit export format** (`Windows Registry Editor
Version 5.00`). To apply: save the text as a `.reg` file and double-click
(writes to HKLM for real!) or set the values line by line via `reg add`.

**Mind the double escaping layer:** in `.reg` files, `\"` is a double quote
and `\\` is a backslash *inside the registry value*. A DSL string containing
a regex backslash is therefore escaped twice:

    DSL:     PwdMatch("\d{3}")          (backslash before d)
    .reg:    "PwdMatch(\"\\d{3}\")"     (backslash doubled, quotes escaped)

Placeholders in the examples: `{g-…}` stands for a real objectGUID,
`S-1-…` for a real objectSID — Appendix A shows how to obtain them.

---

### S1 — Base configuration of the service

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc]
"MaxClients"=dword:00000020
"ConnectTimeoutMs"=dword:000003e8
"IoTimeoutMs"=dword:000007d0
"CacheRefreshSec"=dword:00000384
```

MaxClients=32, ConnectTimeoutMs=1000, IoTimeoutMs=2000, CacheRefreshSec=900 —
all defaults, set explicitly as documentation. On heavily loaded DCs raise
`MaxClients`; in a trusted infrastructure lower `IoTimeoutMs` so password
changes do not block for long.

---

### S2 — Standard users of an OU with policy macros

Everyone in the tree `OU=Users,OU=Corp,…` gets: 12 characters,
upper+lower+digit.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\01]
"Condition"="IsLocatedBelow(\"{11111111-1111-1111-1111-111111111111}\")"
"Weight"=dword:0000000a
"Policy"="standard"

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Policies\standard]
"MinLength"=dword:0000000c
"RequireUpper"=dword:00000001
"RequireLower"=dword:00000001
"RequireDigit"=dword:00000001
"ForbidAccountName"=dword:00000001
```

- `11111111-…` = objectGUID of the OU `OU=Users,OU=Corp,DC=corp,DC=local`.
- Effective condition after macro expansion:
  `IsLocatedBelow(…) AND PwdMinLen(12) AND PwdMatch("[A-Z]") AND PwdMatch("[a-z]") AND PwdMatch("[0-9]") AND NameNotIn("account")`
- `HeinBlöd123` (12) ✓ — `heinbloed123` ✗ (no uppercase),
  `jdoePasswort1` ✗ (contains the account name).

Test:

    harness eval "IsLocatedBelow(\"{11111111-1111-1111-1111-111111111111}\") AND PwdMinLen(12) AND PwdMatch(\"[A-Z]\")" --dn "CN=x,OU=Users,OU=Corp,DC=corp,DC=local" --pwd "HeinBloed123" --guidmap "{11111111-1111-1111-1111-111111111111}=OU=Users,OU=Corp,DC=corp,DC=local"

---

### S3 — Administrators via objectSID (stricter)

Group predicates are SID-based — renaming/moving the group does not matter,
nested membership counts.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\02]
"Condition"="IsMemberOf(\"S-1-5-21-1004166342-1234567890-987654321-512\") OR IsMemberOf(\"S-1-5-21-1004166342-1234567890-987654321-519\")"
"Weight"=dword:00000032
"Policy"="admin"

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Policies\admin]
"MinLength"=dword:00000014
"RequireUpper"=dword:00000001
"RequireLower"=dword:00000001
"RequireDigit"=dword:00000001
"RequireSpecial"=dword:00000001
"ForbidAccountName"=dword:00000001
```

- `-512` = Domain Admins, `-519` = Enterprise Admins (well-known RIDs).
- Weight 50 >> 10: admins "overtake" any OU rule (S2), even if they sit in
  the same OU.

---

### S4 — Service accounts: long, no spaces, no name parts

Service accounts often live in their own OU and feed legacy systems —
therefore a long passphrase but without spaces and without characters some
systems dislike.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\03]
"Condition"="IsLocatedBelow(\"{22222222-2222-2222-2222-222222222222}\") AND PwdMinLen(24) AND PwdNotMatch(\" \") AND PwdNotMatch(\"[\\\"';]\")"
"Weight"=dword:0000001e
```

- `PwdNotMatch(" ")` bans spaces (word splitting in old tools).
- `PwdNotMatch("[\"';]")` bans `"` `'` `;` — common injection sources in
  connection strings. Mind the double escaping: `\"` in the DSL string
  becomes `\\\"` in the `.reg` line.
- Weight 30: stronger than the standard OU rule, weaker than admins.

---

### S5 — `IsLocatedIn` vs `IsLocatedBelow` compared

Task: everyone under `Corp` needs 12 characters, but accounts **directly**
in `OU=Corp\Special` additionally need a special character.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\04]
"Condition"="IsLocatedBelow(\"{33333333-3333-3333-3333-333333333333}\")"
"Weight"=dword:0000000a
"Policy"="standard"

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\05]
"Condition"="IsLocatedIn(\"{44444444-4444-4444-4444-444444444444}\") AND PwdMatch(\"[^A-Za-z0-9]\")"
"Weight"=dword:00000014
```

- Account in `OU=Special,OU=Corp,…`: rule 05 wins (weight 20) and requires
  the special character — but the 12 characters from rule 04 **no longer
  apply**! Only the winner rule counts. If you want "both", inherit in the
  winner:
- Variant with inheritance:

```reg
[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\05]
"Condition"="IsLocatedIn(\"{44444444-4444-4444-4444-444444444444}\") AND PwdMinLen(12) AND PwdMatch(\"[^A-Za-z0-9]\")"
"Weight"=dword:00000014
```

**Rule of thumb:** only the winner rule counts. Sub-OU rules must repeat all
requirements or reference them via `Policy`.

---

### S6 — Exclusion via `NOT`: exempt an old OU

"All users of the domain, but whoever sits in `OU=Deprecated` is not
subject to us (stock AD applies there)."

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\06]
"Condition"="NOT IsLocatedBelow(\"{55555555-5555-5555-5555-555555555555}\")"
"Weight"=dword:00000001
"Policy"="standard"
```

- Weight 1 = deliberately low: every specialized rule (admins, service…)
  wins over it.
- Accounts in `OU=Deprecated` do not match the rule → Winner = ∅ → ACCEPT,
  stock AD.

---

### S7 — OR groups: Tier-0 including break-glass accounts

Two groups (Tier-0 admins + a separate break-glass account group) get the
sharpest policy.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\07]
"Condition"="(IsMemberOf(\"S-1-5-21-1004166342-1234567890-987654321-525\") OR IsMemberOf(\"S-1-5-21-1004166342-1234567890-987654321-1150\")) AND PwdMinLen(25) AND NotLike(\"common\") AND NotLike(\"company\")"
"Weight"=dword:00000064
```

- Parentheses are mandatory: `AND` binds stronger than `OR`.
- Weight 100 = highest tier in this example.
- 25 characters + complete blacklist — for accounts that otherwise work via
  MFA/smartcard and whose password only serves emergencies.

---

### S8 — Keyboard walks and digit sequences (NotLike group "common")

NIST 800-63B §5.1.1.2 requires blocklists including "repetitive or
sequential characters". Our NotLike group implements that (a ready-made,
finer-grained `patterns\keyboard` group — 4-character windows of both
layouts — is part of the S15 registry block):

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\patterns\common]
"kbd-qwertz"="qwertz"
"kbd-asdf"="asdfgh"
"kbd-yxcv"="yxcvbn"
"seq-123"="123"
"seq-234"="234"
"seq-345"="345"
"seq-456"="456"
"seq-567"="567"
"seq-678"="678"
"seq-789"="789"
"seq-abc"="abc"
"seq-bcd"="bcd"
"seq-cde"="cde"
"rep-aaa"="aaa"
"rep-111"="111"
"rep-000"="000"
```

- Case-insensitive: `QWERTZ`, `AbC` etc. are caught as well.
- `rep-aaa`="aaa" catches `aaa` and also `Aaaabc`? Yes — substring search.
  If you only mean "3 identical characters in a row", list the common
  candidates (aaa, bbb, …) individually; a generic `(.)\1{2}` cannot be
  expressed without backreferences (section 5).
- Usage: `… AND NotLike("common")` in the target rule (see S12/S14).

---

### S9 — Year numbers and seasons

Classic: `Sommer2024!`, `Firma2025#`. Ban year numbers and vocabulary via
regex resp. NotLike.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\08]
"Condition"="IsLocatedBelow(\"{11111111-1111-1111-1111-111111111111}\") AND PwdNotMatch(\"(19|20)[0-9]{2}\") AND NotLike(\"seasons\")"
"Weight"=dword:0000000a

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\patterns\seasons]
"w1"="fruehling"
"w2"="sommer"
"w3"="herbst"
"w4"="winter"
"w5"="weihnacht"
"w6"="ostern"
```

- `(19|20)[0-9]{2}` = a four-digit year 1900–2099 anywhere in the password.
- `NotLike("seasons")` is case-insensitive → `SOMMER2024!` fails twice:
  year regex (case-agnostic) and season (ci).
- Limitation: year numbers are banned, but `4321!`-style runs are not —
  that is S8's job.

---

### S10 — Company context (NIST: "context-specific words")

Company name, products, locations — the classic `MusterGmbH2024!`:

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\patterns\company]
"firma"="mustergmbh"
"firma2"="muster ag"
"prod1"="erpsuite"
"prod2"="intranet"
"stadt"="musterstadt"
"domain"="corp.local"
```

```reg
[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\09]
"Condition"="IsLocatedBelow(\"{11111111-1111-1111-1111-111111111111}\") AND NotLike(\"company\") AND NotLike(\"common\")"
"Weight"=dword:0000000a
```

- A space inside a pattern (`muster ag`) is fine — the regex matches against
  the UTF-8-encoded password.
- Your own domain as a pattern: `CORP.LOCAL` combos die instantly.

---

### S11 — NIST style: minimal rule without character classes

NIST 800-63B recommends: minimum length (8+, better more), blocklist,
**no** composition rules. Implementation:

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\10]
"Condition"="IsLocatedBelow(\"{11111111-1111-1111-1111-111111111111}\") AND PwdMinLen(14) AND NotLike(\"common\") AND NotLike(\"company\")"
"Weight"=dword:0000000a
```

- No `RequireUpper/Lower/Digit/Special` — length + blocklist instead.
  Passphrases like `blue-rabbit-drinks-coffee` are explicitly welcome.
- For organizations sharing this philosophy this is the lowest-maintenance
  rule. It contradicts classic compliance checklists (ISO/GDPR audits often
  demand classes) — hence S2 alongside as the "classic" variant.

---

### S12 — Anti-"Password1!" patterns

The notorious `Password1!` / `Sommer2024!` pattern: word + digits + `!`.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\11]
"Condition"="IsLocatedBelow(\"{11111111-1111-1111-1111-111111111111}\") AND PwdNotMatch(\"[a-zA-Z]+[0-9]+[^0-9A-Za-z]\") AND PwdMinLen(12)"
"Weight"=dword:0000000a
```

- Regex `[a-zA-Z]+[0-9]+[^0-9A-Za-z]` = "a letter run, then digits, then
  exactly one non-alphanumeric" — the ending of `Passwort1!` satisfies it.
  `Lampe-Hafen-42!` does too — false positives possible! So use it only as
  an **additional** predicate next to length/blocklist, never alone.
- More ruthlessly effective is the NotLike variant:

```reg
[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\patterns\weakroot]
"root1"="passwort"
"root2"="password"
"root3"="p@sswort"
"root4"="geheim"
"root5"="123456"
"root6"="q1w2e3"
"root7"="1q2w3e"
```

  (then `… AND NotLike("weakroot") AND NotLike("common")`).

**Honest limitation:** comparing against the **old** password ("only the
last character changed") is impossible — the old password never reaches the
service. Increment patterns like `Sommer2023!`→`Sommer2024!` are caught via
S9 (year numbers) or S10 (vocabulary).

---

### S13 — Passphrase friendly

Allow and actively encourage long passphrases: 16+ characters, no class
requirements, only name and blocklist.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\12]
"Condition"="IsLocatedBelow(\"{11111111-1111-1111-1111-111111111111}\") AND PwdMinLen(16) AND NotLike(\"common\") AND NameNotIn(\"fullname\")"
"Weight"=dword:0000000a
```

- Spaces and Unicode are allowed out of the box (UTF-16 from AD, UTF-8
  internally) — `Pferd trinkt Kaffee im Büro!` (31 characters) is a strong,
  memorable password.
- `NameNotIn("fullname")` prevents `JohnDoe…` combinations with the display
  name.
- Watch AD-side `MaximumPasswordAge`/history so passphrases are not punished
  disproportionately (NIST recommends: rotation only on evidence of
  compromise).

---

### S14 — Complete example "Muster GmbH" (ready to import)

A complete, consistent rule set: base config, three policies, four rules,
three pattern groups. GUIDs/SIDs are placeholders (Appendix A).

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc]
"MaxClients"=dword:00000020
"ConnectTimeoutMs"=dword:000003e8
"IoTimeoutMs"=dword:000007d0
"CacheRefreshSec"=dword:00000384

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\01]
"Condition"="NOT IsLocatedBelow(\"{66666666-6666-6666-6666-666666666666}\")"
"Weight"=dword:0000000a
"Policy"="standard"

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\02]
"Condition"="IsLocatedBelow(\"{22222222-2222-2222-2222-222222222222}\") AND PwdMinLen(24) AND PwdNotMatch(\" \") AND NotLike(\"common\")"
"Weight"=dword:0000001e

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\03]
"Condition"="IsMemberOf(\"S-1-5-21-1004166342-1234567890-987654321-512\") AND PwdMinLen(20) AND NotLike(\"common\") AND NotLike(\"company\") AND NotLike(\"weakroot\")"
"Weight"=dword:00000050
"Policy"="admin"

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\04]
"Condition"="NOT IsMemberOf(\"S-1-5-21-1004166342-1234567890-987654321-512\") AND NOT IsMemberOf(\"S-1-5-21-1004166342-1234567890-987654321-519\") AND PwdMinLen(14) AND NotLike(\"common\") AND NotLike(\"company\") AND NameNotIn(\"account\")"
"Weight"=dword:00000014

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Policies\standard]
"MinLength"=dword:0000000c
"RequireUpper"=dword:00000001
"RequireLower"=dword:00000001
"RequireDigit"=dword:00000001
"ForbidAccountName"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Policies\admin]
"MinLength"=dword:00000014
"RequireUpper"=dword:00000001
"RequireLower"=dword:00000001
"RequireDigit"=dword:00000001
"RequireSpecial"=dword:00000001
"ForbidAccountName"=dword:00000001
"ForbidFullName"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\patterns\common]
"kbd-qwertz"="qwertz"
"kbd-asdf"="asdfgh"
"seq-123"="123"
"seq-abc"="abc"
"rep-aaa"="aaa"
"rep-111"="111"

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\patterns\company]
"firma"="mustergmbh"
"prod1"="erpsuite"
"stadt"="musterstadt"

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\patterns\weakroot]
"root1"="passwort"
"root2"="password"
"root3"="geheim"
```

Evaluation logic of this set (max-weight principle):

| Account | Winner | Requirements |
|---|---|---|
| Domain Admin (any OU) | 03 (50) | 20 chars + classes + 3 blacklists |
| Service account in `OU=Service` (2222…) | 02 (30) | 24 chars, no spaces, blacklist |
| Normal user under `Corp` | 04 (20) | 14 chars, blacklists, no account name |
| Normal user in `OU=Deprecated` (6666…) | 01 (10) | only standard policy macros; wait — 01 does **not** match for Deprecated accounts (NOT). If 04 does not match either, Winner = ∅ → stock AD |

Walkthrough `Sonne-Mond-Sterne7` (16 characters, user under Corp, no admin):

- 01: AccountMatch ✓ (not Deprecated), winner candidate W=10
- 02: OU=Service? ✗
- 03: no admin ✗
- 04: ✓, W=20 → **winner**
- Verdict: 14 chars ✓, no common/company ✓, name ok ✓ → **ACCEPT**

Walkthrough `MusterGmbH1!` (11 characters, user under Corp):

- Winner = 04 → `PwdMinLen(14)` FALSE → REJECT,
  event: `rejected by rule 04: PwdMinLen(14)` (and `NotLike(company)` as the
  second hurdle, if longer).

---

### S15 — Identification classes (personal / administrative / technical)

Three rule classes, separated by weight (technical 100 > administrative
90 > personal 10). This rule set was derived from **NIS 2 / ISO 27001**
password requirements — the original trigger for this project. It is a
starting point: tune the classes, thresholds and policy macros to your own
compliance requirements (the engine ships without a one-size-fits-all
rule set). Full registry block below.

| Rule | Accounts | Requirement |
|---|---|---|
| 01 (W=100) | `NOT IsMemberOf("Domain Users") AND NOT IsMemberOf("Domain Admins")` — service accounts removed from Domain Users | Policy `technical`: `PwdMinLen(24)` + all 4 character classes + `PwdMinBits(60)` |
| 02 (W=90) | `IsMemberOf("Domain Admins")` | Policy `administrative`: `PwdMinLen(16)` + all 4 classes + `PwdMinBits(60)` |
| 03 (W=10) | `IsMemberOf("Domain Users")` — everyone else | either a sentence (`PwdMinLen(16)` + at least one space) or a word sequence of 5–6 words with ≥3 characters per word and total length ≥ 20, **and** any 2 of the 4 character classes; policy `personal` adds `PwdMinBits(60)` |

All three rules additionally carry `NotLike("keyboard")` — the
`patterns\keyboard` group ships 4-character windows of the QWERTZ and
QWERTY rows (including the number row); `"erty"` is deliberately absent
(it occurs inside real words such as "Liberty!"). Note the deployment
coupling from section 2.4: import `patterns\keyboard` together with the
rules.

The "any 2 of 4" is expressed as OR over all six pairs of
`[A-Z]`, `[a-z]`, `[0-9]` and the special-character class
`[&_%!#+=@~:-]` (explicit list — a plain `[^A-Za-z0-9]` would count the
sentence's spaces as special characters). A pure lowercase passphrase
deliberately fails (1 of 4).

Identification uses the **seeded** KnownGroups aliases (`Domain Admins`,
`Domain Users`) — no extra configuration. To move service accounts into
the technical class, remove them from `Domain Users` (their remaining
groups don't matter: NOT both conditions decide). Test:

    harness eval "<rule 03 condition>" --groups S-1-5-21-100-200-300-513 --pwd "Das ist ein Satz!"
    harness eval "<rule 03 condition>" --groups S-1-5-21-100-200-300-513 --pwd "uu HH uu HH uu"
    harness eval "<rule 03 condition>" --groups S-1-5-21-100-200-300-513 --patterns "keyboard:qwer=1;keyboard:hjkl=1" --pwd "korrekt pferd batterie schrauben lampe8"

(first TRUE — sentence with upper+lower+special; second FALSE — 5 junk
words, fails the ≥3-chars-per-word and ≥20-chars gates and the 60-bit
estimate; third FALSE — hjkl keyboard walk).

---

## 7. Security of the pipe connection

The LSASS filter sends passwords as plaintext over a local named pipe to the
service. That is deliberate — this chapter explains why it is secure, what
its limits are, and which hardenings are implemented.

### 7.1 How a local named pipe works

- `\\.\pipe\madeByDast\ADpassSvc` is a **kernel object** in the object
  manager namespace (`\Device\NamedPipe\…`), not a network endpoint.
- `WriteFile` copies from the user buffer into the **kernel buffers** of the
  pipe object; `ReadFile` copies from there into the receiver's buffer. No
  TCP loopback, no socket, nothing a packet sniffer or network monitor sees.
- **Access control at handle open**: every `CreateFile` on the pipe goes
  through a DACL check. Our DACL: `D:(A;;FA;;;SY)(A;;FA;;;BA)` — only
  `SYSTEM` and `Administrators` have full access; everyone else is
  implicitly denied. The DLL fails open then (stock AD applies).
- **Remote access exists, same lock**: named pipes are reachable over SMB
  (`\\dc\pipe\madeByDast\ADpassSvc`). On a remote connect the remote token
  is checked against the same DACL — non-administrators are denied there
  too.
- **Instance semantics**: one fresh pipe instance per password check,
  exactly one message sent, verdict read, connection closed. No data sits
  "on the wire" outside the milliseconds of the call; all buffers are
  zeroed after use.

### 7.2 Threat model

| Attacker | Can … | Result | Assessment |
|---|---|---|---|
| Local non-admin process | `CreateFile` on the pipe | `ACCESS_DENIED` → DLL fails open (TRUE) | no access to data |
| Remote non-admin (SMB) | open the pipe over the network | `ACCESS_DENIED` | no access |
| Malicious SYSTEM/admin process | connect to the pipe and read frames; read LSASS memory | would see plaintext **or** LSASS content directly | on a DC already "game over": the same attacker can dump LSASS, load drivers, exfiltrate the AD database |
| Kernel attacker | read everything | everything | game over, not addressable |
| Pipe squatting before service start | create a same-named pipe | DLL would write to the wrong pipe | **defended**: `FILE_FLAG_FIRST_PIPE_INSTANCE` in the service + server identity check in the DLL (7.3) |

The decisive point: **during the `PasswordFilter` callback the password is
in plaintext inside LSASS anyway.** That is the architecture Microsoft
designed for *every* password filter. Encrypting the pipe would only protect
against attackers who can read kernel buffers but not LSASS — a practically
non-existent intermediate state. The DACL is the real access boundary.

### 7.3 Implemented hardenings

1. **Anti-squatting (service)**: the first pipe instance is created with
   `FILE_FLAG_FIRST_PIPE_INSTANCE`. If the name already exists (impostor
   before service start), creation fails, the service refuses to bind and
   logs an error event — it never sends into a foreign pipe. (The flag is
   per name and therefore only used for the first instance; afterwards the
   exclusivity of the name itself protects it.)
2. **Server identity check (DLL)**: after connecting, the DLL verifies with
   `GetNamedPipeServerProcessId` + `QueryFullProcessImageNameW` that the
   pipe server really is `adpasssvc.exe`. Any failure (wrong name, API
   failure, `OpenProcess` denied) → the connection is **closed before
   sending** → fail-open. Testable without a DC: `harness mockserver`
   (impostor pipe) + `harness dll …` → the DLL must not send anything.

### 7.4 Considered and rejected hardenings

- **Pipe encryption** (AES-GCM with a session-key handshake): deliberately
  rejected — see Appendix F. Main reasons: LSASS-inherent plaintext (7.2),
  DLL complexity risk, key management.
- Additional proxy-side checks remain unnecessary because the DACL makes
  the access decision.

---

## 8. Password filter API, ATTACHDLL/DETACHDLL and LSASS PPL

### 8.1 The two password filter callbacks

Windows uses two separate callbacks in a password filter DLL:

| Callback | When it runs | Purpose |
|---|---|---|
| `PasswordFilter()` | **before** the new password is stored | validates the new password; returns `TRUE`/`FALSE` |
| `PasswordChangeNotify()` | **after** all filters accepted and the password was stored | notifies the filter about the completed change |

Both callbacks receive the new plaintext password. “The password filter is
called twice” therefore means the two callback phases, not that
`PasswordFilter()` itself runs twice. The `SetOperation` parameter of
`PasswordFilter()` means **set rather than change** (for example an admin
reset), not “validation versus notification”.

ADpass deliberately implements `InitializeChangeNotify()` and
`PasswordFilter()`, but **not** `PasswordChangeNotify()`. Its purpose is
enforcement, not change forwarding. The DLL does not write password content
to disk, to the event log, to the pipe beyond the local DC, or to any other
sink. If `PasswordChangeNotify()` is added later, it must be a no-op unless
an explicit, documented forwarding feature is desired.

### 8.2 ATTACHDLL and DETACHDLL

`ADpassSvc.exe` can register and remove its own DLL token:

```bat
ADpassSvc.exe ATTACHDLL
ADpassSvc.exe DETACHDLL
```

Both commands are case-insensitive. They edit only the exact
`dastsPwdFilter` entry in
`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Notification Packages`; all
other entries and their order are preserved.

**ATTACHDLL preconditions**

1. The running `ADpassSvc.exe` is either directly in `System32` or is the
   binary configured for the installed `ADpassSvc` service.
2. `C:\Windows\System32\dastsPwdFilter.dll` exists.
3. The DLL carries the madeByDast ADpass version resource (`CompanyName`,
   `ProductName`, `FileDescription`, `InternalName` and
   `OriginalFilename`).
4. `Notification Packages` is missing or is `REG_MULTI_SZ`. A wrong type is
   refused.
5. The exact token `dastsPwdFilter` is not already present.

Before writing, `ATTACHDLL` evaluates the LSA-protection situation
(see 8.3) and refuses when attaching would be pointless:

| Situation | Behavior |
|---|---|
| `RunAsPPL=1` or `RunAsPPL=2` configured | **refused** (exit `2`): after the next reboot the DLL will not load, so rules would not be enforced. Message names the remedies (`RunAsPPL=0` + reboot — a UEFI lock requires physical presence confirmation at boot — or a DLL signed for protected processes) and offers `ATTACHDLL FORCE`. |
| LSASS currently runs protected (no/other `RunAsPPL` value — UEFI lock or OS default) | **refused** (exit `2`): same reasoning, live evidence via the process-protection query; a UEFI lock keeps protection active even with `RunAsPPL=0`. |
| No `RunAsPPL` value on a Windows version whose **new installations** default to PPL (Windows 11 ≥ 22H2, Windows Server ≥ 2025) | **warning**, then continues: on clean installs the DLL would not load; verify event `0x4000010C` after the reboot or set `RunAsPPL=0` explicitly. |
| `RunAsPPL=0` or an older OS without the value | proceeds; `RunAsPPL=0` prints an informational line. |

`ATTACHDLL FORCE` (case-insensitive) skips the refusal and attaches
anyway — useful when the operator plans to disable PPL or deploy a
properly signed DLL. The informational "already present" result is
returned before the PPL evaluation, so re-checking an existing install
never fails because of PPL.

If all preconditions pass, the token is appended. If it is already present,
the command succeeds without writing. A missing `Notification Packages`
value is created with only `dastsPwdFilter`.

**DETACHDLL preconditions**

1. `C:\Windows\System32\dastsPwdFilter.dll` exists and has the madeByDast
   ADpass version resource.
2. The registry value, if present, is `REG_MULTI_SZ`.

Only entries whose trimmed value is `dastsPwdFilter` (case-insensitive) are
removed; duplicates are removed as well. If nothing remains, the value is
written as an empty `REG_MULTI_SZ`; the value itself is not deleted.

Every failed precondition produces a message on **stderr** and exit code
`1`. An LSA-protection refusal produces exit code `2` (see the table
above). No registry write happens in either case. Success messages go to
stdout; a reboot is still required because LSASS loads password filters
only at boot.

### 8.3 LSASS PPL compatibility and the service guard

LSA protection (`RunAsPPL`) starts LSASS as a protected process. PPL loads
LSA plug-ins — including password filters — only when they meet Microsoft
signing requirements. An ordinary Authenticode certificate from DigiCert,
Certum or another commercial CA is not sufficient. When PPL is enforced,
`dastsPwdFilter.dll` is therefore not loaded. The DC continues to run and
stock AD complexity applies; ADpass is simply absent from the password
path.

The DLL writes a boot marker when LSASS actually loads it:

| Event | Type | Meaning |
|---|---|---|
| `0x4000010C` | Information | `dastsPwdFilter initialized (password filter loaded)` |

At service start, before opening the pipe or contacting AD, the service
checks:

1. `dastsPwdFilter` is present in `Notification Packages`.
2. Wininit event `12` exists in the `System` log since the last boot —
   LSASS started as a protected process.
3. No `0x4000010C` boot marker exists since the last boot.
4. Optionally, CodeIntegrity events `3033`/`3063` mention
   `dastsPwdFilter.dll` as additional evidence.

If 1–3 apply, the service logs event `0xC000010D`
(`ADP_MSG_PPL_BLOCKED`) and stops cleanly. The clean stop intentionally
does not trigger the configured failure-restart actions; monitoring should
watch for service `ADpassSvc` being stopped and for event `0xC000010D`.
Starting the service again repeats the check and stops it again while the
incompatibility exists.

If `RunAsPPL=1` or `2` is configured but Wininit event `12` is not present
yet, the service logs warning event `0x8000010E`
(`ADP_MSG_PPL_PENDING`) and continues running. That is the warning before
the reboot.

Do **not** enable `RunAsPPL` before auditing LSA plug-ins. The Microsoft
audit mode uses
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution
Options\LSASS.exe`, value `AuditLevel` = `DWORD 8`; after a reboot, check
CodeIntegrity events `3065`/`3066`. After enforcement, events `3033`/`3063`
name modules that were refused. With UEFI lock, rollback requires
Microsoft's opt-out tool and console access to the machine.

---

## Appendix A: obtaining objectSID / objectGUID

On a management system with RSAT (`ActiveDirectory` module):

```powershell
Import-Module ActiveDirectory

# objectSID of a group (for IsMemberOf)
(Get-ADGroup "GRP-DomainAdmins").ObjectSID.Value

# objectGUID of an OU (for IsLocatedIn/Below) - in registry format {…}
$g = (Get-ADOrganizationalUnit -Identity "OU=IT,OU=Corp,DC=corp,DC=local").ObjectGUID
"{$($g.ToString())}"

# objectSID of a user (for direct account rules, if ever needed)
(Get-ADUser jdoe).ObjectSID.Value
```

The GUID without curly braces also works; both forms are fine in registry
values (the comparison is case-insensitive).

## Appendix B: harness cheat sheet

    harness selftest                              all built-in tests
    harness rule "<condition>"                    check syntax
    harness regex "<pattern>" "<string>" [nocase] test the regex alone
    harness eval "<condition>" --dn <DN> --groups <S1,S2> --pwd <P>
                              [--account A] [--fullname F]
                              [--guidmap G=DN;…] [--oumap name=GUID;…]
                              [--patterns G:rx=Name;…]
                              evaluate a condition against synthetic data
                              (--oumap resolves KnownOU nice names at parse time,
                               --guidmap resolves GUIDs to DNs at evaluation time)
    harness validate <account> <fullname> <pwd> [set|change]   pipe test (service running)
    harness changepw <account> <old password> <new password>
                              real password change via NetUserChangePassword
                              (must run on the DC) - passes the genuine
                              LSASS password filter; on failure prints the
                              NetAPI status and, for restriction errors,
                              where to find the rule reason in the event log
    harness dll <account> <fullname> <pwd> [set|change] [--dll P]  LSASS mock
    harness pipe validate <account> <fullname> <pwd> [set]     pipe test (as `validate`)
    harness pipe raw <preset>                      malformed frame presets:
                              badmagic|badversion|badmsgtype|hugepayload|
                              sum-mismatch|oddlen|shortframe|garbage|stop-badtoken
                              -> expect NO-REPLY (disconnect), service stays alive
    harness pipe server <minlen> [delay_ms] [maxclients]
                              mock ruleserver on the real pipe: REJECT if the
                              password is shorter than <minlen>, else ACCEPT;
                              BUSY when more than <maxclients> are in flight
                              (use ADPASS_TRUST_ANY_SERVER=1 for the client)
    harness stop [token]                           send the stop token
    harness mockserver                            impostor pipe (verify DLL defense)

Example for S14 (user account, too-short password):

    harness eval "NOT IsMemberOf(\"S-1-5-21-1004166342-1234567890-987654321-512\") AND PwdMinLen(14) AND NotLike(\"common\") AND NotLike(\"company\")" --dn "CN=x,OU=Users,OU=Corp,DC=corp,DC=local" --pwd "MusterGmbH1!" --guidmap "{33333333-3333-3333-3333-333333333333}=OU=Corp,DC=corp,DC=local" --patterns "common:123=seq;company:mustergmbh=firma"

## Appendix C: event log reference

Source: `ADpassSvc`, log: *Application*. The service registers its source
itself at startup (EventMessageFile = service EXE).

| Event ID | Symbol | Type | Format |
|---|---|---|---|
| 0x40000101 | ADP_MSG_STARTED | Information | service started |
| 0x40000102 | ADP_MSG_STOPPED | Information | service stopped |
| 0x80000103 | ADP_MSG_REJECT | Warning | `Password for account %1 rejected by rule %2: %3` |
| 0x80000104 | ADP_MSG_RULE_SKIP | Warning | `Rule %1 skipped: %2` (parse error, missing policy) |
| 0x80000105 | ADP_MSG_WEIGHT_TIE | Warning | `… equal weight …` |
| 0xC0000106 | ADP_MSG_INTERNAL | Error | internal error (e.g. LDAP/SAM) — the password is accepted in that case |
| 0x80000107 | ADP_MSG_PATTERNS | Warning | regex error in patterns\ (group + value name) |
| 0x80000108 | ADP_MSG_CACHE | Warning | cache problems |
| 0x40000109 | ADP_MSG_KNOWNGROUPS | Information | `Known group aliases reloaded: %1` |
| 0x4000010A | ADP_MSG_KNOWNOU | Information | `Known OU mappings reloaded: %1` |
| 0x4000010B | ADP_MSG_ACCEPT | Information | `Password for account %1 accepted (%2)` — only at Debug level 2 |
| 0x4000010C | ADP_MSG_DLL_LOADED | Information | `dastsPwdFilter initialized (password filter loaded)` — boot marker |
| 0xC000010D | ADP_MSG_PPL_BLOCKED | Error | LSASS PPL is active and the DLL cannot load; the service stopped |
| 0x8000010E | ADP_MSG_PPL_PENDING | Warning | `RunAsPPL` is configured, but PPL is not active yet |

**No event contains password content.** Rejects name account, rule ID and
the failed predicate (e.g. `PwdMinLen(14)`, `NotLike(common/kbd-qwertz)`).

## Appendix D: troubleshooting

**Rule does not apply** — checklist:

1. `harness rule "<condition>"` → syntax OK? (Check the double escaping: .reg vs. DSL!)
2. Is the rule imported on **every writable DC**? The registry does not replicate.
3. Weight really higher than competing rules? Better: check the event log
   for WEIGHT_TIE/REJECT — they name the winning rule.
4. GUID correct? Look at `Cache\Ou\<guid>\Dn` — is the expected DN there?
5. Tokens: service accounts often land in an OU matched by a different
   Rules subkey (max-weight principle!) — replicate the selection with
   `harness eval`.

**Service not answering / passwords simply accepted:**

1. `sc query ADpassSvc`, STARTED event present?
2. Pipe exists? `[System.IO.Directory]::GetFiles("\\.\pipe\") | Select-String ADpass`
3. Mock from a **non-elevated** shell → pipe DACL (SYSTEM/Admins) refuses →
   DLL fails open → always TRUE. Test elevated!
4. `harness validate …` directly: shows the verdict or a transport error.

**LSASS does not load the DLL after reboot:**

1. `dastsPwdFilter` exactly like that in `Notification Packages` (no path, no
   `.dll`, REG_MULTI_SZ, do not remove existing entries!). Typical DC
   entries besides ours: `rassfm`, `scecli`, `PwdFilt` (Microsoft's stock
   password filter) — never touch those. The entry name must be unique
   among the DLLs in System32; a clash with a foreign DLL would overwrite
   the file on copy. Our name `dastsPwdFilter` is deliberately branded to
   stay unique.
2. Architecture x64? File in `C:\Windows\System32`?
3. Exports present? `dumpbin /EXPORTS dastsPwdFilter.dll` or `harness dll …`
4. Is LSA protection active? Check Wininit event `12` in the `System` log
   since the last boot. If `dastsPwdFilter` is in `Notification Packages`
   but event `0x4000010C` is missing, the service stops with event
   `0xC000010D`. Review CodeIntegrity events `3033`/`3063` and chapter 8.3.

**Equal-weight rules:** warning event 0x80000105 — assign unique weights
(32 bits of space).

## Appendix E: security model and limitations

The detailed pipe security analysis is in chapter 7. Additionally:

- **Fail-open everywhere**: service down, timeout, parse error, LDAP error →
  stock AD complexity. A configuration error can never lock anyone out, but
  also never make things stricter — monitoring the warning events is mandatory.
- **Plaintext**: the password travels LSASS → DLL → pipe (DACL: SYSTEM +
  Administrators only) → RAM of the service. No disk, no network, no log.
  Buffers are zeroed.
- **Tokens/SIDs instead of names**: rules reference objectSID/objectGUID —
  renaming and moving within the domain is harmless.
- **ADMT/cross-domain**: migration creates a new SID/GUID → review the rules.
- **New accounts**: shortly after creation `tokenGroups` may still show only
  the default groups — the first password set may yield a lower policy result.
- **Old password unknown**: increment patterns ("just bump the year") are
  not detectable by definition — only via pattern classes (S9/S10).
- **Registry does not replicate**: Rules/Policies/Patterns must be maintained
  on every writable DC (GPO registry preferences recommended).

## Appendix F: encryption — considered and rejected

During development, encrypting the pipe data stream was discussed.
Decision: **deliberately rejected**. This sketch is kept in case the risk
assessment ever changes.

### F.1 Why plaintext on the pipe is acceptable

Short form of chapter 7: the DACL is the access boundary; whoever can read
the pipe can also read LSASS — and the password sits in plaintext inside
LSASS for the callback anyway. Encryption moves no boundary that anyone
could cross without already being "game over".

### F.2 Rejected design: key via DLL export

Idea: the service loads the DLL at startup and calls an export handing it a
fresh AES key. **Does not work on principle:**

- DLL globals are **per process**: the service would arm its own DLL copy —
  the copy inside LSASS stays keyless.
- Every export is callable by any process that loads the DLL: an attacker
  could call `SetKey` with their own key before the service does (boot race)
  → DoS/fail-open; or with shared memory (`#pragma data_seg(".shared")`,
  which shares variables across **all** DLL instances) place the key into
  LSASS too — but then **every** process loading the System32 DLL reads the
  same section → key exposed.

### F.3 The correct design (if ever needed): session-key handshake

Uses the existing one-connection-per-check design:

```
DLL (LSASS)                                Service
  CreateFile (DACL)                 ->     ConnectNamedPipe
  MSG_HELLO  {protoVer}             ->
                                    <-     MSG_SESSIONKEY {aes256-key}  (fresh, BCryptGenRandom)
  MSG_VALIDATE  payload AES-GCM     ->     (header stays plaintext for framing,
  verdict AES-GCM                   <-      flag ADPASS_FLAG_ENCRYPTED, GCM tag in the frame)
  Disconnect — key zeroed
```

- No persistent key in LSASS memory (only ms per call)
- No new DLL export (no new callable attack surface)
- One-time key per connection → nonce reuse impossible
- Failure behavior stays fail-open; protocol version negotiated in HELLO;
  a legacy DLL produces a warning event in the service
- Config switch `RequireEncryption` (default on) for migration windows

Estimated effort: ~150 lines DLL + ~150 lines service + protocol v2.
Not implemented because of F.1.

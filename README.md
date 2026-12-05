# madeByDast ADpass

A password filter for **Active Directory** that enforces fine-grained,
rule-based password policies — running entirely on your Domain Controllers,
no additional server required.

Active Directory's built-in password policy is one-size-fits-all. ADpass
plugs into the standard password filter API but keeps the LSASS-resident DLL
deliberately tiny: it forwards every password change over a local named pipe
to a rule-engine service on the same DC. If the service is down, slow, or
misconfigured, the DLL fails open — the stock AD password complexity applies.
Plaintext passwords never leave the machine.

## How it works

```
LSASS (every writable DC)                 ADpassSvc.exe (same DC, LocalSystem)
+---------------------------+   named     +------------------------------------+
| pwdfilter.dll             |  pipe       |  multithreaded pipe server         |
|  PasswordFilter() ------- | madeByDast\ |  -> LsaLookupNames2   (SID)        |
|  on any error: TRUE       | ADpassSvc   |  -> LDAP localhost    (DN, groups)  |
|                           | <---------- |  -> rule evaluation  (Condition)   |
+---------------------------+ ACCEPT/     |  -> verdict (accept/reject/busy)   |
                              REJECT      +------------------------------------+
        plaintext passwords never leave the machine
```

## Features

- **Condition DSL** — one expression per rule combining account predicates
  and password predicates: `IsMemberOf(SID)`, `IsLocatedIn/IsLocatedBelow(GUID)`,
  `PwdMatch/PwdNotMatch(regex)`, `PwdMinLen(n)`, `NotLike(pattern-group)`,
  `NameNotIn("account")`, combined with `AND`, `OR`, `NOT` and parentheses.
- **Weighted rules** — full 32-bit weights; the highest-weight
  account-matching rule decides. Sub-OUs and privileged groups override their
  parents by weight, not by file order.
- **Policy macros** — common requirements (`MinLength`, `RequireUpper`, …)
  compile into the condition at load time.
- **Banned-pattern groups** (`NotLike`) — case-insensitive regexes
  (keyboard walks, sequences, company terms, weak roots) with the offending
  value name reported in the event log.
- **SID/GUID based** — rules reference objectSID and objectGUID, so renaming
  or moving groups/OUs does not break them (within a domain).
- **GUID→DN cache** — persisted in the registry, lazily refreshed in the
  background.
- **Unicode regex engine** — built in-house (no external dependency),
  operates on code points, supports `[ÄÖÜ]`, `{m,n}`, alternation, classes,
  case folding.
- **Safe by design** — fail-open at every layer, pipe DACL limited to
  SYSTEM/Administrators, zeroed password buffers, event-log diagnostics
  without password content, random in-memory stop token for clean shutdown.
- **Multithreaded service** — overlapped pipe accept loop, configurable
  client cap; one slow evaluation never blocks other DCs' password changes.

## Quick start

Build (pick one):

```bat
build_vs2022.bat        &rem Windows: auto-locates VS2022 (x64), MSVC + /MT
make all                &rem Linux cross build (mingw-w64 x86_64)
```

Deploy (condensed — full details in [INSTALL.md](INSTALL.md)):

1. copy `pwdfilter.dll` to `C:\Windows\System32`
2. install `ADpassSvc.exe` as a service and start it
3. add `pwdfilter` to `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Notification Packages`
4. reboot **every writable DC**

Test safely **before** touching LSASS:

```bat
harness.exe dll jdoe "John Doe" "SomePasswort1!"   &rem loads the real DLL like LSASS would
harness.exe validate jdoe "John Doe" "SomePasswort1!"  &rem pipe round-trip only
harness.exe selftest                              &rem built-in test suite
```

## Writing rules

Rules live in `HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\<nn>` as a
`Condition` (DSL expression) plus a `Weight` and optional `Policy` reference:

```reg
[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\03]
"Condition"="IsMemberOf(\"S-1-5-21-…-512\") AND PwdMinLen(20) AND NotLike(\"common\")"
"Weight"=dword:00000050
"Policy"="admin"
```

**[DOKU.md](DOKU.md)** is the full reference: registry schema, the evaluation
formulas, DSL and regex documentation, **14 ready-to-use example scenarios**
(regedit export format — baseline config, OU and group rules, service
accounts, Tier-0, banned-pattern groups, year/season blocking, passphrase
policies, a complete company rule set), PowerShell one-liners to obtain
objectSID/objectGUID, event-log reference and a troubleshooting checklist.

## Repository layout

| Path | Content |
|---|---|
| `common/` | portable building blocks: pipe protocol, regex engine, UTF/SID helpers |
| `pwdfilter/` | the LSASS DLL (exports `InitializeChangeNotify`, `PasswordFilter`) |
| `pwsvc/` | the service: pipe server, AD queries, rule engine, cache, patterns, events |
| `test/harness.c` | test tool: selftest, rule parser, DSL evaluation, LSASS mock, pipe client |
| `INSTALL.md` | build + deployment on Domain Controllers (German) |
| `DOKU.md` | configuration and rule reference with examples (German) |

## Security notes

- Fail-open everywhere: a broken configuration can **never** lock users out
  harder than stock AD — it can only be softer. Monitor the warning events.
- Passwords exist in memory only (LSASS → DLL → pipe → service RAM); nothing
  is written to disk or network, buffers are zeroed.
- The pipe is ACL'd to SYSTEM and Administrators; the mock test must run
  elevated for the same reason.
- Rules should reference objectSID/objectGUID — cross-domain migrations
  (ADMT) create new identities and need a rules review.

## Status

Production-ready core; a native Win32 rule editor (directory object picker)
is planned. MIT licensed — see [LICENSE](LICENSE).

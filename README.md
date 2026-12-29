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
+---------------------------+named       +---------------------------------+
| dastsPwdFilter.dll        |pipe        | multithreaded pipe server       |
|  PasswordFilter() ---     | madeByDast\|-> SID lookup    (LDAP subtree)  |
|                           | ADpassSvc  |-> <SID=..> BASE (DN, groups)    |
|                           | <--------- |-> rule evaluation (Condition)   |
+---------------------------+ACCEPT/     | -> verdict (accept/reject/busy) |
                             REJECT      +---------------------------------+
        plaintext passwords never leave the machine
```

## Features

- **Condition DSL** — one expression per rule combining account predicates
  and password predicates: `IsMemberOf(SID)`, `IsLocatedIn/IsLocatedBelow(GUID)`,
  `PwdMatch/PwdNotMatch(regex)`, `PwdMinLen(n)`, `PwdMinBits(n)`,
  `NotLike(pattern-group)`, `NameNotIn("account")`, combined with `AND`,
  `OR`, `NOT` and parentheses (multi-line conditions are fine).
- **Weighted rules** — full 32-bit weights; the highest-weight
  account-matching rule decides. Sub-OUs and privileged groups override their
  parents by weight, not by file order. Rule selection never depends on the
  password, so the winner is deterministic and auditable.
- **Well-known group aliases** — `IsMemberOf("Domain Admins")` works without
  copying domain-specific SIDs: the service seeds a `KnownGroups` lookup list
  (alias → RID or full SID, trusts supported), resolves the domain SID once
  at startup and re-reads the list live.
- **Policy macros** — common requirements (`MinLength`, `MinBits`,
  `RequireUpper`, …) compile into the condition at load time.
- **Banned-pattern groups** (`NotLike`) — case-insensitive regexes
  (keyboard walks, sequences, company terms, weak roots) with the offending
  value name reported in the event log. A ready-made QWERTZ **and** QWERTY
  keyboard-walk group ships with the examples.
- **Strength estimation** — `PwdMinBits(n)` scores a password with a
  deterministic, dictionary-free zxcvbn-style heuristic (charset pools,
  repetition/sequence/keyboard-walk/year deductions) — `uu HH uu HH uu`
  scores 38 bits, a random 16-character mixed password ~105. Fully
  specified and unit-tested, no external dependency.
- **SID/GUID based** — rules reference objectSID and objectGUID (or friendly
  names from the KnownGroups/KnownOUs lists), so renaming or moving
  groups/OUs does not break them (within a domain).
- **GUID→DN cache** — persisted in the registry, lazily refreshed in the
  background (never on the hot path).
- **Unicode regex engine** — built in-house (no external dependency),
  operates on code points, supports `[ÄÖÜ]`, `{m,n}`, alternation, classes,
  case folding.
- **Registry editor GUI** (`ADpassGui.exe`) — dialog-based, 7 tabs
  (Rules, Policies, Patterns, KnownOU, KnownGroups, Service, Test), live
  regex/alias/GUID validation in a status line, AD tree browser to pick
  OUs/groups with their objectGUID/objectSid, a rule scan that lists
  unresolvable names, and a Test tab that evaluates a condition
  against sample data with the service's own rule engine, Apply-only
  registry writes. Runs elevated (manifest), DPI aware.
- **Safe by design** — fail-open at every layer, pipe DACL limited to
  SYSTEM/Administrators, zeroed password buffers, event-log diagnostics
  without password content, random in-memory stop token for clean shutdown.
  The DLL implements `PasswordFilter` enforcement only; `PasswordChangeNotify`
  is deliberately not implemented.
- **LSASS PPL guard** — LSA protection blocks non-Microsoft password filters.
  The DLL logs a load marker when LSASS really loaded it; if PPL then blocks
  the DLL, the service logs an error event and stops cleanly instead of
  pretending the rules are enforced.
- **Multithreaded service** — overlapped pipe accept loop, configurable
  client cap; one slow evaluation never blocks other DCs' password changes.
- **Machine accounts are exempt by design** — computer/trust accounts
  (names ending in `$`) get OS-managed random passwords; the filter passes
  them before any service contact.

## What we thought about

A password filter is a small program with an unfair share of edge cases.
These are real findings from development and a live Domain Controller —
each one is a bug that would have shipped silently, or a design decision
that is documented (see `HANDOFF.md` for the full list):

**Protocol & memory safety**

- The pipe payload concatenates account, display name and password as
  UTF-16LE **without separators** — the first DC test exposed a service
  that glued all three together for its account lookup (`account lookup
  failed for 'danielDaniel Stephanuhu'`) and even read past the payload
  into uninitialized heap. Fix: a tested, endian-safe split helper.
- The message-table event IDs were truncated by a generated `(WORD)` cast
  — every event was logged as its low 16 bits, so Event Viewer never found
  the message text. Found via `Qualifiers="0"` in the event XML.

**Windows platform traps**

- **LSASS is a protected process (PPL)** — `OutputDebugString` from the
  filter DLL never reaches DebugView. Diagnostics therefore go to the
  event log, including the OS error code of every fail-open.
- **Admin password resets invoke password filters too** (verified on a
  live DC) — only history/age are waived. Your rules must survive the
  reset path, and ADUC error boxes double as a fail-open detector.
- **Machine accounts** (`name$`) get 120-character random passwords
  rotated every 30 days — the filter exempts them *before* any frame is
  built, using `UNICODE_STRING.Length` (no `wcslen`: the buffers are not
  NUL-terminated).
- `NetUserChangePassword` lost its domain parameter with MS16-101; the
  pipe listener race between pipe instances (a client can hit the gap
  between two instances and get a silent fail-open) is closed from both
  sides: the next instance is created immediately on connect, and the
  client retries `ERROR_FILE_NOT_FOUND`.
- A negated regex class `[^A-Za-z0-9]` matched *digits* until the
  character-range complement learned to sort its ranges first.
- `%s` with a `char*` in a wide printf prints CJK garbage — three
  occurrences in the wild, plus a cast variant on a rule ID
  (`rejected by rule ㈰`). A script (`make audit`) now greps the codebase
  for the whole bug class, since mingw's gcc cannot type-check wide
  varargs.
- Dialog templates are compiled into read-only `.rsrc` sections by
  modern linkers — patching the font size in place works in Wine and
  faults on real Windows. The template is copied to the heap first.
- The generated message-table header typed event IDs as `WORD`,
  truncating severity bits (Event Viewer: "message not found" for every
  event). Now `DWORD`.

**Diagnostics you can actually use**

- Every fail-open is an event-log error with the OS error code — visible
  from inside LSASS, no debugger attached.
- `harness.exe` drives the real chain end to end: `dll` (LSASS-mock),
  `validate` (pipe round-trip), `changepw` (a genuine
  `NetUserChangePassword` through LSASS), `mockserver` (impostor-pipe
  test for the server-identity check), and malformed-frame presets —
  wrapped in a Wine e2e suite (35+ checks) and a scripted GUI suite.
- All binary payloads and all host-testable logic (protocol, regex,
  DSL, strength estimator) run their unit batteries on Linux too, so
  `make test` works without Windows.

**Failure behavior as a feature**

- Fail-open everywhere: service down, slow, overloaded (BUSY), rule
  parse error, lookup failure — the stock AD complexity applies. The
  system degrades to "slightly weaker policy", never to "locked out".
- A missing pattern group makes `NotLike` silently pass; the docs say so
  explicitly, and the rule scan warns about what it *can* check.

**Password quality, measured not vibes**

- `PwdMinBits` comes with a published formula, reference values, and a
  selftest battery calibrated against an independent implementation —
  the junk password that motivated it (`uu HH uu HH uu`) now fails on
  word length, total length *and* estimated bits.

## Quick start

Build (pick one):

```bat
build_vs2022.bat        &rem Windows: auto-locates VS2022 (x64), MSVC + /MT
make all                &rem Linux cross build (mingw-w64 x86_64)
```

The service manages itself: `ADpassSvc.exe INSTALL START` (elevated)
creates and starts it with automatic start, description and failure-restart
actions — no `sc` needed. `STOP`, `UNINSTALL`, `AUTO`, `MANUAL` likewise.
`ATTACHDLL` / `DETACHDLL` add or remove only the `dastsPwdFilter` entry in
`Notification Packages` after verifying the System32 DLL's version resource.
Quick interactive test without installing anything (on Windows):
`ADpassSvc.exe RUN` runs the service on the console.

Deploy (condensed — full details in [INSTALL.md](INSTALL.md)):

1. copy `dastsPwdFilter.dll` to `C:\Windows\System32`
2. install `ADpassSvc.exe` as a service and start it
3. run `ADpassSvc.exe ATTACHDLL` (or add `dastsPwdFilter` to
   `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Notification Packages`)
4. reboot **every writable DC**

Test safely **before** touching LSASS:

```bat
harness.exe dll jdoe "John Doe" "SomePasswort1!"   &rem loads the real DLL like LSASS would
harness.exe validate jdoe "John Doe" "SomePasswort1!"  &rem pipe round-trip only
harness.exe changepw jdoe "<old>" "<new>"          &rem genuine NetUserChangePassword through LSASS (run on the DC)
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
formulas, DSL and regex documentation, the `PwdMinBits` algorithm,
**15 ready-to-use example scenarios**
(regedit export format — baseline config, OU and group rules, service
accounts, Tier-0, banned-pattern groups, year/season blocking, passphrase
policies, identity classes with keyboard-walk blocking, a complete company
rule set), PowerShell one-liners to obtain objectSID/objectGUID,
event-log reference and a troubleshooting checklist.

**The example rules are compliance-driven:** the identity-classes ruleset
in **[DOKU.md](DOKU.md)** (scenario S15 — technical / administrative /
personal classes, with `PwdMinBits` and keyboard-walk blocking) was derived
from **NIS 2 and ISO 27001** password requirements — the original trigger
for this project. It is a starting point: every organization tunes the
rules to its own policy — ADpass ships the engine, not a one-size-fits-all
rule set.

## Repository layout

| Path | Content |
|---|---|
| `common/` | portable building blocks: pipe protocol, regex engine, UTF/SID helpers |
| `pwdfilter/` | the LSASS DLL `dastsPwdFilter.dll` (exports `InitializeChangeNotify`, `PasswordFilter`) |
| `pwsvc/` | the service: pipe server, AD queries, rule engine, cache, patterns, events |
| `test/harness.c` | test tool: selftest, rule parser, DSL evaluation, LSASS mock, pipe client |
| `gui/` | `ADpassGui.exe`: dialog-based registry editor (7 tabs incl. KnownOU, AD tree browser, live validation, rule scan, test evaluator) |
| `INSTALL.md` | build + deployment on Domain Controllers |
| `DOKU.md` | configuration and rule reference with 15 example scenarios |

## Security notes

- Fail-open everywhere: a broken configuration can **never** lock users out
  harder than stock AD — it can only be softer. Monitor the warning events.
- Passwords exist in memory only (LSASS → DLL → pipe → service RAM); nothing
  is written to disk or network, buffers are zeroed.
- The pipe is a local **kernel object**: data moves user buffer → kernel
  buffer → user buffer, no network stack involved. Access is decided by the
  pipe DACL (SYSTEM + Administrators only); remote SMB access
  (`\\dc\pipe\…`) is checked against the same DACL.
- The DLL verifies the pipe server's identity (process image must be
  `ADpassSvc.exe`) and the service claims the pipe name exclusively
  (`FILE_FLAG_FIRST_PIPE_INSTANCE`) — pipe squatting is detected and refused.
- Plaintext on the pipe is a deliberate decision: during the
  `PasswordFilter` callback the password is inherently in plaintext inside
  LSASS anyway (true for *every* Windows password filter). Anyone able to
  read the pipe can read LSASS directly. Full reasoning in `DOKU.md`,
  chapter 7 (plus the considered-and-rejected encryption design in its
  appendix).
- The mock test must run elevated for the same DACL reason.
- Rules should reference objectSID/objectGUID — cross-domain migrations
  (ADMT) create new identities and need a rules review.

## Status

Field-proven on a live Domain Controller: rule evaluation, event logging,
the GUI, and the full LSASS chain (DLL in Notification Packages, real
password changes and admin resets) have been verified against genuine AD.
`HANDOFF.md` documents 38 findings from that process — read it if you want
to see what a password filter runs into when it meets the real world.
Binaries are versioned via the embedded version resource
(`common/version.h` is the single source) and Authenticode-signed.
MIT licensed — see [LICENSE](LICENSE).

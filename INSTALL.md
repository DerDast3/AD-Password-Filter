# madeByDast ADpass — Installation & Operation

A password filter for Active Directory: a small LSASS DLL (`dastsPwdFilter.dll`)
does not check passwords itself — it asks a local service (`ADpassSvc.exe`)
on the same Domain Controller via a named pipe. If the service is not
running (or does not answer), **only the stock AD password complexity**
applies (fail-open). Plaintext passwords never leave the DC.

**How rules, policies, patterns and the DSL work — including 15 ready-made
scenarios in regedit format — is covered in [DOKU.md](DOKU.md).**

## Components

| File | Purpose |
|---|---|
| `build/dastsPwdFilter.dll` | LSASS password filter (pipe client only, fail-open) |
| `build/ADpassSvc.exe` | service: pipe server, AD queries, rule evaluator |
| `build/harness.exe` | test tool (Windows): `selftest`, `regex`, `rule`, `eval`, `validate`, `dll`, `stop`, `mockserver` |
| `build/harness_host` | test tool (Linux, native): `selftest`, `regex`, `rule`, `eval` |
| `build/ADpassGui.exe` | registry editor GUI (elevated; tabs for rules/policies/patterns/known OUs/known groups/service + test tab, Apply-only writes) |

Build on Linux (mingw-w64 cross): `make all` (artifacts in `build/`),
`make test` (native selftest under Linux).

## Building on Windows with VS2022 x64

No project needed — a single batch file: `build_vs2022.bat`.

Prerequisite: VS2022 with the "Desktop development with C++" workload
(MSVC + Windows SDK). Either

- open the "x64 Native Tools Command Prompt for VS 2022" and run
  `build_vs2022.bat`, or
- run the batch directly (it locates VS itself via vswhere and calls
  `vcvarsall.bat x64`).

The script builds with `cl.exe` (no mingw involved):

- `/MT` static CRT → **no** VC redistributable required (the DLL then only
  depends on KERNEL32/ADVAPI32)
- `/GS`, `/O2`, `/std:c11`
- message table via `mc.exe` + `rc.exe` (instead of windmc/windres)
- DLL exports via `pwdfilter\dastsPwdFilter.def` (/DEF:)

Result in `build\`: `dastsPwdFilter.dll`, `ADpassSvc.exe`, `harness.exe`
+ `harness.exe selftest` runs automatically as a smoke test.

The resources (`mc`/`rc`) are built in step [1/6] **before** the first link
step — otherwise `LNK1104` occurs because `ver_dll.res` does not exist yet.

## Rollout to every writable DC

1. copy `dastsPwdFilter.dll` to `C:\Windows\System32\` (x64).
2. copy `ADpassSvc.exe` e.g. to `C:\Program Files\madeByDast\ADpass\`.
3. install and start the service (elevated):

       ADpassSvc.exe INSTALL START

   `INSTALL` creates the service with the binary's own path, automatic
   start, display name, description and failure-restart actions
   (5s/10s/30s). Further service management — all without `sc`:

       ADpassSvc.exe START | STOP | UNINSTALL
       ADpassSvc.exe AUTO   (start type automatic)
       ADpassSvc.exe MANUAL (start type manual)
       ADpassSvc.exe ATTACHDLL
       ADpassSvc.exe DETACHDLL

   Quick test without installing: `ADpassSvc.exe RUN` (see below).
   (`sc create ADpassSvc ...` remains possible as an alternative — the
   binary path must then point to the EXE.)

4. register the DLL (REG_MULTI_SZ, name **without** path/extension):

       ADpassSvc.exe ATTACHDLL

    The command runs elevated and only writes the exact `dastsPwdFilter`
    entry. It succeeds when the running service EXE is directly in System32
    or is the binary configured for the installed `ADpassSvc` service, the
    DLL in System32 carries the madeByDast ADpass version resource, and
    `Notification Packages` is `REG_MULTI_SZ` or missing. All other entries
    are preserved; failures are reported on stderr with exit code 1.

    **LSA-protection check:** before writing, the command evaluates
    `RunAsPPL` and the live LSASS protection state. With `RunAsPPL=1`/`2`
    configured, or LSASS currently running protected (UEFI lock / OS
    default), the attach is **refused with exit code 2** — the DLL is not
    signed for protected processes and would never load. On Windows
    versions whose new installations default to PPL (Windows 11 ≥ 22H2,
    Server 2025) with no `RunAsPPL` value set, a warning is printed and the
    attach continues. `ADpassSvc.exe ATTACHDLL FORCE` attaches anyway.
    Details in DOKU.md 8.2/8.3.


   The equivalent registry edit is:

       HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Notification Packages
           keep existing entries, append "dastsPwdFilter"

   **Caution — the entry name must be unique and must not be confused with
   Microsoft components.** Typical existing entries on a DC: `rassfm`,
   `scecli` and `PwdFilt` (the built-in Windows password filter
   `pwdfilt.dll`). Never remove or replace those — append our entry.
   Every entry names a DLL that LSASS loads from System32; a name clash
   with another vendor's DLL would overwrite the file on copy. Our name
   `dastsPwdFilter` is deliberately branded to stay unique.

   To remove only our token later, use:

       ADpassSvc.exe DETACHDLL

   It first verifies that the System32 DLL is our DLL, then removes only
   exact `dastsPwdFilter` entries. Other Notification Packages entries
   and their order are preserved; an empty result is written as an empty
   `REG_MULTI_SZ`, not by deleting the value.

5. **reboot the DC** (LSASS loads filters only at startup).

Repeat steps 1–5 on **every writable DC**. The rules are not replicated
by AD itself — keep them identical via GPO registry preferences or a
script.

**LDAP target:** each service instance binds to its **own** FQDN
(`ComputerNameDnsFullyQualified`, e.g. `hamburg.ah.etzel31.com`), never
to another DC. Multi-DC and multi-domain forests therefore keep working
when the PDC or a remote-site DC is down. With `Debug=1` the start log
shows the choice: `service LDAP host: <fqdn> (self)`.

## LSASS PPL / RunAsPPL

LSA protection (`RunAsPPL`) starts LSASS as a protected process and loads
LSA plug-ins only when they meet Microsoft signing requirements. Ordinary
Authenticode certificates do not satisfy this. With PPL enforced,
`dastsPwdFilter.dll` is not loaded. The DC keeps working with stock AD
complexity; ADpass rules are not enforced.

The DLL writes an Application event `0x4000010C`
(`dastsPwdFilter initialized (password filter loaded)`) when LSASS loads
it. The service checks this marker at start. If `dastsPwdFilter` is still
in Notification Packages, Wininit event `12` proves PPL is active and no
DLL marker exists, the service logs error event `0xC000010D` and stops
cleanly. Restarting the service repeats that check.

Before enabling `RunAsPPL`, audit plug-ins using Microsoft's audit mode:
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution
Options\LSASS.exe`, `AuditLevel` = `DWORD 8`, then reboot and inspect
CodeIntegrity events `3065`/`3066`. After enforcement, events
`3033`/`3063` show refused modules. Do not enable the UEFI lock until the
audit is clean; rollback then requires Microsoft's opt-out tool and
console access. See DOKU.md chapter 8.3.

## Configuration

```
HKLM\SOFTWARE\madeByDast\ADpassSvc
  MaxClients        REG_DWORD  max. concurrent pipe clients (default 32)
  ConnectTimeoutMs  REG_DWORD  wait for a pipe instance (default 1000)
  IoTimeoutMs       REG_DWORD  read/write timeout (default 2000)
  CacheRefreshSec   REG_DWORD  GUID->DN cache refresh interval (default 900)
  Rules\<nn>\       Condition  REG_SZ  condition (DSL, see DOKU.md)
                    Weight     REG_DWORD  32 bit; highest weight wins
                    Policy     REG_SZ  optional: macro set under Policies\
  Policies\<name>\  MinLength, MinBits, RequireUpper, RequireLower,
                    RequireDigit, RequireSpecial, ForbidAccountName,
                    ForbidFullName (compiled into the condition as AND
                    terms at load time)
  Cache\            GUID->DN cache + DomainSid (maintained by the service)
  KnownGroups\      alias -> RID or full SID, seeded at startup with the
                    well-known groups ("Domain Admins"=512, "Administrators"
                    ="S-1-5-32-544", ...); live re-read, admin-extendable,
                    used by IsMemberOf("nice name")
```

Banned password patterns (for `NotLike`), case-insensitive:

```
HKLM\SOFTWARE\madeByDast\patterns\<group-name>\<freely chosen name> = REG_SZ "<regex>"
e.g.  HKLM\...\patterns\common\kbd-row  = "qwertz"
      HKLM\...\patterns\common\digits   = "123"
```

## Quick interactive start (no service installation)

For quick tests the service can run directly on the console:

    ADpassSvc.exe RUN

(same as `--console`): prints the pipe name and the current stop token,
Ctrl+C stops it. `ADpassSvc.exe --help` lists the modes. Everything else
(service start, mock tests) works as described below — `harness dll ...`
connects to the pipe regardless of whether the service was installed as a
service or started with RUN.

## Testing without a DC

    harness.exe rule "(IsMemberOf(\"S-1-5-32-544\") AND PwdMinLen(8))"
    harness.exe eval "IsMemberOf(\"S-1-5-32-544\") AND PwdMinLen(8)" --groups S-1-5-32-544 --pwd short
    harness.exe regex "[A-Z]{2,3}" aBCd
    harness.exe selftest

On the DC (service running): `harness.exe validate <user> <fullname> <pwd> [set|change]`.

## LSASS mock: test dastsPwdFilter.dll WITHOUT Notification Packages

`harness.exe dll` loads the real DLL the way LSASS would (LoadLibrary +
direct calls to `InitializeChangeNotify` and `PasswordFilter`). The DC
stays untouched — as long as `dastsPwdFilter` is **not** listed under
`Notification Packages` and no reboot happened, LSASS is not involved.

    harness.exe dll <account> <fullname> <password> [set|change] [--dll <path>]

- without `--dll` the DLL is loaded via the search order (application
  directory, `C:\Windows\System32\`, current directory)
- output: `InitializeChangeNotify -> TRUE/FALSE` and
  `PasswordFilter(set=..., account=...) -> TRUE (accept) / FALSE (reject)`

Procedure on the DC:

1. install/start `ADpassSvc.exe` (see above), do **not** register
   `dastsPwdFilter.dll` yet
2. elevated (Administrator) shell: `harness.exe dll jdoe "John Doe" "Testpasswort1!"`
3. expectation: `InitializeChangeNotify -> TRUE` and the verdict of your
   rules (accept/reject per `Rules\` in the registry); rejects appear in
   the event log like real password changes
4. stop the service and repeat step 2: `PasswordFilter -> TRUE`
   (fail-open, stock AD applies) — verify exactly this behavior!
5. only when everything fits: add `dastsPwdFilter` to `Notification Packages`
   + reboot

Note: the pipe DACL allows only SYSTEM and Administrators — start the mock
from an elevated shell, otherwise the pipe connect fails and the DLL fails
open (TRUE), which would paint a misleading all-green test picture.

Pipe-squatting defense test without a DC: `harness.exe mockserver` creates
an impostor pipe with the same name; a following `harness.exe dll …` must
send nothing (the DLL checks the server process identity).

## Stopping the service cleanly

`sc stop ADpassSvc` — the control handler internally sends the random stop
token generated at startup through the service's own pipe (fallback: sets
the flags directly). The token lives in RAM only; a manual stop via the
pipe is not intended.

## Versions and releases

The version lives in exactly one place: **`common/version.h`** (major/minor/
patch, prerelease marker, version string). At build time it is compiled
automatically as a version resource into all three artifacts — visible in
file properties → details, or via `(Get-Item .\dastsPwdFilter.dll).VersionInfo`.

Release flow:

1. bump `common/version.h` (e.g. `0.9.0-beta` → `1.0.0`, setting
   `ADP_VERSION_IS_PRERELEASE` to `0` and `ADP_VERSION_PRERELEASE` to `""`)
2. `build_vs2022.bat` → copy the 3 files from `build\` into the `Release\` folder
3. adapt `RELEASE_NOTES.md` (text before the hash table)

The script checks by itself: completeness of the three files, PE-x64
format, embedded version resource (detects forgotten rebuilds), freshness
relative to the last build-relevant commit, signing plausibility
(Authenticode FileVersion: counter in field 3, signing date as days since
1900-01-01 in field 4) — then creates tag, release and assets on GitHub.
The zip `adpass-<version>-win64.zip` contains the binaries + all markdown
docs.

**Two-certificate rule (HANDOFF #51):** GitHub releases must carry the
**private Certum Authenticode** signature. Builds made in the company are
signed with the **DigiCert** company certificate and are **hard-blocked**
by the release script (no `--force` override). After signing at home,
run the Windows-side check before uploading:

```powershell
powershell -ExecutionPolicy Bypass -File tools\verify_sig.ps1
```
(every binary must report the Certum issuer; DigiCert or unsigned → do
not upload)

**Caution with DLL updates:** a new DLL version must be rolled out to
**every writable DC** and the DC **rebooted** — LSASS loads password
filters only at system start.

## Troubleshooting / diagnostics

`HKLM\SOFTWARE\madeByDast\ADpassSvc\Debug` is a level switch (live, no
restart needed; or the env var `ADPASS_DEBUG=<level>`):

- **0** - off (default)
- **1** - diagnostics traces: **ADpassSvc** frame/verdict traces on stderr
  (`RUN` console) and OutputDebugString (DebugView when installed as a
  service); **dastsPwdFilter.dll** traces every `PasswordFilter` call
  (account, set/change, lengths, connect result, server identity check
  result, verdict); **ADpassGui** logs model load, listview population and
  apply events to `%ProgramData%\madeByDast\ADpassGui.log`
- **2** - level 1 **plus** an Information event (source `ADpassSvc`,
  event 0x4000010B) for every *accepted* password: account and deciding
  rule (`(no rule)` when no rule matched). Fail-open accepts are *not*
  logged as accepts - they already carry their own INTERNAL event.

  Caution: the Application event log is readable by ordinary users by
  default (unlike the Security log, where AD itself gates password-change
  events). Level 2 therefore exposes password-change timing per account -
  enable it temporarily for diagnostics, not as a permanent setting.

The GUI also stores its dialog scaling reference resolution under
`HKLM\...\ADpassGui` (`DesignWidth`/`DesignHeight`, seeded with
1920x1080) - adjust if the layout does not fit a screen.

## Known limitations

- Brand-new accounts may briefly show only their default groups on the
  first password set.
- Cross-domain (ADMT) migration invalidates SID/GUID-based rules.
- Service outage = stock AD complexity (by design, fail-open).
- **Password filters run on admin resets too.** ADUC "Reset password",
  `NetUserSetInfo` and `Set-ADAccountPassword` invoke `PasswordFilter`
  exactly like the user-initiated change path (verified in the field) —
  only password history/age are waived on resets. Admin-set passwords
  must satisfy the ADpass rules; a weak reset is refused with the usual
  policy error. Test both paths with `harness changepw` (change) and
  ADUC (reset).
- **Machine accounts (`name$`) are exempt by design.** Windows rotates
  their passwords automatically; the filter passes them unconditionally
  (checked in the DLL before any service contact, and again in the
  service). Do not create *user* accounts whose name ends with `$` —
  they would be exempted too (ADUC blocks those names, PowerShell does
  not).
- The registry is not replicated: Rules/Policies/Patterns must be
  maintained on every writable DC (GPO registry preferences recommended).
- **LSA protection (`RunAsPPL`) blocks non-Microsoft LSA plug-ins**, including
  `dastsPwdFilter.dll`. The service guard reports this with event
  `0xC000010D` and stops; see the section above.
- Windows password filters have two callback phases: `PasswordFilter` for
  validation and `PasswordChangeNotify` after the password is stored. ADpass
  implements only the validation path and deliberately has no change
  notification forwarding.

## GUI editor

`ADpassGui.exe` (start elevated) edits the whole rule structure locally:
rules, policies, patterns, known OUs, known groups and service settings,
with live validation, a rule scan ("Check rules" — lists every referenced
name that cannot be resolved) and a test evaluator. It writes only on
Apply; the service picks changes up live.

Tabs: Rules, Policies, Patterns, **KnownOU** (nice name -> objectGUID),
**KnownGroups** (nice name -> RID/full SID), Service, Test. The **Add**
button on both known-* tabs opens an AD tree browser (OUs + containers;
groups with a distinct icon, only groups selectable there) and inserts the
selected object automatically — with a unique `-1`/`-2` name suffix on
name collisions, or by selecting the existing entry when the SID/GUID is
already present. The browser finds the DC via DsGetDcName and therefore
also runs on **member servers** (not only on the DC itself); the tree is
enumerated in the background, so the dialog opens immediately and large
domains stay responsive. On machines that are not domain-joined it
reports an error and closes.

## Test tab with live AD data

The GUI has a **Help** tab rendering the full DOKU.md as formatted RTF
(embedded via `gui/doku.rtf`; regenerate after DOKU.md changes with
`make doku-rtf` or `mdrtf.exe convert DOKU.md gui/doku.rtf`).

The GUI's **Test** tab evaluates a condition against sample data. With the
**Load from AD** button it becomes a real "what would happen to account X
with password Y?" tool: enter a sAMAccountName, press **Load from AD** and
the fields DN, Groups (tokenGroups SIDs) and Fullname are filled from the
domain (the DC is discovered via DsGetDcName, so this also works on member
servers). Accepted input forms: plain sAMAccountName, DOMAIN\user
(the named domain's DC is resolved) and user@upn. The lookup searches
the AD directly by (sAMAccountName=...) - it does NOT use the local
LSA, so a same-named local machine account does not shadow the domain
account. `IsMemberOf` then evaluates against the real memberships and
`IsLocatedIn/IsLocatedBelow` resolve their GUIDs via LDAP. Without a
reachable AD those predicates evaluate FALSE and the dry evaluator still
works. **Leave the condition empty and Evaluate tests ALL rules exactly
like the service**: policy terms compiled in, account match per rule,
max-weight winner (lower subkey number wins ties), skipped rules reported
- with a detailed result (winner, verdict, failed predicate, ACCEPT/REJECT).

## Wine test suite (no AD / no elevation needed)

Quick native battery (also on a DC or any Windows box):
**`test\run_tests.bat`** — selftest, 12 deterministic eval patterns, pipe
tests against a running ADpassSvc (malformed frames + live verdict, skipped
when the service is down) and the DLL mock. PASS/FAIL summary; exit code is
non-zero on failures.

Two scripted test suites run the whole pipeline under Wine:

- **`test/wine_e2e.sh`** — protocol + service: selftest, harness eval cases,
  rule-load debug traces, mock ruleserver verdict mapping (REJECT/ACCEPT/
  SET/BUSY), real-service fail-open verdicts, 9 malformed-frame presets
  (service must survive), DLL mock (fail-open), stop-token shutdown.
- **`test/wine_gui_test.sh`** — GUI: mock AD tree browser (see below),
  Add-flow for KnownOU/KnownGroups incl. duplicate and name-suffix handling,
  Apply (success + refusal on unresolved rule names), rule scan.

The GUI browser has a built-in mock AD mode for tests on machines without
AD: set `ADPASS_MOCKAD=1` (sample tree corp.local with OUs, containers and
groups) and optionally `ADPASS_MOCKAD_PICK=<name>` to auto-expand/select.
Scripted hooks: `ADPASS_GUI_AUTOADD=ou|group` runs the real Add flow,
`ADPASS_GUI_AUTOAPPLY=1` applies afterwards, `ADPASS_GUI_AUTOCHECK=1` runs
the rule scan. `ADPASS_TRUST_ANY_SERVER=1` lets the harness talk to the
mock ruleserver (skips only the client-side server identity check, which is
a test-only bypass — the DLL always enforces it).

Debug level 1 (`ADPASS_DEBUG=1` or registry `Debug`=1) additionally traces
rule loads (`[dbg] rule <id> loaded|SKIPPED`), KnownGroups/KnownOUs reloads
and the stop token.

**Crash analysis under Wine:** `winedbg` is available; `winedbg --gdb`
exposes a gdb-remote stub (attach with `gdb -ex "target remote :51515"` if a
PE-capable gdb is installed). For a quick backtrace run
`winedbg --command "info prog"`, then `attach <pid>` + `bt`. Not part of the
automated suites — used ad hoc when a test finds a crash.

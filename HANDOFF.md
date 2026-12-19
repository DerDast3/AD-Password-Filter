# SESSION-HANDOFF — madeByDast ADpass

**Zweck dieses Dokuments:** Vollständige Übergabe an eine neue KI-Session.
Alles Wissenswerte über Stand, Architektur, Entscheidungen, gefundene Bugs,
Workflows und offene Punkte. Ergänzt README.md (Englisch, Überblick),
INSTALL.md (Deployment) und DOKU.md (Regel-Referenz, 14 Szenarien).

Stand: 2026-12-08, ~800k Token Session-Kontext, Version 0.9.0-beta,
Commit `a5c7b55`, Repo github.com/DerDast3/AD-Password-Filter (public, main).
Release-Assets v0.9.0-beta = signierter Build 08.12.2026 17:59 des Users
(alle Fixes bis Bug #26; Sessions-Rollover nach ~800k Token).

---

## 1. Projekt in einem Satz

Password-Filter für Active Directory: eine kleine LSASS-DLL
(`dastsPwdFilter.dll`) delegiert jede Passwort-Prüfung über eine lokale
Named Pipe an einen Dienst (`ADpassSvc.exe`) auf **demselben DC** — der
Dienst wertet gewichtete Regeln (Condition-DSL) aus. **Fail-open überall:**
Dienst aus/Timeout/Fehler → Standard-AD-Komplexität gilt weiter. Klartext-
Passwörter verlassen den DC nie.

## 2. Komponenten & Dateien

| Pfad | Inhalt |
|---|---|
| `common/protocol.h`, `common/proto.c` | Pipe-Protokoll v1: Magic 0x41445031, 32-Byte-Header (magic/version/msgType/flags/accountLen/fullnameLen/pwdLen/payloadLen, LE), Payload = account‖fullname‖pwd als UTF-16LE; msgType 1=VALIDATE 2=STOP; Verdicts 0=REJECT 1=ACCEPT 2=BUSY; `adp_frame_header_check` (Header-only-Prüfung!) und `adp_frame_parse` (voll) |
| `common/rex.h/.c` | **Eigene Regex-Engine** (~900 Zeilen, Unicode-Codepoints aus UTF-8, Backtracking-VM): Literale, `.`, `[..]`/`[^..]` inkl. Bereiche, `^ $`, `* + ?`, `{m,n}` (≤4096, auch `{n,}` offen), `|`, `()`, `\d \D \w \W \s \S \n \r \t \xHH \uHHHH`; **keine** Backrefs/Lookahead/Lazy; REX_NOCASE (nur NotLike nutzt das); Limits REX_MAX_PROG 16384 Instruktionen, 2M Steps |
| `common/pwdstrength.h/.c` | `adp_pwd_bits(utf8,len)` — zxcvbn-lite Passwort-Bits-Schätzung (Q8.8-Festkomma-log2-Tabelle über 15 Pool-Kombis aus L26/U26/D10/O33; effektive Länge E=min(L,2·distinct); Abzüge für Runs≥3, α/digit-Sequenzen≥3, Keyboard-Walks≥4 (5 Zeilen beide Layouts beide Richtungen), Jahre 19xx/20xx −6 max2; Floor 0); Host-getestet (Selftest-Batterie = Python-Referenz kalibriert) |
| `common/util.c` | UTF-16↔UTF-8 (eigene Konverter), `adp_dn_endswith` (DN-Suffix mit ','-Boundary), `adp_dn_parent`, `adp_contains_ci` (ASCII-Fold) |
| `common/sids.h` + `sids_win.c` / `sids_host.c` | `adp_sid` als **Werttyp** {len,bytes}; from_string (Win: ConvertStringSidToSid / Host: eigener Parser), from_binary, free (nur bytes!), equal; array_free für kontinuierliche Arrays |
| `common/knowngroups_seed.h` | Geteilte Seed-Tabelle (16 Well-known-Einträge) für Dienst-INIT **und** GUI-INIT |
| `pwdfilter/pwdfilter.c` + `pipeclient.c/h` + `dastsPwdFilter.def` | LSASS-DLL: `InitializeChangeNotify`/`PasswordFilter` (Exports, x64 unmgangled); pipeclient: per-Call Connect (3 Versuche bei BUSY), **is_trusted_server()** (Server-PID → QueryFullProcessImageNameW muss auf `adpasssvc.exe` enden — vor jedem Senden!), overlapped Write/Read mit Timeouts, Fail-open TRUE bei JEDEM Fehler; Debug-Traces (Registry `Debug`=1 oder Env `ADPASS_DEBUG`) → OutputDebugString + stdout bei Console |
| `pwsvc/pwsvc.c` | SCM-Service: multithreaded overlapped Accept-Loop (Semaphor MaxClients, **FILE_FLAG_FIRST_PIPE_INSTANCE** nur bei der ersten Instanz), Stop-Token (64 Hex, nur RAM; SCM-Ctrl sendet ihn durch die eigene Pipe, Fallback: Globals), `--console`/`RUN` (interaktiv, Ctrl+C sauber), **Selbstverwaltung**: INSTALL/UNINSTALL/START/STOP/AUTO/MANUAL (INSTALL setzt Binärpfad, Auto-Start, DisplayName, Description, Failure-Restart 5/10/30s — kein `sc` nötig), `--help` |
| `pwsvc/adquery.c` | LsaLookupNames2 (Konto→SID, Argumentreihenfolge Domains-vor-Sids!), LDAP localhost (wldap32, `#define LDAP_UNICODE 0` vor Include!): `<SID=…>`-Base → distinguishedName + tokenGroups; `adq_dn_from_guid` (`<GUID=…>`); `adq_domain_sid` (LsaQueryInformationPolicy/PolicyAccountDomainInformation) |
| `pwsvc/rules.c/.h` | DSL-Parser (rekursiv: OR < AND < NOT, Klammern, Funktionsaufrufe, Strings mit `\"`/`\\`), Evaluator (Account-Kontext = Passwort-Prädikate TRUE), `adp_rules_add` (sortiert nach Weight desc), `adp_rule_select` (höchstes Weight; Gleichstand → niedrigere Subkey-Nummer + Reason für Event), `adp_rule_evaluate` (volle Condition, Reason = erstes FALSE-Prädikat); Alias-Resolver-Callback für IsMemberOf |
| `pwsvc/cache.c` | GUID→DN-Cache: Registry `Cache\Ou\<guid>\{Dn,ResolvedAt}` + `Cache\Epoch`; on-miss + lazy Hintergrund-Refresh (CacheRefreshSec); schreibt `Cache\DomainSid` (aus knowngroups? Nein — aus kg_init/adquery) |
| `pwsvc/knowngroups.c` | KnownGroups-INIT (seed-if-missing aus `common/knowngroups_seed.h`), Live-Reload (RegQueryInfoKey-Stamp pro Validierung → Reload + Info-Event), Resolver: Alias → RID (Domain-SID + RID) oder volle SID |
| `pwsvc/knownou.c/.h` | KnownOUs (`KnownOUs\<nice>` = objectGUID), Live-Reload wie KnownGroups (Info-Event 0x4000010A), `ou_resolve` (CI-Name→GUID); kein Seed (site-spezifisch) |
| `pwsvc/patterns.c` | patterns\<gruppe>\-Baum laden (regex kompiliert REX_NOCASE), Stamp-Change-Detection, `adp_patterns_check` |
| `pwsvc/events.c` + `messages.mc` | Event-Log Quelle „ADpassSvc" (Application), Message-Table via windmc/mc; IDs: 0x40000101 STARTED, 0x40000102 STOPPED, 0x80000103 REJECT (`account/rule/reason`), 0x80000104 RULE_SKIP, 0x80000105 WEIGHT_TIE, 0xC0000106 INTERNAL, 0x80000107 PATTERNS, 0x80000108 CACHE, 0x40000109 KNOWNGROUPS, 0x4000010A KNOWNOU, 0x4000010B ACCEPT (nur Debug-Level 2); **nie Passwortinhalte** |
| `gui/` | `adpassgui.c` (~2400 Zeilen), `adbrowse.c/.h` (AD-Baum-Browser: LDAP localhost, TreeView lazy Expand, Modi OU (OUs+Container selektierbar → objectGUID) und Group (Gruppen mit eigenem Icon, nur Gruppen selektierbar → objectSid); Add-Buttons mit eindeutigem `-#`-Namens-Suffix bzw. Selektion des bestehenden Eintrags bei gleichem Wert), `dialogscale.c/h`, `gui.rc` (+ `ou.ico`/`group.ico`), `resource.h`, `app.manifest` — siehe Abschnitt GUI |
| `test/harness.c` | `selftest` (Protokoll/UTF/SID/Regex/DSL-Batterie), `regex`, `rule`, `eval` (Synthetic-Daten: --dn --groups --pwd --account --fullname --guidmap G=D;… --patterns G:rx=Name;… --domain SID), `validate` (Pipe), `dll` (**LSASS-Mock**: LoadLibrary + PasswordFilter direkt), `stop`, `mockserver` (Impostor-Pipe zum Testen der Server-Identitätsprüfung) |
| `Makefile` | mingw-w64 Cross-Build: `make all` (dastsPwdFilter.dll, ADpassSvc.exe, harness.exe, ADpassGui.exe), `make test` (natives Host-Selftest); GUI linkt jetzt auch -lwldap32 (AD-Browser) |
| `build_vs2022.bat` | MSVC-Build: **Reihenfolge [1/6] Resources (mc+rc) VOR den Link-Schritten** (sonst LNK1104 ver_dll.res), /MT statisch, /std:c11, windmc→mc.exe windres→rc.exe; DLL mit advapi32.lib; Service mit knownou.c; **[6/6] ADpassGui.exe** mit /SUBSYSTEM:WINDOWS + wldap32.lib |
| `make_release.sh` | Release-Tool: Version aus common/version.h, prüft Release/-Vollständigkeit + PE-x64 + eingebettete Versions-Resource + Frische (vs. build-relevante Commits) + **Signatur-Plausibilität** (FileVersion Feld 3 = Zähler, Feld 4 = Tage seit 1.1.1900, muss ≥ Build-Datum), baut Zip (Binaries + MDs), Tag + GitHub-Release per API (`uploads.github.com` für Assets!), idempotent bei existierendem Release; Optionen --dry-run/--draft/--force |
| `common/version.h` | **Single Source of Version**: MAJOR/MINOR/PATCH/IS_PRERELEASE/PRERELEASE/STRING (aktuell 0.9.0-beta) |
| `DOKU.md` | Regel-Referenz (Englisch): Registry-Schema, Formeln, DSL, Regex, **14 Szenarien** als regedit-Blöcke, Pipe-Sicherheit (Kap. 7), Anhang F (Verschlüsselung verworfen) |
| `INSTALL.md` | Deployment, VS2022-Bau, LSASS-Mock-Test, Versionen/Releases, Troubleshooting |
| `README.md` | Englischer Überblick für GitHub |

## 3. Registry-Struktur (komplett)

```
HKLM\SOFTWARE\madeByDast\ADpassSvc
  Debug              DWORD  0/1/2 - Level: 0 aus, 1 Diagnose-Traces (live,
                     alle Komponenten), 2 = 1 + ACCEPT-Informationsevents
                     (0x4000010B, account + rule oder "(no rule)"; Fail-open
                     wird NICHT als ACCEPT geloggt). Achtung: Application-Log
                     ist default von normalen Usern lesbar -> Level 2 nur
                     temporär ( leaks Passwortwechsel-Zeitpunkte )
  MaxClients         DWORD  32      (1-1024)
  ConnectTimeoutMs   DWORD  1000    (100-60000)
  IoTimeoutMs        DWORD  2000    (100-60000)
  CacheRefreshSec    DWORD  900     (30-86400)
   Rules\<01..N>\     Condition(REG_SZ) Weight(DWORD) Policy(REG_SZ optional)
   Policies\<name>\   MinLength + MinBits + RequireUpper/Lower/Digit/Special +
                      ForbidAccountName/ForbidFullName (DWORDs; werden beim
                      Laden als AND-Terme in die Condition kompiliert:
                      MinLength→PwdMinLen(n), MinBits→PwdMinBits(n),
                      RequireUpper→PwdMatch("[A-Z]"),
                      RequireSpecial→PwdMatch("[^A-Za-z0-9]"), ForbidAccountName→NameNotIn("account"))
  patterns\<gruppe>\<frei>  REG_SZ regex (case-insensitive Substring)
  Patterns\<gruppe>\<frei>  REG_SZ regex (case-insensitive Substring)
  KnownGroups\<nice>  REG_SZ "RID" (nur Ziffern) oder "S-1-…" (volle SID,
                      auch für Trusts/Trees); INIT seed-if-missing die 16
                      Well-known-Einträge (512-521 domänen-scoped + S-1-5-32-544..551 BUILTIN)
  KnownOUs\<nice>     REG_SZ objectGUID (32 Hex mit Bindestrichen, {} optional);
                      Auflösung Name→GUID zur Regel-Ladezeit; Live-Reload
                      (Änderung → Rules werden neu geparst); kein Seed
  Cache\             DomainSid + Ou\<guid>\{Dn,ResolvedAt} + Epoch (vom Dienst)
  Debug              siehe oben

HKLM\SOFTWARE\madeByDast\ADpassGui
  DesignWidth/DesignHeight  DWORD 1920/1080 — Referenzauflösung für den
                     Dialog-Font-Scale (seed-if-missing, editierbar)
```

**Pipe:** `\\.\pipe\madeByDast\ADpassSvc`, DACL `D:(A;;FA;;;SY)(A;;FA;;;BA)`.

## 4. Auswertungslogik (Formeln)

```
Selektion: AccountMatch(r) = Condition(r) mit Passwort-Prädikaten = TRUE
           Winner = argmax Weight(r) über alle r mit AccountMatch(r)
           Gleichstand → niedrigere Subkey-Nummer + WEIGHT_TIE-Event
Urteil:    Verdict = Condition_Winner(Account, Password) ? ACCEPT : REJECT
           (Reason = erstes FALSE-Prädikat → Event REJECT)
Fail-open: Winner=∅ → ACCEPT; Parsefehler → Regel skip + Event;
           LDAP/LSA-Fehler → ACCEPT + INTERNAL-Event; Dienst aus → DLL TRUE
```

DSL-Funktionen: `IsMemberOf(SID|Alias)`, `IsLocatedIn(GUID|KnownOU-Name)`
(Parent-DN == Resolved), `IsLocatedBelow(GUID|KnownOU-Name)` (DN-Suffix,
inkl. gleich; Name→GUID einmalig beim Regel-Laden via `adp_set_guid_resolver`,
unbekannter Name → Parsefehler → Regel skip), `PwdMatch(rx)`,
`PwdNotMatch(rx)`, `PwdMinLen(n)` (UTF-8-Bytes), `PwdMinBits(n)`
(zxcvbn-lite-Schätzung, common/pwdstrength.c, DOKU 3.6.1), `NotLike(gruppe)`,
`NameNotIn("account"|"fullname")` (feste Schlüsselwörter, <3 Zeichen ignoriert,
Falsch-Argument fällt auf account zurück). Details + 14 Szenarien: DOKU.md.

**Wichtig:** Regel-Auswahl hängt NIE vom Passwort ab; keine Regel → ACCEPT;
`IsLocated*` in der GUI-Test-Auswertung immer FALSE (kein LDAP im GUI).

## 5. Sicherheit (Entscheidungen dokumentiert)

- DACL SYSTEM+Admins ist die Zugriffsgrenze; Passwort liegt im Callback
  ohnehin im Klartext in LSASS (für JEDEN Password-Filter) → Pipe-Verschlüsselung
  bewusst verworfen, Design-Skizze (Session-Key-Handshake) in DOKU Anhang F.
- DLL prüft Pipe-Server-Identität (muss ADpassSvc.exe sein); Dienst
  FIRST_PIPE_INSTANCE gegen Squatting.
- DLL darf nicht gelinkt werden ohne advapi32 (Reg*-Funktionen im Debug-Pfad)!
- DLL in LSASS: nur OutputDebugString + stdout bei gültigem Console-Handle,
  keine MessageBox, Passwort-Buffer genullt.

## 6. Gefundene und gefixte Bugs (Recherche-Wert!)

1. **payload_len nie aus Header übernommen** (client_thread) → jeder
   Validate-Frame wurde ohne Verdict disconnectet. Gefunden durch
   Wine-Roundtrip-Test. Fix: `payload_len = hdr.payload_len;` nach
   `adp_frame_header_check`.
2. **Frame-Parse auf Teil-Frame** — zuerst `adp_frame_header_check`
   (nur Header), Payload lesen, DANN vollständiges `adp_frame_parse`.
3. **DS_CONTROL-Childs: 0-Höhe/garbage DLU** — DS_CONTROL-Dialoge erzeugen
   keinen Template-Font. Fix: Font explizit erzeugen (DszInit, skaliert),
   WM_SETFONT an das Child (DefDlgProc verteilt), dann jedes Control aus
   dem Template neu positionieren (`dsz_relayout`, DIALOGEX-aware Walker).
4. **DIALOGEX-Offsets**: style DWORD bei Byte 12 (nicht 0), Header 26 Bytes
   (13 WORDs), cdit bei WORD-Index 8, Font-Block: pointsize/weight/italic+
   charset dann typeface. Klassisch: style@0, Header 9 WORDs.
5. **mingw `_vsnwprintf` kennt `%hs` nicht zuverlässig** → chinesische
   Zeichen. Fix: `%hs` vermeiden, char* an Aufrufstelle konvertieren
   (GUI: `widen()`-Helper, `%ls`).
6. **pkill -f self-match**: `pkill -9 -f wine` killt die eigene Shell
   (Kommandozeile enthält "wine") → `-x` (exakter Name) verwenden.
7. **LNK2019 advapi32** im DLL-Link nach Debug-Ausbau → `-ladvapi32`/
   `advapi32.lib` explizit.
8. **make_release.sh**: Assets müssen nach `uploads.github.com` (nicht
   api.github.com); Frische-Check nur gegen build-relevante Commits;
   existierendes Release → ID nachladen statt Abbruch.
9. **build_vs2022.bat Reihenfolge**: Resources (mc+rc) zuerst, sonst
   LNK1104 ver_dll.res; `/DEF:` hinter `/link` (sonst cl parst es als /D-Makro).
10. **dsz_patch schrieb in die gelockte Resource** (SampleDialogZeug-Muster):
    MSVC-17.14-Linker mappt `.rsrc` **READONLY** → Access Violation beim
    ersten GuiCreateDialogParam auf ECHTEM Windows (drwtsn32.log,
    `ADpassGui!dsz_patch+0x103`, Fault-Adresse = Imagebase+0x4D392E = mitten
    in .rsrc; mingw- und MSVC-Build haben .rsrc READONLY, nur **Wine**
    erzwingt die Sektionsrechte nicht → alle Wine-Tests liefen grün).
    SampleDialogZeug funktioniert beim User, weil dessen Linker .rsrc
    schreibbar mappt — das Muster ist **linker-abhängig, nicht portabel**.
    Fix: Template per HeapAlloc+memcpy kopieren, Kopie patchen,
    CreateDialogIndirectParamW mit der Kopie, HeapFree danach.
12. **Statusf mit %s + char*** (zweites Mal, gui/adpassgui.c:1814
    "Regex OK - %s the sample password") → chinesische Zeichen; Konvention
    bleibt: NIE %s/%hs in Wide-Formatstrings, immer widen() + %ls.
13. **LDAP-Bind kann endlos hängen** (firewalled DC, wines wldap32):
    ab_ldap_connect macht jetzt ldap_connect() mit 5s-Timeout VOR bind_s.
    Und: schlägt DsGetDcName fehl (nicht domain-joined), wird gar kein
    LDAP-Versuch mehr gestartet — sofort sauberer Fehler.
14. **Double-Free im AD-Browser (im Feld gecrasht, drwtsn32.log:
    c0000374 in `ab_worker`-free, vorher c0000005 in WLDAP32-Suche).**
    Ownership-Protokoll war zweiseitig: Handler gab die Batch frei, Worker
    freite bei `SendMessageW == 0`. Wird das Dialogfenster WAEHREND der
    Verarbeitung zerstoert (Auto-Close nach Root-Fehler, Cancel in der
    MessageBox-Pump), liefert SendMessage 0 - obwohl der Handler die
    Batch schon freigegeben hat -> Double-Free -> Heap korrupt -> die
    naechsten Allokationen (wldap32!) krachen mit AV an anderer Stelle.
24. **Load-from-AD findet nicht jeden Account** (im Feld: 'dast' ->
    Fehler, 'dastx' -> ok): (a) LsaLookupNames2 (Schritt 1, KEIN LDAP)
    praefertiert bei unqualifiziertem Namen die LOKALE SAM der Maschine -
    existiert lokal ein gleichnamiges Konto (User-Fall: lokales 'dast'
    neben etzel31\dast), kommt die Maschinen-SID zurueck und der
    <SID=...>-LDAP-Read am Domänen-DC failt. (b) der Name wurde
    byte-weise Latin-1 nach UTF-16 gewandelt (Umlaute zerstoert).
    Fix: adq_lookup_samaccount (adquery.c) sucht DIREKT per
    (sAMAccountName=...) mit W-API (defaultNamingContext aus rootDSE,
    RFC-4515-Escape, UPN- und DOMAIN\user-Formen, adq_ldap_connect_host
    mit Timeout), GUI nimmt ihn primaer + DsGetDcName(DOMAIN) fuer
    DOMAIN\user, LSA nur noch als Fallback (mit
    adp_utf8_to_utf16 statt Byte-Cast). adbrowse_find_dc_for_domain
    (DsGetDcNameA mit DomainName) fuer Cross-Domain.
    Fix: Handler nur-lesend (Tree-Rows besitzen Kopien), Worker freit
    IMMER nach SendMessage-Rueckkehr (zugestellt oder nicht).
15. **Attribut-Liste fuer LDAP-Suche ohne NULL-Terminator** (im Feld:
    Gruppen-Modus crashte in WLDAP32!ldap_search_sA, OU-Modus lief):
    `PCHAR attrs[4]` mit `attrs[3] = group_mode ? "objectSid" : NULL` -
    im OU-Modus terminierte attrs[3], im Gruppen-Modus lief wldap32 beim
    ANSI->Wide-Converting hinter das Array (strlen ueber Stack-Garbage).
    Fix: `PCHAR attrs[5]`, objectSid immer anfordern (OUs haben keins),
    attrs[4] = NULL. Merksatz: Attrs-Arrays fuer wldap32 IMMER explizit
    NULL-terminieren, egal welche Zweige sie fuellen.
21. **class_complement verlangt sortierte Ranges** (im Feld gefunden,
    sicherheitsrelevant!): `[^A-Za-z0-9]` fuegt die Ranges in
    Einfuege-Reihenfolge hinzu (A-Z, a-z, 0-9) - der Komplement-Durchlauf
    erwartete sortiert und verschluckte die unsortierten 0-9 -> die
    negierte Klasse matchte ZIFFERN (und je nach Reihenfolge mehr):
    RequireSpecial-Praedikate (PwdMatch("[^A-Za-z0-9]")) waren wirkungslos,
    4-von-4-Regeln faktisch 3-von-4. Selftest hatte es verpasst ("ab!"
    matcht zufaellig auch korrekt). Fix: tmp vor dem Durchlauf nach lo
    sortieren (Insertion-Sort); Regressionen in der rex-Batterie
    (abc/aA0/uhuUHUuhuUHU7890 -> NO-MATCH, ab! -> MATCH).
22. **RCDATA statt Custom-Resource-Type:**25. **Load-from-AD Groups-Feld Muell + Rule-01-False-Win auf
    Member-Maschinen:** (a) in der Gruppen-Liste wurde adp_sid_free je
    Eintrag IM Loop gerufen und DANACH adp_sid_array_free ueber alle ->
    Double-Free, Heap korrupt, das Groups-Feld zeigte Muell. (b)
    adq_domain_sid nutzte PolicyAccountDomainInformation - auf
    Member-Maschinen die LOKALE SAM-Domaene (Maschinen-SID!) statt der
    AD-Domaene -> KnownGroups-RID-Komposition ("Domain Users"=513)
    produzierte die falsche SID -> IsMemberOf("Domain Users") FALSE ->
    Regel 01 (NOT NOT) gewann faelschlich mit echten tokenGroups.
    Fix: kein adp_sid_free im Loop; PolicyPrimaryDomainInformation
26. **adp_sid_from_binary ohne Strukturpruefung:** tokenGroups-Bervals
    wurden unveraendert uebernommen (nur Laenge 8..68 geprueft) - ein
    ungueltiger Berval ergab einen "SID"-Block, dessen SubAuth-Count
    hinter dem Block lag; ConvertSidToStringSidA las darueber und
    produzierte Muell im ersten Groups-Feld-Eintrag ("`!Q"). Fix:
    Strukturpruefung (Revision 1, SubAuth-Count*4+8 == Laenge) in
    sids_win.c UND sids_host.c.
    (gejointe Domaene, auf DCs identisch) in adquery UND GUI.
23. **Statusf mit %s + char*** (DRITTES Auftreten, im Test-Tab
    "Load from AD": "Account lookup failed for '%s'" + "AD read failed
    ...") -> chinesische Zeichen, wenn das SAM-Konto nicht gefunden wird.
    Beide mit widen()+%ls gefixt. **Zaun:** mingw-gcc kann wchar_t-
    Varargs nicht typ-checken (`format(__wchar_t__,...)` ununterstuetzt)
    - stattdessen `tools/audit_fmt.sh` (make audit): grept Statusf/
    _snwprintf mit %s+narrow und dbg_logf/snprintf mit %ls. Bei neuen
    Apply/Startup-Dirty in ANDEREN Tabs (Service/KnownOU/KnownGroups/
    Patterns/Policies): gleiche Klasse - Content-Vergleich vor MarkDirty
    in allen EN_CHANGE-Handlern (Service-Felder vs g_maxclients/...,
    kg/ou/pattern Edits vs Modell, P_MINLEN vs Policy). Wine-Check:
    Startup -> Close ohne Prompt, null MarkDirty im Log.
 `IDR_X RCDATA "file"` +
    `FindResourceW(..., RT_RCDATA)` - ein eigener Type-Name ("RTF") wurde
    von FindResource nicht gefunden (User-Hinweis aus der md2rtf-Session).
27. **Payload-Split ohne NUL-Terminierung (erster DC-Praxistest!):**
    Der Pipe-Payload ist account‖fullname‖pwd ohne Trenner; pwsvc
    client_thread castete die Felder direkt in wchar_t* und validate_process
    nutzte wcslen() -> lief über die Feldgrenzen: account =
    "danielDaniel Stephanuhu" (Beweis im INTERNAL-Event-Text!), lookup
    scheiterte IMMER -> Fail-open ACCEPT bei jeder Validierung. Zusätzlich
    las pwd-wcslen hinter das Payload-Ende in uninitialisierten
    64K-HeapBuffer (OOB-Read). Unter Wine unsichtbar (Lookup failt dort
    ohnehin -> fail-open; Mock-Ruleserver parst selbst mit Längen).
    Fix: adp_payload_split() in common/proto.c (eine Allokation, Kopie mit
    NUL-Lücken, Endian-safe, prüft Summe/Geradzahligkeit), client_thread
    nutzt sie, SecureZeroMemory + free danach. Selftest-Batterie
    (u16_is-Helper für host/portable UTF-16-Vergleiche) + Achtung:
    Test-Payloads müssen echtes UTF-16LE sein (ASCII-memcpy ist falsch!).
28. **Event-IDs durch (WORD)-Cast trunkiert (DC-Praxistest):** mc-Header
    mit MessageIdTypedef=WORD definiert ADP_MSG_* als `(WORD) 0xC0000106`
    -> beim DWORD-Parameter von adp_events_log/ReportEvent truncate die
    Severity/Facility-Bits: geloggt wurde 0x106 (Qualifiers="0" im
    Event-XML!), Event Viewer findet die Message nicht ("The message
    resource is present but the message was not found in the message
    table" für ALLE Events). Die MSG00001.bin enthält die vollen 32-Bit-IDs
    - nur der Header-Cast war falsch.     Fix: MessageIdTypedef=DWORD in
    messages.mc -> (DWORD)-Casts im generierten messages.h.
29. **Narrow char* als wchar_t* gecastet (REJECT-Event, DC-Praxistest):**
    validate_process übergab `(const wchar_t *)rule->id` (char[32]!)
    direkt an adp_events_log -> als UTF-16 gelesen: "rejected by rule
    ㈰" (0x3230). cast-Variante der %s/Wide-Falle - audit_fmt.sh sah sie
    nicht (prüft nur Formatstrings). Fix: widen_ascii()-Helper in pwsvc.c
    (byteweise ASCII->wchar, ersetzt die beiden wreason-Kopierloops),
    Regel-ID wird vor dem Loggen gewidnet. audit_fmt.sh erweitert:
    FAIL auf `(const wchar_t*)`-Casts auf struct-Member (->id/.name/...),
    NOTE auf Casts ohne 'w'-Namenspräfix (Konvention: UTF-16-Buffer
    heißen w*/gw/nw/aw).
30. **ACCEPT-Events opt-in (Debug-Level 2), DC-Praxistest 2:** User-Wunsch
    "erfolgreiche Passwortänderungen mitloggen". Risiko-Abwägung:
    Application-Log ist default von normalen Usern lesbar (AD loggt
    4723/4724 ins Security-Log, admin-gated) -> Zeitpunkte von
    Passwortwechseln wären Recon-Signal. Deshalb kein default-on:
    `Debug` ist jetzt Level 0/1/2, Level 2 loggt ADP_MSG_ACCEPT
    (0x4000010B) "Password for account %1 accepted (%2)" mit Rule-ID
    oder "(no rule)". dbg_enabled() -> dbg_level() (Registry live,
    ADPASS_DEBUG-Env geparst, clamp 0..2). Fail-open-ACCEPTs bewusst
    NICHT als ACCEPT geloggt     (haben bereits INTERNAL-Events).
31. **Regel-03-Lücke + PwdMinBits + keyboard-NotLike (DC-Praxistest 2):**
    User fand "uu HH uu HH uu" (14 Zeichen, 5 Junk-Wörter) für Regel 03
    akzeptabel-gut. Ursache: der 5-6-Wörter-Zweig hatte KEINE Längen-/
    Wortlängen-Anforderung. Fixes: (a) Regel 03 Wort-Zweig jetzt
    PwdMinLen(20) AND Wörter à ≥3 (`\S{3,}`); (b) neues DSL-Prädikat
    PwdMinBits(n) (common/pwdstrength.c, zxcvbn-lite, Formel in DOKU
    3.6.1; erst 3·distinct, nach Messung auf 2·distinct geschärft —
    "uuuu Hhhh …" hätte mit 3·D noch 76 Bits bekommen); (c) Policy-Macro
    MinBits (Dienst + GUI-Feld IDC_P_MINBITS 2112 + gui_append_policy_terms
    nach MinLength); (d) examples/identitaetsklassen.reg: keyboard-Block
    (24 4-Zeichen-Fenster beider Layouts + Zahlenreihe, "erty" bewusst
    weggelassen — false positive "Liberty!"), alle Rules um
    NotLike("keyboard") ergänzt, Policy personal neu (MinBits=60;
    ursprünglich 50 geplant, Messung: "uu HH uu HH uu" = 57 Bits!).
    Referenzwerte in DOKU 3.6.1 + Selftest. Deploy: ADpassSvc.exe +
    ADpassGui.exe (DLL unverändert).
32. **[REVIDIERT durch #37!] Admin-Resets umgehen Password-Filter
    (DC-Praxistest 3):** User hängte die DLL in Notification Packages,
    testete ADUC-Reset -> "uhu" abgelehnt ohne ADpassSvc-Event.
    DAMALS geschlussfolgert: Resets rufen den Filter nicht. STIMMT NICHT
    - die DLL war zu dem Zeitpunkt noch gar nicht in LSASS geladen
    (Reboot kam erst danach). 16.12-Feldbeweis: zwei ADUC-Resets
    (MichaelA/MichaelP) erzeugten korrekte REJECT-Events mit v3-Reasons!
    Was bei Resets tatsächlich NICHT greift: Kennwort-Historie/-Alter.
    Teile dieses Eintrags bleiben gültig: `harness changepw` neu
    (NetUserChangePassword, NULL-Domain - seit MS16-2016 kein Domain-Arg
    mehr; FormatMessageW mit netmsg.dll, Klartext-Deutung 86/1324/5,
    SecureZeroMemory, SetConsoleOutputCP(CP_UTF8)); netapi32 in beiden
    Build-Listen; changepw nicht in den Wine-Suiten.
33. **Patterns-Pfad-Divergenz (DC-Praxistest 4, User-Fund):** Dienst
    las `SOFTWARE\madeByDast\patterns`, GUI las/schrieb
    `SOFTWARE\madeByDast\ADpassSvc\patterns` -> im GUI Patterns-Tab
    angelegte Gruppen sah der Dienst NIE (NotLike silent TRUE, genau die
    in DOKU 2.4 neu dokumentierte Falle). DOKU war selbst inkonsistent
    (2.4 vs. S8-Reg-Blöcke). User-Entscheid: ALLES des Dienstes gehört
    unter `HKLM\SOFTWARE\madeByDast\ADpassSvc`, Patterns eine Ebene
    tiefer (`ADpassSvc\patterns`), GUI-Settings unter `ADpassGui`.
    Fix: ADP_PATTERNS_ROOT in patterns.c auf ADpassSvc\patterns; GUI
    zurück auf Original (APP_REG_PATTERNS + root\patterns-Lesepfad);
    ungenutzte ADP_PATTERNS_ROOT-Define in pwsvc.c entfernt;
    wine_e2e-Seeds + identitaetsklassen.reg + DOKU 2.4 auf den neuen
    Pfad. Migration: alten Schlüssel `SOFTWARE\madeByDast\patterns` auf
    dem DC löschen, .reg v3 importieren.
34. **FontSize-Override wirkungslos (User-Fund, DC-Praxistest 4):**
    dsz_reg_dword war generisch "lese/seede + Klemmung auf >=320"
    (Klemmung galt DesignWidth/Height) - DszInit nutzte sie auch für
    FontSize: 4..96 wurde zu 320 geklemmt -> Override-Check (fs>3 &&
    fs<97) immer FALSE. Zusätzlich mäkelte der Seed-Pfad den Admin-Wert
    bei jedem Start auf 320 um. Fix: min-Klemmung als Parameter
    (DesignWidth/Height min=320, FontSize min=0). Wine-Verifikation:
    FontSize=14 -> "[dbg] dsz: DIALOGEX pointsize 11 -> 14 (scale 1.27)"
    je Template.
11. **cl D8003 + C1083 mit /Fa-Listing**: `/Fa"build\asm\"` ist tödlich —
    der Backslash vor dem schließenden Quote wirkt als Escape, frisst das
    Quote und schluckt alle Quelldateien (D8003). Und `/Fa` kennt anders als
    `/Fo` KEINE Kolon-Form: `/Fa:build\asm\` erzeugt Dateinamen wie
    `:build\asm\util.cod` (C1083 Invalid argument). Zwei Arbeitsformen:
    getrennt `/FAsc` + `/Fabuild\asm\` — wobei die zweite die Modifier der
    ersten verwerfen kann — oder sicher in EINEM Argument (User-Muster,
    bewährt): `/FAscbuild\asm\` (Modifier + Verzeichnis, Endung Backslash;
    das schließende Quote von `set "FLAGS=..."` steht direkt nach dem
    Backslash). Listing-Endung mit Modifiern ist `.cod`.

## 7. Build & Release-Workflow

**Linux (Alpine, mingw-w64 15.2):** `make all` + `make test` (Host-Selftest).
**Windows (VS2022 x64):** `build_vs2022.bat` — findet VS via vswhere
(pinned auf 17.x via `VSWHERE_VERSION`), Reihenfolge [1/6] Resources →
[2/6] DLL → [3/6] Service → [4/6] harness → [5/6] GUI → [6/6] selftest +
dumpbin-Exportcheck. Achtung LNK-Inkrementell-Meldungen sind harmlos.

**Release-Ablauf:** version.h bumpen → Windows: build_vs2022.bat →
Binaries + Release\ kopieren (SFTP-Workflow Alpine↔Windows!) → signieren
(Authenticode; Zähler = FileVersion Feld 3, Signierdatum = Feld 4 als Tage
seit 1.1.1900 — Delphi-Epoch) → Linux: `./make_release.sh --dry-run` →
`./make_release.sh` (Tag, Release, 4 Assets: 3 Binaries + Zip). Notes:
RELEASE_NOTES.md + automatische Hash-Tabelle. Nach DLL-Änderung: alle DCs
+ Reboot.

**Wine-Testumgebung (Alpine):** `wine`, `xvfb`, `imagemagick` installiert;
Prefix `~/.wine-adpass`. Ablauf siehe Abschnitt 9. **Nicht testbar unter
Wine:** echtes AD/LSASS/Signierung/Elevation. Aber: Binaries starten,
Pipe-Roundtrip, Registry-INIT, GUI-Rendering (Screenshots!).

## 8. Debug-Infrastruktur

- `HKLM\...\ADpassSvc\Debug`=Level 0/1/2 (live) oder `ADPASS_DEBUG=<n>`
  (Level 1 = bisherige Traces; Level 2 = zusätzlich ACCEPT-Events ins
  Application-Log — seit Session DC-Praxistest 2; Default bleibt 0):
  - Dienst: `[dbg]`-Traces auf stderr (RUN-Konsole) + OutputDebugString;
    jetzt auch **je Regel** (`rule <id> loaded|SKIPPED: <reason>`), live
    Reload (`knowngroups/knownou changed -> reparsing rules`), **Stop-Token**
    (nur Debug-Modus! -> macht den Clean-Shutdown-E2E möglich)
  - DLL: jeder PasswordFilter-Aufruf (Konto, Längen, Connect, Server-Check,
    Verdict) → OutputDebugString + stdout bei Console
  - GUI: `%ProgramData%\madeByDast\ADpassGui.log` (Modell-Load, ListView-
    Counts, Apply) + `ADPASS_GUI_TAB=0..6` startet direkt auf einem Tab
    (Reihenfolge: 0 Rules, 1 Policies, 2 Patterns, 3 KnownOU, 4 KnownGroups,
    5 Service, 6 Test)
- **AD-Browser (seit KnownOU-Session 2):** DC-Automatik per DsGetDcName
  (läuft auf Member-Servern; bei Nicht-Domain-Maschinen sofort Fehler-Box +
  Dialog schließt selbst, kein LDAP-Hang), **asynchrone Enumeration**:
  Dialog öffnet sofort leer + "enumerating..."-Platzhalter, Worker-Threads
  (Root + je Expansion) füllen per SendMessage; ldap_connect mit 5s-Timeout
  vor bind_s; ListView-Spalten jetzt proportional (Patterns 30/70, KnownOU
  + KnownGroups 50/50, volle Control-Breite); Pattern-Regex-Test reagiert
  auf EN_CHANGE von Regex UND Sample-Password.
- **AD-Browser-Mock (kein AD nötig):** `ADPASS_MOCKAD=1` (Sample-Baum
  corp.local) + `ADPASS_MOCKAD_PICK=<Name>` (auto-expand/selektieren + OK);
  adbrowse schreibt `[adbrowse]`-Zeilen ins GUI-Log (fills, Selektionstyp,
  OK enable/disable, OK ignored)
- **Test-Tab Result mit Sample-Daten + Detail-Zeilen-Fix:** das
  Result-Feld beginnt mit dem Sample-Block (Account/Fullname/DN/Groups/
  Domain-SID, Passwort nur als Laenge) - leicht kopierbar fuer
  Fehlermeldungen. **Bug:** die Detail-Zeilen evaluierten alle die
  Listen-Head-Regel (adp_rules_add-Rueckgabe war der Head) -> jede Zeile
  zeigte dasselbe Ergebnis. Fix: adp_rules_add gibt die neue adp_rule*
  zurueck (Signatur geaendert, 4 Aufrufer), Detail-Zeilen im zweiten
  Durchlauf je eigene Regel in Registry-Reihenfolge. **Achtung:**
  `!= 0`-Checks auf der neuen Pointer-Rueckgabe waren stiller
  Abbruch (harness eval) -> `== NULL` verwenden.
- **Test-Tab leerer Condition = ALLE Regeln:** Account-Match je Regel
  (neues adp_rule_account_match in rules.c/h), Policy-Terme kompiliert,
  Max-Weight-Gewinner + Tie-Hinweis, SKIPPED-Regeln wie der Dienst,
  detaillierter Output im Result-Feld (Winner/Verdict/Failed-Predicate/
  ACCEPT-REJECT). Wine-Verifikation via ADPASS_GUI_AUTOEVAL=1 (Test-Tab:
  Evaluate per SendMessage-Hook; PostMessage wurde von
  IsDialogMessageW verschluckt) + dbg "test all-rules result".
- **AD-Browser Auto-Pick akzeptiert synchron:** statt WM_COMMAND zu posten
  (das hintern den queued Tab-Postinits - help_fill 1300 Inserts, unter
  Wine >16s - erst spaet ankaeme) ruft der Auto-Pick jetzt direkt
  ab_accept() auf und zerstoert den Dialog in WM_INITDIALOG;
  adbrowse_pick behandelt den h==NULL-Fall (ctx.ok bereits gesetzt).
  17. **Policies-Expansion im Test-Tab:** Send to Test / Copy haengt die
  kompilierten Policy-AND-Terme an die Condition (wie load_rules),
  Statuszeile nennt die Policy. 18. **ADpassGui FontSize** (REG_DWORD,
  default 0 = berechnet; 4..96 = absolute Punktgroesse), Templates 12 -> 11
  Arial; build_vs2022 /utf-8 (generiertes doku_text.h enthaelt UTF-8).
  19. **MarkDirty-Spurious:** programmatische EN_CHANGE arrive asynchron
  NACH dem Suppress-Fenster -> Content-Vergleich vor MarkDirty in den
  Rules-Handlern (COND/WEIGHT/POLICY); purge_queued_edit_commands
  (Sleep 30 + WM_COMMAND-Drain) nach Lade-Sequenzen. 20. **Umlaute im
  DN:** wldap32-ANSI-Werte sind CP_ACP-kodiert -> adq_acp_to_utf8 in
  adquery (DN/displayName/GUID-DN). Help-Tab: RICHEDIT50W mit
  eingebettetem DOKU.md (gui/doku_text.h, tools/gen_doku.awk,
  "make doku" regeneriert).
- **Apply/Refresh behaelt die Selektion:** vorher sprang der Editor auf
  Regel 1 waehrend die Liste die alte Selektion zeigte (select_first_entries
  nach den Rebuilds). Jetzt: clamp_selections() (geloeschte Eintraege ->
  letzter verbleibender), Rebuilds + *_load_ui laden den GLEICHEN Eintrag;
  select_first_entries nur noch beim Startup (mit LB_SETCURSEL-Sync fuer
  Rules-/Policies-Liste - dort fehlte das Highlight voellig).
- **Test-Tab "Load from AD":**- **Test-Tab "Load from AD":** Account-Feld (sAMAccountName) -> Button
  fuellt DN/tokenGroups-SIDs/displayName aus dem AD (DC via DsGetDcName,
  adq_set_ldap_host; adq_read_account hat jetzt out_display-Param,
  adq_ldap_connect mit ldap_connect-Timeout). ctx.resolve_guid im
  Test-Tab verkabelt (adq_dn_from_guid, DNs in g_test_dns, Freigabe im
  Eval-Handler) -> IsLocated* evaluiert im GUI jetzt MIT AD. adquery.c
  ist jetzt Teil des GUI-Builds (Makefile + build_vs2022.bat).
- **Patterns-Tab dynamischer Button:**- **Patterns-Tab dynamischer Button:** EIN Button (IDC_V_SET) folgt dem
  Namensfeld: leer -> disabled/"Add", Name existiert in der Gruppe ->
  "Set" (ueberschreibt by name), sonst "Add" (legt neu an). Update-Hooks
  an EN_CHANGE(V_NAME), Listen-Selektion, Del, Gruppenwechsel, Postinit.
  Debug: `patterns rect <ctrl>: rel ...` Dump per WM_TIMER 3s nach
  Postinit (Layout settles late!) + `patterns set: added|updated '<n>'`,
  `patterns name button: ...` Zeilen im GUI-Log.
- **GUI-Test-Hooks (skriptiert):** `ADPASS_GUI_AUTOADD=ou|group` (echter
  Add-Flow), `ADPASS_GUI_AUTOAPPLY=1`, `ADPASS_GUI_AUTOCHECK=1`;
  `ADPASS_TRUST_ANY_SERVER=1` (nur harness!) umgeht den Server-Identitäts-
  Check für den Ruleserver-Mock
- **Test-Suiten:** `test/wine_e2e.sh` (33 Checks: selftest, eval, Ruleserver-
  Verdicts REJECT/ACCEPT/SET/BUSY, Fail-open, 9 Malformed-Presets, DLL-Mock,
  Stop-Token-Shutdown) + `test/wine_gui_test.sh` (19 Checks: Mock-Baum, Add-
  Flow beide Tabs, Duplikat-Selektion, Namens-Suffix, Apply-Rejection,
  Check-rules-MessageBox)
- **winedbg:** Crash-Analyse (`winedbg --gdb` = gdb-Remote-Stub; sonst
  winedbg direkt, attach + bt)
- Screenshots unter Wine: `import -window root` (ImageMagick), Analyse via
  ASCII-Downscale (das KI-Modell kann PNGs nicht sehen!). Achtung:
  `-resize N x M!` (Aspect-Ratio-Freeze) nutzen; Classic-Theme ist sehr
  kontrastarm — Werte-Scanlines (`-crop Wx1+0+Y -depth 8 txt:-`) sind
  zuverlässiger als Threshold-ASCII. Fensterliste: `xdotool search --name
  "" getwindowname %@`; Klicks: `xdotool mousemove --window <id> X Y click 1`.
  Auflösungsmatrix verifiziert: 1920x1080 → 1150x798, 1280x720 → 805x546,
  2560x1440 → 1495x1008 (dsz-Scale ~0.67/1.0/1.33, Fenster passen jeweils).

## 9. Offene Punkte / Roadmap

1. **DC-Praxistest** (der große verbleibende Unbekannte):
   - `ADpassSvc.exe INSTALL START` auf dem DC
   - `harness.exe validate` mit echtem Konto → Regel-Urteil + Event-Log
   - `harness.exe dll` (LSASS-Mock) → dann erst: `dastsPwdFilter` in
     Notification Packages + **Reboot** → echte Passwortänderung testen
   - GUI auf dem DC prüfen: Tab-Reihenfolge (KnownOU links von KnownGroups),
     **AD-Browser** (Add-Button auf beiden Known-*-Tabs; TreeView mit
     OU/Gruppen-Icons, echte LDAP-Daten — unter Wine nur Fehlerpfad getestet),
     Regel-Scan „Check rules", KnownOUs-Apply → Dienst lädt Rules neu
2. **v1.0.0**: version.h (IS_PRERELEASE=0, PRERELEASE="") → build →
   signieren → make_release.sh → Release.
3. Ideen/Phase 2: Remote-Registry in der GUI, WM_DPICHANGED-Resizing,
   PasswordChangeNotify-Weiterleitung, Session-Key-Verschlüsselung
   (Design in DOKU Anhang F), GUI: Sample-Evaluator für IsLocated* mit
   echtem LDAP, Test-Tab: GUID-Auflösung.

## 10. Environment / Konventionen dieser Zusammenarbeit

- **Alpine Linux** (BusyBox! grep ohne --exclude-dir, xargs ohne -r),
  mingw-w64 15.2, kein Wine-Display außer Xvfb.
- **/tmp ist tmpfs** (RAM, klein) → Projekt-`tmp/` verwenden (gitignored).
- **Dateiaustausch per SFTP** Alpine→Windows (User nutzt kein git pull):
  geänderte Quelldateien auflisten, User baut mit build_vs2022.bat,
  Binaries zurück nach `Release/`.
- **github.txt** im Projektordner: Zeile 2 = Repo-URL, Zeile 5 = fine-
  grained Token. **GEHEIM**: Inhalt niemals im Dialog ausgeben, nie
  committen (gitignored), Push nur als One-Shot-URL
  `https://x-access-token:<token>@github.com/...` mit Ausgabe-Masking.
- Repo-Doku auf Englisch (IT-Standard), Diskussion mit dem User Deutsch.
- pkill nur mit `-x` (exakter Name) — `-f` matcht die eigene Kommandozeile.
- Hintergrundprozesse (Xvfb/wine) **immer** mit `>/dev/null 2>&1 &`
  starten (Session-Pipes!).
- Code-Stil: keine Kommentare im C-Code (außer lizenzbedingte), alle
  Nutzertexte/Logs Englisch.

## 11. Verifikationskommandos (Copy-Paste)

```bash
# Build + Host-Tests
make all && make test

# Wine-Smoke (Prefix ~/.wine-adpass)
export WINEPREFIX=/home/dastalp/.wine-adpass
wine build/harness.exe selftest
wine build/harness.exe eval 'IsMemberOf("Domain Admins")' --groups S-1-5-21-100-200-300-512 --pwd x
wine build/harness.exe eval 'IsLocatedBelow("IT")' --dn "CN=x,OU=IT,OU=Corp,DC=corp,DC=local" --pwd x \
  --oumap 'IT={a1b2c3d4-0000-0000-0000-000000000002}' \
  --guidmap '{a1b2c3d4-0000-0000-0000-000000000002}=OU=IT,OU=Corp,DC=corp,DC=local'   # → TRUE
(Xvfb :99 -screen 0 1920x1080x24 >/dev/null 2>&1 &)
DISPLAY=:99 wine build/ADpassGui.exe &   # + Screenshot: import -window root

# Dienst-Roundtrip unter Wine
wine build/ADpassSvc.exe RUN &           # KnownGroups-INIT prüfen:
wine reg query "HKLM\\SOFTWARE\\madeByDast\\ADpassSvc\\KnownGroups"
wine build/harness.exe validate jdoe "John Doe" "TestPW1!"   # → ACCEPT (Fail-open, kein AD)

# Release
./make_release.sh --dry-run
./make_release.sh                        # oder --draft
```

## 12. Aktueller Stand konkret (Stand dieses Handoffs)

- **Neu in dieser Session (Regel-03-Härtung + PwdMinBits + keyboard):**
  examples/identitaetsklassen.reg v2 (Wort-Zweig MinLen 20 + `\S{3,}`,
  keyboard-NotLike auf allen Rules, Policies mit MinBits=60 inkl. neuem
  personal), PwdMinBits-Prädikat + Policy-Macro + GUI-Policies-Tab-Feld,
  common/pwdstrength.c (Selftest [bits]-Batterie, Python-Referenz in
  /tmp/opencode/bits.py kalibriert), DOKU 2.3/2.4/3.6.1/4.3/S8/S15.
  Harness-Matrix verifiziert (Junk FALSE, echte Sätze TRUE, keyboard-Hit
  FALSE). Siehe Bug #31.
- **Neu in dieser Session (Test-Offensive):**
  - **Gefundener + gefixter Bug:** AD-Browser-OK-Handler akzeptierte jede
    Selektion (auch bei disabled-Button, z.B. OU im Group-Modus via
    Tastatur/PostMessage) → Handler validiert jetzt selbst nach
    (`[adbrowse] OK ignored`-Trace).
  - `test/wine_e2e.sh` (33 Checks, grün) + `test/wine_gui_test.sh`
    (19 Checks, grün, idempotent) — siehe Abschnitt 8.
  - `harness pipe server/raw/stop <token>` (Mock-Ruleserver mit echter
    BUSY/REJECT-Semantik, Malformed-Frame-Presets, Stop-Token als Argument);
    `ADPASS_TRUST_ANY_SERVER=1` als Test-Bypass für den Identitäts-Check.
  - `[dbg]`-Traces: load_rules je Regel, kg/ou-Reload, Stop-Token.
  - Mock-AD-Modus im Browser (`ADPASS_MOCKAD`, `ADPASS_MOCKAD_PICK`) +
    GUI-Hooks (`ADPASS_GUI_AUTOADD/AUTOAPPLY/AUTOCHECK`).
  - Host-Selftest erweitert: Proto-adversarial (magic/version/msgtype/
    oversize/sum/short), `adp_guid_valid`-Batterie, `adp_unique_name`
    (nach common/util.c extrahiert), DSL: GUID-Trim, Weight-Sortierung,
    Tie-Break; gui_apply loggt Validation-Fehler jetzt ins dbg-Log.
  - **Bewusst nicht unter Wine testbar:** echtes AD (REJECT-Verdict via
    echtem Dienst — LsaLookup schlägt fehl → Fail-open), DLL-Identitäts-
    check gegen Impostor (DACL denied vor dem Check), Event-Log-Inhalte.
- **KnownOU + AD-Browser + Regel-Scan (vorherige Session):**
  - `KnownOUs\<nice>` = objectGUID; `IsLocatedIn/Below` akzeptieren jetzt
    GUID **oder** KnownOU-Name (Auflösung zur Regel-Ladezeit; unbekannter
    Name → Parsefehler → Regel skip + RULE_SKIP). Live-Reload von
    KnownGroups **oder** KnownOUs triggert `load_rules()`.
  - GUI: 7 Tabs, Reihenfolge Rules/Policies/Patterns/**KnownOU**/
    KnownGroups/Service/Test; KnownOU-Tab mit ListView + Live-GUID-Validierung;
    Add-Button auf beiden Known-*-Tabs öffnet den AD-Baum-Browser
    (`gui/adbrowse.c`, wldap32, OUs+Container bzw. Gruppen mit eigenem Icon,
    OK nur beim passenden Typ; Einfügen mit eindeutigem `-#`-Suffix,
    bei schon vorhandenem Wert wird der bestehende Eintrag selektiert);
    „Check rules"-Button im Rules-Tab (AST-Walk, findet alle nicht
    auflösbaren Namen, MessageBox-Report).
  - `adp_guid_valid()` jetzt in common/util.c (cache.c nutzt sie mit).
  - harness: `eval --oumap` + neue Selftests (OU-Name-Auflösung, Fehlerfälle).
- Verifiziert: mingw 0 Warnungen, Host- + Wine-SELFTEST OK, `--oumap`-evals
  TRUE/NO-RULE/Parsefehler korrekt, Wine-GUI: beide Tabs + Browse-
  Fehler-MessageBox + Check-rules-MessageBox getestet (echtes AD-Browse
  nur auf dem DC möglich), Dienst-Roundtrip grün.
- **Release `v0.9.0-beta` auf GitHub: Assets am 2026-12-08 17:59 erneut
  aktualisiert** (Build des Users mit sids-Strukturpruefung #26,
  Test-Tab: Sample-Block = Dialogfelder wortgetreu, Policy-Expansion;
  Body mit neuer SHA256-Tabelle). Beide Wine-Suiten gruen gegen die
  Release-Binaries.
- Wartend auf: DC-Praxistest (Notification Packages + Reboot, echte
  Passwortaenderungen gegen die jetz SCHARFEN Regeln - rex-Fix #21!),
  GUI-Check auf dem DC (Load from AD mit dast/dastx/biadmin, Help-Tab
  RTF-Ansicht). Build vom 08.12. 17:59, alle Suiten gruen, GitHub-
  Release-Assets = dieser Stand.

35. **Listener-Gap-Race (DC-Praxistest 4):** accept-Loop erstellte die
    nächste Pipe-Instanz erst NACH CreateThread (4MB-Stack, ms-Fenster)
    -> CreateFileW im DLL-Client traf ERROR_FILE_NOT_FOUND -> SOFORT
    fail-open ohne Retry (Retry gab es nur bei ERROR_PIPE_BUSY).
    Symptom im Feld: "SüßeÖle!2026x" (13 Zeichen, REJECT-würdig) wurde
    TROTZ logged REJECT geändert - verdict ging verloren. Fix (Server):
    nächste Instanz wird SOFORT nach ConnectNamedPipe-Wake erstellt,
    VOR Semaphor/Thread (listener_create_instance-Helper); DLL
    unverändert -> kein Reboot nötig. e2e: B2b 30 serielle validates
    gegen den echten Dienst, alle müssen Verdict liefern (Gap-Detektor,
    vorher "pipe call failed").
36. **DLL-Diagnostik + Härtung (DC-Praxistest 5):** (a) dbg-Trace im
    pwdfilter terminierte den acct-Buffer nach WideCharToMultiByte nicht
    (explizite Länge statt -1) -> Müll-Zeichen im Trace
    ("MichaelA▒#▒W▒"). Fix: Rückgabewert als Terminierungsindex.
    (b) adp_pipe_call Signatur um uint32_t *err_out erweitert (OS-Error
    an jedem Fail-Punkt captured; ADP_PIPE_ERR_IO_TIMEOUT-Sentinel für
    Write/Read-Timeouts; Identity-Check-Fail = ERROR_ACCESS_DENIED);
    Traces zeigen jetzt "pipe call failed (os_err=N)". (c) Client-Retry
    bei ERROR_FILE_NOT_FOUND (2× Sleep(20)) - belt-and-suspenders zum
    Server-Fix #35. harness validate/druckt os_err mit. Hintergrund:
    changepw->LSASS-DLL fail-openete zweimal ohne Event-Spur, während
    validate+dll-mode 10×/1× korrekt REJECT lieferten - LSASS-Kontext-
    Rätsel, Auflösung via DebugView (os_err!) + neuer DLL (Reboot
    nötig, da LSASS die DLL nur beim Boot lädt).
37. **LSASS-Diagnostik ins Event-Log + DebugView/PPL-Erkenntnis
    (DC-Praxistest 5):** (a) DebugView zeigt aus LSASS NICHTS - LSASS
    ist PPL (WinTcb), OutputDebugString kommt über die Schutzgrenze
    nicht durch; die gesamte DLL-Diagnostik war im LSASS-Kontext
    blind (erklärt, warum der Fail-open nie direkt beobachtbar war).
    (b) Feldbeweis: ADUC-Reset "1stPasswort" -> ADUC meldete ERFOLG,
    Dienst loggte REJECT (PwdMinLen(20)) -> Fail-open am Reset-Pfad
    reproduzierbar an der ADUC-Meldungsbox (kein DebugView nötig!).
    (c) Fix: DLL loggt Fail-opens jetzt ins Event-Log -
    RegisterEventSourceW("ADpassSvc") in InitializeChangeNotify
    (Handle prozesslebenslang), ReportEventW mit ADP_MSG_INTERNAL
    (0xC0000106, hardcoded in pwdfilter.c - messages.mc beachten bei
    Änderungen), Text "password filter fail-open (os_err=N)" bzw.
    "(frame build)"; nie Passwortinhalte. EventMessageFile zeigt aufs
    Service-EXE -> Message-Table auflösbar, egal wer reportet.
    (d) DOKU/INSTALL-Korrektur: #32-Fehldiagnose revidiert (siehe
    dort). Nächster Schritt: DLL deployen + Reboot -> ADUC-Reset
    reproduzieren -> os_err aus dem Event-Log lesen (2=Pipe fehlt/Gap,
    5=Identity/DACL im LSASS-Kontext, 0x40000001=Timeout).
38. **Maschinenkonto-Ausnahme (User-Fund, Computer-Account.txt):**
    Computer-/Trust-Accounts (Name endet auf `$`) bekommen von Windows
    120-Zeichen-Zufallspasswörter (30-Tage-Rotation, teils NULL-Bytes)
    - ohne Ausnahme: Frame pro Rollover -> Service-Lookup -> REJECT-
    Event-Spam + Fail-open. Fix zwei-stufig: (a) DLL early-TRUE in
    PasswordFilter VOR Frame-Bau (kein Pipe-Call, kein Fail-open-Risiko,
    Length-basiert kein wcslen - UNICODE_STRING ist nicht terminiert!),
    (b) Service-Short-Circuit in validate_process (wcslen auf den
    terminierten Account, ACCEPT ohne Lookup/Event) als defense in
    depth. LDAP/NetUserGetInfo-Verifizierung bewusst ABGELEHNT
    (LSASS-Hänger-Risiko; Restfall "User mit $-Name" = dokumentierter
    Caveat: ADUC blockt $-Namen, PowerShell nicht). e2e: B2 machine-
    account-Checks (verdict ACCEPT + exempt-trace im Service-Log).
39. **Verdict-Verlust in-flight (DC-Praxistest 6, Struktur-Fix
    implementiert - Feldverifikation offen):** Muster über alle
    Feldbeobachtungen: validate/dll (LSASS IDLE) -> Verdict fließt
    IMMER; changepw/ADUC-Reset (Passwortoperation IN-FLIGHT im LSASS)
    -> Verdict verloren (Dienst evaluiert korrekt und loggt REJECT,
    LSASS ändert trotzdem). A/B "frisch vs. langlaufend" WIDERLEGT
    (17.12: frischer Dienst, 25s alt -> fail-open). Theorie: der
    Dienst ruft pro Validierung LsaLookupNames2 (LSA-RPC in den
    blockierten LSASS, SAM-Domänen-Lock des laufenden Vorgangs) und
    ldap_bind_s(NEGOTIATE) (SSP -> LSA/KDC im LSASS) - beides kann
    auf den Lock stoßen, blockiert >2s, DLL-Client-Timeout (2s) ->
    Fail-open; die blockierte Abfrage läuft zu Ende und loggt den
    REJECT (korrekte Daten!). Fix implementiert: (a) Connection-Pool
    in adquery.c (persistente, gebundene LDAP-Verbindung unter
    CRITICAL_SECTION, lazy-init-3-Zustands-Muster; Rebind bei
    Transportfehler mit je einem Retry; Host-Wechsel via
    adq_set_ldap_host droppt die Verbindung; defaultNamingContext
    gecacht pro Verbindung), (b) adq_lookup_account_ldap: EINE
    pooled Suche (sAMAccountName/UPN, W-Varianten, RFC4515-Escape)
    liefert objectSid+DN+tokenGroups - LsaLookupNames2 RAUS aus dem
    Hot-Pfad (bleibt nur als GUI-Fallback), DN jetzt W->UTF-8 ohne
    CP_ACP-Umweg, (c) pwsvc validate_process nutzt sie + [dbg]
    Schritt-Traces mit Dauern ("validate: lookup N ms"). Deploy:
    nur     ADpassSvc.exe (kein Reboot!) -> Messreihe 12x changepw
    (Erwartung 0/12 fail-open) -> dann die offene Frage: setzt
    Windows den Verdict am ADUC-Reset-Pfad durch, wenn er pünktlich
    ankommt? (14.12 17:52: ja, 1324!).
42. **Regression im #39-Refactor (DC-Praxistest 7, sofort gefunden):**
    adq_lookup_account_ldap behandelte den WIDE-account als UTF-8
    (adp_utf8_to_utf16((const char*)account, wcslen...)) -> "MichaelA"
    wurde zu "M" + Müll -> Filter (sAMAccountName=M) -> kein Eintrag ->
    lookup failed -> Fail-open mit sauberem INTERNAL-Event (User-Feld:
    Event 262 + "password changed"). Zusätzlich hätte der Roundtrip
    IMMER scheitern müssen (adp_utf16_to_utf8(..., &acc8, NULL) mit
    NULL out_len). Fix: direktes adp_utf16_to_utf8(account) -> acc8,
    acc16 entfällt; Klassen-Suche über die Codebasis: keine weiteren
    Wide/Narrow-Reinterpretationen auf account-Parametern. Deploy:
    Deploy: ADpassSvc.exe, kein Reboot.
43. **err=-3 + Rolling Renewal (DC-Praxistest 8):** Erster Feldlauf
    mit Diagnostik: ADUC-Reset -> 262 "account lookup failed (err=-3)"
    = KEINE LDAP-VERBINDUNG (adq_conn_get_locked NULL) - der erste
    Bind läuft während der in-flight-Operation (Rekursions-Fenster
    bestätigt am schwächsten Punkt). Fix-Bündel: (a) Eager-Connect
    adq_init() im service_init (Bind beim Start, lsass idle),
    (b) adq_set_dbg()-Callback (pwsvc registriert svc_dbg_write ->
    alle adquery-Traces landen im Feld-Logfile), Traces mit LDAP-
    Returncodes an ldap_init/connect/bind_s/rootDSE/search, (c)
    ROLLING RENEWAL (User-Idee): Hintergrund-Thread baut alle 300s
    eine FRISCHE Verbindung AUSSERHALB der Sperre (bind muss nicht in
    den Validierungspfad) und swappt sie ein - die aktive Verbindung
    ist nie älter als 5 min (AD-Idle-Disconnect 15 min nie erreicht,
    tote Verbindungen werden außerhalb des Validierungsfensters
    ersetzt). Kein echter N-Pool: Serialisierung reicht bei
    menschlicher Passwort-Rate, Rolling deckt Resilienz ab.
    Verifikation: make all 0 W, Selftest, e2e, GUI-Suite, audit.
44. **rootDSE instant-fail + NC-Fallback (DC-Praxistest 9):**
    Logfile-Zeitstempel beweisen: rootDSE-Lesung scheitert INSTANT
    (gleiche ms wie connect+bind OK) auch beim Dienststart mit IDLE
    lsass - kein Lock/Rekursions-Fall, sondern Kontext-Quirk (Dienst
    bindet als LocalSystem/Maschinenkonto, GUI im Admin-Kontext
    funktioniert an derselben Codeline; Kandidat: LDAP-Signing-
    Anforderung 0x2024 auf 389 für authentifizierte Ops). Folge:
    NC-Lesefail -> Verbindung gedroppt -> Hot-Pfad ohne Verbindung
    -> err=-3-Kreis (der eigentliche Verdict-Verlust!). Fix:
    (a) granulare rootDSE-Traces (search rc + ldap_err2string, no
    entry, attribute missing), (b) NC-FALLBACK ohne LDAP:
    GetComputerNameEx(DnsDomain) -> DC=a,DC=b,DC=c (gecacht) - die
    Verbindung wird bei rootDSE-Fail NICHT mehr gedroppt (NC ist ein
    Such-Parameter, kein Verbindungsmerkmal), (c) Renewal nutzt
    denselben Fallback, (d) Logfile-CRLF (Notepad). offene Stufen
    je nach nächstem Feldlauf: FQDN statt localhost als Service-Host,
    LDAPS/636 oder LDAP_OPT_SIGN bei 0x2024. psexec -s GUI-Test
    (SYSTEM-Kontext-Diskriminator) vom User vorgeschlagen/ausstehend.
46. **FQDN als Service-LDAP-Host (DC-Praxistest 10, DIE Lösung):**
    Beweiskette: (a) psexec-Experiment - GUI als SYSTEM via FQDN
    (DsGetDcName) funktioniert, (b) Dienst als LocalSystem via
    "localhost" -> LDAP_OPERATIONS_ERROR (0x1) INSTANT auf JEDE
    Suche, auf FRISCHEN Verbindungen, Retry inklusive (4 Events +
    Logfile-Zeilen belegt), (c) Kontext ausgeschlossen (beide SYSTEM),
    Timing ausgeschlossen (idle, instant) -> einziger verbleibender
    Unterschied: localhost hat kein gültiges SPN ("ldap/localhost"
    existiert nicht) -> Negotiate-Bind auf Loopback landet
    eingeschränkt/anonymous -> jede authentifizierte Operation ->
    OPERATIONS_ERROR. Fix: service_init setzt den LDAP-Host auf den
    eigenen FQDN (GetComputerNameEx(ComputerNameDnsHostname), UTF-8,
    "localhost" als Fallback), vor adq_init() -> Eager-Connect baut
    gegen den FQDN. Bonus-Verifikation im Feld: die granularen
    rootDSE-Zeilen sollten mit sauberer Session endlich feuern
    geplanten rootDSE-Zeilen endlich feuern (kollabiert das Mystery)
    oder rootDSE bleibt quirky und der Fallback-NC trägt weiter. Deploy:
    nur ADpassSvc.exe, kein Reboot. 50. **IID-Korrektur (DC-Praxistest
    13, User-Fund):** Erster ADSI-Feldlauf: E_NOINTERFACE (0x80004002)
    am rootDSE-Bind - User-Registry-Check entlarvte die Ursache:
    {FD825B31-...} war NICHT registriert, {FD8256D0-FD15-11CE-ABC4-
    02608C9E7553} = IADs (mit ProxyStub) WAR es. Beide Hand-IIDs waren
    falsch (Errat-Fehler), korrigiert nach Wine-IDL iads.idl:
    ADQ_IID_IADs = FD8256D0-FD15-11CE-ABC4-02608C9E7553,
    ADQ_IID_IDirectorySearch = 109BA8EC-92F0-11D0-A790-00C04FD8D5A8
    (der Suche-Wert verifiziert in mingw-libadsiid.a als Blob
    eca89b10f092d011a79000c04fd8d5a8). Lektion: IIDs NIE aus dem
    Gedächtnis - Registry-Check (HKCR\Interface\<IID>) oder
    initguid+Header. Feldlauf war sonst sauber: Lookup-Fehlschlag
    mit ordentlichem hr-Code (0x80004002) in Event+Log = die neue
    Diagnostik-Kette funktioniert Ende-zu-Ende. 51. **Zwei-Codesign-
    Trennung (User-Anforderung, Firma vs. privat):** Binaries aus der
    Firma = DigiCert-Codesign (dürfen NIE nach GitHub), Zuhause =
    privates Certum-Authenticode (das einzige für Releases). Gate in
    make_release.sh: PE-Certificate-Table (Data Directory 4) je Binary
    auslesen, WIN_CERTIFICATE-Einträge nach Issuer-Markern durchsuchen
    -> signer=Certum (OK) / DigiCert (HARD FAIL, auch ohne --force!) /
    Certum+DigiCert (WARN: TSA-Issuer möglich, Signer ist Certum) /
    none (FAIL: unsigniert) / unknown (FAIL). Live-Test gegen die
    19.12-Firmen-Binaries: DigiCert erkannt -> Upload verweigert (Gate
    funktioniert). tools/verify_sig.ps1 (Windows-Seite, vor dem
    SFTP-Upload): Get-AuthenticodeSignature je Binary, FAIL bei
    Status!=Valid / DigiCert / nicht-Certum. Prozess-Regel: Zuhause
    bauen + Certum-Signieren -> verify_sig.ps1 -> SFTP -> make_release
    (Gate bestätigt nochmals). Caveat: TSA-Issuer könnte DigiCert
    sein (Certum+DigiCert-Warnung, kein Fail); der Signer selbst ist
    der Gate-Kern. 46b: #46 griff ins Leere -
    GetComputerNameEx(DnsHostname) lieferte KURZNAMEN ("adsynctarget")
    auf diesem DC (DNS-Hostname-Registrierung unvollständig) -> SPN-
    Problem blieb + NEU: 2.3s-DNS-Delay pro Connect (Kurzname-Auflösung,
    direkt an der 2s-DLL-Timeout-Grenze). Fix ersetzt die Host-Kette
    durch den GUI-BEWIESENEN Weg: DsGetDcNameA(DS_RETURN_DNS_NAME) ->
    DomainControllerName ohne "\\" (FQDN, identisch zu
    adbrowse_find_dc_for_domain, adbrowse.c:274); Fallbacks:
    NetBIOS+"."+DnsDomain komponiert, dann "localhost". Includes:
    dsgetdc.h + lm.h (NetApiBufferFree, ComputerNamePhysicalNetBIOS -
    mingw hat kein ComputerNameNetBIOSName-Enum!). Build-Listen um
    netapi32 erweitert (Service). 49. **Weg B: ADSI-Portierung des
    Service-Hot-Pfads (DC-Praxistest 12, implementiert - Feldverifikation
    offen):** Nachweis-Kette komplett: wldap32 im echten Dienstkontext
    scheitert kontextspezifisch (LocalSystem UND NetworkService, FQDN,
    frische Verbindungen, Sign+Seal erzwungen - alles 0x1 instant),
    ADSI als LocalSystem-Dienst funktioniert (User-Sample bewiesen).
    Portierung nach dem Sample-Muster: activeds.dll DYNAMISCH geladen
    (LoadLibraryW + GetProcAddress ADsOpenObject) - Wine (kein ADSI)
    fällt auf den wldap32-Pfad zurück -> e2e B2 bleibt grün. Neue
    adsi_lookup_account: CoInitializeEx(MTA) pro Aufruf,
    ADsOpenObject(LDAP://rootDSE, ADS_SECURE_AUTHENTICATION) ->
    defaultNamingContext -> IDirectorySearch am NC (SUBTREE,
    sAMAccountName/UPN) -> objectSid (OCTET_STRING ->
    adp_sid_from_binary) + distinguishedName + tokenGroups (multi
    OCTET_STRING -> SID-Array). adsi_dn_from_guid via
    LDAP://<GUID=...>-Bind + IADs::Get(adsPath) -> DN-Extraktion.
    ADSI-hr (echter Windows/DS-Code 0x8007xxxx) in Event+Log. IIDs
    lokal definiert (ADQ_IID_IADs = FD825B31-DF5B-11CF-A5C4-00104A9FD77D,
    ADQ_IID_IDirectorySearch = 109BA8EC-47F6-11D2-A29D-00C04F68EBFF -
    mingw-libadsiid.a ist leer/ohne GUID-Daten). wldap32-Fallback
    bleibt für GUI + Nicht-ADSI-Hosts (fresh-connect, Sign+Seal
    bleibt). ENTFERNT: Connection-Pool, Eager-Connect, Rolling-Renewal-
    Thread, g_conn-Apparat (ADSI öffnet pro Query frisch wie das
    Sample - kein Verbindungszustand). pwsvc: adq_init()-Aufruf
    entfernt. Build-Listen: Service + GUI um ole32/oleaut32 erweitert
    (mingw -lole32 -loleaut32, MSVC ole32.lib oleaut32.lib); adquery.c
    braucht COBJMACROS + iads.h + adshlp.h + adserr.h. WICHTIG fürs
    Feld: Achtung Reihenfolge - LDAP://<GUID>-Pfade löst ADSI nativ;
    adq_read_account bleibt wldap32 (nur GUI-Nutzer). Deploy: nur
    ADpassSvc.exe. User-Hinweis: SampleServiceToReadAd.c
    (ADSI-ADsOpenObject ADS_SECURE_AUTHENTICATION) als Weg B in der
    Hinterhand, falls A im Feld weiterhin 0x1 liefert - das Sample
    läuft als LocalSystem-Dienst per Design. 47. **Drei-Ebenen-
    Fehlcode-Diagnostik (DC-Praxistest 11):** User-Feldlauf mit FQDN:
    weiterhin rc=0x1 instant ×2, auf FQDN-Verbindungen — Host-Theorie
    TOT (FQDN funktioniert in der GUI als SYSTEM, scheitert im
    Dienst). Kein Umbau (ADSI/LDAPS zurückgestellt); stattdessen
    Diagnostik auf DREI Ebenen: (a) LDAP-rc (0x1 OPERATIONS_ERROR),
    (b) LdapGetLastError() (wldap32-thread-lokal, verdichtet
    Netzwerk-/SSPI-Fehler), (c) GetLastError() (Win32-Ebene) —
    in Logfile-Trace UND Event-262-Text
    ("... (ldaprc=1 lasterr=0x… win32=0x…)"). LdapGetLastError vor
    GetLastError gelesen (kein Clobber-Risiko). Plus externer
    Diagnose-Plan (User-Analyse): ETW für wldap32
    (HKLM\System\CurrentControlSet\Services\ldap\Tracing\ADpassSvc.exe
    + logman), NetworkService-Gegenprobe (sc config obj= NetworkService)
    zum Trennen Maschinenkonto- vs. Service-Kontext-Effekte. Deploy:
    nur ADpassSvc.exe. 48. **Fix A: LDAP_OPT_SIGN+SEAL (DC-Praxistest
    12):** Drei-Ebenen-Befund war entscheidend: win32=0x0 + instant
    rc=0x1 auf FRISCHEN FQDN-Verbindungen = KEIN Netz/SSPI/Transport -
    der LDAP-SERVER verweigert die Operation. Hauptverdacht: LDAP-
    Signing-Pflicht (Server-/Client-Policy), die NEGOTIATE-ohne-Sign-
    Flag auf 389 nicht erfüllt; die GUI funktionierte, weil ihre
    Session Kerberos+Signierung verhandelt (psexec-Systemkontext).
    Fix: ldap_set_option(LDAP_OPT_SIGN/LDAP_OPT_SEAL, LDAP_OPT_ON)
    NACH ldap_init, VOR ldap_connect/bind_s in adq_ldap_connect_host
    (gilt für alle Verbindungen: Service + GUI-Pfade - sollte nur
    helfen). mingw-Header: LDAP_OPT_SEAL fehlt (0x96, MSVC-Hat-ihn)
    -> guarded define; LDAP_OPT_ON ist void*-konstant (kein DWORD).
    Erwartung im Feld: signierte Session -> rootDSE endlich OK (Mystery
    kollabiert), Suche läuft -> 1324+REJECT. Fallback bei 0x1:
    ETW mit -p Provider (ohne -p zeichnet die -ets-Session NICHTS auf
    - User-Befund) + NetworkService-Gegenprobe + LDAPS/636. WICHTIG fürs nächste
    DLL-Deploy: der LSASS-DLL-Stand (Boot 16.12 17:12) hat NOCH
    KEIN #37 (Event-Log-Diagnostik) - DLL + Reboot nachholen,
    sonst bleiben Fail-opens stumm.
40. **Maschinenkonto-Ausnahme sichtbar (Debug-gegated):** User meldete
    "keine Einträge im Eventlog" beim exempt-Test - korrekt (exempt =
    by design stumm, kein Fail-open) UND der Test lief im
    Harness-Prozess (LSASS hatte noch den Vor-#37-Stand). Jetzt loggt
    die DLL die Ausnahme als INFORMATION-Event (ADP_MSG_ACCEPT-Template,
    "Password for account X$ accepted (machine account)", Debug>=1) -
    zugleich Boot-Marker: nach dem Reboot zeigt der erste exempt-Treffer
    dieses Event, sonst trägt LSASS noch die alte DLL. dll_event auf
    (type,id,a,b) verallgemeinert. 41b: MSVC-Build flog C4244 auf
    ReportEventW (DWORD type -> WORD wType) - dll_event-Signatur auf
    WORD korrigiert (mingw warnt hier nicht, MSVC-Build ist der
    strengere Gate). 41c: gui/gui.rc hatte die Version HARDCODED
    (0.9.0-beta, Field Version 0,9,0,0) statt aus version.h - 0.10er-
    GUI zeigte weiter 0.9 im Sigcheck (User-Fund via mybuild.log!).
    Fix: Block macro-isiert (FILEVERSION aus ADP_VERSION_*, _VERFILE
    inkl. PRERELEASE, FILEFLAGS conditional VS_FF_PRERELEASE,
    #include <winver.h> + "version.h"); alle 4 Binaries tragen jetzt
    0.10.0-beta (embedded-Verifikation).
41. **Versionsplanung (User-Entscheid):** Feld-Iterationen als
    0.10/0.11/0.12-beta (Minor-Stelle = Iterationszähler, klar erkennbar
    im Feld via listver/sigcheck), 1.0.0 ERST wenn der DC-Praxistest
    komplett grün ist. version.h jetzt: 0.10.0-beta (IS_PRERELEASE=1);
    alle Ableitungen (Ressourcen, Zip-Name, Tag) ziehen automatisch
    aus common/version.h - kein sonstiger Code-Bezug.

52. **Weg C: Rueckkehr zum 14.12-Zwei-Stufen-Design (DC-Praxistest 14,
    User-Fund + MS-Doku-Beweis):** Der Code-Vergleich
    Sample/GUI/Dienst (User-Frage "was machen wir anders?") + MS-Doku
    a-tokengroups ("Token Groups ... requiring a BASE scope LDAP
    query") identifizierten die WURZEL aller 0x1/0x80072020-Fehler
    seit #39: die #39-"Konsolidierung" forderte tokenGroups
    (konstruiertes Attribut, BASE-Scope-Pflicht) in einer
    SUBTREE-Suche ueber den ganzen NC -> Server verweigert die
    Ausfuehrung instant. Vor #39 liefen DN+tokenGroups per BASE
    <SID=...>-Suche (14.12-bewiesen) - GUI/Sample machten es immer
    richtig. Fix auf der ADpass_wldap_v1.zip-Basis (User lieferte
    den Vor-ADSI-Stand): (a) validate_process zweistufig:
    adq_lookup_account (LsaLookupNames2, 14.12-bewiesen) +
    adq_read_account (BASE <SID=...>, DN+tokenGroups), (b)
    adq_lookup_account_ldap (die fehlerhafte Konsolidierung)
    ENTFERNT, (c) ADSI komplett entfernt (adsi_*/ADQ_IID_*/COM-
    Includes; ole32/oleaut32 aus beiden Build-Listen), (d)
    adq_init/Rolling-Renewal entfernt (kein Verbindungszustand
    noetig - Eager-Connect und Renewal waren Therapien fuer
    Symptome des SUBTREE-Fehlers), (e) drei-Ebenen-Diagnostik am
    BASE-Such-Fehlpfad, (f) Duplikatzeile "parent = adp_dn_parent"
    im Zip bereinigt. BEHALTEN aus der Jagd: FQDN-Host (DsGetDcName),
    Sign+Seal, Pool/Eager-Connect, NC-Fallback (harmlos - der
    Hot-Pfad benutzt den NC nicht mehr), Logfile,
    Maschinenkonto-Ausnahme, Event-Diagnostik. Verifikation: make
    all 0 W, Selftest, e2e, GUI-Suite, audit. Deploy: nur
    ADpassSvc.exe, kein Reboot. LEKTION: konstruierte Attribute
    (tokenGroups etc.) NUR mit     all 0 W, Selftest, e2e, GUI-Suite, audit. Deploy: nur
    ADpassSvc.exe, kein Reboot. LEKTION: konstruierte Attribute
    (tokenGroups etc.) NUR mit BASE-Scope anfragen -
    Subtree+konstruiert = OPERATIONS_ERROR. 54. **FELDTEST ABGESCHLOSSEN
    (DC-Praxistest 15, GRUEN):** User-Messreihe via Service-Logfile
    (tmp/viele-tests.txt, 4200 Zeilen): 280 Validierungen in 4
    Sessions, 280/280 done (keine verlorenen), 126 REJECT + 154
    ACCEPT - ALLE korrekt: Junk (2ndPasswort/qwertz/uu HH)
    -> verdict=0 mit korrekten Reasons (PwdMinLen(20), {3,}-Regex);
    konform (Satz-Varianten) -> verdict=1. LSA-Stage IMMER
    failed vorher; sid lookup 15/16/31/32/47 ms (min/max/avg 24),
    lookup done 0-16 ms - der zirkulaere Wait ist TOT (vorher
    2078 ms IMMER). ENFORCEMENT auf allen drei Pfaden bewiesen:
    Change (harness 1324+REJECT), Override (chgpass WRQc8r4-37-Zeichen
    blockiert; MIT EINEM BLANK durchgelassen - der Blank-Beweis,
    Regel wirkt wie dokumentiert), Reset (ADUC blockiert
    "1stPasswort"). Policy-Entscheid User: Blank genuegt, kein
    PwdMinLen(30)-Zweig. Und: User-Test mit chgpass-Override auf dem
    Firmen-DC = die Enforcement-Probe am zweiten DC. 55.
    **VERSION 1.1.0 final:** version.h MAJOR 1/MINOR 1/PATCH 0,
    IS_PRERELEASE 0 (kein -beta; User-Entscheid "setze die Version
    auf 1.1"). RELEASE_NOTES.md neu geschrieben (field-tested-Abschnitt
    mit 280-Validierungs-Beweis, Highlights #27-#53, Deployment- und
    Enforcement-Notizen). Build 0 W, alle 4 Binaries tragen 1.1.0.
    Offen fuer den Release-Lauf: git commit "v1.1.0: field-tested
    release" (~30 Dateien), dann wartet make_release.sh auf die
    Certum-Binaries aus dem Zuhause-Build (DigiCert-Gate aktiv). 56.
    **NIS2/ISO27001-Kontext (User-Klarstellung):** Die Feldtest-Konten
    (MichaelA/MichaelP) und Kennwörter sind USER-DATEN - sie werden
    nicht mit dem Projekt ausgeliefert, jeder zukuenftige Benutzer
    hat eigene. Die Beispiel-Regeln (identitaetsklassen.reg) sind
    dagegen die User-VOrgabe aus NIS2/ISO27001 - der Ausloeser des
    Projekts. Dokumentiert in README (compliance-driven examples)
    + DOKU S15. Policy-Frage "langes Random ohne Struktur" ist damit
    eine reine User-Policy-Entscheidung (Status quo: Blank genuegt),
    kein Projekt-Thema. README/DOKU-Diagramm auf 76 Zeichen
    verkleinert (RTF/GUI-Wrap-Befund) + auf GitHub gepusht
    (aa3bd05..cbf7e36 HEAD -> main - die Commits 3450ff5/dcc3ee1/
    35a412b/4d46624/cbf7e36 waren NUR lokal, make_release pusht nur
    den Tag!).
    COMMIT erledigt: 3450ff5 "v1.1.0: field-tested release" (41
    Dateien: Fixes #31-#50, pwdstrength, verify_sig.ps1, Runbook,
    Sample, Vorgaben.reg.txt; .gitignore um v3-zips/ct.bat/registry.txt/
    resume3 erweitert; md2rtf/mdconvert committed - war bisher
    untracked!). Release-Workflow von hier: User baut Zuhause (version.h
    1.1.0 ist committed), Certum-Signiert, verify_sig.ps1, SFTP Release/,
    dann make_release.sh --dry-run -> real. 53. **Fix #53: LSA raus,
    Zwei-Stufen wldap32 ohne konstruierte Attribute (implementiert -
    Feldverifikation offen):** Das Log (lsa lookup IMMER ~2078 ms =
    DLL-Timeout 2000 + eps) bewies den ZIRKULAeREN WAIT: LsaLookupNames2
    RPC in den im Passwortvorgang blockierten lsass blockiert, bis der
    DLL-Timeout den Kreis bricht - danach laeuft die Abfrage zu Ende
    (verdict korrekt berechnet, aber verworfen). Hoeherer Timeout
    hilft NICHT (Blockade loest sich erst mit dem Fail-open). Fix:
    validate_process zweistuftig OHNE LSA: (1) NEU
    adq_lookup_sid_account: EINE wldap32 SUBTREE-Suche
    (sAMAccountName/UPN -> objectSid, OHNE konstruierte Attribute),
    Base = DNS-Fallback-NC (adq_fallback_nc - kein rootDSE-Read, der
    im Service-Kontext quirky ist), fresh connect, Retry x2,
    Drei-Ebenen-Codes; (2) adq_read_account (BASE <SID=...> -> DN +
    tokenGroups - im Feld BEWIESEN funktionierend, "2 group(s)").
    LsaLookupNames2 bleibt nur fuer die GUI. adq_ldap_escape_filter
    Forward-Deklaration ergaenzt (sid-lookup nutzt sie vor der
    Definition). Verifikation: make all 0 W, Selftest, e2e, GUI-Suite,
    audit. Deploy: nur ADpassSvc.exe, kein Reboot. Erwartung im Feld:
    Latenz organischer ms-Bereich statt 2078 ms -> Verdict puenktlich
    -> Heiltest + Messreihe 0/12.

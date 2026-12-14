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
| `common/rex.h/.c` | **Eigene Regex-Engine** (~900 Zeilen, Unicode-Codepoints aus UTF-8, Backtracking-VM): Literale, `.`, `[..]`/`[^..]` inkl. Bereiche, `^ $`, `* + ?`, `{m,n}` (≤4096), `|`, `()`, `\d \D \w \W \s \S \n \r \t \xHH \uHHHH`; **keine** Backrefs/Lookahead/Lazy; REX_NOCASE (nur NotLike nutzt das); Limits REX_MAX_PROG 16384 Instruktionen, 2M Steps |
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
| `pwsvc/events.c` + `messages.mc` | Event-Log Quelle „ADpassSvc" (Application), Message-Table via windmc/mc; IDs: 0x40000101 STARTED, 0x40000102 STOPPED, 0x80000103 REJECT (`account/rule/reason`), 0x80000104 RULE_SKIP, 0x80000105 WEIGHT_TIE, 0xC0000106 INTERNAL, 0x80000107 PATTERNS, 0x80000108 CACHE, 0x40000109 KNOWNGROUPS, 0x4000010A KNOWNOU; **nie Passwortinhalte** |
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
  Debug              DWORD  0/1 - Diagnose-Traces (live, alle Komponenten)
  MaxClients         DWORD  32      (1-1024)
  ConnectTimeoutMs   DWORD  1000    (100-60000)
  IoTimeoutMs        DWORD  2000    (100-60000)
  CacheRefreshSec    DWORD  900     (30-86400)
  Rules\<01..N>\     Condition(REG_SZ) Weight(DWORD) Policy(REG_SZ optional)
  Policies\<name>\   MinLength + RequireUpper/Lower/Digit/Special +
                     ForbidAccountName/ForbidFullName (DWORDs; werden beim
                     Laden als AND-Terme in die Condition kompiliert:
                     MinLength→PwdMinLen(n), RequireUpper→PwdMatch("[A-Z]"),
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
`PwdNotMatch(rx)`, `PwdMinLen(n)` (UTF-8-Bytes), `NotLike(gruppe)`,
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

- `HKLM\...\ADpassSvc\Debug`=1 (live) oder `ADPASS_DEBUG=1`:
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

- **Neu in dieser Session (Registry-Beispiel + Patterns-Button):**
  `examples/identitaetsklassen.reg` (S15): Tech 100 (NOT Domain Users AND
  NOT Domain Admins, 24/4of4) > Admin 90 (Domain Admins, 16/4of4) >
  Persoenlich 10 (Domain Users; Satz >=16 mit Leerzeichen ODER 5-6
  Woerter, UND beliebige 2 von 4 Klassen). Semantik per harness eval
  verifiziert. Patterns-Button wie oben.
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


# SESSION-HANDOFF — madeByDast ADpass

**Zweck dieses Dokuments:** Vollständige Übergabe an eine neue KI-Session.
Alles Wissenswerte über Stand, Architektur, Entscheidungen, gefundene Bugs,
Workflows und offene Punkte. Ergänzt README.md (Englisch, Überblick),
INSTALL.md (Deployment) und DOKU.md (Regel-Referenz, 14 Szenarien).

Stand: 2026-12-05, ~700k Token Session-Kontext, Version 0.9.0-beta,
Commit `195fe2d`, Repo github.com/DerDast3/AD-Password-Filter (public, main).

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
| `pwsvc/patterns.c` | patterns\<gruppe>\-Baum laden (regex kompiliert REX_NOCASE), Stamp-Change-Detection, `adp_patterns_check` |
| `pwsvc/events.c` + `messages.mc` | Event-Log Quelle „ADpassSvc" (Application), Message-Table via windmc/mc; IDs: 0x40000101 STARTED, 0x40000102 STOPPED, 0x80000103 REJECT (`account/rule/reason`), 0x80000104 RULE_SKIP, 0x80000105 WEIGHT_TIE, 0xC0000106 INTERNAL, 0x80000107 PATTERNS, 0x80000108 CACHE; **nie Passwortinhalte** |
| `gui/` | `adpassgui.c` (~2100 Zeilen), `dialogscale.c/h`, `gui.rc`, `resource.h`, `app.manifest` — siehe Abschnitt GUI |
| `test/harness.c` | `selftest` (Protokoll/UTF/SID/Regex/DSL-Batterie), `regex`, `rule`, `eval` (Synthetic-Daten: --dn --groups --pwd --account --fullname --guidmap G=D;… --patterns G:rx=Name;… --domain SID), `validate` (Pipe), `dll` (**LSASS-Mock**: LoadLibrary + PasswordFilter direkt), `stop`, `mockserver` (Impostor-Pipe zum Testen der Server-Identitätsprüfung) |
| `Makefile` | mingw-w64 Cross-Build: `make all` (dastsPwdFilter.dll, ADpassSvc.exe, harness.exe, ADpassGui.exe), `make test` (natives Host-Selftest) |
| `build_vs2022.bat` | MSVC-Build: **Reihenfolge [1/6] Resources (mc+rc) VOR den Link-Schritten** (sonst LNK1104 ver_dll.res), /MT statisch, /std:c11, windmc→mc.exe windres→rc.exe; DLL mit advapi32.lib; **[6/6] ADpassGui.exe** mit /SUBSYSTEM:WINDOWS |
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
  KnownGroups\<nice>  REG_SZ "RID" (nur Ziffern) oder "S-1-…" (volle SID,
                     auch für Trusts/Trees); INIT seed-if-missing die 16
                     Well-known-Einträge (512-521 domänen-scoped + S-1-5-32-544..551 BUILTIN)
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

DSL-Funktionen: `IsMemberOf(SID|Alias)`, `IsLocatedIn(GUID)` (Parent-DN ==
Resolved), `IsLocatedBelow(GUID)` (DN-Suffix, inkl. gleich), `PwdMatch(rx)`,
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
  - Dienst: `[dbg]`-Traces auf stderr (RUN-Konsole) + OutputDebugString
  - DLL: jeder PasswordFilter-Aufruf (Konto, Längen, Connect, Server-Check,
    Verdict) → OutputDebugString + stdout bei Console
  - GUI: `%ProgramData%\madeByDast\ADpassGui.log` (Modell-Load, ListView-
    Counts, Apply) + `ADPASS_GUI_TAB=0..5` startet direkt auf einem Tab
- Screenshots unter Wine: `import -window root` (ImageMagick), Analyse via
  ASCII-Downscale (110x50, das KI-Modell kann PNGs nicht sehen!)

## 9. Offene Punkte / Roadmap

1. **DC-Praxistest** (der große verbleibende Unbekannte):
   - `ADpassSvc.exe INSTALL START` auf dem DC
   - `harness.exe validate` mit echtem Konto → Regel-Urteil + Event-Log
   - `harness.exe dll` (LSASS-Mock) → dann erst: `dastsPwdFilter` in
     Notification Packages + **Reboot** → echte Passwortänderung testen
   - GUI auf dem DC prüfen (KnownGroups 16 Einträge, Patterns rechts)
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

- Alle Features implementiert, mingw-Build 0 Warnungen, SELFTEST OK,
  Host- + Wine-Smoke-Tests grün, alles gepusht (main = origin/main).
- Release `v0.9.0-beta` auf GitHub enthält Binaries vom Stand VOR GUI/
  KnownGroups/RUN — **Assets sind veraltet**; nach dem nächsten
  signierten Build Assets aktualisieren (Assets löschen + neu hochladen
  + Body-Patch — make_release.sh bricht bei existierenden Assets ab,
  dann manuell per API wie in Session 1 gemacht).
- Wartend auf: DC-Praxistest + GUI-Test des Users (neuester Build!).

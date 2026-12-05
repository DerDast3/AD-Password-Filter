# madeByDast ADpass — Installation & Betrieb

Password-Filter für Active Directory: eine kleine LSASS-DLL (`pwdfilter.dll`)
prüft Passwörter nicht selbst, sondern fragt per Named Pipe den lokalen Dienst
`ADpassSvc.exe` auf demselben Domain Controller. Läuft der Dienst nicht (oder
antwortet nicht), gilt **ausschließlich die Standard-AD-Komplexität** (Fail-open).
Das Klartext-Passwort verlässt den DC nie.

**Wie Regeln, Policies, Patterns und die DSL funktionieren — inkl. 14
fertigen Szenarien im regedit-Format — steht in [DOKU.md](DOKU.md).**

## Komponenten

| Datei | Zweck |
|---|---|
| `build/pwdfilter.dll` | LSASS-Password-Filter (nur Pipe-Client, fail-open) |
| `build/ADpassSvc.exe` | Dienst: Pipe-Server, AD-Abfrage, Regel-Evaluator |
| `build/harness.exe` | Testwerkzeug (Windows): `selftest`, `regex`, `rule`, `eval`, `validate`, `stop` |
| `build/harness_host` | Testwerkzeug (Linux, nativ): `selftest`, `regex`, `rule`, `eval` |

Bau unter Linux (mingw-w64 cross): `make all` (Artefakte in `build/`),
`make test` (natives Selftest unter Linux).

## Bau unter Windows mit VS2022 x64

Kein Projekt noetig — ein Batch genuegt: `build_vs2022.bat`.

Voraussetzung: VS2022 mit Workload "Desktopentwicklung mit C++"
(MSVC + Windows SDK). Entweder

- "x64 Native Tools Command Prompt for VS 2022" oeffnen und
  `build_vs2022.bat` starten, oder
- das Batch direkt starten (sucht VS selbst via vswhere und ruft
  `vcvarsall.bat x64` auf).

Das Skript baut mit `cl.exe` (kein mingw beteiligt):

- `/MT` statische CRT -> **keine** VC-Redistributable noetig (DLL haengt
  danach nur an KERNEL32/ADVAPI32)
- `/GS`, `/O2`, `/std:c11`
- Message-Table mit `mc.exe` + `rc.exe` (statt windmc/windres)
- DLL-Exporte ueber `pwdfilter\pwdfilter.def` (/DEF:)

Ergebnis in `build\`: `pwdfilter.dll`, `ADpassSvc.exe`, `harness.exe`
+zuletzt automatisch `harness.exe selftest` als Smoke-Test.

## Auslieferung auf jeden beschreibbaren DC

1. `pwdfilter.dll` nach `C:\Windows\System32\` kopieren (x64).
2. `ADpassSvc.exe` z. B. nach `C:\Program Files\madeByDast\ADpass\` kopieren.
3. Dienst anlegen und starten:

       sc create ADpassSvc binPath= "C:\Program Files\madeByDast\ADpass\ADpassSvc.exe" start= auto DisplayName= "madeByDast AD Password Filter Service"
       sc description ADpassSvc "Validiert Passwoerter nach madeByDast-Regeln (Fail-open)"
       sc start ADpassSvc

4. DLL registrieren (REG_MULTI_SZ, Name **ohne** Pfad/Endung):

       HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Notification Packages
           ... vorhandene Einträge lassen, "pwdfilter" ergänzen

5. **DC neu starten** (LSASS lädt Filter nur beim Start).

Schritte 1–5 auf **jedem beschreibbaren DC** wiederholen. Die Registry-Regeln
werden nicht repliziert — either per GPO-Registry-Preferences oder Skript ausrollen.

## Konfiguration

    HKLM\SOFTWARE\madeByDast\ADpassSvc
      MaxClients        REG_DWORD  max. parallele Pipe-Clients (Standard 32)
      ConnectTimeoutMs  REG_DWORD  Wartezeit auf Pipe-Instanz (Standard 1000)
      IoTimeoutMs       REG_DWORD  Lese-/Schreib-Timeout (Standard 2000)
      CacheRefreshSec   REG_DWORD  GUID->DN-Auffrischintervall (Standard 900)
      Rules\<nn>\       Condition  REG_SZ  Bedingung (DSL, s. u.)
                       Weight     REG_DWORD  32 bit; hoechstes Gewicht gewinnt
                       Policy     REG_SZ  optional: Makro-Set unter Policies\
      Policies\<name>\  MinLength, RequireUpper, RequireLower, RequireDigit,
                        RequireSpecial, ForbidAccountName, ForbidFullName
                        (werden beim Laden als AND-Terme in die Condition kompiliert)
      Cache\            GUID->DN-Cache (schreibt der Dienst selbst)

Verbotene Passwort-Muster (fuer `NotLike`), case-insensitive:

    HKLM\SOFTWARE\madeByDast\patterns\<gruppenname>\<frei waehlbarer Name> = REG_SZ "<regex>"
    z. B.  HKLM\...\patterns\common\kbd-row  = "qwertz"
           HKLM\...\patterns\common\digits   = "123"

## Condition-DSL

    expr   := and (OR and)*          and := unary (AND unary)*
    unary  := NOT unary | '(' expr ')' | FUNC '(' ARG ')'

    Account : IsMemberOf("<objectSID>")   Gruppe in tokenGroups (nested + primaer)
              IsLocatedIn("<objectGUID>") direktes Elter-OU == OU(GUID)
              IsLocatedBelow("<objectGUID>") DN endet auf OU(GUID) (inkl. gleich)
    Passwort: PwdMatch("<regex>")   PwdNotMatch("<regex>")   PwdMinLen(<n>)
              NotLike("<muster-gruppe>")   NameNotIn("account"|"fullname")

Auswertung: Regeln, deren **Account-Teil** passt, konkurrieren um das hoechste
`Weight`; die Gewinner-Regel wird **komplett** (inkl. Passwort-Teil) ausgewertet.
TRUE = accept, FALSE = reject (Event im Application-Log, Quelle `ADpassSvc`,
ohne Passwortinhalt). Keine passende Regel = accept (Default-AD). Parsefehler =
Regel uebersprungen + Warn-Event.

Regex-Syntax (eigene Engine, Unicode auf Codepoint-Ebene):
Literale, `.`, `[...]`/`[^...]`, Bereiche `a-z`, `^ $`, `* + ?`, `{m}`/`{m,n}`/`{m,}`,
`|`, `()`, Escapes `\d \D \w \W \s \S \n \r \t \xHH \uHHHH`,case-insensitive nur
fuer `NotLike`. Kein Backreference. Muster-Strings in der DSL stehen in `"..."`,
Anfuehrungszeichen darin als `\"`.

Beispiel:

    Rules\01\  Condition = "(IsLocatedBelow(\"{guid-ou-vertrieb}\") AND PwdMinLen(12) AND NotLike(\"common\")) OR
                           (IsMemberOf(\"S-1-5-21-...-512\") AND PwdMinLen(20))"
               Weight    = 10
               Policy    = "standard"

## Testen ohne DC

    harness.exe rule "(IsMemberOf(\"S-1-5-32-544\") AND PwdMinLen(8))"
    harness.exe eval "IsMemberOf(\"S-1-5-32-544\") AND PwdMinLen(8)" --groups S-1-5-32-544 --pwd kurz
    harness.exe regex "[A-Z]{2,3}" aBCd
    harness.exe selftest

Auf dem DC (Dienst laeuft): `harness.exe validate <user> <fullname> <pwd> [set|change]`.

## LSASS-Mock: pwdfilter.dll testen, OHNE Notification Packages zu setzen

`harness.exe dll` laedt die echte DLL wie LSASS (LoadLibrary + direkter Aufruf
von `InitializeChangeNotify` und `PasswordFilter`). Der DC bleibt unberuehrt —
solange `pwdfilter` **nicht** unter `Notification Packages` steht und kein
Reboot erfolgte, ist LSASS nicht involviert.

    harness.exe dll <account> <fullname> <password> [set|change] [--dll <pfad>]

- ohne `--dll` wird `pwdfilter.dll` geladen (Suchreihenfolge: Programmverzeichnis,
  `C:\Windows\System32\`, aktuelles Verzeichnis)
- Ausgabe: `InitializeChangeNotify -> TRUE/FALSE` und
  `PasswordFilter(set=..., account=...) -> TRUE (accept) / FALSE (reject)`

Vorgehen auf dem DC:

1. `ADpassSvc.exe` installieren/starten (s. o.), `pwdfilter.dll` noch NICHT registrieren
2. elevated (Administrator-)Shell: `harness.exe dll jdoe "John Doe" "Testpasswort1!"`
3. Erwartung: `InitializeChangeNotify -> TRUE` und das Urteil der Regeln
   (accept/reject laut Rules\ in der Registry); Passwoerter landen wie bei
   echten Aenderungen im Event-Log (bei reject)
4. Dienst stoppen und Schritt 2 wiederholen: `PasswordFilter -> TRUE`
   (Fail-open, Standard-AD gilt) — genau dieses Verhalten pruefen!
5. Erst wenn alles passt: `pwdfilter` in `Notification Packages` + Reboot

Hinweis: die Pipe-DACL erlaubt nur SYSTEM und Administratoren — den Mock daher
aus einer elevated Shell starten, sonst schlaegt der Pipe-Connect fehl und die
DLL fail-opened (TRUE), was ein falsch-positives Testbild gaebe.

Dienst sauber stoppen: `sc stop ADpassSvc` — der Ctrl-Handler sendet intern den
beim Start erzeugten Zufalls-Stop-Token durch die eigene Pipe (Fallback: direktes
Flag). Der Token liegt nur im RAM; ein manueller Stopp ueber die Pipe ist nicht
vorgesehen.

## Versionen und Releases

Die Version steht an genau einer Stelle: **`common/version.h`** (Major/Minor/
Patch, Prerelease-Marker, Versions-String). Beim Build wird sie automatisch
als Versions-Resource in alle drei Artefakte kompiliert — sichtbar unter
Dateieigenschaften → Details bzw. `(Get-Item .\pwdfilter.dll).VersionInfo`.

Release-Ablauf:

1. `common/version.h` bumpen (z. B. `0.9.0-beta` → `1.0.0`, dabei
   `ADP_VERSION_IS_PRERELEASE` auf `0` und `ADP_VERSION_PRERELEASE` auf `""`)
2. `build_vs2022.bat` → die 3 Dateien aus `build\` in den `Release\`-Ordner kopieren
3. `RELEASE_NOTES.md` anpassen (Text vor der Hash-Tabelle)
4. `./make_release.sh` (Linux/bash; Optionen: `--dry-run`, `--draft`, `--force`)

Das Skript prüft selbst: Vollständigkeit der drei Dateien, PE-x64-Format,
eingebettete Versions-Resource (erkennt vergessene Rebuilds), Neuzustand
gegenüber dem letzten Commit — und legt Tag, Release und Assets auf GitHub an.
Das Zip `adpass-<version>-win64.zip` enthält Binaries + alle Markdown-Dokus.

**Achtung bei DLL-Updates:** Eine neue DLL-Version muss auf **jedem
beschreibbaren DC** neu ausgerollt und der DC **neu gestartet** werden —
LSASS lädt Password-Filter nur beim Systemstart.

## Bekannte Einschränkungen

- Brandneue Konten koennen beim ersten Setzen kurzzeitig nur ihre Default-Gruppen zeigen.
- Cross-Domain-Migration (ADMT) erzeugt neue objectSID/objectGUID -> Regeln pruefen.
- Dienst-Ausfall = Default-AD-Komplexität (gewollt, Fail-open).
- OU-/Gruppennamen sind im Cache nur technische Pfade; Regeln verwenden SID/GUID,
  damit Umbenennen/Verschieben unschaedlich bleibt (innerhalb der Domäne).
- Regeln muessen auf jedem DC gepflegt werden (keine Replikation der hive).

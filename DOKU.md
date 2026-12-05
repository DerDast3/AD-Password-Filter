# madeByDast ADpass — Konfigurations- und Regel-Referenz

Diese Doku beschreibt, wie `ADpassSvc` konfiguriert wird: Registry-Schema, die
Auswertungslogik (als Formeln mit Beispielen), die Bedingungssprache (DSL),
die integrierte Regex-Engine und **14 praktische Szenarien** als
regedit-Export-Blöcke — von der einfachen OU-Regel bis zum kompletten
Unternehmens-Regelwerk.

Die Installation (Build, Auslieferung auf die DCs, LSASS-Registrierung,
LSASS-Mock-Test) steht in **[INSTALL.md](INSTALL.md)**.

---

## Inhalt

1. [Architektur in einem Bild](#1-architektur-in-einem-bild)
2. [Registry-Schema](#2-registry-schema)
3. [Auswertung als Formeln](#3-auswertung-als-formeln)
4. [DSL-Referenz (Condition)](#4-dsl-referenz-condition)
5. [Regex-Referenz](#5-regex-referenz)
6. [Szenarien S1–S14](#6-szenarien)
7. [Sicherheit der Pipe-Verbindung](#7-sicherheit-der-pipe-verbindung)
8. [Anhang A: objectSID / objectGUID ermitteln](#anhang-a-objectsid--objectguid-ermitteln)
9. [Anhang B: harness-Cheatsheet](#anhang-b-harness-cheatsheet)
10. [Anhang C: Event-Log-Referenz](#anhang-c-event-log-referenz)
11. [Anhang D: Troubleshooting](#anhang-d-troubleshooting)
12. [Anhang E: Sicherheitsmodell und Grenzen](#anhang-e-sicherheitsmodell-und-grenzen)
13. [Anhang F: Verschlüsselung — betrachtet und verworfen](#anhang-f-verschlüsselung--betrachtet-und-verworfen)

---

## 1. Architektur in einem Bild

```
LSASS (jeder beschreibbare DC)              ADpassSvc.exe (derselbe DC, LocalSystem)
+---------------------------+    Named Pipe    +------------------------------------+
| pwdfilter.dll             | \\.\pipe\        |  Pipe-Server (multithreaded)       |
|  PasswordFilter() ------- | madeByDast\      |  -> LsaLookupNames2  (SID)         |
|  bei jedem Fehler: TRUE   | ADpassSvc        |  -> LDAP localhost   (DN,groups)   |
|                           | <--------------- |  -> Regelauswertung  (Condition)   |
+---------------------------+  ACCEPT/REJECT   |  -> Verdict (accept/reject/busy)   |
                                             +------------------------------------+
        Klartext-Passwoerter verlassen die Maschine nicht.
```

- Die DLL ist absichtlich „dumm“: Sie verpackt Account-, Anzeige- und
  Passwortdaten in einen Frame und fragt den Dienst. **Jeder** Fehler
  (Dienst aus, Timeout, Protokollfehler, Busy) führt zu `TRUE` = die
  Standard-AD-Komplexität greift weiter (Fail-open).
- Alle Logik liegt im Dienst, der auf jedem beschreibbaren DC läuft.

---

## 2. Registry-Schema

### 2.1 Dienst-Konfiguration

Pfad: `HKLM\SOFTWARE\madeByDast\ADpassSvc`

| Wert | Typ | Default | Bereich | Wirkung |
|---|---|---|---|---|
| `MaxClients` | REG_DWORD | 32 | 1–1024 | max. gleichzeitige Pipe-Clients (Semaphor; mehr Verbindungen bekommen `BUSY` → DLL akzeptiert) |
| `ConnectTimeoutMs` | REG_DWORD | 1000 | 100–60000 | Wartezeit des Dienstes aufPipe-Client-Antworten beim Schreiben |
| `IoTimeoutMs` | REG_DWORD | 2000 | 100–60000 | Lese-/Schreib-Timeout pro Client-Verbindung |
| `CacheRefreshSec` | REG_DWORD | 900 | 30–86400 | Intervall für Hintergrund-Auffrischung des GUID→DN-Cache |

Die Timeouts der **DLL** (Wartezeit auf die Pipe bzw. auf die Antwort) sind zur
Build-Zeit fest verdrahtet (1 s / 2 s) — der Dienst ist per Registry
feinsteuerbar, die DLL bewusst nicht.

### 2.2 Regeln

Pfad: `HKLM\SOFTWARE\madeByDast\ADpassSvc\Rules\<nn>`

`<nn>` ist eine Nummer (z. B. `01`, `02`, …). Sie dient als **Regel-ID** im
Event-Log und als deterministischer Tie-Breaker bei gleichem Gewicht.

| Wert | Typ | Pflicht | Wirkung |
|---|---|---|---|
| `Condition` | REG_SZ | ja | DSL-Ausdruck, siehe Abschnitt 4. Ohne `Condition` = Catch-all (matcht alle Konten) |
| `Weight` | REG_DWORD | nein (0) | 32 Bit; **höchstes Gewicht unter den passenden Regeln gewinnt** |
| `Policy` | REG_SZ | nein | Name eines Eintrags unter `Policies\`; dessen Parameter werden beim Laden als `AND`-Terme in die Condition hineinkompiliert |

### 2.3 Policy-Makros

Pfad: `HKLM\SOFTWARE\madeByDast\ADpassSvc\Policies\<name>`

Bequemlichkeits-Abkürzungen für die häufigsten Passwort-Anforderungen. Beim
Laden werden sie in die Bedingung der referenzierenden Regel kompiliert
(Abschnitt 3.4). Eine Regel kann zusätzlich eigene Passwort-Prädikate haben.

| Wert | Typ | wird zu |
|---|---|---|
| `MinLength` | REG_DWORD | `PwdMinLen(<n>)` |
| `RequireUpper` | REG_DWORD (1) | `PwdMatch("[A-Z]")` |
| `RequireLower` | REG_DWORD (1) | `PwdMatch("[a-z]")` |
| `RequireDigit` | REG_DWORD (1) | `PwdMatch("[0-9]")` |
| `RequireSpecial` | REG_DWORD (1) | `PwdMatch("[^A-Za-z0-9]")` |
| `ForbidAccountName` | REG_DWORD (1) | `NameNotIn("account")` |
| `ForbidFullName` | REG_DWORD (1) | `NameNotIn("fullname")` |

Referenziert `Policy` eine fehlende Policy, schreibt der Dienst eine Warnung
ins Event-Log; die Regel bleibt mit ihren eigenen Bedingungstermen aktiv.

### 2.4 Verbotene Muster (`NotLike`)

Pfad: `HKLM\SOFTWARE\madeByDast\patterns\<gruppe>\<frei wählbarer Name>`

| | |
|---|---|
| `<gruppe>` | Name, den die Bedingung referenziert: `NotLike("<gruppe>")` |
| `<frei wählbarer Name>` | Wertname, nur für das Event-Log (Begründung bei Reject) |
| Wert (REG_SZ) | **Regex**, matcht case-insensitive auf Teilstrings des Passworts |

`NotLike("G")` ist TRUE, solange **kein** Muster der Gruppe G im Passwort
auftaucht. Ein Treffer → Regelbedingung FALSE → Reject; das Event-Log nennt
den Wertnamen als Grund.

### 2.5 Cache (vom Dienst verwaltet)

Pfad: `HKLM\SOFTWARE\madeByDast\ADpassSvc\Cache`

Der Dienst legt hier selbst an und aktualisiert:

| | |
|---|---|
| `Cache\Epoch` | REG_DWORD, UNIX-Zeit der letzten vollständigen Auffrischung |
| `Cache\Ou\<GUID>\Dn` | REG_SZ, aufgelöster DN der OU |
| `Cache\Ou\<GUID>\ResolvedAt` | REG_DWORD, Zeitstempel der Auflösung |

Admins dürfen das ansehen; manuelles Löschen ist harmlos (der Dienst löst neu
auf). GUIDs, die sich nicht auflösen lassen (z. B. gelöschte OU), führen
dazu, dass die betreffende Bedingung FALSE liefert.

---

## 3. Auswertung als Formeln

### 3.1 Selektion: welche Regel entscheidet?

    AccountMatch(r)  =  Condition(r)  ausgewertet mit allen Passwort-Prädikaten = TRUE
    Winner           =  die Regel r mit maximal Weight(r) unter allen r mit AccountMatch(r)

- Es gewinnt also **genau eine** Regel — die mit dem höchsten Gewicht unter
  denen, deren *Account-Teil* passt.
- Passwort-Prädikate (`PwdMatch`, `PwdNotMatch`, `PwdMinLen`, `NotLike`,
  `NameNotIn`) zählen bei der Selektion als TRUE, entscheiden aber danach im
  Urteil. So kann dieselbe Bedingung „wer bist du“ und „was musst du können“
  in einem Ausdruck vereinen.
- `Winner = ∅` (kein Account-Match) → **ACCEPT** (Standard-AD-Komplexität gilt).

### 3.2 Urteil

    Verdict  =  Cond_Winner(Account, Password)  ?  ACCEPT  :  REJECT

- TRUE = „gut genug“ → Passwort wird angenommen.
- FALSE = „nicht gut genug“ → Passwort wird abgelehnt; im Event-Log steht
  Regel-ID und das **erste** Prädikat, das FALSE lieferte (ohne Passwortinhalt).

### 3.3 Fehler-Pfade (Fail-open durchgängig)

    Parsefehler in Cond(r)   ->  Regel r wird ignoriert + Warn-Event
    GUID nicht auflösbar     ->  Prädikat = FALSE (Regel matcht nicht)
    LDAP/SAM-Fehler im Dienst->  ACCEPT + Error-Event (Standard-AD gilt)
    Dienst nicht erreichbar  ->  DLL liefert TRUE (Standard-AD gilt)

Ein Konfigurationsfehler kann die Politik also **niemals härter** machen als
das Standard-AD, sondern nur weicher. Das ist Absicht: ein Typo soll niemanden
aussperren.

### 3.4 Policy-Makro-Expansion

    Cond_final(r)  =  Cond(r)  ∧  PwdMinLen(n)  ∧  PwdMatch("[A-Z]")  ∧  …

Alle Makro-Terme der referenzierten Policy werden beim Laden als
`AND`-Kette **ans Ende** der Bedingung gehängt. Beispiel:

    Condition = "IsLocatedBelow(\"{g-corp}\")"
    Policy    = "standard"     mit  MinLength=12, RequireUpper=1, RequireSpecial=1

wird zu

    IsLocatedBelow("{g-corp}") AND PwdMinLen(12) AND PwdMatch("[A-Z]") AND PwdMatch("[^A-Za-z0-9]")

### 3.5 OU-Prädikate

    Resolve(g)            =  objectGUID g  ->  DN der OU  (Cache, sonst LDAP <GUID=...>)
    IsLocatedBelow(g)     =  DN(User)  endet auf  Resolve(g)   (Grenze: ',' oder gleich)
    IsLocatedIn(g)        =  ParentDN(User)  ==  Resolve(g)

- `IsLocatedBelow` matcht die OU selbst **und** jeden Teilbaum darunter —
  inklusive dem Fall „gleiche GUID“ (dann ist auch `IsLocatedIn` TRUE).
- `IsLocatedIn` matcht nur die **direkte** Platzierung (Parent-OU muss genau
  die referenzierte OU sein).
- Wichtig: `Resolve(g)` liefert den **vollständigen DN** der OU, z. B.
  `OU=IT,OU=Corp,DC=corp,DC=local` — nicht nur `OU=IT`.

### 3.6 Passwort-Prädikate

    PwdMatch(rx)     =  Search(Pwd, rx)              (case-sensitive)
    PwdNotMatch(rx)  =  ¬Search(Pwd, rx)             (case-sensitive)
    PwdMinLen(n)     =  LaengeUTF8(Pwd) >= n
    NotLike(G)       =  ¬∃ (name,rx) ∈ Patterns(G) : Search_ci(Pwd, rx)
    NameNotIn(s)     =  ¬Contains_ci(Pwd, Name_s)   (nur wenn |Name_s| >= 3)

- `NotLike` ist case-insensitive, `PwdMatch`/`PwdNotMatch` nicht — so kann
  man z. B. verlangen, dass ein Passwort mit Großbuchstaben **beginnt**
  (`PwdMatch("^[A-Z]")`), während QWERTZ-Verbote groß/klein egal sind.
- Passwörter liegen intern als UTF-8 vor; `PwdMinLen` zählt Bytes. Für
  ASCII ändert das nichts; Umlaute zählen 2 Bytes.

### 3.7 Gleichstand

    Weight(r1) == Weight(r2)  und beide matchen
        ->  die Regel mit der niedrigeren Nummer (Subkey-Name) gewinnt,
            Warn-Event ADP_MSG_WEIGHT_TIE weist darauf hin.

Gewichte sollen technisch eindeutig sein — 32 Bit Platz reichen.

### 3.8 Durchgerechnetes Beispiel

Regelwerk:

| Regel | Weight | Condition (gekürzt) |
|---|---|---|
| 01 | 10 | `IsLocatedBelow("{g-corp}")` |
| 02 | 20 | `IsLocatedBelow("{g-corp-it}") AND PwdMinLen(14) AND NotLike("common")` |
| 03 | 50 | `IsMemberOf("S-1-…-512") AND PwdMinLen(20)` |

Konto: `jdoe`, DN `CN=John Doe,OU=IT,OU=Corp,DC=corp,DC=local`,
Mitglied in `IT-Users` (nicht in Domain-Admins).

1. Selektion (nur Account-Teile):
   - 01: unter Corp ✓
   - 02: unter Corp\IT ✓
   - 03: nicht Mitglied ✗
   - **Winner = 02** (Weight 20 > 10)
2. Urteil mit Passwort `Qwertz!2024`:
   - `PwdMinLen(14)` → 11 Zeichen → **FALSE** → REJECT,
     Event: `... rejected by rule 02: PwdMinLen(14)`
3. Urteil mit Passwort `Lampe-Hafen-42!`:
   - Länge 15 ✓, `NotLike("common")` ✓ (kein qwertz/123/abc) → **TRUE** → ACCEPT

Wäre `jdoe` zusätzlich Domain-Admin, gewönne Regel 03 (Weight 50) und
verlangte 20 Zeichen.

---

## 4. DSL-Referenz (Condition)

### 4.1 Grammatik (EBNF)

    expr     = and_expr , { "OR" , and_expr } ;
    and_expr = unary , { "AND" , unary } ;
    unary    = "NOT" , unary | primary ;
    primary  = "(" , expr , ")" | FUNC , "(" , ARG , ")" ;
    ARG      = '"' , string , '"' | number ;

Bindung (stärkste zuerst): `NOT` > `AND` > `OR`. Schlüsselwörter und
Funktionsnamen sind case-insensitive (`not`, `And`, `ismemberof` funktionieren).

### 4.2 String-Argumente

Strings stehen in `"..."`. Innerhalb des Strings:

| Escapes | Bedeutung |
|---|---|
| `\"` | wörtliches Anführungszeichen |
| `\\` | wörtlicher Backslash |
| alles andere (auch `\d`, `[`, `{`) | bleibt unverändert → geht 1:1 an die Regex |

Weil `\\` ein Backslash ist, kann man `\d` auch als `\\d` schreiben — beide
Formen landen als `\d` bei der Regex. Empfehlung: einfach `\d` schreiben.

### 4.3 Funktionen

| Funktion | Argument | Kontext | TRUE, wenn … |
|---|---|---|---|
| `IsMemberOf("<objectSID>")` | SID-String | Account | SID in `tokenGroups` (inkl. verschachtelter Gruppen und primärer Gruppe) |
| `IsLocatedIn("<objectGUID>")` | GUID-String (mit/ohne `{}`) | Account | Konto direkt in dieser OU liegt |
| `IsLocatedBelow("<objectGUID>")` | GUID-String | Account | Konto in der OU oder einem Unterbaum liegt |
| `PwdMatch("<regex>")` | Regex | Passwort | Regex im Passwort gefunden wird |
| `PwdNotMatch("<regex>")` | Regex | Passwort | Regex **nicht** gefunden wird |
| `PwdMinLen(<n>)` | Zahl ≤ 65535 | Passwort | UTF-8-Länge ≥ n |
| `NotLike("<gruppe>")` | Pattern-Gruppe | Passwort | keins der Muster der Gruppe vorkommt |
| `NameNotIn("account")` / `NameNotIn("fullname")` | Subjekt | Passwort | Passwort den Kontonamen bzw. Anzeigenamen nicht enthält (Namen < 3 Zeichen werden ignoriert) |

Regeln **ohne** `Condition`-Wert sind Catch-alls (matchen jeden Account) —
nützlich als bewusste Default-Regel mit eigenem Weight.

---

## 5. Regex-Referenz

Die Engine arbeitet auf **Unicode-Codepoints** (Passwort wird UTF-8 dekodiert),
nicht auf Bytes — `[ÄÖÜ]` funktioniert.

| Element | Bedeutung |
|---|---|
| `x` | Literal (auch Unicode) |
| `.` | beliebiges Zeichen außer Zeilenumbruch |
| `[abc]`, `[a-z0-9]` | Zeichenklasse, Bereiche erlaubt |
| `[^…]` | negierte Klasse |
| `^`, `$` | Anfang/Ende des Passworts (Anker) |
| `*`, `+`, `?` | 0+, 1+, 0/1 Wiederholungen (greedy) |
| `{m}`, `{m,n}`, `{m,}` | exakt m, m…n, mindestens m (max. 4096) |
| `|`, `()` | Alternation, Gruppierung |
| `\d \D \w \W \s \S` | Ziffer / Wortzeichen / Whitespace (+ Negation) |
| `\n \r \t` | Steuerzeichen |
| `\xHH`, `\uHHHH` | Byte / Codepoint hexadezimal |
| `\.` `\(` … | Escape jedes Metazeichens |

**Wichtige Eigenschaften:**

- **Substring-Semantik**: `rex_search` findet Muster überall im Passwort.
  `PwdMatch("[0-9]")` = „enthält irgendwo eine Ziffer“. Mit `^…$` macht man
  exakte Ganz-Passwort-Matches.
- **Case-insensitivity**: nur `NotLike` matcht groß/klein-unabhängig.
  `PwdMatch("[A-Z]")` verlangt wirklich Großbuchstaben.
- **Nicht unterstützt** (bewusst): Backreferences (`\1`), Lookahead/Lookbehind,
  lazy Quantifier (`*?`), `{n,m}` über 4096. Um „drei gleiche Zeichen“ zu
  verbieten, listet man Häufungen stattdessen in `NotLike` ein (S8) oder
  verbietet häufige Einzelfälle gezielt.

---

## 6. Szenarien

Alle Blöcke sind im **regedit-Export-Format** (`Windows Registry Editor
Version 5.00`). Zum Übernehmen: Text in eine `.reg`-Datei speichern und mit
Doppelklick importieren (schreibt real in HKLM!) oder Zeile für Zeile per
`reg add` setzen.

**Doppelte Escaping-Stufe beachten:** In `.reg`-Dateien ist `\"` ein
Anführungszeichen und `\\` ein Backslash *innerhalb des Registry-Werts*. Ein
DSL-String mit Regex-Backslash wird dadurch doppelt escaped:

    DSL:     PwdMatch("\d{3}")          (Backslash vor d)
    .reg:    "PwdMatch(\"\\d{3}\")"     (Backslash verdoppelt, Quotes escaped)

Platzhalter in den Beispielen: `{g-…}` steht für eine echte objectGUID,
`S-1-…` für eine echte objectSID — Anhang A zeigt, wie man sie ermittelt.

---

### S1 — Basis-Konfiguration des Dienstes

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc]
"MaxClients"=dword:00000020
"ConnectTimeoutMs"=dword:000003e8
"IoTimeoutMs"=dword:000007d0
"CacheRefreshSec"=dword:00000384
```

MaxClients=32, ConnectTimeoutMs=1000, IoTimeoutMs=2000, CacheRefreshSec=900 —
alles Default-Werte, explizit gesetzt als Dokumentation. Auf stark belasteten
DCs `MaxClients` erhöhen; bei trauter Infrastruktur `IoTimeoutMs` verringern,
damit Passwort-Änderungen nicht lange blockieren.

---

### S2 — Standard-User einer OU mit Policy-Makros

Jeder im Baum `OU=Users,OU=Corp,…` bekommt: 12 Zeichen, Groß+Klein+Ziffer.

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

- `11111111-…` = objectGUID der OU `OU=Users,OU=Corp,DC=corp,DC=local`.
- Effektive Bedingung nach Makro-Expansion:
  `IsLocatedBelow(…) AND PwdMinLen(12) AND PwdMatch("[A-Z]") AND PwdMatch("[a-z]") AND PwdMatch("[0-9]") AND NameNotIn("account")`
- `HeinBlöd123` (12) ✓ — `heinbloed123` ✗ (kein Großbuchstabe),
  `jdoePasswort1` ✗ (enthält Kontonamen).

Test:

    harness eval "IsLocatedBelow(\"{11111111-1111-1111-1111-111111111111}\") AND PwdMinLen(12) AND PwdMatch(\"[A-Z]\")" --dn "CN=x,OU=Users,OU=Corp,DC=corp,DC=local" --pwd "HeinBloed123" --guidmap "{11111111-1111-1111-1111-111111111111}=OU=Users,OU=Corp,DC=corp,DC=local"

---

### S3 — Administratoren via objectSID (strenger)

Gruppen-Prädikate sind SID-basiert — Umbenennen/Verschieben der Gruppe ist
egal, verschachtelte Mitgliedschaft zählt.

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

- `-512` = Domain Admins, `-519` = Enterprise Admins (bekannte RIDs).
- Weight 50 >> 10: Admins „überholen“ jede OU-Regel (S2), selbst wenn sie in
  derselben OU liegen.

---

### S4 — Service-Konten: lang, ohne Leerzeichen, ohne Namensteile

Service-Konten landen oft in einer eigenen OU und dürfen Legacy-Systeme
füttern — deshalb lange Passphrase, aber ohne Leerzeichen und ohne
Sonderzeichen, die manche Systeme nicht mögen.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\03]
"Condition"="IsLocatedBelow(\"{22222222-2222-2222-2222-222222222222}\") AND PwdMinLen(24) AND PwdNotMatch(\" \") AND PwdNotMatch(\"[\\\"';]\")"
"Weight"=dword:0000001e
```

- `PwdNotMatch(" ")` verbietet Leerzeichen (Word-Splitting in alten Tools).
- `PwdNotMatch("[\"';]")` verbietet `"` `'` `;` — häufige Injection-Quellen in
  Verbindungs-Strings. Beachte das Doppel-Escaping: `\"` im DSL-String wird in
  der `.reg`-Zeile zu `\\\"`.
- Weight 30: stärker als die Standard-OU-Regel, schwächer als Admins.

---

### S5 — `IsLocatedIn` vs `IsLocatedBelow` im direkten Vergleich

Aufgabe: Alle unter `Corp` brauchen 12 Zeichen, aber **direkt** in
`OU=Corp\Special` liegende Konten brauchen zusätzlich ein Sonderzeichen.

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

- Konto in `OU=Special,OU=Corp,…`: Regel 05 gewinnt (Weight 20). Muss Sonder-
  zeichen enthalten, denn die Regel-05-Bedingung verlangt es zusätzlich zu
  den (durch Selektion irrelevanten) Regel-04-Anforderungen? Nein —
  entscheidend ist **nur** die Winner-Regel: `PwdMatch("[^A-Za-z0-9]")`.
  Die 12 Zeichen aus Regel 04 gelten dann **nicht mehr**! Will man „beides“,
  vererbt man im Winner:
- Variante mit Vererbung:

```reg
[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\05]
"Condition"="IsLocatedIn(\"{44444444-4444-4444-4444-444444444444}\") AND PwdMinLen(12) AND PwdMatch(\"[^A-Za-z0-9]\")"
"Weight"=dword:00000014
```

**Merkregel:** Nur die Winner-Regel zählt. Sub-OU-Regeln müssen alle
Anforderungen wiederholen oder per `Policy` referenzieren.

---

### S6 — Ausschluss per `NOT`: Alte OU ausnehmen

„Alle Benutzer der Domäne, aber wer in `OU=Deprecated` liegt, unterliegt
uns nicht (dort gilt Standard-AD).“

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\06]
"Condition"="NOT IsLocatedBelow(\"{55555555-5555-5555-5555-555555555555}\")"
"Weight"=dword:00000001
"Policy"="standard"
```

- Weight 1 = bewusst niedrig: jede spezialisierte Regel (Admins, Service…)
  gewinnt darüber.
- Konten in `OU=Deprecated` matchen die Regel nicht → Winner = ∅ → ACCEPT,
  Standard-AD.

---

### S7 — ODER-Gruppen: Tier-0 inkl. Break-Glass-Konten

Zwei Gruppen (Tier-0-Admins + separater Break-Glass-Account-Gruppe) bekommen
die schärfste Policy.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\07]
"Condition"="(IsMemberOf(\"S-1-5-21-1004166342-1234567890-987654321-525\") OR IsMemberOf(\"S-1-5-21-1004166342-1234567890-987654321-1150\")) AND PwdMinLen(25) AND NotLike(\"common\") AND NotLike(\"company\")"
"Weight"=dword:00000064
```

- Klammern sind Pflicht: `AND` bindet stärker als `OR`.
- Weight 100 = höchste Stufe im Beispiel.
- 25 Zeichen + komplette Blacklist — für Konten, die sonst per MFA/Smartcard
  arbeiten und deren Passwort nur den Notfall bedient.

---

### S8 — Tastatur-Walks und Zahlenfolgen (NotLike-Gruppe „common“)

NIST 800-63B §5.1.1.2 verlangt Blocklists u. a. für „repetitive or sequential
characters“. Unsere NotLike-Gruppe setzt das um:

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

- Case-insensitive: `QWERTZ`, `AbC` usw. werden ebenfalls erwischt.
- `rep-aaa`=“aaa” erwischt `aaa`, aber auch `Aaaabc`? Ja — Substring-Suche.
  Wer nur „3 gleiche Zeichen am Stück“ meint, listet die üblichen Kandidaten
  (aaa, bbb, …) einzeln; ein generisches `(.)\1{2}` ist ohne Backreferences
  nicht ausdrückbar (Abschnitt 5).
- Verwendung: `… AND NotLike("common")` in der Zielregel (siehe S12/S14).

---

### S9 — Jahreszahlen und Saisons

Klassiker: `Sommer2024!`, `Firma2025#`. Jahreszahlen und Wortschatz per
Regex bzw. NotLike verbieten.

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

- `(19|20)[0-9]{2}` = vierstellige Jahreszahl 1900–2099 irgendwo im Passwort.
- `NotLike("seasons")` ist case-insensitive → `SOMMER2024!` scheitert an
  zweifach: Jahreszahl-Regex (case-egal) und Saison (ci).
- Grenze: `pwdnotmatch` mit Jahreszahlen erlaubt weiterhin `4321!`-Folgen —
  dafür S8.

---

### S10 — Firmenkontext (NIST: „context-specific words“)

Firmenname, Produkte, Standorte — der Klassiker `MusterGmbH2024!`:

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

- Leertaste im Muster (`muster ag`) ist erlaubt — Regex matcht auf das
  UTF-8-kodierte Passwort.
- Die eigene Domäne als Muster: `CORP.LOCAL`-Kombis sterben sofort.

---

### S11 — NIST-Stil: Minimal-Regel ohne Zeichenklassen

NIST 800-63B empfiehlt: Mindestlänge (8+, besser mehr), Blocklist, **keine**
Kompositionsregeln. Umsetzung:

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\10]
"Condition"="IsLocatedBelow(\"{11111111-1111-1111-1111-111111111111}\") AND PwdMinLen(14) AND NotLike(\"common\") AND NotLike(\"company\")"
"Weight"=dword:0000000a
```

- Kein `RequireUpper/Lower/Digit/Special` — stattdessen Länge + Blacklist.
  Passphrasen wie `blaues-Kaninchen-trinkt-Kaffee` sind ausdrücklich erwünscht.
- Für Organisationen, die diese Philosophie teilen, ist das die wartungs-
  ärmste Regel. Widerspricht klassischen Compliance-Vorgaben (ISO/DSGVO-Audit-
  Checklisten verlangen oft Klassen) — deshalb S2 als „klassisch“ daneben.

---

### S12 — Anti-„Passwort1!“-Muster

Das berüchtigte `Passwort1!` / `Sommer2024!`-Muster: Wort + Ziffern + `!`.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\11]
"Condition"="IsLocatedBelow(\"{11111111-1111-1111-1111-111111111111}\") AND PwdNotMatch(\"[a-zA-Z]+[0-9]+[^0-9A-Za-z]\") AND PwdMinLen(12)"
"Weight"=dword:0000000a
```

- Regex `[a-zA-Z]+[0-9]+[^0-9A-Za-z]` = „Buchstabenfolge, dann Ziffern, dann
  genau ein Nicht-Alphanumerisches“ — das Ende von `Passwort1!` erfüllt das.
  `Lampe-Hafen-42!` auch — False Positive möglich! Daher nur als
  **Zusatz-Prädikat** zu Länge/Blacklist einsetzen, nicht allein.
- Schonungslos wirksamer ist die NotLike-Variante:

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

  (dann `… AND NotLike("weakroot") AND NotLike("common")`).

**Ehrliche Grenze:** Den Vergleich mit dem **alten** Passwort („nur das letzte
Zeichen ändern“) kann der Dienst nicht leisten — das alte Passwort erreicht
ihn nie. Increment-Muster wie `Sommer2023!`→`Sommer2024!` fängt man über
S9 (Jahreszahlen) oder S10 (Wortschatz).

---

### S13 — Passphrase-freundlich

Lange Passphrasen zulassen und aktiv fördern: 16+ Zeichen, keine
Klassen-Zwänge, nur Name und Blacklist.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\madeByDast\ADpassSvc\Rules\12]
"Condition"="IsLocatedBelow(\"{11111111-1111-1111-1111-111111111111}\") AND PwdMinLen(16) AND NotLike(\"common\") AND NameNotIn(\"fullname\")"
"Weight"=dword:0000000a
```

- Leerzeichen und Unicode sind von Haus aus erlaubt (UTF-16 aus AD, intern
  UTF-8) — `Pferd trinkt Kaffee im Büro!` (31 Zeichen) ist ein starkes,
  merkfähiges Passwort.
- `NameNotIn("fullname")` verhindert `JohnDoe…`-Kombis mit dem Anzeigenamen.
- AD-seitig darauf achten, dass `MaximumPasswordAge`/History die Passphrasen
  nicht unverhältnismäßig bestrafen (NIST empfiehlt: Rotation nur bei
  Kompromittverdacht).

---

### S14 — Komplett-Beispiel „Muster GmbH“ (exportfertig)

Ein vollständiges, konsistentes Regelwerk: Basis-Config, drei Policies,
vier Regeln, drei Pattern-Gruppen. GUIDs/SIDs sind Platzhalter (Anhang A).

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

Auswertungslogik dieses Werks (Max-Weight-Prinzip):

| Konto | Winner | Anforderungen |
|---|---|---|
| Domain-Admin (beliebige OU) | 03 (50) | 20 Zeichen + Klassen + 3 Blacklists |
| Service-Konto in `OU=Service` (2222…) | 02 (30) | 24 Zeichen, ohne Leerzeichen, Blacklist |
| Normaler User unter `Corp` | 04 (20) | 14 Zeichen, Blacklists, kein Accountname |
| Normaler User in `OU=Deprecated` (6666…) | 01 (10) | nur Standard-Policy-Makros; liegt außerhalb der NOT-Ausnahme? Nein: 01 matcht **nicht** für Deprecated-Konten → wenn auch 04 nicht matcht (z. B. weil nur Blacklist-Basis), Winner = ∅ → Standard-AD |

Walkthrough `Sonne-Mond-Sterne7` (16 Zeichen, User unter Corp, kein Admin):

- 01: AccountMatch ✓ (nicht Deprecated), Winner-Kandidat W=10
- 02: OU=Service? ✗
- 03: kein Admin ✗
- 04: ✓, W=20 → **Winner**
- Urteil: 14 Zeichen ✓, kein common/company ✓, Name ok ✓ → **ACCEPT**

Walkthrough `MusterGmbH1!` (11 Zeichen, User unter Corp):

- Winner = 04 → `PwdMinLen(14)` FALSE → REJECT,
  Event: `rejected by rule 04: PwdMinLen(14)` (und `NotLike(company)` als
  zweite Hürde, falls länger).

---

## 7. Sicherheit der Pipe-Verbindung

Der LSASS-Filter sendet Passwörter als Klartext über eine lokale Named Pipe an
den Dienst. Das ist bewusst so gebaut — dieses Kapitel erklärt, warum das
sicher ist, welche Grenzen es hat und welche Härtungen implementiert sind.

### 7.1 Wie eine lokale Named Pipe funktioniert

- `\\.\pipe\madeByDast\ADpassSvc` ist ein **Kernel-Objekt** im Objekt-
  namensraum (`\Device\NamedPipe\…`), kein Netzwerk-Endpunkt.
- `WriteFile` kopiert vom User-Buffer in **Kernel-Puffer** des Pipe-Objekts,
  `ReadFile` von dort in den Empfänger-Buffer. Kein TCP-Loopback, kein
  Socket, nichts, was ein Paket-Sniffer oder Netzwerk-Monitoring sieht.
- **Zugriffskontrolle beim Handle-Open**: Jeder `CreateFile` auf die Pipe
  durchläuft eine DACL-Prüfung. Unsere DACL:
  `D:(A;;FA;;;SY)(A;;FA;;;BA)` — nur `SYSTEM` und `Administratoren` haben
  Vollzugriff, alle anderen erhalten implizit `ACCESS_DENIED`. Die DLL
  fail-opened dann (Standard-AD gilt).
- **Remote-Zugriff ist möglich, aber derselbe Riegel**: Named Pipes sind über
  SMB erreichbar (`\\dc\pipe\madeByDast\ADpassSvc`). Beim Remote-Connect
  wird das Remote-Token gegen dieselbe DACL geprüft — Nicht-Administratoren
  werden auch dort abgewiesen.
- **Instanz-Semantik**: Pro Passwort-Prüfung wird eine frische Pipe-Instanz
  geöffnet, genau eine Nachricht gesendet, das Verdict gelesen, die
  Verbindung geschlossen. Es liegen keine Daten „auf der Leitung“ außer
  während der Millisekunden des Aufrufs; alle Buffer werden nach Nutzung
  genullt.

### 7.2 Threat-Modell

| Angreifer | Kann … | Ergebnis | Bewertung |
|---|---|---|---|
| Lokaler Nicht-Admin-Prozess | `CreateFile` auf die Pipe | `ACCESS_DENIED` → DLL fail-opened (TRUE) | kein Zugriff auf Daten |
| Remote-Nicht-Admin (SMB) | Pipe über Netz öffnen | `ACCESS_DENIED` | kein Zugriff |
| Bösartiger SYSTEM/Admin-Prozess | Pipe connecten und Frames mitlesen; LSASS-Speicher lesen | sähe Klartext **oder** direkt LSASS-Inhalt | auf einem DC bereits „game over“: derselbe Angreifer kann LSASS dumpen, Treiber laden, AD-Datenbank exfiltrieren |
| Kernel-Angreifer | alles lesen | alles | game over, nicht adresierbar |
| Pipe-Squatting vor Dienststart | gleichnamige Pipe anlegen | DLL schriebe in falsche Pipe | **abgewehrt**: `FILE_FLAG_FIRST_PIPE_INSTANCE` im Dienst + Server-Identitätsprüfung in der DLL (7.3) |

Der entscheidende Punkt: **Das Passwort liegt während des
`PasswordFilter`-Callbacks ohnehin im Klartext in LSASS.** Das ist die von
Microsoft vorgesehene Architektur *jedes* Password-Filters. Verschlüsselung
auf der Pipe würde nur Angreifer schützen, die Kernel-Puffer lesen können,
aber nicht LSASS — ein praktisch nicht existierender Zwischenzustand. Die
DACL ist die echte Zugriffsgrenze.

### 7.3 Implementierte Härtungen

1. **Anti-Squatting (Dienst)**: Die erste Pipe-Instanz wird mit
   `FILE_FLAG_FIRST_PIPE_INSTANCE` angelegt. Existiert der Name bereits
   (Impostor vor Dienststart), schlägt die Erzeugung fehl, der Dienst
   verweigert das Binden und schreibt einen Error-Event — er sendet
   niemals in eine fremde Pipe. (Der Flag gilt pro Namen und wird deshalb
   nur für die erste Instanz gesetzt; danach schützt die Exklusivität des
   Namens selbst.)
2. **Server-Identitätsprüfung (DLL)**: Nach dem Connect prüft die DLL mit
   `GetNamedPipeServerProcessId` + `QueryFullProcessImageNameW`, dass der
   Pipe-Server wirklich `adpasssvc.exe` ist. Jeder Fehler (falscher Name,
   API-Fail, `OpenProcess` verweigert) → Verbindung wird **vor dem Senden**
   geschlossen → Fail-open. Testbar ohne DC:
   `harness mockserver` (Impostor-Pipe) + `harness dll …` → DLL darf nichts senden.

### 7.4 Betrachtete und verworfene Härtungen

- **Server-PID-Check war originally Teil der Verschlüsselungsdebatte** und
  wurde als Kompromiss implementiert (siehe oben) — geringe DLL-Komplexität,
  messbarer Nutzen.
- **Verschlüsselung der Pipe** (AES-GCM mit Session-Key-Handshake): bewusst
  verworfen — siehe Anhang F. Hauptgründe: lsass-inherent Klartext (7.2),
  DLL-Komplexitätsrisiko, Key-Management.
- **GetNamedPipeServerProcessId-Prüfung „in jedem Proxy“** etc. bleiben
  unnötig, da die DACL die Zugriffsentscheidung trifft.

## Anhang A: objectSID / objectGUID ermitteln

Auf einem Verwaltungssystem mit RSAT (Modul `ActiveDirectory`):

```powershell
Import-Module ActiveDirectory

# objectSID einer Gruppe (fuer IsMemberOf)
(Get-ADGroup "GRP-DomainAdmins").ObjectSID.Value

# objectGUID einer OU (fuer IsLocatedIn/Below) - imRegistry-Format {…}
$g = (Get-ADOrganizationalUnit -Identity "OU=IT,OU=Corp,DC=corp,DC=local").ObjectGUID
"{$($g.ToString())}"

# objectSID eines Benutzers (fuer direkte Konto-Regeln, falls noetig)
(Get-ADUser jdoe).ObjectSID.Value
```

Die GUID ohne geschweifte Klammern funktioniert auch; im Registry-Wert sind
beide Formen OK (Vergleich ist case-insensitive).

## Anhang B: harness-Cheatsheet

    harness selftest                              alle eingebauten Tests
    harness rule "<condition>"                    Syntax pruefen
    harness regex "<pattern>" "<string>" [nocase] Regex einzeln testen
    harness eval "<condition>" --dn <DN> --groups <S1,S2> --pwd <P>
                              [--account A] [--fullname F]
                              [--guidmap G=DN;…] [--patterns G:rx=Name;…]
                              Bedingung gegen synthetische Daten auswerten
    harness validate <account> <fullname> <pwd> [set|change]   Pipe-Test (Dienst laeuft)
    harness dll <account> <fullname> <pwd> [set|change] [--dll P]  LSASS-Mock
    harness stop                                  Stop-Token senden

Beispiel zu S14 (User-Konto, zu kurzes Passwort):

    harness eval "NOT IsMemberOf(\"S-1-5-21-1004166342-1234567890-987654321-512\") AND PwdMinLen(14) AND NotLike(\"common\") AND NotLike(\"company\")" --dn "CN=x,OU=Users,OU=Corp,DC=corp,DC=local" --pwd "MusterGmbH1!" --guidmap "{33333333-3333-3333-3333-333333333333}=OU=Corp,DC=corp,DC=local" --patterns "common:123=seq;company:mustergmbh=firma"

## Anhang C: Event-Log-Referenz

Quelle: `ADpassSvc`, Protokoll: *Anwendung/Application*. Der Dienst registriert
seine Quelle selbst beim Start (EventMessageFile = Dienst-EXE).

| Ereignis-ID | Symbol | Typ | Format |
|---|---|---|---|
| 0x40000101 | ADP_MSG_STARTED | Information | Dienst gestartet |
| 0x40000102 | ADP_MSG_STOPPED | Information | Dienst gestoppt |
| 0x80000103 | ADP_MSG_REJECT | Warnung | `Password for account %1 rejected by rule %2: %3` |
| 0x80000104 | ADP_MSG_RULE_SKIP | Warnung | `Rule %1 skipped: %2` (Parsefehler, fehlende Policy) |
| 0x80000105 | ADP_MSG_WEIGHT_TIE | Warnung | `… equal weight …` |
| 0xC0000106 | ADP_MSG_INTERNAL | Fehler | interner Fehler (z. B. LDAP/SAM) — Passwort wird in dem Fall akzeptiert |
| 0x80000107 | ADP_MSG_PATTERNS | Warnung | Regex-Fehler in patterns\ (Gruppe + Wertname) |
| 0x80000108 | ADP_MSG_CACHE | Warnung | Cache-Probleme |

**Kein Event enthält Passwortinhalte.** Rejects nennen Konto, Regel-ID und das
fehlgeschlagene Prädikat (z. B. `PwdMinLen(14)`, `NotLike(common/kbd-qwertz)`).

## Anhang D: Troubleshooting

**Regel greift nicht** — Checkliste:

1. `harness rule "<condition>"` → Syntax OK? (Escaping doppelt prüfen: .reg vs. DSL!)
2. Ist die Regel auf **jedem beschreibbaren DC** importiert? Registry repliziert nicht.
3. Weight tatsächlich höher als konkurrierende Regeln? (`echo %ERRORLEVEL%`…)
   besser: Event-Log auf WEIGHT_TIE/REJECT prüfen — die nennen die Winner-Regel.
4. GUID korrekt? `Cache\Ou\<guid>\Dn` ansehen — steht dort der erwartete DN?
5. Token: Service-Konten landen oft in einer OU, die ein anderes Rules-Subkey
   matcht (Max-Weight-Prinzip!) — mit `harness eval` die Selektion nachstellen.

**Dienst antwortet nicht / Passwörter werden einfach akzeptiert:**

1. `sc query ADpassSvc`, Event-Log STARTED vorhanden?
2. Pipe existiert? `[System.IO.Directory]::GetFiles("\\.\pipe\") | Select-String ADpass`
3. Mock aus **nicht-elevierter** Shell → Pipe-DACL (SYSTEM/Admins) lehnt ab →
   DLL fail-opened → immer TRUE. Elevated testen!
4. `harness validate …` direkt: zeigt Verdict oder Transportfehler.

**LSASS lädt die DLL nicht nach Reboot:**

1. `pwdfilter` exakt so in `Notification Packages` (ohne Pfad, ohne `.dll`,
   REG_MULTI_SZ, vorhandene Einträge nicht löschen!)
2. Architektur x64? Datei in `C:\Windows\System32`?
3. Exporte vorhanden? `dumpbin /EXPORTS pwdfilter.dll` bzw. `harness dll …`

**Gleichgewichtige Regeln:** Warn-Event 0x80000105 — eindeutige Weights
vergeben (32 Bit Platz).

## Anhang F: Verschlüsselung — betrachtet und verworfen

Während der Entwicklung wurde diskutiert, den Pipe-Datenstrom zu verschlüsseln.
Entscheidung: **bewusst verworfen**. Diese Skizze bleibt erhalten, falls sich
die Risikobewertung ändert.

### F.1 Warum Klartext auf der Pipe akzeptabel ist

Kurzform von Kapitel 7: Die DACL ist die Zugriffsgrenze; wer die Pipe lesen
kann, kann auch LSASS lesen — und dort liegt das Passwort für den Callback
ohnehin im Klartext. Verschlüsselung verschiebt keine Grenze, die jemand
wirklich überschreiten könnte, ohne bereits „game over“ zu sein.

### F.2 Verworfener Entwurf: Key per DLL-Export

Idee: Der Dienst lädt bei Start die DLL und ruft einen Export auf, der einen
frischen AES-Schlüssel übergibt. **Funktioniert prinzipbedingt nicht:**

- DLL-Globalvariablen sind **pro Prozess**: Der Dienst bewaffnet damit seine
  eigene DLL-Kopie — die Kopie in LSASS bleibt schlüssellos.
- Jeder Export ist von jedem Prozess aufrufbar, der die DLL lädt: Ein
  Angreifer könnte `SetKey` mit eigenem Schlüssel vor dem Dienst aufrufen
  (Race beim Boot) → DoS/Fail-open, oder mit Shared Memory
  (`#pragma data_seg(".shared")`, teilt Variablen über **alle** DLL-Instanzen)
  den Schlüssel zwar auch in LSASS platzieren — aber dann liest **jeder**
  Prozess, der die System32-DLL lädt, dieselbe Section → Schlüssel exponiert.

### F.3 Der korrekte Entwurf (falls je benötigt): Session-Key-Handshake

Nutzt das bestehende Ein-Verbindung-pro-Prüfung-Design:

```
DLL (LSASS)                                Service
  CreateFile (DACL)                 ->     ConnectNamedPipe
  MSG_HELLO  {protoVer}             ->
                                    <-     MSG_SESSIONKEY {aes256-key}  (frisch, BCryptGenRandom)
  MSG_VALIDATE  Payload AES-GCM     ->     (Header bleibt Klartext wegen Framing,
  Verdict AES-GCM                   <-      Flag ADPASS_FLAG_ENCRYPTED, GCM-Tag im Frame)
  Disconnect — Schlüssel genullt
```

- Kein persistenter Schlüssel im LSASS-Speicher (nur ms pro Aufruf)
- Kein neuer DLL-Export (keine neue aufrufbare Angriffsfläche)
- Einmal-Key pro Verbindung → Nonce-Wiederverwendung ausgeschlossen
- Fehlverhalten bleibt Fail-open; Protokollversion im HELLO verhandelt;
  Legacy-DLL erzeugt Warn-Event im Dienst
- Konfigurationsschalter `RequireEncryption` (Default an) für
  Migrationsfenster

Aufwand geschätzt: ~150 Zeilen DLL + ~150 Zeilen Dienst + Protokoll v2.
Nicht umgesetzt wegen F.1.

Die detaillierte Pipe-Sicherheitsanalyse steht in Kapitel 7. Ergänzend:



- **Fail-open überall**: Dienst aus, Timeout, Parsefehler, LDAP-Fehler →
  Standard-AD-Komplexität. Ein Konfigurationsfehler kann niemanden aussperren,
  aber auch nicht härter machen — Monitoring der Warn-Events ist Pflicht.
- **Klartext**: Das Passwort wandert LSASS → DLL → Pipe (DACL: nur SYSTEM +
  Administratoren) → RAM des Dienstes. Keine Platte, kein Netz, kein Log.
  Buffers werden genullt.
- **Tokens/SIDs statt Namen**: Regeln referenzieren objectSID/objectGUID —
  Umbenennen und Verschieben innerhalb der Domäne sind unschädlich.
- **ADMT/Cross-Domain**: Migration erzeugt neue SID/GUID → Regeln prüfen.
- **Neue Konten**: Kurz nach der Erstellung kann `tokenGroups` noch nur die
  Default-Gruppen zeigen (lokale DB ist konsistent, aber Gruppen-Pflege kann
  nachlaufen) — erste Passwortsetzung ggf. mit niedrigerem Policy-Ergebnis.
- **Altes Passwort unbekannt**: Inkrement-Muster („nur Jahreszahl hochzählen“)
  sind nicht per Definition erkennbar — nur über Muster-Klassen (S9/S10).
- **Registrierung nicht repliziert**: Rules/Policies/Patterns müssen auf jedem
  beschreibbaren DC gepflegt werden (GPO-Registry-Preferences empfehlen sich).

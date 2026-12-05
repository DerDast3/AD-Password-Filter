# ADpass v0.9.0-beta

Erstes öffentliches Test-Release des madeByDast AD-Passwortfilters.

- LSASS-Password-Filter-DLL (`pwdfilter.dll`) mit Fail-open: ist der lokale
  Dienst nicht erreichbar, greift die Standard-AD-Komplexität weiter.
- `ADpassSvc.exe`: multithreaded Pipe-Server, Regelauswertung (Condition-DSL,
  gewichtete Regeln, Policy-Makros, NotLike-Mustergruppen), GUID→DN-Cache,
  Event-Logging (Anwendungsprotokoll, Quelle „ADpassSvc").
- Server-Identitätsprüfung in der DLL (Pipe-Server muss `ADpassSvc.exe` sein)
  und Anti-Squatting (`FILE_FLAG_FIRST_PIPE_INSTANCE`).
- Alle drei Dateien enthalten eine Versions-Resource (0.9.0-beta, x64, /MT,
  statische CRT — keine VC-Redistributable nötig).
- Alle drei Binaries (x64) sind **Authenticode-signiert**.

## Hinweise

- **Beta**: vor Produktiveinsatz auf einem Test-DC prüfen
  (LSASS-Mock: `harness.exe dll …`, siehe INSTALL.md).
- Deployment: **INSTALL.md** · Regel-Referenz mit 14 Beispielen: **DOKU.md**
- Auf **jedem beschreibbaren DC** ausrollen; DLL-Registrierung
  (`Notification Packages`) erfordert einen Neustart des DC.

## Integrität

Alle Binaries sind Authenticode-signiert; die FileVersion trägt den
Signier-Zähler (3. Stelle) und das Signierdatum als Tage seit 1.1.1900
(4. Stelle).

| Datei | SHA256 | Version |
|---|---|---|

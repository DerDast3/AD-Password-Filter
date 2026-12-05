# ADpass v0.9.0-beta

First public test release of the madeByDast AD password filter.

- LSASS password filter DLL (`pwdfilter.dll`) with fail-open: if the local
  service is unreachable, the stock AD password complexity applies.
- `ADpassSvc.exe`: multithreaded pipe server, rule evaluation (condition
  DSL, weighted rules, policy macros, NotLike pattern groups), GUID→DN
  cache, event logging (Application log, source "ADpassSvc").
- Server identity check in the DLL (pipe server must be `ADpassSvc.exe`)
  and anti-squatting (`FILE_FLAG_FIRST_PIPE_INSTANCE`).
- All three files carry a version resource (0.9.0-beta, x64, /MT, static
  CRT — no VC redistributable required).
- All three binaries (x64) are **Authenticode-signed**.

## Notes

- **Beta**: validate on a test DC before production use
  (LSASS mock: `harness.exe dll …`, see INSTALL.md).
- Deployment: **INSTALL.md** · rule reference with 14 examples: **DOKU.md**
- Roll out to **every writable DC**; DLL registration
  (`Notification Packages`) requires a DC reboot.

## Integrity

All binaries are Authenticode-signed; the FileVersion carries the signing
counter (3rd field) and the signing date as days since 1900-01-01
(4th field).

| File | SHA256 | Version |
|---|---|---|

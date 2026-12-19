# madeByDast ADpass 1.1.0

**Field-tested** password filter for Active Directory: a tiny LSASS
resident DLL delegates every password change over a local named pipe to
a rule-engine service on the same DC. If the service is down, slow or
misconfigured, the DLL fails open — the stock AD password complexity
applies. Plaintext passwords never leave the machine.

## Field-tested on a live Domain Controller

This release was validated against a real domain controller:

- **280 live validations** through the full chain
  (LSASS → filter DLL → named pipe → service → ADSI/LDAP → rule
  engine → verdict → enforcement) with **zero lost verdicts** and an
  organic lookup latency of 15–47 ms.
- Rule enforcement verified on **all three paths**: user-initiated
  password change (`NetUserChangePassword`), administrator override
  (`NetUserSetInfo`) and ADUC reset — weak passwords are rejected with
  the policy reason in the event log, conforming passwords pass.
- Junk passwords rejected with the documented reasons
  (`PwdMinLen`, keyboard-walk `NotLike`, word-structure regexes);
  passphrase-style passwords accepted.
- Machine-account exemption verified (`name$` never touches the
  service).

## Highlights since 0.9.0-beta

- **`PwdMinBits(n)`** — password strength estimation with a published,
  deterministic formula (charset pools, repetition/sequence/keyboard
  deductions), selftest-calibrated.
- **Keyboard-walk blocking** — ready-made `patterns\keyboard` group
  (QWERTZ + QWERTY rows, number row) shipped in
  `examples/identitaetsklassen.reg`.
- **Policy macro `MinBits`** — usable in `Policies\<name>` like
  `MinLength`, compiled into rules at load time.
- **`harness.exe changepw`** — real `NetUserChangePassword` through
  LSASS for end-to-end field testing.
- **Machine-account exemption** — computer/trust accounts (`name$`)
  are passed before any service contact.
- **Three-level failure diagnostics** — LDAP result, wldap32 error and
  Win32 error in the event log and `%ProgramData%\madeByDast\ADpassSvc.log`
  (with timestamps) whenever a lookup or the pipe path fails.
- **FQDN LDAP host** for the service (DsGetDcName, the GUI-proven path)
  instead of `localhost`.
- **Force sign+seal** on every LDAP session of the service.
- ~15 issues found and fixed during the field-test rounds, including
  pipe framing without NUL terminators, a circular wait from LSA RPCs
  inside the blocked LSASS, tokenGroups requested in subtree scope,
  truncated event IDs and a regex class-complement ordering bug — the
  full list lives in `HANDOFF.md` (#27–#53).

## Deployment

1. Build (or take the release binaries), sign with your Authenticode
   certificate.
2. Copy `dastsPwdFilter.dll` to `C:\Windows\System32` on **every
   writable DC**, install `ADpassSvc.exe` as a service, add
   `dastsPwdFilter` to `Notification Packages`, reboot the DCs.
3. Configure rules via `ADpassGui.exe` (or the ready-to-import example
   in `examples/identitaetsklassen.reg`).

Full details: [INSTALL.md](INSTALL.md) · rule reference with 15 example
scenarios: [DOKU.md](DOKU.md) · architecture: [README.md](README.md).

## Notes

- Machine accounts (`name$`) are exempt by design.
- Administrator password **resets** invoke the filter too and are
  enforced (verified).
- The service connects to its own DC by **FQDN** with forced
  sign+seal; plain 389 remains usable — no LDAPS setup required.
- Roll out to **every writable DC**; DLL registration
  (`Notification Packages`) requires a DC reboot.

## Integrity

All binaries are Authenticode-signed; the FileVersion carries the signing
counter (3rd field) and the signing date as days since 1900-01-01
(4th field).

| File | SHA256 | Version |
|---|---|---|

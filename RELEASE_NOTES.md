# madeByDast ADpass 1.2.0

**Field-tested** password filter for Active Directory: a tiny LSASS
resident DLL delegates every password change over a local named pipe to
a rule-engine service on the same DC. If the service is down, slow or
misconfigured, the DLL fails open — the stock AD password complexity
applies. Plaintext passwords never leave the machine.

## Highlights since 1.1.0

- **`ATTACHDLL` / `DETACHDLL`** — the service registers and removes the
  password filter itself: only the exact token `dastsPwdFilter` is
  appended to / removed from `Notification Packages`; existing entries
  and their order are preserved. ATTACH validates the service install
  path and that the DLL in `System32` carries the madeByDast version
  resource; wrong registry value types are refused. A DC reboot is
  still required after attaching.
- **PPL guard** — if LSASS runs as a protected process and the filter
  DLL therefore cannot load, the service detects this at start (DLL
  boot-marker event, Wininit event, optional CodeIntegrity data), logs
  `0xC000010D` and stops cleanly — no restart loop, no silent no-op.
  If `RunAsPPL` is configured but PPL is not yet active, a warning
  (`0x8000010E`) is logged instead.
- **GUI modernization** — Segoe UI, consistent spacing, grouped forms
  and a subtle ADpass header; monospaced condition/regex/result fields
  and modern list views. The dialog-scaling mechanism (DSZ font-point
  patching) is untouched — all derived fonts are computed from the
  active, dynamically scaled dialog font.
- **Test tab: single-condition Evaluate fixed** — evaluating a typed
  condition now produces a real verdict (`Condition result:
  TRUE/FALSE` incl. the failed predicate) instead of stale text.
- **Bits estimate in the test result** — the sample block shows
  `Bits: <n> (estimate)` (same zxcvbn-lite formula as `PwdMinBits`) so
  policy thresholds can be sanity-checked directly.
- **New regression coverage** — `harness gui-hit-test` proves that
  controls covered by decorative group boxes fail loudly; the suite
  also drives the single-condition Evaluate path end to end.

## Deployment

1. Build (or take the release binaries), sign with your Authenticode
   certificate.
2. Copy `dastsPwdFilter.dll` to `C:\Windows\System32` on **every
   writable DC** and run `ADpassSvc.exe ATTACHDLL` (or add
   `dastsPwdFilter` to `Notification Packages` manually); reboot the
   DCs. `DETACHDLL` removes the token again without touching other
   entries.
3. Install and start the service (`ADpassSvc.exe INSTALL START`).
4. Configure rules via `ADpassGui.exe` (the identity-classes example
   ruleset is documented in DOKU.md S15).

Full details: [INSTALL.md](INSTALL.md) · rule reference with 15 example
scenarios: [DOKU.md](DOKU.md) · architecture: [README.md](README.md).

## Notes

- Machine accounts (`name$`) are exempt by design.
- The PPL guard requires no TPM; it only reads existing event-log and
  registry state. Do not enable `RunAsPPL` before the DLL boot-marker
  event (`0x4000010C`) has been observed.
- Roll out to **every writable DC**; DLL registration
  (`Notification Packages`) requires a DC reboot.

## Integrity

All binaries are Authenticode-signed; the FileVersion carries the signing
counter (3rd field) and the signing date as days since 1900-01-01
(4th field).

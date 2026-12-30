# madeByDast ADpass 1.3.0

**Field-tested** password filter for Active Directory: a tiny LSASS
resident DLL delegates every password change over a local named pipe to
a rule-engine service on the same DC. If the service is down, slow or
misconfigured, the DLL fails open — the stock AD password complexity
applies. Plaintext passwords never leave the machine.

## Highlights since 1.2.0

- **Each DC talks to itself (multi-DC/PDC-outage fix)** — the service's
  LDAP target is now the machine's **own FQDN**
  (`ComputerNameDnsFullyQualified`) instead of whatever `DsGetDcName`
  returns. In a multi-DC forest `DsGetDcName` may return the PDC: a
  field incident (service on HAMBURG, PDC BERLIN down) turned **every**
  validation on Hamburg into a silent fail-open — GUI evaluation said
  reject, the password change succeeded. With the own-FQDN target each
  DC's enforcement is independent of every other DC; PDC outages,
  remote-site links and child-domain topologies (e.g. a 2016 DC in a
  subdomain) no longer affect other DCs. `DsGetDcName` remains only as
  a fallback; the forced sign+seal session keeps its valid
  `ldap/<fqdn>` SPN. Debug log now shows
  `service LDAP host: <fqdn> (self|DsGetDcName|netbios+dnsdomain)`.
  Deploy: `ADpassSvc.exe` only, **no reboot**.
- **ATTACHDLL refuses pointless attaches** — before writing, the
  command evaluates the LSA-protection situation: `RunAsPPL=1`/`2`
  configured, or LSASS currently running protected (UEFI lock / OS
  default), refuse with exit code 2 and the reason plus remedies. On
  Windows versions whose new installations default to PPL
  (Windows 11 ≥ 22H2, Server 2025) with no `RunAsPPL` value set, a
  warning is printed instead. `ADpassSvc.exe ATTACHDLL FORCE` attaches
  anyway. Re-checking an existing install never fails because of PPL.
- **Sharper PPL event texts** — `0xC000010D` (blocked) now states the
  signing requirement (Microsoft signing or an EV certificate with the
  Windows Protection EKU) and both remedies; `0x8000010E` (pending)
  states it too.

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
   ruleset is documented in DOKU.md S15). The rules are not replicated
   by AD itself — keep them identical via GPO registry preferences or
   a script.

Full details: [INSTALL.md](INSTALL.md) · rule reference with 15 example
scenarios: [DOKU.md](DOKU.md) · architecture: [README.md](README.md).

## Notes

- Machine accounts (`name$`) are exempt by design.
- Each service instance filters for its own DC; in multi-domain forests
  every DC enforces for its own domain (KnownGroups seeds compose with
  the local domain SID automatically).
- The PPL guard requires no TPM; it only reads existing event-log and
  registry state. Do not enable `RunAsPPL` before the DLL boot-marker
  event (`0x4000010C`) has been observed.
- Roll out to **every writable DC**; DLL registration
  (`Notification Packages`) requires a DC reboot.

## Integrity

All binaries are Authenticode-signed; the FileVersion carries the signing
counter (3rd field) and the signing date as days since 1900-01-01
(4th field).

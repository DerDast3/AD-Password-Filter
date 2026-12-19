# verify_sig.ps1 - Authenticode-Check fuer die Release-Binaries (HANDOFF #51)
#
# GitHub-Releases muessen mit dem PRIVATEN Authenticode-Zertifikat (Certum)
# signiert sein. Firm Builds (DigiCert) duerfen NIE hochgeladen werden.
#
# Aufruf (in der Signatur-Shell, nach dem Signieren):
#   powershell -ExecutionPolicy Bypass -File tools\verify_sig.ps1
#   (oder mit Pfad:  powershell -File tools\verify_sig.ps1 -Dir D:\dast\ADpass\Release)

param(
    [string]$Dir = "Release"
)

$expectedIssuer = "Certum"
$failures = 0

Get-ChildItem -Path $Dir -Include *.exe, *.dll -Recurse | ForEach-Object {
    $sig = Get-AuthenticodeSignature -FilePath $_.FullName
    $subject = ""
    $issuer = ""
    if ($sig.SignerCertificate) {
        $subject = $sig.SignerCertificate.Subject
        $issuer = $sig.SignerCertificate.Issuer
    }
    $line = "{0,-24} Status={1,-10} Issuer={2}" -f $_.Name, $sig.Status, $issuer
    Write-Host $line

    if ($sig.Status -ne "Valid") {
        Write-Host "  FAIL: signature status is '$($sig.Status)' (expected Valid)" -ForegroundColor Red
        $failures++
        return
    }
    if ($issuer -match "DigiCert" -and $issuer -notmatch $expectedIssuer) {
        Write-Host "  FAIL: COMPANY certificate (DigiCert) - must NOT go to GitHub!" -ForegroundColor Red
        $failures++
        return
    }
    if ($issuer -notmatch $expectedIssuer) {
        Write-Host "  FAIL: signer is not the private Certum certificate" -ForegroundColor Red
        $failures++
        return
    }
    Write-Host "  OK: private Certum signature" -ForegroundColor Green
}

Write-Host ""
if ($failures -gt 0) {
    Write-Host "RESULT: $failures file(s) FAILED - do not upload to GitHub" -ForegroundColor Red
    exit 1
}
Write-Host "RESULT: all files carry the private Certum signature - safe for GitHub" -ForegroundColor Green
exit 0

#Requires -Version 7.2
<#
.SYNOPSIS
Lokaler Test der GPG-Prüfung mit Wegwerf-Schlüsseln (kein Entra-Zugriff, kein Zugriff
auf den eigenen Schlüsselbund).

.DESCRIPTION
Erzeugt in einem temporären GNUPGHOME eine Test-CA (anstelle von Governikus), einen
beglaubigten und einen unbeglaubigten Schlüssel und prüft die Funktionen aus
src/GovernikusPgp.psm1.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..' 'src' 'GovernikusPgp.psm1') -Force

$previousHome = $env:GNUPGHOME
$testHome = Join-Path ([System.IO.Path]::GetTempPath()) ('gvk-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $testHome | Out-Null
if (-not $IsWindows) { chmod 700 $testHome }
$env:GNUPGHOME = $testHome
$failed = 0

function Invoke-TestGpg {
    & gpg --batch --no-tty --pinentry-mode loopback --passphrase '' @args 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "gpg $($args -join ' ') fehlgeschlagen" }
}
function Get-TestFingerprint([string]$Email) {
    (@(& gpg --batch --with-colons --list-keys $Email 2>$null | Where-Object { $_ -like 'fpr:*' })[0] -split ':')[9]
}
function Assert-Test([string]$Name, [scriptblock]$Test) {
    try { & $Test; Write-Host "OK    $Name" -ForegroundColor Green }
    catch { $script:failed++; Write-Host "FEHLER $Name – $($_.Exception.Message)" -ForegroundColor Red }
}
function Assert-Throws([string]$Pattern, [scriptblock]$Action) {
    try { & $Action | Out-Null } catch { if ($_.Exception.Message -match $Pattern) { return }; throw }
    throw "Erwarteter Fehler '$Pattern' blieb aus."
}

try {
    $certifiedUid = 'Jörg Tëst: Müller (Kommentar) <joerg@example.invalid>'
    Invoke-TestGpg --quick-gen-key 'Test CA <ca@example.invalid>' ed25519 cert never
    Invoke-TestGpg --quick-gen-key $certifiedUid ed25519 sign 2y
    Invoke-TestGpg --quick-gen-key 'Unbeglaubigt <u@example.invalid>' ed25519 sign 2y
    $ca = Get-TestFingerprint 'ca@example.invalid'
    $user = Get-TestFingerprint 'joerg@example.invalid'
    $other = Get-TestFingerprint 'u@example.invalid'
    Invoke-TestGpg --default-key $ca --quick-sign-key $user

    Assert-Test 'Beglaubigter Schlüssel wird erkannt' {
        $r = Get-GovernikusCertification -Key $user -GovernikusFingerprint $ca
        if ($r.Fingerprint -ne $user) { throw "Fingerabdruck: $($r.Fingerprint)" }
        if ($r.Name -ne 'Jörg Tëst: Müller') { throw "Name: $($r.Name)" }
        if ($r.Email -ne 'joerg@example.invalid') { throw "E-Mail: $($r.Email)" }
        if ($r.KeyAlgorithm -ne 'EdDSA ed25519') { throw "Algorithmus: $($r.KeyAlgorithm)" }
        if (-not $r.KeyExpires) { throw 'Ablaufdatum fehlt' }
    }
    Assert-Test 'Unbeglaubigter Schlüssel wird abgelehnt' {
        Assert-Throws 'keine gültige Governikus-Beglaubigung' { Get-GovernikusCertification -Key $other -GovernikusFingerprint $ca }
    }
    Assert-Test 'Beglaubigung durch anderen Schlüssel zählt nicht' {
        Assert-Throws 'keine gültige Governikus-Beglaubigung' { Get-GovernikusCertification -Key $user -GovernikusFingerprint $other }
    }
    Assert-Test 'Fehlender Governikus-Schlüssel wird gemeldet' {
        Assert-Throws 'fehlt im Schlüsselbund' { Get-GovernikusCertification -Key $user }
    }
    Assert-Test 'Besitznachweis wird signiert und geprüft' {
        $p = New-PgpPossessionProof -Fingerprint $user -Purpose 'Test'
        if ($p.Signature -notmatch 'BEGIN PGP SIGNATURE') { throw 'Signatur fehlt' }
        if ($p.Statement -notmatch $p.Nonce) { throw 'Nonce fehlt in der Erklärung' }
    }
    Assert-Test 'Widerrufener Schlüssel wird abgelehnt' {
        $rev = Get-Content -Raw (Join-Path $testHome 'openpgp-revocs.d' "$user.rev")
        $revFile = Join-Path $testHome 'rev.asc'
        Set-Content -Path $revFile -Value ($rev -replace '(?m)^:-----BEGIN', '-----BEGIN')
        Invoke-TestGpg --import $revFile
        Assert-Throws 'widerrufen' { Get-GovernikusCertification -Key $user -GovernikusFingerprint $ca }
    }
}
finally {
    & gpgconf --kill all 2>$null
    $env:GNUPGHOME = $previousHome
    Remove-Item -Recurse -Force $testHome -ErrorAction SilentlyContinue
}
if ($failed) { Write-Host "$failed Test(s) fehlgeschlagen." -ForegroundColor Red; exit 1 }
Write-Host 'Alle Tests bestanden.'

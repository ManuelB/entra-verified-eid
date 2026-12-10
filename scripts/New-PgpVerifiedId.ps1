#Requires -Version 7.2
<#
.SYNOPSIS
Stellt für einen von Governikus beglaubigten OpenPGP-Schlüssel eine
Microsoft Entra Verified ID aus.

.DESCRIPTION
  1. Prüft kryptografisch, dass der Schlüssel eine gültige Beglaubigung des
     Governikus-Schlüssels (Online-Ausweisfunktion) trägt und weder widerrufen noch
     abgelaufen ist.
  2. Lässt mit dem privaten Schlüssel einen Besitznachweis signieren (Passphrase-Abfrage).
  3. Erzeugt bei Entra Verified ID einen Issuance Request mit den Angaben aus dem Schlüssel.
  4. Schreibt eine HTML-Seite mit QR-Code nach out/ und öffnet sie. Der QR-Code wird mit
     Microsoft Authenticator gescannt; danach ist die PIN aus dem Terminal einzugeben.

Mit -WhatIf laufen nur die lokalen Schritte 1 und 2; der Request wird angezeigt, aber nicht gesendet.

.PARAMETER Key
Fingerabdruck (empfohlen), Schlüsselkennung oder E-Mail-Adresse des eigenen Schlüssels.

.EXAMPLE
./scripts/New-PgpVerifiedId.ps1 -Key 0123456789ABCDEF0123456789ABCDEF01234567
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Key,
    # Auswahl der User-ID, falls mehrere beglaubigt sind (Teilstring)
    [string]$UserId,
    [string]$ConfigPath = (Join-Path $PSScriptRoot '..' 'config.local.json'),
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '..' 'out'),
    # Überschreibt die Callback-URL aus der Konfiguration
    [string]$CallbackUrl,
    # Ohne PIN ausstellen (nicht empfohlen)
    [switch]$NoPin,
    # HTML-Seite nicht automatisch öffnen
    [switch]$NoBrowser,
    # Nur für Tests: abweichender Fingerabdruck des Beglaubigungsschlüssels
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$GovernikusFingerprint
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# -WhatIf soll nur das Senden an Entra verhindern. Die lokalen Schritte (temporäre
# Dateien, Besitznachweis) müssen trotzdem laufen.
$dryRun = [bool]$WhatIfPreference
$WhatIfPreference = $false
Import-Module (Join-Path $PSScriptRoot '..' 'src' 'GovernikusPgp.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '..' 'src' 'EntraVerifiedId.psm1') -Force

$config = Read-EvidConfig -Path $ConfigPath
if (-not $CallbackUrl) { $CallbackUrl = $config.callbackUrl }

# --- 1. Governikus-Beglaubigung prüfen ---------------------------------------------------
$certArgs = @{ Key = $Key }
if ($UserId) { $certArgs.UserId = $UserId }
if ($GovernikusFingerprint) {
    Write-Warning "Es wird NICHT der Governikus-Schlüssel geprüft, sondern $GovernikusFingerprint (nur für Tests)."
    $certArgs.GovernikusFingerprint = $GovernikusFingerprint
}
$cert = Get-GovernikusCertification @certArgs
Write-Host "Schlüssel:   $($cert.Fingerprint) ($($cert.KeyAlgorithm))"
Write-Host "User-ID:     $($cert.UserId)"
Write-Host "Beglaubigt:  $($cert.CertifiedAt.ToString('yyyy-MM-dd')) durch Governikus ($($cert.GovernikusFingerprint))"

# --- 2. Besitznachweis -------------------------------------------------------------------
Write-Host 'Besitznachweis: Bitte die Signatur mit dem privaten Schlüssel freigeben …'
$proof = New-PgpPossessionProof -Fingerprint $cert.Fingerprint -Purpose "Ausstellung Entra Verified ID durch $($config.authorityDid)"
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$proofFile = Join-Path $OutputDirectory "besitznachweis-$stamp.txt"
Set-Content -Path $proofFile -Encoding utf8 -Value ($proof.Statement + "`n`n" + $proof.Signature)

# --- 3. Issuance Request -----------------------------------------------------------------
$claims = [ordered]@{
    name                          = $cert.Name
    pgp_fingerprint               = $cert.Fingerprint
    pgp_key_algorithm             = $cert.KeyAlgorithm
    pgp_key_created               = $cert.KeyCreated.ToString('yyyy-MM-dd')
    governikus_certified_at       = $cert.CertifiedAt.ToString('yyyy-MM-dd')
    governikus_signer_fingerprint = $cert.GovernikusFingerprint
}
if ($cert.Email) { $claims.email = $cert.Email }

$request = [ordered]@{
    includeQRCode = $true
    authority     = $config.authorityDid
    registration  = @{ clientName = $config.issuerName }
    type          = $config.credentialType
    manifest      = $config.manifestUrl
    claims        = $claims
    callback      = [ordered]@{
        url     = $CallbackUrl
        state   = [Guid]::NewGuid().ToString()
        headers = @{ 'api-key' = $config.callbackApiKey }
    }
}

# Der Nachweis soll nicht länger gelten als Schlüssel oder Beglaubigung.
$limit = @($cert.KeyExpires, $cert.CertificationExpires) | Where-Object { $_ } | Sort-Object | Select-Object -First 1
if ($limit -and $limit -lt [DateTime]::UtcNow.AddSeconds($config.validityInterval)) {
    $request.expirationDate = $limit.ToString("yyyy-MM-ddTHH:mm:ss.fff'Z'")
    Write-Host "Gültigkeit wird auf $($limit.ToString('yyyy-MM-dd')) begrenzt (Ablauf von Schlüssel bzw. Beglaubigung)."
}

$pin = $null
if (-not $NoPin) {
    $pin = [System.Security.Cryptography.RandomNumberGenerator]::GetInt32(0, 1000000).ToString('D6')
    $request.pin = @{ value = $pin; length = 6 }
}

if ($dryRun) {
    Write-Host 'Der Request würde so gesendet (PIN und api-key ausgeblendet):'
    $preview = $request | ConvertTo-Json -Depth 10 | ConvertFrom-Json
    if ($pin) { $preview.pin.value = '******' }
    $preview.callback.headers.'api-key' = '***'
    $preview | ConvertTo-Json -Depth 10
    return
}

$token = Get-EvidAccessToken -TenantId $config.tenantId -ClientId $config.clientId -ClientSecret $config.clientSecret -Service Request
$response = Invoke-EvidApi -Method Post -Path 'createIssuanceRequest' -Token $token -Body $request

# --- 4. QR-Code anzeigen -----------------------------------------------------------------
$encode = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
$html = @"
<!DOCTYPE html>
<html lang="de"><head><meta charset="utf-8"><title>Verified ID ausstellen</title>
<style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:3rem auto;text-align:center}
code{word-break:break-all}</style></head><body>
<h1>Governikus-beglaubigter OpenPGP-Schlüssel</h1>
<p>$(& $encode $cert.Name)<br><code>$(& $encode $cert.Fingerprint)</code></p>
<p><img alt="QR-Code" src="$(& $encode $response.qrCode)" width="320" height="320"></p>
<p>QR-Code mit Microsoft Authenticator scannen (Verifizierte IDs &gt; QR-Code scannen).<br>
Auf dem Smartphone geöffnet? <a href="$(& $encode $response.url)">Direkt in Authenticator öffnen</a></p>
<p>Die PIN steht im Terminal.</p>
</body></html>
"@
$htmlFile = Join-Path $OutputDirectory "ausstellung-$stamp.html"
Set-Content -Path $htmlFile -Encoding utf8 -Value $html

Write-Host ''
Write-Host "Request-ID:  $($response.requestId)"
Write-Host "QR-Code:     $htmlFile"
if ($pin) { Write-Host "PIN:         $pin" -ForegroundColor Yellow }
$expiry = [DateTimeOffset]::FromUnixTimeSeconds([long]$response.expiry).LocalDateTime
Write-Host "Der QR-Code ist gültig bis $($expiry.ToString('HH:mm:ss'))."
Write-Host "Besitznachweis gespeichert: $proofFile"
if (-not $NoBrowser) {
    try { Invoke-Item -Path $htmlFile } catch { Write-Warning "Seite konnte nicht automatisch geöffnet werden: $htmlFile" }
}

#Requires -Version 7.2
<#
.SYNOPSIS
Richtet den Entra-Mandanten für die Ausstellung des Nachweises
"Governikus-beglaubigter OpenPGP-Schlüssel" ein.

.DESCRIPTION
Voraussetzung: Verified ID ist im Mandanten bereits eingerichtet (Entra Admin Center >
Verified ID > Setup, "Quick setup" genügt). Das Skript

  1. legt eine App-Registrierung an (oder verwendet die vorhandene gleichen Namens),
  2. erteilt ihr die Anwendungsberechtigungen
       - Verifiable Credentials Service Request: VerifiableCredential.Create.All
       - Verifiable Credentials Service Admin:   VerifiableCredential.Contract.ReadWrite,
                                                 VerifiableCredential.Authority.ReadWrite
     samt Administratorzustimmung,
  3. erzeugt ein Client-Secret,
  4. legt den Credential-Vertrag aus contract/rules.json und contract/display.json an
     (oder aktualisiert ihn),
  5. schreibt config.local.json für scripts/New-PgpVerifiedId.ps1.

Das Skript kann beliebig oft erneut ausgeführt werden.

Anmeldung: interaktiv über Microsoft Graph. Nötig ist eine Rolle, die Apps registrieren
und Administratorzustimmung für Anwendungsberechtigungen erteilen darf
(z. B. Privileged Role Administrator; Global Administrator geht ebenfalls).

.PARAMETER CallbackUrl
Öffentlich erreichbare HTTPS-URL, an die Entra Statusmeldungen zur Ausstellung sendet.
Die Request Service API verlangt sie zwingend. Siehe README, Abschnitt "Callback".

.EXAMPLE
./scripts/Initialize-EntraVerifiedId.ps1 -TenantId contoso.onmicrosoft.com -CallbackUrl https://abc123.euw.devtunnels.ms/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [Parameter(Mandatory)][ValidatePattern('^https://')][string]$CallbackUrl,
    [string]$AppDisplayName = 'Governikus PGP Verified ID Issuer',
    [string]$ContractName = 'GovernikusVerifiedPgpKey',
    # Name der Verified-ID-Authority, falls es mehrere gibt
    [string]$AuthorityName,
    # Eigenes Logo für die Karte (öffentlich abrufbare PNG/JPG-URL). Ohne Angabe gilt das
    # Logo aus contract/display.json. Ganz ohne Logo kann Authenticator die Karte nicht laden.
    [string]$LogoUrl,
    [ValidateRange(1, 24)][int]$SecretValidityMonths = 6,
    # Erzeugt ein neues Client-Secret, auch wenn bereits eines in der Konfiguration steht
    [switch]$RotateSecret,
    [string]$ConfigPath = (Join-Path $PSScriptRoot '..' 'config.local.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..' 'src' 'EntraVerifiedId.psm1') -Force

if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) {
    throw "Das Modul Microsoft.Graph.Authentication fehlt. Installation: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser"
}
Import-Module Microsoft.Graph.Authentication

function Invoke-Graph {
    param([string]$Method = 'GET', [Parameter(Mandatory)][string]$Uri, [object]$Body)
    $params = @{ Method = $Method; Uri = "https://graph.microsoft.com/v1.0/$Uri"; OutputType = 'PSObject' }
    if ($null -ne $Body) { $params.Body = ($Body | ConvertTo-Json -Depth 10); $params.ContentType = 'application/json' }
    Invoke-MgGraphRequest @params
}

Write-Host '1/5 Anmeldung an Microsoft Graph …'
Connect-MgGraph -TenantId $TenantId -Scopes 'Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All' -NoWelcome
$tenantGuid = (Get-MgContext).TenantId

# --- Dienstprinzipale der Verified-ID-Dienste und benötigte App-Rollen -------------------
$wanted = @(
    @{ Service = 'Request'; Roles = @('VerifiableCredential.Create.All') }
    @{ Service = 'Admin'; Roles = @('VerifiableCredential.Contract.ReadWrite', 'VerifiableCredential.Authority.ReadWrite') }
)
$resourceAccess = @(); $assignments = @()
foreach ($entry in $wanted) {
    $appId = Get-EvidServiceAppId $entry.Service
    try { $sp = Invoke-Graph -Uri "servicePrincipals(appId='$appId')?`$select=id,appId,displayName,appRoles" }
    catch {
        throw ("Der Dienstprinzipal für 'Verifiable Credentials Service $($entry.Service)' ($appId) existiert nicht. " +
            "Bitte zuerst Verified ID im Entra Admin Center einrichten (Verified ID > Setup). Details: $($_.Exception.Message)")
    }
    $access = @()
    foreach ($roleName in $entry.Roles) {
        $role = $sp.appRoles | Where-Object { $_.value -eq $roleName -and $_.allowedMemberTypes -contains 'Application' }
        if (-not $role) { throw "App-Rolle '$roleName' wurde bei '$($sp.displayName)' nicht gefunden." }
        $access += @{ id = $role.id; type = 'Role' }
        $assignments += @{ ResourceId = $sp.id; RoleId = $role.id; Name = $roleName }
    }
    $resourceAccess += @{ resourceAppId = $appId; resourceAccess = $access }
}

# --- App-Registrierung -------------------------------------------------------------------
Write-Host "2/5 App-Registrierung '$AppDisplayName' …"
$filter = [uri]::EscapeDataString("displayName eq '$($AppDisplayName.Replace("'", "''"))'")
$apps = @((Invoke-Graph -Uri "applications?`$filter=$filter").value)
if ($apps.Count -gt 1) { throw "Es gibt mehrere App-Registrierungen namens '$AppDisplayName'. Bitte -AppDisplayName eindeutig wählen." }
if ($apps.Count -eq 1) {
    $app = $apps[0]
    if ($PSCmdlet.ShouldProcess($AppDisplayName, 'API-Berechtigungen der App-Registrierung aktualisieren')) {
        Invoke-Graph -Method PATCH -Uri "applications/$($app.id)" -Body @{ requiredResourceAccess = $resourceAccess } | Out-Null
    }
}
elseif ($PSCmdlet.ShouldProcess($AppDisplayName, 'App-Registrierung anlegen')) {
    $app = Invoke-Graph -Method POST -Uri 'applications' -Body @{
        displayName            = $AppDisplayName
        signInAudience         = 'AzureADMyOrg'
        requiredResourceAccess = $resourceAccess
    }
}
else { Write-Host 'WhatIf: Abbruch vor dem Anlegen der App-Registrierung.'; return }

$spFilter = [uri]::EscapeDataString("appId eq '$($app.appId)'")
$appSp = @((Invoke-Graph -Uri "servicePrincipals?`$filter=$spFilter").value) | Select-Object -First 1
if (-not $appSp) {
    if (-not $PSCmdlet.ShouldProcess($AppDisplayName, 'Dienstprinzipal anlegen')) { return }
    $appSp = Invoke-Graph -Method POST -Uri 'servicePrincipals' -Body @{ appId = $app.appId }
}

# --- Administratorzustimmung (App-Rollenzuweisungen) -------------------------------------
Write-Host '3/5 Berechtigungen erteilen …'
$existing = @((Invoke-Graph -Uri "servicePrincipals/$($appSp.id)/appRoleAssignments").value)
foreach ($a in $assignments) {
    if ($existing | Where-Object { $_.resourceId -eq $a.ResourceId -and $_.appRoleId -eq $a.RoleId }) { continue }
    if ($PSCmdlet.ShouldProcess($a.Name, 'Anwendungsberechtigung erteilen')) {
        Invoke-Graph -Method POST -Uri "servicePrincipals/$($appSp.id)/appRoleAssignments" -Body @{
            principalId = $appSp.id; resourceId = $a.ResourceId; appRoleId = $a.RoleId
        } | Out-Null
    }
}

# --- Client-Secret -----------------------------------------------------------------------
$oldConfig = if (Test-Path $ConfigPath) { Get-Content -Raw $ConfigPath | ConvertFrom-Json } else { $null }
$secret = $null; $secretExpires = $null
if ($oldConfig -and -not $RotateSecret -and $oldConfig.clientId -eq $app.appId -and $oldConfig.clientSecret) {
    $secret = $oldConfig.clientSecret; $secretExpires = $oldConfig.clientSecretExpires
}
elseif ($PSCmdlet.ShouldProcess($AppDisplayName, 'Client-Secret erzeugen')) {
    $end = [DateTime]::UtcNow.AddMonths($SecretValidityMonths)
    $credential = Invoke-Graph -Method POST -Uri "applications/$($app.id)/addPassword" -Body @{
        passwordCredential = @{ displayName = "New-PgpVerifiedId $(Get-Date -Format 'yyyy-MM-dd')"; endDateTime = $end.ToString('o') }
    }
    $secret = $credential.secretText; $secretExpires = $end.ToString('yyyy-MM-dd')
}
else { return }

# --- Authority und Vertrag über die Admin API --------------------------------------------
Write-Host '4/5 Credential-Vertrag anlegen/aktualisieren …'
# Neue Secrets und Berechtigungen brauchen bis zu einigen Minuten, bis sie wirksam sind.
$authorities = $null; $token = $null
for ($attempt = 1; $attempt -le 12; $attempt++) {
    try {
        $token = Get-EvidAccessToken -TenantId $tenantGuid -ClientId $app.appId -ClientSecret $secret -Service Admin
        $authorities = @((Invoke-EvidApi -Method Get -Path 'authorities' -Token $token).value)
        break
    }
    catch {
        if ($attempt -eq 12) { throw }
        Write-Host "    Berechtigungen noch nicht wirksam, neuer Versuch in 15 s ($attempt/12) …"
        Start-Sleep -Seconds 15
    }
}
if ($AuthorityName) { $authorities = @($authorities | Where-Object { $_.name -eq $AuthorityName }) }
if ($authorities.Count -eq 0) {
    throw 'Keine Verified-ID-Authority gefunden. Bitte Verified ID im Entra Admin Center einrichten (Verified ID > Setup).'
}
if ($authorities.Count -gt 1) {
    throw "Mehrere Authorities gefunden ($($authorities.name -join ', ')). Bitte -AuthorityName angeben."
}
$authority = $authorities[0]

$contractDir = Join-Path $PSScriptRoot '..' 'contract'
$rules = Get-Content -Raw (Join-Path $contractDir 'rules.json') | ConvertFrom-Json
$displays = @(Get-Content -Raw (Join-Path $contractDir 'display.json') | ConvertFrom-Json)
foreach ($display in $displays) {
    if (-not $display.card.issuedBy) { $display.card.issuedBy = $authority.name }
    if ($LogoUrl) {
        $display.card | Add-Member -NotePropertyName logo -Force -NotePropertyValue @{
            uri = $LogoUrl; description = 'Logo'
        }
    }
}

$contracts = @((Invoke-EvidApi -Method Get -Path "authorities/$($authority.id)/contracts" -Token $token).value)
$contract = $contracts | Where-Object { $_.name -eq $ContractName } | Select-Object -First 1
# allowOverrideValidityIntervalOnIssuance: erlaubt, die Gültigkeit pro Ausstellung auf das
# Ablaufdatum des Schlüssels zu begrenzen (expirationDate im Issuance Request).
$update = @{ rules = $rules; displays = $displays; allowOverrideValidityIntervalOnIssuance = $true }
if (-not $contract) {
    if (-not $PSCmdlet.ShouldProcess($ContractName, 'Credential-Vertrag anlegen')) { return }
    $contract = Invoke-EvidApi -Method Post -Path "authorities/$($authority.id)/contracts" -Token $token -Body @{
        name = $ContractName; rules = $rules; displays = $displays
    }
}
if ($PSCmdlet.ShouldProcess($ContractName, 'Credential-Vertrag aktualisieren')) {
    $contract = Invoke-EvidApi -Method Patch -Path "authorities/$($authority.id)/contracts/$($contract.id)" -Token $token -Body $update
}

# --- Konfiguration schreiben -------------------------------------------------------------
Write-Host '5/5 Konfiguration schreiben …'
$apiKeyBytes = [byte[]]::new(24)
[System.Security.Cryptography.RandomNumberGenerator]::Fill($apiKeyBytes)
$callbackApiKey = if ($oldConfig -and $oldConfig.PSObject.Properties['callbackApiKey'] -and $oldConfig.callbackApiKey) {
    $oldConfig.callbackApiKey
} else { [Convert]::ToHexString($apiKeyBytes) }

$config = [ordered]@{
    tenantId            = $tenantGuid
    clientId            = $app.appId
    clientSecret        = $secret
    clientSecretExpires = $secretExpires
    authorityId         = $authority.id
    authorityDid        = $authority.didModel.did
    issuerName          = $authority.name
    contractName        = $ContractName
    credentialType      = $rules.vc.type[0]
    manifestUrl         = $contract.manifestUrl
    validityInterval    = $rules.validityInterval
    callbackUrl         = $CallbackUrl
    callbackApiKey      = $callbackApiKey
}
if ($PSCmdlet.ShouldProcess($ConfigPath, 'Konfiguration schreiben')) {
    Write-EvidConfig -Path $ConfigPath -Config $config
}

Write-Host ''
Write-Host "Fertig. Authority: $($authority.didModel.did)"
Write-Host "Vertrag:   $($contract.manifestUrl)"
Write-Host "Konfiguration: $(Resolve-Path $ConfigPath) (enthält das Client-Secret, gültig bis $secretExpires)"
Write-Host 'Nächster Schritt: ./scripts/New-PgpVerifiedId.ps1 -Key <Fingerabdruck>'

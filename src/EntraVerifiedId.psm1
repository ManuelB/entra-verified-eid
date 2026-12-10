# Hilfsfunktionen für Microsoft Entra Verified ID (Admin API und Request Service API).
# Doku: https://learn.microsoft.com/en-us/entra/verified-id/admin-api
#       https://learn.microsoft.com/en-us/entra/verified-id/issuance-request-api

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:BaseUrl = 'https://verifiedid.did.msidentity.com/v1.0/verifiableCredentials'

# App-IDs der Microsoft-Dienste (in jedem Mandanten gleich)
$script:RequestServiceAppId = '3db474b9-6a0c-4840-96ac-1fceb342124f'   # Verifiable Credentials Service Request
$script:AdminServiceAppId = '6a8b4b39-c021-437c-b060-5a14a3fd65f3'     # Verifiable Credentials Service Admin

function Get-EvidServiceAppId {
    param([Parameter(Mandatory)][ValidateSet('Request', 'Admin')][string]$Service)
    if ($Service -eq 'Request') { $script:RequestServiceAppId } else { $script:AdminServiceAppId }
}

function Get-EvidAccessToken {
    # Client-Credentials-Flow. Liefert das Access Token als Zeichenkette.
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$ClientId,
        [Parameter(Mandatory)][string]$ClientSecret,
        [Parameter(Mandatory)][ValidateSet('Request', 'Admin')][string]$Service
    )
    $body = @{
        client_id     = $ClientId
        client_secret = $ClientSecret
        scope         = "$(Get-EvidServiceAppId $Service)/.default"
        grant_type    = 'client_credentials'
    }
    try {
        (Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
            -ContentType 'application/x-www-form-urlencoded' -Body $body).access_token
    }
    catch {
        $detail = if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { $_.Exception.Message }
        throw "Token-Abruf für '$Service' fehlgeschlagen: $detail"
    }
}

function Invoke-EvidApi {
    # Aufruf der Verified-ID-API; Fehlermeldungen des Dienstes werden durchgereicht.
    param(
        [Parameter(Mandatory)][ValidateSet('Get', 'Post', 'Patch')][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Token,
        [object]$Body
    )
    $params = @{
        Method  = $Method
        Uri     = "$script:BaseUrl/$($Path.TrimStart('/'))"
        Headers = @{ Authorization = "Bearer $Token" }
    }
    if ($null -ne $Body) {
        $params.ContentType = 'application/json; charset=utf-8'
        $params.Body = [System.Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 20))
    }
    try { Invoke-RestMethod @params }
    catch {
        $status = if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 }
        $detail = if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { $_.Exception.Message }
        $ex = [System.InvalidOperationException]::new("Verified-ID-API $Method $Path fehlgeschlagen (HTTP $status): $detail")
        $ex.Data['StatusCode'] = $status
        throw $ex
    }
}

function Read-EvidConfig {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path $Path)) {
        throw "Konfiguration '$Path' nicht gefunden. Bitte zuerst scripts/Initialize-EntraVerifiedId.ps1 ausführen."
    }
    $config = Get-Content -Raw -Path $Path | ConvertFrom-Json
    if ($env:EVID_CLIENT_SECRET) {
        $config | Add-Member -NotePropertyName clientSecret -NotePropertyValue $env:EVID_CLIENT_SECRET -Force
    }
    $config
}

function Write-EvidConfig {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][object]$Config)
    $Config | ConvertTo-Json -Depth 5 | Set-Content -Path $Path -Encoding utf8
    # Die Datei enthält das Client-Secret: nur für den eigenen Benutzer lesbar machen.
    if (-not $IsWindows) { chmod 600 $Path }
}

Export-ModuleMember -Function Get-EvidServiceAppId, Get-EvidAccessToken, Invoke-EvidApi, Read-EvidConfig, Write-EvidConfig

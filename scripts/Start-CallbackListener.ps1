#Requires -Version 7.2
<#
.SYNOPSIS
Kleiner lokaler Empfänger für die Statusmeldungen (Callbacks) von Entra Verified ID.

.DESCRIPTION
Lauscht auf http://localhost:<Port>/ und gibt die Meldungen
(request_retrieved, issuance_successful, issuance_error) im Terminal aus.
Damit Entra den Empfänger erreicht, muss er über einen Tunnel öffentlich gemacht
werden, z. B.:

    devtunnel host -p 5005 --allow-anonymous

Die vom Tunnel ausgegebene https-URL ist die -CallbackUrl für
Initialize-EntraVerifiedId.ps1. Meldungen ohne den api-key aus config.local.json
werden mit 401 abgewiesen. Beenden mit Strg+C.
#>
[CmdletBinding()]
param(
    [ValidateRange(1024, 65535)][int]$Port = 5005,
    [string]$ConfigPath = (Join-Path $PSScriptRoot '..' 'config.local.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$apiKey = $null
if (Test-Path $ConfigPath) {
    $config = Get-Content -Raw $ConfigPath | ConvertFrom-Json
    if ($config.PSObject.Properties['callbackApiKey']) { $apiKey = $config.callbackApiKey }
}
if (-not $apiKey) { Write-Warning 'Kein callbackApiKey in der Konfiguration: Meldungen werden ungeprüft angenommen.' }

$listener = [System.Net.HttpListener]::new()
$listener.Prefixes.Add("http://localhost:$Port/")
$listener.Start()
Write-Host "Warte auf Callbacks unter http://localhost:$Port/ (Strg+C beendet) …"
try {
    while ($listener.IsListening) {
        # GetContextAsync + kurzes Warten, damit Strg+C reagiert
        $task = $listener.GetContextAsync()
        while (-not $task.Wait(500)) { }
        $context = $task.Result
        $status = 200
        try {
            $reader = [System.IO.StreamReader]::new($context.Request.InputStream, [System.Text.Encoding]::UTF8)
            $body = $reader.ReadToEnd()
            if ($apiKey -and $context.Request.Headers['api-key'] -cne $apiKey) {
                $status = 401
                Write-Warning "$(Get-Date -Format HH:mm:ss) Abgewiesen: fehlender oder falscher api-key."
            }
            elseif ($context.Request.HttpMethod -eq 'POST' -and $body) {
                $message = $body | ConvertFrom-Json
                $line = "$(Get-Date -Format HH:mm:ss) $($message.requestStatus) (Request $($message.requestId))"
                if ($message.PSObject.Properties['error'] -and $message.error) {
                    Write-Host "$line – $($message.error.code): $($message.error.message)" -ForegroundColor Red
                }
                else { Write-Host $line -ForegroundColor Green }
            }
        }
        catch { $status = 400; Write-Warning "Ungültige Meldung: $($_.Exception.Message)" }
        finally {
            $context.Response.StatusCode = $status
            $context.Response.Close()
        }
    }
}
finally { $listener.Stop(); $listener.Close() }

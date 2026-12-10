# Prüfung von OpenPGP-Schlüsseln auf eine gültige Governikus-Beglaubigung
# (Online-Ausweisfunktion, https://pgp.governikus.de) und Besitznachweis per Signatur.
# Benötigt GnuPG 2.2+ im PATH (Windows: Gpg4win).

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Fingerabdruck des Governikus-Beglaubigungsschlüssels, veröffentlicht auf
# https://pgp.governikus.de und https://www.governikus.de/loesungen/produkte/open-pgp-schluessel/
$script:GovernikusFingerprint = '864E8B951ECFC04AF2BB233E5E5CCCB4A4BF43D7'
$script:GovernikusKeyUrl = 'https://www.governikus.de/wp-content/uploads/2023/06/governikusPubKey.asc'

function Get-GovernikusFingerprint { $script:GovernikusFingerprint }

function Invoke-Gpg {
    # Ruft gpg auf und liefert die Ausgabezeilen (stdout) als Array.
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [string]$HomeDir,
        [switch]$AllowFailure
    )
    $gpg = Get-Command gpg -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $gpg) { throw 'gpg wurde nicht gefunden. Bitte GnuPG installieren (Windows: Gpg4win) und in den PATH aufnehmen.' }

    $all = @('--batch', '--no-tty')
    if ($HomeDir) { $all += @('--homedir', $HomeDir, '--no-autostart') }
    $all += $Arguments

    $previous = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        $output = & $gpg.Source @all 2>$null
        $exitCode = $LASTEXITCODE
    }
    finally { [Console]::OutputEncoding = $previous }

    if ($exitCode -ne 0 -and -not $AllowFailure) {
        throw "gpg $($Arguments -join ' ') ist mit Exit-Code $exitCode fehlgeschlagen."
    }
    , @($output | Where-Object { $null -ne $_ })
}

function ConvertFrom-GpgEscaped {
    # --with-colons maskiert Sonderzeichen als \xNN (Bytes der UTF-8-Kodierung).
    param([string]$Text)
    if ($Text -notmatch '\\x[0-9A-Fa-f]{2}') { return $Text }
    $bytes = [System.Collections.Generic.List[byte]]::new()
    $utf8 = [System.Text.Encoding]::UTF8
    $i = 0
    while ($i -lt $Text.Length) {
        if ($i + 3 -lt $Text.Length -and $Text[$i] -eq '\' -and $Text[$i + 1] -eq 'x' -and
            $Text.Substring($i + 2, 2) -match '^[0-9A-Fa-f]{2}$') {
            $bytes.Add([Convert]::ToByte($Text.Substring($i + 2, 2), 16)); $i += 4
        }
        else { $bytes.AddRange($utf8.GetBytes([string]$Text[$i])); $i++ }
    }
    $utf8.GetString($bytes.ToArray())
}

function ConvertFrom-UnixTime {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return $null }
    if ($Value -match '^\d+$') { return [DateTimeOffset]::FromUnixTimeSeconds([long]$Value).UtcDateTime }
    [DateTime]::Parse($Value, [cultureinfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal')
}

function Get-PgpKeyAlgorithmName {
    param([string]$AlgorithmId, [string]$Bits, [string]$Curve)
    $name = switch ($AlgorithmId) {
        '1' { 'RSA' } '16' { 'ElGamal' } '17' { 'DSA' } '18' { 'ECDH' } '19' { 'ECDSA' } '22' { 'EdDSA' }
        default { "Algo$AlgorithmId" }
    }
    if ($Curve) { "$name $Curve" } else { "$name $Bits" }
}

function Get-GovernikusCertification {
    <#
    .SYNOPSIS
    Prüft, ob ein OpenPGP-Schlüssel eine gültige Beglaubigung von Governikus trägt.
    .DESCRIPTION
    Der Schlüssel und der Governikus-Schlüssel werden in einen leeren, temporären
    Schlüsselbund kopiert. Dort verifiziert gpg die Beglaubigungen kryptografisch
    (--check-sigs). Weil in diesem Schlüsselbund nur der per vollem Fingerabdruck
    festgelegte Governikus-Schlüssel liegt, kann eine gültige Signatur mit dessen
    Schlüsselkennung nur von ihm stammen.
    Wirft einen Fehler, wenn der Schlüssel widerrufen/abgelaufen ist oder keine
    gültige (nicht widerrufene, nicht abgelaufene) Governikus-Beglaubigung trägt.
    .PARAMETER Key
    Fingerabdruck (empfohlen), Schlüsselkennung oder E-Mail-Adresse des Schlüssels.
    .PARAMETER UserId
    Optionaler Filter, falls mehrere User-IDs beglaubigt sind (Teilstring).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Key,
        [string]$UserId,
        [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$GovernikusFingerprint = $script:GovernikusFingerprint
    )
    $GovernikusFingerprint = $GovernikusFingerprint.ToUpperInvariant()
    $governikusKeyId = $GovernikusFingerprint.Substring(24)

    # 1. Schlüssel eindeutig auflösen
    $listing = Invoke-Gpg -Arguments @('--with-colons', '--list-keys', $Key) -AllowFailure
    $pubCount = @($listing | Where-Object { $_ -like 'pub:*' }).Count
    if ($pubCount -eq 0) { throw "Kein öffentlicher Schlüssel für '$Key' im Schlüsselbund gefunden." }
    if ($pubCount -gt 1) { throw "'$Key' passt auf $pubCount Schlüssel. Bitte den vollständigen Fingerabdruck angeben." }
    $fingerprint = (@($listing | Where-Object { $_ -like 'fpr:*' })[0] -split ':')[9]

    $govListing = Invoke-Gpg -Arguments @('--with-colons', '--list-keys', $GovernikusFingerprint) -AllowFailure
    if (-not ($govListing | Where-Object { $_ -like 'pub:*' })) {
        throw ("Der Governikus-Schlüssel $GovernikusFingerprint fehlt im Schlüsselbund. Import: " +
            "curl -O $script:GovernikusKeyUrl; gpg --import governikusPubKey.asc " +
            "(danach Fingerabdruck mit 'gpg --fingerprint $governikusKeyId' vergleichen).")
    }

    # 2. Isolierter Schlüsselbund nur mit diesen beiden Schlüsseln
    $tempHome = Join-Path ([System.IO.Path]::GetTempPath()) ('gvk-' + [Guid]::NewGuid().ToString('N').Substring(0, 12))
    New-Item -ItemType Directory -Path $tempHome -WhatIf:$false | Out-Null
    if (-not $IsWindows) { chmod 700 $tempHome }
    try {
        $exportFile = Join-Path $tempHome 'keys.asc'
        Invoke-Gpg -Arguments @('--yes', '--armor', '--output', $exportFile, '--export', $fingerprint, $GovernikusFingerprint) | Out-Null
        Invoke-Gpg -HomeDir $tempHome -Arguments @('--import', $exportFile) | Out-Null
        $present = Invoke-Gpg -HomeDir $tempHome -Arguments @('--with-colons', '--list-keys', $GovernikusFingerprint) -AllowFailure
        if (-not ($present | Where-Object { $_ -like 'fpr:*' -and ($_ -split ':')[9] -eq $GovernikusFingerprint })) {
            throw 'Der Governikus-Schlüssel konnte nicht in den Prüf-Schlüsselbund übernommen werden.'
        }
        $lines = Invoke-Gpg -HomeDir $tempHome -Arguments @('--with-colons', '--check-sigs', $fingerprint)
    }
    finally { Remove-Item -Recurse -Force $tempHome -ErrorAction SilentlyContinue -WhatIf:$false }

    # 3. Ausgabe auswerten
    $now = [DateTime]::UtcNow
    $pub = $null; $section = ''; $keyRevoked = $false; $current = $null
    $uids = [System.Collections.Generic.List[object]]::new()
    foreach ($line in $lines) {
        $f = $line -split ':'
        switch ($f[0]) {
            'pub' { $pub = $f; $section = 'pub' }
            'uid' {
                $section = 'uid'
                $current = [pscustomobject]@{
                    Validity = $f[1]; UserId = ConvertFrom-GpgEscaped $f[9]
                    Certs = [System.Collections.Generic.List[object]]::new()
                    Revocations = [System.Collections.Generic.List[datetime]]::new()
                }
                $uids.Add($current)
            }
            { $_ -in 'uat', 'sub' } { $section = $_; $current = $null }
            'rev' {
                if ($f[1] -ne '!') { break }
                if ($section -eq 'pub') { $keyRevoked = $true }
                elseif ($current -and $f[4] -eq $governikusKeyId) { $current.Revocations.Add((ConvertFrom-UnixTime $f[5])) }
            }
            'sig' {
                # Klassen 0x10–0x13 sind Beglaubigungen einer User-ID
                if ($current -and $f[1] -eq '!' -and $f[4] -eq $governikusKeyId -and $f[10] -match '^1[0-3]') {
                    $current.Certs.Add([pscustomobject]@{ Created = ConvertFrom-UnixTime $f[5]; Expires = ConvertFrom-UnixTime $f[6] })
                }
            }
        }
    }
    if (-not $pub) { throw 'Unerwartete gpg-Ausgabe: kein pub-Datensatz.' }

    $keyExpires = ConvertFrom-UnixTime $pub[6]
    if ($keyRevoked -or $pub[1] -eq 'r') { throw "Der Schlüssel $fingerprint ist widerrufen." }
    if ($pub[1] -eq 'e' -or ($keyExpires -and $keyExpires -le $now)) { throw "Der Schlüssel $fingerprint ist abgelaufen." }
    if ($pub[1] -in 'd', 'i') { throw "Der Schlüssel $fingerprint ist deaktiviert oder ungültig." }

    $certified = foreach ($uid in $uids) {
        if ($uid.Validity -in 'r', 'e', 'i') { continue }
        $valid = $uid.Certs | Where-Object {
            $cert = $_
            (-not $cert.Expires -or $cert.Expires -gt $now) -and
            -not ($uid.Revocations | Where-Object { $_ -ge $cert.Created })
        } | Sort-Object Created -Descending | Select-Object -First 1
        if ($valid) { [pscustomobject]@{ UserId = $uid.UserId; Cert = $valid } }
    }
    $certified = @($certified)
    if ($certified.Count -eq 0) {
        throw "Der Schlüssel $fingerprint trägt keine gültige Governikus-Beglaubigung ($GovernikusFingerprint)."
    }
    if ($UserId) {
        $certified = @($certified | Where-Object { $_.UserId -like "*$UserId*" })
        if ($certified.Count -eq 0) { throw "Keine von Governikus beglaubigte User-ID enthält '$UserId'." }
    }
    $chosen = $certified[0]

    $name = $chosen.UserId; $email = $null
    if ($chosen.UserId -match '^(?<name>.*?)(\s+\((?<comment>[^)]*)\))?(\s*<(?<email>[^>]+)>)?$') {
        $name = $Matches['name'].Trim()
        if ($Matches.ContainsKey('email')) { $email = $Matches['email'] }
    }
    if (-not $name) { throw "Die beglaubigte User-ID '$($chosen.UserId)' enthält keinen Namen." }

    [pscustomobject]@{
        Fingerprint            = $fingerprint
        UserId                 = $chosen.UserId
        Name                   = $name
        Email                  = $email
        KeyAlgorithm           = Get-PgpKeyAlgorithmName -AlgorithmId $pub[3] -Bits $pub[2] -Curve $(if ($pub.Count -gt 16) { $pub[16] })
        KeyCreated             = ConvertFrom-UnixTime $pub[5]
        KeyExpires             = $keyExpires
        CertifiedAt            = $chosen.Cert.Created
        CertificationExpires   = $chosen.Cert.Expires
        GovernikusFingerprint  = $GovernikusFingerprint
        CertifiedUserIds       = @($certified | ForEach-Object UserId)
    }
}

function New-PgpPossessionProof {
    <#
    .SYNOPSIS
    Weist den Besitz des privaten Schlüssels nach: signiert eine Erklärung mit
    Zufallswert und prüft die Signatur gegen den erwarteten Fingerabdruck.
    .DESCRIPTION
    Löst ggf. die Passphrase-/PIN-Abfrage (pinentry, Smartcard) aus.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$Fingerprint,
        [Parameter(Mandatory)][string]$Purpose
    )
    $Fingerprint = $Fingerprint.ToUpperInvariant()
    $nonceBytes = [byte[]]::new(32)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($nonceBytes)
    $nonce = [Convert]::ToHexString($nonceBytes)
    $statement = @(
        'Besitznachweis für OpenPGP-Schlüssel'
        "Fingerabdruck: $Fingerprint"
        "Zweck: $Purpose"
        "Zeitpunkt (UTC): $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
        "Nonce: $nonce"
    ) -join "`n"

    $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('gvk-pop-' + [Guid]::NewGuid().ToString('N').Substring(0, 12))
    New-Item -ItemType Directory -Path $dir -WhatIf:$false | Out-Null
    try {
        $file = Join-Path $dir 'statement.txt'
        $sig = "$file.asc"
        [System.IO.File]::WriteAllText($file, $statement, [System.Text.UTF8Encoding]::new($false))
        Invoke-Gpg -Arguments @('--yes', '--armor', '--local-user', $Fingerprint, '--output', $sig, '--detach-sign', $file) | Out-Null
        $status = Invoke-Gpg -Arguments @('--status-fd', '1', '--verify', $sig, $file) -AllowFailure
        $validSig = $status | Where-Object { $_ -like '`[GNUPG:`] VALIDSIG *' } | Select-Object -First 1
        if (-not $validSig) { throw 'Die Signatur des Besitznachweises konnte nicht verifiziert werden.' }
        # Letztes Feld von VALIDSIG = Fingerabdruck des Primärschlüssels
        $primary = ($validSig -split ' ')[-1]
        if ($primary -ne $Fingerprint) {
            throw "Der Besitznachweis wurde mit Schlüssel $primary statt $Fingerprint signiert."
        }
        [pscustomobject]@{
            Statement = $statement
            Signature = [System.IO.File]::ReadAllText($sig)
            Nonce     = $nonce
        }
    }
    finally { Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue -WhatIf:$false }
}

Export-ModuleMember -Function Get-GovernikusCertification, New-PgpPossessionProof, Get-GovernikusFingerprint

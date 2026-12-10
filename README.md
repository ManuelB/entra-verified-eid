# Governikus-beglaubigter OpenPGP-Schlüssel → Microsoft Entra Verified ID

Überführt die Beglaubigung, die [Governikus](https://pgp.governikus.de) per
Online-Ausweisfunktion auf einen OpenPGP-Schlüssel setzt, in einen Nachweis
(Verifiable Credential) von Microsoft Entra Verified ID. Der Nachweis landet in
Microsoft Authenticator.

## Ablauf

1. `Initialize-EntraVerifiedId.ps1` richtet einmalig den Mandanten ein: App-Registrierung,
   Berechtigungen, Client-Secret und den Credential-Vertrag `GovernikusVerifiedPgpKey`.
2. `New-PgpVerifiedId.ps1` prüft den Schlüssel lokal mit gpg, lässt einen Besitznachweis
   signieren und erzeugt bei Entra einen Issuance Request. Den QR-Code scannst du mit
   Authenticator und gibst die PIN aus dem Terminal ein.

Der Nachweis enthält:

| Claim | Inhalt |
|---|---|
| `name` | Name aus der beglaubigten User-ID. Governikus hat ihn mit dem Ausweis abgeglichen. |
| `email` | E-Mail aus der User-ID. Governikus prüft sie nicht. |
| `pgpFingerprint` | Fingerabdruck des Schlüssels (indiziert, also für Suche und Widerruf nutzbar) |
| `pgpKeyAlgorithm`, `pgpKeyCreated` | Algorithmus und Erstelldatum |
| `governikusCertifiedAt` | Datum der Governikus-Beglaubigung |
| `governikusSignerFingerprint` | Fingerabdruck des Governikus-Schlüssels |

Aussteller des Nachweises ist dein eigener Mandant (dessen `did:web`), nicht Governikus.
Wer ihn prüft, vertraut also deinem Mandanten, dass er die Governikus-Beglaubigung
korrekt geprüft hat.

## Voraussetzungen

- PowerShell 7.2 oder neuer
- GnuPG 2.2 oder neuer im `PATH` (Windows: Gpg4win)
- Im Schlüsselbund: dein Schlüssel mit Governikus-Beglaubigung und der Governikus-Schlüssel
  `864E 8B95 1ECF C04A F2BB 233E 5E5C CCB4 A4BF 43D7`
- `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser`
- Entra-Mandant, in dem Verified ID eingerichtet ist: Entra Admin Center → Verified ID →
  Setup. „Quick setup“ genügt und braucht eine verifizierte eigene Domain.
- Ein Konto, das Apps registrieren und Administratorzustimmung erteilen darf
- Microsoft Authenticator auf dem Smartphone
- Eine öffentlich erreichbare HTTPS-URL für den Callback (siehe unten)

## Callback

Die Request Service API verlangt bei jeder Ausstellung eine aus dem Internet erreichbare
Callback-URL, an die sie Statusmeldungen sendet. Zwei Möglichkeiten:

- Du hast bereits einen HTTPS-Endpunkt, der POST-Anfragen annimmt: dessen URL verwenden.
- Lokaler Empfänger mit Tunnel:

  ```powershell
  devtunnel host -p 5005 --allow-anonymous    # gibt eine https-URL aus
  ./scripts/Start-CallbackListener.ps1        # in einem zweiten Terminal
  ```

  Der Empfänger zeigt `request_retrieved`, `issuance_successful` und `issuance_error` an
  und weist Meldungen ohne den `api-key` aus `config.local.json` ab.

## Einrichtung

```powershell
./scripts/Initialize-EntraVerifiedId.ps1 -TenantId contoso.onmicrosoft.com `
    -CallbackUrl https://abc123.euw.devtunnels.ms/
```

Das Skript ist wiederholbar. Nach Änderungen an `contract/rules.json` oder
`contract/display.json` einfach erneut ausführen. Weitere Parameter: `-LogoUrl`,
`-AuthorityName`, `-RotateSecret`, `-SecretValidityMonths`, `-WhatIf`.

Ergebnis ist `config.local.json`. Die Datei enthält das Client-Secret im Klartext, steht
in `.gitignore` und wird unter Linux/macOS auf Modus 600 gesetzt. Alternativ das Secret
aus der Datei löschen und über die Umgebungsvariable `EVID_CLIENT_SECRET` übergeben.

Die App erhält diese Anwendungsberechtigungen:

- Verifiable Credentials Service Request: `VerifiableCredential.Create.All`
- Verifiable Credentials Service Admin: `VerifiableCredential.Contract.ReadWrite`,
  `VerifiableCredential.Authority.ReadWrite`

Die beiden Admin-Berechtigungen braucht nur das Einrichtungsskript. Wer mag, entzieht sie
danach im Admin Center; für die Ausstellung genügt `VerifiableCredential.Create.All`.

## Ausstellung

```powershell
./scripts/New-PgpVerifiedId.ps1 -Key <Fingerabdruck>
```

- `-WhatIf` führt nur die lokale Prüfung und den Besitznachweis aus und zeigt den Request an.
- `-UserId <Teilstring>` wählt die User-ID, falls mehrere beglaubigt sind.
- Die Gültigkeit beträgt 180 Tage (`validityInterval` in `contract/rules.json`; mehr als
  15552000 Sekunden lehnt Entra ab), höchstens aber bis zum Ablauf des Schlüssels. Danach
  das Skript erneut ausführen.
- QR-Seite und Besitznachweis liegen danach unter `out/`.

## Was geprüft wird

- Der Schlüssel und der Governikus-Schlüssel werden in einen leeren temporären
  Schlüsselbund kopiert; dort verifiziert `gpg --check-sigs` die Beglaubigung. Der
  Governikus-Schlüssel ist über seinen vollen Fingerabdruck festgelegt.
- Abgelehnt werden widerrufene oder abgelaufene Schlüssel und User-IDs sowie abgelaufene
  oder von Governikus widerrufene Beglaubigungen.
- Der Besitznachweis ist eine abgesetzte Signatur über eine Erklärung mit Zufallswert;
  sie muss vom selben Primärschlüssel stammen.

## Test

```powershell
./tests/Test-GovernikusPgp.ps1
```

Testet die GPG-Prüfung mit Wegwerf-Schlüsseln in einem temporären `GNUPGHOME`, ohne
Entra und ohne den eigenen Schlüsselbund.

## Stand

Am 2026-12-09 (EST) wurde der erste Nachweis erfolgreich ausgestellt und in Microsoft
Authenticator abgelegt (PowerShell 7.7.0, GnuPG 2.4.4, Ubuntu 24.10). Die API-Aufrufe
folgen der Microsoft-Dokumentation (Stand 2026-12-07):
[Admin API](https://learn.microsoft.com/en-us/entra/verified-id/admin-api),
[Issuance Request](https://learn.microsoft.com/en-us/entra/verified-id/issuance-request-api),
[Rules and Display](https://learn.microsoft.com/en-us/entra/verified-id/rules-and-display-definitions-model).

Erfahrungen aus der Inbetriebnahme, die nicht in der Dokumentation stehen:

- `validityInterval` darf höchstens 15552000 Sekunden (180 Tage) betragen; sonst lehnt
  die Admin API den Vertrag mit `parameterNumberGreaterThanAllowed` ab.
- Die Karte braucht ein Logo. Entra nimmt den Vertrag zwar auch ohne an, liefert dann
  aber ein leeres Logo-Objekt aus, und Authenticator bricht beim Scannen mit „Unable to
  fetch issuance request“ ab. `contract/display.json` enthält deshalb das eid.chat-Icon
  (GitHub-URL, an einen Commit gebunden); ein anderes setzt `-LogoUrl`.
- Neue Berechtigungen und Secrets brauchen etwa 15 Sekunden, bis sie wirksam sind. Das
  Einrichtungsskript wartet und wiederholt selbst.

Nicht geprüft:

- Ob eine Ausstellung auch gelingt, wenn der Callback-Endpunkt nicht antwortet. Deshalb
  den Empfänger beim Ausstellen laufen lassen.
- Der Fall einer von Governikus widerrufenen Beglaubigung.
- Betrieb unter Windows und macOS.

## Wiederkehrende Aufgaben

- Nachweis nach spätestens 180 Tagen neu ausstellen (`New-PgpVerifiedId.ps1`).
- Client-Secret vor Ablauf erneuern (`Initialize-EntraVerifiedId.ps1 -RotateSecret`);
  das Ablaufdatum steht in `config.local.json`.

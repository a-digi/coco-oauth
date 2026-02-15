# coco-oauth

Eine Go-Bibliothek für OAuth 2.0-Authentifizierung, Token-Verwaltung und Middleware.

## Features
- OAuth 2.0 Token-Generierung und -Validierung
- JWT-Validierung
- Scopes-Management
- Middleware für Authentifizierung
- Unterstützung für verschiedene Token-Typen

## Installation

Fügen Sie das Modul zu Ihrem Projekt hinzu:

```
go get github.com/a-digi/coco-oauth
```

> Ersetzen Sie `a-digi` durch den tatsächlichen GitHub-Benutzernamen oder passen Sie die URL entsprechend an.

## Verzeichnisstruktur

```
oauth/
  config.go           # Konfigurationen für OAuth
  jwt_validator.go    # JWT-Validierung
  middleware.go       # Authentifizierungs-Middleware
  oauth_test.go       # Tests
  scopes.go           # Scopes-Management
  signer.go           # Token-Signierung
  tokens.go           # Token-Logik
  model/
    token_response.go # Token-Response-Modell
```

## Beispiel

```go
import (
    "time"
    "github.com/a-digi/coco-oauth/oauth"
)

func main() {
    // Legen Sie Ihr Geheimnis, Aussteller, Publikum, Betreff und Scopes fest
    secret := []byte("your-secret")
    issuer := "your-issuer"
    audience := "your-audience"
    subject := "user-id"
    scopes := []string{"read", "write"}

    // Legen Sie eine benutzerdefinierte Ablaufzeit fest (z. B. 30 Minuten)
    customExpiry := 30 * time.Minute

    // Generieren Sie ein Token mit benutzerdefinierter Ablaufzeit
    token, exp, err := oauth.SignHS256(secret, issuer, audience, subject, scopes, customExpiry)
    if err != nil {
        // Fehler behandeln
    }
    // Token und exp verwenden
}
```

## Tests

Führen Sie die Tests mit folgendem Befehl aus:

```
go test ./oauth/...
```

## Lizenz

Siehe [LICENSE](LICENSE) für weitere Informationen.

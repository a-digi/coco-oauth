package oauth

import (
	"crypto/rsa"
	"errors"
	"strings"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
)

type JWTValidator struct {
	HS256Secret     []byte
	RSAPublic       *rsa.PublicKey
	ExpectedIssuer  string
	ExpectedAudience string
}

func (v *JWTValidator) Validate(token string) (string, []string, time.Time, error) {
	if token == "" {
		return "", nil, time.Time{}, errors.New("token empty")
	}
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"RS256", "HS256"}))
	tok, err := parser.Parse(token, func(t *jwt.Token) (interface{}, error) {
		alg, _ := t.Header["alg"].(string)
		if alg == "RS256" {
			if v.RSAPublic == nil {
				return nil, errors.New("RS256 public key not configured")
			}
			return v.RSAPublic, nil
		}
		if alg == "HS256" {
			if len(v.HS256Secret) == 0 {
				return nil, errors.New("HS256 secret not configured")
			}
			return v.HS256Secret, nil
		}
		return nil, errors.New("unsupported alg")
	})
	if err != nil || !tok.Valid {
		return "", nil, time.Time{}, errors.New("invalid token")
	}
	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok {
		return "", nil, time.Time{}, errors.New("invalid claims")
	}
	// Basic claim checks
	iss, _ := claims["iss"].(string)
	audRaw := claims["aud"]
	var aud string
	switch a := audRaw.(type) {
	case string:
		aud = a
	case []interface{}:
		if len(a) > 0 {
			if s, ok := a[0].(string); ok {
				aud = s
			}
		}
	}
	if v.ExpectedIssuer != "" && iss != v.ExpectedIssuer {
		return "", nil, time.Time{}, errors.New("issuer mismatch")
	}
	if v.ExpectedAudience != "" && aud != v.ExpectedAudience {
		return "", nil, time.Time{}, errors.New("audience mismatch")
	}

	sub, _ := claims["sub"].(string)
	if sub == "" {
		return "", nil, time.Time{}, errors.New("subject missing")
	}

	var scopes []string
	if sc, ok := claims["scope"].(string); ok && sc != "" {
		for _, s := range strings.Fields(sc) {
			if s != "" {
				scopes = append(scopes, s)
			}
		}
	} else if scp, ok := claims["scp"].([]interface{}); ok {
		for _, v := range scp {
			if s, ok := v.(string); ok {
				scopes = append(scopes, s)
			}
		}
	}

	var exp time.Time
	if e, ok := claims["exp"].(float64); ok {
		exp = time.Unix(int64(e), 0)
	}
	if !exp.IsZero() && time.Now().After(exp) {
		return "", nil, exp, errors.New("token expired")
	}
	return sub, scopes, exp, nil
}

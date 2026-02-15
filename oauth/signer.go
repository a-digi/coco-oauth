package oauth

import (
	"time"
	jwt "github.com/golang-jwt/jwt/v5"
)

func SignHS256(secret []byte, issuer, audience, subject string, scopes []string, ttl time.Duration) (string, time.Time, error) {
	claims := jwt.MapClaims{
		"iss": issuer,
		"aud": audience,
		"sub": subject,
	}
	exp := time.Now().Add(ttl)
	claims["exp"] = exp.Unix()
	if len(scopes) > 0 {
		claims["scope"] = JoinScopes(scopes)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(secret)
	return signed, exp, err
}

func JoinScopes(s []string) string {
	if len(s) == 0 { return "" }
	res := s[0]
	for i := 1; i < len(s); i++ { res += " " + s[i] }
	return res
}

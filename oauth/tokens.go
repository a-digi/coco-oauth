package oauth

import (
	"errors"
	"strings"
	"time"
)

type TokenValidator interface {
	Validate(token string) (subject string, scopes []string, expiry time.Time, err error)
}

func ExtractBearer(authHeader string) (string, error) {

	if authHeader == "" {
		return "", errors.New("authorization header missing")
	}

	parts := strings.SplitN(authHeader, " ", 2)

	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", errors.New("invalid authorization header format")
	}

	if parts[1] == "" {
		return "", errors.New("empty bearer token")
	}

	return parts[1], nil
}

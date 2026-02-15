package oauth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"strings"

	jwt "github.com/golang-jwt/jwt/v5"
)

func TestExtractBearer(t *testing.T) {
	cases := []struct{ hdr string; ok bool }{
		{"Bearer abc123", true},
		{"bearer abc123", true},
		{"Bearer ", false},
		{"Basic abc", false},
		{"", false},
	}
	for _, c := range cases {
		tok, err := ExtractBearer(c.hdr)
		if c.ok && err != nil { t.Fatalf("expected ok, got err: %v", err) }
		if !c.ok && err == nil { t.Fatalf("expected error for %q", c.hdr) }
		if c.ok && tok != "abc123" { t.Fatalf("token parse mismatch: %q", tok) }
	}
}

func signHS256(subject, issuer, audience string, scopes []string, exp time.Time, secret []byte) (string, error) {
	claims := jwt.MapClaims{
		"sub": subject,
		"iss": issuer,
		"aud": audience,
	}
	if !exp.IsZero() { claims["exp"] = exp.Unix() }
	if len(scopes) > 0 { claims["scope"] = strings.Join(scopes, " ") }
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(secret)
}

func TestJWTValidator_HS256_Success(t *testing.T) {
	secret := []byte("dev-secret")
	exp := time.Now().Add(1 * time.Hour)
	token, err := signHS256("user-1", "https://issuer", "coco-iam", []string{"read", "write"}, exp, secret)
	if err != nil { t.Fatalf("sign error: %v", err) }
	v := &JWTValidator{HS256Secret: secret, ExpectedIssuer: "https://issuer", ExpectedAudience: "coco-iam"}
	sub, scopes, expiry, err := v.Validate(token)
	if err != nil { t.Fatalf("validate err: %v", err) }
	if sub != "user-1" { t.Fatalf("subject mismatch: %s", sub) }
	if len(scopes) != 2 || scopes[0] != "read" || scopes[1] != "write" { t.Fatalf("scopes mismatch: %v", scopes) }
	if expiry.IsZero() { t.Fatalf("expected expiry") }
}

func TestJWTValidator_IssuerAudienceMismatch(t *testing.T) {
	secret := []byte("dev-secret")
	exp := time.Now().Add(1 * time.Hour)
	token, err := signHS256("user-1", "https://wrong", "wrong", []string{"read"}, exp, secret)
	if err != nil { t.Fatalf("sign error: %v", err) }
	v := &JWTValidator{HS256Secret: secret, ExpectedIssuer: "https://issuer", ExpectedAudience: "coco-iam"}
	_, _, _, err = v.Validate(token)
	if err == nil { t.Fatalf("expected issuer/audience mismatch error") }
}

func TestJWTValidator_Expired(t *testing.T) {
	secret := []byte("dev-secret")
	exp := time.Now().Add(-1 * time.Hour)
	token, err := signHS256("user-1", "https://issuer", "coco-iam", nil, exp, secret)
	if err != nil { t.Fatalf("sign error: %v", err) }
	v := &JWTValidator{HS256Secret: secret, ExpectedIssuer: "https://issuer", ExpectedAudience: "coco-iam"}
	_, _, _, err = v.Validate(token)
	if err == nil { t.Fatalf("expected expired error") }
}

func TestBearerAuthMiddleware_Unauthorized(t *testing.T) {
	v := &JWTValidator{HS256Secret: []byte("secret")}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	h := BearerAuthMiddleware(v, next)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// no Authorization header
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized { t.Fatalf("expected 401, got %d", rec.Code) }
}

func TestBearerAuthMiddleware_Authorized(t *testing.T) {
	secret := []byte("dev-secret")
	exp := time.Now().Add(time.Hour)
	token, err := signHS256("user-42", "https://issuer", "coco-iam", []string{"read"}, exp, secret)
	if err != nil { t.Fatalf("sign error: %v", err) }
	v := &JWTValidator{HS256Secret: secret, ExpectedIssuer: "https://issuer", ExpectedAudience: "coco-iam"}
	var gotSubject string
	var gotScopes []string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if sub, _ := r.Context().Value(CtxSubjectKey).(string); sub != "" { gotSubject = sub }
		if sc, _ := r.Context().Value(CtxScopesKey).([]string); sc != nil { gotScopes = sc }
	})
	h := BearerAuthMiddleware(v, next)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK { t.Fatalf("expected 200, got %d", rec.Code) }
	if gotSubject != "user-42" { t.Fatalf("subject in context mismatch: %s", gotSubject) }
	if len(gotScopes) != 1 || gotScopes[0] != "read" { t.Fatalf("scopes in context mismatch: %v", gotScopes) }
}

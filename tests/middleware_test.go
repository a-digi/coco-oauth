package tests

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"github.com/a-digi/coco-oauth/oauth"
	"time"
)

type mockValidator struct{}

func (m *mockValidator) Validate(token string) (string, []string, time.Time, error) {
	if token == "valid" {
		return "user1", []string{"read"}, time.Now().Add(time.Hour), nil
	}
	return "", nil, time.Time{}, http.ErrNoCookie
}

func TestBearerAuthMiddleware(t *testing.T) {
	validator := &mockValidator{}
	h := oauth.BearerAuthMiddleware(validator, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sub := r.Context().Value(oauth.CtxSubjectKey)
		if sub != "user1" {
			t.Errorf("expected subject 'user1', got %v", sub)
		}
	}))
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer valid")
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rw.Code)
	}
}

package tests

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"context"
	"github.com/a-digi/coco-oauth/oauth"
)

func TestRequireScopes(t *testing.T) {
	h := oauth.RequireScopes([]string{"read"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest("GET", "/", nil)
	ctx := context.WithValue(req.Context(), oauth.CtxScopesKey, []string{"read", "write"})
	req = req.WithContext(ctx)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rw.Code)
	}

	req2 := httptest.NewRequest("GET", "/", nil)
	ctx2 := context.WithValue(req2.Context(), oauth.CtxScopesKey, []string{"write"})
	req2 = req2.WithContext(ctx2)
	rw2 := httptest.NewRecorder()
	h.ServeHTTP(rw2, req2)
	if rw2.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rw2.Code)
	}
}

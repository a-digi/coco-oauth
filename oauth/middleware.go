package oauth

import (
	"context"
	"net/http"
)

const (
	CtxSubjectKey = "auth.subject"
	CtxScopesKey  = "auth.scopes"
)

func BearerAuthMiddleware(validator TokenValidator, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if validator == nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		authHeader := r.Header.Get("Authorization")
		token, err := ExtractBearer(authHeader)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		sub, scopes, _, err := validator.Validate(token)
		if err != nil || sub == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ctx := r.Context()
		ctx = context.WithValue(ctx, CtxSubjectKey, sub)
		ctx = context.WithValue(ctx, CtxScopesKey, scopes)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

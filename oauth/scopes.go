package oauth

import "net/http"

func RequireScopes(required []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctxScopes, _ := r.Context().Value(CtxScopesKey).([]string)
		if !HasAllScopes(ctxScopes, required) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func HasAllScopes(current []string, required []string) bool {
	if len(required) == 0 { return true }
	set := map[string]struct{}{}
	for _, s := range current { set[s] = struct{}{} }
	for _, r := range required { if _, ok := set[r]; !ok { return false } }
	return true
}

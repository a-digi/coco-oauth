package tests

import (
	"testing"
	"github.com/a-digi/coco-oauth/oauth"
)

func TestHasAllScopes(t *testing.T) {
	if !oauth.HasAllScopes([]string{"a", "b"}, []string{"a"}) {
		t.Error("expected true for subset")
	}
	if oauth.HasAllScopes([]string{"a"}, []string{"a", "b"}) {
		t.Error("expected false for missing scope")
	}
	if !oauth.HasAllScopes([]string{"a", "b"}, []string{}) {
		t.Error("expected true for no required scopes")
	}
}

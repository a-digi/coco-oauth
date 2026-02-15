package tests

import (
	"testing"
	"time"
	"github.com/a-digi/coco-oauth/oauth"
)

func TestJoinScopes(t *testing.T) {
	if oauth.JoinScopes([]string{}) != "" {
		t.Error("expected empty string for no scopes")
	}
	if oauth.JoinScopes([]string{"a"}) != "a" {
		t.Error("expected 'a'")
	}
	if oauth.JoinScopes([]string{"a", "b"}) != "a b" {
		t.Error("expected 'a b'")
	}
}

func TestSignHS256(t *testing.T) {
	secret := []byte("secret")
	token, exp, err := oauth.SignHS256(secret, "iss", "aud", "sub", []string{"read"}, time.Minute)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if token == "" {
		t.Error("expected non-empty token")
	}
	if exp.Before(time.Now()) {
		t.Error("expected future expiry")
	}
}

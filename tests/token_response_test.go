package tests

import (
	"testing"
	"github.com/a-digi/coco-oauth/oauth/model"
)

func TestTokenResponse(t *testing.T) {
	resp := model.TokenResponse{
		AccessToken: "abc",
		TokenType:   "Bearer",
		ExpiresAt:   123456,
		User:        model.UserInfo{ID: "user1"},
	}
	if resp.AccessToken != "abc" {
		t.Error("unexpected access token")
	}
	if resp.TokenType != "Bearer" {
		t.Error("unexpected token type")
	}
	if resp.ExpiresAt != 123456 {
		t.Error("unexpected expires at")
	}
	if resp.User.ID != "user1" {
		t.Error("unexpected user id")
	}
}

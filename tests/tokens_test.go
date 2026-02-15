package tests

import (
	"testing"
	"github.com/a-digi/coco-oauth/oauth"
)

func TestExtractBearer(t *testing.T) {
	_, err := oauth.ExtractBearer("")
	if err == nil {
		t.Error("expected error for empty header")
	}
	_, err = oauth.ExtractBearer("Basic abc")
	if err == nil {
		t.Error("expected error for non-bearer header")
	}
	_, err = oauth.ExtractBearer("Bearer ")
	if err == nil {
		t.Error("expected error for empty bearer token")
	}
	tok, err := oauth.ExtractBearer("Bearer sometoken123")
	if err != nil || tok != "sometoken123" {
		t.Errorf("expected token 'sometoken123', got '%s', err: %v", tok, err)
	}
}

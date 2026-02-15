package oauth

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/ioutil"
	"strings"
)

type AuthConfig struct {
	Issuer       string `json:"issuer"`
	Audience     string `json:"audience"`
	HS256Secret  string `json:"hs256_secret"`
	JWKSURL      string `json:"jwks_url"`
	RSAPublicPEM string `json:"rsa_public_pem"`
}

func NewValidatorFromConfig(cfg AuthConfig) (TokenValidator, error) {
	v := &JWTValidator{ExpectedIssuer: cfg.Issuer, ExpectedAudience: cfg.Audience}
	if s := strings.TrimSpace(cfg.HS256Secret); s != "" {
		v.HS256Secret = []byte(s)
		return v, nil
	}
	if pemStr := strings.TrimSpace(cfg.RSAPublicPEM); pemStr != "" {
		pub, err := parseRSAPublicKeyFromPEM([]byte(pemStr))
		if err != nil {
			return nil, err
		}
		v.RSAPublic = pub
		return v, nil
	}

	return nil, errors.New("no key configured: set hs256_secret or rsa_public_pem")
}

func parseRSAPublicKeyFromPEM(pemBytes []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("invalid PEM data")
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	return pub, nil
}

func LoadAuthConfig(jsonPath string) (AuthConfig, error) {
	var cfg AuthConfig
	b, err := ioutil.ReadFile(jsonPath)
	if err != nil {
		return cfg, err
	}
	var root map[string]interface{}
	if err := json.Unmarshal(b, &root); err != nil {
		return cfg, err
	}
	raw, ok := root["auth"]
	if !ok {
		return cfg, errors.New("auth config missing")
	}
	bb, err := json.Marshal(raw)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(bb, &cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func LoadAuthConfigFromBytes(jsonBytes []byte) (AuthConfig, error) {
	var cfg AuthConfig
	var root map[string]interface{}
	if err := json.Unmarshal(jsonBytes, &root); err != nil {
		return cfg, err
	}
	raw, ok := root["auth"]
	if !ok {
		return cfg, errors.New("auth config missing")
	}
	bb, err := json.Marshal(raw)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(bb, &cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

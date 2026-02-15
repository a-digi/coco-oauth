package model

type TokenResponse struct {
	AccessToken string    `json:"access_token"`
	TokenType   string    `json:"token_type"`
	ExpiresAt   int64     `json:"expires_at"`
	User        UserInfo  `json:"user"`
}

type UserInfo struct {
	ID string `json:"id"`
}

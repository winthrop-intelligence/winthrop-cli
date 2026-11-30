package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// TokenInfo describes an access token as reported by the authorization server.
type TokenInfo struct {
	Scopes []string
}

// TokenInfo asks the authorization server which scopes accessToken carries. A
// response that names no scope is an error.
func (c Client) TokenInfo(ctx context.Context, accessToken string) (TokenInfo, error) {
	if accessToken == "" {
		return TokenInfo{}, errors.New("missing access token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Config.TokenInfoURL(), nil)
	if err != nil {
		return TokenInfo{}, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	var body struct {
		Scope scopeList `json:"scope"`
	}
	if err := c.send(req, &body); err != nil {
		return TokenInfo{}, err
	}
	if len(body.Scope) == 0 {
		return TokenInfo{}, errors.New("token info response missing scope")
	}
	return TokenInfo{Scopes: body.Scope}, nil
}

// scopeList decodes a JSON array of strings, which is what token info returns,
// or a space-separated string.
type scopeList []string

func (s *scopeList) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err == nil {
		*s = strings.Fields(text)
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return errors.New("scope must be a string or an array of strings")
	}
	*s = strings.Fields(strings.Join(list, " "))
	return nil
}

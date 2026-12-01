package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
	"github.com/winthrop-intelligence/winthrop-cli/internal/oauth"
)

// lookupScopes asks the authorization server which scopes accessToken carries,
// and records them if the token is known to come from the stored login.
func (a app) lookupScopes(ctx context.Context, cfg config.Config, accessToken string) ([]string, error) {
	info, err := oauth.Client{Config: cfg, HTTP: a.httpClient}.TokenInfo(ctx, accessToken)
	// A failed lookup yields no scopes, but the login has still been used.
	a.rememberTokenScopes(cfg, accessToken, info.Scopes)
	return info.Scopes, err
}

func (a app) scopesCheck(ctx context.Context, cfg config.Config, accessToken string) doctorCheck {
	check := doctorCheck{Name: "scopes", Status: "ok"}
	scopes, err := a.lookupScopes(ctx, cfg, accessToken)
	if err != nil {
		check.Detail = "unavailable"
		check.Message = fmt.Sprintf("scopes: unavailable (%v)", err)
	} else {
		check.Detail = strings.Join(scopes, " ")
		check.Message = "scopes: " + check.Detail
	}
	check.Text = check.Message
	return check
}

// grantedScopes returns the scopes of a new token. A server that grants exactly
// what was requested may leave them out of its response.
func grantedScopes(token oauth.TokenResponse, cfg config.Config) []string {
	if scopes := strings.Fields(token.Scope); len(scopes) > 0 {
		return scopes
	}
	return cfg.Scopes
}

func scopesLine(scopes []string) string {
	return "Scopes: " + strings.Join(scopes, " ")
}

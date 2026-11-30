package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
	"github.com/winthrop-intelligence/winthrop-cli/internal/oauth"
	"github.com/winthrop-intelligence/winthrop-cli/internal/store"
)

// activeAccount returns the account of the login that commands use.
func (a app) activeAccount(cfg config.Config) (string, error) {
	account, err := a.store.GetActiveAccount(store.ActiveKey(cfg))
	if errors.Is(err, keyring.ErrNotFound) {
		return "", errors.New("not logged in; run winthrop login")
	}
	if err != nil {
		return "", fmt.Errorf("read stored login: %w", err)
	}
	if account == "" {
		return "", errors.New("stored login is invalid; run winthrop logout, then run winthrop login")
	}
	return account, nil
}

// errNotLocked means that a login was not refreshed for want of the login lock.
var errNotLocked = errors.New("could not lock the stored login, so it was not refreshed; retry when no other winthrop command is running")

// refreshAccessToken returns the cached access token of the stored login, or a
// new one if that is no longer usable.
func (a app) refreshAccessToken(ctx context.Context, cfg config.Config) (oauth.TokenResponse, error) {
	account, err := a.activeAccount(cfg)
	if err != nil {
		return oauth.TokenResponse{}, err
	}
	if status := a.inspectAccessTokenCache(account, time.Now()); status.State == accessTokenCacheUsable {
		return status.Token, nil
	}

	// A refresh replaces the stored login, so the lock is held from reading it
	// to saving it. Nothing is refreshed without it, as saving could then
	// overwrite a login that another command saved meanwhile.
	unlock, err := a.store.Lock()
	if err != nil {
		return oauth.TokenResponse{}, fmt.Errorf("%w: %w", errNotLocked, err)
	}
	defer unlock()
	// Another command may have refreshed or replaced the login meanwhile.
	account, err = a.activeAccount(cfg)
	if err != nil {
		return oauth.TokenResponse{}, err
	}
	if status := a.inspectAccessTokenCache(account, time.Now()); status.State == accessTokenCacheUsable {
		return status.Token, nil
	}
	refreshToken, err := a.store.GetRefreshToken(account)
	if errors.Is(err, keyring.ErrNotFound) {
		return oauth.TokenResponse{}, errors.New("could not read stored login; run winthrop login")
	}
	if err != nil {
		return oauth.TokenResponse{}, fmt.Errorf("read refresh token: %w", err)
	}
	token, _, err := a.refreshStoredLogin(ctx, cfg, account, refreshToken)
	if err != nil {
		return oauth.TokenResponse{}, err
	}
	return token, nil
}

// refreshStoredLogin exchanges refreshToken, the one stored for account, for new
// tokens and saves them. It also returns the refresh token that is stored
// afterwards. If the stored login has been replaced or removed since
// refreshToken was read, nothing is saved and stored is empty. If only saving
// fails, the new tokens are returned along with the error.
//
// The caller holds the login lock.
func (a app) refreshStoredLogin(ctx context.Context, cfg config.Config, account string, refreshToken string) (token oauth.TokenResponse, stored string, err error) {
	// Listed first, so that a later login checks this one however the refresh
	// goes, even if the response leaves out the scopes.
	a.rememberClient(cfg)
	token, err = oauth.Client{Config: cfg, HTTP: a.httpClient}.Refresh(ctx, refreshToken)
	if err != nil {
		return oauth.TokenResponse{}, refreshToken, err
	}
	// The lock does not keep out an older version, which does not take it. If
	// this read fails, the tokens are saved all the same, as losing the rotated
	// refresh token is the greater danger.
	current, err := a.store.GetRefreshToken(account)
	if errors.Is(err, keyring.ErrNotFound) || (err == nil && current != refreshToken) {
		return token, "", nil
	}
	stored = refreshToken
	if token.RefreshToken != "" && token.RefreshToken != refreshToken {
		if err := a.store.SaveRefreshToken(account, token.RefreshToken); err != nil {
			return token, stored, fmt.Errorf("store rotated refresh token: %w", err)
		}
		stored = token.RefreshToken
	}
	if err := a.saveAccessToken(account, token, stored, time.Now()); err != nil {
		return token, stored, err
	}
	a.rememberRefresh(cfg, refreshToken, stored, token.Scope)
	return token, stored, nil
}

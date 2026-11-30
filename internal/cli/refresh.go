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
	// to saving it. No command fails for want of the lock: it goes on without,
	// and then saves the tokens but leaves the grant record alone.
	unlock, lockErr := a.store.Lock()
	if lockErr == nil {
		defer unlock()
	}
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
	token, _, err := a.refreshStoredLogin(ctx, cfg, account, refreshToken, lockErr == nil)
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
// The caller holds the login lock, or passes locked as false if it could not be
// had, which leaves the grant record alone.
func (a app) refreshStoredLogin(ctx context.Context, cfg config.Config, account string, refreshToken string, locked bool) (token oauth.TokenResponse, stored string, err error) {
	if locked {
		// Listed first, so that a later login checks this one however the refresh
		// goes, even if the response leaves out the scopes.
		a.rememberClient(cfg)
	}
	token, err = oauth.Client{Config: cfg, HTTP: a.httpClient}.Refresh(ctx, refreshToken)
	if err != nil {
		return oauth.TokenResponse{}, refreshToken, err
	}
	// The lock keeps others out, but not an older version, a forced login that
	// went on without it, or anyone at all if this refresh does not hold it.
	current, err := a.store.GetRefreshToken(account)
	switch {
	case errors.Is(err, keyring.ErrNotFound), err == nil && current != refreshToken:
		return token, "", nil
	case err != nil && !locked:
		// Without the lock or this read, a newer login could be overwritten.
		// With the lock, losing the rotated token is the greater danger.
		return token, refreshToken, fmt.Errorf("check the stored login before saving the refreshed one: %w", err)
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
	if locked {
		a.rememberRefresh(cfg, refreshToken, stored, token.Scope)
	}
	return token, stored, nil
}

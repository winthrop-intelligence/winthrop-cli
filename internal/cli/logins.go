package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
	"github.com/winthrop-intelligence/winthrop-cli/internal/oauth"
	"github.com/winthrop-intelligence/winthrop-cli/internal/store"
)

// This file reads and writes the stored logins and the grant record. They are
// written under the login lock, except by a forced login or a refresh that
// could not have it. The lock is not re-entrant: each function here that writes
// either takes it or says that its caller holds it.

// storedLogin returns the active account of cfg.ClientID and its refresh token.
func (a app) storedLogin(cfg config.Config) (account string, refreshToken string, err error) {
	account, err = a.store.GetActiveAccount(store.ActiveKey(cfg))
	if err != nil || account == "" {
		return "", "", err
	}
	refreshToken, err = a.store.GetRefreshToken(account)
	if err != nil {
		return "", "", err
	}
	return account, refreshToken, nil
}

// saveLogin stores the tokens of a new login and makes it the active one. The
// caller holds the login lock.
func (a app) saveLogin(cfg config.Config, account string, token oauth.TokenResponse) error {
	// An access token cached by an earlier login must not pass for this one's,
	// for example when its scopes are looked up. It goes first, so that it is
	// gone however far saving gets. Should that fail, saving the new one
	// replaces it.
	_ = a.store.DeleteAccessToken(account)
	if err := a.store.SaveRefreshToken(account, token.RefreshToken); err != nil {
		return fmt.Errorf("store refresh token: %w", err)
	}
	if err := a.saveAccessToken(account, token, token.RefreshToken, time.Now()); err != nil {
		return fmt.Errorf("cache login access token: %w", err)
	}
	if err := a.store.SetActiveAccount(store.ActiveKey(cfg), account); err != nil {
		return fmt.Errorf("store active login: %w", err)
	}
	return nil
}

// deleteLogin removes the stored login of cfg.ClientID and its entry in the
// grant record. It takes the login lock.
func (a app) deleteLogin(stderr io.Writer, cfg config.Config) error {
	unlock, err := a.store.Lock()
	if err != nil {
		return fmt.Errorf("could not lock the stored login, so nothing was deleted; retry when no other winthrop command is running: %w", err)
	}
	defer unlock()

	activeKey := store.ActiveKey(cfg)
	account, err := a.store.GetActiveAccount(activeKey)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("read stored login: %w", err)
	}
	if account != "" {
		if err := a.store.DeleteRefreshToken(account); err != nil {
			return fmt.Errorf("delete refresh token: %w", err)
		}
		if err := a.store.DeleteAccessToken(account); err != nil {
			return fmt.Errorf("delete cached access token: %w", err)
		}
	}
	if err := a.store.ClearActiveAccount(activeKey); err != nil {
		return fmt.Errorf("clear active login: %w", err)
	}
	// The login is gone either way, so a stale grant record is only worth a
	// warning.
	if err := store.RemoveGrant(a.store, cfg); err != nil {
		fmt.Fprintf(stderr, "warning: logged out, but could not update the grant record: %v\n", err)
	}
	return nil
}

// rememberGrant updates the grant record with what was just seen on the login
// of cfg.ClientID. It is best-effort: it never fails or prints, and it leaves a
// record that cannot be read or parsed untouched. The caller holds the login
// lock and has made sure that grant describes the stored login.
func (a app) rememberGrant(cfg config.Config, grant store.Grant) {
	_ = store.RecordGrant(a.store, cfg, grant)
}

// rememberClient lists cfg.ClientID in the grant record, so that a later login
// checks it even if its scopes are never learned. Like rememberGrant it is
// best-effort, and the caller holds the login lock.
func (a app) rememberClient(cfg config.Config) {
	_ = store.ListClient(a.store, cfg)
}

// rememberRefresh records the scopes of a login that has just been refreshed,
// which replaced the refresh token previous with current. A response without
// scope leaves them as they were, so those recorded for previous carry over.
// Nothing is recorded unless that login is still the active one. The caller
// holds the login lock.
func (a app) rememberRefresh(cfg config.Config, previous string, current string, scope string) {
	if _, active, err := a.storedLogin(cfg); err != nil || active != current {
		return
	}
	scopes := strings.Fields(scope)
	if len(scopes) == 0 {
		grants, err := store.LoadGrants(a.store, cfg)
		if err != nil || !grants[cfg.ClientID].Describes(previous) {
			return
		}
		scopes = grants[cfg.ClientID].Scopes
	}
	a.rememberGrant(cfg, store.NewGrant(current, scopes))
}

// rememberCurrentGrant records grant if it still describes the stored login of
// cfg.ClientID. It takes the login lock, and skips the record without it.
func (a app) rememberCurrentGrant(cfg config.Config, grant store.Grant) {
	unlock, err := a.store.Lock()
	if err != nil {
		return
	}
	defer unlock()
	if _, current, err := a.storedLogin(cfg); err == nil && grant.Describes(current) {
		a.rememberGrant(cfg, grant)
	}
}

// rememberTokenScopes records the scopes that accessToken was found to carry,
// provided the token is known to come from the stored login: it is the cached
// access token, marked as saved along with the stored refresh token. Older
// versions leave out that mark, and may have stored a newer login without
// replacing the cached token. Without that proof, or without scopes because the
// lookup failed, the client ID is only listed. It takes the login lock, and
// skips the record without it.
func (a app) rememberTokenScopes(cfg config.Config, accessToken string, scopes []string) {
	unlock, err := a.store.Lock()
	if err != nil {
		return
	}
	defer unlock()
	account, refreshToken, err := a.storedLogin(cfg)
	if err != nil || refreshToken == "" {
		return
	}
	cached := a.inspectAccessTokenCache(account, time.Now())
	if len(scopes) == 0 || cached.Token.AccessToken != accessToken || cached.Login != store.TokenID(refreshToken) {
		a.rememberClient(cfg)
		return
	}
	a.rememberGrant(cfg, store.NewGrant(refreshToken, scopes))
}

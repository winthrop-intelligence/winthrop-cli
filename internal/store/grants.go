package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/zalando/go-keyring"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
)

// tokenIDLength is enough to tell refresh tokens apart, and short because
// secure storage entries are limited in size.
const tokenIDLength = 16

// errUnparseableGrants marks a grant record that was read but is not valid.
var errUnparseableGrants = errors.New("parse grant record")

// Grant is what a login was last seen to have been granted.
type Grant struct {
	Scopes []string `json:"scopes"`
	// Token identifies the refresh token the login held at the time, so that the
	// grant of one login is never taken for that of another made later.
	Token string `json:"token"`
}

// Grants maps a client ID to what was last seen granted to it by one auth
// server. An entry without scopes only lists a client ID that may have a login.
type Grants map[string]Grant

// NewGrant describes the login that holds refreshToken.
func NewGrant(refreshToken string, scopes []string) Grant {
	return Grant{Scopes: normalizeScopes(scopes), Token: TokenID(refreshToken)}
}

// Describes reports whether the grant was seen on the login that holds
// refreshToken. A login that has been replaced or refreshed without the record
// being updated, for example by an older version, is not described by it.
func (g Grant) Describes(refreshToken string) bool {
	return g.Token == TokenID(refreshToken)
}

// GrantsAccount names the secure storage entry holding the grant record. There
// is one per auth base URL, shared by all of its client IDs.
func GrantsAccount(cfg config.Config) string {
	return "grants:" + digest(cfg.AuthBaseURL)
}

// LoadGrants returns the grant record for cfg.AuthBaseURL, which is empty if
// none has been saved. An error means the record could not be read or parsed.
// A client ID may be listed without any scopes, which leaves them unknown.
func LoadGrants(s Store, cfg config.Config) (Grants, error) {
	raw, err := s.GetGrants(GrantsAccount(cfg))
	if errors.Is(err, keyring.ErrNotFound) {
		return Grants{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read grant record: %w", err)
	}
	var grants Grants
	if err := json.Unmarshal([]byte(raw), &grants); err != nil {
		return nil, fmt.Errorf("%w: %w", errUnparseableGrants, err)
	}
	if grants == nil {
		return nil, fmt.Errorf("%w: not a JSON object", errUnparseableGrants)
	}
	for clientID, grant := range grants {
		grant.Scopes = normalizeScopes(grant.Scopes)
		grants[clientID] = grant
	}
	return grants, nil
}

// RecordGrant saves the grant of cfg.ClientID. It writes only if it differs
// from the record, never replaces a record that cannot be read or parsed, and
// does nothing when there are no scopes.
//
// All client IDs share the record, so callers of this and the other functions
// that change it hold s.Lock, which keeps commands running in parallel from
// dropping each other's entries.
func RecordGrant(s Store, cfg config.Config, grant Grant) error {
	grant.Scopes = normalizeScopes(grant.Scopes)
	if len(grant.Scopes) == 0 {
		return nil
	}
	return updateGrants(s, cfg, false, func(grants Grants) bool {
		return grants.set(cfg.ClientID, grant)
	})
}

// RecordLoginGrant saves the grant of a login that has just succeeded, in place
// of the previous login's, even without scopes, so that the client ID stays
// listed. Unlike RecordGrant it also replaces a record that cannot be parsed,
// which would otherwise stay broken for good; a record that cannot be read is
// still left alone.
func RecordLoginGrant(s Store, cfg config.Config, grant Grant) error {
	grant.Scopes = normalizeScopes(grant.Scopes)
	return updateGrants(s, cfg, true, func(grants Grants) bool {
		return grants.set(cfg.ClientID, grant)
	})
}

// ListClient adds cfg.ClientID to the grant record without scopes, unless it is
// there already, so that a later login knows to check it even if its scopes are
// never learned. Like RecordGrant, it leaves a record that cannot be read or
// parsed untouched.
func ListClient(s Store, cfg config.Config) error {
	return updateGrants(s, cfg, false, func(grants Grants) bool {
		_, listed := grants[cfg.ClientID]
		return !listed && grants.set(cfg.ClientID, Grant{Scopes: []string{}})
	})
}

// RemoveGrant drops cfg.ClientID from the grant record. Like RecordGrant, it
// leaves a record that cannot be read or parsed untouched.
func RemoveGrant(s Store, cfg config.Config) error {
	return updateGrants(s, cfg, false, func(grants Grants) bool {
		return grants.remove(cfg.ClientID)
	})
}

// set and remove report whether they changed anything.
func (g Grants) set(clientID string, grant Grant) bool {
	old, ok := g[clientID]
	if ok && old.Token == grant.Token && slices.Equal(old.Scopes, grant.Scopes) {
		return false
	}
	g[clientID] = grant
	return true
}

func (g Grants) remove(clientID string) bool {
	_, ok := g[clientID]
	delete(g, clientID)
	return ok
}

// updateGrants applies change to the grant record and saves it if anything
// changed.
func updateGrants(s Store, cfg config.Config, replaceUnparseable bool, change func(Grants) bool) error {
	grants, err := LoadGrants(s, cfg)
	replacing := replaceUnparseable && errors.Is(err, errUnparseableGrants)
	if replacing {
		grants = Grants{}
	} else if err != nil {
		return err
	}
	if changed := change(grants); !changed && !replacing {
		return nil
	}
	return saveGrants(s, cfg, grants)
}

func saveGrants(s Store, cfg config.Config, grants Grants) error {
	payload, err := json.Marshal(grants)
	if err != nil {
		return fmt.Errorf("encode grant record: %w", err)
	}
	if err := s.SaveGrants(GrantsAccount(cfg), string(payload)); err != nil {
		return fmt.Errorf("store grant record: %w", err)
	}
	return nil
}

// normalizeScopes returns the scopes sorted, without blanks or duplicates.
func normalizeScopes(scopes []string) []string {
	normalized := strings.Fields(strings.Join(scopes, " "))
	slices.Sort(normalized)
	return slices.Compact(normalized)
}

// TokenID identifies a refresh token without revealing it.
func TokenID(refreshToken string) string {
	return digest(refreshToken)[:tokenIDLength]
}

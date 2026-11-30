package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/zalando/go-keyring"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
	"github.com/winthrop-intelligence/winthrop-cli/internal/oauth"
	"github.com/winthrop-intelligence/winthrop-cli/internal/store"
)

// protectedScopes grant write access, which login does not give up without
// --force.
var protectedScopes = []string{"winad_write", "winad_verify"}

// downgradeGuard works out which access held by existing logins a new login
// would lose.
type downgradeGuard struct {
	app    app
	stderr io.Writer
	// cfg is the configuration of the new login.
	cfg config.Config
	// overrides are the login flags, to repeat in a suggested command.
	overrides config.Overrides
	// force lets the login go on without the login lock.
	force          bool
	warnedUnlocked bool
	// found holds what was learned by refreshing logins that the grant record
	// does not describe, by client ID.
	found map[string]finding
}

// finding is what refreshing a login showed. grant identifies the login that was
// left stored. Without an error, no scopes means that the login is dead.
type finding struct {
	grant store.Grant
	err   error
}

// errLoginChanged means that a login is not the one that was last looked at.
var errLoginChanged = errors.New("the stored login changed while it was being checked; retry")

// accessLoss is one reason to refuse a login.
type accessLoss struct {
	// clientID holds the access at risk. It is empty when the grant record
	// itself could not be read.
	clientID string
	// replaced means that the new login overwrites the one holding the access.
	replaced bool
	// held and lost are the scopes of the existing login and those among them
	// that the new login lacks. Both are empty when err is set.
	held []string
	lost []string
	// err says why the access at risk is unknown.
	err error
}

func (a app) newDowngradeGuard(stderr io.Writer, cfg config.Config, overrides config.Overrides, force bool) *downgradeGuard {
	return &downgradeGuard{
		app:       a,
		stderr:    stderr,
		cfg:       cfg,
		overrides: overrides,
		force:     force,
		found:     map[string]finding{},
	}
}

// lock takes the login lock. A login stops without it, unless forced, in which
// case it goes on with locked false.
func (g *downgradeGuard) lock() (unlock func(), locked bool, err error) {
	unlock, err = g.app.store.Lock()
	if err == nil {
		return unlock, true, nil
	}
	if !g.force {
		return nil, false, fmt.Errorf("login stopped, as the stored logins could not be locked; the new login was not saved: %w\nRetry when no other winthrop command is running. To go ahead without the lock, and without downgrade protection:\n  %s", err, forceCommand(g.overrides))
	}
	if !g.warnedUnlocked {
		g.warnedUnlocked = true
		fmt.Fprintf(g.stderr, "warning: --force: could not lock the stored logins, so a winthrop command running now may overwrite this login or its record: %v\n", err)
	}
	return func() {}, false, nil
}

// check returns what a login granting newScopes would lose, as assess does,
// after learning what it can about the existing logins. The assessment is made
// under the login lock, so that it does not see another command's refresh or
// login half saved.
func (g *downgradeGuard) check(ctx context.Context, newScopes []string) (losses []accessLoss, required []string, err error) {
	if err := g.learn(ctx); err != nil {
		return nil, nil, err
	}
	unlock, _, err := g.lock()
	if err != nil {
		return nil, nil, err
	}
	defer unlock()

	losses, required = g.assess(newScopes)
	return losses, required, nil
}

// commit saves a new login with save, provided it still loses nothing that it
// may not. The last check and everything save writes happen under the login
// lock, so no other command changes the stored logins in between. Anything that
// needs the network is learned before the lock is taken. refused describes the
// login, in case it is refused.
func (g *downgradeGuard) commit(ctx context.Context, refused refusal, save func() error) error {
	if err := g.learn(ctx); err != nil {
		return err
	}
	unlock, locked, err := g.lock()
	if err != nil {
		return err
	}
	defer unlock()

	if losses, required := g.assess(refused.granted); len(losses) > 0 {
		refused.losses, refused.required = losses, required
		if !g.force {
			return refused.afterAuthorization()
		}
		refused.warnForced(g.stderr)
	}
	if locked {
		// Listed first, so that a later login checks this one however far saving
		// gets.
		g.app.rememberClient(g.cfg)
	}
	return save()
}

// assess returns what a login granting newScopes would lose, and the protected
// scopes at stake: those a new login needs for no access to count as lost. It
// writes nothing and does not use the network.
func (g *downgradeGuard) assess(newScopes []string) (losses []accessLoss, required []string) {
	record, recordErr := store.LoadGrants(g.app.store, g.cfg)
	// Access that cannot be determined might include any protected scope.
	unknownMatters := len(without(protectedScopes, newScopes)) > 0

	var atStake []string
	if recordErr != nil {
		atStake = slices.Clone(protectedScopes)
		if unknownMatters {
			losses = append(losses, accessLoss{err: recordErr})
		}
	}
	for _, clientID := range g.candidates(record) {
		replaced := clientID == g.cfg.ClientID
		held, err := g.existingScopes(g.configFor(clientID), record[clientID])
		atStake = append(atStake, held...)
		if err != nil {
			atStake = append(atStake, protectedScopes...)
		}
		// Scopes that come with an error are unconfirmed. They are enough to
		// report a loss, but not to rule one out.
		switch lost := lostScopes(replaced, held, newScopes); {
		case len(lost) > 0:
			losses = append(losses, accessLoss{clientID: clientID, replaced: replaced, held: held, lost: lost})
		case err != nil && unknownMatters:
			losses = append(losses, accessLoss{clientID: clientID, replaced: replaced, err: err})
		}
	}
	return losses, intersect(protectedScopes, atStake)
}

// candidates returns the client IDs that may have a login, without duplicates:
// the target, the one used without flags, the config file's and those in the
// grant record. The settings are read afresh, as another login may have saved
// them meanwhile.
func (g *downgradeGuard) candidates(record store.Grants) []string {
	clientIDs := []string{g.cfg.ClientID}
	// Loading without flags can fail where loading with them did not, in which
	// case no command works without flags and there is no such client ID.
	if withoutFlags, err := config.Load(); err == nil {
		clientIDs = append(clientIDs, withoutFlags.ClientID)
	}
	if file, err := config.LoadFile(); err == nil {
		clientIDs = append(clientIDs, file.ClientID)
	}

	var candidates []string
	for _, clientID := range slices.Concat(clientIDs, slices.Sorted(maps.Keys(record))) {
		if clientID != "" && !slices.Contains(candidates, clientID) {
			candidates = append(candidates, clientID)
		}
	}
	return candidates
}

// configFor is the configuration of the existing login for clientID.
func (g *downgradeGuard) configFor(clientID string) config.Config {
	cfg := g.cfg
	cfg.ClientID = clientID
	return cfg
}

// existingScopes returns the scopes of the stored login for cfg.ClientID: those
// in the grant record if it describes that login, otherwise those found by
// refreshing it. There are none if there is no usable login. If the login cannot
// be read, the recorded scopes are returned along with the error, as there is no
// telling whether they are still its scopes.
func (g *downgradeGuard) existingScopes(cfg config.Config, recorded store.Grant) ([]string, error) {
	_, refreshToken, err := g.app.storedLogin(cfg)
	switch {
	case errors.Is(err, keyring.ErrNotFound):
		return nil, nil
	case err != nil:
		return recorded.Scopes, fmt.Errorf("read stored login: %w", err)
	case refreshToken == "":
		return nil, nil
	}
	if scopes, ok := g.knownScopes(cfg.ClientID, refreshToken, recorded); ok {
		return scopes, nil
	}
	if found, ok := g.found[cfg.ClientID]; ok && found.grant.Describes(refreshToken) {
		return nil, found.err
	}
	return nil, errLoginChanged
}

// knownScopes returns the scopes of the login that holds refreshToken, if the
// grant record or an earlier refresh tells them.
func (g *downgradeGuard) knownScopes(clientID string, refreshToken string, recorded store.Grant) ([]string, bool) {
	if len(recorded.Scopes) > 0 && recorded.Describes(refreshToken) {
		return recorded.Scopes, true
	}
	if found, ok := g.found[clientID]; ok && found.err == nil && found.grant.Describes(refreshToken) {
		return found.grant.Scopes, true
	}
	return nil, false
}

// learn refreshes the existing logins whose scopes are not known, including any
// that could not be learned before. It fails only for want of the login lock.
func (g *downgradeGuard) learn(ctx context.Context) error {
	// A record that cannot be read names no logins; assess reports it.
	record, _ := store.LoadGrants(g.app.store, g.cfg)
	for _, clientID := range g.candidates(record) {
		if err := g.learnScopes(ctx, g.configFor(clientID)); err != nil {
			return err
		}
	}
	return nil
}

// unknownLogin returns the stored login of cfg.ClientID if it has to be
// refreshed to learn its scopes.
func (g *downgradeGuard) unknownLogin(cfg config.Config) (account string, refreshToken string, ok bool) {
	account, refreshToken, err := g.app.storedLogin(cfg)
	if err != nil || refreshToken == "" {
		return "", "", false
	}
	record, _ := store.LoadGrants(g.app.store, cfg)
	if _, known := g.knownScopes(cfg.ClientID, refreshToken, record[cfg.ClientID]); known {
		return "", "", false
	}
	return account, refreshToken, true
}

// learnScopes learns the scopes of one login by refreshing it, if need be. What
// it learns is recorded at once, so that it is kept however this login ends.
func (g *downgradeGuard) learnScopes(ctx context.Context, cfg config.Config) error {
	// Most logins need nothing, which can be seen without the lock.
	if _, _, ok := g.unknownLogin(cfg); !ok {
		return nil
	}
	unlock, locked, err := g.lock()
	if err != nil {
		return err
	}
	// Another command may have refreshed or replaced the login meanwhile.
	account, refreshToken, ok := g.unknownLogin(cfg)
	if !ok {
		unlock()
		return nil
	}
	token, stored, err := g.app.refreshStoredLogin(ctx, cfg, account, refreshToken, locked)
	unlock()

	switch {
	case errors.Is(err, oauth.ErrInvalidGrant):
		g.found[cfg.ClientID] = finding{grant: store.NewGrant(refreshToken, nil)}
		return nil
	case token.AccessToken == "":
		g.found[cfg.ClientID] = finding{grant: store.NewGrant(refreshToken, nil), err: fmt.Errorf("refresh stored login: %w", err)}
		return nil
	case err != nil:
		fmt.Fprintf(g.stderr, "warning: refreshed the login for client ID %s but could not save it: %v\n", cfg.ClientID, err)
	case stored == "":
		// These tokens are not those of the login that is stored now.
		return nil
	}
	scopes := strings.Fields(token.Scope)
	if len(scopes) == 0 {
		info, err := oauth.Client{Config: cfg, HTTP: g.app.httpClient}.TokenInfo(ctx, token.AccessToken)
		if err != nil {
			g.found[cfg.ClientID] = finding{grant: store.NewGrant(stored, nil), err: fmt.Errorf("look up token scopes: %w", err)}
			return nil
		}
		scopes = info.Scopes
	}
	found := finding{grant: store.NewGrant(stored, scopes)}
	g.found[cfg.ClientID] = found
	g.app.rememberCurrentGrant(cfg, found.grant)
	return nil
}

// recordLogin saves what was granted to a login that succeeded. A failure never
// undoes the login. The caller holds the login lock.
func (g *downgradeGuard) recordLogin(refreshToken string, granted []string) {
	if err := store.RecordLoginGrant(g.app.store, g.cfg, store.NewGrant(refreshToken, granted)); err != nil {
		fmt.Fprintf(g.stderr, "warning: logged in, but could not record the granted scopes, so a later login may not be checked against them: %v\n", err)
	}
}

// lostScopes returns the scopes of an existing login that count as lost with a
// login granting newScopes. A login that is replaced and holds a protected scope
// may not lose anything. One that is kept only matters for its protected scopes.
func lostScopes(replaced bool, held []string, newScopes []string) []string {
	protected := intersect(protectedScopes, held)
	if len(protected) == 0 {
		return nil
	}
	if replaced {
		return without(held, newScopes)
	}
	return without(protected, newScopes)
}

// intersect returns the scopes that are also in other.
func intersect(scopes []string, other []string) []string {
	return without(scopes, without(scopes, other))
}

// without returns the scopes that are not in excluded.
func without(scopes []string, excluded []string) []string {
	return slices.DeleteFunc(slices.Clone(scopes), func(scope string) bool {
		return slices.Contains(excluded, scope)
	})
}

func sameScopes(a []string, b []string) bool {
	return len(without(a, b)) == 0 && len(without(b, a)) == 0
}

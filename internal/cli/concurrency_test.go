package cli

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
	"github.com/winthrop-intelligence/winthrop-cli/internal/oauth"
	"github.com/winthrop-intelligence/winthrop-cli/internal/store"
)

// These tests make a competing operation happen at a chosen point of a command,
// from a hook in the fake store or the test server.

const (
	lockedMessage     = "login stopped, as the stored logins could not be locked; the new login was not saved"
	notRefreshedError = "could not lock the stored login, so it was not refreshed"
)

// saveNewerLogin stores what a login of clientID saves, whatever the lock says,
// as an older version, which does not take it, does.
func (f *cliFixture) saveNewerLogin(clientID string, scopes string) {
	account := f.account(clientID)
	token := oauth.TokenResponse{AccessToken: "secret-newer-access", ExpiresIn: 3600}
	_ = f.store.SaveRefreshToken(account, "secret-newer-refresh")
	_ = (app{store: f.store}).saveAccessToken(account, token, "secret-newer-refresh", time.Now())
	_ = f.store.SetActiveAccount(store.ActiveKey(f.config(clientID)), account)
	grant := store.NewGrant("secret-newer-refresh", strings.Fields(scopes))
	_ = store.RecordGrant(f.store, f.config(clientID), grant)
}

// loginElsewhere is saveNewerLogin by a command that takes the lock, so it also
// shows that the lock is free at this point.
func (f *cliFixture) loginElsewhere(clientID string, scopes string) {
	unlock, err := f.store.Lock()
	if err != nil {
		f.t.Errorf("another command cannot take the lock: %v", err)
		return
	}
	defer unlock()
	f.saveNewerLogin(clientID, scopes)
}

// logoutElsewhere removes what a logout of clientID removes.
func (f *cliFixture) logoutElsewhere(clientID string) {
	_ = f.store.DeleteRefreshToken(f.account(clientID))
	_ = f.store.DeleteAccessToken(f.account(clientID))
	_ = f.store.ClearActiveAccount(store.ActiveKey(f.config(clientID)))
	_ = store.RemoveGrant(f.store, f.config(clientID))
}

func (f *cliFixture) assertNewerLogin(clientID string) {
	f.t.Helper()
	if got := f.storedRefreshToken(clientID); got != "secret-newer-refresh" {
		f.t.Fatalf("stored refresh token = %q, want that of the newer login", got)
	}
	cached := f.store.values["access:"+f.account(clientID)]
	if !strings.Contains(cached, "secret-newer-access") {
		f.t.Fatalf("cached access token = %q, want that of the newer login", cached)
	}
}

// useCommands are the commands that refresh a login when they have to.
var useCommands = [][]string{{"token"}, {"api", "/api/v1/users/me"}, {"whoami"}, {"doctor"}}

// newWriterFixture has a recorded write login for "writer", the configured
// client ID, which the next command has to refresh.
func newWriterFixture(t *testing.T) *cliFixture {
	t.Helper()
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.addRecordedLogin("writer", writeLogin)
	f.answerRefresh("writer", writeLogin)
	f.tokenInfo["secret-access-writer"] = strings.Fields(writeLogin)
	return f
}

func TestScopeLookupIsNotRecordedAgainstANewerLogin(t *testing.T) {
	for _, command := range []string{"whoami", "doctor"} {
		t.Run(command, func(t *testing.T) {
			f := newScopesFixture(t)
			f.tokenInfo["secret-cached-access"] = strings.Fields(readLogin)
			f.onTokenInfo = func() { f.loginElsewhere("client", writeLogin) }

			f.mustRun(command)

			f.assertGrants(scopesByClient{"client": {"offline_access", "winad_read", "winad_write"}})
		})
	}
}

// An older version saves the refresh token before the access token, so the
// cached one can still be that of the login before.
func TestScopeLookupIsNotRecordedAgainstALoginHalfSaved(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.addRecordedLogin("writer", readLogin)
	f.answerRefresh("writer", readLogin)
	f.mustRun("token")
	f.tokenInfo["secret-access-writer"] = strings.Fields(readLogin)
	record := f.rawGrants()
	f.onTokenInfo = func() {
		_ = f.store.SaveRefreshToken(f.account("writer"), "secret-newer-refresh")
	}

	f.mustRun("whoami")

	if f.rawGrants() != record {
		t.Fatalf("grant record = %q, want %q", f.rawGrants(), record)
	}
}

func TestLoginDropsTheEarlierAccessTokenBeforeSavingItsRefreshToken(t *testing.T) {
	f := newCLIFixture(t)
	f.mustRun("login")
	cached := "access:" + f.account(config.DefaultClientID)
	if f.store.values[cached] == "" {
		t.Fatal("first login cached no access token")
	}
	f.store.onSaveRefresh = func() {
		if got := f.store.values[cached]; got != "" {
			t.Errorf("access token of the earlier login is still cached: %q", got)
		}
	}

	f.mustRun("login")
}

func TestLoginDoesNotOverwriteWriteLoginSavedWhileFetchingTheUser(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.onMe = func() { f.loginElsewhere("writer", writeLogin) }

	result := f.run("login")

	if result.err == nil {
		t.Fatal("login succeeded, want refusal")
	}
	assertContains(t, result.err.Error(), refusedAfter, "loses: winad_write")
	f.assertNewerLogin("writer")
	f.assertGrants(scopesByClient{"writer": {"offline_access", "winad_read", "winad_write"}})
}

// The last check is made under the lock, so it sees whatever was saved while
// the login waited for it.
func TestLoginSeesWriteLoginSavedWhileItWaitedForTheLock(t *testing.T) {
	for name, clientID := range map[string]string{"same client": "reader", "other client": "writer"} {
		t.Run(name, func(t *testing.T) {
			f := newCLIFixture(t)
			t.Setenv(config.EnvClientID, "reader")
			f.onDeviceToken = func() {
				// The final check's lock is the next one taken.
				f.store.onLock = func() { f.loginElsewhere(clientID, writeLogin) }
			}

			result := f.run("login")

			if result.err == nil {
				t.Fatal("login succeeded, want refusal")
			}
			assertContains(t, result.err.Error(), refusedAfter, "client ID "+clientID, "winad_write")
			f.assertNewerLogin(clientID)
			f.assertGrants(scopesByClient{clientID: {"offline_access", "winad_read", "winad_write"}})
		})
	}
}

func TestNoOtherLoginIsSavedWhileOneIsBeingSaved(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.granted = writeLogin
	var other cliResult
	f.store.onSaveRefresh = func() {
		before := f.snapshot()
		other = f.run("login", "--client-id", "reader")
		f.assertUnchanged(before)
	}

	f.mustRun("login", "--scopes", writeLogin)

	if other.err == nil {
		t.Fatalf("competing login succeeded: %s", other.stdout)
	}
	assertContains(t, other.err.Error(), lockedMessage, "lock is held", "Retry")
	f.assertGrants(scopesByClient{"writer": {"offline_access", "winad_read", "winad_write"}})
}

// The config file is part of what a login saves under the lock.
func TestLoginSavesEverythingBeforeReleasingTheLock(t *testing.T) {
	f := newCLIFixture(t)
	var released []map[string]string
	f.store.onUnlock = func() { released = append(released, f.snapshot()) }

	f.mustRun("login", "--client-id", "reader")

	if len(released) != 2 {
		t.Fatalf("lock released %d times, want after each of the two checks", len(released))
	}
	f.assertUnchanged(released[1])
}

func TestEveryWriteOfLoginStateHoldsTheLock(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.addLogin("writer")
	f.addLogin("other")
	f.saveConfigFile(config.File{ClientID: "other"})
	f.answerRefresh("writer", writeLogin)
	f.answerRefresh("other", "")
	f.tokenInfo["secret-access-other"] = strings.Fields(readLogin)
	f.tokenInfo["secret-access-writer"] = strings.Fields(writeLogin)
	f.tokenInfo["secret-new-access"] = strings.Fields(writeLogin)
	f.granted = writeLogin
	f.store.requireLock = true

	for _, args := range [][]string{
		{"token"}, {"whoami"}, {"doctor"},
		{"login", "--scopes", writeLogin},
		{"whoami"}, {"logout"},
	} {
		f.mustRun(args...)
	}

	if len(f.store.unlockedWrites) != 0 {
		t.Fatalf("writes without the lock: %v", f.store.unlockedWrites)
	}
	if f.store.locked {
		t.Fatal("lock is still held")
	}
}

// Of the requests a command makes, only a refresh is made under the lock.
func TestLockIsFreeWhileWaitingForTheUserAndOtherRequests(t *testing.T) {
	f := newCLIFixture(t)
	f.saveConfigFile(config.File{ClientID: "legacy"})
	f.addLogin("legacy")
	f.answerRefresh("legacy", "")
	f.tokenInfo["secret-access-legacy"] = strings.Fields(readLogin)
	checked := map[string]bool{}
	free := func(point string) func() {
		return func() {
			checked[point] = true
			if f.store.locked {
				t.Errorf("lock is held during %s", point)
			}
		}
	}
	f.onDeviceToken = free("authorization")
	f.onMe = free("the user lookup")
	f.onTokenInfo = free("token info")
	f.onRefresh = func() {
		if !f.store.locked {
			t.Error("lock is free during a refresh")
		}
		checked["refresh"] = true
	}

	f.mustRun("login", "--client-id", "reader")

	if len(checked) != 4 {
		t.Fatalf("checked = %v", checked)
	}
}

// What a refresh by the check shows is recorded at once, so that interrupting
// the login while it waits for the user loses nothing.
func TestScopesLearnedByTheCheckAreRecordedBeforeAuthorization(t *testing.T) {
	f := newCLIFixture(t)
	f.saveConfigFile(config.File{ClientID: "legacy"})
	f.addLogin("legacy")
	f.answerRefresh("legacy", readLogin)
	waiting := ""
	f.onDeviceToken = func() { waiting = f.rawGrants() }

	f.mustRun("login", "--client-id", "reader")

	assertContains(t, waiting, `"legacy":{"scopes":["offline_access","winad_read"]`)
}

func TestCheckSeesAClientConfiguredDuringAuthorization(t *testing.T) {
	f := newCLIFixture(t)
	f.granted = readLogin
	f.answerRefresh("legacy", writeLogin)
	// Another command saves its client ID, but no grant record.
	f.onDeviceToken = func() {
		f.addLogin("legacy")
		f.saveConfigFile(config.File{ClientID: "legacy"})
	}

	result := f.run("login", "--client-id", "reader")

	if result.err == nil {
		t.Fatal("login succeeded, want refusal")
	}
	assertContains(t, result.err.Error(), refusedAfter, "client ID legacy holds winad_write")
}

// A login that changes between being refreshed and the last check, with nothing
// recorded about it, is unknown.
func TestLoginChangedAfterBeingLearnedIsUnknown(t *testing.T) {
	f := newCLIFixture(t)
	f.saveConfigFile(config.File{ClientID: "legacy"})
	f.addLogin("legacy")
	f.answerRefresh("legacy", readLogin)
	f.onDeviceToken = func() {
		// The final check's lock is the next one taken.
		f.store.onLock = func() {
			_ = f.store.SaveRefreshToken(f.account("legacy"), "secret-newer-refresh")
		}
	}

	result := f.run("login", "--client-id", "reader")

	if result.err == nil {
		t.Fatal("login succeeded, want refusal")
	}
	assertContains(t, result.err.Error(), refusedAfter, "client ID legacy are unknown", "changed while it was being checked; retry")
	if got := f.storedRefreshToken("reader"); got != "" {
		t.Fatalf("new refresh token was stored: %q", got)
	}
}

func TestRefreshDoesNotOverwriteALoginSavedMeanwhile(t *testing.T) {
	for _, args := range useCommands {
		t.Run(args[0], func(t *testing.T) {
			f := newCLIFixture(t)
			t.Setenv(config.EnvClientID, "writer")
			f.addRecordedLogin("writer", readLogin)
			f.answerRefresh("writer", readLogin)
			f.tokenInfo["secret-access-writer"] = strings.Fields(readLogin)
			f.onRefresh = func() { f.saveNewerLogin("writer", writeLogin) }

			f.mustRun(args...)

			f.assertNewerLogin("writer")
			f.assertGrants(scopesByClient{"writer": {"offline_access", "winad_read", "winad_write"}})
		})
	}
}

// The check refreshes logins too. Overwriting a newer write login with what it
// refreshed would let a read-only login through.
func TestLoginCheckDoesNotOverwriteALoginSavedMeanwhile(t *testing.T) {
	f := newCLIFixture(t)
	f.saveConfigFile(config.File{ClientID: "writer"})
	f.addLogin("writer")
	f.answerRefresh("writer", readLogin)
	f.onRefresh = func() { f.saveNewerLogin("writer", writeLogin) }

	result := f.run("login", "--client-id", "reader")

	assertRefusedBeforeAuthorization(f, nil, result, "client ID writer holds winad_write")
	f.assertNewerLogin("writer")
}

func TestLoginCannotBeSavedWhileACommandIsRefreshing(t *testing.T) {
	for _, args := range useCommands {
		t.Run(args[0], func(t *testing.T) {
			f := newWriterFixture(t)
			var other cliResult
			f.onRefresh = func() { other = f.run("login", "--scopes", allLogin) }
			f.granted = allLogin

			f.mustRun(args...)

			if other.err == nil {
				t.Fatalf("competing login succeeded: %s", other.stdout)
			}
			assertContains(t, other.err.Error(), lockedMessage)
			if got := f.storedRefreshToken("writer"); got != "secret-rotated-writer" {
				t.Fatalf("stored refresh token = %q", got)
			}
		})
	}
}

func TestCommandUsesTokenRefreshedWhileItWaitedForTheLock(t *testing.T) {
	f := newWriterFixture(t)
	f.store.onLock = func() { f.saveNewerLogin("writer", writeLogin) }

	result := f.mustRun("token")

	if result.stdout != "secret-newer-access\n" {
		t.Fatalf("stdout = %q", result.stdout)
	}
	if len(f.refreshed) != 0 {
		t.Fatalf("refreshed = %v, want none", f.refreshed)
	}
}

func TestRefreshDoesNotRestoreALoginRemovedMeanwhile(t *testing.T) {
	f := newWriterFixture(t)
	f.onRefresh = func() { f.logoutElsewhere("writer") }

	f.mustRun("token")

	if got := f.storedRefreshToken("writer"); got != "" {
		t.Fatalf("refresh token was restored: %q", got)
	}
	if got := f.store.values["access:"+f.account("writer")]; got != "" {
		t.Fatalf("access token was cached: %q", got)
	}
	f.assertGrants(scopesByClient{})
}

func TestRefreshWhoseRecheckFailsSavesTheRotatedToken(t *testing.T) {
	f := newWriterFixture(t)
	f.onRefresh = func() { f.store.refreshTokenErr = errors.New("keychain locked") }

	f.mustRun("token")

	f.store.refreshTokenErr = nil
	if got := f.storedRefreshToken("writer"); got != "secret-rotated-writer" {
		t.Fatalf("stored refresh token = %q", got)
	}
}

// Saving without the lock could overwrite a login saved meanwhile, so nothing
// is refreshed without it.
func TestCommandsDoNotRefreshWithoutTheLock(t *testing.T) {
	for _, args := range useCommands {
		t.Run(args[0], func(t *testing.T) {
			f := newWriterFixture(t)
			f.store.lockErr = errors.New("no locks here")
			before := f.snapshot()

			result := f.run(args...)

			if result.err == nil {
				t.Fatalf("command succeeded: %s", result.stdout)
			}
			output := result.stdout + result.stderr + result.err.Error()
			assertContains(t, output, notRefreshedError, "no locks here", "retry")
			if strings.Contains(output, "run winthrop login again") {
				t.Fatalf("output suggests logging in again: %s", output)
			}
			if len(f.refreshed) != 0 {
				t.Fatalf("refreshed = %v, want none", f.refreshed)
			}
			f.assertUnchanged(before)
		})
	}
}

func TestCommandsUseACachedTokenWithoutTheLock(t *testing.T) {
	for _, args := range useCommands {
		t.Run(args[0], func(t *testing.T) {
			f := newWriterFixture(t)
			f.mustRun("token")
			f.store.lockErr = errors.New("no locks here")
			before := f.snapshot()

			f.mustRun(args...)

			if len(f.refreshed) != 1 {
				t.Fatalf("refreshed = %v, want only the first", f.refreshed)
			}
			f.assertUnchanged(before)
		})
	}
}

// Another command's refresh saves a rotated token and then its record, both
// under the lock. The check before authorization must not take the record from
// before it and the token from after it for an unknown login.
func TestLoginCheckIsNotMisledByARefreshMeanwhile(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.addRecordedLogin("writer", writeLogin)
	rotations := 0
	var refreshElsewhere func()
	refreshElsewhere = func() {
		defer func() { f.store.afterGetGrants = refreshElsewhere }()
		unlock, err := f.store.Lock()
		if err != nil {
			return // A real refresh would wait until the lock is free.
		}
		defer unlock()
		rotations++
		token := fmt.Sprintf("secret-rotated-%d", rotations)
		_ = f.store.SaveRefreshToken(f.account("writer"), token)
		_ = store.RecordGrant(f.store, f.config("writer"), store.NewGrant(token, strings.Fields(writeLogin)))
	}
	f.store.afterGetGrants = refreshElsewhere

	f.mustRun("login", "--scopes", writeLogin)

	if rotations == 0 {
		t.Fatal("no refresh happened meanwhile")
	}
}

func TestLoginStopsWithoutTheLock(t *testing.T) {
	for name, flags := range map[string][]string{"unforced": nil, "forced": {"--force"}} {
		args := append([]string{"login", "--client-id", "reader"}, flags...)
		t.Run(name+" before refreshing an existing login", func(t *testing.T) {
			f := newCLIFixture(t)
			f.saveConfigFile(config.File{ClientID: "legacy"})
			f.addLogin("legacy")
			f.store.lockErr = errors.New("no locks here")
			before := f.snapshot()

			result := f.run(args...)

			if result.err == nil {
				t.Fatal("login succeeded, want error")
			}
			assertContains(t, result.err.Error(), lockedMessage, "no locks here", "Retry")
			if len(f.refreshed) != 0 || len(f.deviceRequests) != 0 {
				t.Fatalf("refreshed = %v, device requests = %v", f.refreshed, f.deviceRequests)
			}
			f.assertUnchanged(before)
		})
		t.Run(name+" before authorization", func(t *testing.T) {
			f := newCLIFixture(t)
			f.store.lockErr = errors.New("no locks here")
			before := f.snapshot()

			result := f.run(args...)

			if result.err == nil {
				t.Fatal("login succeeded, want error")
			}
			assertContains(t, result.err.Error(), lockedMessage, "no locks here")
			if len(f.deviceRequests) != 0 {
				t.Fatalf("device requests = %v", f.deviceRequests)
			}
			f.assertUnchanged(before)
		})
		t.Run(name+" before saving", func(t *testing.T) {
			f := newCLIFixture(t)
			f.onDeviceToken = func() { f.store.lockErr = errors.New("no locks here") }
			before := f.snapshot()

			result := f.run(args...)

			if result.err == nil {
				t.Fatal("login succeeded, want error")
			}
			assertContains(t, result.err.Error(), lockedMessage, "no locks here")
			if len(f.deviceRequests) != 1 {
				t.Fatalf("device requests = %v, want the login to have been authorized", f.deviceRequests)
			}
			if strings.Contains(result.stdout, "Logged in") || strings.Contains(result.stdout, "Saved") {
				t.Fatalf("stdout = %q", result.stdout)
			}
			f.assertUnchanged(before)
		})
	}
}

func TestLogoutStopsWithoutTheLock(t *testing.T) {
	f := newWriterFixture(t)
	f.store.lockErr = errors.New("no locks here")
	before := f.snapshot()

	result := f.run("logout")

	if result.err == nil || result.stdout != "" {
		t.Fatalf("error = %v, stdout = %q", result.err, result.stdout)
	}
	assertContains(t, result.err.Error(), "nothing was deleted", "retry", "no locks here")
	f.assertUnchanged(before)
}

func TestLogoutRemovesEverythingBeforeReleasingTheLock(t *testing.T) {
	f := newWriterFixture(t)
	var released []map[string]string
	f.store.onUnlock = func() { released = append(released, f.snapshot()) }

	f.mustRun("logout")

	if len(released) != 1 {
		t.Fatalf("lock released %d times, want once", len(released))
	}
	f.assertUnchanged(released[0])
}

func TestAPICommandReleasesTheLockBeforeItsRequest(t *testing.T) {
	f := newWriterFixture(t)
	requested := false
	f.onMe = func() {
		requested = true
		if f.store.locked {
			t.Error("lock is held during the API request")
		}
	}

	f.mustRun("api", "/api/v1/users/me")

	if !requested {
		t.Fatal("API was not requested")
	}
}

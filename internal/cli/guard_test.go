package cli

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
	"github.com/winthrop-intelligence/winthrop-cli/internal/oauth"
	"github.com/winthrop-intelligence/winthrop-cli/internal/store"
)

const (
	refusedBefore = "login refused before authorization"
	refusedAfter  = "login refused after authorization"
)

// assertRefusedBeforeAuthorization checks that a login was stopped before the
// device flow and changed nothing.
func assertRefusedBeforeAuthorization(f *cliFixture, before map[string]string, result cliResult, wants ...string) {
	f.t.Helper()
	if result.err == nil {
		f.t.Fatalf("login succeeded, want refusal\nstdout: %s", result.stdout)
	}
	assertContains(f.t, result.err.Error(), append(wants, refusedBefore, "To log in with write access:", "To downgrade on purpose:", "winthrop login --force")...)
	if len(f.deviceRequests) != 0 {
		f.t.Fatalf("device authorization was requested: %v", f.deviceRequests)
	}
	if result.stdout != "" {
		f.t.Fatalf("stdout = %q", result.stdout)
	}
	if before != nil {
		f.assertUnchanged(before)
	}
}

func TestLoginRefusesToReplaceWriteLoginWithFewerScopes(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.addRecordedLogin("writer", writeLogin)
	before := f.snapshot()

	result := f.run("login")

	assertRefusedBeforeAuthorization(f, before, result,
		"this login replaces the one for client ID writer and loses: winad_write",
		"Requested scopes: "+readLogin,
		`winthrop login --client-id writer --scopes "winad_read winad_write offline_access"`,
	)
}

// This is the bare shell: nothing is configured, so login targets the built-in
// client and would leave the write login unused.
func TestBareLoginRefusesWhenAnotherClientHoldsWriteAccess(t *testing.T) {
	f := newCLIFixture(t)
	f.addRecordedLogin("writer", writeLogin)
	before := f.snapshot()

	result := f.run("login")

	assertRefusedBeforeAuthorization(f, before, result,
		"the login for client ID writer holds winad_write",
		"that login is kept, but this login would not have that access",
		`winthrop login --client-id writer --scopes "winad_read winad_write offline_access"`,
	)
}

func TestLoginGuardRules(t *testing.T) {
	tests := []struct {
		name     string
		clientID string
		scopes   string
		existing map[string]string
		// want is part of the refusal, or "" if the login is allowed.
		want []string
	}{
		{name: "no existing login", clientID: "reader", scopes: readLogin},
		{name: "same client keeps everything", clientID: "writer", scopes: writeLogin, existing: map[string]string{"writer": writeLogin}},
		{name: "same client gains scopes", clientID: "writer", scopes: allLogin, existing: map[string]string{"writer": writeLogin}},
		{name: "same client without protected scopes may drop scopes", clientID: "reader", scopes: "offline_access", existing: map[string]string{"reader": readLogin}},
		{
			name: "same client with write may not drop read", clientID: "writer", scopes: "winad_write offline_access",
			existing: map[string]string{"writer": writeLogin},
			want:     []string{"loses: winad_read", `--scopes "winad_read winad_write offline_access"`},
		},
		{
			name: "same client may not drop verify", clientID: "writer", scopes: writeLogin,
			existing: map[string]string{"writer": allLogin},
			want:     []string{"loses: winad_verify", `--scopes "winad_read winad_write winad_verify offline_access"`},
		},
		{name: "other client only needs the protected scopes", clientID: "other", scopes: "winad_write offline_access", existing: map[string]string{"writer": writeLogin}},
		{name: "other read-only client does not matter", clientID: "reader", scopes: "offline_access", existing: map[string]string{"other": readLogin}},
		{
			name: "other client holds verify", clientID: "other", scopes: writeLogin,
			existing: map[string]string{"verifier": "winad_read winad_verify offline_access"},
			want:     []string{"client ID verifier holds winad_verify", `winthrop login --client-id verifier --scopes "winad_read winad_verify offline_access"`},
		},
		{
			name: "every holder is named", clientID: "reader", scopes: readLogin,
			existing: map[string]string{"first": writeLogin, "second": allLogin},
			want:     []string{"client ID first holds winad_write:", "client ID second holds winad_write winad_verify:", "--client-id first ", "--client-id second "},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newCLIFixture(t)
			t.Setenv(config.EnvClientID, tt.clientID)
			t.Setenv(config.EnvScopes, tt.scopes)
			for clientID, scopes := range tt.existing {
				f.addRecordedLogin(clientID, scopes)
			}
			before := f.snapshot()

			result := f.run("login")

			if tt.want != nil {
				assertRefusedBeforeAuthorization(f, before, result, tt.want...)
				return
			}
			if result.err != nil {
				t.Fatal(result.err)
			}
			if result.stderr != "" {
				t.Fatalf("stderr = %q", result.stderr)
			}
			if got := f.storedRefreshToken(tt.clientID); got != "secret-new-refresh" {
				t.Fatalf("stored refresh token = %q", got)
			}
			// No recorded login needed a refresh to be checked.
			if len(f.refreshed) != 0 {
				t.Fatalf("refreshed = %v", f.refreshed)
			}
		})
	}
}

func TestLoginIgnoresRecordedClientsWithoutStoredLogin(t *testing.T) {
	tests := map[string]func(f *cliFixture){
		"no active account": func(f *cliFixture) {
			delete(f.store.values, "active:"+store.ActiveKey(f.config("writer")))
		},
		"empty active account": func(f *cliFixture) {
			f.store.values["active:"+store.ActiveKey(f.config("writer"))] = ""
		},
		"no refresh token": func(f *cliFixture) {
			delete(f.store.values, "token:"+f.account("writer"))
		},
		"empty refresh token": func(f *cliFixture) {
			f.store.values["token:"+f.account("writer")] = ""
		},
	}
	for name, remove := range tests {
		t.Run(name, func(t *testing.T) {
			f := newCLIFixture(t)
			f.addRecordedLogin("writer", writeLogin)
			remove(f)

			f.mustRun("login")
		})
	}
}

func TestForcedLoginProceedsAndNamesLostAccess(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.addRecordedLogin("writer", writeLogin)
	f.addRecordedLogin("verifier", "winad_verify offline_access")
	f.granted = readLogin

	result := f.mustRun("login", "--force")

	assertContains(t, result.stderr,
		"warning: --force",
		"this login replaces the one for client ID writer and loses: winad_write",
		"the login for client ID verifier holds winad_verify",
	)
	if got := strings.Count(result.stderr, "warning: --force"); got != 1 {
		t.Fatalf("warnings = %d, want 1\n%s", got, result.stderr)
	}
	assertContains(t, result.stdout, "Logged in as:", "Scopes: "+readLogin)
	if got := f.storedRefreshToken("writer"); got != "secret-new-refresh" {
		t.Fatalf("stored refresh token = %q", got)
	}
	if got := f.storedRefreshToken("verifier"); got != "secret-refresh-verifier" {
		t.Fatalf("other refresh token = %q", got)
	}
	f.assertGrants(scopesByClient{
		"writer":   {"offline_access", "winad_read"},
		"verifier": {"offline_access", "winad_verify"},
	})
	if f.configFile() != "" {
		t.Fatalf("config file = %q", f.configFile())
	}
}

func TestForceWithoutAnythingToLoseDoesNotWarn(t *testing.T) {
	f := newCLIFixture(t)

	result := f.mustRun("login", "--force")

	if result.stderr != "" {
		t.Fatalf("stderr = %q", result.stderr)
	}
}

func TestLoginRefusesWhenServerGrantsLessThanRequested(t *testing.T) {
	f := newCLIFixture(t)
	f.addRecordedLogin("writer", writeLogin)
	f.granted = readLogin
	before := f.snapshot()

	result := f.run("login", "--client-id", "writer", "--scopes", writeLogin)

	if result.err == nil {
		t.Fatal("login succeeded, want refusal")
	}
	assertContains(t, result.err.Error(),
		refusedAfter,
		"the new login was not saved",
		"loses: winad_write",
		"Granted scopes: "+readLogin+" (requested: "+writeLogin+")",
		`winthrop login --force --client-id writer --scopes "winad_read winad_write offline_access"`,
	)
	if len(f.deviceRequests) != 1 {
		t.Fatalf("device requests = %d", len(f.deviceRequests))
	}
	if strings.Contains(result.stdout, "Logged in") || strings.Contains(result.stdout, "Saved") {
		t.Fatalf("stdout = %q", result.stdout)
	}
	f.assertUnchanged(before)

	forced := f.mustRun("login", "--force", "--client-id", "writer", "--scopes", writeLogin)
	assertContains(t, forced.stderr, "warning: --force", "loses: winad_write")
	assertContains(t, forced.stdout, "Scopes: "+readLogin)
	f.assertGrants(scopesByClient{"writer": {"offline_access", "winad_read"}})
	// The config file keeps what was asked for.
	assertContains(t, f.configFile(), `scopes = "`+writeLogin+`"`)
}

func TestLoginFallsBackToRequestedScopesWhenNoneAreReturned(t *testing.T) {
	f := newCLIFixture(t)
	f.addRecordedLogin("writer", writeLogin)
	t.Setenv(config.EnvClientID, "writer")
	t.Setenv(config.EnvScopes, writeLogin)
	f.granted = ""

	result := f.mustRun("login")

	assertContains(t, result.stdout, "Scopes: "+writeLogin)
	f.assertGrants(scopesByClient{"writer": {"offline_access", "winad_read", "winad_write"}})
}

func TestLoginRecordsGrantedScopes(t *testing.T) {
	f := newCLIFixture(t)
	f.granted = "winad_read offline_access extra"

	result := f.mustRun("login")

	assertContains(t, result.stdout, "Scopes: winad_read offline_access extra\n")
	f.assertGrants(scopesByClient{config.DefaultClientID: {"extra", "offline_access", "winad_read"}})
}

func TestLegacyWriteLoginIsRefreshedAndProtected(t *testing.T) {
	tests := []struct {
		name  string
		setup func(f *cliFixture) []string
	}{
		{name: "same client", setup: func(f *cliFixture) []string {
			f.t.Setenv(config.EnvClientID, "writer")
			return []string{"login"}
		}},
		{name: "client from environment", setup: func(f *cliFixture) []string {
			f.t.Setenv(config.EnvClientID, "writer")
			return []string{"login", "--client-id", "reader"}
		}},
		{name: "client from config file", setup: func(f *cliFixture) []string {
			f.saveConfigFile(config.File{ClientID: "writer"})
			return []string{"login", "--client-id", "reader"}
		}},
		{name: "client from config file behind environment", setup: func(f *cliFixture) []string {
			f.saveConfigFile(config.File{ClientID: "writer"})
			f.t.Setenv(config.EnvClientID, "reader")
			return []string{"login"}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newCLIFixture(t)
			args := tt.setup(f)
			f.addLogin("writer")
			f.answerRefresh("writer", writeLogin)
			configBefore := f.configFile()

			result := f.run(args...)

			assertRefusedBeforeAuthorization(f, nil, result, "client ID writer", "winad_write")
			// The refresh made by the check is kept, along with the scopes it
			// showed; nothing else changes.
			if got := f.storedRefreshToken("writer"); got != "secret-rotated-writer" {
				t.Fatalf("stored refresh token = %q", got)
			}
			assertContains(t, f.store.values["access:"+f.account("writer")], "secret-access-writer")
			if got := f.store.values["active:"+store.ActiveKey(f.config("writer"))]; got != f.account("writer") {
				t.Fatalf("active account = %q", got)
			}
			f.assertGrants(scopesByClient{"writer": {"offline_access", "winad_read", "winad_write"}})
			if f.configFile() != configBefore {
				t.Fatalf("config file = %q", f.configFile())
			}
			if len(f.refreshed) != 1 {
				t.Fatalf("refreshed = %v", f.refreshed)
			}
		})
	}
}

func TestDefaultClientLegacyLoginIsChecked(t *testing.T) {
	f := newCLIFixture(t)
	f.addLogin(config.DefaultClientID)
	f.answerRefresh(config.DefaultClientID, writeLogin)

	result := f.run("login", "--client-id", "reader")

	assertRefusedBeforeAuthorization(f, nil, result, "client ID "+config.DefaultClientID+" holds winad_write")
}

func TestLegacyLoginIsRefreshedOnceAndRecordedAfterLogin(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	t.Setenv(config.EnvScopes, writeLogin)
	f.addLogin("writer")
	f.addLogin(config.DefaultClientID)
	f.answerRefresh("writer", writeLogin)
	f.answerRefresh(config.DefaultClientID, readLogin)
	f.saveConfigFile(config.File{ClientID: config.DefaultClientID})
	f.granted = writeLogin

	result := f.mustRun("login")

	if result.stderr != "" {
		t.Fatalf("stderr = %q", result.stderr)
	}
	if len(f.refreshed) != 2 {
		t.Fatalf("refreshed = %v, want each legacy login once", f.refreshed)
	}
	f.assertGrants(scopesByClient{
		"writer":               {"offline_access", "winad_read", "winad_write"},
		config.DefaultClientID: {"offline_access", "winad_read"},
	})
	if got := f.storedRefreshToken("writer"); got != "secret-new-refresh" {
		t.Fatalf("stored refresh token = %q", got)
	}
}

func TestForcedLoginKeepsLegacyScopesOfReplacedLoginOutOfRecord(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.addLogin("writer")
	f.answerRefresh("writer", writeLogin)
	f.granted = readLogin

	result := f.mustRun("login", "--force")

	assertContains(t, result.stderr, "loses: winad_write")
	if len(f.refreshed) != 1 {
		t.Fatalf("refreshed = %v", f.refreshed)
	}
	f.assertGrants(scopesByClient{"writer": {"offline_access", "winad_read"}})
}

func TestLegacyLoginScopesComeFromTokenInfoWhenRefreshOmitsThem(t *testing.T) {
	f := newCLIFixture(t)
	f.addLogin("writer")
	t.Setenv(config.EnvClientID, "writer")
	f.answerRefresh("writer", "")
	f.tokenInfo["secret-access-writer"] = strings.Fields(writeLogin)

	result := f.run("login", "--client-id", "writer", "--scopes", readLogin)

	assertRefusedBeforeAuthorization(f, nil, result, "loses: winad_write")
	if f.tokenInfoCalls != 1 {
		t.Fatalf("token info calls = %d", f.tokenInfoCalls)
	}
}

func TestDeadLegacyLoginDoesNotBlockLogin(t *testing.T) {
	for _, clientID := range []string{"reader", "writer"} {
		t.Run("login as "+clientID, func(t *testing.T) {
			f := newCLIFixture(t)
			f.saveConfigFile(config.File{ClientID: "writer"})
			f.addLogin("writer")
			f.refreshErrors["secret-refresh-writer"] = "invalid_grant"

			result := f.mustRun("login", "--client-id", clientID)

			if result.stderr != "" {
				t.Fatalf("stderr = %q", result.stderr)
			}
			if len(f.refreshed) != 1 {
				t.Fatalf("refreshed = %v", f.refreshed)
			}
		})
	}
}

func TestUnknownLegacyScopesFailClosed(t *testing.T) {
	// Failures after which the check got as far as refreshing the login, which
	// lists it in the grant record.
	refreshes := []string{"refresh rejected", "token info rejected"}
	failures := map[string]func(f *cliFixture){
		"refresh rejected": func(f *cliFixture) {
			f.refreshErrors["secret-refresh-writer"] = "invalid_client"
		},
		"token info rejected": func(f *cliFixture) {
			f.answerRefresh("writer", "")
			// The second attempt presents the rotated token.
			f.refreshResponses["secret-rotated-writer"] = f.refreshResponses["secret-refresh-writer"]
		},
		"refresh token unreadable": func(f *cliFixture) {
			f.store.refreshTokenErr = errors.New("keychain locked")
		},
		"active account unreadable": func(f *cliFixture) {
			f.store.activeAccountErr = errors.New("keychain locked")
		},
	}
	for name, fail := range failures {
		for _, clientID := range []string{"reader", "writer"} {
			t.Run(name+" as "+clientID, func(t *testing.T) {
				f := newCLIFixture(t)
				f.saveConfigFile(config.File{ClientID: "writer"})
				f.addLogin("writer")
				fail(f)

				// Write access without verify might still lose something.
				for _, scopes := range []string{readLogin, writeLogin} {
					result := f.run("login", "--client-id", clientID, "--scopes", scopes)

					assertRefusedBeforeAuthorization(f, nil, result,
						"the scopes of the login for client ID writer are unknown",
						"To forget a login you no longer need: WINTHROP_CLIENT_ID=writer winthrop logout",
					)
					want := scopesByClient{}
					if slices.Contains(refreshes, name) {
						want["writer"] = []string{}
					}
					f.assertGrants(want)
				}
			})
		}
	}
}

func TestUnknownLegacyScopesAllowLoginWithEveryProtectedScope(t *testing.T) {
	f := newCLIFixture(t)
	f.saveConfigFile(config.File{ClientID: "writer"})
	f.addLogin("writer")
	f.refreshErrors["secret-refresh-writer"] = "temporarily_unavailable"
	f.granted = allLogin

	result := f.mustRun("login", "--client-id", "other", "--scopes", allLogin)

	if result.stderr != "" {
		t.Fatalf("stderr = %q", result.stderr)
	}
}

func TestForcedLoginWarnsAboutUnknownScopes(t *testing.T) {
	f := newCLIFixture(t)
	f.saveConfigFile(config.File{ClientID: "writer"})
	f.addLogin("writer")
	f.refreshErrors["secret-refresh-writer"] = "temporarily_unavailable"

	result := f.mustRun("login", "--force", "--client-id", "reader")

	assertContains(t, result.stderr, "warning: --force", "client ID writer are unknown", "temporarily_unavailable")
	f.assertGrants(scopesByClient{"reader": {"offline_access", "winad_read"}, "writer": {}})
}

func TestPostCheckRetriesUnknownScopes(t *testing.T) {
	f := newCLIFixture(t)
	f.saveConfigFile(config.File{ClientID: "writer"})
	f.addLogin("writer")
	f.refreshErrors["secret-refresh-writer"] = "temporarily_unavailable"
	// The requested scopes pass the first check despite the failure.
	f.granted = readLogin
	f.onDeviceToken = func() {
		delete(f.refreshErrors, "secret-refresh-writer")
		f.answerRefresh("writer", writeLogin)
	}

	result := f.run("login", "--client-id", "other", "--scopes", allLogin)

	if result.err == nil {
		t.Fatal("login succeeded, want refusal")
	}
	assertContains(t, result.err.Error(), refusedAfter, "client ID writer holds winad_write")
	if len(f.refreshed) != 2 {
		t.Fatalf("refreshed = %v", f.refreshed)
	}
	if got := f.storedRefreshToken("other"); got != "" {
		t.Fatalf("new refresh token was stored: %q", got)
	}
}

func TestPostCheckSeesLoginMadeDuringAuthorization(t *testing.T) {
	f := newCLIFixture(t)
	f.granted = readLogin
	f.onDeviceToken = func() { f.addRecordedLogin("writer", writeLogin) }

	result := f.run("login")

	if result.err == nil {
		t.Fatal("login succeeded, want refusal")
	}
	assertContains(t, result.err.Error(), refusedAfter, "client ID writer holds winad_write")
	if got := f.storedRefreshToken(config.DefaultClientID); got != "" {
		t.Fatalf("new refresh token was stored: %q", got)
	}
}

func TestRecordedScopesNewerThanTheCheckAreKept(t *testing.T) {
	f := newCLIFixture(t)
	f.saveConfigFile(config.File{ClientID: "other"})
	f.addLogin("other")
	f.answerRefresh("other", readLogin)
	f.granted = writeLogin
	// Another shell logs the other client in with write access meanwhile.
	f.onDeviceToken = func() { f.addRecordedLogin("other", writeLogin) }

	f.mustRun("login", "--client-id", "writer", "--scopes", writeLogin)

	f.assertGrants(scopesByClient{
		"other":  {"offline_access", "winad_read", "winad_write"},
		"writer": {"offline_access", "winad_read", "winad_write"},
	})
}

func TestLegacyRefreshThatCannotBeSavedStillCounts(t *testing.T) {
	f := newCLIFixture(t)
	f.saveConfigFile(config.File{ClientID: "writer"})
	f.addLogin("writer")
	f.answerRefresh("writer", writeLogin)
	f.store.saveRefreshErr = errors.New("keychain locked")

	result := f.run("login", "--client-id", "reader")

	assertRefusedBeforeAuthorization(f, nil, result, "client ID writer holds winad_write")
	assertContains(t, result.stderr, "warning: refreshed the login for client ID writer but could not save it", "keychain locked")
}

func TestUnusableGrantRecordFailsClosed(t *testing.T) {
	broken := map[string]func(f *cliFixture){
		"unparseable": func(f *cliFixture) {
			f.store.values[store.GrantsAccount(f.config(""))] = "not json"
		},
		"unreadable": func(f *cliFixture) {
			f.store.grantsReadErr = errors.New("keychain locked")
		},
	}
	for name, breakRecord := range broken {
		t.Run(name, func(t *testing.T) {
			f := newCLIFixture(t)
			breakRecord(f)
			before := f.snapshot()

			for _, scopes := range []string{readLogin, writeLogin} {
				result := f.run("login", "--scopes", scopes)

				assertRefusedBeforeAuthorization(f, before, result,
					"an existing login may hold write access, but this cannot be checked",
					"grant record",
					`winthrop login --client-id <id> --scopes "winad_read winad_write winad_verify offline_access"`,
				)
			}
		})
	}
}

func TestLoginReplacesUnparseableGrantRecord(t *testing.T) {
	tests := map[string]struct {
		args    []string
		granted string
		want    []string
	}{
		"forced":                {args: []string{"login", "--force"}, granted: readLogin, want: []string{"offline_access", "winad_read"}},
		"every protected scope": {args: []string{"login", "--scopes", allLogin}, granted: allLogin, want: []string{"offline_access", "winad_read", "winad_verify", "winad_write"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newCLIFixture(t)
			f.store.values[store.GrantsAccount(f.config(""))] = "not json"
			f.granted = tt.granted

			f.mustRun(tt.args...)

			f.assertGrants(scopesByClient{config.DefaultClientID: tt.want})
		})
	}
}

func TestLoginLeavesUnreadableGrantRecordAlone(t *testing.T) {
	f := newCLIFixture(t)
	f.addRecordedLogin("writer", writeLogin)
	record := f.rawGrants()
	f.store.grantsReadErr = errors.New("keychain locked")
	f.granted = readLogin

	result := f.mustRun("login", "--force")

	assertContains(t, result.stderr, "warning: --force", "warning: logged in, but could not record the granted scopes", "keychain locked")
	if f.rawGrants() != record {
		t.Fatalf("grant record = %q, want %q", f.rawGrants(), record)
	}
}

func TestLoginSucceedsWhenGrantRecordCannotBeWritten(t *testing.T) {
	f := newCLIFixture(t)
	f.store.grantsWriteErr = errors.New("keychain full")

	result := f.mustRun("login")

	assertContains(t, result.stdout, "Logged in as:")
	assertContains(t, result.stderr, "could not record the granted scopes", "keychain full")
}

func TestUnreadableLoginFallsBackToItsRecord(t *testing.T) {
	f := newCLIFixture(t)
	f.addRecordedLogin("writer", writeLogin)
	f.store.refreshTokenErr = errors.New("keychain locked")

	result := f.run("login")

	assertRefusedBeforeAuthorization(f, nil, result, "client ID writer holds winad_write")
	if strings.Contains(result.err.Error(), "unknown") {
		t.Fatalf("error = %q", result.err)
	}
}

func TestRefusalDoesNotRepeatTokensFromFailedRefresh(t *testing.T) {
	f := newCLIFixture(t)
	f.saveConfigFile(config.File{ClientID: "writer"})
	f.addLogin("writer")
	// A response without an access token, so the refresh counts as failed.
	f.refreshResponses["secret-refresh-writer"] = oauth.TokenResponse{RefreshToken: "secret-rotated-writer"}

	result := f.run("login", "--client-id", "reader")

	assertRefusedBeforeAuthorization(f, nil, result, "client ID writer are unknown", "token response missing access_token")
}

func TestLostScopes(t *testing.T) {
	tests := []struct {
		name     string
		replaced bool
		held     string
		new      string
		want     string
	}{
		{name: "nothing held", replaced: true, new: readLogin},
		{name: "replaced without protected", replaced: true, held: readLogin},
		{name: "replaced loses all it lacks", replaced: true, held: allLogin, new: readLogin, want: "winad_write winad_verify"},
		{name: "replaced loses unprotected too", replaced: true, held: writeLogin, new: "winad_write", want: "winad_read offline_access"},
		{name: "kept loses only protected", held: allLogin, new: "winad_verify", want: "winad_write"},
		{name: "kept and covered", held: writeLogin, new: "winad_write"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := strings.Join(lostScopes(tt.replaced, strings.Fields(tt.held), strings.Fields(tt.new)), " ")
			if got != tt.want {
				t.Fatalf("lostScopes() = %q, want %q", got, tt.want)
			}
		})
	}
}

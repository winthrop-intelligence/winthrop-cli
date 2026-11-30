package cli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
	"github.com/winthrop-intelligence/winthrop-cli/internal/oauth"
)

// A bare login knows nothing of the client IDs that other shells use, except
// what the grant record says. So the record has to list every login that has
// been touched, whether or not its scopes could be learned.

// newLegacyWriterFixture has a login for "writer", the configured client ID,
// made before there were grant records. It refreshes without being told its
// scopes.
func newLegacyWriterFixture(t *testing.T) *cliFixture {
	t.Helper()
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.addLogin("writer")
	f.answerRefresh("writer", "")
	return f
}

// assertBareLoginFindsWriter checks that a login from a shell without settings,
// made once the server answers properly again, is refused for what the writer
// login holds.
func assertBareLoginFindsWriter(t *testing.T, f *cliFixture) {
	t.Helper()
	unsetEnv(t, config.EnvClientID)
	delete(f.refreshErrors, "secret-refresh-writer")
	f.store.saveRefreshErr, f.store.saveAccessErr = nil, nil
	token := oauth.TokenResponse{
		AccessToken: "secret-access-writer", RefreshToken: "secret-rotated-writer", ExpiresIn: 3600, Scope: writeLogin,
	}
	f.refreshResponses["secret-refresh-writer"] = token
	f.refreshResponses["secret-rotated-writer"] = token

	result := f.run("login")

	assertRefusedBeforeAuthorization(f, nil, result, "client ID writer holds winad_write")
}

func TestRefreshWithoutScopeListsLegacyLogin(t *testing.T) {
	for _, args := range useCommands {
		t.Run(args[0], func(t *testing.T) {
			f := newLegacyWriterFixture(t)

			f.mustRun(args...)

			f.assertGrants(scopesByClient{"writer": {}})
			assertBareLoginFindsWriter(t, f)
		})
	}
}

func TestLegacyLoginIsListedWhenItsRefreshGoesWrong(t *testing.T) {
	failures := map[string]func(f *cliFixture){
		"refresh fails": func(f *cliFixture) {
			f.refreshErrors["secret-refresh-writer"] = "temporarily_unavailable"
		},
		"rotated token cannot be saved": func(f *cliFixture) {
			f.store.saveRefreshErr = errors.New("keychain locked")
		},
		"access token cannot be cached": func(f *cliFixture) {
			f.store.saveAccessErr = errors.New("keychain full")
		},
	}
	for name, fail := range failures {
		t.Run(name, func(t *testing.T) {
			f := newLegacyWriterFixture(t)
			fail(f)

			if result := f.run("token"); result.err == nil {
				t.Fatal("token succeeded, want error")
			}

			assertBareLoginFindsWriter(t, f)
		})
	}
}

// The check that refuses a login is the only thing to have seen the other login.
func TestRefusalForUnknownScopesProtectsTheNextBareLogin(t *testing.T) {
	failures := map[string]func(f *cliFixture){
		"refresh fails": func(f *cliFixture) {
			f.refreshErrors["secret-refresh-writer"] = "temporarily_unavailable"
		},
		"no scopes to be had": func(f *cliFixture) {},
	}
	for name, fail := range failures {
		t.Run(name, func(t *testing.T) {
			f := newLegacyWriterFixture(t)
			fail(f)
			assertRefusedBeforeAuthorization(f, nil, f.run("login"), "client ID writer are unknown")

			assertBareLoginFindsWriter(t, f)
		})
	}
}

// With a cached access token nothing is refreshed, but whoami and doctor have
// still used the login.
func TestFailedScopeLookupListsLegacyLogin(t *testing.T) {
	for _, command := range []string{"whoami", "doctor"} {
		t.Run(command, func(t *testing.T) {
			f := newLegacyWriterFixture(t)
			cached := cachedTokenPayload(t, "secret-cached-access", time.Now().Add(time.Hour))
			if err := f.store.SaveAccessToken(f.account("writer"), cached); err != nil {
				t.Fatal(err)
			}

			f.mustRun(command)

			f.assertGrants(scopesByClient{"writer": {}})
			assertBareLoginFindsWriter(t, f)
		})
	}
}

// A server may leave the scopes out of its response when none were requested.
func TestLoginWithUnknownScopesIsListed(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	t.Setenv(config.EnvScopes, "")

	f.mustRun("login")

	f.assertGrants(scopesByClient{"writer": {}})
	unsetEnv(t, config.EnvClientID)
	unsetEnv(t, config.EnvScopes)
	f.deviceRequests = nil
	f.refreshResponses["secret-new-refresh"] = oauth.TokenResponse{
		AccessToken: "secret-access-writer", RefreshToken: "secret-rotated-writer", ExpiresIn: 3600, Scope: writeLogin,
	}
	assertRefusedBeforeAuthorization(f, nil, f.run("login"), "client ID writer holds winad_write")
}

// A login interrupted once it is in use must already be listed.
func TestLoginIsListedBeforeItIsMadeActive(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.granted = writeLogin
	atActivation := ""
	f.store.onSetActive = func() { atActivation = f.rawGrants() }

	f.mustRun("login")

	if !strings.Contains(atActivation, `"writer":`) {
		t.Fatalf("grant record when the login was made active = %q", atActivation)
	}
	f.assertGrants(scopesByClient{"writer": {"offline_access", "winad_read", "winad_write"}})
}

package cli

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
	"github.com/winthrop-intelligence/winthrop-cli/internal/oauth"
	"github.com/winthrop-intelligence/winthrop-cli/internal/store"
)

// newScopesFixture has a login for "client" without a grant record, and a cached
// access token that names that login.
func newScopesFixture(t *testing.T) *cliFixture {
	t.Helper()
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "client")
	f.addLogin("client")
	token := oauth.TokenResponse{AccessToken: "secret-cached-access", ExpiresIn: 3600}
	if err := (app{store: f.store}).saveAccessToken(f.account("client"), token, "secret-refresh-client", time.Now()); err != nil {
		t.Fatal(err)
	}
	return f
}

func writeGrant() scopesByClient {
	return scopesByClient{"client": {"offline_access", "winad_read", "winad_verify", "winad_write"}}
}

func TestWhoamiShowsScopesAndBackfillsGrant(t *testing.T) {
	f := newScopesFixture(t)
	f.tokenInfo["secret-cached-access"] = strings.Fields(allLogin)

	result := f.mustRun("whoami")

	if want := "id=subject\nScopes: " + allLogin + "\n"; result.stdout != want {
		t.Fatalf("stdout = %q, want %q", result.stdout, want)
	}
	f.assertGrants(writeGrant())

	// An unchanged record is not written again.
	f.mustRun("whoami")
	if f.store.grantsWrites != 1 {
		t.Fatalf("grant writes = %d, want 1", f.store.grantsWrites)
	}
}

func TestWhoamiJSONIncludesScopes(t *testing.T) {
	f := newScopesFixture(t)
	f.tokenInfo["secret-cached-access"] = strings.Fields(writeLogin)

	got := decodeJSONObject(t, []byte(f.mustRun("--json", "whoami").stdout))

	scopes, ok := got["scopes"].([]any)
	if !ok {
		t.Fatalf("scopes = %#v", got["scopes"])
	}
	if want := strings.Fields(writeLogin); !reflect.DeepEqual(jsonStringSlice(t, scopes), want) {
		t.Fatalf("scopes = %#v, want %#v", scopes, want)
	}
	if _, ok := got["scopes_error"]; ok {
		t.Fatalf("output = %#v", got)
	}
}

func TestWhoamiSucceedsWhenScopesAreUnavailable(t *testing.T) {
	f := newScopesFixture(t)

	text := f.mustRun("whoami")
	if want := "id=subject\nScopes: unavailable (invalid_token)\n"; text.stdout != want {
		t.Fatalf("stdout = %q, want %q", text.stdout, want)
	}

	got := decodeJSONObject(t, []byte(f.mustRun("--json", "whoami").stdout))
	if got["scopes_error"] != "invalid_token" {
		t.Fatalf("scopes_error = %#v", got["scopes_error"])
	}
	if _, ok := got["scopes"]; ok {
		t.Fatalf("output = %#v", got)
	}
	f.assertGrants(scopesByClient{"client": {}})
}

func TestDoctorShowsScopesAndBackfillsGrant(t *testing.T) {
	f := newScopesFixture(t)
	f.tokenInfo["secret-cached-access"] = strings.Fields(allLogin)

	text := f.mustRun("doctor")

	assertContains(t, text.stdout, "token refresh: ok\nscopes: "+allLogin+"\n")
	f.assertGrants(writeGrant())

	got := decodeJSONObject(t, []byte(f.mustRun("--json", "doctor").stdout))
	checks, ok := got["checks"].([]any)
	if !ok {
		t.Fatalf("checks = %#v", got["checks"])
	}
	check := findJSONDoctorCheck(checks, "scopes")
	want := map[string]any{"name": "scopes", "status": "ok", "detail": allLogin, "message": "scopes: " + allLogin}
	if !reflect.DeepEqual(check, want) {
		t.Fatalf("scopes check = %#v, want %#v", check, want)
	}
}

func TestDoctorPassesWhenScopesAreUnavailable(t *testing.T) {
	f := newScopesFixture(t)

	text := f.mustRun("doctor")
	assertContains(t, text.stdout, "scopes: unavailable (invalid_token)\n")

	got := decodeJSONObject(t, []byte(f.mustRun("--json", "doctor").stdout))
	if got["ok"] != true {
		t.Fatalf("ok = %#v", got["ok"])
	}
	checks, ok := got["checks"].([]any)
	if !ok {
		t.Fatalf("checks = %#v", got["checks"])
	}
	check := findJSONDoctorCheck(checks, "scopes")
	if check == nil || check["status"] != "ok" || check["detail"] != "unavailable" {
		t.Fatalf("scopes check = %#v", check)
	}
	assertContains(t, check["message"].(string), "invalid_token")
}

func TestDoctorSkipsScopesWithoutToken(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "client")
	f.addLogin("client")
	f.refreshErrors["secret-refresh-client"] = "invalid_grant"

	result := f.run("doctor")

	if result.err == nil {
		t.Fatal("expected failure")
	}
	if strings.Contains(result.stdout, "scopes") || f.tokenInfoCalls != 0 {
		t.Fatalf("stdout = %q, token info calls = %d", result.stdout, f.tokenInfoCalls)
	}
}

func TestDoctorPointsAtConfigFileWhenConfigIsInvalid(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "")
	path, err := config.FilePath()
	if err != nil {
		t.Fatal(err)
	}

	result := f.run("doctor")

	assertContains(t, result.stdout, "config: FAIL", "fix: ", "the config file "+path)
}

func TestScopeLookupLeavesUnusableGrantRecordAlone(t *testing.T) {
	for _, command := range []string{"whoami", "doctor"} {
		t.Run(command, func(t *testing.T) {
			f := newScopesFixture(t)
			f.tokenInfo["secret-cached-access"] = strings.Fields(writeLogin)
			f.store.values[store.GrantsAccount(f.config(""))] = "not json"

			result := f.mustRun(command)

			if result.stderr != "" {
				t.Fatalf("stderr = %q", result.stderr)
			}
			if f.rawGrants() != "not json" {
				t.Fatalf("grant record = %q", f.rawGrants())
			}
		})
	}
}

func TestTokenRefreshUpdatesGrantRecord(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "client")
	f.addLogin("client")
	f.answerRefresh("client", allLogin)

	result := f.mustRun("token")

	if result.stdout != "secret-access-client\n" || result.stderr != "" {
		t.Fatalf("stdout = %q, stderr = %q", result.stdout, result.stderr)
	}
	f.assertGrants(writeGrant())
}

func TestTokenRefreshIgnoresGrantRecordProblems(t *testing.T) {
	problems := map[string]func(f *cliFixture){
		"unparseable": func(f *cliFixture) {
			f.store.values[store.GrantsAccount(f.config(""))] = "not json"
		},
		"unreadable": func(f *cliFixture) { f.store.grantsReadErr = errors.New("keychain locked") },
		"unwritable": func(f *cliFixture) { f.store.grantsWriteErr = errors.New("keychain full") },
	}
	for name, problem := range problems {
		t.Run(name, func(t *testing.T) {
			f := newCLIFixture(t)
			t.Setenv(config.EnvClientID, "client")
			f.addLogin("client")
			f.answerRefresh("client", writeLogin)
			problem(f)
			record := f.rawGrants()

			result := f.mustRun("token")

			if result.stdout != "secret-access-client\n" || result.stderr != "" {
				t.Fatalf("stdout = %q, stderr = %q", result.stdout, result.stderr)
			}
			if f.rawGrants() != record {
				t.Fatalf("grant record = %q, want %q", f.rawGrants(), record)
			}
		})
	}
}

// A cached access token from an older version names no login. The refresh that
// replaces it does, so the scopes can be recorded then, even if the refresh
// response leaves them out.
func TestScopeLookupAfterARefreshBackfillsALegacyLogin(t *testing.T) {
	for _, command := range []string{"whoami", "doctor"} {
		t.Run(command, func(t *testing.T) {
			f := newCLIFixture(t)
			t.Setenv(config.EnvClientID, "client")
			f.addLogin("client")
			expired := cachedTokenPayload(t, "secret-old-access", time.Now().Add(-time.Hour))
			if err := f.store.SaveAccessToken(f.account("client"), expired); err != nil {
				t.Fatal(err)
			}
			f.answerRefresh("client", "")
			f.tokenInfo["secret-access-client"] = strings.Fields(allLogin)

			f.mustRun(command)

			f.assertGrants(writeGrant())
		})
	}
}

// A login made before grants were recorded is protected across client IDs once
// it has been used.
func TestUsingLegacyLoginProtectsItFromBareLogin(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.addLogin("writer")
	f.answerRefresh("writer", writeLogin)
	f.mustRun("token")

	unsetEnv(t, config.EnvClientID)
	result := f.run("login")

	assertRefusedBeforeAuthorization(f, nil, result, "client ID writer holds winad_write")
}

func TestLogoutRemovesOnlyItsGrant(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.addRecordedLogin("writer", writeLogin)
	f.addRecordedLogin("other", readLogin)

	result := f.mustRun("logout")

	if result.stdout != "Logged out.\n" || result.stderr != "" {
		t.Fatalf("stdout = %q, stderr = %q", result.stdout, result.stderr)
	}
	f.assertGrants(scopesByClient{"other": {"offline_access", "winad_read"}})

	// Giving up the write login also lifts its protection.
	unsetEnv(t, config.EnvClientID)
	f.mustRun("login")
}

func TestLogoutRemovesGrantWithoutStoredLogin(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.recordGrant("writer", writeLogin)

	f.mustRun("logout")

	f.assertGrants(scopesByClient{})
}

func TestLogoutSucceedsWhenGrantRecordIsUnusable(t *testing.T) {
	f := newScopesFixture(t)
	f.store.values[store.GrantsAccount(f.config(""))] = "not json"

	result := f.mustRun("--json", "logout")

	if got := decodeJSONObject(t, []byte(result.stdout)); got["logged_out"] != true {
		t.Fatalf("stdout = %q", result.stdout)
	}
	assertContains(t, result.stderr, "warning: logged out, but could not update the grant record")
	if f.rawGrants() != "not json" {
		t.Fatalf("grant record = %q", f.rawGrants())
	}
	if got := f.storedRefreshToken("client"); got != "" {
		t.Fatalf("refresh token still stored: %q", got)
	}
}

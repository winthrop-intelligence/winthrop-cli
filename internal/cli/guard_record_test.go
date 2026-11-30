package cli

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
	"github.com/winthrop-intelligence/winthrop-cli/internal/oauth"
	"github.com/winthrop-intelligence/winthrop-cli/internal/store"
)

// The record says read-only, but saving it failed when the same client later
// logged in with write access.
func TestRecordLeftBehindByFailedSaveIsNotTrusted(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.mustRun("login")
	f.store.grantsWriteErr = errors.New("keychain full")
	f.granted = writeLogin
	// Every login gets its own refresh token.
	f.newRefreshToken = "secret-write-refresh"
	t.Setenv(config.EnvScopes, writeLogin)
	f.mustRun("login")
	f.store.grantsWriteErr = nil
	f.refreshResponses["secret-write-refresh"] = oauth.TokenResponse{
		AccessToken: "secret-access", RefreshToken: "secret-rotated", ExpiresIn: 3600, Scope: writeLogin,
	}
	unsetEnv(t, config.EnvClientID)
	unsetEnv(t, config.EnvScopes)
	f.granted = readLogin

	result := f.run("login")

	if result.err == nil {
		t.Fatal("login succeeded, want refusal")
	}
	assertContains(t, result.err.Error(), refusedBefore, "client ID writer holds winad_write")
}

// An older version saves the refresh token before the access token. Should the
// second save never happen, the cached token, which names no login, is still
// that of the login before.
func TestScopesOfAnUnboundCachedTokenAreNotRecorded(t *testing.T) {
	for _, command := range []string{"whoami", "doctor"} {
		t.Run(command, func(t *testing.T) {
			f := newCLIFixture(t)
			t.Setenv(config.EnvClientID, "writer")
			// The stored refresh token is that of a newer write login.
			f.addLogin("writer")
			stale := cachedTokenPayload(t, "secret-old-access", time.Now().Add(time.Hour))
			if err := f.store.SaveAccessToken(f.account("writer"), stale); err != nil {
				t.Fatal(err)
			}
			f.tokenInfo["secret-old-access"] = strings.Fields(readLogin)
			f.answerRefresh("writer", writeLogin)

			result := f.mustRun(command)

			// The command still shows what the token in use carries.
			assertContains(t, result.stdout, readLogin)
			f.assertGrants(scopesByClient{"writer": {}})

			login := f.run("login")

			assertRefusedBeforeAuthorization(f, nil, login, "this login replaces the one for client ID writer and loses: winad_write")
			if got := f.storedRefreshToken("writer"); got != "secret-rotated-writer" {
				t.Fatalf("stored refresh token = %q, want the write login kept", got)
			}
		})
	}
}

// replaceLogin stores another login for clientID without touching the grant
// record, as an older version does.
func (f *cliFixture) replaceLogin(clientID string, scopes string) {
	f.t.Helper()
	f.store.values["token:"+f.account(clientID)] = "secret-replaced-" + clientID
	f.refreshResponses["secret-replaced-"+clientID] = oauth.TokenResponse{
		AccessToken: "secret-access-" + clientID, RefreshToken: "secret-rotated-" + clientID, ExpiresIn: 3600, Scope: scopes,
	}
}

func TestLoginChangedWithoutRecordUpdateIsRefreshed(t *testing.T) {
	for name, clientID := range map[string]string{"same client": "writer", "other client": "reader"} {
		t.Run(name, func(t *testing.T) {
			f := newCLIFixture(t)
			t.Setenv(config.EnvClientID, clientID)
			f.addRecordedLogin("writer", readLogin)
			f.replaceLogin("writer", writeLogin)

			result := f.run("login")

			assertRefusedBeforeAuthorization(f, nil, result, "client ID writer", "winad_write")
			if len(f.refreshed) != 1 {
				t.Fatalf("refreshed = %v", f.refreshed)
			}
			f.assertGrants(scopesByClient{"writer": {"offline_access", "winad_read", "winad_write"}})

			// The record now describes the login, so it needs no second refresh.
			assertRefusedBeforeAuthorization(f, f.snapshot(), f.run("login"), "client ID writer", "winad_write")
			if len(f.refreshed) != 1 {
				t.Fatalf("refreshed = %v", f.refreshed)
			}
		})
	}
}

func TestOutdatedRecordIsNoRecord(t *testing.T) {
	t.Run("refresh fails", func(t *testing.T) {
		f := newCLIFixture(t)
		f.addRecordedLogin("writer", readLogin)
		f.replaceLogin("writer", writeLogin)
		f.refreshErrors["secret-replaced-writer"] = "temporarily_unavailable"
		before := f.snapshot()

		result := f.run("login")

		assertRefusedBeforeAuthorization(f, before, result, "client ID writer are unknown")
	})
	t.Run("login is dead", func(t *testing.T) {
		f := newCLIFixture(t)
		f.addRecordedLogin("writer", writeLogin)
		f.replaceLogin("writer", writeLogin)
		f.refreshErrors["secret-replaced-writer"] = "invalid_grant"

		result := f.mustRun("login")

		if result.stderr != "" {
			t.Fatalf("stderr = %q", result.stderr)
		}
	})
	t.Run("login is now read-only", func(t *testing.T) {
		f := newCLIFixture(t)
		f.addRecordedLogin("writer", writeLogin)
		f.replaceLogin("writer", readLogin)

		f.mustRun("login")

		f.assertGrants(scopesByClient{
			"writer":               {"offline_access", "winad_read"},
			config.DefaultClientID: {"offline_access", "winad_read"},
		})
	})
}

// A record cannot be matched to a login that cannot be read, so it may show
// that access is at risk but not that none is.
func TestUnreadableLoginWithReadOnlyRecordIsUnknown(t *testing.T) {
	f := newCLIFixture(t)
	f.addRecordedLogin("writer", readLogin)
	f.store.refreshTokenErr = errors.New("keychain locked")
	before := f.snapshot()

	result := f.run("login")

	assertRefusedBeforeAuthorization(f, before, result, "client ID writer are unknown", "keychain locked")
}

func TestRefreshKeepsRecordDescribingTheLogin(t *testing.T) {
	for name, scopes := range map[string]string{"with scope": writeLogin, "without scope": ""} {
		t.Run(name, func(t *testing.T) {
			f := newCLIFixture(t)
			t.Setenv(config.EnvClientID, "writer")
			f.addRecordedLogin("writer", writeLogin)
			f.answerRefresh("writer", scopes)

			f.mustRun("token")

			f.assertGrants(scopesByClient{"writer": {"offline_access", "winad_read", "winad_write"}})
			unsetEnv(t, config.EnvClientID)
			assertRefusedBeforeAuthorization(f, nil, f.run("login"), "client ID writer holds winad_write")
			if len(f.refreshed) != 1 {
				t.Fatalf("refreshed = %v, want only the token command's", f.refreshed)
			}
		})
	}
}

func TestRefreshWithoutScopeDoesNotCarryOverAnotherLoginsScopes(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "writer")
	f.addRecordedLogin("writer", readLogin)
	f.replaceLogin("writer", "")
	record := f.rawGrants()

	f.mustRun("token")

	if f.rawGrants() != record {
		t.Fatalf("grant record = %q, want %q", f.rawGrants(), record)
	}
}

func TestLoginThatCannotCacheItsAccessTokenDropsTheEarlierOne(t *testing.T) {
	f := newCLIFixture(t)
	f.mustRun("login")
	f.store.saveAccessErr = errors.New("keychain full")
	f.granted = writeLogin

	result := f.run("login", "--scopes", writeLogin)

	if result.err == nil {
		t.Fatal("login succeeded, want error")
	}
	assertContains(t, result.err.Error(), "cache login access token", "keychain full")
	for key, value := range f.store.values {
		if strings.HasPrefix(key, "access:") {
			t.Fatalf("access token of the earlier login is still cached: %q", value)
		}
	}
}

// A refused login leaves the logins alone, and must not leave the record knowing
// less than the check found out.
func TestRefusedLoginRecordsWhatItLearned(t *testing.T) {
	t.Run("before authorization", func(t *testing.T) {
		f := newCLIFixture(t)
		t.Setenv(config.EnvClientID, "writer")
		f.addLogin("writer")
		f.answerRefresh("writer", writeLogin)
		assertRefusedBeforeAuthorization(f, nil, f.run("login"), "client ID writer")

		unsetEnv(t, config.EnvClientID)
		result := f.run("login")

		assertRefusedBeforeAuthorization(f, nil, result, "client ID writer holds winad_write")
	})
	t.Run("after authorization", func(t *testing.T) {
		f := newCLIFixture(t)
		f.saveConfigFile(config.File{ClientID: "writer"})
		f.addLogin("writer")
		f.refreshErrors["secret-refresh-writer"] = "temporarily_unavailable"
		f.granted = readLogin
		f.onDeviceToken = func() {
			delete(f.refreshErrors, "secret-refresh-writer")
			f.answerRefresh("writer", writeLogin)
		}

		result := f.run("login", "--client-id", "other", "--scopes", allLogin)

		if result.err == nil {
			t.Fatal("login succeeded, want refusal")
		}
		f.assertGrants(scopesByClient{"writer": {"offline_access", "winad_read", "winad_write"}})
	})
	t.Run("login fails afterwards", func(t *testing.T) {
		f := newCLIFixture(t)
		f.saveConfigFile(config.File{ClientID: "writer"})
		f.addLogin("writer")
		f.answerRefresh("writer", writeLogin)
		f.withoutRefreshToken = true

		result := f.run("login", "--force", "--client-id", "reader")

		if result.err == nil {
			t.Fatal("login succeeded, want error")
		}
		f.assertGrants(scopesByClient{"writer": {"offline_access", "winad_read", "winad_write"}})
	})
}

func TestRecordEntryWithoutScopesIsStillChecked(t *testing.T) {
	for _, entry := range []string{`{}`, `{"scopes":[]}`, `null`} {
		t.Run(entry, func(t *testing.T) {
			f := newCLIFixture(t)
			f.addLogin("writer")
			f.answerRefresh("writer", writeLogin)
			f.store.values[store.GrantsAccount(f.config(""))] = `{"writer":` + entry + `}`

			result := f.run("login")

			assertRefusedBeforeAuthorization(f, nil, result, "client ID writer holds winad_write")
		})
	}
}

var suggestedLogin = regexp.MustCompile(`winthrop login --client-id (\S+) --scopes "([^"]+)"`)

// Every login that a refusal suggests must get past the check, in the state that
// led to the refusal.
func TestSuggestedLoginsAreAccepted(t *testing.T) {
	disjoint := func(f *cliFixture) {
		f.addRecordedLogin("writer", writeLogin)
		f.addRecordedLogin("verifier", "winad_read winad_verify offline_access")
	}
	unknown := func(f *cliFixture) {
		f.saveConfigFile(config.File{ClientID: "writer"})
		f.addLogin("writer")
		f.refreshErrors["secret-refresh-writer"] = "temporarily_unavailable"
	}
	tests := map[string]struct {
		setup func(f *cliFixture)
		args  []string
		// clientIDs are those a login is suggested for.
		clientIDs []string
		want      []string
	}{
		"different protected scopes": {
			setup: disjoint, args: []string{"login"}, clientIDs: []string{"verifier", "writer"},
			want: []string{
				"If no application grants them all",
				"WINTHROP_CLIENT_ID=writer winthrop logout",
				"WINTHROP_CLIENT_ID=verifier winthrop logout",
			},
		},
		"replacing one of two": {
			setup: disjoint, args: []string{"login", "--client-id", "writer", "--scopes", writeLogin},
			clientIDs: []string{"verifier"},
			want:      []string{"If no application grants them all", "WINTHROP_CLIENT_ID=verifier winthrop logout"},
		},
		"unknown scopes": {
			setup: unknown, args: []string{"login", "--client-id", "reader"}, clientIDs: []string{"writer"},
			want: []string{"While scopes are unknown"},
		},
		"unknown scopes of the replaced login": {
			setup: unknown, args: []string{"login"}, clientIDs: []string{"writer"},
		},
		"unknown and known scopes": {
			setup: func(f *cliFixture) {
				unknown(f)
				f.addRecordedLogin("verifier", "winad_verify offline_access")
			},
			args: []string{"login", "--client-id", "reader"}, clientIDs: []string{"writer", "verifier"},
		},
		"unreadable grant record": {
			setup: func(f *cliFixture) { f.store.grantsReadErr = errors.New("keychain locked") },
			args:  []string{"login"}, clientIDs: []string{"<id>"},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			prepare := func() (*cliFixture, cliResult) {
				f := newCLIFixture(t)
				tt.setup(f)
				result := f.run(tt.args...)
				if result.err == nil {
					t.Fatal("login succeeded, want refusal")
				}
				return f, result
			}
			_, result := prepare()
			assertContains(t, result.err.Error(), tt.want...)
			matches := suggestedLogin.FindAllStringSubmatch(result.err.Error(), -1)
			var clientIDs []string
			for _, match := range matches {
				clientIDs = append(clientIDs, match[1])
			}
			if !sameScopes(clientIDs, tt.clientIDs) {
				t.Fatalf("suggested client IDs = %v, want %v\n%v", clientIDs, tt.clientIDs, result.err)
			}

			for _, match := range matches {
				f, _ := prepare()
				clientID := strings.Replace(match[1], "<id>", "some-writer", 1)
				f.granted = match[2]

				f.mustRun("login", "--client-id", clientID, "--scopes", match[2])
			}
		})
	}
}

func TestRefusalDoesNotSuggestWriteAccessForUnknownBuiltInClient(t *testing.T) {
	f := newCLIFixture(t)
	f.store.activeAccountErr = errors.New("keychain locked")

	result := f.run("login")

	assertRefusedBeforeAuthorization(f, nil, result,
		"client ID "+config.DefaultClientID+" are unknown",
		`winthrop login --client-id <id> --scopes "winad_read winad_write winad_verify offline_access"`,
	)
	if strings.Contains(result.err.Error(), "--client-id "+config.DefaultClientID) {
		t.Fatalf("error = %q", result.err)
	}
}

func TestRefusalForOneLoginDoesNotMentionOtherScopes(t *testing.T) {
	f := newCLIFixture(t)
	f.addRecordedLogin("writer", writeLogin)

	result := f.run("login")

	assertRefusedBeforeAuthorization(f, nil, result,
		`winthrop login --client-id writer --scopes "winad_read winad_write offline_access"`,
		"WINTHROP_CLIENT_ID=writer winthrop logout",
	)
	if text := result.err.Error(); strings.Contains(text, "winad_verify") || strings.Contains(text, "If no application") {
		t.Fatalf("error = %q", text)
	}
}

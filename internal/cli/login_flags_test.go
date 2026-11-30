package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
)

func (f *cliFixture) assertDeviceRequest(clientID string, scopes string) {
	f.t.Helper()
	if len(f.deviceRequests) != 1 {
		f.t.Fatalf("device requests = %d", len(f.deviceRequests))
	}
	request := f.deviceRequests[0]
	if request.Get("client_id") != clientID || request.Get("scope") != scopes {
		f.t.Fatalf("device request = %v, want client ID %q and scope %q", request, clientID, scopes)
	}
}

// Write access is set up once with flags and is then used without any variables.
func TestLoginFlagsAreSavedAndUsedByLaterCommands(t *testing.T) {
	f := newCLIFixture(t)
	f.granted = writeLogin
	path, err := config.FilePath()
	if err != nil {
		t.Fatal(err)
	}

	result := f.mustRun("login", "--client-id", "writer", "--scopes", writeLogin)

	f.assertDeviceRequest("writer", writeLogin)
	assertContains(t, result.stdout, "Logged in as:", "Scopes: "+writeLogin, "Saved client ID and scopes to "+path)
	if result.stderr != "" {
		t.Fatalf("stderr = %q", result.stderr)
	}
	saved, err := config.LoadFile()
	if err != nil {
		t.Fatal(err)
	}
	if want := (config.File{ClientID: "writer", Scopes: writeLogin}); saved != want {
		t.Fatalf("config file = %#v, want %#v", saved, want)
	}

	if token := f.mustRun("token"); token.stdout != "secret-new-access\n" {
		t.Fatalf("token = %q", token.stdout)
	}

	// Logging in again from the same bare shell keeps write access.
	f.deviceRequests = nil
	content := f.configFile()
	again := f.mustRun("login")
	f.assertDeviceRequest("writer", writeLogin)
	if strings.Contains(again.stdout, "Saved") || f.configFile() != content {
		t.Fatalf("login without flags saved the config file: %q", again.stdout)
	}
}

func TestLoginSavesEffectiveSettingsWhenOneFlagIsGiven(t *testing.T) {
	tests := map[string]struct {
		args []string
		want config.File
	}{
		"client ID": {args: []string{"--client-id", " writer "}, want: config.File{ClientID: "writer", Scopes: config.DefaultScopes}},
		"scopes":    {args: []string{"--scopes", writeLogin}, want: config.File{ClientID: "env-client", Scopes: writeLogin}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newCLIFixture(t)
			if name == "scopes" {
				t.Setenv(config.EnvClientID, "env-client")
			}

			f.mustRun(append([]string{"login"}, tt.args...)...)

			saved, err := config.LoadFile()
			if err != nil {
				t.Fatal(err)
			}
			if saved != tt.want {
				t.Fatalf("config file = %#v, want %#v", saved, tt.want)
			}
		})
	}
}

func TestLoginWithoutFlagsNeverWritesConfigFile(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "env-client")
	t.Setenv(config.EnvScopes, writeLogin)

	result := f.mustRun("login", "--force")

	if f.configFile() != "" {
		t.Fatalf("config file = %q", f.configFile())
	}
	if strings.Contains(result.stdout, "Saved") {
		t.Fatalf("stdout = %q", result.stdout)
	}
}

func TestLoginSettingPrecedence(t *testing.T) {
	file := config.File{ClientID: "file-client", Scopes: "file-scope"}
	dotenv := "WINTHROP_CLIENT_ID=dotenv-client\nWINTHROP_SCOPES=dotenv-scope\n"
	env := map[string]string{config.EnvClientID: "env-client", config.EnvScopes: "env-scope"}
	flags := []string{"--client-id", "flag-client", "--scopes", "flag-scope"}

	tests := []struct {
		name         string
		flags        []string
		env          map[string]string
		dotenv       string
		file         config.File
		wantClientID string
		wantScopes   string
	}{
		{name: "default", wantClientID: config.DefaultClientID, wantScopes: config.DefaultScopes},
		{name: "file", file: file, wantClientID: "file-client", wantScopes: "file-scope"},
		{name: ".env over file", file: file, dotenv: dotenv, wantClientID: "dotenv-client", wantScopes: "dotenv-scope"},
		{name: "env over .env", file: file, dotenv: dotenv, env: env, wantClientID: "env-client", wantScopes: "env-scope"},
		{name: "flags over everything", file: file, dotenv: dotenv, env: env, flags: flags, wantClientID: "flag-client", wantScopes: "flag-scope"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newCLIFixture(t)
			if tt.file != (config.File{}) {
				f.saveConfigFile(tt.file)
			}
			if tt.dotenv != "" {
				if err := os.WriteFile(".env", []byte(tt.dotenv), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for name, value := range tt.env {
				t.Setenv(name, value)
			}
			f.mustRun(append([]string{"login"}, tt.flags...)...)

			f.assertDeviceRequest(tt.wantClientID, tt.wantScopes)
		})
	}
}

func TestLoginWarnsWhenVariablesOverrideSavedSettings(t *testing.T) {
	const (
		clientWarning = "warning: WINTHROP_CLIENT_ID (from the environment or .env) overrides the saved client ID in this shell"
		scopesWarning = "warning: WINTHROP_SCOPES (from the environment or .env) overrides the saved scopes in this shell"
	)
	tests := []struct {
		name   string
		env    map[string]string
		dotenv string
		want   []string
	}{
		{name: "nothing set"},
		{name: "same values", env: map[string]string{config.EnvClientID: " writer ", config.EnvScopes: "offline_access winad_write winad_read"}},
		{name: "environment client ID", env: map[string]string{config.EnvClientID: "other"}, want: []string{clientWarning}},
		{name: "environment scopes", env: map[string]string{config.EnvScopes: readLogin}, want: []string{scopesWarning}},
		{name: "empty variable", env: map[string]string{config.EnvScopes: ""}, want: []string{scopesWarning}},
		{name: ".env", dotenv: "WINTHROP_CLIENT_ID=other\nWINTHROP_SCOPES=winad_read\n", want: []string{clientWarning, scopesWarning}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newCLIFixture(t)
			if tt.dotenv != "" {
				if err := os.WriteFile(".env", []byte(tt.dotenv), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for name, value := range tt.env {
				t.Setenv(name, value)
			}

			result := f.mustRun("login", "--client-id", "writer", "--scopes", writeLogin)

			var want string
			for _, warning := range tt.want {
				want += warning + "\n"
			}
			if result.stderr != want {
				t.Fatalf("stderr = %q, want %q", result.stderr, want)
			}
		})
	}
}

func TestLoginRejectsBlankFlags(t *testing.T) {
	for _, flag := range []string{"--client-id", "--scopes"} {
		for _, value := range []string{"", "   "} {
			t.Run(flag+"="+value, func(t *testing.T) {
				f := newCLIFixture(t)
				f.saveConfigFile(config.File{ClientID: "writer"})
				before := f.snapshot()

				result := f.run("login", flag+"="+value, "--force")

				if result.err == nil || !strings.Contains(result.err.Error(), flag+" must not be blank") {
					t.Fatalf("error = %v", result.err)
				}
				if len(f.deviceRequests) != 0 {
					t.Fatalf("device requests = %v", f.deviceRequests)
				}
				f.assertUnchanged(before)
			})
		}
	}
}

func TestLoginFlagsWorkWithEmptyClientIDVariable(t *testing.T) {
	f := newCLIFixture(t)
	t.Setenv(config.EnvClientID, "")

	result := f.mustRun("login", "--client-id", "writer")

	f.assertDeviceRequest("writer", config.DefaultScopes)
	assertContains(t, result.stderr, "WINTHROP_CLIENT_ID (from the environment or .env) overrides")
}

func TestLoginReportsUnsavedSettings(t *testing.T) {
	f := newCLIFixture(t)
	// A file where the config directory belongs, appearing after config has
	// been loaded, makes only the save fail.
	f.onDeviceToken = func() {
		if err := os.WriteFile(filepath.Join(f.home, ".config"), nil, 0o600); err != nil {
			t.Error(err)
		}
	}

	result := f.run("login", "--client-id", "writer")

	if result.err == nil {
		t.Fatal("expected error")
	}
	assertContains(t, result.err.Error(), "login succeeded but was not saved to the config file", "config.toml")
	assertContains(t, result.stdout, "Logged in as:")
	if strings.Contains(result.stdout, "Saved") {
		t.Fatalf("stdout = %q", result.stdout)
	}
	if got := f.storedRefreshToken("writer"); got != "secret-new-refresh" {
		t.Fatalf("stored refresh token = %q", got)
	}
	f.assertGrants(scopesByClient{"writer": {"offline_access", "winad_read"}})
}

func TestFailedLoginDoesNotSaveFlags(t *testing.T) {
	f := newCLIFixture(t)
	f.withoutRefreshToken = true
	before := f.snapshot()

	result := f.run("login", "--client-id", "writer", "--scopes", "winad_read")

	if result.err == nil {
		t.Fatal("expected error")
	}
	assertContains(t, result.err.Error(), "include offline_access in --scopes or WINTHROP_SCOPES")
	f.assertUnchanged(before)
}

func TestForceCommandInRefusalRepeatsFlags(t *testing.T) {
	f := newCLIFixture(t)
	f.addRecordedLogin("writer", writeLogin)

	result := f.run("login", "--client-id", "reader", "--scopes", "winad_read   offline_access")

	assertRefusedBeforeAuthorization(f, nil, result, `winthrop login --force --client-id reader --scopes "winad_read offline_access"`)
}

func TestLoginFlagCompletionDisablesFileCompletion(t *testing.T) {
	for _, flag := range []string{"--client-id", "--scopes"} {
		t.Run(flag, func(t *testing.T) {
			f := newCLIFixture(t)

			result := f.mustRun(cobra.ShellCompRequestCmd, "login", flag, "")

			if !strings.HasPrefix(result.stdout, ":4\n") {
				t.Fatalf("completion output = %q, want NoFileComp directive", result.stdout)
			}
		})
	}
}

func TestLoginHelpListsFlags(t *testing.T) {
	f := newCLIFixture(t)

	result := f.mustRun("login", "--help")

	assertContains(t, result.stdout, "--client-id string", "--scopes string", "--force")
}

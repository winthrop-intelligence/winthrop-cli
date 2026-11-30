package config

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// isolate points the home directory and working directory at empty temporary
// directories and clears the configuration variables, restoring everything,
// including variables loaded from .env, when the test ends.
func isolate(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Chdir(t.TempDir())
	for _, name := range []string{EnvAuthBaseURL, EnvAPIBaseURL, EnvClientID, EnvScopes} {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

// stubHomeLookups replaces both ways of finding the home directory.
func stubHomeLookups(t *testing.T, envHome func() (string, error), account func() (*user.User, error)) {
	t.Helper()
	oldEnvHome, oldAccount := userHomeDir, currentUser
	t.Cleanup(func() {
		userHomeDir, currentUser = oldEnvHome, oldAccount
	})
	userHomeDir, currentUser = envHome, account
}

func configPath(home string) string {
	return filepath.Join(home, ".config", "winthrop", "config.toml")
}

func writeTestFile(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func symlinkOrSkip(t *testing.T, destination string, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(destination, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatal(err)
	}
}

func TestLoadAppliesPrecedence(t *testing.T) {
	flagClient, flagScopes := "flag-client", "flag_scope offline_access"

	tests := []struct {
		name       string
		overrides  Overrides
		env        bool
		dotenv     bool
		file       bool
		wantClient string
		wantScopes string
	}{
		{name: "default", wantClient: DefaultClientID, wantScopes: DefaultScopes},
		{name: "file over default", file: true, wantClient: "file-client", wantScopes: "file_scope offline_access"},
		{name: "dotenv over file", dotenv: true, file: true, wantClient: "dotenv-client", wantScopes: "dotenv_scope"},
		{name: "env over dotenv", env: true, dotenv: true, file: true, wantClient: "env-client", wantScopes: "env_scope"},
		{
			name:       "flags over everything",
			overrides:  Overrides{ClientID: &flagClient, Scopes: &flagScopes},
			env:        true,
			dotenv:     true,
			file:       true,
			wantClient: "flag-client",
			wantScopes: "flag_scope offline_access",
		},
		{
			name:       "client flag leaves scopes to the file",
			overrides:  Overrides{ClientID: &flagClient},
			file:       true,
			wantClient: "flag-client",
			wantScopes: "file_scope offline_access",
		},
		{
			name:       "scopes flag leaves client to the environment",
			overrides:  Overrides{Scopes: &flagScopes},
			env:        true,
			file:       true,
			wantClient: "env-client",
			wantScopes: "flag_scope offline_access",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := isolate(t)
			if tt.file {
				writeTestFile(t, configPath(home), "client_id = \"file-client\"\nscopes = \"file_scope offline_access\"\n")
			}
			if tt.dotenv {
				writeTestFile(t, ".env", EnvClientID+"=dotenv-client\n"+EnvScopes+"=dotenv_scope\n")
			}
			if tt.env {
				t.Setenv(EnvClientID, "env-client")
				t.Setenv(EnvScopes, "env_scope")
			}

			cfg, err := LoadWithOverrides(tt.overrides)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.ClientID != tt.wantClient {
				t.Fatalf("ClientID = %q, want %q", cfg.ClientID, tt.wantClient)
			}
			if cfg.ScopeString() != tt.wantScopes {
				t.Fatalf("ScopeString = %q, want %q", cfg.ScopeString(), tt.wantScopes)
			}
		})
	}
}

func TestLoadReadsConfigFile(t *testing.T) {
	home := isolate(t)
	writeTestFile(t, configPath(home), "client_id = \"file-client\"\n")

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientID != "file-client" || cfg.ScopeString() != DefaultScopes {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestLoadKeepsEmptyEnvironmentOverFile(t *testing.T) {
	home := isolate(t)
	writeTestFile(t, configPath(home), "client_id = \"file-client\"\nscopes = \"file_scope\"\n")

	t.Setenv(EnvScopes, "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Scopes) != 0 {
		t.Fatalf("Scopes = %v, want none", cfg.Scopes)
	}

	t.Setenv(EnvClientID, "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), EnvClientID) {
		t.Fatalf("error = %v, want one naming %s", err, EnvClientID)
	}
}

func TestLoadWithOverridesRejectsBlankValues(t *testing.T) {
	blank := "  "
	tests := []struct {
		overrides Overrides
		want      string
	}{
		{overrides: Overrides{ClientID: &blank}, want: "--client-id must not be blank"},
		{overrides: Overrides{Scopes: &blank}, want: "--scopes must not be blank"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			isolate(t)
			_, err := LoadWithOverrides(tt.overrides)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestLoadFailsOnInvalidConfigFile(t *testing.T) {
	home := isolate(t)
	writeTestFile(t, configPath(home), "scope = \"winad_write\"\n")
	t.Setenv(EnvClientID, "env-client")
	t.Setenv(EnvScopes, "env_scope")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), configPath(home)) {
		t.Fatalf("error = %v, want one naming the file", err)
	}
}

func TestLoadFileAcceptsValidFiles(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    File
	}{
		{name: "empty", content: "", want: File{}},
		{name: "comments only", content: "# nothing yet\n", want: File{}},
		{name: "client only", content: "client_id = \"client\"\n", want: File{ClientID: "client"}},
		{name: "scopes only", content: "scopes = \"a b\"\n", want: File{Scopes: "a b"}},
		{name: "trims values", content: "client_id = \" client \"\nscopes = \" a b \"\n", want: File{ClientID: "client", Scopes: "a b"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := isolate(t)
			writeTestFile(t, configPath(home), tt.content)

			got, err := LoadFile()
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("LoadFile() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestLoadFileRejectsInvalidFiles(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{name: "unknown key", content: "client = \"client\"\n", want: `unknown key "client"`},
		{name: "key in another case", content: "Client_ID = \"client\"\n", want: `unknown key "Client_ID"`},
		{name: "table", content: "[winthrop]\nclient_id = \"client\"\n", want: `unknown key "winthrop"`},
		{name: "number", content: "client_id = 1\n", want: "client_id must be a string"},
		{name: "array of scopes", content: "scopes = [\"a\", \"b\"]\n", want: "scopes must be a string"},
		{name: "blank client", content: "client_id = \"\"\n", want: "client_id must not be blank"},
		{name: "blank scopes", content: "scopes = \"  \"\n", want: "scopes must not be blank"},
		{name: "syntax error", content: "client_id = client\n", want: "parse config file"},
		{name: "duplicate key", content: "client_id = \"a\"\nclient_id = \"b\"\n", want: "parse config file"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := isolate(t)
			writeTestFile(t, configPath(home), tt.content)

			_, err := LoadFile()
			if err == nil {
				t.Fatal("expected error")
			}
			for _, want := range []string{configPath(home), tt.want} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error = %q, want %q", err, want)
				}
			}
		})
	}
}

func TestLoadFileTreatsMissingFileAsEmpty(t *testing.T) {
	isolate(t)

	got, err := LoadFile()
	if err != nil {
		t.Fatal(err)
	}
	if got != (File{}) {
		t.Fatalf("LoadFile() = %+v", got)
	}
}

func TestLoadFileReportsUnreadableFile(t *testing.T) {
	home := isolate(t)
	// A directory in the file's place cannot be read on any OS.
	if err := os.MkdirAll(configPath(home), 0o700); err != nil {
		t.Fatal(err)
	}

	_, err := LoadFile()
	if err == nil || !strings.Contains(err.Error(), configPath(home)) {
		t.Fatalf("error = %v, want one naming the file", err)
	}
}

func TestFilePathIgnoresXDGConfigHome(t *testing.T) {
	home := isolate(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	got, err := FilePath()
	if err != nil {
		t.Fatal(err)
	}
	if got != configPath(home) {
		t.Fatalf("FilePath() = %q, want %q", got, configPath(home))
	}
}

func TestFilePathFallsBackToCurrentUser(t *testing.T) {
	home := t.TempDir()
	stubHomeLookups(t,
		func() (string, error) { return "", errors.New("$HOME is not defined") },
		func() (*user.User, error) { return &user.User{HomeDir: home}, nil },
	)

	got, err := FilePath()
	if err != nil {
		t.Fatal(err)
	}
	if got != configPath(home) {
		t.Fatalf("FilePath() = %q, want %q", got, configPath(home))
	}
}

func TestConfigFileWithoutHomeDirectory(t *testing.T) {
	tests := []struct {
		name    string
		account func() (*user.User, error)
	}{
		{name: "lookup fails", account: func() (*user.User, error) { return nil, errors.New("no user") }},
		{name: "user has no home", account: func() (*user.User, error) { return &user.User{}, nil }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolate(t)
			stubHomeLookups(t, func() (string, error) { return "", errors.New("$HOME is not defined") }, tt.account)

			got, err := LoadFile()
			if err != nil || got != (File{}) {
				t.Fatalf("LoadFile() = %+v, %v, want empty", got, err)
			}
			if _, err := SaveFile(File{ClientID: "client"}); err == nil || !strings.Contains(err.Error(), "home directory") {
				t.Fatalf("SaveFile error = %v", err)
			}
			if _, err := os.Stat(".config"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("SaveFile wrote relative to the working directory: %v", err)
			}
		})
	}
}

func TestSaveFileCreatesPrivateFile(t *testing.T) {
	home := isolate(t)
	want := File{ClientID: "client", Scopes: `read "quoted" \ offline_access`}

	path, err := SaveFile(want)
	if err != nil {
		t.Fatal(err)
	}
	if path != configPath(home) {
		t.Fatalf("path = %q, want %q", path, configPath(home))
	}
	got, err := LoadFile()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("LoadFile() = %+v, want %+v", got, want)
	}
	assertMode(t, filepath.Dir(path), 0o700)
	assertMode(t, path, 0o600)
	assertOnlyFile(t, path)
}

func TestSaveFileReplacesExistingFile(t *testing.T) {
	home := isolate(t)
	path := configPath(home)
	writeTestFile(t, path, "client_id = \"old\"\nscopes = \"old_scope\"\n")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := SaveFile(File{ClientID: " new ", Scopes: "  "}); err != nil {
		t.Fatal(err)
	}
	got, err := LoadFile()
	if err != nil {
		t.Fatal(err)
	}
	if want := (File{ClientID: "new"}); got != want {
		t.Fatalf("LoadFile() = %+v, want %+v", got, want)
	}
	assertMode(t, path, 0o600)
	assertOnlyFile(t, path)
}

func TestSaveFileWritesThroughSymlinks(t *testing.T) {
	tests := []struct {
		name string
		// link creates the config file symlink and returns the file that
		// saving must write.
		link func(t *testing.T, home string) string
	}{
		{
			name: "absolute",
			link: func(t *testing.T, home string) string {
				target := filepath.Join(t.TempDir(), "real.toml")
				writeTestFile(t, target, "client_id = \"old\"\n")
				symlinkOrSkip(t, target, configPath(home))
				return target
			},
		},
		{
			name: "relative",
			link: func(t *testing.T, home string) string {
				target := filepath.Join(home, "dotfiles", "winthrop.toml")
				writeTestFile(t, target, "client_id = \"old\"\n")
				symlinkOrSkip(t, filepath.Join("..", "..", "dotfiles", "winthrop.toml"), configPath(home))
				return target
			},
		},
		{
			name: "chain",
			link: func(t *testing.T, home string) string {
				target := filepath.Join(t.TempDir(), "real.toml")
				writeTestFile(t, target, "client_id = \"old\"\n")
				middle := filepath.Join(home, "middle.toml")
				symlinkOrSkip(t, target, middle)
				symlinkOrSkip(t, middle, configPath(home))
				return target
			},
		},
		{
			name: "destination does not exist yet",
			link: func(t *testing.T, home string) string {
				target := filepath.Join(t.TempDir(), "missing", "real.toml")
				symlinkOrSkip(t, target, configPath(home))
				return target
			},
		},
		{
			name: "relative to a symlinked directory",
			link: func(t *testing.T, home string) string {
				// ".." must climb from the linked directory's real location.
				elsewhere := t.TempDir()
				nested := filepath.Join(elsewhere, "nested")
				if err := os.MkdirAll(nested, 0o700); err != nil {
					t.Fatal(err)
				}
				symlinkOrSkip(t, nested, filepath.Join(home, ".config", "winthrop"))
				symlinkOrSkip(t, filepath.Join("..", "real.toml"), configPath(home))
				return filepath.Join(elsewhere, "real.toml")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := isolate(t)
			target := tt.link(t, home)

			path, err := SaveFile(File{ClientID: "new"})
			if err != nil {
				t.Fatal(err)
			}
			if path != configPath(home) {
				t.Fatalf("path = %q, want %q", path, configPath(home))
			}
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("config file is no longer a symlink: %s", info.Mode())
			}
			content, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := string(content), "client_id = \"new\"\n"; got != want {
				t.Fatalf("destination = %q, want %q", got, want)
			}
			assertMode(t, target, 0o600)
		})
	}
}

func TestSaveFileRejectsSymlinkLoop(t *testing.T) {
	home := isolate(t)
	symlinkOrSkip(t, configPath(home), configPath(home))

	_, err := SaveFile(File{ClientID: "client"})
	if err == nil || !strings.Contains(err.Error(), configPath(home)) {
		t.Fatalf("error = %v, want one naming the file", err)
	}
}

func TestSaveFileRemovesTemporaryFileOnFailure(t *testing.T) {
	home := isolate(t)
	path := configPath(home)
	// Renaming a file over a non-empty directory fails.
	writeTestFile(t, filepath.Join(path, "keep"), "keep")

	if _, err := SaveFile(File{ClientID: "client"}); err == nil {
		t.Fatal("expected error")
	}
	assertOnlyFile(t, path)
}

func TestTokenInfoURL(t *testing.T) {
	cfg := Config{AuthBaseURL: "https://auth.example.com"}
	if got, want := cfg.TokenInfoURL(), "https://auth.example.com/oauth/token/info"; got != want {
		t.Fatalf("TokenInfoURL() = %q, want %q", got, want)
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("mode of %s = %o, want %o", path, got, want)
	}
}

// assertOnlyFile checks that path is the only entry in its directory.
func assertOnlyFile(t *testing.T, path string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("directory entries = %v", entries)
	}
}

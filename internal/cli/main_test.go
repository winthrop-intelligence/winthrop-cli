package cli

import (
	"fmt"
	"os"
	"testing"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
)

// TestMain keeps the tests away from the developer's own settings: commands
// read and write the config file under HOME, so point HOME at an empty
// temporary directory and drop any exported configuration variables.
func TestMain(m *testing.M) {
	os.Exit(runIsolated(m))
}

func runIsolated(m *testing.M) int {
	home, err := os.MkdirTemp("", "winthrop-cli-test-home-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(home)

	for _, name := range []string{"HOME", "USERPROFILE"} {
		if err := os.Setenv(name, home); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	for _, name := range []string{config.EnvAuthBaseURL, config.EnvAPIBaseURL, config.EnvClientID, config.EnvScopes} {
		if err := os.Unsetenv(name); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	return m.Run()
}

// isolateHome gives one test its own empty home directory, for tests that
// write the config file.
func isolateHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

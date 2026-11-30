package cli

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
	"github.com/winthrop-intelligence/winthrop-cli/internal/store"
)

func TestTokenCommandUsesClientFromConfigFile(t *testing.T) {
	isolateHome(t)
	t.Setenv(config.EnvAuthBaseURL, "https://auth.example.com")
	t.Setenv(config.EnvAPIBaseURL, "https://api.example.com")
	if _, err := config.SaveFile(config.File{ClientID: "file-client"}); err != nil {
		t.Fatal(err)
	}

	cfg := config.Config{AuthBaseURL: "https://auth.example.com", ClientID: "file-client"}
	fake := newFakeStore()
	account := store.RefreshAccount(cfg, "subject")
	if err := fake.SetActiveAccount(store.ActiveKey(cfg), account); err != nil {
		t.Fatal(err)
	}
	if err := fake.SaveAccessToken(account, cachedTokenPayload(t, "file-access", time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}

	cmd := newRootCommand(app{httpClient: http.DefaultClient, store: fake})
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetArgs([]string{"token"})
	if err := cmd.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "file-access\n" {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestCommandsRejectInvalidConfigFile(t *testing.T) {
	for _, command := range [][]string{{"login"}, {"token"}, {"api", "/api/v1/users/me"}, {"whoami"}, {"logout"}} {
		t.Run(command[0], func(t *testing.T) {
			isolateHome(t)
			path, err := config.SaveFile(config.File{ClientID: "file-client"})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("clientid = \"typo\"\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			cmd := newRootCommand(app{httpClient: http.DefaultClient, store: newFakeStore()})
			var stdout bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetArgs(command)
			err = cmd.ExecuteContext(context.Background())
			if err == nil || !strings.Contains(err.Error(), path) {
				t.Fatalf("error = %v, want one naming %s", err, path)
			}
			if stdout.String() != "" {
				t.Fatalf("stdout = %q", stdout.String())
			}
		})
	}
}

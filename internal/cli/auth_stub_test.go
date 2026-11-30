package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
	"github.com/winthrop-intelligence/winthrop-cli/internal/oauth"
	"github.com/winthrop-intelligence/winthrop-cli/internal/store"
	"github.com/winthrop-intelligence/winthrop-cli/internal/update"
)

const (
	readLogin  = "winad_read offline_access"
	writeLogin = "winad_read winad_write offline_access"
	allLogin   = "winad_read winad_write winad_verify offline_access"

	// secretPrefix starts every token in these tests, so that a leak shows.
	secretPrefix = "secret-"
)

// scopesByClient is the content of a grant record without the logins that its
// entries describe.
type scopesByClient map[string][]string

// cliFixture runs commands against a fake store, an empty home and working
// directory, and one httptest server acting as authorization server and API.
type cliFixture struct {
	t     *testing.T
	url   string
	home  string
	store *fakeStore

	mu sync.Mutex
	// granted is the scope of the device flow token response.
	granted string
	// newRefreshToken is the one in the device flow token response, which
	// withoutRefreshToken leaves out.
	newRefreshToken     string
	withoutRefreshToken bool
	// onDeviceToken runs while the device code is exchanged. onRefresh,
	// onTokenInfo and onMe run, once each, while the server holds the first such
	// request. All of them stand for something happening meanwhile.
	onDeviceToken func()
	onRefresh     func()
	onTokenInfo   func()
	onMe          func()
	// refreshResponses and refreshErrors answer the refresh grant, by the
	// refresh token presented.
	refreshResponses map[string]oauth.TokenResponse
	refreshErrors    map[string]string
	// tokenInfo holds the scopes of access tokens known to token info.
	tokenInfo map[string][]string

	deviceRequests []url.Values
	refreshed      []string
	tokenInfoCalls int
}

func newCLIFixture(t *testing.T) *cliFixture {
	t.Helper()
	f := &cliFixture{
		t:                t,
		home:             isolateHome(t),
		newRefreshToken:  "secret-new-refresh",
		store:            newFakeStore(),
		refreshResponses: map[string]oauth.TokenResponse{},
		refreshErrors:    map[string]string{},
		tokenInfo:        map[string][]string{},
	}
	t.Chdir(t.TempDir())
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	f.url = server.URL
	t.Setenv(config.EnvAuthBaseURL, server.URL)
	t.Setenv(config.EnvAPIBaseURL, server.URL)
	unsetEnv(t, config.EnvClientID)
	unsetEnv(t, config.EnvScopes)
	return f
}

// unsetEnv removes a variable for the rest of the test, including one that
// loading a .env file sets later on.
func unsetEnv(t *testing.T, name string) {
	t.Helper()
	t.Setenv(name, "")
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
}

// takeHook returns the hook for a request, which runs only once unless it is
// onDeviceToken.
func (f *cliFixture) takeHook(r *http.Request) func() {
	f.mu.Lock()
	defer f.mu.Unlock()

	var once *func()
	switch {
	case r.URL.Path == "/oauth/token" && r.PostForm.Get("grant_type") == "refresh_token":
		once = &f.onRefresh
	case r.URL.Path == "/oauth/token":
		return f.onDeviceToken
	case r.URL.Path == "/oauth/token/info":
		once = &f.onTokenInfo
	case r.URL.Path == "/api/v1/users/me":
		once = &f.onMe
	default:
		return nil
	}
	hook := *once
	*once = nil
	return hook
}

func (f *cliFixture) serve(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		f.t.Error(err)
	}
	// A hook runs without the mutex, so that it can send requests of its own.
	if hook := f.takeHook(r); hook != nil {
		hook()
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	switch {
	case r.Method == http.MethodHead:
		w.WriteHeader(http.StatusOK)
	case r.URL.Path == "/oauth/authorize_device":
		f.deviceRequests = append(f.deviceRequests, r.PostForm)
		_ = json.NewEncoder(w).Encode(oauth.DeviceAuthorization{
			DeviceCode:      "device",
			UserCode:        "user-code",
			VerificationURI: "https://verify.example.com",
			ExpiresIn:       60,
			Interval:        1,
		})
	case r.URL.Path == "/oauth/token" && r.PostForm.Get("grant_type") == "refresh_token":
		f.serveRefresh(w, r.PostForm.Get("refresh_token"))
	case r.URL.Path == "/oauth/token":
		token := oauth.TokenResponse{AccessToken: "secret-new-access", RefreshToken: f.newRefreshToken, ExpiresIn: 3600, Scope: f.granted}
		if f.withoutRefreshToken {
			token.RefreshToken = ""
		}
		_ = json.NewEncoder(w).Encode(token)
	case r.URL.Path == "/oauth/token/info":
		f.tokenInfoCalls++
		scopes, ok := f.tokenInfo[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_token"})
			return
		}
		writeTokenInfo(w, scopes...)
	case r.URL.Path == "/api/v1/users/me":
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "subject"})
	default:
		f.t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *cliFixture) serveRefresh(w http.ResponseWriter, refreshToken string) {
	f.refreshed = append(f.refreshed, refreshToken)
	if code, ok := f.refreshErrors[refreshToken]; ok {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
		return
	}
	token, ok := f.refreshResponses[refreshToken]
	if !ok {
		f.t.Errorf("unexpected refresh of %q", refreshToken)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(token)
}

func (f *cliFixture) config(clientID string) config.Config {
	return config.Config{AuthBaseURL: f.url, APIBaseURL: f.url, ClientID: clientID}
}

func (f *cliFixture) account(clientID string) string {
	return store.RefreshAccount(f.config(clientID), "subject")
}

// addLogin stores a login as a version without grant records would have.
func (f *cliFixture) addLogin(clientID string) {
	f.t.Helper()
	if err := f.store.SaveRefreshToken(f.account(clientID), "secret-refresh-"+clientID); err != nil {
		f.t.Fatal(err)
	}
	if err := f.store.SetActiveAccount(store.ActiveKey(f.config(clientID)), f.account(clientID)); err != nil {
		f.t.Fatal(err)
	}
}

// addRecordedLogin stores a login along with its grant record.
func (f *cliFixture) addRecordedLogin(clientID string, scopes string) {
	f.t.Helper()
	f.addLogin(clientID)
	f.recordGrant(clientID, scopes)
}

// recordGrant records scopes for the login of clientID that addLogin stores.
func (f *cliFixture) recordGrant(clientID string, scopes string) {
	f.t.Helper()
	grant := store.NewGrant("secret-refresh-"+clientID, strings.Fields(scopes))
	if err := store.RecordGrant(f.store, f.config(clientID), grant); err != nil {
		f.t.Fatal(err)
	}
}

// answerRefresh makes the login of clientID refresh to a token with scopes.
func (f *cliFixture) answerRefresh(clientID string, scopes string) {
	f.refreshResponses["secret-refresh-"+clientID] = oauth.TokenResponse{
		AccessToken:  "secret-access-" + clientID,
		RefreshToken: "secret-rotated-" + clientID,
		ExpiresIn:    3600,
		Scope:        scopes,
	}
}

func (f *cliFixture) storedRefreshToken(clientID string) string {
	return f.store.values["token:"+f.account(clientID)]
}

// assertGrants checks the recorded scopes, and that each entry with scopes
// describes the login that is stored for its client ID, if there is one. An
// entry without scopes only lists the client ID.
func (f *cliFixture) assertGrants(want scopesByClient) {
	f.t.Helper()
	grants, err := store.LoadGrants(f.store, f.config(""))
	if err != nil {
		f.t.Fatal(err)
	}
	got := scopesByClient{}
	for clientID, grant := range grants {
		got[clientID] = grant.Scopes
		account, ok := f.store.values["active:"+store.ActiveKey(f.config(clientID))]
		if ok && len(grant.Scopes) > 0 && !grant.Describes(f.store.values["token:"+account]) {
			f.t.Fatalf("grant of %s does not describe its stored login", clientID)
		}
	}
	if !reflect.DeepEqual(got, want) {
		f.t.Fatalf("grants = %#v, want %#v", got, want)
	}
}

func (f *cliFixture) rawGrants() string {
	return f.store.values[store.GrantsAccount(f.config(""))]
}

// configFile returns the content of the config file, or "" if there is none.
func (f *cliFixture) configFile() string {
	f.t.Helper()
	path, err := config.FilePath()
	if err != nil {
		f.t.Fatal(err)
	}
	if !strings.HasPrefix(path, f.home) {
		f.t.Fatalf("config path %q is outside the test home %q", path, f.home)
	}
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return string(content)
}

func (f *cliFixture) saveConfigFile(file config.File) {
	f.t.Helper()
	if _, err := config.SaveFile(file); err != nil {
		f.t.Fatal(err)
	}
}

func (f *cliFixture) snapshot() map[string]string {
	snapshot := maps.Clone(f.store.values)
	snapshot["config file"] = f.configFile()
	return snapshot
}

func (f *cliFixture) assertUnchanged(before map[string]string) {
	f.t.Helper()
	if after := f.snapshot(); !maps.Equal(before, after) {
		f.t.Fatalf("state changed:\nbefore = %#v\nafter  = %#v", before, after)
	}
}

type cliResult struct {
	stdout string
	stderr string
	err    error
}

// output is everything the user would see.
func (r cliResult) output() string {
	text := r.stdout + r.stderr
	if r.err != nil {
		text += r.err.Error()
	}
	return text
}

// run executes one command. It fails the test if a token other than the one
// asked for with the token command shows up in the output.
func (f *cliFixture) run(args ...string) cliResult {
	f.t.Helper()
	cmd := newRootCommand(app{
		httpClient:   http.DefaultClient,
		store:        f.store,
		updateClient: update.Client{},
	})
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(context.Background())
	result := cliResult{stdout: stdout.String(), stderr: stderr.String(), err: err}
	if (len(args) == 0 || args[0] != "token") && strings.Contains(result.output(), secretPrefix) {
		f.t.Fatalf("output leaked a token: %q", result.output())
	}
	return result
}

func (f *cliFixture) mustRun(args ...string) cliResult {
	f.t.Helper()
	result := f.run(args...)
	if result.err != nil {
		f.t.Fatalf("%v: %v\nstderr: %s", args, result.err, result.stderr)
	}
	return result
}

func assertContains(t *testing.T, text string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
	}
}

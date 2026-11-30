package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/joho/godotenv"
)

const (
	EnvAuthBaseURL = "WINTHROP_AUTH_BASE_URL"
	EnvAPIBaseURL  = "WINTHROP_API_BASE_URL"
	EnvClientID    = "WINTHROP_CLIENT_ID"
	EnvScopes      = "WINTHROP_SCOPES"

	DefaultAuthBaseURL = "https://winad-hq.com"
	DefaultAPIBaseURL  = "https://api.winad-hq.com"
	DefaultClientID    = "SFfPY4ItExi17n7fRlilkDtNXPV2HtrZ3vXcpN8pGTo"
	DefaultScopes      = "winad_read offline_access"
)

type Config struct {
	AuthBaseURL string
	APIBaseURL  string
	ClientID    string
	Scopes      []string
}

// Overrides holds settings given as command-line flags. A nil field was not
// given; a blank one is an error.
type Overrides struct {
	ClientID *string
	Scopes   *string
}

// Load is LoadWithOverrides without any flags.
func Load() (Config, error) {
	return LoadWithOverrides(Overrides{})
}

// LoadWithOverrides resolves each setting from, in order of precedence: the
// overrides, the environment, .env in the working directory, the config file
// (client ID and scopes only) and the built-in default.
func LoadWithOverrides(overrides Overrides) (Config, error) {
	if err := overrides.validate(); err != nil {
		return Config{}, err
	}
	if err := LoadEnvFile(); err != nil {
		return Config{}, err
	}
	file, err := LoadFile()
	if err != nil {
		return Config{}, err
	}
	return LoadFromLookup(layeredLookup(overrides, os.LookupEnv, file))
}

func LoadEnvFile() error {
	if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("load .env: %w", err)
	}
	return nil
}

func LoadFromLookup(lookup func(string) (string, bool)) (Config, error) {
	cfg := Config{
		AuthBaseURL: envString(lookup, EnvAuthBaseURL, DefaultAuthBaseURL),
		APIBaseURL:  envString(lookup, EnvAPIBaseURL, DefaultAPIBaseURL),
		ClientID:    envString(lookup, EnvClientID, DefaultClientID),
		Scopes:      strings.Fields(envString(lookup, EnvScopes, DefaultScopes)),
	}

	var missing []string
	for _, item := range []struct {
		name  string
		value string
	}{
		{EnvAuthBaseURL, cfg.AuthBaseURL},
		{EnvAPIBaseURL, cfg.APIBaseURL},
		{EnvClientID, cfg.ClientID},
	} {
		if item.value == "" {
			missing = append(missing, item.name)
		}
	}
	if len(missing) > 0 {
		return Config{}, fmt.Errorf("missing required environment variables: %s", strings.Join(missing, ", "))
	}

	var err error
	cfg.AuthBaseURL, err = normalizeBaseURL(cfg.AuthBaseURL, EnvAuthBaseURL)
	if err != nil {
		return Config{}, err
	}
	cfg.APIBaseURL, err = normalizeBaseURL(cfg.APIBaseURL, EnvAPIBaseURL)
	if err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func (c Config) DeviceAuthorizationURL() string {
	return c.AuthBaseURL + "/oauth/authorize_device"
}

func (c Config) TokenURL() string {
	return c.AuthBaseURL + "/oauth/token"
}

func (c Config) TokenInfoURL() string {
	return c.AuthBaseURL + "/oauth/token/info"
}

func (c Config) ScopeString() string {
	return strings.Join(c.Scopes, " ")
}

func (o Overrides) validate() error {
	if o.ClientID != nil && strings.TrimSpace(*o.ClientID) == "" {
		return errors.New("--client-id must not be blank")
	}
	if o.Scopes != nil && strings.TrimSpace(*o.Scopes) == "" {
		return errors.New("--scopes must not be blank")
	}
	return nil
}

// layeredLookup puts the overrides above env and the config file below it. A
// variable that is set but empty still counts as set.
func layeredLookup(overrides Overrides, env func(string) (string, bool), file File) func(string) (string, bool) {
	flags := map[string]*string{EnvClientID: overrides.ClientID, EnvScopes: overrides.Scopes}
	saved := map[string]string{EnvClientID: file.ClientID, EnvScopes: file.Scopes}
	return func(name string) (string, bool) {
		if value := flags[name]; value != nil {
			return *value, true
		}
		if value, ok := env(name); ok {
			return value, true
		}
		value := saved[name]
		return value, value != ""
	}
}

func envString(lookup func(string) (string, bool), name string, defaultValue string) string {
	value, ok := lookup(name)
	if !ok {
		return defaultValue
	}
	return strings.TrimSpace(value)
}

func normalizeBaseURL(raw string, envName string) (string, error) {
	if raw == "" {
		return "", errors.New("empty base URL")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("%s must be an absolute URL", envName)
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", fmt.Errorf("%s must use http or https", envName)
	}
	if parsed.Scheme == "http" && !isLocalhost(parsed.Hostname()) {
		return "", fmt.Errorf("%s must use https unless the host is localhost, 127.0.0.1, or ::1", envName)
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return strings.TrimRight(parsed.String(), "/"), nil
}

func isLocalhost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

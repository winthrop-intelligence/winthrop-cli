package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/winthrop-intelligence/winthrop-cli/internal/api"
	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
	"github.com/winthrop-intelligence/winthrop-cli/internal/oauth"
	"github.com/winthrop-intelligence/winthrop-cli/internal/store"
)

const (
	clientIDFlagName = "client-id"
	scopesFlagName   = "scopes"
	forceFlagName    = "force"
)

type loginOptions struct {
	clientID string
	scopes   string
	force    bool
}

func (a app) loginCommand() *cobra.Command {
	var options loginOptions
	cmd := noFileCompletionCommand(&cobra.Command{
		Use:   "login",
		Short: "Log in with OAuth2 Device Authorization Grant",
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.login(cmd, options)
		},
	})
	flags := cmd.Flags()
	flags.StringVar(&options.clientID, clientIDFlagName, "", "OAuth client ID to log in with; saved to the config file")
	flags.StringVar(&options.scopes, scopesFlagName, "", "space-separated OAuth scopes to request; saved to the config file")
	flags.BoolVar(&options.force, forceFlagName, false, "log in even if write access held by an existing login would be lost")
	for _, name := range []string{clientIDFlagName, scopesFlagName} {
		// This fails only for a flag that does not exist or already has one.
		_ = cmd.RegisterFlagCompletionFunc(name, cobra.FixedCompletions(nil, cobra.ShellCompDirectiveNoFileComp))
	}
	return a.withUpdateNotice(cmd)
}

// overrides returns the settings given as flags. A flag that was passed counts
// even when it is blank, so that config can reject it.
func (o loginOptions) overrides(cmd *cobra.Command) config.Overrides {
	var overrides config.Overrides
	if cmd.Flags().Changed(clientIDFlagName) {
		overrides.ClientID = &o.clientID
	}
	if cmd.Flags().Changed(scopesFlagName) {
		overrides.Scopes = &o.scopes
	}
	return overrides
}

func (a app) login(cmd *cobra.Command, options loginOptions) error {
	overrides := options.overrides(cmd)
	cfg, err := config.LoadWithOverrides(overrides)
	if err != nil {
		return stderrError(cmd, err)
	}
	oc := oauth.Client{Config: cfg, HTTP: a.httpClient}
	ctx, cancel := context.WithTimeout(cmd.Context(), loginTimeout)
	defer cancel()

	// Refuse before involving the browser if the requested scopes already lose
	// access. With --force this only gathers what the later warning reports.
	guard := a.newDowngradeGuard(cmd.ErrOrStderr(), cfg, overrides, options.force)
	losses, required, err := guard.check(ctx, cfg.Scopes)
	if err != nil {
		return stderrError(cmd, err)
	}
	if len(losses) > 0 && !options.force {
		return stderrError(cmd, refusal{losses: losses, required: required, overrides: overrides, requested: cfg.Scopes}.beforeAuthorization())
	}

	device, err := oc.RequestDeviceAuthorization(ctx)
	if err != nil {
		return stderrError(cmd, fmt.Errorf("request device authorization: %w", err))
	}

	verificationURL := device.VerificationURI
	if device.VerificationURIComplete != "" {
		verificationURL = device.VerificationURIComplete
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Open this URL: %s\n", verificationURL)
	fmt.Fprintf(cmd.OutOrStdout(), "Enter code: %s\n", device.UserCode)
	if a.browserOpener != nil && a.browserOpener(verificationURL) == nil {
		fmt.Fprintln(cmd.OutOrStdout(), "Opened browser.")
	}
	fmt.Fprintln(cmd.OutOrStdout(), "Waiting for authorization...")

	pollCtx := ctx
	if device.ExpiresIn > 0 {
		var pollCancel context.CancelFunc
		pollCtx, pollCancel = context.WithTimeout(ctx, time.Duration(device.ExpiresIn)*time.Second)
		defer pollCancel()
	}
	token, err := oc.PollToken(pollCtx, device)
	if err != nil {
		return stderrError(cmd, fmt.Errorf("login failed: %w", err))
	}
	if token.RefreshToken == "" {
		return stderrError(cmd, fmt.Errorf("login succeeded but no refresh token was returned; include offline_access in --%s or %s and run winthrop login again", scopesFlagName, config.EnvScopes))
	}

	// The user is looked up before the final check, so that nothing waits on the
	// network between that check and saving the login.
	identity, identityErr := api.Client{Config: cfg, HTTP: a.httpClient}.Me(cmd.Context(), token.AccessToken)
	account := store.RefreshAccount(cfg, api.Subject(identity))

	// Check again with what the server actually granted, before anything about
	// the new login is saved. The time allowed for authorization may be nearly
	// used up, so this does not run under it.
	granted := grantedScopes(token, cfg)
	saveSettings := overrides.ClientID != nil || overrides.Scopes != nil
	var settingsPath string
	var settingsErr error
	refused := refusal{overrides: overrides, requested: cfg.Scopes, granted: granted}
	err = guard.commit(cmd.Context(), refused, func() error {
		if err := a.saveLogin(cfg, account, token); err != nil {
			return err
		}
		guard.recordLogin(token.RefreshToken, granted)
		if saveSettings {
			settingsPath, settingsErr = saveLoginSettings(cfg)
		}
		return nil
	})
	if err != nil {
		return stderrError(cmd, err)
	}

	if identityErr == nil {
		fmt.Fprintf(cmd.OutOrStdout(), "Logged in as:\n%s\n", api.Summary(identity))
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "Logged in. Could not fetch current user: %v\n", identityErr)
	}
	if len(granted) > 0 {
		fmt.Fprintln(cmd.OutOrStdout(), scopesLine(granted))
	}

	if !saveSettings {
		return nil
	}
	if settingsErr != nil {
		return stderrError(cmd, settingsErr)
	}
	reportSavedSettings(cmd.OutOrStdout(), cmd.ErrOrStderr(), settingsPath, cfg)
	return nil
}

// saveLoginSettings keeps the client ID and scopes of a login that was given
// them as flags, so that later commands use them without the flags. It returns
// the path of the config file.
func saveLoginSettings(cfg config.Config) (string, error) {
	path, err := config.SaveFile(config.File{ClientID: cfg.ClientID, Scopes: cfg.ScopeString()})
	if err != nil {
		return "", fmt.Errorf("login succeeded but was not saved to the config file: %w", err)
	}
	return path, nil
}

func reportSavedSettings(stdout io.Writer, stderr io.Writer, path string, saved config.Config) {
	fmt.Fprintf(stdout, "Saved client ID and scopes to %s\n", path)
	warnOverriddenSettings(stderr, saved)
}

// warnOverriddenSettings reports variables, from the environment or .env, that
// take precedence over what was just saved.
func warnOverriddenSettings(stderr io.Writer, saved config.Config) {
	warn := func(name string, setting string) {
		fmt.Fprintf(stderr, "warning: %s (from the environment or .env) overrides the saved %s in this shell\n", name, setting)
	}
	if value, ok := os.LookupEnv(config.EnvClientID); ok && strings.TrimSpace(value) != saved.ClientID {
		warn(config.EnvClientID, "client ID")
	}
	if value, ok := os.LookupEnv(config.EnvScopes); ok && !sameScopes(strings.Fields(value), saved.Scopes) {
		warn(config.EnvScopes, "scopes")
	}
}

package cli

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
)

const (
	readScope          = "winad_read"
	offlineAccessScope = "offline_access"
)

// refusal explains why a login loses access, and what to do about it. It never
// includes tokens.
type refusal struct {
	losses []accessLoss
	// required are the protected scopes a login needs to be accepted.
	required  []string
	overrides config.Overrides
	requested []string
	// granted is set once the server has answered.
	granted []string
}

func (r refusal) beforeAuthorization() error {
	return r.error(
		"login refused before authorization, to protect access held by an existing login",
		"Requested scopes: "+scopeText(r.requested),
	)
}

func (r refusal) afterAuthorization() error {
	return r.error(
		"login refused after authorization, to protect access held by an existing login; the new login was not saved",
		fmt.Sprintf("Granted scopes: %s (requested: %s)", scopeText(r.granted), scopeText(r.requested)),
	)
}

func (r refusal) warnForced(stderr io.Writer) {
	fmt.Fprintln(stderr, "warning: --force: logging in although access held by an existing login is, or may be, lost")
	for _, loss := range r.losses {
		fmt.Fprintf(stderr, "  - %s\n", loss)
	}
}

func (r refusal) error(headline string, scopes string) error {
	lines := []string{headline}
	for _, loss := range r.losses {
		lines = append(lines, "  - "+loss.String())
	}
	lines = append(lines, scopes, "To log in with write access:")
	lines = append(lines, writeAccessCommands(r.losses, r.required)...)

	if slices.ContainsFunc(r.losses, r.asksBeyond) {
		lines = append(lines, "A login must have every protected scope that an existing login holds. If no application grants them all, forget a login you no longer need, or downgrade on purpose.")
	}
	if slices.ContainsFunc(r.losses, func(loss accessLoss) bool { return loss.err != nil }) {
		lines = append(lines, fmt.Sprintf("While scopes are unknown, only a login granting %s is accepted without --%s; fix the problem above and retry.", strings.Join(protectedScopes, " and "), forceFlagName))
	}
	for _, loss := range r.losses {
		if loss.clientID != "" {
			lines = append(lines, fmt.Sprintf("To forget a login you no longer need: %s=%s winthrop logout", config.EnvClientID, loss.clientID))
		}
	}

	lines = append(lines, "To downgrade on purpose:", "  "+forceCommand(r.overrides))
	return errors.New(strings.Join(lines, "\n"))
}

func (l accessLoss) String() string {
	if l.clientID == "" {
		return fmt.Sprintf("an existing login may hold write access, but this cannot be checked: %v", l.err)
	}
	if l.err != nil {
		fate := "that login is kept, but this login may not have its access"
		if l.replaced {
			fate = "this login would replace it"
		}
		return fmt.Sprintf("the scopes of the login for client ID %s are unknown (%s): %v", l.clientID, fate, l.err)
	}
	if l.replaced {
		return fmt.Sprintf("this login replaces the one for client ID %s and loses: %s", l.clientID, strings.Join(l.lost, " "))
	}
	return fmt.Sprintf("the login for client ID %s holds %s: that login is kept, but this login would not have that access", l.clientID, strings.Join(l.lost, " "))
}

// asksBeyond reports whether the command suggested for loss asks for protected
// scopes that its login is not known to hold, which its application may refuse.
func (r refusal) asksBeyond(loss accessLoss) bool {
	return loss.clientID != "" && loss.err == nil && len(without(r.required, loss.held)) > 0
}

// writeAccessCommands returns, for each client ID with access at risk, a login
// that would be accepted: it asks for every required scope along with those the
// existing login holds.
func writeAccessCommands(losses []accessLoss, required []string) []string {
	var commands []string
	for _, loss := range losses {
		// The built-in application is read-only, so there is no point in asking
		// it for write access when it is not known to hold any.
		if loss.clientID == "" || (loss.err != nil && loss.clientID == config.DefaultClientID) {
			continue
		}
		commands = append(commands, writeAccessCommand(loss.clientID, slices.Concat(required, loss.held)))
	}
	if len(commands) == 0 {
		commands = append(commands, writeAccessCommand("<id>", required))
	}
	return commands
}

// writeAccessCommand asks for read access, the protected scopes in held, any
// other scopes in held and offline access.
func writeAccessCommand(clientID string, held []string) string {
	scopes := []string{readScope}
	for _, scope := range slices.Concat(intersect(protectedScopes, held), held) {
		if scope != offlineAccessScope && !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	scopes = append(scopes, offlineAccessScope)
	return fmt.Sprintf("  winthrop login --%s %s --%s %q", clientIDFlagName, clientID, scopesFlagName, strings.Join(scopes, " "))
}

// forceCommand repeats the refused login with --force.
func forceCommand(overrides config.Overrides) string {
	command := "winthrop login --" + forceFlagName
	if overrides.ClientID != nil {
		command += fmt.Sprintf(" --%s %s", clientIDFlagName, strings.TrimSpace(*overrides.ClientID))
	}
	if overrides.Scopes != nil {
		command += fmt.Sprintf(" --%s %q", scopesFlagName, strings.Join(strings.Fields(*overrides.Scopes), " "))
	}
	return command
}

func scopeText(scopes []string) string {
	if len(scopes) == 0 {
		return "none"
	}
	return strings.Join(scopes, " ")
}

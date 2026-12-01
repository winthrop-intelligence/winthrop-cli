# winthrop

`winthrop` is a cross-platform Go CLI for Winthrop API users. It uses OAuth2 Device Authorization Grant, stores refresh tokens in the OS credential store when available, and prints short-lived access tokens for generated API clients.

## Installation

For macOS and Linux, install the latest GitHub release:

```sh
curl -fsSL https://raw.githubusercontent.com/winthrop-intelligence/winthrop-cli/main/scripts/install.sh | sh
```

The installer downloads the correct binary for your OS and architecture, verifies the release checksum, and installs `winthrop` to `$HOME/.local/bin` by default. To install somewhere else:

~~~sh
curl -fsSL https://raw.githubusercontent.com/winthrop-intelligence/winthrop-cli/main/scripts/install.sh | WINTHROP_INSTALL_DIR=/usr/local/bin sh
~~~

For Windows, download the `windows_amd64` zip from the latest GitHub release, unzip it, and put `winthrop.exe` on your `PATH`.

Check the installed version:

```sh
winthrop version
```

Update an existing install:

```sh
winthrop update
```

To check without installing:

```sh
winthrop update --check
```

## Configuration

Production auth, API, client ID, and scopes are built into the released CLI. Most users do not need to configure anything before running:

```sh
winthrop login
```

### Login Flags and Config File

To use a different OAuth application or request different scopes, pass them to `login` once:

```sh
winthrop login --client-id "your-client-id" --scopes "winad_read offline_access"
```

After a successful login that used either flag, the CLI saves both the client ID and the requested scopes to its config file and prints the file's path. Later commands use them in any shell and directory, with nothing to export. A login without these flags never writes the file. `--scopes` takes space-separated scopes and replaces the requested set, so include `offline_access`.

The config file is `~/.config/winthrop/config.toml` on every OS (on Windows, `.config\winthrop\config.toml` in your user profile folder). `XDG_CONFIG_HOME` is not used. You can also edit it by hand. Both keys are optional:

```toml
client_id = "your-client-id"
scopes = "winad_read offline_access"
```

An unknown key, a value that is not a string, or a blank value is an error, and commands that need the configuration stop until the file is fixed. Saving replaces the whole file, so comments added by hand are not kept.

### Environment Variables

To override the built-in defaults or the config file, set any of these environment variables:

```sh
# export WINTHROP_AUTH_BASE_URL="https://winad-hq.com"
# export WINTHROP_API_BASE_URL="https://api.winad-hq.com"
# export WINTHROP_CLIENT_ID="your-client-id"
# export WINTHROP_SCOPES="winad_read offline_access"
# export WINTHROP_UPDATE_CHECK="0"
```

`WINTHROP_SCOPES` accepts space-separated OAuth scopes.
Set `WINTHROP_UPDATE_CHECK=0` to disable passive update notices.

You can also put the same keys in a `.env` file in the directory where you run `winthrop`. This works with released binaries too. Real environment variables take precedence over values from `.env`.

### Precedence

Each setting comes from the first of these that provides it:

1. `winthrop login` flags (`--client-id` and `--scopes`)
2. Environment variables
3. `.env` in the current directory
4. The config file (client ID and scopes only)
5. Built-in defaults

If a variable differs from a value that `login` has just saved, the CLI warns that the variable overrides it in that shell.

### Read-Only by Default

The built-in client ID belongs to a read-only OAuth application, and the default scopes are `winad_read offline_access`. With nothing else configured, `winthrop login` can read data but cannot change it; write requests return HTTP 403.

Write access requires a different OAuth application. Each application only grants the scopes on its own allow-list, so requesting extra scopes with the default client ID does not add write access. If you need to make changes, ask a WinAD administrator for the client ID of the write-enabled application, then log in once with both flags:

```sh
winthrop login --client-id "write-enabled-client-id" --scopes "winad_read winad_write offline_access"
```

Add `winad_verify` to the scopes if you also record contract verifications.

Keep in mind:

- Logins are stored per client ID, and each command uses the login of the configured client ID. Environment variables and `.env` still override the saved client ID, so a shell that sets them may use a different login.
- Scopes are fixed when you log in; token refreshes keep the original scopes. To change them, run `winthrop login` again.

### Downgrade Protection

`winthrop login` does not give up write access without your agreement. The protected scopes are `winad_write` and `winad_verify`. A login is refused when:

- it would replace the login for the same client ID, that login holds a protected scope, and the new login would drop any of its scopes;
- the login for another client ID holds a protected scope that the new login would not have (the other login is kept, but this one would not have that access);
- the scopes of an existing login cannot be determined, and the new login does not have both protected scopes.

The check runs before the browser step, using the requested scopes, and again with the scopes the server granted, before the new login is saved. A refused login leaves your logins and config file as they were. The refusal names the access at risk and shows how to log in with it. If several logins hold different protected scopes, a new login needs all of them; when no application grants them all, delete a login you no longer need or use `--force`. To downgrade on purpose, add `--force` to the same command:

```sh
winthrop login --force
```

`--force` prints a warning naming what is lost. If you no longer need the protected login, you can delete it instead with `winthrop logout`, which removes the login for the configured client ID (`WINTHROP_CLIENT_ID="that-client-id" winthrop logout` for another one).

The CLI keeps a record of each login's scopes in secure storage, tied to the login they were seen on. When it checks a login that the record does not describe (one made before this version, or changed since by an older version), it refreshes that login to learn its scopes and remembers them, even if the new login is then refused.

Commands running in parallel take turns changing stored logins, using an empty lock file at `~/.config/winthrop/login.lock`. The lock is not held while `login` waits for you to authorize in the browser. Nothing changes a stored login without the lock. If a command cannot get it within 45 seconds:

- `login`, with or without `--force`, stops without saving the new login, and `logout` stops without deleting anything.
- `token`, `api`, `whoami`, and `doctor` still use a cached access token while it is valid. If it has to be refreshed, they stop without refreshing.

Retry once other `winthrop` commands have finished. Taking the lock needs the lock file to exist already, or `~/.config/winthrop` to be writable so that it can be created.

A login made before this version is only protected across different client IDs once it has been used after upgrading (when a command refreshes its token, or `whoami` or `doctor` succeeds), or while the environment, `.env`, or config file names its client ID. `winthrop token` and `winthrop api` reuse a cached access token while it is valid, so they may not record the login for some time. After upgrading, run `winthrop whoami` once for each login you have, with the same environment variables or `.env` that you logged in with.

### Checking Scopes

`winthrop whoami` and `winthrop doctor` show the scopes of the current login, and `winthrop login` prints the scopes it was granted:

```sh
winthrop whoami
winthrop doctor
```

With `--json`, `whoami` adds a `scopes` array, or `scopes_error` if the lookup failed. A failed lookup does not make either command fail.

## Interactive Login

```sh
winthrop login
```

The command prints a verification URL and user code, attempts to open the browser, then waits until the device flow is approved, denied, expired, or timed out. On success, it stores the refresh token securely, prints the current user when `/api/v1/users/me` is available, and lists the granted scopes. See [Configuration](#configuration) for `--client-id`, `--scopes`, and `--force`.

## Access Tokens

The CLI caches the current access token in secure storage and reuses it until it has less than 60 seconds left before expiration.

For direct API reads, use `winthrop api` with an API path. It sends the current bearer token automatically and prints the raw response body to stdout:

```sh
winthrop api "/api/v1/coaches.json?q[first_name_eq]=Jason"
```

Use `-v` or `--verbose` to print safe request and response metadata to stderr while keeping stdout as the raw API response.

`winthrop token` is still available for scripts and generated clients. It prints only the access token to stdout; errors and guidance go to stderr.

```sh
TOKEN="$(winthrop token)"
curl -H "Authorization: Bearer $TOKEN" "$WINTHROP_API_BASE_URL/api/v1/users/me"
```

Python example:

```python
import subprocess

token = subprocess.check_output(["winthrop", "token"], text=True).strip()
headers = {"Authorization": f"Bearer {token}"}
```

## Generated Client Integration

Use a token-provider function instead of storing tokens in generated clients:

```python
import subprocess

def winthrop_access_token():
    return subprocess.check_output(["winthrop", "token"], text=True).strip()

client = GeneratedClient(
    base_url="https://api.example.com",
    token_provider=winthrop_access_token,
)
```

Apply the same pattern in Ruby or TypeScript: call `winthrop token` immediately before requests that need an `Authorization: Bearer ...` header.

## Shell Completion

Generate shell completion scripts with:

```sh
winthrop completion bash
winthrop completion zsh
winthrop completion fish
winthrop completion powershell
```

For the current shell session:

```sh
source <(winthrop completion bash)
source <(winthrop completion zsh)
winthrop completion fish | source
winthrop completion powershell | Out-String | Invoke-Expression
```

For persistent setup, install the generated script where your shell loads completions. Common examples:

```sh
# bash
mkdir -p ~/.local/share/bash-completion/completions
winthrop completion bash > ~/.local/share/bash-completion/completions/winthrop

# zsh
mkdir -p ~/.local/share/zsh/site-functions
winthrop completion zsh > ~/.local/share/zsh/site-functions/_winthrop
echo 'fpath=(~/.local/share/zsh/site-functions $fpath)' >> ~/.zshrc
echo 'autoload -Uz compinit; compinit' >> ~/.zshrc

# fish
mkdir -p ~/.config/fish/completions
winthrop completion fish > ~/.config/fish/completions/winthrop.fish
```

For PowerShell, add the output of `winthrop completion powershell` to your profile. Run `winthrop completion <shell> --help` for shell-specific instructions.

## Commands

```sh
winthrop login    # start device authorization login (--client-id, --scopes, --force)
winthrop token    # print a short-lived access token
winthrop api PATH # make an authenticated GET request to the Winthrop API
winthrop whoami   # print the current user and token scopes
winthrop logout   # delete the stored login for the configured client ID
winthrop doctor   # check config, storage, reachability, login state, and scopes
winthrop update   # update the CLI from the latest GitHub release
winthrop version  # print version and build metadata
winthrop completion SHELL # generate shell completion scripts
```

## Troubleshooting

Run:

```sh
winthrop doctor
```

Common fixes:

- Missing or invalid config: fix the setting named in the error, in the environment, `.env`, or `~/.config/winthrop/config.toml`.
- Secure storage failure: unlock or configure your OS credential store.
- Not logged in: run `winthrop login`.
- Token refresh failure: run `winthrop login` again.
- HTTP 403 on writes: check the scopes shown by `winthrop whoami`. Without `winad_write` the login is read-only; see [Read-Only by Default](#read-only-by-default).
- Login refused: it would lose write access. See [Downgrade Protection](#downgrade-protection).
- Auth/API unreachable: verify the base URL environment variables and network access.

## Releases

Maintainers publish a release by pushing a version tag:

```sh
git tag -s v0.1.0 -m "v0.1.0"
git push origin v0.1.0
```

The release workflow builds Linux, macOS, and Windows binaries and publishes checksums with the release artifacts.

## Development

```sh
go mod tidy
go test ./...
go build ./cmd/winthrop
```

package config

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

const (
	fileKeyClientID = "client_id"
	fileKeyScopes   = "scopes"

	maxSymlinkHops = 40
)

var (
	userHomeDir = os.UserHomeDir
	currentUser = user.Current
)

// File is the content of the config file. An empty field is not set.
type File struct {
	ClientID string `toml:"client_id,omitempty"`
	Scopes   string `toml:"scopes,omitempty"`
}

// FilePath returns <home>/.config/winthrop/config.toml on every OS.
// XDG_CONFIG_HOME is deliberately ignored so that a shell with a bare
// environment finds the same file.
func FilePath() (string, error) {
	home, err := homeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "winthrop", "config.toml"), nil
}

// LoadFile reads the config file. A missing file, or no known home directory,
// yields an empty File. Anything unexpected in the file is an error, so that a
// typo cannot silently fall back to the defaults.
func LoadFile() (File, error) {
	path, err := FilePath()
	if err != nil {
		return File{}, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return File{}, nil
	}
	if err != nil {
		return File{}, fmt.Errorf("read config file: %w", err)
	}
	return parseFile(path, string(raw))
}

// SaveFile replaces the content of the config file and returns its path. Empty
// fields are left out. If the config file is a symlink, its destination is
// written and the link is kept.
func SaveFile(file File) (string, error) {
	path, err := FilePath()
	if err != nil {
		return "", fmt.Errorf("save config file: %w", err)
	}
	file.ClientID = strings.TrimSpace(file.ClientID)
	file.Scopes = strings.TrimSpace(file.Scopes)
	if err := writeFile(path, file); err != nil {
		return "", fmt.Errorf("save config file %s: %w", path, err)
	}
	return path, nil
}

func homeDir() (string, error) {
	if home, err := userHomeDir(); err == nil && home != "" {
		return home, nil
	}
	current, err := currentUser()
	if err != nil {
		return "", fmt.Errorf("find home directory: %w", err)
	}
	if current.HomeDir == "" {
		return "", errors.New("find home directory: current user has none")
	}
	return current.HomeDir, nil
}

func parseFile(path string, content string) (File, error) {
	// Decoding into a map keeps key matching exact; decoding into a struct
	// would accept keys in any letter case.
	var values map[string]any
	if _, err := toml.Decode(content, &values); err != nil {
		return File{}, fmt.Errorf("parse config file %s: %w", path, err)
	}

	var file File
	for _, key := range slices.Sorted(maps.Keys(values)) {
		var field *string
		switch key {
		case fileKeyClientID:
			field = &file.ClientID
		case fileKeyScopes:
			field = &file.Scopes
		default:
			return File{}, fmt.Errorf("config file %s: unknown key %q (supported keys: %s, %s)", path, key, fileKeyClientID, fileKeyScopes)
		}
		value, ok := values[key].(string)
		if !ok {
			return File{}, fmt.Errorf("config file %s: %s must be a string", path, key)
		}
		*field = strings.TrimSpace(value)
		if *field == "" {
			return File{}, fmt.Errorf("config file %s: %s must not be blank", path, key)
		}
	}
	return file, nil
}

// writeFile writes to a temporary file and renames it into place, so that the
// config file is never left partly written.
func writeFile(path string, file File) error {
	var content bytes.Buffer
	if err := toml.NewEncoder(&content).Encode(file); err != nil {
		return err
	}
	target, err := followSymlinks(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, filepath.Base(target)+".*.tmp")
	if err != nil {
		return err
	}
	// After a successful rename there is nothing left to remove.
	defer os.Remove(temp.Name())

	_, writeErr := temp.Write(content.Bytes())
	if err := errors.Join(writeErr, temp.Sync(), temp.Close(), os.Chmod(temp.Name(), 0o600)); err != nil {
		return err
	}
	return os.Rename(temp.Name(), target)
}

// followSymlinks returns the file that path refers to. Unlike
// filepath.EvalSymlinks it also resolves a link whose destination does not
// exist yet.
func followSymlinks(path string) (string, error) {
	for range maxSymlinkHops {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return path, nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return path, nil
		}
		destination, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(destination) {
			// A relative destination starts at the link's real directory.
			dir, err := filepath.EvalSymlinks(filepath.Dir(path))
			if err != nil {
				return "", err
			}
			destination = filepath.Join(dir, destination)
		}
		path = destination
	}
	return "", errors.New("too many levels of symbolic links")
}

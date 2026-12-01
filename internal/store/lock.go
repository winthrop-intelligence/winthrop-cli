package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
)

const (
	loginLockName = "login.lock"
	// loginLockTimeout is longer than the 30 seconds that a refresh request,
	// made under the lock, may take.
	loginLockTimeout  = 45 * time.Second
	lockRetryInterval = 10 * time.Millisecond
)

// errLockHeld means that someone else holds the lock.
var errLockHeld = errors.New("lock is held")

// Lock takes the login lock, a file next to the config file, which a shell with a
// bare environment finds as well. It waits a while for another holder.
func (KeyringStore) Lock() (unlock func(), err error) {
	path, err := config.FilePath()
	if err != nil {
		return nil, fmt.Errorf("find the lock file: %w", err)
	}
	path = filepath.Join(filepath.Dir(path), loginLockName)
	unlock, err = lockFile(path, loginLockTimeout)
	if err != nil {
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return unlock, nil
}

// lockFile takes an exclusive lock on the file at path, creating it if needed,
// and waits up to timeout for another holder. The operating system releases the
// lock of a process that dies, so none is ever left behind. Locking writes
// nothing, so a file that can only be read, as in a sandbox, serves too.
func lockFile(path string, timeout time.Duration) (unlock func(), err error) {
	file, err := openLockFile(path)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		err := tryLock(file)
		if err == nil {
			return func() {
				releaseLock(file)
				_ = file.Close()
			}, nil
		}
		if !errors.Is(err, errLockHeld) || time.Now().After(deadline) {
			_ = file.Close()
			return nil, err
		}
		time.Sleep(lockRetryInterval)
	}
}

func openLockFile(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err == nil {
		return file, nil
	}
	if readOnly, readErr := os.Open(path); readErr == nil {
		return readOnly, nil
	}
	return nil, err
}

package store

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLockUsesFileNextToConfigFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	unlock, err := NewKeyringStore().Lock()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".config", "winthrop", "login.lock")
	if _, err := lockFile(path, 0); !errors.Is(err, errLockHeld) {
		t.Fatalf("error = %v, want %v", err, errLockHeld)
	}
	unlock()

	again, err := lockFile(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	again()
}

func TestLockFileWaitsForTheHolder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "login.lock")
	unlock, err := lockFile(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockFile(path, 30*time.Millisecond); !errors.Is(err, errLockHeld) {
		t.Fatalf("error = %v, want %v", err, errLockHeld)
	}

	time.AfterFunc(30*time.Millisecond, unlock)
	again, err := lockFile(path, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	again()
}

func TestLockFileExcludesOtherProcesses(t *testing.T) {
	const heldEnv = "WINTHROP_TEST_HELD_LOCK"
	if path := os.Getenv(heldEnv); path != "" {
		if _, err := lockFile(path, 0); !errors.Is(err, errLockHeld) {
			t.Fatalf("error = %v, want %v", err, errLockHeld)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "login.lock")
	unlock, err := lockFile(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	child := exec.Command(os.Args[0], "-test.run=^TestLockFileExcludesOtherProcesses$", "-test.count=1")
	child.Env = append(os.Environ(), heldEnv+"="+path)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("other process: %v\n%s", err, output)
	}
}

func TestLockFailsWhenItsFileCannotBeMade(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	// No directory can be made below a file.
	if err := os.WriteFile(home, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	unlock, err := NewKeyringStore().Lock()

	if err == nil {
		unlock()
		t.Fatal("lock succeeded, want error")
	}
	if !strings.Contains(err.Error(), "login.lock") {
		t.Fatalf("error = %v, want the lock file named", err)
	}
}

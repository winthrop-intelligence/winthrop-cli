//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package store

import (
	"errors"
	"os"
)

func tryLock(*os.File) error {
	return errors.ErrUnsupported
}

func releaseLock(*os.File) {}

//go:build !unix

package replaystate

import (
	"fmt"
	"io"
	"os"
)

// Where owners, modes and file locks are not Unix's, the directory is
// taken as it is and not locked: nvelox is released for Linux.

func checkDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return nil
}

type noLock struct{}

func (noLock) Close() error { return nil }

func lockDir(string) (io.Closer, error) { return noLock{}, nil }

func openNoFollow(path string) (*os.File, error) { return os.Open(path) }

func createNew(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func syncDir(string) error { return nil }

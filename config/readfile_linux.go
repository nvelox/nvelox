//go:build linux

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// procFD returns where the open descriptor fd is found under /proc. (A
// variable for the tests, which have no system without /proc.)
var procFD = func(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

// openNamedFile opens path for reading once what the name gives is known
// to be a regular file of maxNamedFile bytes at most, and looks the name up
// once only. The lookup takes an O_PATH descriptor, which opens nothing (no
// device acts on it) and stays with the file it reached, whatever is done
// to the name after. That file is looked at, then opened for reading
// through /proc/self/fd, which reaches the same file without walking the
// name again. Where /proc is not there, the portable way (openChecked).
func openNamedFile(path string) (*os.File, error) {
	pfd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	pf := os.NewFile(uintptr(pfd), path)
	defer pf.Close()
	looked, err := pf.Stat()
	if err != nil {
		return nil, err
	}
	if err := namedFileOK(path, looked); err != nil {
		return nil, err
	}
	link := procFD(pfd)
	fd, err := unix.Open(link, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT {
		// "No such file" is what this open says where /proc is not
		// mounted: the link itself is not there then, and the portable
		// way is all there is. It is also what a file's own open can say
		// (a filesystem that answers so for a file it showed a moment
		// ago). The link is there then, and the answer is the file's
		// error: to go on by the name would look it up a second time,
		// which this function is for not doing.
		if _, lerr := os.Lstat(link); errors.Is(lerr, fs.ErrNotExist) {
			return openChecked(path)
		}
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err == nil {
		err = namedFileOK(path, fi)
	}
	if err == nil && !os.SameFile(looked, fi) {
		err = fmt.Errorf("%s changed while it was opened", path)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

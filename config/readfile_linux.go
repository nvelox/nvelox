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

// sysOpen is the open system call. (A variable for the tests, which have a
// signal arrive in it.)
var sysOpen = unix.Open

// openAgain is sysOpen, tried again for as long as a signal interrupts it:
// a filesystem that waits for an answer (a network one, FUSE) hands the
// interruption on, and the opens of package os, which these replace, try
// again too.
func openAgain(path string, flags int) (int, error) {
	for {
		fd, err := sysOpen(path, flags, 0)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

// openNamedFile opens path for reading once what the name gives is known
// to be a regular file of maxNamedFile bytes at most, and looks the name up
// once only. The lookup takes an O_PATH descriptor, which opens nothing (no
// device acts on it) and stays with the file it reached, whatever is done
// to the name after. That file is looked at, then opened for reading
// through /proc/self/fd, which reaches the same file without walking the
// name again. Where /proc is not there, the portable way (openChecked).
func openNamedFile(path string) (*os.File, error) {
	pfd, err := openAgain(path, unix.O_PATH|unix.O_CLOEXEC)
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
	fd, err := openAgain(link, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC)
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

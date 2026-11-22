//go:build unix

package replaystate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// directory is the state directory, held open: what is done in it is done
// under the open directory, not under its name.
type directory struct{ f *os.File }

// openDir opens dir once it, and every directory on the way to it, is
// known to be nvelox's own to rely on (way), and checks the directory that
// was opened: it must be the user's that nvelox runs as, or root's, and
// its group and others must not be able to write it.
func openDir(dir string) (directory, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return directory{}, err
	}
	real, err := way(abs)
	if err != nil {
		return directory{}, err
	}
	fd, err := unix.Open(real, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return directory{}, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	d := directory{os.NewFile(uintptr(fd), real)}
	fi, err := d.f.Stat()
	if err != nil {
		d.Close()
		return directory{}, err
	}
	uid, _ := owner(fi)
	if euid := os.Geteuid(); uid != uint32(euid) && uid != 0 {
		d.Close()
		return directory{}, fmt.Errorf("%s belongs to user %d, not to the user nvelox runs as (%d) or to root: whoever owns it can take the notes away or put others in", dir, uid, euid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		d.Close()
		return directory{}, fmt.Errorf("%s has mode %#o: its group or others can write it, and with it take the notes away or put others in (chmod 700)", dir, fi.Mode().Perm())
	}
	return d, nil
}

// lookDir opens dir to read it, without any of openDir's checks.
func lookDir(dir string) (directory, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return directory{}, err
	}
	return directory{os.NewFile(uintptr(fd), dir)}, nil
}

// maxLinks is how many links the way to the state directory may lead
// through (the system's own limit is 40).
const maxLinks = 40

// way follows the path abs (from the root) to the directory it names, as
// the system does, and returns that directory's path without links. It
// refuses the path when someone other than root and the user nvelox runs
// as could put another directory in the place of one on the way: every
// directory gone through must be root's or that user's and writable by
// nobody else, the one a link lies in as much as the ones above the place
// it leads to, however many links follow one another. A directory that
// everyone may write but in which only an entry's owner may rename it
// (sticky, as /tmp) is gone through when the entry taken in it is root's
// or that user's.
func way(abs string) (string, error) {
	euid := uint32(os.Geteuid())
	ours := func(uid uint32) bool { return uid == 0 || uid == euid }
	sep := string(filepath.Separator)
	// at is the directory reached so far, a path without links; rest are
	// the names still to go.
	at, rest := sep, strings.Split(abs, sep)
	for links := 0; len(rest) > 0; {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			at = filepath.Dir(at)
			continue
		}
		fi, err := os.Stat(at)
		if err != nil {
			return "", err
		}
		uid, _ := owner(fi)
		open := fi.Mode().Perm()&0o022 != 0
		switch {
		case !ours(uid):
			return "", fmt.Errorf("%s, a directory above %s, belongs to user %d, not to the user nvelox runs as (%d) or to root: its owner can put another directory in the notes' place", at, abs, uid, euid)
		case open && fi.Mode()&os.ModeSticky == 0:
			return "", fmt.Errorf("%s, a directory above %s, has mode %#o: its group or others can write it, and with it put another directory in the notes' place", at, abs, fi.Mode().Perm())
		}
		next := filepath.Join(at, name)
		li, err := os.Lstat(next)
		if err != nil {
			return "", err
		}
		if open {
			// Sticky: others may make entries here, and only an entry's
			// owner may rename it.
			if uid, _ := owner(li); !ours(uid) {
				return "", fmt.Errorf("%s lies in %s, which everyone may write, and belongs to user %d, not to the user nvelox runs as (%d) or to root", next, at, uid, euid)
			}
		}
		if li.Mode()&os.ModeSymlink == 0 {
			if !li.IsDir() {
				// The system goes through no file either, not even
				// to come back up by "..".
				return "", fmt.Errorf("%s, on the way to %s, is not a directory", next, abs)
			}
			at = next
			continue
		}
		// A link: the way goes on where it points, from the directory it
		// lies in, or from the root.
		if links++; links > maxLinks {
			return "", fmt.Errorf("%s leads through more than %d links", abs, maxLinks)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			at = sep
		}
		rest = append(strings.Split(target, sep), rest...)
	}
	return at, nil
}

func owner(fi os.FileInfo) (uid uint32, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ^uint32(0), false
	}
	return st.Uid, true
}

func (d directory) Close() error { return d.f.Close() }

// lock takes the lock file name in the directory for this process, until
// what it returns is closed (or the process ends).
func (d directory) lock(name string) (io.Closer, error) {
	f, err := d.openat(name, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrInUse
		}
		return nil, err
	}
	return f, nil
}

// open opens the file name in the directory for reading, and no link in
// its place.
func (d directory) open(name string) (*os.File, error) {
	return d.openat(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
}

// create makes the file name in the directory, which must not be there,
// for this user alone.
func (d directory) create(name string) (*os.File, error) {
	f, err := d.openat(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	// The mode it was made with is cut by the umask, never widened; set on
	// the open file all the same, so that it is 600 whatever the umask.
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		d.remove(name)
		return nil, err
	}
	return f, nil
}

func (d directory) openat(name string, flags int, mode uint32) (*os.File, error) {
	for {
		fd, err := unix.Openat(int(d.f.Fd()), name, flags|unix.O_CLOEXEC, mode)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: name, Err: err}
		}
		return os.NewFile(uintptr(fd), name), nil
	}
}

func (d directory) rename(from, to string) error {
	if err := unix.Renameat(int(d.f.Fd()), from, int(d.f.Fd()), to); err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	return nil
}

func (d directory) remove(name string) error {
	if err := unix.Unlinkat(int(d.f.Fd()), name, 0); err != nil {
		return &os.PathError{Op: "remove", Path: name, Err: err}
	}
	return nil
}

// sync makes a rename in the directory last through a power cut.
func (d directory) sync() error { return d.f.Sync() }

// clear removes the files of the directory whose names begin with prefix
// and end with suffix: what a Save that was killed left behind. The caller
// holds the lock, so no Save is at work.
func (d directory) clear(prefix, suffix string) {
	names, err := d.f.Readdirnames(-1)
	if err != nil {
		return
	}
	for _, name := range names {
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) {
			d.remove(name)
		}
	}
}

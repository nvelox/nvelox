//go:build unix

package replaystate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func stateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func key(b byte) (k [16]byte) {
	for i := range k {
		k[i] = b
	}
	return k
}

// A first start finds no notes; what one process saves, the next one
// reads; the file is for the user alone, and written whole.
func TestStore_SaveAndOpen(t *testing.T) {
	dir := stateDir(t)
	s, notes, err := Open(dir)
	if err != nil || len(notes) != 0 {
		t.Fatalf("a first start: %d notes, %v", len(notes), err)
	}
	want := []Note{
		{Listener: "relay", Key: key(1), Time: 1_800_000_000},
		{Listener: "a name with \"quotes\" and\nlines", Key: key(2), Time: 1_800_000_007},
	}
	// A note without a time is not written.
	if err := s.Save(append(want[:2:2], Note{Listener: "nothing taken", Key: key(3)})); err != nil {
		t.Fatal(err)
	}
	if notes, err := read(filepath.Join(dir, fileName)); err != nil || len(notes) != 2 {
		t.Fatalf("after the first save the file holds %d notes, %v; want the two that have a time", len(notes), err)
	}
	fi, err := os.Stat(filepath.Join(dir, fileName))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v, mode %v; want it for the user alone (600)", err, fi.Mode().Perm())
	}
	// Saved again, with a newer time: the file is replaced whole.
	want[0].Time = 1_800_000_100
	if err := s.Save(want); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if got := strings.Join(names, " "); got != fileName+" "+lockName {
		t.Errorf("the directory holds %q, want the notes and the lock alone", got)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, notes, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if fmt.Sprint(notes) != fmt.Sprint(want) {
		t.Errorf("the next process read %v, want %v", notes, want)
	}
}

// Two nvelox on one directory would overwrite each other's notes: the
// second is refused, until the first has stopped.
func TestStore_OneProcessADirectory(t *testing.T) {
	dir := stateDir(t)
	first, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(dir); !errors.Is(err, ErrInUse) {
		t.Fatalf("a second process on the directory: %v, want ErrInUse", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, _, err := Open(dir)
	if err != nil {
		t.Fatalf("once the first has stopped: %v", err)
	}
	second.Close()
}

// Notes that cannot be read refuse the start: without them the copies
// they are for would pass. What is wrong is said without quoting the file.
func TestStore_DamagedNotes(t *testing.T) {
	good := `{"version":1,"notes":[{"listener":"relay","key":"01010101010101010101010101010101","time":1800000000}]}`
	for name, body := range map[string]string{
		"empty":                      "",
		"not JSON":                   "secret-looking text that must not be quoted",
		"cut short":                  good[:len(good)-20],
		"something after the notes":  good + "{}",
		"another version":            strings.Replace(good, `"version":1`, `"version":2`, 1),
		"no version":                 `{"notes":[]}`,
		"a key nothing reads":        strings.Replace(good, `"version":1`, `"version":1,"extra":true`, 1),
		"a key's ID of another size": strings.Replace(good, "01010101010101010101010101010101", "0101", 1),
		"a key's ID that is not hex": strings.Replace(good, "01010101010101010101010101010101", "zz010101010101010101010101010101", 1),
		"no listener":                strings.Replace(good, `"listener":"relay"`, `"listener":""`, 1),
		"no time":                    strings.Replace(good, "1800000000", "0", 1),
		"a time past any clock":      strings.Replace(good, "1800000000", "18000000000000000000", 1),
		"a time that is no number":   strings.Replace(good, "1800000000", `"soon"`, 1),
	} {
		dir := stateDir(t)
		if err := os.WriteFile(filepath.Join(dir, fileName), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := Open(dir)
		if !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v, want ErrDamaged", name, err)
			continue
		}
		if strings.Contains(err.Error(), "secret-looking") {
			t.Errorf("%s: the error quotes the file: %v", name, err)
		}
		// The directory is given up again: the next try is not "in use".
		if _, _, err := Open(dir); errors.Is(err, ErrInUse) {
			t.Errorf("%s: the refused start kept the directory", name)
		}
	}
	// Too many notes.
	dir := stateDir(t)
	var b strings.Builder
	b.WriteString(`{"version":1,"notes":[`)
	for i := range MaxNotes + 1 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"listener":"l%d","key":"01010101010101010101010101010101","time":1800000000}`, i)
	}
	b.WriteString("]}")
	if err := os.WriteFile(filepath.Join(dir, fileName), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(dir); !errors.Is(err, ErrDamaged) {
		t.Errorf("%d notes: %v, want ErrDamaged", MaxNotes+1, err)
	}
	// The good file is read.
	dir = stateDir(t)
	if err := os.WriteFile(filepath.Join(dir, fileName), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	s, notes, err := Open(dir)
	if err != nil || len(notes) != 1 || notes[0] != (Note{Listener: "relay", Key: key(1), Time: 1_800_000_000}) {
		t.Fatalf("the notes as they are written: %v, %v", notes, err)
	}
	s.Close()
}

// What stands where the notes should be, and is no file of notes, refuses
// the start too: a link (to a file that would read as notes), a FIFO (the
// open must not wait for a writer), a directory.
func TestStore_NotAFile(t *testing.T) {
	good := `{"version":1,"notes":[]}`
	for name, plant := range map[string]func(dir, path string) error{
		"a link to notes elsewhere": func(dir, path string) error {
			elsewhere := filepath.Join(filepath.Dir(dir), "elsewhere.json")
			if err := os.WriteFile(elsewhere, []byte(good), 0o600); err != nil {
				return err
			}
			return os.Symlink(elsewhere, path)
		},
		"a FIFO":      func(_, path string) error { return unix.Mkfifo(path, 0o600) },
		"a directory": func(_, path string) error { return os.Mkdir(path, 0o700) },
	} {
		dir := stateDir(t)
		if err := plant(dir, filepath.Join(dir, fileName)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Open(dir); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s in the notes' place: %v, want ErrDamaged", name, err)
		}
	}
}

// A FIFO that someone writes notes into is no file of notes either: what
// is read must be a file that lies there.
func TestStore_AFIFOThatIsWritten(t *testing.T) {
	dir := stateDir(t)
	path := filepath.Join(dir, fileName)
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	written := make(chan struct{})
	go func() {
		defer close(written)
		w, err := os.OpenFile(path, os.O_WRONLY, 0) // waits for a reader
		if err != nil {
			return
		}
		w.Write([]byte(`{"version":1,"notes":[]}`))
		w.Close()
	}()
	_, _, err := Open(dir)
	if !errors.Is(err, ErrDamaged) {
		t.Errorf("a FIFO that someone writes notes into, in the notes' place: %v, want ErrDamaged", err)
	}
	// Let the writer go: a reader of the test's own.
	r, rerr := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	<-written
	if rerr == nil {
		r.Close()
	}
}

// A save that fails after its new file is written leaves no such file
// behind: here the notes' name is taken by a directory, which a rename
// cannot replace.
func TestStore_SaveThatCannotReplace(t *testing.T) {
	dir := stateDir(t)
	s, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	path := filepath.Join(dir, fileName)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "in the way"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Save([]Note{{Listener: "relay", Key: key(1), Time: 1_800_000_000}}); err == nil {
		t.Fatal("a save over a directory: no error")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != fileName && e.Name() != lockName {
			t.Errorf("after the save that failed, %q was left behind in the directory", e.Name())
		}
	}
}

// The directory must be there, a directory, and writable by the user
// alone: whoever can write it can take the notes away or put others in.
func TestStore_TheDirectory(t *testing.T) {
	base := t.TempDir()
	if _, _, err := Open(filepath.Join(base, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a directory that is not there: %v", err)
	}
	notDir := filepath.Join(base, "file")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(notDir); err == nil || !strings.Contains(err.Error(), "is not a directory") {
		t.Errorf("a file as the directory: %v", err)
	}
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777, 0o720, 0o702} {
		dir := filepath.Join(base, fmt.Sprintf("mode-%o", mode))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "its group or others can write it") {
			t.Errorf("a directory of mode %o: %v, want it refused", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o700, 0o750, 0o755} {
		dir := filepath.Join(base, fmt.Sprintf("mode-%o", mode))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		s, _, err := Open(dir)
		if err != nil {
			t.Errorf("a directory of mode %o: %v", mode, err)
			continue
		}
		s.Close()
	}
}

// A save that cannot be made leaves the notes as they were, and nothing
// else behind.
func TestStore_SaveThatFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a directory whatever its mode")
	}
	dir := stateDir(t)
	s, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	first := []Note{{Listener: "relay", Key: key(1), Time: 1_800_000_000}}
	if err := s.Save(first); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if err := s.Save([]Note{{Listener: "relay", Key: key(1), Time: 1_800_000_500}}); err == nil {
		t.Fatal("a save into a directory that cannot be written: no error")
	}
	os.Chmod(dir, 0o700)
	notes, err := read(filepath.Join(dir, fileName))
	if err != nil || fmt.Sprint(notes) != fmt.Sprint(first) {
		t.Errorf("after the save that failed: %v, %v; want the notes as they were", notes, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("%d entries in the directory after the save that failed, want the notes and the lock", len(entries))
	}
}

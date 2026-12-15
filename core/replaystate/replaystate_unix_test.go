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

// tempDir is t.TempDir for this user alone: what the testing package
// makes may be writable by the user's group, and a state directory is
// refused below such a one.
func tempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func stateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(tempDir(t), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// readIn reads the notes' file of dir as it lies there.
func readIn(t *testing.T, dir string) ([]Note, error) {
	t.Helper()
	d, err := lookDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	return read(d)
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
		{Key: key(1), Time: 1_800_000_000},
		{Key: key(2), Time: 1_800_000_007},
	}
	// A note without a time is not written.
	if err := s.Save(append(want[:2:2], Note{Key: key(3)})); err != nil {
		t.Fatal(err)
	}
	if notes, err := readIn(t, dir); err != nil || len(notes) != 2 {
		t.Fatalf("after the first save the file holds %d notes, %v; want the two that have a time", len(notes), err)
	}
	// A note is a key's ID and a time: no name of the configuration is
	// in the file.
	raw, err := os.ReadFile(filepath.Join(dir, fileName))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(raw), `{"version":1,"notes":[{"key":"01010101010101010101010101010101","time":1800000000},{"key":"02020202020202020202020202020202","time":1800000007}]}`+"\n"; got != want {
		t.Fatalf("the file holds\n%swant\n%s", got, want)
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
	good := `{"version":1,"notes":[{"key":"01010101010101010101010101010101","time":1800000000}]}`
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
		"a note with more than that": strings.Replace(good, `{"key"`, `{"listener":"relay","key"`, 1),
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
		fmt.Fprintf(&b, `{"key":"%032x","time":1800000000}`, i)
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
	if err != nil || len(notes) != 1 || notes[0] != (Note{Key: key(1), Time: 1_800_000_000}) {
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
// is read must be a file that lies there. (The notes are in the FIFO
// before the start looks: a reader of the test's own lets the writer open
// it, and keeps what was written there once the writer is gone.)
func TestStore_AFIFOThatIsWritten(t *testing.T) {
	dir := stateDir(t)
	path := filepath.Join(dir, fileName)
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	keep, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer keep.Close()
	w, err := os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(`{"version":1,"notes":[]}`)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	s, _, err := Open(dir)
	if !errors.Is(err, ErrDamaged) {
		t.Errorf("a FIFO that someone writes notes into, in the notes' place: %v, want ErrDamaged", err)
	}
	if err == nil {
		s.Close()
	}
}

// The directories above count too: whoever can write one of them can put
// another directory in the notes' place, before a start (it would find no
// notes) or while nvelox runs. Open refuses a directory that lies below
// one others can write, by its name as given and by the place a link
// leads to. Once open, nvelox goes by the directory it opened: a name that
// is given to another directory changes nothing.
func TestStore_TheDirectoriesAbove(t *testing.T) {
	base := tempDir(t)
	mk := func(parts ...string) string {
		dir := filepath.Join(append([]string{base}, parts...)...)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	// A directory above that its group, or everyone, may write.
	for _, mode := range []os.FileMode{0o770, 0o777, 0o702} {
		dir := mk(fmt.Sprintf("open-%o", mode), "state")
		if err := os.Chmod(filepath.Dir(dir), mode); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "a directory above") {
			t.Errorf("a state directory below one of mode %o: %v, want it refused for the directory above", mode, err)
		}
		os.Chmod(filepath.Dir(dir), 0o700)
	}
	// One that everyone may write but only an entry's owner may rename
	// (as /tmp is): taken, the entry gone through being this user's.
	sticky := mk("sticky", "state")
	if err := os.Chmod(filepath.Dir(sticky), 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if s, _, err := Open(sticky); err != nil {
		t.Errorf("a state directory of this user's in a sticky directory: %v", err)
	} else {
		s.Close()
	}
	// A link on the way that leads below a directory others can write.
	target := mk("writable", "state")
	if err := os.Chmod(filepath.Dir(target), 0o777); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(mk("safe"), "state")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(link); err == nil || !strings.Contains(err.Error(), "a directory above") {
		t.Errorf("a name that leads, by a link, below a directory others can write: %v, want it refused", err)
	}
	os.Chmod(filepath.Dir(target), 0o700)
	// A link to a directory that is safe is followed.
	if s, _, err := Open(link); err != nil {
		t.Errorf("a name that leads, by a link, to a directory of this user's: %v", err)
	} else {
		s.Close()
	}

	// The name is given to another directory while nvelox runs: the notes
	// go on into the directory that was opened, checked and locked.
	dir := mk("held", "state")
	s, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	moved := filepath.Join(filepath.Dir(dir), "moved")
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	other := mk("held", "state")
	if err := os.Chmod(other, 0o777); err != nil {
		t.Fatal(err)
	}
	want := []Note{{Key: key(1), Time: 1_800_000_000}}
	if err := s.Save(want); err != nil {
		t.Fatalf("a save after the name was given to another directory: %v", err)
	}
	if notes, err := readIn(t, moved); err != nil || fmt.Sprint(notes) != fmt.Sprint(want) {
		t.Errorf("the directory that was opened holds %v, %v; want the notes saved after its name was given away", notes, err)
	}
	if entries, _ := os.ReadDir(other); len(entries) != 0 {
		t.Errorf("the directory that got the name holds %d entries: nvelox wrote under the name, not in the directory it opened", len(entries))
	}
}

// The way to the state directory may lead through links, one after the
// other. Every directory gone through is on the way: the one a link lies
// in as much as the ones above the place it leads to. Whoever can write
// the directory of a second link can point that link at another
// directory, and the notes with it.
func TestStore_ALinkThatLeadsToALink(t *testing.T) {
	base := tempDir(t)
	mk := func(parts ...string) string {
		dir := filepath.Join(append([]string{base}, parts...)...)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	target := mk("kept", "state")
	between := mk("between")
	second := filepath.Join(between, "state")
	if err := os.Symlink(target, second); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(mk("named"), "state")
	if err := os.Symlink(second, first); err != nil {
		t.Fatal(err)
	}
	if s, _, err := Open(first); err != nil {
		t.Fatalf("a name that leads through two links, every directory on the way this user's: %v", err)
	} else {
		s.Close()
	}
	if err := os.Chmod(between, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(first); err == nil || !strings.Contains(err.Error(), "a directory above") || !strings.Contains(err.Error(), between) {
		t.Errorf("a name that leads through two links, the second of them in a directory others can write: %v, want it refused for that directory", err)
	}
	os.Chmod(between, 0o700)
	// The place two links lead to, below a directory others can write.
	if err := os.Chmod(filepath.Dir(target), 0o777); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(first); err == nil || !strings.Contains(err.Error(), "a directory above") {
		t.Errorf("a name that leads through two links, below a directory others can write: %v, want it refused", err)
	}
	os.Chmod(filepath.Dir(target), 0o700)
	// A link that says where to go from the directory it lies in.
	relative := filepath.Join(mk("beside"), "state")
	if err := os.Symlink(filepath.Join("..", "kept", "state"), relative); err != nil {
		t.Fatal(err)
	}
	if s, _, err := Open(relative); err != nil {
		t.Errorf("a link that leads on from its own directory: %v", err)
	} else {
		s.Close()
	}
	// A link that leads through a file and back up leads nowhere, as for
	// the system.
	file := filepath.Join(mk("beside"), "a-file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sep := string(filepath.Separator)
	through := filepath.Join(mk("through"), "state")
	if err := os.Symlink(file+sep+".."+sep+".."+sep+"kept"+sep+"state", through); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(through); err == nil || !strings.Contains(err.Error(), "is not a directory") {
		t.Errorf("a link that leads through a file and back up: %v, want it refused", err)
	}
	// Links that lead to one another lead nowhere.
	round := mk("round")
	if err := os.Symlink(filepath.Join(round, "b"), filepath.Join(round, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(round, "a"), filepath.Join(round, "b")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(filepath.Join(round, "a")); err == nil || !strings.Contains(err.Error(), "links") {
		t.Errorf("links that lead to one another: %v, want the directory refused", err)
	}
}

// What a process that was killed while it wrote left behind is cleared by
// the next one that takes the directory; nothing else is touched.
func TestStore_LeftoversOfAKilledProcess(t *testing.T) {
	dir := stateDir(t)
	left := []string{".proxy-replay.json.1.tmp", ".proxy-replay.json.4194304.tmp"}
	kept := []string{"something else.tmp", ".proxy-replay.json.tmp.keep", "proxy-replay.json.1.tmp.old"}
	for _, name := range append(append([]string{}, left...), kept...) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, name := range left {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s, left by a process that was killed, is still there after the next start (%v)", name, err)
		}
	}
	for _, name := range kept {
		if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s, which is no leftover of a save, was removed: %v", name, err)
		}
	}
}

// nvelox writes no notes that its next start would refuse: more notes
// than a file holds are not written, the file staying as it was; and as
// many as it holds, each as long as a note gets, are read again.
func TestStore_WritesWhatItReads(t *testing.T) {
	dir := stateDir(t)
	s, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	first := []Note{{Key: key(1), Time: 1_800_000_000}}
	if err := s.Save(first); err != nil {
		t.Fatal(err)
	}
	// The longest notes there are: the latest time a note holds.
	many := make([]Note, MaxNotes+1)
	for i := range many {
		many[i] = Note{Time: MaxTime}
		many[i].Key[0], many[i].Key[1], many[i].Key[2] = byte(i), byte(i>>8), byte(i>>16)
	}
	if err := s.Save(many); !errors.Is(err, ErrTooMany) {
		t.Errorf("%d notes: %v, want ErrTooMany", len(many), err)
	}
	if notes, err := readIn(t, dir); err != nil || fmt.Sprint(notes) != fmt.Sprint(first) {
		t.Errorf("after the save that was refused: %d notes, %v; want the file as it was", len(notes), err)
	}
	if err := s.Save(many[:MaxNotes]); err != nil {
		t.Errorf("%d notes: %v", MaxNotes, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, fileName)); err != nil || fi.Size() > maxSize {
		t.Errorf("the file of %d notes: %v, %d bytes; a start reads at most %d", MaxNotes, err, fi.Size(), maxSize)
	}
	s.Close()
	if s, notes, err := Open(dir); err != nil || len(notes) != MaxNotes {
		t.Errorf("the next start: %d notes, %v; want the %d that were written", len(notes), err, MaxNotes)
	} else {
		s.Close()
	}
}

// What a check of the configuration can say without taking the directory:
// that it is there and a directory, and that its notes can be read.
func TestLook(t *testing.T) {
	base := tempDir(t)
	if err := Look(filepath.Join(base, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a directory that is not there: %v", err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Look(file); err == nil || !strings.Contains(err.Error(), "is not a directory") {
		t.Errorf("a file: %v", err)
	}
	dir := stateDir(t)
	if err := Look(dir); err != nil {
		t.Errorf("a directory without notes: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, fileName), []byte("not the notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Look(dir); !errors.Is(err, ErrDamaged) {
		t.Errorf("notes that cannot be read: %v, want ErrDamaged", err)
	}
	// Notes this user may not read are not damaged notes: the look says
	// nothing of them (it may be another user's than nvelox serves as),
	// and a start says who cannot read them, not to move them away.
	if os.Geteuid() != 0 {
		locked := stateDir(t)
		if err := os.WriteFile(filepath.Join(locked, fileName), []byte(`{"version":1,"notes":[]}`), 0); err != nil {
			t.Fatal(err)
		}
		if err := Look(locked); err != nil {
			t.Errorf("notes this user may not read: %v, want nothing said", err)
		}
		_, _, err := Open(locked)
		if !errors.Is(err, os.ErrPermission) || errors.Is(err, ErrDamaged) || strings.Contains(err.Error(), "move the file away") {
			t.Errorf("a start with notes its user may not read: %v; want it refused for the permission, not as damaged notes to move away", err)
		}
		if _, _, err := Open(locked); errors.Is(err, ErrInUse) {
			t.Error("the refused start kept the directory")
		}
	}
	// It takes nothing: a nvelox that runs keeps its directory.
	good := stateDir(t)
	s, _, err := Open(good)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Save([]Note{{Key: key(1), Time: 1_800_000_000}}); err != nil {
		t.Fatal(err)
	}
	if err := Look(good); err != nil {
		t.Errorf("a directory a running nvelox holds: %v", err)
	}
	if entries, _ := os.ReadDir(good); len(entries) != 2 {
		t.Errorf("after a look the directory holds %d entries, want the notes and the lock", len(entries))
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
	if err := s.Save([]Note{{Key: key(1), Time: 1_800_000_000}}); err == nil {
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
	base := tempDir(t)
	if _, _, err := Open(filepath.Join(base, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a directory that is not there: %v", err)
	}
	notDir := filepath.Join(base, "file")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(notDir); err == nil || !strings.Contains(err.Error(), "not a directory") {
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
	first := []Note{{Key: key(1), Time: 1_800_000_000}}
	if err := s.Save(first); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if err := s.Save([]Note{{Key: key(1), Time: 1_800_000_500}}); err == nil {
		t.Fatal("a save into a directory that cannot be written: no error")
	}
	os.Chmod(dir, 0o700)
	notes, err := readIn(t, dir)
	if err != nil || fmt.Sprint(notes) != fmt.Sprint(first) {
		t.Errorf("after the save that failed: %v, %v; want the notes as they were", notes, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("%d entries in the directory after the save that failed, want the notes and the lock", len(entries))
	}
}

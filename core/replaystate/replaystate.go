// Package replaystate keeps server.state_dir: what nvelox notes so that it
// outlives a restart.
//
// A receiver holds the counters of its relays' signed PROXY headers in
// memory. One that starts holds none, and takes its start from a clock
// that may have been set back: a copy of a datagram the process before it
// took would be new to it. So a nvelox notes, for each key its relays sign
// with, the newest signed time it took a datagram header of, and the next
// one takes none signed at or before that time (proxy.KeyNote). A note
// belongs to its key, whichever listeners have it: no name of the
// configuration is in the file.
//
// The notes are one small file in a directory of nvelox's own. Whoever
// can write that directory, or put another in its place, can take the
// notes away (copies pass again, as without them) or put in notes that
// refuse every relay. So the directory, and every directory on the way to
// it, through every link, must be the user's that nvelox runs as or
// root's, and writable by nobody else (a directory that everyone may write
// but only an entry's owner may rename, as /tmp, may be on the way): Open
// refuses any other. The directory is then held open, and everything is
// done in it, not under its name: a name that is given to another
// directory later changes nothing. A lock on a second file keeps two
// nvelox from writing one directory. The file is written whole, to a new
// name that is then renamed over it, so a crash leaves the old notes or
// the new ones.
package replaystate

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	fileName = "proxy-replay.json"
	lockName = "proxy-replay.lock"
	// version is the file's format.
	version = 1
	// MaxNotes bounds the notes Open reads, and the notes Save writes:
	// nvelox writes no notes that its next start would refuse. maxSize
	// bounds the bytes Open reads: a note is a key's ID and a time, and
	// MaxNotes of them are well below it. MaxTime bounds a note's time
	// (the year 2255: past it a time no longer fits in nanoseconds).
	maxSize  = 16 << 20
	MaxNotes = 1 << 16
	MaxTime  = 9_000_000_000
)

// ErrTooMany: more notes than a file of notes holds.
var ErrTooMany = errors.New("more notes than the file holds")

// Note is the newest signed time (unix seconds) a datagram header was
// taken of with one key, named by its ID (proxy.KeyID).
type Note struct {
	Key  [16]byte
	Time uint64
}

type fileNote struct {
	Key  string `json:"key"`
	Time uint64 `json:"time"`
}

type file struct {
	Version int        `json:"version"`
	Notes   []fileNote `json:"notes"`
}

// ErrInUse: another process holds the directory.
var ErrInUse = errors.New("another nvelox uses this directory (two would overwrite each other's notes)")

// ErrDamaged: the file is there and is not notes this version reads. The
// start is refused, as starting without the notes would let the copies
// they are for pass.
var ErrDamaged = errors.New("the notes cannot be read; to start without them, move the file away (copies of datagrams taken before then pass as they do without server.state_dir)")

// Store is an open server.state_dir.
type Store struct {
	dir  directory
	lock io.Closer
}

// Open takes the directory dir for this process and returns the notes the
// process before left in it (none when the file is not there: a first
// start). It refuses a directory that is not there, that others can write
// or put another in the place of, that another process holds (ErrInUse),
// and notes it cannot read (ErrDamaged). What processes that were killed
// while they wrote left behind is cleared.
func Open(dir string) (*Store, []Note, error) {
	d, err := openDir(dir)
	if err != nil {
		return nil, nil, err
	}
	lock, err := d.lock(lockName)
	if err != nil {
		d.Close()
		return nil, nil, err
	}
	notes, err := read(d)
	if err != nil {
		lock.Close()
		d.Close()
		return nil, nil, err
	}
	d.clear(tmpPrefix, tmpSuffix)
	return &Store{dir: d, lock: lock}, notes, nil
}

// Look is what a check of the configuration, and a start before it binds a
// port, can say about the directory dir without taking it: that it is a
// directory, and, where this user may read them, that its notes can be
// read. A directory or notes this user may not read are passed over: the
// check may be run by another user than nvelox serves as. (Whose the
// directory is and who may write it is looked at by Open, as the user
// nvelox serves as.)
func Look(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	d, err := lookDir(dir)
	if err != nil {
		return nil // not this user's to read
	}
	defer d.Close()
	if _, err := read(d); err != nil && !errors.Is(err, os.ErrPermission) {
		return err
	}
	return nil
}

// The temporary name a Save writes to: .proxy-replay.json.<pid>.tmp.
const tmpPrefix, tmpSuffix = "." + fileName + ".", ".tmp"

// read returns the notes of the file in d, none when it is not there.
func read(d directory) ([]Note, error) {
	f, err := d.open(fileName)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if errors.Is(err, os.ErrPermission) {
		// Notes this user may not read are not damaged notes: nothing
		// is known of them, and nothing is to be moved away.
		return nil, fmt.Errorf("the user nvelox runs as must be able to read its notes: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %v", fileName, ErrDamaged, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %v", fileName, ErrDamaged, err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxSize {
		return nil, fmt.Errorf("%s: %w: it is not a regular file of at most %d bytes", fileName, ErrDamaged, maxSize)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(data) > maxSize {
		return nil, fmt.Errorf("%s: %w: it cannot be read whole", fileName, ErrDamaged)
	}
	// What is wrong with the file is said without quoting it: the file
	// is read before anything is known of it.
	var in file
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.More() {
		return nil, fmt.Errorf("%s: %w: it is not the notes' format", fileName, ErrDamaged)
	}
	if in.Version != version {
		return nil, fmt.Errorf("%s: %w: its version is %d, this nvelox reads %d", fileName, ErrDamaged, in.Version, version)
	}
	if len(in.Notes) > MaxNotes {
		return nil, fmt.Errorf("%s: %w: it holds more than %d notes", fileName, ErrDamaged, MaxNotes)
	}
	notes := make([]Note, 0, len(in.Notes))
	for i, n := range in.Notes {
		var note Note
		id, err := hex.DecodeString(n.Key)
		if err != nil || len(id) != len(note.Key) || n.Time == 0 || n.Time > MaxTime {
			return nil, fmt.Errorf("%s: %w: note %d is not a key's ID and a time", fileName, ErrDamaged, i+1)
		}
		note.Time = n.Time
		copy(note.Key[:], id)
		notes = append(notes, note)
	}
	return notes, nil
}

// Save writes notes as the file of the directory: to a new name, which is
// then renamed over it. A note without a time is left out. More notes
// than Open reads are not written (ErrTooMany): the file stays as it is.
func (s *Store) Save(notes []Note) error {
	out := file{Version: version, Notes: make([]fileNote, 0, len(notes))}
	for _, n := range notes {
		if n.Time == 0 {
			continue
		}
		out.Notes = append(out.Notes, fileNote{Key: hex.EncodeToString(n.Key[:]), Time: min(n.Time, MaxTime)})
	}
	if len(out.Notes) > MaxNotes {
		return fmt.Errorf("%w: %d notes, at most %d", ErrTooMany, len(out.Notes), MaxNotes)
	}
	data, err := json.Marshal(out)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := fmt.Sprintf("%s%d%s", tmpPrefix, os.Getpid(), tmpSuffix)
	f, err := s.dir.create(tmp)
	if errors.Is(err, os.ErrExist) {
		// Left by a process that had this ID and died between the write
		// and the rename.
		if rmErr := s.dir.remove(tmp); rmErr != nil {
			return rmErr
		}
		f, err = s.dir.create(tmp)
	}
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = s.dir.rename(tmp, fileName)
	}
	if err != nil {
		s.dir.remove(tmp)
		return err
	}
	return s.dir.sync()
}

// Close gives the directory up for another process.
func (s *Store) Close() error {
	err := s.lock.Close()
	if cerr := s.dir.Close(); err == nil {
		err = cerr
	}
	return err
}

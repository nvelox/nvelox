// Package replaystate keeps server.state_dir: what nvelox notes so that it
// outlives a restart.
//
// A receiver holds the counters of its relays' signed PROXY headers in
// memory. One that starts holds none, and takes its start from a clock
// that may have been set back: a copy of a datagram the process before it
// took would be new to it. So a nvelox notes, for each listener and key,
// the newest signed time it took a datagram header of, and the next one
// takes none signed at or before that time (proxy.KeyNote).
//
// The notes are one small file in a directory of nvelox's own. Whoever
// can write that directory can take the notes away (copies pass again, as
// without them) or put in notes that refuse every relay: the directory
// must be the user's that nvelox runs as (or root's) and writable by
// nobody else, or Open refuses it. A lock on a second file keeps two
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
	"path/filepath"
)

const (
	fileName = "proxy-replay.json"
	lockName = "proxy-replay.lock"
	// version is the file's format.
	version = 1
	// maxSize and MaxNotes bound what Open reads; MaxTime bounds a note's
	// time (the year 2255: past it a time no longer fits in nanoseconds).
	maxSize  = 16 << 20
	MaxNotes = 1 << 16
	MaxTime  = 9_000_000_000
)

// Note is the newest signed time (unix seconds) a listener took a
// datagram header of with one key, named by its ID (proxy.KeyID).
type Note struct {
	Listener string
	Key      [16]byte
	Time     uint64
}

type fileNote struct {
	Listener string `json:"listener"`
	Key      string `json:"key"`
	Time     uint64 `json:"time"`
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
	dir  string
	lock io.Closer
}

// Open takes the directory dir for this process and returns the notes the
// process before left in it (none when the file is not there: a first
// start). It refuses a directory that is not there, that others can write,
// that another process holds (ErrInUse), and notes it cannot read
// (ErrDamaged).
func Open(dir string) (*Store, []Note, error) {
	if err := checkDir(dir); err != nil {
		return nil, nil, err
	}
	lock, err := lockDir(filepath.Join(dir, lockName))
	if err != nil {
		return nil, nil, err
	}
	notes, err := read(filepath.Join(dir, fileName))
	if err != nil {
		lock.Close()
		return nil, nil, err
	}
	return &Store{dir: dir, lock: lock}, notes, nil
}

// read returns the notes of the file at path, none when it is not there.
func read(path string) ([]Note, error) {
	f, err := openNoFollow(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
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
		if err != nil || len(id) != len(note.Key) || n.Listener == "" || len(n.Listener) > 1024 || n.Time == 0 || n.Time > MaxTime {
			return nil, fmt.Errorf("%s: %w: note %d is not a listener, a key's ID and a time", fileName, ErrDamaged, i+1)
		}
		note.Listener, note.Time = n.Listener, n.Time
		copy(note.Key[:], id)
		notes = append(notes, note)
	}
	return notes, nil
}

// Save writes notes as the file of the directory: to a new name, which is
// then renamed over it. A note without a time is left out.
func (s *Store) Save(notes []Note) error {
	out := file{Version: version, Notes: make([]fileNote, 0, len(notes))}
	for _, n := range notes {
		if n.Time == 0 || n.Listener == "" {
			continue
		}
		out.Notes = append(out.Notes, fileNote{Listener: n.Listener, Key: hex.EncodeToString(n.Key[:]), Time: min(n.Time, MaxTime)})
	}
	data, err := json.Marshal(out)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := filepath.Join(s.dir, fileName)
	tmp := filepath.Join(s.dir, fmt.Sprintf(".%s.%d.tmp", fileName, os.Getpid()))
	f, err := createNew(tmp)
	if errors.Is(err, os.ErrExist) {
		// Left by a process that had this ID and died between the write
		// and the rename.
		if rmErr := os.Remove(tmp); rmErr != nil {
			return rmErr
		}
		f, err = createNew(tmp)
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
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(s.dir)
}

// Close gives the directory up for another process.
func (s *Store) Close() error { return s.lock.Close() }

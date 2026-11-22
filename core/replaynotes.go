package core

// server.state_dir at work: where the listeners' trusts note, for each of
// their keys, the newest signed time they took a datagram header of
// (proxy.KeyNote), and the file that carries those times to the nvelox
// that starts next (core/replaystate).

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nvelox/core/logging"
	"nvelox/core/replaystate"
	"nvelox/proxy"
)

const (
	// replayNoteEvery is how often the notes are written, while they
	// change.
	replayNoteEvery = time.Second
	// replayNoteAhead (seconds): a note is written this far ahead of the
	// newest time taken, so that what is taken before the next write is
	// in the file already: a nvelox that is killed leaves notes that
	// hold. The one that starts after it then refuses its relays'
	// datagrams signed up to this long after the newest the killed one
	// took. A clean stop writes the times as they are.
	replayNoteAhead = 5
	// replayNotesUnused bounds the notes kept for keys this process has
	// not (a key that was taken out stays noted: put back, its old
	// datagrams must not pass); past it the oldest go.
	replayNotesUnused = 4096
)

// replayNote is the note of one key. One key has one note, whichever
// listeners have the key: a datagram is worth something to whoever
// recorded it for as long as its key is, on any of them.
type replayNote struct {
	newest atomic.Uint64 // the newest signed time this process took (0: none)
	floor  uint64        // the time the process before noted (0: none)
	used   bool          // a listener of this process has the key
}

// replayNotes is the open server.state_dir.
type replayNotes struct {
	store *replaystate.Store

	mu    sync.Mutex
	m     map[proxy.KeyID]*replayNote
	wrote map[proxy.KeyID]uint64 // what the file holds

	stop, done chan struct{}
	lastErr    time.Time // when a failed write was last logged
	// failed is told of every write that failed
	// (nvelox_state_dir_write_errors_total).
	failed func()
}

// openReplayNotes opens dir and takes the notes of the process before as
// the floors of this one's.
func openReplayNotes(dir string) (*replayNotes, error) {
	store, loaded, err := replaystate.Open(dir)
	if err != nil {
		return nil, err
	}
	n := &replayNotes{store: store, m: make(map[proxy.KeyID]*replayNote, len(loaded)), wrote: make(map[proxy.KeyID]uint64, len(loaded)),
		stop: make(chan struct{}), done: make(chan struct{})}
	for _, l := range loaded {
		if e := n.m[l.Key]; e == nil || l.Time > e.floor {
			n.m[l.Key] = &replayNote{floor: l.Time}
			n.wrote[l.Key] = l.Time
		}
	}
	return n, nil
}

// of returns where a trust notes for the key id (proxy.Trust.SetNotes).
func (n *replayNotes) of(id proxy.KeyID) proxy.KeyNote {
	n.mu.Lock()
	defer n.mu.Unlock()
	e := n.m[id]
	if e == nil {
		e = &replayNote{}
		n.m[id] = e
	}
	e.used = true
	return proxy.KeyNote{Newest: &e.newest, Floor: e.floor}
}

// refusedFor returns how long the relays' datagrams signed with one of
// keys are refused for a note the process before left: until the clock,
// which reads now, has passed the noted time.
func (n *replayNotes) refusedFor(now time.Time, keys [][]byte) (d time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, k := range keys {
		e := n.m[proxy.KeyIDOf(k)]
		if e == nil || e.floor == 0 {
			continue
		}
		d = max(d, time.Unix(int64(e.floor)+1, 0).Sub(now))
	}
	return d
}

// notes returns what the file is to hold: for each key the time the
// process before noted, or the newest this one took and ahead seconds
// more, whichever is later; and whether that differs from what the file
// holds.
func (n *replayNotes) notes(ahead uint64) (out []replaystate.Note, changed bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var unused []proxy.KeyID
	for k, e := range n.m {
		if !e.used {
			unused = append(unused, k)
		}
	}
	if len(unused) > replayNotesUnused {
		sort.Slice(unused, func(i, j int) bool { return n.m[unused[i]].floor < n.m[unused[j]].floor })
		for _, k := range unused[:len(unused)-replayNotesUnused] {
			delete(n.m, k)
		}
	}
	out = make([]replaystate.Note, 0, len(n.m))
	for k, e := range n.m {
		t := e.floor
		if taken := e.newest.Load(); taken != 0 && taken+ahead > t {
			t = taken + ahead
		}
		if t == 0 {
			continue
		}
		out = append(out, replaystate.Note{Key: k, Time: t})
		if n.wrote[k] != t {
			changed = true
		}
	}
	return out, changed || len(out) != len(n.wrote)
}

// save writes the notes when they differ from the file's.
func (n *replayNotes) save(ahead uint64) {
	notes, changed := n.notes(ahead)
	if !changed {
		return
	}
	if err := n.store.Save(notes); err != nil {
		if n.failed != nil {
			n.failed()
		}
		// Said once a minute: while it lasts, a nvelox that is killed
		// leaves the notes of the last write that went through.
		if now := time.Now(); now.Sub(n.lastErr) >= time.Minute {
			n.lastErr = now
			logging.Error("[PROXY] server.state_dir: the notes could not be written: %v (what is taken from now on is not noted: after a restart, copies of it pass as they do without server.state_dir)", err)
		}
		return
	}
	wrote := make(map[proxy.KeyID]uint64, len(notes))
	for _, note := range notes {
		wrote[note.Key] = note.Time
	}
	n.mu.Lock()
	n.wrote = wrote
	n.mu.Unlock()
}

// run writes the notes every replayNoteEvery until close.
func (n *replayNotes) run() {
	defer close(n.done)
	t := time.NewTicker(replayNoteEvery)
	defer t.Stop()
	for {
		select {
		case <-n.stop:
			return
		case <-t.C:
			n.save(replayNoteAhead)
		}
	}
}

// close writes the times as they are and gives the directory up. The
// listeners that take datagrams have stopped by now.
func (n *replayNotes) close() {
	close(n.stop)
	<-n.done
	n.save(0)
	n.store.Close()
}

// openState opens server.state_dir, once, before anything is served: the
// listeners' trusts take the notes of the process before, and note from
// now on. The caller holds reloadMu.
func (e *Engine) openState() error {
	if e.notes != nil || e.Config == nil || e.Config.Server.StateDir == "" {
		return nil
	}
	n, err := openReplayNotes(e.Config.Server.StateDir)
	if err != nil {
		return err
	}
	e.notes = n
	if e.Metrics != nil {
		n.failed = e.Metrics.GetCounter("nvelox_state_dir_write_errors_total", nil).Inc
	}
	e.beginTrust(e.Listeners)
	// Said whenever a listener's relays are refused for a note: for a few
	// seconds after a nvelox that was killed (its notes reach
	// replayNoteAhead past what it took) or one of whose relays runs
	// ahead; for longer when the clock was set back.
	now, said := time.Now(), make(map[*proxy.Trust]bool)
	for _, l := range e.Listeners {
		t := l.proxyTrust.shared()
		if t == nil || said[t] {
			continue
		}
		said[t] = true // the ports of a range share their trust: said once
		name := l.Name
		if l.rangeSize > 1 {
			name = strings.TrimSuffix(name, "-"+strconv.Itoa(l.Port))
		}
		d := n.refusedFor(now, t.Keys())
		switch {
		case d <= 0:
		case d <= proxy.SignatureWindow+(replayNoteAhead+1)*time.Second:
			logging.Info("[PROXY] server.state_dir: listener %s: its relays' datagrams are refused for the next %v: the nvelox before this one noted datagrams signed up to then (it was killed, or a relay's clock runs ahead)", name, d.Round(time.Second))
		default:
			logging.Warn("[PROXY] server.state_dir: listener %s: its relays' datagrams are refused for the next %v: the nvelox before this one noted datagrams signed up to then, which is ahead of the clock as it reads now (the clock was set back). To take them sooner, change the listener's key: datagrams signed with the old one are refused then, the copies among them too", name, d.Round(time.Second))
		}
	}
	go n.run()
	return nil
}

// closeState writes the notes a last time and gives server.state_dir up.
func (e *Engine) closeState() {
	e.reloadMu.Lock()
	n := e.notes
	e.notes = nil
	e.reloadMu.Unlock()
	if n != nil {
		n.close()
	}
}

package core

// server.state_dir at work: where the listeners' trusts note, for each of
// their keys, the newest signed time they took a datagram header of
// (proxy.KeyNote), and the file that carries those times to the nvelox
// that starts next (core/replaystate).

import (
	"sort"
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
	// replayNotesUnused bounds the notes kept for listeners and keys this
	// process has not (a key that was taken out stays noted: put back,
	// its old datagrams must not pass); past it the oldest go.
	replayNotesUnused = 4096
)

type replayNoteKey struct {
	listener string
	key      proxy.KeyID
}

type replayNote struct {
	newest atomic.Uint64 // the newest signed time this process took (0: none)
	floor  uint64        // the time the process before noted (0: none)
	used   bool          // a listener of this process has the key
}

// replayNotes is the open server.state_dir.
type replayNotes struct {
	store *replaystate.Store

	mu    sync.Mutex
	m     map[replayNoteKey]*replayNote
	wrote map[replayNoteKey]uint64 // what the file holds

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
	n := &replayNotes{store: store, m: make(map[replayNoteKey]*replayNote, len(loaded)), wrote: make(map[replayNoteKey]uint64, len(loaded)),
		stop: make(chan struct{}), done: make(chan struct{})}
	for _, l := range loaded {
		k := replayNoteKey{l.Listener, l.Key}
		if e := n.m[k]; e == nil || l.Time > e.floor {
			n.m[k] = &replayNote{floor: l.Time}
			n.wrote[k] = l.Time
		}
	}
	return n, nil
}

// of returns where the trust of the listener named listener notes for
// each of its keys (proxy.Trust.SetNotes).
func (n *replayNotes) of(listener string) func(proxy.KeyID) proxy.KeyNote {
	return func(id proxy.KeyID) proxy.KeyNote {
		k := replayNoteKey{listener, id}
		n.mu.Lock()
		defer n.mu.Unlock()
		e := n.m[k]
		if e == nil {
			e = &replayNote{}
			n.m[k] = e
		}
		e.used = true
		return proxy.KeyNote{Newest: &e.newest, Floor: e.floor}
	}
}

// ahead returns, for this process's listeners that have a note which is
// not behind the clock at now, how long their relays' datagrams are
// refused for it: until the clock has passed the noted time.
func (n *replayNotes) ahead(now time.Time) map[string]time.Duration {
	out := map[string]time.Duration{}
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, e := range n.m {
		if !e.used || e.floor == 0 {
			continue
		}
		if d := time.Unix(int64(e.floor)+1, 0).Sub(now); d > 0 && d > out[k.listener] {
			out[k.listener] = d
		}
	}
	return out
}

// notes returns what the file is to hold: for each listener and key the
// time the process before noted, or the newest this one took and ahead
// seconds more, whichever is later; and whether that differs from what
// the file holds.
func (n *replayNotes) notes(ahead uint64) (out []replaystate.Note, changed bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var unused []replayNoteKey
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
		out = append(out, replaystate.Note{Listener: k.listener, Key: k.key, Time: t})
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
	wrote := make(map[replayNoteKey]uint64, len(notes))
	for _, note := range notes {
		wrote[replayNoteKey{note.Listener, note.Key}] = note.Time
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
	for listener, d := range n.ahead(time.Now()) {
		if d <= proxy.SignatureWindow+(replayNoteAhead+1)*time.Second {
			logging.Info("[PROXY] server.state_dir: listener %s: its relays' datagrams are refused for the next %v: the nvelox before this one noted datagrams signed up to then (it was killed, or a relay's clock runs ahead)", listener, d.Round(time.Second))
			continue
		}
		logging.Warn("[PROXY] server.state_dir: listener %s: its relays' datagrams are refused for the next %v: the nvelox before this one noted datagrams signed up to then, which is ahead of the clock as it reads now (the clock was set back). To take them sooner, change the listener's key: datagrams signed with the old one are refused then, the copies among them too", listener, d.Round(time.Second))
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

package core

// server.state_dir at work: where the listeners' trusts note, for each of
// their keys, the newest signed time they took a datagram header of
// (proxy.KeyNote), and the file that carries those times to the nvelox
// that starts next (core/replaystate).
//
// The file is to hold however this nvelox ends, killed too. So it is kept
// ahead of what is taken: every replayNoteEvery a key's note is written
// replayNoteAhead past the clock, whether datagrams come or not, and a
// datagram signed past what the file holds is not taken: the note is
// extended at once, to replayNoteAhead past it (past). The clock counts,
// for a key, only once a datagram signed with that key was signed by it
// (lead): a nvelox that has just started writes no note for a key before
// its relays' first datagram, which waits for its note like any other
// signed past it. Only while
// the notes cannot be written are such datagrams taken all the same; that
// is logged and counted, and a nvelox that ends then, stopped or killed,
// leaves the notes of the last write that went through.

import (
	"errors"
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
	// replayNoteEvery is how often the notes are written.
	replayNoteEvery = time.Second
	// replayNoteAhead (seconds): a note is written this far ahead of the
	// clock, and of the newest time taken, so that what is taken before
	// the next write is in the file already. The nvelox that starts after
	// one that was killed then refuses its relays' datagrams signed up to
	// this long after the kill. A clean stop writes the times as they
	// are.
	replayNoteAhead = 5
	// replayNoteStuck: a write that takes longer than this counts as one
	// that cannot be made (a disk that hangs, or is that slow), whether
	// it ends or not: the notes it holds are as old as it was long. Only
	// a write that goes through in less counts as one that was made. Two
	// writes of that length, one after the other, leave the notes
	// replayNoteAhead less twice this ahead of the clock at the least: a
	// datagram signed by the clock is taken while nvelox counts as able
	// to write. (replayNotes.stuck; tests lower it.)
	replayNoteStuck = 2 * time.Second
	// replayNotesUnused bounds the notes kept for keys this process has
	// not (a key that was taken out stays noted: put back, its old
	// datagrams must not pass); past it the oldest go.
	replayNotesUnused = 4096
)

// errReplayNoteStuck: a write of the notes has not ended in replayNoteStuck.
var errReplayNoteStuck = errors.New("the write does not end (a disk that hangs)")

// replayNote is the note of one key. One key has one note, whichever
// listeners have the key: a datagram is worth something to whoever
// recorded it for as long as its key is, on any of them.
type replayNote struct {
	newest atomic.Uint64 // the newest signed time this process took (0: none)
	// noted is the time the file holds for the key (0: none): while the
	// notes can be written, no datagram signed past it is taken.
	noted atomic.Uint64
	// wanted is the newest signed time a datagram was refused for
	// (past): the next write reaches it. asked is the newest one since
	// the last write (0: none was).
	wanted atomic.Uint64
	asked  atomic.Uint64
	// wrote is the time the file holds for the key (0: none). It is
	// noted, except at the stop: there noted goes down to the last
	// times first, and the file after it.
	wrote uint64
	// floor is the time the process before noted, or, for a key that a
	// reload took out and brought back, the newest time taken with it
	// before (0: none): what was signed up to then is refused.
	floor uint64
	used  bool // a listener of this process that takes relays' datagrams has the key
	// led: the key's note goes by the clock, which it does only once a
	// datagram signed with this key was signed by it (lead). clock is
	// the reading of the two clocks it goes on from.
	led   bool
	clock relayTime
}

// replayNoteStore is where the notes are written (replaystate.Store).
type replayNoteStore interface {
	Save([]replaystate.Note) error
	Close() error
}

// replayNotes is the open server.state_dir.
type replayNotes struct {
	store replayNoteStore

	mu      sync.Mutex
	m       map[proxy.KeyID]*replayNote
	inFile  int       // how many notes the file holds
	lastErr time.Time // when a write that failed was last logged
	said    bool      // it was logged since the notes were last written
	// fresh are the keys that came into use since keep was last asked.
	fresh map[proxy.KeyID]bool

	// failing: the notes cannot be written (the last write failed, or
	// took longer than replayNoteStuck, whether it has ended or not).
	// Datagrams signed past their note are taken meanwhile.
	failing atomic.Bool
	// writeGen monotonically identifies each save() attempt so a late stuck
	// timer callback from an earlier write cannot clobber a newer successful
	// save's recovery.
	writeGen atomic.Uint64
	// closed: the last notes are being written. Nothing signed past its
	// note is taken any more.
	closed atomic.Bool
	// wake has the notes written now, not at the next turn.
	wake chan struct{}
	// stuck is replayNoteStuck.
	stuck time.Duration

	stop, done chan struct{}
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
	n := &replayNotes{store: store, m: make(map[proxy.KeyID]*replayNote, len(loaded)),
		wake: make(chan struct{}, 1), stuck: replayNoteStuck, stop: make(chan struct{}), done: make(chan struct{})}
	for _, l := range loaded {
		e := n.m[l.Key]
		if e == nil {
			e = &replayNote{}
			n.m[l.Key] = e
		}
		if l.Time > e.floor {
			e.floor, e.wrote = l.Time, l.Time
			e.noted.Store(l.Time)
		}
	}
	n.inFile = len(n.m)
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
	if !e.used {
		// A key no listener had (a reload brought it): its note is
		// written now, not at the next turn. One that a reload had
		// taken out comes back with the newest time taken with it:
		// what was signed up to then is refused, as its relay
		// sockets' windows may be gone. (Not with what the file
		// holds for it, which is ahead of anything taken.)
		e.used = true
		e.floor = max(e.floor, e.newest.Load())
		if n.fresh == nil {
			n.fresh = make(map[proxy.KeyID]bool)
		}
		n.fresh[id] = true
		n.kick()
	}
	return proxy.KeyNote{Newest: &e.newest, Floor: e.floor, Noted: &e.noted, Past: n.past(e)}
}

// keep tells the notes which keys the listeners have now. A key that a
// reload took out is led by the clock no further: it keeps what the file
// holds for it, as a key no listener has (notes), and when a reload
// brings it back, its datagrams signed up to the newest one taken with it
// are refused (of). keep returns the keys that came into use since it was
// last asked.
func (n *replayNotes) keep(inUse map[proxy.KeyID]bool) (fresh map[proxy.KeyID]bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for id, e := range n.m {
		if e.used && !inUse[id] {
			e.used = false
		}
	}
	fresh, n.fresh = n.fresh, nil
	return fresh
}

// kick has the notes written now.
func (n *replayNotes) kick() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

// past is proxy.KeyNote.Past of the note e: a datagram signed past what
// the file holds for its key is not taken, and has the note written at
// once, so that the relay's next one passes. While the notes cannot be
// written it is taken all the same; once the last notes are being
// written, nothing is.
func (n *replayNotes) past(e *replayNote) func(signed uint64) bool {
	return func(signed uint64) bool {
		if n.closed.Load() {
			return false
		}
		if n.failing.Load() {
			return true
		}
		raiseNote(&e.wanted, signed)
		raiseNote(&e.asked, signed)
		n.kick()
		return false
	}
}

// raiseNote makes *a at least to.
func raiseNote(a *atomic.Uint64, to uint64) {
	for {
		cur := a.Load()
		if to <= cur || a.CompareAndSwap(cur, to) {
			return
		}
	}
}

// refusedFor returns how long the relays' datagrams signed with one of
// keys are refused for the floor of its note (what the process before
// noted; for a key a reload brought back, the newest time taken with it):
// until the clock, which reads now, has passed that time.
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

// lead returns the time (unix seconds) the note e of one key is kept
// ahead of at now, 0 while there is none: the system's clock, as far as
// it can be gone by. asked is the newest time a datagram signed with the
// key was refused for its note since the last write (0: none was): the
// key's relays do sign by that time.
//
// The clock counts for nothing, for a key, until a datagram signed with
// that key was signed by it. A nvelox that starts with its clock ahead so
// leaves no note for a time no relay signed at: after a kill, such a note
// would refuse the relays until the clock had passed it, and only a new
// key would end that. And whoever holds one key, or the relays of one
// that go by a wrong clock, moves the notes of no other key. With the
// first datagram that asks, the key's notes begin at the time it was
// signed at, and go on from there at the pace of the time since the
// process began. After that the clock is followed: set back, at once; set
// forward, only as far as a datagram that asks was signed. The caller
// holds mu.
func (n *replayNotes) lead(e *replayNote, now relayTime, asked uint64) uint64 {
	// A relay signed in the second asked: its clock read less than a
	// second past it.
	signed := min(now.wall, int64(asked+1)*int64(time.Second))
	if !e.led {
		if asked == 0 {
			return 0
		}
		e.led, e.clock = true, relayTime{wall: signed, since: now.since}
	}
	run := e.clock.wall + (now.since - e.clock.since)
	switch {
	case now.wall < run:
		e.clock, run = now, now.wall
	case asked != 0 && signed > run:
		e.clock, run = relayTime{wall: signed, since: now.since}, signed
	}
	return uint64(max(run, 0) / int64(time.Second))
}

// notes returns what the file is to hold at now, and whether that differs
// from what it holds. While nvelox runs: for each key that is in use the
// newest time it took, the newest one asked for, or the clock once the
// key's note is led by it (lead), whichever is latest, and
// replayNoteAhead more. A key nothing was signed with has no note to
// write; a key no listener has keeps the note it has. At the stop (last):
// the newest time taken.
func (n *replayNotes) notes(now relayTime, last bool) (out []replaystate.Note, changed bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var unused []proxy.KeyID
	for id, e := range n.m {
		if !e.used {
			unused = append(unused, id)
		}
	}
	if len(unused) > replayNotesUnused {
		held := func(id proxy.KeyID) uint64 { return max(n.m[id].floor, n.m[id].wrote) }
		sort.Slice(unused, func(i, j int) bool { return held(unused[i]) < held(unused[j]) })
		for _, id := range unused[:len(unused)-replayNotesUnused] {
			delete(n.m, id)
		}
	}
	out = make([]replaystate.Note, 0, len(n.m))
	for id, e := range n.m {
		// Never less than the process before noted. And while nvelox
		// runs, never less than the file holds: datagrams signed up to
		// then are taken meanwhile, with a key that a reload took out
		// too, for as long as something still checks with it.
		t := max(e.floor, e.wrote)
		if !e.used && e.wanted.Load() > t {
			// A datagram signed with it was refused for its note: a
			// listener has the key after all.
			e.used = true
		}
		switch {
		case last:
			t = max(e.floor, e.newest.Load())
		case e.used:
			clock := n.lead(e, now, e.asked.Swap(0))
			if ahead := max(e.newest.Load(), e.wanted.Load(), clock); ahead != 0 {
				t = max(t, ahead+replayNoteAhead)
			}
		}
		if t = min(t, replaystate.MaxTime); t == 0 {
			continue
		}
		out = append(out, replaystate.Note{Key: id, Time: t})
		if e.wrote != t {
			changed = true
		}
	}
	return out, changed || len(out) != n.inFile
}

// save writes the notes when they differ from the file's. Once the file
// holds them, datagrams signed up to the noted times are taken.
func (n *replayNotes) save(now relayTime, last bool) {
	notes, changed := n.notes(now, last)
	if !changed {
		return
	}
	gen := n.writeGen.Add(1)
	stuck := time.AfterFunc(n.stuck, func() { n.cannotIfGen(gen, errReplayNoteStuck) })
	err := n.store.Save(notes)
	slow := !stuck.Stop()
	if err != nil {
		if !slow {
			n.cannot(err)
		}
		return
	}
	wrote := make(map[proxy.KeyID]uint64, len(notes))
	for _, note := range notes {
		wrote[note.Key] = note.Time
	}
	n.mu.Lock()
	for id, e := range n.m {
		e.wrote = wrote[id]
		e.noted.Store(e.wrote)
	}
	n.inFile = len(notes)
	if slow {
		n.mu.Unlock()
		// It went through, and took so long that it was counted as one
		// that cannot be made: the notes it holds were worked out when
		// it began, and the clock may be past them by now. nvelox goes
		// on counting as unable to write, and taking datagrams signed
		// past their note, until a write goes through in time.
		return
	}
	// Advance writeGen under mu before clearing failing so any late timer
	// goroutine from an earlier write observes a mismatched generation.
	n.writeGen.Add(1)
	recovered := n.failing.Swap(false)
	said := false
	if recovered {
		said = n.said
		n.said = false
	}
	n.mu.Unlock()
	if recovered {
		if said {
			logging.Info("[PROXY] server.state_dir: the notes are written again")
		}
		// What was taken while they could not be written is in this
		// write; what was taken during it, signed past it, in the next.
		n.kick()
	}
}

// cannotIfGen records a stuck-write failure only if writeGen still matches gen,
// preventing a delayed timer goroutine from clobbering a newer successful save.
func (n *replayNotes) cannotIfGen(gen uint64, err error) {
	n.mu.Lock()
	if n.writeGen.Load() != gen {
		n.mu.Unlock()
		return
	}
	n.failing.Store(true)
	now := time.Now()
	say := now.Sub(n.lastErr) >= time.Minute
	if say {
		n.lastErr, n.said = now, true
	}
	n.mu.Unlock()
	if n.failed != nil {
		n.failed()
	}
	if say {
		logging.Error("[PROXY] server.state_dir: the notes could not be written: %v (nvelox goes on taking its relays' datagrams; what it takes from now on, signed past the last notes written, is in no note: if nvelox stops or is killed before a write goes through, copies of those pass after the restart as they do without server.state_dir)", err)
	}
}

// cannot is told that a write of the notes failed, or has not ended:
// until one goes through, datagrams signed past their note are taken all
// the same. It is counted, and said once a minute.
func (n *replayNotes) cannot(err error) {
	n.failing.Store(true)
	if n.failed != nil {
		n.failed()
	}
	n.mu.Lock()
	now := time.Now()
	say := now.Sub(n.lastErr) >= time.Minute
	if say {
		n.lastErr, n.said = now, true
	}
	n.mu.Unlock()
	if say {
		logging.Error("[PROXY] server.state_dir: the notes could not be written: %v (nvelox goes on taking its relays' datagrams; what it takes from now on, signed past the last notes written, is in no note: if nvelox stops or is killed before a write goes through, copies of those pass after the restart as they do without server.state_dir)", err)
	}
}

// run writes the notes every replayNoteEvery, and whenever it is asked
// to (kick), until close.
func (n *replayNotes) run() {
	defer close(n.done)
	t := time.NewTicker(replayNoteEvery)
	defer t.Stop()
	for {
		select {
		case <-n.stop:
			return
		case <-t.C:
		case <-n.wake:
		}
		// A stop comes before another write: where writes are slow, the
		// stop does not wait for one more of them.
		select {
		case <-n.stop:
			return
		default:
		}
		n.save(relayNow(), false)
	}
}

// close writes the times as they are and gives the directory up. The
// listeners that take datagrams have stopped by now; a datagram that
// came all the same is taken only where the last notes hold it. A write
// that does not end is not waited for longer than replayNoteStuck, the
// one the writer is in or the last one: nvelox stops, and the file stays
// as the last write that went through left it.
func (n *replayNotes) close() {
	close(n.stop)
	n.closed.Store(true)
	select {
	case <-n.done:
	case <-time.After(n.stuck):
		logging.Error("[PROXY] server.state_dir: a write of the notes does not end; nvelox stops without its last notes (the file holds those of the last write that went through)")
		go func() {
			<-n.done
			n.store.Close()
		}()
		return
	}
	n.mu.Lock()
	for _, e := range n.m {
		if last := max(e.floor, e.newest.Load()); last < e.noted.Load() {
			e.noted.Store(last)
		}
	}
	n.mu.Unlock()
	written := make(chan struct{})
	go func() {
		n.save(relayNow(), true)
		n.store.Close()
		close(written)
	}()
	select {
	case <-written:
	case <-time.After(n.stuck):
		logging.Error("[PROXY] server.state_dir: the last write of the notes does not end; nvelox stops without waiting for it")
	}
}

// relayTrust is a PROXY trust that datagrams from relays are checked
// with, and the name of its listener for the log.
type relayTrust struct {
	trust *proxy.Trust
	name  string
}

// relayTrusts returns the trusts that datagrams from relays are checked
// with, listeners being the configuration in force: those of the udp
// listeners that run, which keep the trust they started with whatever a
// reload reads, and those of the http and https listeners of every
// address that has had http3 set since the engine started (h3Addrs): its
// HTTP/3 socket goes on, and asks the address's first site for its trust,
// whatever a reload makes of the sites. Only their keys are noted: a
// connection's header has no window to have lost.
func (e *Engine) relayTrusts(listeners []*ListenerConfig) []relayTrust {
	var out []relayTrust
	seen := make(map[*proxy.Trust]bool)
	add := func(l *ListenerConfig) {
		t := l.proxyTrust.shared()
		if t == nil || seen[t] {
			return // the ports of a range share their trust
		}
		seen[t] = true
		name := l.Name
		if l.rangeSize > 1 {
			name = strings.TrimSuffix(name, "-"+strconv.Itoa(l.Port))
		}
		out = append(out, relayTrust{t, name})
	}
	udp := listeners
	if e.l4Running != nil {
		// The engine has started: the udp listeners that run are the
		// ones it started with, and no reload adds one.
		udp = make([]*ListenerConfig, 0, len(e.l4Running))
		for _, l := range e.l4Running {
			udp = append(udp, l)
		}
		sort.Slice(udp, func(i, j int) bool { return udp[i].Name < udp[j].Name })
	}
	for _, l := range udp {
		if l.Protocol == "udp" {
			add(l)
		}
	}
	for _, l := range listeners {
		if (l.Protocol == "https" || l.Protocol == "http") && e.h3Addrs[l.Addr] {
			add(l)
		}
	}
	return out
}

// noteTrusts gives the trusts that datagrams from relays are checked with
// (relayTrusts) where they note what is to outlive the process, tells the
// notes which keys are in use now, and says in the log for which
// listeners a key that came into use has a note ahead of the clock. It is
// called once server.state_dir is open, and by every reload once the
// running listeners have their keys. The caller holds reloadMu.
func (e *Engine) noteTrusts(listeners []*ListenerConfig) {
	n := e.notes
	if n == nil {
		return
	}
	trusts := e.relayTrusts(listeners)
	inUse := make(map[proxy.KeyID]bool)
	for _, rt := range trusts {
		rt.trust.SetNotes(n.of)
		for _, k := range rt.trust.Keys() {
			inUse[proxy.KeyIDOf(k)] = true
		}
	}
	fresh := n.keep(inUse)
	// Said whenever a listener's relays are refused for a note: for a few
	// seconds after a nvelox that was killed (its notes reach
	// replayNoteAhead past the clock) or one of whose relays runs ahead;
	// for longer when the clock was set back.
	now := time.Now()
	for _, rt := range trusts {
		var came [][]byte
		for _, k := range rt.trust.Keys() {
			if fresh[proxy.KeyIDOf(k)] {
				came = append(came, k)
			}
		}
		d := n.refusedFor(now, came)
		switch {
		case d <= 0:
		case d <= proxy.SignatureWindow+(replayNoteAhead+1)*time.Second:
			logging.Info("[PROXY] server.state_dir: listener %s: its relays' datagrams are refused for the next %v: datagrams signed with its key up to then were noted (by a nvelox that was killed, whose notes reach a few seconds ahead; for a relay whose clock runs ahead; or with this key before a reload took it out)", rt.name, d.Round(time.Second))
		default:
			logging.Warn("[PROXY] server.state_dir: listener %s: its relays' datagrams are refused for the next %v: datagrams signed with its key up to then were noted, which is ahead of the clock as it reads now (the clock was set back, or was ahead while they were noted). To take them sooner, change the listener's key: datagrams signed with the old one are refused then, the copies among them too", rt.name, d.Round(time.Second))
		}
	}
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
	e.beginNotes(n)
	return nil
}

// beginNotes has the listeners' trusts note in n, the open
// server.state_dir, and starts its writer.
func (e *Engine) beginNotes(n *replayNotes) {
	e.notes = n
	if e.Metrics != nil {
		n.failed = e.Metrics.GetCounter("nvelox_state_dir_write_errors_total", nil).Inc
	}
	e.noteTrusts(e.Listeners)
	// No note is written at a start: the first one comes with the first
	// datagram a relay signs (lead).
	go n.run()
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

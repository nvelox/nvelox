//go:build linux

package config

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fifoWriter waits, again and again, to write to the FIFO at path: each
// time a reader opens it, the wait ends and opens is counted. stop ends it.
func fifoWriter(t *testing.T, path string) (opens *atomic.Int64, stop func()) {
	t.Helper()
	opens = new(atomic.Int64)
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			f, err := os.OpenFile(path, os.O_WRONLY, 0) // waits for a reader
			if err != nil {
				return
			}
			select {
			case <-quit:
				f.Close()
				return
			default:
			}
			opens.Add(1)
			f.Close()
		}
	}()
	// Time for the writer to be waiting before anything is read.
	time.Sleep(50 * time.Millisecond)
	return opens, func() {
		close(quit)
		// The writer may still wait: a reader of the test's own lets it go.
		if f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
			select {
			case <-done:
			case <-time.After(time.Second):
			}
			f.Close()
		}
	}
}

// A name that is a link to a regular file is read (certificates are often
// links); one that is a link to a FIFO is refused without the FIFO being
// opened.
func TestReadNamedFile_Links(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.pem")
	if err := os.WriteFile(real, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "live.pem")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadNamedFile(link); err != nil || string(b) != "data" {
		t.Fatalf("a link to a regular file: %q, %v", b, err)
	}
	fifo := filepath.Join(dir, "fifo")
	mkfifo(t, fifo)
	toFIFO := filepath.Join(dir, "key.pem")
	if err := os.Symlink(fifo, toFIFO); err != nil {
		t.Fatal(err)
	}
	opens, stop := fifoWriter(t, fifo)
	_, err := ReadNamedFile(toFIFO)
	time.Sleep(50 * time.Millisecond)
	n := opens.Load()
	stop()
	if err == nil {
		t.Fatal("a link to a FIFO was read")
	}
	if n != 0 {
		t.Fatalf("a link to a FIFO: the FIFO was opened (%d times) before it was refused", n)
	}
}

// Someone who can write the directory swaps a configured name between a
// regular file and a link to a FIFO, as fast as the system lets them, while
// the file is read again and again: the FIFO is never opened, whichever
// file each read reaches. (Looking the name up once for the check and again
// for the open lost this race in tens of milliseconds.)
func TestReadNamedFile_SwappedNameNeverOpensAFIFO(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	mkfifo(t, fifo)
	p := filepath.Join(dir, "cert.pem")  // the name the configuration gives
	other := filepath.Join(dir, "other") // swapped with it
	if err := os.WriteFile(p, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fifo, other); err != nil {
		t.Fatal(err)
	}
	opens, stopWriter := fifoWriter(t, fifo)
	quit := make(chan struct{})
	swapped := make(chan error, 1)
	go func() {
		for {
			select {
			case <-quit:
				swapped <- nil
				return
			default:
			}
			if err := unix.Renameat2(unix.AT_FDCWD, p, unix.AT_FDCWD, other, unix.RENAME_EXCHANGE); err != nil {
				swapped <- err
				return
			}
		}
	}()
	reads, refused := 0, 0
	for start := time.Now(); time.Since(start) < 3*time.Second && opens.Load() == 0; reads++ {
		if _, err := ReadNamedFile(p); err != nil {
			refused++
		}
	}
	close(quit)
	if err := <-swapped; err != nil {
		stopWriter()
		t.Skipf("renameat2 with RENAME_EXCHANGE: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	n := opens.Load()
	stopWriter()
	t.Logf("%d reads, %d refused", reads, refused)
	if n != 0 {
		t.Fatalf("the FIFO was opened %d times in %d reads of a name swapped with a link to it", n, reads)
	}
	if refused == 0 || refused == reads {
		t.Logf("every read reached the same file (%d of %d refused): the swap may not have been seen", refused, reads)
	}
}

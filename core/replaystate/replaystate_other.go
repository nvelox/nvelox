//go:build !unix

package replaystate

import (
	"errors"
	"io"
	"os"
)

// The notes rely on a directory whose owner and mode say who may write
// it, on opening no link, and on a lock that goes when its process does:
// what Unix gives. Elsewhere server.state_dir is refused: nvelox is
// released for Linux.

var errNotHere = errors.New("server.state_dir is for Unix systems; it cannot be used on this one")

type directory struct{}

func openDir(string) (directory, error) { return directory{}, errNotHere }
func lookDir(string) (directory, error) { return directory{}, errNotHere }

func (directory) Close() error                    { return nil }
func (directory) lock(string) (io.Closer, error)  { return nil, errNotHere }
func (directory) open(string) (*os.File, error)   { return nil, errNotHere }
func (directory) create(string) (*os.File, error) { return nil, errNotHere }
func (directory) rename(string, string) error     { return errNotHere }
func (directory) remove(string) error             { return errNotHere }
func (directory) sync() error                     { return errNotHere }
func (directory) clear(string, string)            {}

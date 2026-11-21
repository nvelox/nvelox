//go:build !linux

package config

import "os"

// openNamedFile opens path for reading once what the name gives is known to
// be a regular file of maxNamedFile bytes at most: the portable way here.
func openNamedFile(path string) (*os.File, error) { return openChecked(path) }

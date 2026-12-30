package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
)

// outputFile is the --output sink. The path is opened up front, so a bad one is
// reported before any credits are spent, but existing contents are only
// discarded once there is something to replace them with. A query the API
// rejects therefore leaves the previous results in place.
type outputFile struct {
	f         *os.File
	created   bool
	truncated bool
	pending   []byte
}

// openOutput opens path for writing without touching what it holds.
func openOutput(path string) (*outputFile, error) {
	_, statErr := os.Stat(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600) // #nosec G304 -- the path is supplied by the operator running the tool
	if err != nil {
		return nil, err
	}
	return &outputFile{f: f, created: errors.Is(statErr, os.ErrNotExist)}, nil
}

// truncate discards the old contents, once.
func (o *outputFile) truncate() error {
	if o.truncated {
		return nil
	}
	o.truncated = true
	// Devices and pipes such as /dev/stdout cannot be truncated and need not be.
	if info, err := o.f.Stat(); err != nil || !info.Mode().IsRegular() {
		return err
	}
	return o.f.Truncate(0)
}

// Write replaces the old contents on the first call that carries a result.
func (o *outputFile) Write(p []byte) (int, error) {
	if o.truncated {
		return o.f.Write(p)
	}
	// The brackets of an empty JSON array are not results: hold them back, or a
	// failed query with --format json would still replace the file with "[]".
	o.pending = append(o.pending, p...)
	if len(bytes.Trim(o.pending, "[] \t\r\n")) == 0 {
		return len(p), nil
	}
	if err := o.commit(); err != nil {
		return 0, err
	}
	return len(p), nil
}

// commit replaces the old contents with what has been held back so far.
func (o *outputFile) commit() error {
	if err := o.truncate(); err != nil {
		return err
	}
	held := o.pending
	o.pending = nil
	_, err := o.f.Write(held)
	return err
}

// finish closes the file. A run that succeeded with no results empties it; one
// that failed before writing leaves it as it was, removing it if it is new.
func (o *outputFile) finish(runErr error) error {
	var err error
	if runErr == nil {
		err = o.commit()
	}
	if closeErr := o.f.Close(); err == nil {
		err = closeErr
	}
	if runErr != nil && o.created && !o.truncated {
		_ = os.Remove(o.f.Name())
	}
	if err != nil {
		return fmt.Errorf("writing %s: %w", o.f.Name(), err)
	}
	return nil
}

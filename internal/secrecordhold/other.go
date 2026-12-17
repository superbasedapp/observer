//go:build !linux

package secrecordhold

import "errors"

// ErrUnavailable is the reason the recorder has no implementation here.
var ErrUnavailable = errors.New("Recording is not available on this system (it needs Linux or WSL2).")

// Available reports whether this build can record, with the plain reason when
// it cannot.
func Available() error { return ErrUnavailable }

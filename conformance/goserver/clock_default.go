//go:build !conformance_clock

package main

import "time"

// setClock reports whether the clock could be moved.
func setClock(offset time.Duration) bool { return offset == 0 }

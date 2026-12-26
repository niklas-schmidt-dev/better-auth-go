//go:build conformance_clock

package main

import "time"

// The runner builds with a copy of package time that has this function; see
// overlay() in ../src/launch.ts.
func setClock(offset time.Duration) bool {
	time.SetConformanceOffset(offset)
	return true
}

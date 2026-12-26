// Package alloctest keeps the hot paths from allocating more over time. Unlike
// the duration of a benchmark, the number of allocations is the same on every
// machine.
package alloctest

import "testing"

// Max fails the test if fn allocates more than limit times on average. It skips
// under the race detector, which allocates by itself and empties pools at random.
// The test must not be parallel, since allocations are counted for the process.
func Max(t *testing.T, limit float64, fn func()) {
	t.Helper()
	if raceEnabled {
		t.Skip("allocations differ under the race detector")
	}
	if n := testing.AllocsPerRun(200, fn); n > limit {
		t.Errorf("%.1f allocations, want at most %.0f", n, limit)
	}
}

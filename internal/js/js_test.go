package js

import (
	"encoding/hex"
	"encoding/json/v2"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

type vectors struct {
	Numbers [][2]string `json:"numbers"`
	Parse   [][3]string `json:"parse"`
	Spaces  []rune      `json:"spaces"`
	Cases   [][4]any    `json:"cases"`
	Trees   []struct {
		Value  any    `json:"value"`
		String string `json:"string"`
		Number string `json:"number"`
		Bool   bool   `json:"bool"`
	} `json:"trees"`
	Dates [][2]any    `json:"dates"`
	Bytes [][2]string `json:"bytes"`
}

func load(t *testing.T) vectors {
	t.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNumbers(t *testing.T) {
	t.Parallel()
	v := load(t)
	for _, c := range v.Numbers {
		bits, err := strconv.ParseUint(c[0], 16, 64)
		if err != nil {
			t.Fatal(err)
		}
		if got := FormatNumber(math.Float64frombits(bits)); got != c[1] {
			t.Errorf("FormatNumber(%s) = %s, want %s", c[0], got, c[1])
		}
	}
	if got := FormatNumber(math.Copysign(0, -1)); got != "0" {
		t.Errorf("FormatNumber(-0) = %s", got)
	}
	for _, c := range v.Parse {
		if got := FormatNumber(ParseNumber(c[0])); got != c[1] {
			t.Errorf("ParseNumber(%q) = %s, want %s", c[0], got, c[1])
		}
		if got := FormatNumber(ParseInt(c[0])); got != c[2] {
			t.Errorf("ParseInt(%q) = %s, want %s", c[0], got, c[2])
		}
	}
}

func TestStrings(t *testing.T) {
	t.Parallel()
	v := load(t)
	space := map[rune]bool{}
	for _, r := range v.Spaces {
		space[r] = true
	}
	for r := rune(0); r <= 0xffff; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue
		}
		if got := TrimSpace(string(r)) == ""; got != space[r] {
			t.Errorf("TrimSpace(%U) trims = %v, want %v", r, got, space[r])
		}
	}
	for _, c := range v.Cases {
		s := c[0].(string)
		if got := ToLower(s); got != c[1] {
			t.Errorf("ToLower(%q) = %q, want %q", s, got, c[1])
		}
		if got := ToUpper(s); got != c[2] {
			t.Errorf("ToUpper(%q) = %q, want %q", s, got, c[2])
		}
		if got := Len(s); float64(got) != c[3] {
			t.Errorf("Len(%q) = %d, want %v", s, got, c[3])
		}
	}
}

func TestToWellFormed(t *testing.T) {
	t.Parallel()
	for _, c := range load(t).Bytes {
		raw, err := hex.DecodeString(c[0])
		if err != nil {
			t.Fatal(err)
		}
		if got := ToWellFormed(string(raw)); got != c[1] {
			t.Errorf("ToWellFormed(%s) = %q, want %q", c[0], got, c[1])
		}
	}
}

func TestConversions(t *testing.T) {
	t.Parallel()
	v := load(t)
	for _, c := range v.Trees {
		if got := String(c.Value); got != c.String {
			t.Errorf("String(%v) = %q, want %q", c.Value, got, c.String)
		}
		if got := FormatNumber(Number(c.Value)); got != c.Number {
			t.Errorf("Number(%v) = %s, want %s", c.Value, got, c.Number)
		}
		if got := Bool(c.Value); got != c.Bool {
			t.Errorf("Bool(%v) = %v, want %v", c.Value, got, c.Bool)
		}
	}
	if got := String(Undefined{}); got != "undefined" {
		t.Errorf("String(undefined) = %q", got)
	}
	if !math.IsNaN(Number(Undefined{})) || Bool(Undefined{}) {
		t.Error("undefined must convert to NaN and false")
	}
}

func TestFormatTime(t *testing.T) {
	t.Parallel()
	for _, c := range load(t).Dates {
		ms := int64(c[0].(float64))
		if got := FormatTime(time.UnixMilli(ms)); got != c[1] {
			t.Errorf("FormatTime(%d) = %s, want %s", ms, got, c[1])
		}
	}
	zoned := time.Date(2024, 1, 2, 3, 4, 5, 678_999_999, time.FixedZone("", 3600))
	if got, want := FormatTime(zoned), "2024-01-02T02:04:05.678Z"; got != want {
		t.Errorf("FormatTime = %s, want %s", got, want)
	}
}

// Numbers are parsed from text that anybody can send, so a long one must not take
// more than linear time.
func TestLongNumber(t *testing.T) {
	t.Parallel()
	start := time.Now()
	ones := strings.Repeat("1", 4<<20)
	for _, s := range []string{ones, "0x" + ones, "0o" + ones, "0b" + ones} {
		if got := ParseNumber(s); !math.IsInf(got, 1) {
			t.Errorf("Number(%.4s...) = %v", s, got)
		}
		if got := ParseNumber(s + "?"); !math.IsNaN(got) {
			t.Errorf("Number(%.4s...?) = %v", s, got)
		}
	}
	for _, s := range []string{ones, "0x" + ones} {
		if got := ParseInt("-" + s + "?"); !math.IsInf(got, -1) {
			t.Errorf("parseInt(-%.4s...) = %v", s, got)
		}
	}
	if got := ParseNumber("0b1" + strings.Repeat("0", 1023)); got != math.Ldexp(1, 1023) {
		t.Errorf("2**1023 is %v", got)
	}
	if got := ParseNumber("0x" + strings.Repeat("0", 5000) + "ff"); got != 255 {
		t.Errorf("leading zeros: %v", got)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("took %v", took)
	}
}

func TestDeepList(t *testing.T) {
	t.Parallel()
	const depth, size = 9000, 2 << 20
	var v any = strings.Repeat("x", size)
	for range depth {
		v = []any{v}
	}
	start := time.Now()
	if got := String(v); len(got) != size {
		t.Errorf("%d characters", len(got))
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("took %v", took)
	}
	if got := String([]any{1.0, []any{nil, "a", []any{}}, true}); got != "1,,a,,true" {
		t.Errorf("got %q", got)
	}
}

func TestTimes(t *testing.T) {
	t.Parallel()
	if got := Now(); got.Location() != time.UTC || got.Nanosecond()%int(time.Millisecond) != 0 || time.Since(got) > time.Minute {
		t.Errorf("now is %v", got)
	}
	const century = 100 * 365 * 24 * time.Hour
	for n, want := range map[float64]time.Duration{0: 0, 1.5: 1500 * time.Millisecond, -2: -2 * time.Second, 1e300: century, -1e300: -century} {
		if got := Seconds(n); (got - want).Abs() > time.Microsecond {
			t.Errorf("%g seconds are %v, want %v", n, got, want)
		}
	}
}

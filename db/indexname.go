package db

import (
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxIndexName    = 63 // PostgreSQL's identifier limit, in bytes
	maxIndexColumns = 16
)

// IndexName returns the name Better Auth gives an index, from the physical
// names of its table and columns. Names longer than 63 bytes are cut and end
// in a hash of the full name.
func IndexName(table string, columns []string, unique bool) string {
	kind := "idx"
	if unique {
		kind = "uidx"
	}
	stem := table + "_" + strings.Join(columns, "_")
	name := stem + "_" + kind
	if len(name) <= maxIndexName {
		return name
	}
	// FNV-1a over UTF-16 code units, which is what existing databases have.
	hash := uint32(0x811c9dc5)
	for _, unit := range utf16.Encode([]rune(name)) {
		hash ^= uint32(unit)
		hash *= 0x01000193
	}
	suffix := fmt.Sprintf("_%08x_%s", hash, kind)
	cut := maxIndexName - len(suffix)
	for cut > 0 && !utf8.RuneStart(stem[cut]) {
		cut--
	}
	return stem[:cut] + suffix
}

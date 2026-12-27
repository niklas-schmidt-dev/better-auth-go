package sqldb

import (
	"strconv"
	"time"
)

// BindNative is the Bind of databases with booleans and timestamps.
func BindNative(v any) any {
	if t, ok := v.(time.Time); ok {
		return UTC(t)
	}
	return v
}

// BindISO is the Bind of databases that store booleans as 0 and 1 and that
// receive times as ISO text, which is how upstream writes them.
func BindISO(v any) any {
	switch v := v.(type) {
	case time.Time:
		return UTC(v).Format(ISO)
	case bool:
		return bit(v)
	}
	return v
}

// BindBits is the Bind of databases with timestamps but without booleans.
func BindBits(v any) any {
	if b, ok := v.(bool); ok {
		return bit(b)
	}
	return BindNative(v)
}

func bit(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// Varchar returns the type of a bounded text column.
func Varchar(n int) string { return "varchar(" + strconv.Itoa(n) + ")" }

// FitsVarchar reports whether a varchar(8000) of SQL Server holds the text in every
// code page.
func FitsVarchar(s string) bool { return len(s) <= 8000 && isASCII(s) }

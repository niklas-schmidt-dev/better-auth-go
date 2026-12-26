package upstream

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Area is a part of the upstream repository that has no counterpart in Go.
type Area struct {
	// Files is a path, or a directory followed by /**.
	Files string `json:"files"`
	Skip  string `json:"skip"`
}

// Contains reports whether the area contains a file.
func (a Area) Contains(file string) bool {
	if dir, ok := strings.CutSuffix(a.Files, "/**"); ok {
		return strings.HasPrefix(file, dir+"/")
	}
	ok, _ := path.Match(a.Files, file)
	return ok
}

// LoadScope reads parity/scope.json below the repository root.
func LoadScope(root string) ([]Area, error) {
	data, err := os.ReadFile(filepath.Join(root, "parity", "scope.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var areas []Area
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&areas); err != nil {
		return nil, fmt.Errorf("parity/scope.json: %w", err)
	}
	return areas, nil
}

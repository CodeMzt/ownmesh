// SPDX-License-Identifier: GPL-3.0-or-later

// Package vectors locates the shared protocol golden vectors in
// contracts/protocol/vectors. The vectors are consumed unchanged; this module
// never copies them.
package vectors

import (
	"os"
	"path/filepath"
	"runtime"
)

// Dir returns the absolute path of <repo>/contracts/protocol/vectors.
func Dir() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		panic("vectors: cannot resolve caller path")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", ".."))
	return filepath.Join(root, "contracts", "protocol", "vectors")
}

// Path returns the path of one vector file.
func Path(name string) string {
	return filepath.Join(Dir(), name)
}

// Read returns the raw bytes of one vector file or panics (test/fixture use).
func Read(name string) []byte {
	b, err := os.ReadFile(Path(name))
	if err != nil {
		panic("vectors: " + err.Error())
	}
	return b
}

// ProtocolDir returns <repo>/contracts/protocol.
func ProtocolDir() string {
	return filepath.Dir(Dir())
}

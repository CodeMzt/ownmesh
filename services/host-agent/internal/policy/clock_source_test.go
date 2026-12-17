// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestProductionSourceDoesNotCallQueryUnbiasedInterruptTime scans production
// host-agent Go files via the AST. Comments and documentation are not AST
// nodes, so the explanatory comment rejecting the API is intentionally allowed;
// an actual identifier/selector or lazy NewProc string lookup is not.
func TestProductionSourceDoesNotCallQueryUnbiasedInterruptTime(t *testing.T) {
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate static test source")
	}
	root := filepath.Dir(testFile)
	for {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(root)
		if parent == root {
			t.Fatal("cannot locate host-agent module root")
		}
		root = parent
	}
	const forbidden = "QueryUnbiasedInterruptTime"
	var hits []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "vendor", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		parsed, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.Ident:
				if n.Name == forbidden {
					hits = append(hits, fset.Position(n.Pos()).String())
				}
			case *ast.BasicLit:
				if n.Kind == token.STRING {
					if value, err := strconv.Unquote(n.Value); err == nil && value == forbidden {
						hits = append(hits, fset.Position(n.Pos()).String())
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("scan production sources: %v", err)
	}
	if len(hits) != 0 {
		t.Fatalf("production source uses %s: %v", forbidden, hits)
	}
}

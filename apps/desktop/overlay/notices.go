// SPDX-License-Identifier: GPL-3.0-or-later

//go:build ignore

// Run on the build host after linking. Only read the toolchain and the
// checksum-verified module cache used to build the supplied binaries.
package main

import (
	"debug/buildinfo"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func appendNotices(dst *strings.Builder, name, dir string) {
	found := false
	fmt.Fprintf(dst, "\n----- %s -----\n", name)
	for _, file := range []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "NOTICE", "PATENTS"} {
		text, err := os.ReadFile(filepath.Join(dir, file))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(dst, "\n%s\n", text)
		found = found || file != "NOTICE" && file != "PATENTS"
	}
	if !found {
		panic("missing license for " + name)
	}
}

func main() {
	cache := os.Getenv("GOMODCACHE")
	if cache == "" || len(os.Args) < 2 {
		panic("set GOMODCACHE and supply the overlay binary paths")
	}
	for _, path := range os.Args[1:] {
		info, err := buildinfo.ReadFile(path)
		if err != nil || info.Main.Path != "ownmesh/desktop-overlay" || info.GoVersion != runtime.Version() {
			panic("expected an OwnMesh overlay built with the current Go toolchain")
		}
		var text strings.Builder
		text.WriteString("OwnMesh overlay — third-party notices\n")
		appendNotices(&text, info.GoVersion, runtime.GOROOT())
		for _, m := range info.Deps {
			if m.Replace != nil || !filepath.IsLocal(m.Path) || !filepath.IsLocal(m.Version) {
				panic("unexpected module")
			}
			dir := filepath.Join(cache, m.Path+"@"+m.Version)
			appendNotices(&text, m.Path+" "+m.Version, dir)
			// The zstd packages also include two independently licensed components.
			if m.Path == "github.com/klauspost/compress" {
				for _, sub := range []string{"internal/snapref", "zstd/internal/xxhash"} {
					appendNotices(&text, m.Path+"/"+sub+" "+m.Version, filepath.Join(dir, sub))
				}
			}
		}
		out := strings.TrimSuffix(path, ".exe") + "-NOTICES.txt"
		if err := os.WriteFile(out, []byte(text.String()), 0644); err != nil {
			panic(err)
		}
		fmt.Printf("%s (%d modules)\n", filepath.Base(out), len(info.Deps))
	}
}

//go:build windows

package config

import (
	"os"
	"path/filepath"
)

// DefaultPolicyKeysPath returns %ProgramData%\OwnMesh\host-agent\policy-keys.json.
func DefaultPolicyKeysPath(stateDir string) string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "OwnMesh", "host-agent", "policy-keys.json")
}

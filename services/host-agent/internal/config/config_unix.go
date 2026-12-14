//go:build !windows

package config

// DefaultPolicyKeysPath returns the Linux/default persisted pin state path.
// Windows uses %ProgramData%\OwnMesh\host-agent\policy-keys.json.
func DefaultPolicyKeysPath(stateDir string) string {
	return "/var/lib/ownmesh/host-agent/policy-keys.json"
}

//go:build !linux

package firewall

import "errors"

func TrustedInputs(paths ...string) error {
	return errors.New("firewall: Linux host verifier required")
}

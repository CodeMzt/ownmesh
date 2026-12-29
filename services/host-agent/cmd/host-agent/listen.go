package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"
)

// A desktop login can precede assignment of the system mesh IP. Retry only
// that exact address, never a wildcard or an alternative interface.
func listenOnMesh(ctx context.Context, address string, listen func(string, string) (net.Listener, error), budget time.Duration) (net.Listener, error) {
	endpoint, parseErr := netip.ParseAddrPort(address)
	ln, err := listen("tcp", address)
	if err == nil || parseErr != nil || !endpoint.Addr().IsGlobalUnicast() || !errors.Is(err, addressUnavailable) {
		return ln, err
	}
	log.Printf("waiting up to %s for the system mesh address %s", budget, endpoint.Addr())
	wait, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	for delay := time.Second; ; delay = min(delay*2, 5*time.Second) {
		select {
		case <-wait.Done():
			return nil, fmt.Errorf("check the system mesh and configured listen address: %w", err)
		case <-time.After(delay):
		}
		ln, err = listen("tcp", address)
		if !errors.Is(err, addressUnavailable) {
			return ln, err
		}
	}
}

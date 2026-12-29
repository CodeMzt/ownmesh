// SPDX-License-Identifier: MIT
// Run inside the patched github.com/go-gost/x v0.28.1 handler/socks/v5 package.
package v5

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestOwnMeshSessionKick(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	session := func(login string) (*clientSession, context.Context) {
		c, peer := net.Pipe()
		t.Cleanup(func() { c.Close(); peer.Close() })
		live, stop := context.WithCancel(ctx)
		s := &clientSession{conn: c, cancel: stop, done: make(chan struct{})}
		s.begin(login)
		return s, live
	}
	old, oldCtx := session("dev_one")
	old.authenticated("dev_one~1")
	go func() { <-oldCtx.Done(); old.finish() }()
	racing, racingCtx := session("dev_one")
	defer racing.finish()
	newer, newerCtx := session("dev_one")
	defer newer.finish()
	other, otherCtx := session("dev_two")
	defer other.finish()
	other.authenticated("dev_two~1")
	if !Kick(ctx, []string{"dev_one", "dev_one~1"}) {
		t.Fatal("old handler did not finish")
	}
	racing.authenticated("dev_one~1")
	newer.authenticated("dev_one~2")
	if oldCtx.Err() == nil || racingCtx.Err() == nil || newerCtx.Err() != nil || otherCtx.Err() != nil {
		t.Fatal("kick missed a late authorization or affected an unrelated session")
	}
}

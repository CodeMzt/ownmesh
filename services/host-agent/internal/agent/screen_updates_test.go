// SPDX-License-Identifier: GPL-3.0-or-later

package agent_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// desktopLoopbackMotionEnv opts into the controlled screen-update fixture. It
// is intentionally not enabled by any existing test or CI flow by default.
const desktopLoopbackMotionEnv = "OWNMESH_DESKTOP_LOOPBACK_MOTION"

// Keep the first-frame assertions stable: the fixture starts after the first
// client FBUR has passed the guard, and only after the real TigerVNC frame has
// had time to reach the client.
const desktopMotionStartDelay = 500 * time.Millisecond

// The helper draws a 16x16 block in the lower band of the fixture's private X
// display. At 640x480 this is y=432..447 and x=32..607, well away from both the
// top-left 2x2 sample and the centre pixel. It never touches the root colour
// outside that small moving block. It uses only Xlib already present with the
// headless Linux test dependencies; nothing is downloaded.
const x11BlockUpdateSource = `
#define _POSIX_C_SOURCE 200809L
#include <X11/Xlib.h>
#include <stdio.h>
#include <time.h>

int main(void) {
    Display *dpy = XOpenDisplay(NULL);
    if (dpy == NULL) {
        fputs("cannot open fixture display\n", stderr);
        return 2;
    }
    int screen = DefaultScreen(dpy);
    Window root = RootWindow(dpy, screen);
    int width = DisplayWidth(dpy, screen);
    int height = DisplayHeight(dpy, screen);
    if (width < 160 || height < 160) {
        fputs("fixture display too small\n", stderr);
        XCloseDisplay(dpy);
        return 3;
    }
    XColor background, marker;
    Colormap colormap = DefaultColormap(dpy, screen);
    if (!XParseColor(dpy, colormap, "#102030", &background) ||
        !XAllocColor(dpy, colormap, &background) ||
        !XParseColor(dpy, colormap, "#ff8000", &marker) ||
        !XAllocColor(dpy, colormap, &marker)) {
        fputs("cannot allocate fixture colours\n", stderr);
        XCloseDisplay(dpy);
        return 4;
    }
    GC gc = XCreateGC(dpy, root, 0, NULL);
    if (gc == NULL) {
        fputs("cannot create fixture GC\n", stderr);
        XCloseDisplay(dpy);
        return 5;
    }
    const int block = 16;
    const int y = height - 48;
    const int minX = 32;
    const int maxX = width - 32 - block;
    int x = minX;
    int previous = -1;
    if (fputs("ready\n", stdout) == EOF || fflush(stdout) != 0) {
        XCloseDisplay(dpy);
        return 6;
    }
    for (;;) {
        if (previous >= 0) {
            XSetForeground(dpy, gc, background.pixel);
            XFillRectangle(dpy, root, gc, previous, y, block, block);
        }
        XSetForeground(dpy, gc, marker.pixel);
        XFillRectangle(dpy, root, gc, x, y, block, block);
        XFlush(dpy);
        previous = x;
        x += 4;
        if (x > maxX) {
            x = minX;
        }
        struct timespec pause = {0, 16666667L};
        while (nanosleep(&pause, &pause) != 0) {
        }
    }
}
`

// startControlledScreenUpdates powers the opt-in moving screen fixture. It
// waits for the trace observer to see the first client FBUR, then delays before
// drawing, so existing static first-frame assertions keep their exact RGB.
func startControlledScreenUpdates(t *testing.T, trace *rfbTraceRecorder, fixture tigerVNCFixture) {
	t.Helper()
	helperPath := filepath.Join(fixture.dir, "x11-block-update")
	buildX11BlockHelper(t, fixture, helperPath)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
		}
	})

	go func() {
		defer close(done)
		if trace.waitForFirstFBUR(ctx) != nil {
			return
		}
		timer := time.NewTimer(desktopMotionStartDelay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}

		cmd := exec.CommandContext(ctx, helperPath)
		cmd.Dir = fixture.dir
		// Explicit private display environment only: never inherit the host
		// DISPLAY or XAUTHORITY. The display/auth pair belongs to this test's
		// disposable Xtigervnc started with -displayfd and -nolisten tcp.
		cmd.Env = append(append([]string{}, fixture.baseEnv...),
			"DISPLAY="+fixture.display, "XAUTHORITY="+fixture.authPath, "TMPDIR="+fixture.dir,
		)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			if ctx.Err() == nil {
				t.Errorf("screen update fixture stdout pipe: %v", err)
			}
			return
		}
		cmd.Stderr = io.Discard
		if err := cmd.Start(); err != nil {
			if ctx.Err() == nil {
				t.Errorf("screen update fixture start: %v", err)
			}
			return
		}
		ready := make(chan error, 1)
		go func() {
			line, readErr := bufio.NewReader(stdout).ReadString('\n')
			if readErr == nil && strings.TrimSpace(line) != "ready" {
				readErr = fmt.Errorf("unexpected helper readiness line")
			}
			ready <- readErr
		}()
		waited := make(chan error, 1)
		go func() { waited <- cmd.Wait() }()

		select {
		case err := <-ready:
			if err != nil {
				if ctx.Err() == nil {
					t.Errorf("screen update fixture failed to connect to its private display")
				}
				cancel()
				<-waited
				return
			}
		case <-ctx.Done():
			<-waited
			return
		case <-time.After(5 * time.Second):
			if ctx.Err() == nil {
				t.Errorf("screen update fixture readiness timed out")
			}
			cancel()
			<-waited
			return
		}

		select {
		case <-ctx.Done():
			<-waited
		case err := <-waited:
			if err != nil && ctx.Err() == nil {
				t.Errorf("screen update fixture exited early: %v", err)
			}
		}
	}()
}

func buildX11BlockHelper(t *testing.T, fixture tigerVNCFixture, output string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var lastErr error
	for _, compiler := range []string{"cc", "gcc"} {
		path, err := exec.LookPath(compiler)
		if err != nil {
			continue
		}
		cmd := exec.CommandContext(ctx, path, "-O2", "-o", output, "-x", "c", "-", "-lX11")
		cmd.Dir = fixture.dir
		cmd.Env = append(append([]string{}, fixture.baseEnv...), "TMPDIR="+fixture.dir)
		cmd.Stdin = strings.NewReader(x11BlockUpdateSource)
		out, err := cmd.CombinedOutput()
		if err == nil && ctx.Err() == nil {
			info, statErr := os.Lstat(output)
			if statErr == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
				return
			}
			t.Fatalf("X11 screen update helper was not created as an executable")
		}
		lastErr = fmt.Errorf("compile helper: %v: %s", err, strings.TrimSpace(string(out)))
		if ctx.Err() != nil {
			break
		}
	}
	t.Fatalf("cannot build private X11 screen update helper: %v", lastErr)
}

func TestRFBTraceRecorderFirstFBURSignal(t *testing.T) {
	rec := newRFBTraceRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := rec.waitForFirstFBUR(ctx); err != context.Canceled {
		t.Fatalf("cancelled first-FBUR wait = %v", err)
	}
	const sample = int64(1700000000123)
	rec.recordFBUR(time.UnixMilli(sample))
	if err := rec.waitForFirstFBUR(context.Background()); err != nil {
		t.Fatalf("first-FBUR wait = %v", err)
	}
	snap := rec.snapshot()
	if len(snap.FBURMs) != 1 || snap.FBURMs[0] != sample {
		t.Fatalf("trace sample timestamps = %v", snap.FBURMs)
	}
}

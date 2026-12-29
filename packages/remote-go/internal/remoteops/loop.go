// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/transport"
)

func stableCode(err error) string {
	if err == nil {
		return ""
	}
	if c := transport.CodeOf(err); c != "" {
		return c
	}
	if c := rfb.CodeOf(err); c != "" {
		if c == rfb.ErrIO {
			return "transport_lost"
		}
		return c
	}
	return "internal_error"
}

func (st *rfbSession) emitErrorAndClosed(code string) {
	_ = st.engine.EmitEvent(st.handle, "error", code)
	_ = st.engine.EmitEvent(st.handle, "closed", code)
}

func (st *rfbSession) emitClosedNormal() {
	_ = st.engine.EmitEvent(st.handle, "closed", "")
}

// run is the session reader goroutine. It is the only goroutine that calls
// rfb.Client.ReadMessage and publishes frames, and exits when the stream is
// closed or a protocol/read error occurs. No mutex is held across ReadMessage
// or Write calls so concurrent input/quality/clipboard/display ops cannot block
// or deadlock.
func (st *rfbSession) run() {
	defer close(st.doneCh)
	defer st.conn.Close()
	defer func() {
		_ = st.client.Close()
	}()
	publishedFirst := false
	for {
		if st.isClosed() {
			st.emitClosedNormal()
			return
		}
		ev, err := st.client.ReadMessage()
		if err != nil {
			if st.isClosed() {
				st.emitClosedNormal()
				return
			}
			st.emitErrorAndClosed(stableCode(err))
			return
		}
		switch ev.Kind {
		case rfb.EventServerCutText:
			// Zero auto-sync and never log clipboard text. Cache in memory only
			// when policy permits clipboard so explicit rfb.clipboard.fetch can
			// read the latest value.
			if st.policy.CanClipboard() && !ev.ClipboardSuppressed && ev.ClipboardText != "" {
				st.stateMu.Lock()
				st.clipboardText = ev.ClipboardText
				st.clipboardAvailable = true
				st.clipboardSeq++
				st.stateMu.Unlock()
			}
			continue
		case rfb.EventFramebufferUpdate:
		default:
			// Bell/Fence/ClipboardCaps do not publish frames.
			continue
		}
		st.stateMu.Lock()
		if ev.Width > 0 && ev.Height > 0 {
			st.fbW, st.fbH = ev.Width, ev.Height
		}
		if ev.Screens != nil {
			screensCopy := make([]rfb.Screen, len(ev.Screens))
			copy(screensCopy, ev.Screens)
			st.screens = screensCopy
			if len(st.screens) == 0 || st.selectedDisplay >= len(st.screens) {
				st.selectedDisplay = 0
			}
		}
		if ev.Resized && st.fbW > 0 && st.fbH > 0 {
			if st.lastX >= st.fbW {
				st.lastX = st.fbW - 1
			}
			if st.lastY >= st.fbH {
				st.lastY = st.fbH - 1
			}
		}
		st.stateMu.Unlock()
		// Never publish a cleared resize buffer or a synthetic empty first_frame.
		// Preserve frame events for empty incremental updates after first_frame.
		if ev.Resized {
			publishedFirst = false
		}
		if ev.PixelRects > 0 || publishedFirst {
			fb := st.client.FrameBuffer()
			w, h := fb.Width, fb.Height
			var dirty []transport.Rect
			if !publishedFirst {
				st.conn.receivedPixels.Store(true)
				dirty = []transport.Rect{{W: w, H: h}}
			} else if d := ev.Damage; !d.Empty() {
				dirty = []transport.Rect{{X: d.Min.X, Y: d.Min.Y, W: d.Dx(), H: d.Dy()}}
			}
			if _, perr := st.publish(st.handle, w, h, fb.Pixels(), dirty); perr != nil {
				if st.isClosed() {
					st.emitClosedNormal()
					return
				}
				st.emitErrorAndClosed(stableCode(perr))
				return
			}
			publishedFirst = true
		}
		if !st.waitPacing() {
			st.emitClosedNormal()
			return
		}
		if st.isClosed() {
			st.emitClosedNormal()
			return
		}
		// rfb.open already sent the initial non-incremental request. Only send
		// another non-incremental request after an actual framebuffer resize;
		// re-sending incremental=false on TigerVNC 1.13.1's same-size
		// ExtendedDesktopSize confirmation livelocks without delivering pixels.
		incremental := !st.client.ResizePending()
		rerr := st.client.RequestUpdate(incremental)
		if rerr == nil {
			st.stateMu.Lock()
			st.pacer.MarkRequest()
			st.stateMu.Unlock()
		}
		if rerr != nil {
			if st.isClosed() {
				st.emitClosedNormal()
				return
			}
			st.emitErrorAndClosed(stableCode(rerr))
			return
		}
	}
}

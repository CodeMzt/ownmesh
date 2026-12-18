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
// closed or a protocol/read error occurs.
func (st *rfbSession) run() {
	defer close(st.doneCh)
	defer func() {
		st.clientMu.Lock()
		_ = st.client.Close()
		st.clientMu.Unlock()
	}()
	for {
		if st.isClosed() {
			st.emitClosedNormal()
			return
		}
		st.clientMu.Lock()
		ev, err := st.client.ReadMessage()
		st.clientMu.Unlock()
		if err != nil {
			if st.isClosed() {
				st.emitClosedNormal()
				return
			}
			st.emitErrorAndClosed(stableCode(err))
			return
		}
		if ev.Kind != rfb.EventFramebufferUpdate {
			// Bell/ServerCutText/Fence/ClipboardCaps are not exposed in 8.5b.
			continue
		}
		fb := st.client.FrameBuffer()
		w, h := fb.Width, fb.Height
		if _, perr := st.publish(st.handle, w, h, fb.Pixels(), []transport.Rect{{X: 0, Y: 0, W: w, H: h}}); perr != nil {
			if st.isClosed() {
				st.emitClosedNormal()
				return
			}
			st.emitErrorAndClosed(stableCode(perr))
			return
		}
		if !st.waitPacing() {
			st.emitClosedNormal()
			return
		}
		if st.isClosed() {
			st.emitClosedNormal()
			return
		}
		st.clientMu.Lock()
		incremental := !st.client.ResizePending()
		rerr := st.client.RequestUpdate(incremental)
		if rerr == nil {
			st.pacer.MarkRequest()
		}
		st.clientMu.Unlock()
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

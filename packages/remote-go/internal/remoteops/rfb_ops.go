// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"context"

	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/transport"
)

func (o *ops) requireRFBSession(sess *transport.Session) (*rfbSession, *transport.Error) {
	st := o.session(sess)
	if st == nil || st.isClosed() {
		return nil, &transport.Error{Code: rfb.ErrNotConnected, Message: "no open RFB session"}
	}
	return st, nil
}

func addClampInt64(base int, delta int64, lo, hi int) int {
	b := int64(base)
	lo64, hi64 := int64(lo), int64(hi)
	if delta > 0 && b > hi64-delta {
		return hi
	}
	if delta < 0 && b < lo64-delta {
		return lo
	}
	v := b + delta
	if v < lo64 {
		return lo
	}
	if v > hi64 {
		return hi
	}
	return int(v)
}

func clampInt64(v int64, lo, hi int) int {
	if v < int64(lo) {
		return lo
	}
	if v > int64(hi) {
		return hi
	}
	return int(v)
}

func (o *ops) pointer(_ context.Context, call *transport.CallContext) (map[string]any, error) {
	st, serr := o.requireRFBSession(call.Session)
	if serr != nil {
		return nil, serr
	}
	var (
		hasX, hasY, hasDX, hasDY, hasButtons, hasRel bool
		xVal, yVal, dxVal, dyVal, btnVal             int64
		relative                                     bool
	)
	for k, raw := range call.Params {
		switch k {
		case "x":
			v, ok := raw.(int64)
			if !ok {
				return nil, invalidParam("x must be an integer")
			}
			xVal, hasX = v, true
		case "y":
			v, ok := raw.(int64)
			if !ok {
				return nil, invalidParam("y must be an integer")
			}
			yVal, hasY = v, true
		case "dx":
			v, ok := raw.(int64)
			if !ok {
				return nil, invalidParam("dx must be an integer")
			}
			dxVal, hasDX = v, true
		case "dy":
			v, ok := raw.(int64)
			if !ok {
				return nil, invalidParam("dy must be an integer")
			}
			dyVal, hasDY = v, true
		case "buttons":
			v, ok := raw.(int64)
			if !ok || v < 0 || v > 255 {
				return nil, invalidParam("buttons must be an integer in 0..255")
			}
			btnVal, hasButtons = v, true
		case "relative":
			b, ok := raw.(bool)
			if !ok {
				return nil, invalidParam("relative must be a boolean")
			}
			relative, hasRel = b, true
		default:
			return nil, invalidParam("unknown rfb.pointer parameter")
		}
	}
	_ = hasRel
	if relative {
		if hasX || hasY {
			return nil, invalidParam("relative rfb.pointer must not include x or y")
		}
		if !hasDX || !hasDY {
			return nil, invalidParam("relative rfb.pointer requires dx and dy")
		}
	} else {
		if hasDX || hasDY {
			return nil, invalidParam("absolute rfb.pointer must not include dx or dy")
		}
		if !hasX || !hasY {
			return nil, invalidParam("absolute rfb.pointer requires x and y")
		}
	}
	if !st.policy.CanControl() {
		return nil, &transport.Error{Code: rfb.ErrPolicyDenied, Message: "input requires remote=control"}
	}
	w, h := st.client.Dimensions()
	if w <= 0 || h <= 0 {
		return nil, &transport.Error{Code: rfb.ErrNotConnected, Message: "framebuffer is not initialized"}
	}
	st.stateMu.Lock()
	lastX, lastY, lastButtons := st.lastX, st.lastY, st.lastButtons
	st.stateMu.Unlock()

	var (
		targetX int
		targetY int
		buttons uint8
	)
	if relative {
		targetX = addClampInt64(lastX, dxVal, 0, w-1)
		targetY = addClampInt64(lastY, dyVal, 0, h-1)
		if hasButtons {
			buttons = uint8(btnVal)
		} else {
			buttons = lastButtons
		}
	} else {
		targetX = clampInt64(xVal, 0, w-1)
		targetY = clampInt64(yVal, 0, h-1)
		if hasButtons {
			buttons = uint8(btnVal)
		}
	}
	if err := st.client.SendPointerEvent(buttons, uint16(targetX), uint16(targetY)); err != nil {
		return nil, toTransportError(err)
	}
	st.stateMu.Lock()
	st.lastX = targetX
	st.lastY = targetY
	st.lastButtons = buttons
	st.stateMu.Unlock()
	return map[string]any{
		"x":       int64(targetX),
		"y":       int64(targetY),
		"buttons": int64(buttons),
	}, nil
}

func (o *ops) key(_ context.Context, call *transport.CallContext) (map[string]any, error) {
	st, serr := o.requireRFBSession(call.Session)
	if serr != nil {
		return nil, serr
	}
	var (
		hasKeysym, hasDown bool
		keysym             int64
		down               bool
	)
	for k, raw := range call.Params {
		switch k {
		case "keysym":
			v, ok := raw.(int64)
			if !ok || v < 0 || v > 0xffffffff {
				return nil, invalidParam("keysym must be an integer in 0..4294967295")
			}
			keysym, hasKeysym = v, true
		case "down":
			b, ok := raw.(bool)
			if !ok {
				return nil, invalidParam("down must be a boolean")
			}
			down, hasDown = b, true
		default:
			return nil, invalidParam("unknown rfb.key parameter")
		}
	}
	if !hasKeysym || !hasDown {
		return nil, invalidParam("rfb.key requires keysym and down")
	}
	if !st.policy.CanControl() {
		return nil, &transport.Error{Code: rfb.ErrPolicyDenied, Message: "input requires remote=control"}
	}
	if err := st.client.SendKeyEvent(down, uint32(keysym)); err != nil {
		return nil, toTransportError(err)
	}
	return map[string]any{"sent": true}, nil
}

func (o *ops) clipboardSend(_ context.Context, call *transport.CallContext) (map[string]any, error) {
	st, serr := o.requireRFBSession(call.Session)
	if serr != nil {
		return nil, serr
	}
	var (
		hasText bool
		text    string
	)
	for k, raw := range call.Params {
		switch k {
		case "text":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("text must be a string")
			}
			text, hasText = s, true
		default:
			return nil, invalidParam("unknown rfb.clipboard.send parameter")
		}
	}
	if !hasText {
		return nil, invalidParam("rfb.clipboard.send requires text")
	}
	if !st.policy.CanClipboard() {
		return nil, &transport.Error{Code: rfb.ErrPolicyDenied, Message: "clipboard requires remote=control and clipboard=true"}
	}
	if err := rfb.ValidateClipboardText(text); err != nil {
		return nil, toTransportError(err)
	}
	if err := st.client.SendClientCutText(text); err != nil {
		return nil, toTransportError(err)
	}
	return map[string]any{"sent": true}, nil
}

func (o *ops) clipboardFetch(_ context.Context, call *transport.CallContext) (map[string]any, error) {
	st, serr := o.requireRFBSession(call.Session)
	if serr != nil {
		return nil, serr
	}
	if len(call.Params) != 0 {
		return nil, invalidParam("unknown rfb.clipboard.fetch parameter")
	}
	if !st.policy.CanClipboard() {
		return nil, &transport.Error{Code: rfb.ErrPolicyDenied, Message: "clipboard requires remote=control and clipboard=true"}
	}
	st.stateMu.Lock()
	text := st.clipboardText
	available := st.clipboardAvailable
	seq := st.clipboardSeq
	st.stateMu.Unlock()
	return map[string]any{
		"text":      text,
		"available": available,
		"seq":       seq,
	}, nil
}

func (o *ops) quality(_ context.Context, call *transport.CallContext) (map[string]any, error) {
	st, serr := o.requireRFBSession(call.Session)
	if serr != nil {
		return nil, serr
	}
	var (
		hasFPS, hasQuality bool
		fps                int
		qualityStr         string
	)
	for k, raw := range call.Params {
		switch k {
		case "requested_fps":
			n, ok := raw.(int64)
			if !ok {
				return nil, invalidParam("requested_fps must be an integer")
			}
			switch n {
			case 15, 30, 60:
				fps, hasFPS = int(n), true
			default:
				return nil, invalidParam("requested_fps must be 15, 30 or 60")
			}
		case "quality":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("quality must be a string")
			}
			qualityStr, hasQuality = s, true
		default:
			return nil, invalidParam("unknown rfb.quality parameter")
		}
	}
	if !hasFPS {
		return nil, invalidParam("rfb.quality requires requested_fps")
	}
	var q rfb.Quality
	if hasQuality {
		switch rfb.Quality(qualityStr) {
		case rfb.QualityAuto, rfb.QualitySmooth, rfb.QualityBalanced, rfb.QualityLow:
			q = rfb.Quality(qualityStr)
		default:
			return nil, invalidParam("quality must be auto, smooth, balanced or low")
		}
	} else {
		switch fps {
		case 60:
			q = rfb.QualitySmooth
		case 15:
			q = rfb.QualityLow
		default:
			q = rfb.QualityBalanced
		}
	}
	st.stateMu.Lock()
	previous := st.pacer.CurrentTier()
	err := st.pacer.SetQuality(q)
	tier := st.pacer.CurrentTier()
	st.stateMu.Unlock()
	if err != nil {
		return nil, toTransportError(err)
	}
	if previous != tier {
		select {
		case st.paceChanged <- struct{}{}:
		default: // The reader will use the latest tier on wake.
		}
	}
	outFPS := fps
	if q != rfb.QualityAuto {
		if n, ok := rfb.RequestedUpdatesPerSecond(tier); ok {
			outFPS = n
		}
	}
	return map[string]any{
		"requested_fps": int64(outFPS),
		"quality":       string(q),
	}, nil
}

func (o *ops) display(_ context.Context, call *transport.CallContext) (map[string]any, error) {
	st, serr := o.requireRFBSession(call.Session)
	if serr != nil {
		return nil, serr
	}
	var (
		hasIndex, hasAlias bool
		idx                int64
	)
	for k, raw := range call.Params {
		switch k {
		case "index":
			v, ok := raw.(int64)
			if !ok {
				return nil, invalidParam("index must be an integer")
			}
			idx, hasIndex = v, true
		case "display_index":
			v, ok := raw.(int64)
			if !ok {
				return nil, invalidParam("display_index must be an integer")
			}
			idx, hasAlias = v, true
		default:
			return nil, invalidParam("unknown rfb.display parameter")
		}
	}
	if hasIndex && hasAlias {
		return nil, invalidParam("specify only one of index or display_index")
	}
	if !hasIndex && !hasAlias {
		return nil, invalidParam("rfb.display requires index or display_index")
	}
	st.stateMu.Lock()
	count := len(st.screens)
	valid := (count == 0 && idx == 0) || (count > 0 && idx >= 0 && int(idx) < count)
	if !valid {
		st.stateMu.Unlock()
		return nil, invalidParam("display index out of range")
	}
	st.selectedDisplay = int(idx)
	st.stateMu.Unlock()
	return map[string]any{
		"index":         idx,
		"display_count": int64(count),
	}, nil
}

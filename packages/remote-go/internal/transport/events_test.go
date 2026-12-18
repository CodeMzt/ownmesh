// SPDX-License-Identifier: GPL-3.0-or-later

package transport

import (
	"encoding/json"
	"testing"
)

func TestPublishFirstFrameThenFrame(t *testing.T) {
	e := NewEngine()
	h := mustOpen(t, e, "")
	var events []CallbackEvent
	if !envOK(t, e.SetCallback(h, func(ev CallbackEvent) {
		if ev.Kind == "first_frame" || ev.Kind == "frame" {
			events = append(events, ev)
		}
	})) {
		t.Fatal("set callback failed")
	}
	pix := []byte{1, 2, 3, 255}
	if seq, err := e.PublishFrame(h, 1, 1, pix, nil); err != nil || seq != 1 {
		t.Fatalf("first publish: seq=%d err=%v", seq, err)
	}
	if seq, err := e.PublishFrame(h, 1, 1, pix, nil); err != nil || seq != 2 {
		t.Fatalf("second publish: seq=%d err=%v", seq, err)
	}
	if len(events) != 2 {
		t.Fatalf("events = %+v", events)
	}
	if events[0].Kind != "first_frame" || events[0].Sequence != 1 || events[0].Width != 1 || events[0].Height != 1 {
		t.Fatalf("first event = %+v", events[0])
	}
	if events[1].Kind != "frame" || events[1].Sequence != 2 {
		t.Fatalf("second event = %+v", events[1])
	}
}

func TestEventJSONCarriesEventAndKind(t *testing.T) {
	ev := CallbackEvent{Handle: 7, Kind: "first_frame", Code: "some_code", Sequence: 3, Width: 64, Height: 48}
	raw, err := ev.EventJSON()
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	if obj["kind"] != "first_frame" || obj["event"] != "first_frame" {
		t.Fatalf("event/kind mismatch: %s", raw)
	}
	if obj["code"] != "some_code" || obj["handle"] != float64(7) ||
		obj["sequence"] != float64(3) || obj["width"] != float64(64) || obj["height"] != float64(48) {
		t.Fatalf("event json fields = %s", raw)
	}
}

package rfb

import (
	"bytes"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"
)

func rgb565VNCOpts() vncOpts {
	opts := defaultVNCOpts()
	opts.pf = [16]byte{
		16, 16, 0, 1, 0, 31, 0, 63, 0, 31, 11, 5, 0,
	}
	return opts
}

func TestSetPixelFormatImmediateResponseUsesNewFormat(t *testing.T) {
	payload32 := bytes.Repeat([]byte{0x5A}, 2*2*4)
	frame32 := rawRectFrame(0, 0, 2, 2, EncRaw, payload32)
	opts := rgb565VNCOpts()
	opts.afterSetPixelFormat = frame32
	h := startGuard(t, opts, accessView)
	h.connectOK()
	_ = h.client.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := h.client.write(setPFMessage()); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(frame32))
	if _, err := ioReadFull(h.client.br, got); err != nil {
		t.Fatalf("read immediate frame after SetPixelFormat: %v", err)
	}
	if !bytes.Equal(got, frame32) {
		t.Fatalf("immediate response was not parsed with the new format")
	}
}

func TestFramebufferUpdateUsesOneFormatSnapshot(t *testing.T) {
	opts := rgb565VNCOpts()
	h := startGuard(t, opts, accessView)
	h.connectOK()
	_ = h.client.conn.SetReadDeadline(time.Now().Add(2 * time.Second))

	// Start an update in the old 16-bpp format and wait until the guard has
	// forwarded its update header and is blocked reading the rectangle header.
	h.backend.send <- []byte{SrvFramebufferUpdate, 0, 0, 1}
	header := make([]byte, 4)
	if _, err := io.ReadFull(h.client.br, header); err != nil {
		t.Fatalf("read framebuffer update header: %v", err)
	}
	if !bytes.Equal(header, []byte{SrvFramebufferUpdate, 0, 0, 1}) {
		t.Fatalf("unexpected framebuffer update header %x", header)
	}

	// Switch to 32-bpp and let a second client message complete to prove the
	// updated format is visible while the first frame is still in progress.
	sync := append(setPFMessage(), fenceMsg(0, []byte("sync"))...)
	if err := h.client.write(sync); err != nil {
		t.Fatal(err)
	}
	if got := h.rx(MsgSetPixelFormat); !bytes.Equal(got, setPFMessage()) {
		t.Fatalf("SetPixelFormat forwarded mismatch")
	}
	if got := h.rx(MsgClientFence); !bytes.Equal(got, fenceMsg(0, []byte("sync"))) {
		t.Fatalf("ClientFence forwarded mismatch")
	}

	payload16 := bytes.Repeat([]byte{0xAB}, 2*2*2)
	full := rawRectFrame(0, 0, 2, 2, EncRaw, payload16)
	h.backend.send <- full[4:]
	got := make([]byte, len(full)-4)
	if _, err := ioReadFull(h.client.br, got); err != nil {
		t.Fatalf("read rectangle in old frame format: %v", err)
	}
	if !bytes.Equal(got, full[4:]) {
		t.Fatalf("rectangle bytes mismatch")
	}
}

func TestConcurrentSetPixelFormatAndUpdatesRaceFree(t *testing.T) {
	const count = 100
	h := startGuard(t, defaultVNCOpts(), accessControlNoCl)
	h.connectOK()
	_ = h.client.conn.SetDeadline(time.Now().Add(5 * time.Second))

	frame := rawRectFrame(0, 0, 2, 2, EncRaw, bytes.Repeat([]byte{0x33}, 2*2*4))
	for i := 0; i < count; i++ {
		h.backend.send <- frame
	}
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			if _, err := h.client.conn.Write(setPFMessage()); err != nil {
				errs <- err
				return
			}
		}
		if _, err := h.client.conn.Write(fenceMsg(0, []byte("end"))); err != nil {
			errs <- err
		}
	}()
	go func() {
		defer wg.Done()
		want := bytes.Repeat(frame, count)
		got := make([]byte, len(want))
		if _, err := io.ReadFull(h.client.br, got); err != nil {
			errs <- err
			return
		}
		if !bytes.Equal(got, want) {
			errs <- fmt.Errorf("framebuffer bytes mismatch")
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	for i := 0; i < count; i++ {
		h.rx(MsgSetPixelFormat)
	}
	h.rx(MsgClientFence)
}

func TestConcurrentDesktopSizeAndClientBoundsRaceFree(t *testing.T) {
	const count = 64
	h := startGuard(t, defaultVNCOpts(), accessControlNoCl)
	h.connectOK()
	_ = h.client.conn.SetDeadline(time.Now().Add(5 * time.Second))

	sizes := [][2]uint16{{64, 48}, {80, 60}}
	var want []byte
	for i := 0; i < count; i++ {
		size := sizes[i%len(sizes)]
		frame := rawRectFrame(0, 0, size[0], size[1], EncDesktopSize, nil)
		want = append(want, frame...)
		h.backend.send <- frame
	}
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			var msg []byte
			if i%2 == 0 {
				msg = fburMsg(0, 0, 0, 32, 24)
			} else {
				msg = pointerMsg(0, 31, 23)
			}
			if _, err := h.client.conn.Write(msg); err != nil {
				errs <- err
				return
			}
		}
		if _, err := h.client.conn.Write(fenceMsg(0, []byte("end"))); err != nil {
			errs <- err
		}
	}()
	go func() {
		defer wg.Done()
		got := make([]byte, len(want))
		if _, err := io.ReadFull(h.client.br, got); err != nil {
			errs <- err
			return
		}
		if !bytes.Equal(got, want) {
			errs <- fmt.Errorf("framebuffer resize bytes mismatch")
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	for i := 0; i < count; i++ {
		if i%2 == 0 {
			h.rx(MsgFramebufferUpdateReq)
		} else {
			h.rx(MsgPointerEvent)
		}
	}
	h.rx(MsgClientFence)
}

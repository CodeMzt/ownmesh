package agent_test

import (
	"bufio"
	"bytes"
	"crypto/des"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"net"
	"sync"
	"testing"
	"time"
)

// ---- fake VNC backend (RFC-ish RFB 3.8 VncAuth, scripted messages) ----

type vncOpts struct {
	version        string
	securityTypes  []byte
	securityResult uint32
	failReason     string
	width, height  uint16
	pf             [16]byte
	name           []byte
	password       string
}

func canonicalPF() [16]byte {
	return [16]byte{
		32, 24, 0, 1,
		0, 255, 0, 255, 0, 255,
		16, 8, 0,
		0, 0, 0,
	}
}

func defaultVNCOpts() vncOpts {
	return vncOpts{
		version: "RFB 003.008\n", securityTypes: []byte{2}, width: 64, height: 48,
		pf: canonicalPF(), name: []byte("test-vnc"), password: "password",
	}
}

type fakeVNC struct {
	t    *testing.T
	ln   net.Listener
	addr string
	opts vncOpts

	rx       chan []byte
	send     chan []byte
	accepted chan struct{}
	lastDone chan struct{}

	mu         sync.Mutex
	activeConn net.Conn
	stopSend   chan struct{}
}

func startFakeVNC(t *testing.T, opts vncOpts) *fakeVNC {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake vnc listen: %v", err)
	}
	f := &fakeVNC{
		t: t, ln: ln, addr: ln.Addr().String(), opts: opts,
		rx: make(chan []byte, 128), send: make(chan []byte, 128),
		accepted: make(chan struct{}, 16), lastDone: make(chan struct{}, 16),
		stopSend: make(chan struct{}),
	}
	// Single dispatcher delivers scripted server messages to the most recent
	// post-auth connection, avoiding races between sequential test relays.
	go func() {
		for {
			select {
			case <-f.stopSend:
				return
			case msg := <-f.send:
				f.mu.Lock()
				c := f.activeConn
				f.mu.Unlock()
				if c != nil {
					_ = writeAll(c, msg)
				}
			}
		}
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case f.accepted <- struct{}{}:
			default:
			}
			go func(c net.Conn) {
				f.handle(c)
				f.lastDone <- struct{}{}
			}(conn)
		}
	}()
	t.Cleanup(func() {
		close(f.stopSend)
		_ = ln.Close()
	})
	return f
}

func (f *fakeVNC) setActive(c net.Conn) {
	f.mu.Lock()
	f.activeConn = c
	f.mu.Unlock()
}

func (f *fakeVNC) clearActive(c net.Conn) {
	f.mu.Lock()
	if f.activeConn == c {
		f.activeConn = nil
	}
	f.mu.Unlock()
}

func (f *fakeVNC) handle(conn net.Conn) {
	defer conn.Close()
	o := f.opts
	br := bufio.NewReader(conn)
	if _, err := conn.Write([]byte(o.version)); err != nil {
		return
	}
	cv := make([]byte, 12)
	if _, err := io.ReadFull(br, cv); err != nil {
		return
	}
	if string(cv) != "RFB 003.008\n" {
		return
	}
	types := o.securityTypes
	if types == nil {
		types = []byte{2}
	}
	if _, err := conn.Write(append([]byte{byte(len(types))}, types...)); err != nil {
		return
	}
	if _, err := br.ReadByte(); err != nil {
		return
	}
	challenge := []byte("0123456789abcdef")
	if _, err := conn.Write(challenge); err != nil {
		return
	}
	resp := make([]byte, 16)
	if _, err := io.ReadFull(br, resp); err != nil {
		return
	}
	expected := vncDESResponse(o.password, challenge)
	result := o.securityResult
	if result == 0 && !bytes.Equal(resp, expected) {
		result = 1
	}
	res := make([]byte, 4)
	binary.BigEndian.PutUint32(res, result)
	if _, err := conn.Write(res); err != nil {
		return
	}
	if result != 0 {
		reason := []byte(o.failReason)
		if len(reason) == 0 {
			reason = []byte("Authentication failed")
		}
		lb := make([]byte, 4)
		binary.BigEndian.PutUint32(lb, uint32(len(reason)))
		_, _ = conn.Write(lb)
		_, _ = conn.Write(reason)
		return
	}
	if _, err := br.ReadByte(); err != nil {
		return
	}
	hdr := make([]byte, 24)
	binary.BigEndian.PutUint16(hdr[0:2], o.width)
	binary.BigEndian.PutUint16(hdr[2:4], o.height)
	copy(hdr[4:20], o.pf[:])
	binary.BigEndian.PutUint32(hdr[20:24], uint32(len(o.name)))
	// Register as the active connection before ServerInit is sent so scripted
	// server messages sent by the test right after the client handshake are
	// routed to this connection.
	f.setActive(conn)
	defer f.clearActive(conn)
	if _, err := conn.Write(hdr); err != nil {
		return
	}
	if _, err := conn.Write(o.name); err != nil {
		return
	}
	for {
		msg, err := fakeReadClientMessage(br)
		if err != nil {
			return
		}
		select {
		case f.rx <- msg:
		case <-f.stopSend:
			return
		}
	}
}

func fakeReadClientMessage(br *bufio.Reader) ([]byte, error) {
	typ, err := br.ReadByte()
	if err != nil {
		return nil, err
	}
	msg := []byte{typ}
	read := func(n int) error {
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); err != nil {
			return err
		}
		msg = append(msg, b...)
		return nil
	}
	switch typ {
	case 0:
		err = read(19)
	case 1:
		if err = read(5); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(msg[5:7]))
		err = read(n * 6)
	case 2:
		if err = read(3); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(msg[2:4]))
		err = read(n * 4)
	case 3:
		err = read(9)
	case 4:
		err = read(7)
	case 5:
		err = read(5)
	case 6:
		if err = read(7); err != nil {
			return nil, err
		}
		n := int32(binary.BigEndian.Uint32(msg[4:8]))
		if n < 0 {
			err = read(int(-n))
		} else {
			err = read(int(n))
		}
	case 248:
		if err = read(8); err != nil {
			return nil, err
		}
		err = read(int(msg[8]))
	case 150:
		err = read(9)
	default:
		return nil, fmt.Errorf("fake vnc: unknown client message %d", typ)
	}
	if err != nil {
		return nil, err
	}
	return msg, nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func vncDESResponse(password string, challenge []byte) []byte {
	key := make([]byte, 8)
	copy(key, []byte(password))
	for i := range key {
		key[i] = bits.Reverse8(key[i])
	}
	block, err := des.NewCipher(key)
	if err != nil {
		panic(err)
	}
	out := make([]byte, 16)
	block.Encrypt(out[0:8], challenge[0:8])
	block.Encrypt(out[8:16], challenge[8:16])
	return out
}

// ---- RFB test client over ssh.Channel ----

type rfbConn struct {
	t  *testing.T
	rw io.ReadWriteCloser
	br *bufio.Reader
	w  int
	h  int
}

func newRFBConn(t *testing.T, rw io.ReadWriteCloser) *rfbConn {
	return &rfbConn{t: t, rw: rw, br: bufio.NewReaderSize(rw, 64*1024)}
}

func (c *rfbConn) readFullTO(n int, d time.Duration) ([]byte, error) {
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		buf := make([]byte, n)
		_, err := io.ReadFull(c.br, buf)
		ch <- res{buf, err}
	}()
	select {
	case r := <-ch:
		return r.b, r.err
	case <-time.After(d):
		return nil, fmt.Errorf("timeout reading %d bytes", n)
	}
}

func (c *rfbConn) expectClosedTO(d time.Duration) bool {
	done := make(chan struct{})
	go func() {
		buf := make([]byte, 1024)
		for {
			if _, err := c.br.Read(buf); err != nil {
				close(done)
				return
			}
		}
	}()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

func (c *rfbConn) write(b []byte) error {
	_, err := c.rw.Write(b)
	if err != nil && err.Error() == "EOF" {
		return err
	}
	return err
}

func (c *rfbConn) handshake(password string) error {
	sv, err := c.readFullTO(12, 3*time.Second)
	if err != nil {
		return err
	}
	if string(sv) != "RFB 003.008\n" {
		return fmt.Errorf("bad server version %q", sv)
	}
	if err := c.write([]byte("RFB 003.008\n")); err != nil {
		return err
	}
	nb, err := c.readFullTO(1, 3*time.Second)
	if err != nil {
		return err
	}
	n := int(nb[0])
	if n == 0 {
		return fmt.Errorf("server offered no security types")
	}
	types, err := c.readFullTO(n, 3*time.Second)
	if err != nil {
		return err
	}
	hasVnc := false
	for _, t := range types {
		if t == 2 {
			hasVnc = true
		}
	}
	if !hasVnc {
		return fmt.Errorf("VncAuth not offered: %v", types)
	}
	if err := c.write([]byte{2}); err != nil {
		return err
	}
	challenge, err := c.readFullTO(16, 3*time.Second)
	if err != nil {
		return err
	}
	if err := c.write(vncDESResponse(password, challenge)); err != nil {
		return err
	}
	res, err := c.readFullTO(4, 3*time.Second)
	if err != nil {
		return err
	}
	if binary.BigEndian.Uint32(res) != 0 {
		return fmt.Errorf("security result %d", binary.BigEndian.Uint32(res))
	}
	if err := c.write([]byte{1}); err != nil {
		return err
	}
	hdr, err := c.readFullTO(24, 3*time.Second)
	if err != nil {
		return err
	}
	c.w = int(binary.BigEndian.Uint16(hdr[0:2]))
	c.h = int(binary.BigEndian.Uint16(hdr[2:4]))
	nameLen := binary.BigEndian.Uint32(hdr[20:24])
	name, err := c.readFullTO(int(nameLen), 3*time.Second)
	if err != nil {
		return err
	}
	if string(name) != "test-vnc" && len(name) > 4096 {
		return fmt.Errorf("unexpected desktop name length %d", len(name))
	}
	// Clear any buffered bytes from the name read? none: exact length read.
	return nil
}

func pfMsg() []byte {
	msg := make([]byte, 20)
	msg[0] = 0
	pf := canonicalPF()
	copy(msg[4:], pf[:])
	return msg
}

func encMsg(encs ...int32) []byte {
	msg := make([]byte, 4+4*len(encs))
	msg[0] = 2
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(encs)))
	for i, e := range encs {
		binary.BigEndian.PutUint32(msg[4+4*i:], uint32(e))
	}
	return msg
}

func fbur(incremental byte, x, y, w, h uint16) []byte {
	msg := make([]byte, 10)
	msg[0] = 3
	msg[1] = incremental
	binary.BigEndian.PutUint16(msg[2:4], x)
	binary.BigEndian.PutUint16(msg[4:6], y)
	binary.BigEndian.PutUint16(msg[6:8], w)
	binary.BigEndian.PutUint16(msg[8:10], h)
	return msg
}

func keyEv(down byte, key uint32) []byte {
	msg := make([]byte, 8)
	msg[0] = 4
	msg[1] = down
	binary.BigEndian.PutUint32(msg[4:8], key)
	return msg
}

func ptrEv(mask byte, x, y uint16) []byte {
	msg := make([]byte, 6)
	msg[0] = 5
	msg[1] = mask
	binary.BigEndian.PutUint16(msg[2:4], x)
	binary.BigEndian.PutUint16(msg[4:6], y)
	return msg
}

func cutText(text []byte) []byte {
	msg := make([]byte, 8+len(text))
	msg[0] = 6
	binary.BigEndian.PutUint32(msg[4:8], uint32(len(text)))
	copy(msg[8:], text)
	return msg
}

func extCutText(flags uint32, data []byte) []byte {
	total := 4 + len(data)
	msg := make([]byte, 8+total)
	msg[0] = 6
	binary.BigEndian.PutUint32(msg[4:8], uint32(int32(-total)))
	binary.BigEndian.PutUint32(msg[8:12], flags)
	copy(msg[12:], data)
	return msg
}

func serverCutText(text []byte) []byte {
	msg := make([]byte, 8+len(text))
	msg[0] = 3
	binary.BigEndian.PutUint32(msg[4:8], uint32(len(text)))
	copy(msg[8:], text)
	return msg
}

func rawRectUpdate(x, y, w, h uint16, enc int32, payload []byte) []byte {
	msg := make([]byte, 16+len(payload))
	msg[0] = 0
	msg[3] = 1
	binary.BigEndian.PutUint16(msg[4:6], x)
	binary.BigEndian.PutUint16(msg[6:8], y)
	binary.BigEndian.PutUint16(msg[8:10], w)
	binary.BigEndian.PutUint16(msg[10:12], h)
	binary.BigEndian.PutUint32(msg[12:16], uint32(enc))
	copy(msg[16:], payload)
	return msg
}

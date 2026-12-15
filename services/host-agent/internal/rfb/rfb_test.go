package rfb

import (
	"bufio"
	"crypto/des"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"ownmesh/services/host-agent/internal/audit"
)

// ---- fake VNC backend ----

type vncOpts struct {
	version             string
	securityTypes       []byte
	securityResult      uint32
	failReason          string
	width, height       uint16
	pf                  [16]byte
	name                []byte
	password            string
	afterSetPixelFormat []byte
}

func defaultVNCOpts() vncOpts {
	return vncOpts{
		version:        Version38,
		securityTypes:  []byte{2},
		securityResult: 0,
		width:          64,
		height:         48,
		pf:             CanonicalPixelFormat(),
		name:           []byte("test-vnc"),
		password:       "password",
	}
}

type fakeVNC struct {
	t    *testing.T
	ln   net.Listener
	addr string
	opts vncOpts

	mu        sync.Mutex
	rx        chan []byte
	send      chan []byte
	closeOnce sync.Once
	closed    chan struct{}
	accepted  chan struct{}
	hsErr     chan error
}

func startFakeVNC(t *testing.T, opts vncOpts) *fakeVNC {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake vnc: %v", err)
	}
	f := &fakeVNC{
		t: t, ln: ln, addr: ln.Addr().String(), opts: opts,
		rx: make(chan []byte, 128), send: make(chan []byte, 128),
		closed: make(chan struct{}), accepted: make(chan struct{}, 1), hsErr: make(chan error, 4),
	}
	go f.acceptLoop()
	t.Cleanup(func() { f.close() })
	return f
}

func (f *fakeVNC) close() {
	f.closeOnce.Do(func() {
		_ = f.ln.Close()
		close(f.closed)
	})
}

func (f *fakeVNC) acceptLoop() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		select {
		case f.accepted <- struct{}{}:
		default:
		}
		go f.handle(conn)
	}
}

func (f *fakeVNC) handle(conn net.Conn) {
	defer conn.Close()
	o := f.opts
	br := bufio.NewReader(conn)
	// version
	if _, err := conn.Write([]byte(o.version)); err != nil {
		return
	}
	cv := make([]byte, 12)
	if _, err := io.ReadFull(br, cv); err != nil {
		return
	}
	if string(cv) != Version38 {
		f.hsErr <- fmt.Errorf("bad client version %q", cv)
		return
	}
	// security types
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
	// VncAuth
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
	if result == 0 && !bytesEq(resp, expected) {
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
	// ClientInit
	if _, err := br.ReadByte(); err != nil {
		return
	}
	// ServerInit
	hdr := make([]byte, 24)
	binary.BigEndian.PutUint16(hdr[0:2], o.width)
	binary.BigEndian.PutUint16(hdr[2:4], o.height)
	copy(hdr[4:20], o.pf[:])
	binary.BigEndian.PutUint32(hdr[20:24], uint32(len(o.name)))
	if _, err := conn.Write(hdr); err != nil {
		return
	}
	if _, err := conn.Write(o.name); err != nil {
		return
	}
	f.hsErr <- nil
	// post-auth: writer goroutine + client message reader
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		for {
			select {
			case <-f.closed:
				return
			case msg, ok := <-f.send:
				if !ok {
					return
				}
				if _, err := conn.Write(msg); err != nil {
					return
				}
			}
		}
	}()
	for {
		msg, err := readClientMessage(br)
		if err != nil {
			return
		}
		if msg[0] == MsgSetPixelFormat && len(o.afterSetPixelFormat) > 0 {
			if _, err := conn.Write(o.afterSetPixelFormat); err != nil {
				return
			}
		}
		select {
		case f.rx <- msg:
		case <-f.closed:
			return
		}
	}
}

// readClientMessage reads one complete post-auth client->server RFB message.
func readClientMessage(br *bufio.Reader) ([]byte, error) {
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
	case MsgSetPixelFormat:
		err = read(19)
	case MsgSetColourMapEntries:
		if err = read(5); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(msg[5:7]))
		err = read(n * 6)
	case MsgSetEncodings:
		if err = read(3); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(msg[2:4]))
		err = read(n * 4)
	case MsgFramebufferUpdateReq:
		err = read(9)
	case MsgKeyEvent:
		err = read(7)
	case MsgPointerEvent:
		err = read(5)
	case MsgClientCutText:
		if err = read(7); err != nil {
			return nil, err
		}
		n := int32(binary.BigEndian.Uint32(msg[4:8]))
		if n < 0 {
			err = read(int(-n))
		} else {
			err = read(int(n))
		}
	case MsgClientFence:
		if err = read(8); err != nil {
			return nil, err
		}
		err = read(int(msg[8]))
	case MsgEnableContinuousUpd:
		err = read(9)
	default:
		return nil, fmt.Errorf("fake vnc: unknown client message %d", typ)
	}
	if err != nil {
		return nil, err
	}
	return msg, nil
}

func bytesEq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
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

// ---- test client speaking RFB to the guard ----

type rfbTestClient struct {
	t    *testing.T
	conn net.Conn
	br   *bufio.Reader
	w, h int
	name string
	pf   [16]byte
}

type guardHarness struct {
	t       *testing.T
	client  *rfbTestClient
	backend *fakeVNC
	audit   *audit.Logger
	cfg     Config

	mu      sync.Mutex
	access  Access
	allowed bool
	revoked chan struct{}
	reason  string
	done    chan struct{}
}

func (h *guardHarness) setAccess(a Access) {
	h.mu.Lock()
	h.access = a
	h.mu.Unlock()
}
func (h *guardHarness) revoke(reason string) {
	h.mu.Lock()
	h.allowed = false
	h.reason = reason
	select {
	case <-h.revoked:
	default:
		close(h.revoked)
	}
	h.mu.Unlock()
}
func (h *guardHarness) current() (Access, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.access, h.allowed
}
func (h *guardHarness) revokeReason() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reason
}
func (h *guardHarness) doRevoke(a Access) {
	h.mu.Lock()
	h.access = a
	h.allowed = false
	select {
	case <-h.revoked:
	default:
		close(h.revoked)
	}
	h.mu.Unlock()
}

// startGuard connects a test RFB client through the guard to a fake backend.
func startGuard(t *testing.T, opts vncOpts, access Access) *guardHarness {
	t.Helper()
	backend := startFakeVNC(t, opts)
	h := &guardHarness{t: t, backend: backend, audit: audit.New(nil, "dev_work_pc"), revoked: make(chan struct{}), done: make(chan struct{})}
	h.access = access
	h.allowed = true
	h.cfg = Config{
		Backend: "tcp://" + backend.addr, DialTimeout: 3 * time.Second, Audit: h.audit,
		TargetID: "dev_work_pc", Principal: "dev_phone_a", Session: "sess-1", Channel: "chan-1",
		Initial: access, Current: h.current, Revoked: h.revoked, RevokeReason: h.revokeReason,
	}
	clientSide, guardSide := net.Pipe()
	go func() {
		RunGuard(guardSide, h.cfg)
		close(h.done)
	}()
	c := &rfbTestClient{t: t, conn: clientSide, br: bufio.NewReaderSize(clientSide, 64*1024)}
	t.Cleanup(func() { _ = clientSide.Close() })
	h.client = c
	return h
}

// startHandshakeOnly starts guard + net.Pipe client without performing the
// handshake, for handshake failure tests.
func startGuardRaw(t *testing.T, opts vncOpts, access Access) (*guardHarness, *rfbTestClient) {
	t.Helper()
	h := startGuardNoHandshake(t, opts, access)
	return h, h.client
}

func startGuardNoHandshake(t *testing.T, opts vncOpts, access Access) *guardHarness {
	t.Helper()
	backend := startFakeVNC(t, opts)
	h := &guardHarness{t: t, backend: backend, audit: audit.New(nil, "dev_work_pc"), revoked: make(chan struct{}), done: make(chan struct{})}
	h.access = access
	h.allowed = true
	h.cfg = Config{
		Backend: "tcp://" + backend.addr, DialTimeout: 3 * time.Second, Audit: h.audit,
		TargetID: "dev_work_pc", Principal: "dev_phone_a", Session: "sess-1", Channel: "chan-1",
		Initial: access, Current: h.current, Revoked: h.revoked, RevokeReason: h.revokeReason,
	}
	clientSide, guardSide := net.Pipe()
	go func() {
		RunGuard(guardSide, h.cfg)
		close(h.done)
	}()
	c := &rfbTestClient{t: t, conn: clientSide, br: bufio.NewReaderSize(clientSide, 64*1024)}
	t.Cleanup(func() { _ = clientSide.Close() })
	h.client = c
	return h
}

func (c *rfbTestClient) readFull(n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := io.ReadFull(c.br, buf)
	return buf, err
}

func (c *rfbTestClient) write(b []byte) error {
	_, err := c.conn.Write(b)
	return err
}

// handshakeVncAuth performs the client side of the RFB 3.8 VncAuth handshake.
func (c *rfbTestClient) handshakeVncAuth(password string) error {
	_ = c.conn.SetDeadline(time.Now().Add(3 * time.Second))
	defer c.conn.SetDeadline(time.Time{})
	sv, err := c.readFull(12)
	if err != nil {
		return err
	}
	if string(sv) != Version38 {
		return fmt.Errorf("server version %q", sv)
	}
	if err := c.write([]byte(Version38)); err != nil {
		return err
	}
	nb, err := c.br.ReadByte()
	if err != nil {
		return err
	}
	if nb == 0 {
		return errors.New("server reported no security types")
	}
	types, err := c.readFull(int(nb))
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
	challenge, err := c.readFull(16)
	if err != nil {
		return err
	}
	if err := c.write(vncDESResponse(password, challenge)); err != nil {
		return err
	}
	res, err := c.readFull(4)
	if err != nil {
		return err
	}
	if binary.BigEndian.Uint32(res) != 0 {
		// Read the failure reason if present.
		lb, rerr := c.readFull(4)
		if rerr == nil {
			n := binary.BigEndian.Uint32(lb)
			if n <= 4096 {
				_, _ = c.readFull(int(n))
			}
		}
		return fmt.Errorf("security result %d", binary.BigEndian.Uint32(res))
	}
	if err := c.write([]byte{1}); err != nil { // ClientInit shared=1
		return err
	}
	hdr, err := c.readFull(24)
	if err != nil {
		return err
	}
	c.w = int(binary.BigEndian.Uint16(hdr[0:2]))
	c.h = int(binary.BigEndian.Uint16(hdr[2:4]))
	copy(c.pf[:], hdr[4:20])
	nameLen := binary.BigEndian.Uint32(hdr[20:24])
	name, err := c.readFull(int(nameLen))
	if err != nil {
		return err
	}
	c.name = string(name)
	return nil
}

func (h *guardHarness) connectOK() {
	h.t.Helper()
	if err := h.client.handshakeVncAuth("password"); err != nil {
		h.t.Fatalf("handshake: %v (audit=%+v)", err, h.audit.Events())
	}
}

func (h *guardHarness) waitClosed(reason string) {
	h.t.Helper()
	_ = h.client.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	// Drain any bytes forwarded before the violation was detected; the relay
	// must then close (any non-timeout read error ends the loop).
	for {
		_, err := h.client.br.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				h.t.Fatalf("relay did not close (timeout); audit=%+v", h.audit.Events())
			}
			break
		}
	}
	select {
	case <-h.done:
	case <-time.After(3 * time.Second):
		h.t.Fatalf("guard did not finish; audit=%+v", h.audit.Events())
	}
	if reason != "" {
		found := false
		for _, ev := range h.audit.Events() {
			if (ev.Event == "rfb_violation" || ev.Event == "rfb_close") && strings.Contains(ev.Code, reason) {
				found = true
			}
		}
		if !found {
			h.t.Fatalf("audit missing code containing %q: %+v", reason, h.audit.Events())
		}
	}
}

func (h *guardHarness) expectViolation(code string) {
	h.t.Helper()
	h.waitClosed(code)
	if !h.audit.HasMatch("rfb_violation", code) {
		h.t.Fatalf("expected rfb_violation audit with code %q, got %+v", code, h.audit.Events())
	}
}

func (h *guardHarness) rx(wantType byte) []byte {
	h.t.Helper()
	select {
	case msg := <-h.backend.rx:
		if len(msg) == 0 || msg[0] != wantType {
			h.t.Fatalf("backend received message type %v, want %d", msg, wantType)
		}
		return msg
	case <-time.After(2 * time.Second):
		h.t.Fatalf("backend did not receive message type %d; audit=%+v", wantType, h.audit.Events())
		return nil
	}
}

func (h *guardHarness) expectNoBackendMessage(typ byte) {
	h.t.Helper()
	select {
	case msg := <-h.backend.rx:
		h.t.Fatalf("backend unexpectedly received message type %d (wanted rejection of type %d)", msg[0], typ)
	case <-time.After(80 * time.Millisecond):
	}
}

func setPFMessage() []byte {
	m := canonicalSetPixelFormat()
	return m[:]
}

func setEncodingsMsg(encs ...int32) []byte {
	msg := make([]byte, 4+4*len(encs))
	msg[0] = MsgSetEncodings
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(encs)))
	for i, e := range encs {
		binary.BigEndian.PutUint32(msg[4+4*i:], uint32(e))
	}
	return msg
}

func fburMsg(incremental byte, x, y, w, h uint16) []byte {
	msg := make([]byte, 10)
	msg[0] = MsgFramebufferUpdateReq
	msg[1] = incremental
	binary.BigEndian.PutUint16(msg[2:4], x)
	binary.BigEndian.PutUint16(msg[4:6], y)
	binary.BigEndian.PutUint16(msg[6:8], w)
	binary.BigEndian.PutUint16(msg[8:10], h)
	return msg
}

func keyMsg(down byte, key uint32) []byte {
	msg := make([]byte, 8)
	msg[0] = MsgKeyEvent
	msg[1] = down
	binary.BigEndian.PutUint32(msg[4:8], key)
	return msg
}

func pointerMsg(mask byte, x, y uint16) []byte {
	msg := make([]byte, 6)
	msg[0] = MsgPointerEvent
	msg[1] = mask
	binary.BigEndian.PutUint16(msg[2:4], x)
	binary.BigEndian.PutUint16(msg[4:6], y)
	return msg
}

func cutTextMsg(text []byte) []byte {
	msg := make([]byte, 8+len(text))
	msg[0] = MsgClientCutText
	binary.BigEndian.PutUint32(msg[4:8], uint32(len(text)))
	copy(msg[8:], text)
	return msg
}

func extendedCutTextMsg(flags uint32, data []byte) []byte {
	total := 4 + len(data)
	msg := make([]byte, 8+total)
	msg[0] = MsgClientCutText
	binary.BigEndian.PutUint32(msg[4:8], uint32(int32(-total)))
	binary.BigEndian.PutUint32(msg[8:12], flags)
	copy(msg[12:], data)
	return msg
}

func fenceMsg(flags uint32, data []byte) []byte {
	msg := make([]byte, 9+len(data))
	msg[0] = MsgClientFence
	binary.BigEndian.PutUint32(msg[4:8], flags)
	msg[8] = byte(len(data))
	copy(msg[9:], data)
	return msg
}

func serverCutTextFrame(text []byte) []byte {
	msg := make([]byte, 8+len(text))
	msg[0] = SrvServerCutText
	binary.BigEndian.PutUint32(msg[4:8], uint32(len(text)))
	copy(msg[8:], text)
	return msg
}

func extendedServerCutTextFrame(flags uint32, data []byte) []byte {
	total := 4 + len(data)
	msg := make([]byte, 8+total)
	msg[0] = SrvServerCutText
	binary.BigEndian.PutUint32(msg[4:8], uint32(int32(-total)))
	binary.BigEndian.PutUint32(msg[8:12], flags)
	copy(msg[12:], data)
	return msg
}

func rawRectFrame(x, y, w, h uint16, enc int32, payload []byte) []byte {
	msg := make([]byte, 16+len(payload))
	msg[0] = SrvFramebufferUpdate
	// padding 0, numRects = 1
	msg[3] = 1
	binary.BigEndian.PutUint16(msg[4:6], x)
	binary.BigEndian.PutUint16(msg[6:8], y)
	binary.BigEndian.PutUint16(msg[8:10], w)
	binary.BigEndian.PutUint16(msg[10:12], h)
	binary.BigEndian.PutUint32(msg[12:16], uint32(enc))
	copy(msg[16:], payload)
	return msg
}

func bellFrame() []byte { return []byte{SrvBell} }

func ioReadFull(r io.Reader, buf []byte) (int, error) { return io.ReadFull(r, buf) }

func newAuditForTest(t *testing.T) *audit.Logger {
	t.Helper()
	return audit.New(nil, "dev_work_pc")
}

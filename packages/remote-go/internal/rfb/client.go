// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

import (
	"bufio"
	"encoding/binary"
	"image"
	"io"
	"sync"

	"ownmesh/remote-go/internal/vnc"
)

// Policy is the effective session grant snapshot enforced by the client core.
// The host-side guard independently enforces the signed policy.
type Policy struct {
	Remote    string // deny | view | control
	Clipboard bool
}

// CanControl reports whether keyboard/pointer input is permitted.
func (p Policy) CanControl() bool { return p.Remote == "control" }

// CanView reports whether framebuffer updates are permitted.
func (p Policy) CanView() bool { return p.Remote == "control" || p.Remote == "view" }

// CanClipboard reports whether clipboard text may be surfaced or sent:
// clipboard=true requires remote=control.
func (p Policy) CanClipboard() bool { return p.Remote == "control" && p.Clipboard }

// Options configures a Client. Credential returns the 8-byte derived VncAuth
// credential from the platform keystore; it is consumed inside Handshake and
// zeroized after the DES response is computed.
type Options struct {
	Credential          func() ([]byte, error)
	Policy              Policy
	EnableTextExtension bool
}

// ServerInit is the validated ServerInit information.
type ServerInit struct {
	Width          int
	Height         int
	PixelFormat    PixelFormat
	Name           string
	TitleTruncated bool
}

// Screen is one monitor in an ExtendedDesktopSize layout.
type Screen struct {
	ID    uint32
	X     uint16
	Y     uint16
	W     uint16
	H     uint16
	Flags uint32
}

// EventKind identifies a server-to-client event.
type EventKind int

const (
	EventFramebufferUpdate EventKind = iota + 1
	EventBell
	EventServerCutText
	EventClipboardCaps
	EventFence
)

// Event is returned by ReadMessage for each server message.
type Event struct {
	Kind                EventKind
	Rects               int
	PixelRects          int
	Damage              image.Rectangle // union of decoded destinations since the last resize
	Resized             bool
	Width               int
	Height              int
	Screens             []Screen
	ClipboardText       string
	ClipboardSuppressed bool
	FenceFlags          uint32
	FenceData           []byte
}

type updateBudget struct {
	remaining int64
}

// Client is the guarded RFB 3.8 client state machine bound to one transport
// stream (the ownmesh-rfb SSH subsystem channel). It is synchronous and owns
// no rendering code: decoded frames are read from FrameBuffer().
type Client struct {
	rw      io.ReadWriter
	br      *bufio.Reader
	opts    Options
	writeMu sync.Mutex // guards rw.Write only; never held across ReadMessage
	stateMu sync.Mutex // guards session state below; never held across blocking I/O

	configured         bool
	textExt            bool
	encodings          []int32
	init               *ServerInit
	pf                 PixelFormat
	fb                 *FrameBuffer
	awaitingFullFrame  bool
	fullRequestPending bool
	tight              *tightState
	capsSent           bool
}

// NewClient wraps rw with an RFB client. Nothing is sent until Handshake.
func NewClient(rw io.ReadWriter, opts Options) *Client {
	return &Client{rw: rw, br: bufio.NewReaderSize(rw, 4096), opts: opts}
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (c *Client) readFull(buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	if _, err := io.ReadFull(c.br, buf); err != nil {
		return fail(ErrIO, "short read from RFB stream")
	}
	return nil
}

func (c *Client) readFullB(buf []byte, bg *updateBudget) error {
	if bg != nil {
		bg.remaining -= int64(len(buf))
		if bg.remaining < 0 {
			return fail(ErrFrameTooLarge, "framebuffer update exceeds 64 MiB budget")
		}
	}
	return c.readFull(buf)
}

func (c *Client) readByte() (byte, error) {
	var b [1]byte
	if err := c.readFull(b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

func (c *Client) readByteB(bg *updateBudget) (byte, error) {
	var b [1]byte
	if err := c.readFullB(b[:], bg); err != nil {
		return 0, err
	}
	return b[0], nil
}

func (c *Client) readU16B(bg *updateBudget) (uint16, error) {
	var b [2]byte
	if err := c.readFullB(b[:], bg); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

func (c *Client) readU32B(bg *updateBudget) (uint32, error) {
	var b [4]byte
	if err := c.readFullB(b[:], bg); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b[:]), nil
}

func (c *Client) writeAll(b []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	for len(b) > 0 {
		n, err := c.rw.Write(b)
		if err != nil {
			return fail(ErrIO, "write to RFB stream failed")
		}
		if n <= 0 {
			return fail(ErrIO, "short write to RFB stream")
		}
		b = b[n:]
	}
	return nil
}

// Handshake runs RFB 3.8 version negotiation, VncAuth (security type 2 only;
// type None is rejected), ClientInit(shared=0), ServerInit validation, then
// emits the canonical SetPixelFormat and guard-allowlisted SetEncodings.
func (c *Client) Handshake() (*ServerInit, error) {
	c.stateMu.Lock()
	alreadyInit := c.init != nil
	c.stateMu.Unlock()
	if alreadyInit {
		return nil, fail(ErrProtocolError, "handshake already completed")
	}
	// 1. Protocol version: require exactly RFB 003.008; no 3.3/3.7 downgrade.
	var ver [ProtocolVersionBytes]byte
	if err := c.readFull(ver[:]); err != nil {
		return nil, err
	}
	if string(ver[:]) != ProtocolVersionString {
		return nil, fail(ErrUnsupportedVersion, "server version is not RFB 003.008")
	}
	if err := c.writeAll([]byte(ProtocolVersionString)); err != nil {
		return nil, err
	}
	// 2. Security types.
	n, err := c.readByte()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		// Failure reason: u32 length + text.
		var lb [4]byte
		if err := c.readFull(lb[:]); err != nil {
			return nil, fail(ErrHandshakeFailed, "server refused connection")
		}
		l := binary.BigEndian.Uint32(lb[:])
		if l > SecurityResultReasonMax {
			return nil, fail(ErrHandshakeFailed, "server refused connection")
		}
		if l > 0 {
			reason := make([]byte, l)
			_ = c.readFull(reason)
		}
		return nil, fail(ErrHandshakeFailed, "server refused connection")
	}
	types := make([]byte, int(n))
	if err := c.readFull(types); err != nil {
		return nil, err
	}
	vncAuth := false
	for _, t := range types {
		if t == SecurityTypeVncAuth {
			vncAuth = true
		}
	}
	if !vncAuth {
		// Security type 1 (None) is never accepted even if offered.
		return nil, fail(ErrUnsupportedSecurityType, "server does not offer VncAuth (type 2); None is rejected")
	}
	if err := c.writeAll([]byte{SecurityTypeVncAuth}); err != nil {
		return nil, err
	}
	// 3. VncAuth challenge-response, terminated in the engine.
	var challenge [vnc.ChallengeBytes]byte
	if err := c.readFull(challenge[:]); err != nil {
		return nil, err
	}
	if c.opts.Credential == nil {
		return nil, fail(ErrCredentialUnavailable, "no credential provider configured")
	}
	cred, cerr := c.opts.Credential()
	if cerr != nil {
		return nil, fail(ErrCredentialUnavailable, "credential provider failed")
	}
	if len(cred) != vnc.CredentialBytes {
		zeroBytes(cred)
		return nil, fail(ErrCredentialUnavailable, "credential provider must return 8 bytes")
	}
	resp, rerr := vnc.Response(cred, challenge[:])
	zeroBytes(cred)
	zeroBytes(challenge[:])
	if rerr != nil {
		return nil, fail(ErrCredentialUnavailable, "VncAuth response failed")
	}
	if err := c.writeAll(resp[:]); err != nil {
		return nil, err
	}
	// 4. SecurityResult.
	var rb [4]byte
	if err := c.readFull(rb[:]); err != nil {
		return nil, fail(ErrIO, "missing SecurityResult")
	}
	switch binary.BigEndian.Uint32(rb[:]) {
	case SecurityResultOK:
	case SecurityResultFailed:
		c.discardAuthReason()
		return nil, fail(ErrAuthFailed, "VncAuth rejected")
	case SecurityResultTooMany:
		c.discardAuthReason()
		return nil, fail(ErrAuthTooMany, "too many VncAuth attempts")
	default:
		return nil, fail(ErrAuthFailedUnknown, "unknown SecurityResult")
	}
	// 5. ClientInit: shared = 0 (exclusive desktop preferred).
	if err := c.writeAll([]byte{SharedExclusive}); err != nil {
		return nil, err
	}
	// 6. ServerInit.
	init, err := c.readServerInit()
	if err != nil {
		return nil, err
	}
	fb, ferr := NewFrameBuffer(init.Width, init.Height)
	if ferr != nil {
		return nil, ferr
	}
	c.stateMu.Lock()
	c.init = init
	c.fb = fb
	c.pf = CanonicalPixelFormat()
	c.awaitingFullFrame = true
	c.stateMu.Unlock()
	// 7. Canonical SetPixelFormat + allowlisted SetEncodings (+ caps).
	if err := c.sendConfiguration(); err != nil {
		return nil, err
	}
	return init, nil
}

func (c *Client) discardAuthReason() {
	// RFB 3.8 servers append a reason string after a failed SecurityResult.
	// Best-effort: read only if it is already available; errors are ignored.
	var lb [4]byte
	if err := c.readFull(lb[:]); err != nil {
		return
	}
	l := binary.BigEndian.Uint32(lb[:])
	if l == 0 || l > SecurityResultReasonMax {
		return
	}
	reason := make([]byte, l)
	_ = c.readFull(reason)
}

func (c *Client) readServerInit() (*ServerInit, error) {
	var hdr [4]byte
	if err := c.readFull(hdr[:]); err != nil {
		return nil, err
	}
	w := int(binary.BigEndian.Uint16(hdr[0:2]))
	h := int(binary.BigEndian.Uint16(hdr[2:4]))
	if err := ValidateDimensions(w, h); err != nil {
		return nil, err
	}
	var pfb [16]byte
	if err := c.readFull(pfb[:]); err != nil {
		return nil, err
	}
	pf, perr := ParsePixelFormat(pfb[:])
	if perr != nil {
		return nil, perr
	}
	var nl [4]byte
	if err := c.readFull(nl[:]); err != nil {
		return nil, err
	}
	nameLen := binary.BigEndian.Uint32(nl[:])
	if nameLen > MaxServerNameRead {
		return nil, fail(ErrTitleTooLong, "server desktop name exceeds hard read cap")
	}
	keep := int(nameLen)
	truncated := false
	if keep > MaxServerNameBytes {
		keep = MaxServerNameBytes
		truncated = true
	}
	nameBuf := make([]byte, keep)
	if keep > 0 {
		if err := c.readFull(nameBuf); err != nil {
			return nil, err
		}
	}
	if rest := int(nameLen) - keep; rest > 0 {
		if _, err := io.CopyN(io.Discard, c.br, int64(rest)); err != nil {
			return nil, fail(ErrIO, "short read discarding desktop name")
		}
	}
	return &ServerInit{
		Width: w, Height: h, PixelFormat: pf,
		Name: Latin1ToUTF8(nameBuf), TitleTruncated: truncated,
	}, nil
}

// sendConfiguration emits the exact canonical SetPixelFormat, the
// guard-allowlisted SetEncodings and (when negotiated) extended clipboard caps.
func (c *Client) sendConfiguration() error {
	msg := CanonicalSetPixelFormatMessage()
	if err := c.writeAll(msg[:]); err != nil {
		return err
	}
	encs := AllowedEncodings(c.opts.Policy.CanClipboard(), c.opts.EnableTextExtension)
	if err := ValidateClientEncodings(encs, c.opts.Policy.CanClipboard()); err != nil {
		return err
	}
	textExt := false
	for _, e := range encs {
		if e == EncodingExtendedClipboard {
			textExt = true
		}
	}
	c.stateMu.Lock()
	c.encodings = encs
	c.textExt = textExt
	c.stateMu.Unlock()
	se := make([]byte, 4+4*len(encs))
	se[0] = ClientMsgSetEncodings
	binary.BigEndian.PutUint16(se[2:4], uint16(len(encs)))
	for i, e := range encs {
		binary.BigEndian.PutUint32(se[4+4*i:], uint32(e))
	}
	if err := c.writeAll(se); err != nil {
		return err
	}
	c.stateMu.Lock()
	c.configured = true
	c.stateMu.Unlock()
	if textExt {
		if err := c.writeAll(EncodeClientExtendedClipboardCaps()); err != nil {
			return err
		}
		c.stateMu.Lock()
		c.capsSent = true
		c.stateMu.Unlock()
	}
	return nil
}

// Encodings returns the exact encoding list offered in SetEncodings.
func (c *Client) Encodings() []int32 {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return append([]int32(nil), c.encodings...)
}

// TextExtensionNegotiated reports whether the extended text pseudo-encoding
// was offered (only when clipboard was granted and the extension enabled).
func (c *Client) TextExtensionNegotiated() bool {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.textExt
}

// FrameBuffer returns the decoded RGBA framebuffer (nil before handshake).
func (c *Client) FrameBuffer() *FrameBuffer {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.fb
}

// Dimensions returns the current framebuffer width and height (0, 0 before handshake).
func (c *Client) Dimensions() (int, int) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.fb == nil {
		return 0, 0
	}
	return c.fb.Width, c.fb.Height
}

// ResizePending reports whether input is paused awaiting a full frame after a
// desktop resize.
func (c *Client) ResizePending() bool {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.awaitingFullFrame
}

// RequestUpdate sends FramebufferUpdateRequest for the whole framebuffer.
// Incremental requests follow the pacing presets; non-incremental requests
// request a full frame (required after ServerInit and desktop resize).
func (c *Client) RequestUpdate(incremental bool) error {
	c.stateMu.Lock()
	if !c.configured || c.fb == nil {
		c.stateMu.Unlock()
		return fail(ErrNotConfigured, "handshake has not completed")
	}
	w, h := c.fb.Width, c.fb.Height
	if !incremental {
		c.fullRequestPending = true
	}
	c.stateMu.Unlock()
	var b [10]byte
	b[0] = ClientMsgFramebufferUpdateRequest
	if incremental {
		b[1] = 1
	}
	binary.BigEndian.PutUint16(b[2:4], 0)
	binary.BigEndian.PutUint16(b[4:6], 0)
	binary.BigEndian.PutUint16(b[6:8], uint16(w))
	binary.BigEndian.PutUint16(b[8:10], uint16(h))
	return c.writeAll(b[:])
}

// ReadMessage reads and processes exactly one server message.
func (c *Client) ReadMessage() (*Event, error) {
	c.stateMu.Lock()
	ready := c.configured && c.fb != nil
	c.stateMu.Unlock()
	if !ready {
		return nil, fail(ErrNotConfigured, "handshake has not completed")
	}
	typ, err := c.readByte()
	if err != nil {
		return nil, err
	}
	switch typ {
	case ServerMsgFramebufferUpdate:
		return c.readFramebufferUpdate()
	case ServerMsgSetColourMapEntries:
		// True-colour canonical format is fixed; colour maps are rejected.
		return nil, fail(ErrUnexpectedColourMap, "SetColourMapEntries is rejected after true-colour selection")
	case ServerMsgBell:
		return &Event{Kind: EventBell}, nil
	case ServerMsgServerCutText:
		return c.readServerCutText()
	case ServerMsgServerFence:
		return c.readServerFence()
	case ServerMsgEndOfContinuousUpdates:
		return nil, fail(ErrUnsupportedMessage, "Continuous Updates were never negotiated")
	default:
		return nil, fail(ErrUnsupportedMessage, "unsupported server message type")
	}
}

func (c *Client) readFramebufferUpdate() (*Event, error) {
	var hdr [3]byte
	if err := c.readFull(hdr[:]); err != nil {
		return nil, err
	}
	// hdr[0] is padding (must be ignored per RFB, kept strict-zero check below).
	if hdr[0] != 0 {
		return nil, fail(ErrProtocolError, "FramebufferUpdate padding must be zero")
	}
	numRects := int(binary.BigEndian.Uint16(hdr[1:3]))
	if numRects > MaxRectsPerUpdate {
		return nil, fail(ErrFrameTooLarge, "too many rectangles in one update")
	}
	bg := &updateBudget{remaining: MaxUpdateBytes}
	ev := &Event{Kind: EventFramebufferUpdate, Rects: numRects, Width: c.fb.Width, Height: c.fb.Height}
	var rh [12]byte
	for i := 0; i < numRects; i++ {
		if err := c.readFullB(rh[:], bg); err != nil {
			return nil, err
		}
		x := int(binary.BigEndian.Uint16(rh[0:2]))
		y := int(binary.BigEndian.Uint16(rh[2:4]))
		w := int(binary.BigEndian.Uint16(rh[4:6]))
		h := int(binary.BigEndian.Uint16(rh[6:8]))
		enc := int32(binary.BigEndian.Uint32(rh[8:12]))
		before := ev.PixelRects
		switch enc {
		case EncodingRaw:
			if err := c.fb.checkRect(x, y, w, h); err != nil {
				return nil, err
			}
			if w > 0 && h > 0 {
				if err := c.readRawPixels(x, y, w, h, bg); err != nil {
					return nil, err
				}
				ev.PixelRects++
			}
		case EncodingCopyRect:
			if err := c.fb.checkRect(x, y, w, h); err != nil {
				return nil, err
			}
			var src [4]byte
			if err := c.readFullB(src[:], bg); err != nil {
				return nil, err
			}
			sx := int(binary.BigEndian.Uint16(src[0:2]))
			sy := int(binary.BigEndian.Uint16(src[2:4]))
			if err := c.fb.CopyRect(x, y, w, h, sx, sy); err != nil {
				return nil, err
			}
			if w > 0 && h > 0 {
				ev.PixelRects++
			}
		case EncodingHextile:
			if err := c.decodeHextile(x, y, w, h, bg); err != nil {
				return nil, err
			}
			if w > 0 && h > 0 {
				ev.PixelRects++
			}
		case EncodingTight:
			if err := c.decodeTight(x, y, w, h, bg); err != nil {
				return nil, err
			}
			if w > 0 && h > 0 {
				ev.PixelRects++
			}
		case EncodingDesktopSize:
			// x,y are ignored for DesktopSize; w,h are the new size.
			resized, err := c.applyDesktopResize(w, h, nil)
			if err != nil {
				return nil, err
			}
			if resized {
				// Pixels from the old geometry were discarded by Resize.
				ev.Resized = true
				ev.PixelRects = 0
				ev.Damage = image.Rectangle{}
			}
			ev.Width, ev.Height = c.fb.Width, c.fb.Height
		case EncodingExtendedDesktopSize:
			// x = reason, y = result, w/h = new framebuffer size.
			var sh [4]byte
			if err := c.readFullB(sh[:], bg); err != nil {
				return nil, err
			}
			if sh[1] != 0 || sh[2] != 0 || sh[3] != 0 {
				return nil, fail(ErrProtocolError, "ExtendedDesktopSize padding must be zero")
			}
			nscr := int(sh[0])
			if nscr > MaxScreens {
				return nil, fail(ErrFrameTooLarge, "too many screens in ExtendedDesktopSize")
			}
			screens := make([]Screen, 0, nscr)
			for s := 0; s < nscr; s++ {
				var sb [16]byte
				if err := c.readFullB(sb[:], bg); err != nil {
					return nil, err
				}
				scr := Screen{
					ID: binary.BigEndian.Uint32(sb[0:4]),
					X:  binary.BigEndian.Uint16(sb[4:6]), Y: binary.BigEndian.Uint16(sb[6:8]),
					W: binary.BigEndian.Uint16(sb[8:10]), H: binary.BigEndian.Uint16(sb[10:12]),
					Flags: binary.BigEndian.Uint32(sb[12:16]),
				}
				if scr.W == 0 || scr.H == 0 || int(scr.X)+int(scr.W) > w || int(scr.Y)+int(scr.H) > h {
					return nil, fail(ErrInvalidRectangle, "ExtendedDesktopSize screen layout is out of bounds")
				}
				screens = append(screens, scr)
			}
			// Validate the new framebuffer size before mutating state.
			if err := ValidateDimensions(w, h); err != nil {
				return nil, err
			}
			resized, err := c.applyDesktopResize(w, h, screens)
			if err != nil {
				return nil, err
			}
			if resized {
				// Pixels from the old geometry were discarded by Resize.
				ev.Resized = true
				ev.PixelRects = 0
				ev.Damage = image.Rectangle{}
			}
			ev.Width, ev.Height = c.fb.Width, c.fb.Height
			ev.Screens = screens
		default:
			// Covers Continuous Updates (-313), Tight JPEG/PNG subencodings,
			// ZRLE/TRLE, LastRect and any other un-offered encoding.
			return nil, fail(ErrUnsupportedEncoding, "server selected an encoding that was not offered")
		}
		if ev.PixelRects > before {
			ev.Damage = ev.Damage.Union(image.Rect(x, y, x+w, y+h))
		}
	}
	c.stateMu.Lock()
	if c.fullRequestPending {
		c.fullRequestPending = false
		c.awaitingFullFrame = false
	}
	ev.Width, ev.Height = c.fb.Width, c.fb.Height
	c.stateMu.Unlock()
	return ev, nil
}

func (c *Client) applyDesktopResize(w, h int, screens []Screen) (bool, error) {
	if err := ValidateDimensions(w, h); err != nil {
		return false, err
	}
	// Same-size DesktopSize/ExtendedDesktopSize is a layout confirmation (for
	// example, TigerVNC's initial ExtendedDesktopSize reply to a non-incremental
	// request). Do not wipe the framebuffer, pause input, reset Tight streams, or
	// force another non-incremental request (which livelocks TigerVNC 1.13.1).
	if w == c.fb.Width && h == c.fb.Height {
		return false, nil
	}
	c.stateMu.Lock()
	err := c.fb.Resize(w, h)
	if err != nil {
		c.stateMu.Unlock()
		return false, err
	}
	c.awaitingFullFrame = true
	c.fullRequestPending = false
	if c.init != nil {
		c.init.Width, c.init.Height = w, h
	}
	c.stateMu.Unlock()
	if c.tight != nil {
		c.tight.resetAll()
	}
	return true, nil
}

func (c *Client) readServerCutText() (*Event, error) {
	var hdr [7]byte
	if err := c.readFull(hdr[:]); err != nil {
		return nil, err
	}
	length := int32(binary.BigEndian.Uint32(hdr[3:7]))
	if length >= 0 {
		n := int(length)
		if n > ClipboardMaxBytes {
			return nil, fail(ErrClipboardTooLarge, "ServerCutText exceeds 64 KiB")
		}
		buf := make([]byte, n)
		if err := c.readFull(buf); err != nil {
			return nil, err
		}
		ev := &Event{Kind: EventServerCutText}
		if !c.opts.Policy.CanClipboard() {
			// Clipboard denied: consume and suppress; never surface text.
			ev.ClipboardSuppressed = true
			return ev, nil
		}
		text := Latin1ToUTF8(buf)
		if verr := ValidateClipboardText(text); verr != nil {
			return nil, verr
		}
		ev.ClipboardText = text
		return ev, nil
	}
	// Extended clipboard (ServerCutText with negative length).
	if !c.TextExtensionNegotiated() {
		return nil, fail(ErrUnsupportedMessage, "extended clipboard was not negotiated")
	}
	extLen := int64(-int64(length))
	if extLen < 4 || extLen > 4+ClipboardCompressedMax {
		return nil, fail(ErrClipboardTooLarge, "extended clipboard payload exceeds bound")
	}
	buf := make([]byte, extLen)
	if err := c.readFull(buf); err != nil {
		return nil, err
	}
	flags := binary.BigEndian.Uint32(buf[0:4])
	data := buf[4:]
	text, hasText, derr := DecodeExtendedClipboard(flags, data)
	if derr != nil {
		return nil, derr
	}
	action := flags & ClipboardActions
	ev := &Event{Kind: EventServerCutText}
	if action == ClipboardCaps {
		ev.Kind = EventClipboardCaps
	}
	if !c.opts.Policy.CanClipboard() {
		ev.ClipboardSuppressed = true
		return ev, nil
	}
	if action == ClipboardProvide && hasText {
		ev.ClipboardText = text
	}
	return ev, nil
}

func (c *Client) readServerFence() (*Event, error) {
	var hdr [7]byte
	if err := c.readFull(hdr[:]); err != nil {
		return nil, err
	}
	// hdr[0:3] padding, hdr[3:7] flags.
	flags := binary.BigEndian.Uint32(hdr[3:7])
	if flags&^FenceFlagsSupported != 0 {
		return nil, fail(ErrProtocolError, "unknown Fence flags")
	}
	n, err := c.readByte()
	if err != nil {
		return nil, err
	}
	if int(n) > FenceMaxData {
		return nil, fail(ErrProtocolError, "Fence payload exceeds 64 bytes")
	}
	data := make([]byte, int(n))
	if n > 0 {
		if err := c.readFull(data); err != nil {
			return nil, err
		}
	}
	ev := &Event{Kind: EventFence, FenceFlags: flags, FenceData: data}
	if flags&FenceFlagRequest != 0 {
		// Reply with the same flags/data and Request cleared.
		if err := c.SendFence(flags&^FenceFlagRequest, data); err != nil {
			return nil, err
		}
	}
	return ev, nil
}

// SendFence writes a ClientFence message. Unknown flag bits and payloads over
// 64 bytes are rejected before allocation.
func (c *Client) SendFence(flags uint32, data []byte) error {
	c.stateMu.Lock()
	configured := c.configured
	c.stateMu.Unlock()
	if !configured {
		return fail(ErrNotConfigured, "handshake has not completed")
	}
	if flags&^FenceFlagsSupported != 0 {
		return fail(ErrProtocolError, "unknown Fence flags")
	}
	if len(data) > FenceMaxData {
		return fail(ErrProtocolError, "Fence payload exceeds 64 bytes")
	}
	// Wire layout: type(1) padding(3) flags(4) length(1) data.
	// Offsets: 0 type, 1..3 pad, 4..7 flags, 8 length, 9.. data.
	msg := make([]byte, 9+len(data))
	msg[0] = ClientMsgClientFence
	binary.BigEndian.PutUint32(msg[4:8], flags)
	msg[8] = byte(len(data))
	copy(msg[9:], data)
	return c.writeAll(msg)
}

// SendKeyEvent sends a KeyEvent. Input requires remote=control and is paused
// while a resize transition awaits a full frame.
func (c *Client) SendKeyEvent(down bool, keysym uint32) error {
	c.stateMu.Lock()
	configured := c.configured
	awaiting := c.awaitingFullFrame
	c.stateMu.Unlock()
	if !configured {
		return fail(ErrNotConfigured, "handshake has not completed")
	}
	if !c.opts.Policy.CanControl() {
		return fail(ErrPolicyDenied, "input requires remote=control")
	}
	if awaiting {
		return fail(ErrInputPaused, "input is paused until a full frame arrives after resize")
	}
	var b [8]byte
	b[0] = ClientMsgKeyEvent
	if down {
		b[1] = 1
	}
	binary.BigEndian.PutUint32(b[4:8], keysym)
	return c.writeAll(b[:])
}

// SendPointerEvent sends a PointerEvent. Coordinates must be inside the
// current framebuffer.
func (c *Client) SendPointerEvent(buttonMask uint8, x, y uint16) error {
	c.stateMu.Lock()
	configured := c.configured && c.fb != nil
	awaiting := c.awaitingFullFrame
	var w, h int
	if c.fb != nil {
		w, h = c.fb.Width, c.fb.Height
	}
	c.stateMu.Unlock()
	if !configured {
		return fail(ErrNotConfigured, "handshake has not completed")
	}
	if !c.opts.Policy.CanControl() {
		return fail(ErrPolicyDenied, "input requires remote=control")
	}
	if awaiting {
		return fail(ErrInputPaused, "input is paused until a full frame arrives after resize")
	}
	if int(x) >= w || int(y) >= h {
		return fail(ErrInvalidRectangle, "pointer coordinates outside framebuffer")
	}
	b := [6]byte{ClientMsgPointerEvent, buttonMask, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[2:4], x)
	binary.BigEndian.PutUint16(b[4:6], y)
	return c.writeAll(b[:])
}

// SendClientCutText sends clipboard text (standard or extended when
// negotiated). Clipboard requires remote=control && clipboard=true; text is
// validated by the engine (UTF-8, non-empty, no NUL, <= 64 KiB).
func (c *Client) SendClientCutText(text string) error {
	c.stateMu.Lock()
	configured := c.configured
	textExt := c.textExt
	c.stateMu.Unlock()
	if !configured {
		return fail(ErrNotConfigured, "handshake has not completed")
	}
	if !c.opts.Policy.CanClipboard() {
		return fail(ErrPolicyDenied, "clipboard requires remote=control and clipboard=true")
	}
	if textExt {
		msg, err := EncodeClientExtendedClipboardProvide(text)
		if err != nil {
			return err
		}
		return c.writeAll(msg)
	}
	msg, err := EncodeClientCutText(text)
	if err != nil {
		return err
	}
	return c.writeAll(msg)
}

//! RFB 3.8 policy types: canonical pixel format, encoding allowlist, post-auth client
//! message validator, ServerInit parser, and request-cadence pacing (`03` §6.1/§6.7,
//! G2-12, G3-05, ADR-0009).

use std::fmt;

use ownmesh_trust::inventory::{Grant, RemoteAccess};

use crate::RfbError;

pub const RFB_VERSION_38: &[u8; 12] = b"RFB 003.008\n";

// Security types (RFB 3.8).
pub const SECURITY_TYPE_INVALID: u8 = 0;
pub const SECURITY_TYPE_NONE: u8 = 1;
pub const SECURITY_TYPE_VNC_AUTH: u8 = 2;

// Client message types.
pub const CLIENT_SET_PIXEL_FORMAT: u8 = 0;
pub const CLIENT_SET_ENCODINGS: u8 = 2;
pub const CLIENT_FRAMEBUFFER_UPDATE_REQUEST: u8 = 3;
pub const CLIENT_KEY_EVENT: u8 = 4;
pub const CLIENT_POINTER_EVENT: u8 = 5;
pub const CLIENT_CUT_TEXT: u8 = 6;
pub const CLIENT_ENABLE_CONTINUOUS_UPDATES: u8 = 150;
pub const CLIENT_FENCE: u8 = 248;

// Encodings.
pub const ENCODING_RAW: i32 = 0;
pub const ENCODING_COPY_RECT: i32 = 1;
pub const ENCODING_HEXTILE: i32 = 5;
pub const ENCODING_TIGHT: i32 = 7;
pub const PSEUDO_ENCODING_DESKTOP_SIZE: i32 = -223;
pub const PSEUDO_ENCODING_EXTENDED_DESKTOP_SIZE: i32 = -308;
pub const PSEUDO_ENCODING_FENCE: i32 = -312;
/// Continuous Updates pseudo-encoding: never offered, never accepted.
pub const FORBIDDEN_PSEUDO_ENCODING_CONTINUOUS_UPDATES: i32 = -313;
/// noVNC's existing extended-clipboard pseudo-encoding (`0xc0a1e5ce`), offered only when
/// the session grants `remote=control && clipboard=true` and the policy enables it.
pub const PSEUDO_ENCODING_EXTENDED_CLIPBOARD: i32 = 0xc0a1e5ce_u32 as i32;

/// Guard-allowed lossless encodings/pseudo-encodings (no Continuous Updates, no Tight
/// JPEG/PNG subencodings, no QualityLevel/CompressLevel, no ZRLE/TRLE).
pub const ALLOWED_ENCODINGS: [i32; 7] = [
    ENCODING_RAW,
    ENCODING_COPY_RECT,
    ENCODING_HEXTILE,
    ENCODING_TIGHT,
    PSEUDO_ENCODING_DESKTOP_SIZE,
    PSEUDO_ENCODING_EXTENDED_DESKTOP_SIZE,
    PSEUDO_ENCODING_FENCE,
];
/// Tight filter types the lossless contract permits (0 copy, 1 palette, 2 gradient, 3/4
/// reserved lossless filters). JPEG/PNG Tight subencodings are never offered.
pub const ALLOWED_TIGHT_FILTER_TYPES: [u8; 5] = [0, 1, 2, 3, 4];

pub const SET_PIXEL_FORMAT_MESSAGE_LEN: usize = 20;
pub const CLIENT_FENCE_HEADER_LEN: usize = 9;
pub const MAX_CLIENT_ENCODINGS: usize = 64;
pub const MAX_FENCE_PAYLOAD: usize = 64;
pub const MAX_CLIPBOARD_TEXT: usize = 65_536;
pub const MAX_EXTENDED_CLIPBOARD_PAYLOAD: usize = 2 * 65_536 + 64;
pub const MAX_FRAMEBUFFER_DIMENSION: u16 = 8192;
pub const MAX_FRAMEBUFFER_PIXELS: u32 = 9_000_000;
pub const MAX_DESKTOP_NAME: usize = 4096;
pub const MAX_UPDATE_BYTES: usize = 64 * 1024 * 1024;
/// Upper bound for a single buffered client message (extended clipboard payload included).
pub const MAX_CLIENT_MESSAGE_BYTES: usize = MAX_EXTENDED_CLIPBOARD_PAYLOAD + 8;

/// RFB PIXEL_FORMAT (16 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PixelFormat {
    pub bits_per_pixel: u8,
    pub depth: u8,
    pub big_endian: bool,
    pub true_colour: bool,
    pub red_max: u16,
    pub green_max: u16,
    pub blue_max: u16,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
}

impl PixelFormat {
    /// The only format the desktop and guard accept: 32 bpp, depth 24, little-endian,
    /// true-colour, maxima 255, shifts R=16 G=8 B=0 (alpha ignored).
    pub const CANONICAL: PixelFormat = PixelFormat {
        bits_per_pixel: 32,
        depth: 24,
        big_endian: false,
        true_colour: true,
        red_max: 255,
        green_max: 255,
        blue_max: 255,
        red_shift: 16,
        green_shift: 8,
        blue_shift: 0,
    };

    pub fn to_wire(&self) -> [u8; 16] {
        [
            self.bits_per_pixel,
            self.depth,
            self.big_endian as u8,
            self.true_colour as u8,
            (self.red_max >> 8) as u8,
            self.red_max as u8,
            (self.green_max >> 8) as u8,
            self.green_max as u8,
            (self.blue_max >> 8) as u8,
            self.blue_max as u8,
            self.red_shift,
            self.green_shift,
            self.blue_shift,
            0,
            0,
            0,
        ]
    }

    pub fn from_wire(bytes: &[u8; 16]) -> Self {
        PixelFormat {
            bits_per_pixel: bytes[0],
            depth: bytes[1],
            big_endian: bytes[2] != 0,
            true_colour: bytes[3] != 0,
            red_max: u16::from_be_bytes([bytes[4], bytes[5]]),
            green_max: u16::from_be_bytes([bytes[6], bytes[7]]),
            blue_max: u16::from_be_bytes([bytes[8], bytes[9]]),
            red_shift: bytes[10],
            green_shift: bytes[11],
            blue_shift: bytes[12],
        }
    }

    pub fn is_canonical(&self) -> bool {
        *self == PixelFormat::CANONICAL
    }

    pub fn is_plausible(&self) -> bool {
        if !matches!(self.bits_per_pixel, 8 | 16 | 32) {
            return false;
        }
        if self.depth == 0 || self.depth > self.bits_per_pixel {
            return false;
        }
        if self.true_colour {
            if self.red_max == 0 || self.green_max == 0 || self.blue_max == 0 {
                return false;
            }
            if self.red_shift >= self.bits_per_pixel
                || self.green_shift >= self.bits_per_pixel
                || self.blue_shift >= self.bits_per_pixel
            {
                return false;
            }
        } else {
            // Colour-map modes cannot represent 32-bit true colour; only 8/16 bpp allowed.
            if self.bits_per_pixel == 32 {
                return false;
            }
        }
        true
    }
}

/// Canonical 20-byte `SetPixelFormat` client message (type 0, three zero padding bytes,
/// canonical 16-byte PIXEL_FORMAT with zero trailing padding).
pub fn canonical_set_pixel_format_message() -> [u8; SET_PIXEL_FORMAT_MESSAGE_LEN] {
    let mut out = [0u8; SET_PIXEL_FORMAT_MESSAGE_LEN];
    out[0] = CLIENT_SET_PIXEL_FORMAT;
    out[4..20].copy_from_slice(&PixelFormat::CANONICAL.to_wire());
    out
}

/// Validate a complete 20-byte `SetPixelFormat` message. Any padding, length, or format
/// deviation fails with `unsupported_pixel_format` / `protocol_error`.
pub fn validate_set_pixel_format(body: &[u8]) -> Result<PixelFormat, RfbError> {
    if body.len() != SET_PIXEL_FORMAT_MESSAGE_LEN {
        return Err(RfbError::ProtocolError(format!(
            "SetPixelFormat length {} != 20",
            body.len()
        )));
    }
    if body[0] != CLIENT_SET_PIXEL_FORMAT {
        return Err(RfbError::ProtocolError("not a SetPixelFormat message".into()));
    }
    if body[1] != 0 || body[2] != 0 || body[3] != 0 {
        return Err(RfbError::UnsupportedPixelFormat(
            "SetPixelFormat padding bytes must be zero".into(),
        ));
    }
    if body[17] != 0 || body[18] != 0 || body[19] != 0 {
        return Err(RfbError::UnsupportedPixelFormat(
            "PIXEL_FORMAT trailing padding bytes must be zero".into(),
        ));
    }
    let mut wire = [0u8; 16];
    wire.copy_from_slice(&body[4..20]);
    let pf = PixelFormat::from_wire(&wire);
    if !pf.is_canonical() {
        return Err(RfbError::UnsupportedPixelFormat(
            "only 32bpp/depth24/LE/true-colour/max255/shifts 16,8,0 is accepted".into(),
        ));
    }
    Ok(pf)
}

/// Build a `SetEncodings` message from an explicit list.
pub fn build_set_encodings_message(encodings: &[i32]) -> Result<Vec<u8>, RfbError> {
    if encodings.is_empty() || encodings.len() > MAX_CLIENT_ENCODINGS {
        return Err(RfbError::ProtocolError("invalid encoding count".into()));
    }
    let mut out = Vec::with_capacity(4 + 4 * encodings.len());
    out.push(CLIENT_SET_ENCODINGS);
    out.push(0);
    out.extend_from_slice(&(encodings.len() as u16).to_be_bytes());
    for e in encodings {
        out.extend_from_slice(&e.to_be_bytes());
    }
    Ok(out)
}

/// The exact allowlisted offer list (Raw, CopyRect, Hextile, Tight, DesktopSize,
/// ExtendedDesktopSize, Fence; plus the text extension only when granted and enabled).
pub fn allowed_encoding_offer(clipboard_text_extension: bool) -> Vec<i32> {
    let mut list = ALLOWED_ENCODINGS.to_vec();
    if clipboard_text_extension {
        list.push(PSEUDO_ENCODING_EXTENDED_CLIPBOARD);
    }
    list
}

/// Validate encoding offers against the policy. Returns the parsed encodings.
pub fn validate_encodings(
    encodings: &[i32],
    allow_extended_clipboard: bool,
) -> Result<Vec<i32>, RfbError> {
    if encodings.is_empty() || encodings.len() > MAX_CLIENT_ENCODINGS {
        return Err(RfbError::ProtocolError(format!(
            "SetEncodings count {} out of range",
            encodings.len()
        )));
    }
    for &e in encodings {
        if e == FORBIDDEN_PSEUDO_ENCODING_CONTINUOUS_UPDATES {
            return Err(RfbError::UnsupportedEncoding(e));
        }
        let allowed = ALLOWED_ENCODINGS.contains(&e)
            || (allow_extended_clipboard && e == PSEUDO_ENCODING_EXTENDED_CLIPBOARD);
        if !allowed {
            return Err(RfbError::UnsupportedEncoding(e));
        }
    }
    Ok(encodings.to_vec())
}

/// Parsed RFB `ServerInit` (24-byte fixed header + title).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerInit {
    pub width: u16,
    pub height: u16,
    pub pixel_format: PixelFormat,
    pub name: String,
}

/// Parse and validate `ServerInit`. Returns the parsed init and bytes consumed.
/// Dimensions: 1..=8192 each and <= 9,000,000 pixels; title <= 4096 bytes (no allocation
/// based on declared length beyond that bound).
pub fn parse_server_init(data: &[u8]) -> Result<(ServerInit, usize), RfbError> {
    if data.len() < 24 {
        return Err(RfbError::NeedMoreData);
    }
    let width = u16::from_be_bytes([data[0], data[1]]);
    let height = u16::from_be_bytes([data[2], data[3]]);
    if width == 0
        || height == 0
        || width > MAX_FRAMEBUFFER_DIMENSION
        || height > MAX_FRAMEBUFFER_DIMENSION
        || (width as u32) * (height as u32) > MAX_FRAMEBUFFER_PIXELS
    {
        return Err(RfbError::ProtocolError(format!(
            "invalid framebuffer dimensions {width}x{height}"
        )));
    }
    let mut wire = [0u8; 16];
    wire.copy_from_slice(&data[4..20]);
    let pixel_format = PixelFormat::from_wire(&wire);
    if !pixel_format.is_plausible() {
        return Err(RfbError::ProtocolError("invalid server pixel format".into()));
    }
    let name_len = u32::from_be_bytes([data[20], data[21], data[22], data[23]]) as usize;
    if name_len > MAX_DESKTOP_NAME {
        return Err(RfbError::ProtocolError(format!(
            "desktop name length {name_len} exceeds {MAX_DESKTOP_NAME}"
        )));
    }
    let total = 24 + name_len;
    if data.len() < total {
        return Err(RfbError::NeedMoreData);
    }
    let name = String::from_utf8_lossy(&data[24..total]).into_owned();
    Ok((
        ServerInit {
            width,
            height,
            pixel_format,
            name,
        },
        total,
    ))
}

/// Encode a `ServerInit` message (used by tests and the bridge for synthesized inits).
pub fn encode_server_init(init: &ServerInit) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + init.name.len());
    out.extend_from_slice(&init.width.to_be_bytes());
    out.extend_from_slice(&init.height.to_be_bytes());
    out.extend_from_slice(&init.pixel_format.to_wire());
    out.extend_from_slice(&(init.name.len() as u32).to_be_bytes());
    out.extend_from_slice(init.name.as_bytes());
    out
}

/// Policy snapshot for one RFB session. Built from the verified grant; the host guard
/// independently enforces the signed policy lease server-side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RfbPolicy {
    pub remote: RemoteAccess,
    pub clipboard: bool,
    pub framebuffer_width: u16,
    pub framebuffer_height: u16,
    /// Allow noVNC's extended-clipboard pseudo-encoding / negative-length ClientCutText
    /// when clipboard is also granted.
    pub allow_extended_clipboard: bool,
}

impl RfbPolicy {
    pub fn new(
        remote: RemoteAccess,
        clipboard: bool,
        framebuffer_width: u16,
        framebuffer_height: u16,
    ) -> Self {
        RfbPolicy {
            remote,
            clipboard,
            framebuffer_width,
            framebuffer_height,
            allow_extended_clipboard: false,
        }
    }

    pub fn from_grant(grant: &Grant, width: u16, height: u16) -> Self {
        RfbPolicy {
            remote: grant.remote.clone(),
            clipboard: grant.clipboard && grant.remote == RemoteAccess::Control,
            framebuffer_width: width,
            framebuffer_height: height,
            allow_extended_clipboard: false,
        }
    }

    pub fn control_allowed(&self) -> bool {
        self.remote == RemoteAccess::Control
    }

    pub fn input_allowed(&self) -> bool {
        self.remote == RemoteAccess::Control
    }

    pub fn clipboard_allowed(&self) -> bool {
        self.control_allowed() && self.clipboard
    }

    pub fn allow_extended_clipboard_encoding(&self) -> bool {
        self.clipboard_allowed() && self.allow_extended_clipboard
    }
}

/// A validated post-auth client message (metadata for logging/policy hooks).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientMessage {
    SetPixelFormat(PixelFormat),
    SetEncodings(Vec<i32>),
    FramebufferUpdateRequest {
        incremental: bool,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    },
    KeyEvent {
        down: bool,
        keysym: u32,
    },
    PointerEvent {
        button_mask: u8,
        x: u16,
        y: u16,
    },
    ClientCutText {
        text: String,
    },
    ExtendedClipboardClientMessage {
        payload_len: usize,
    },
    ClientFence {
        flags: u32,
        payload_len: usize,
    },
}

/// Strict incremental RFB 3.8 post-auth client→server message validator. Complete valid
/// messages are returned for forwarding; any forbidden/malformed message returns an error
/// and the caller MUST close the relay.
pub struct RfbClientValidator {
    policy: RfbPolicy,
    buffer: Vec<u8>,
    pixel_format_set: bool,
    encodings_set: bool,
}

impl RfbClientValidator {
    pub fn new(policy: RfbPolicy) -> Self {
        RfbClientValidator {
            policy,
            buffer: Vec::new(),
            pixel_format_set: false,
            encodings_set: false,
        }
    }

    pub fn policy(&self) -> &RfbPolicy {
        &self.policy
    }

    /// Replace the policy snapshot (grant downgrade/revocation). Buffered partial bytes are
    /// discarded; the caller re-checks active channels and closes on downgrade.
    pub fn update_policy(&mut self, policy: RfbPolicy) {
        self.policy = policy;
        self.buffer.clear();
    }

    pub fn saw_canonical_pixel_format(&self) -> bool {
        self.pixel_format_set
    }

    pub fn saw_encodings(&self) -> bool {
        self.encodings_set
    }

    /// Feed raw client bytes. Returns zero or more complete, validated messages whose raw
    /// bytes were consumed from the stream. Partial messages stay buffered.
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<(ClientMessage, Vec<u8>)>, RfbError> {
        if data.len() > MAX_CLIENT_MESSAGE_BYTES
            || self.buffer.len() + data.len() > 2 * MAX_CLIENT_MESSAGE_BYTES
        {
            return Err(RfbError::ProtocolError("client message too large".into()));
        }
        self.buffer.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            let Some(total_len) = self.peek_message_len()? else {
                break;
            };
            let msg_bytes: Vec<u8> = self.buffer.drain(..total_len).collect();
            let parsed = self.parse_one(&msg_bytes)?;
            out.push((parsed, msg_bytes));
        }
        Ok(out)
    }

    /// Length of the next complete message, `None` if more bytes are needed.
    fn peek_message_len(&self) -> Result<Option<usize>, RfbError> {
        let buf = &self.buffer;
        if buf.is_empty() {
            return Ok(None);
        }
        let msg_type = buf[0];
        let need = |n: usize| -> Result<Option<usize>, RfbError> {
            if buf.len() < n {
                Ok(None)
            } else {
                Ok(Some(n))
            }
        };
        match msg_type {
            CLIENT_SET_PIXEL_FORMAT => need(20),
            CLIENT_SET_ENCODINGS => {
                let Some(4) = need(4)? else { return Ok(None) };
                let count = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                if count == 0 || count > MAX_CLIENT_ENCODINGS {
                    return Err(RfbError::ProtocolError(format!(
                        "SetEncodings count {count} out of range"
                    )));
                }
                need(4 + 4 * count)
            }
            CLIENT_FRAMEBUFFER_UPDATE_REQUEST => need(10),
            CLIENT_KEY_EVENT => need(8),
            CLIENT_POINTER_EVENT => need(6),
            CLIENT_CUT_TEXT => {
                let Some(8) = need(8)? else { return Ok(None) };
                let raw = i32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                if raw >= 0 {
                    let len = raw as usize;
                    need(8usize.saturating_add(len))
                } else {
                    // Extended clipboard: negative length encodes the payload size
                    // (two's complement), only valid under a clipboard grant.
                    let len = raw.unsigned_abs() as usize;
                    need(8usize.saturating_add(len))
                }
            }
            CLIENT_ENABLE_CONTINUOUS_UPDATES => {
                Err(RfbError::ForbiddenContinuousUpdates)
            }
            CLIENT_FENCE => {
                let Some(9) = need(9)? else { return Ok(None) };
                need(9 + buf[8] as usize)
            }
            other => Err(RfbError::UnsupportedMessage(other)),
        }
    }

    fn parse_one(&mut self, msg: &[u8]) -> Result<ClientMessage, RfbError> {
        if self.policy.remote == RemoteAccess::Deny {
            return Err(RfbError::PolicyViolation(
                "session has a deny grant; all client messages are rejected".into(),
            ));
        }
        let msg_type = msg[0];
        match msg_type {
            CLIENT_SET_PIXEL_FORMAT => {
                let pf = validate_set_pixel_format(msg)?;
                self.pixel_format_set = true;
                Ok(ClientMessage::SetPixelFormat(pf))
            }
            CLIENT_SET_ENCODINGS => {
                if msg[1] != 0 {
                    return Err(RfbError::ProtocolError("SetEncodings padding must be zero".into()));
                }
                let count = u16::from_be_bytes([msg[2], msg[3]]) as usize;
                let mut encs = Vec::with_capacity(count);
                for i in 0..count {
                    let off = 4 + 4 * i;
                    encs.push(i32::from_be_bytes([msg[off], msg[off + 1], msg[off + 2], msg[off + 3]]));
                }
                let allow_ext = self.policy.allow_extended_clipboard_encoding();
                if !self.policy.clipboard_allowed()
                    && encs.contains(&PSEUDO_ENCODING_EXTENDED_CLIPBOARD)
                {
                    return Err(RfbError::UnsupportedEncoding(
                        PSEUDO_ENCODING_EXTENDED_CLIPBOARD,
                    ));
                }
                let encs = validate_encodings(&encs, allow_ext)?;
                self.encodings_set = true;
                Ok(ClientMessage::SetEncodings(encs))
            }
            CLIENT_FRAMEBUFFER_UPDATE_REQUEST => {
                let incremental = match msg[1] {
                    0 => false,
                    1 => true,
                    _ => return Err(RfbError::ProtocolError("invalid incremental flag".into())),
                };
                let x = u16::from_be_bytes([msg[2], msg[3]]);
                let y = u16::from_be_bytes([msg[4], msg[5]]);
                let width = u16::from_be_bytes([msg[6], msg[7]]);
                let height = u16::from_be_bytes([msg[8], msg[9]]);
                if width == 0 || height == 0 {
                    return Err(RfbError::ProtocolError(
                        "FramebufferUpdateRequest with zero width/height".into(),
                    ));
                }
                let (fbw, fbh) = (
                    self.policy.framebuffer_width as u32,
                    self.policy.framebuffer_height as u32,
                );
                if (x as u32) + (width as u32) > fbw || (y as u32) + (height as u32) > fbh {
                    return Err(RfbError::ProtocolError(
                        "FramebufferUpdateRequest out of framebuffer bounds".into(),
                    ));
                }
                Ok(ClientMessage::FramebufferUpdateRequest {
                    incremental,
                    x,
                    y,
                    width,
                    height,
                })
            }
            CLIENT_KEY_EVENT => {
                if !self.policy.input_allowed() {
                    return Err(RfbError::PolicyViolation("KeyEvent in view-only session".into()));
                }
                let down = match msg[1] {
                    0 => false,
                    1 => true,
                    _ => return Err(RfbError::ProtocolError("invalid key down flag".into())),
                };
                if msg[2] != 0 || msg[3] != 0 {
                    return Err(RfbError::ProtocolError("KeyEvent padding must be zero".into()));
                }
                let keysym = u32::from_be_bytes([msg[4], msg[5], msg[6], msg[7]]);
                Ok(ClientMessage::KeyEvent { down, keysym })
            }
            CLIENT_POINTER_EVENT => {
                if !self.policy.input_allowed() {
                    return Err(RfbError::PolicyViolation(
                        "PointerEvent in view-only session".into(),
                    ));
                }
                let button_mask = msg[1];
                let x = u16::from_be_bytes([msg[2], msg[3]]);
                let y = u16::from_be_bytes([msg[4], msg[5]]);
                if x as u32 >= self.policy.framebuffer_width as u32
                    || y as u32 >= self.policy.framebuffer_height as u32
                {
                    return Err(RfbError::ProtocolError(
                        "PointerEvent out of framebuffer bounds".into(),
                    ));
                }
                Ok(ClientMessage::PointerEvent { button_mask, x, y })
            }
            CLIENT_CUT_TEXT => {
                if !self.policy.clipboard_allowed() {
                    return Err(RfbError::PolicyViolation(
                        "ClientCutText without control+clipboard grant".into(),
                    ));
                }
                if msg[1] != 0 || msg[2] != 0 || msg[3] != 0 {
                    return Err(RfbError::ProtocolError(
                        "ClientCutText padding must be zero".into(),
                    ));
                }
                let raw = i32::from_be_bytes([msg[4], msg[5], msg[6], msg[7]]);
                if raw < 0 {
                    let len = raw.unsigned_abs() as usize;
                    if !self.policy.allow_extended_clipboard_encoding() {
                        return Err(RfbError::PolicyViolation(
                            "extended clipboard not enabled for this session".into(),
                        ));
                    }
                    if len == 0 || len > MAX_EXTENDED_CLIPBOARD_PAYLOAD {
                        return Err(RfbError::ProtocolError(
                            "extended clipboard payload size out of range".into(),
                        ));
                    }
                    return Ok(ClientMessage::ExtendedClipboardClientMessage { payload_len: len });
                }
                let len = raw as usize;
                if len == 0 || len > MAX_CLIPBOARD_TEXT {
                    return Err(RfbError::ProtocolError(format!(
                        "ClientCutText length {len} out of range"
                    )));
                }
                let text = &msg[8..8 + len];
                if text.contains(&0) {
                    return Err(RfbError::ProtocolError("clipboard text contains NUL".into()));
                }
                let text = std::str::from_utf8(text)
                    .map_err(|_| RfbError::ProtocolError("clipboard text is not UTF-8".into()))?;
                Ok(ClientMessage::ClientCutText {
                    text: text.to_string(),
                })
            }
            CLIENT_FENCE => {
                if msg[1] != 0 || msg[2] != 0 || msg[3] != 0 {
                    return Err(RfbError::ProtocolError("ClientFence padding must be zero".into()));
                }
                let flags = u32::from_be_bytes([msg[4], msg[5], msg[6], msg[7]]);
                let payload_len = msg[8] as usize;
                if payload_len > MAX_FENCE_PAYLOAD {
                    return Err(RfbError::ProtocolError(
                        "ClientFence payload exceeds 64 bytes".into(),
                    ));
                }
                if msg.len() != 9 + payload_len {
                    return Err(RfbError::ProtocolError("ClientFence length mismatch".into()));
                }
                Ok(ClientMessage::ClientFence {
                    flags,
                    payload_len,
                })
            }
            CLIENT_ENABLE_CONTINUOUS_UPDATES => Err(RfbError::ForbiddenContinuousUpdates),
            other => Err(RfbError::UnsupportedMessage(other)),
        }
    }
}

/// Validate a single complete client message buffer (tests/tooling helper).
pub fn validate_client_message(msg: &[u8], policy: &RfbPolicy) -> Result<ClientMessage, RfbError> {
    let mut v = RfbClientValidator::new(policy.clone());
    let mut out = v.feed(msg)?;
    if out.len() != 1 {
        return Err(RfbError::ProtocolError("incomplete or multiple messages".into()));
    }
    // Trailing bytes are rejected by feed() only when they parse as another message; a
    // truncated trailing fragment would remain buffered, which is not a complete message.
    if !v.buffer.is_empty() {
        return Err(RfbError::ProtocolError("trailing partial message".into()));
    }
    Ok(out.remove(0).0)
}

/// Quality preset. 1.x never uses Continuous Updates or lossy encoding controls; presets
/// only pace incremental `FramebufferUpdateRequest` cadence (requested updates per second).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QualityPreset {
    /// 60 requested updates/s
    Smooth,
    /// 30 requested updates/s
    Balanced,
    /// 15 requested updates/s
    Low,
}

impl QualityPreset {
    pub fn requested_updates_per_s(&self) -> u32 {
        match self {
            QualityPreset::Smooth => 60,
            QualityPreset::Balanced => 30,
            QualityPreset::Low => 15,
        }
    }

    pub fn interval_ms(&self) -> f64 {
        1000.0 / self.requested_updates_per_s() as f64
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "smooth" | "Smooth" => Some(QualityPreset::Smooth),
            "balanced" | "Balanced" => Some(QualityPreset::Balanced),
            "low" | "Low" => Some(QualityPreset::Low),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            QualityPreset::Smooth => "smooth",
            QualityPreset::Balanced => "balanced",
            QualityPreset::Low => "low",
        }
    }
}

impl fmt::Display for QualityPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Request-cadence pacer: limits incremental `FramebufferUpdateRequest` sends to the
/// preset's requested updates/s (60/30/15). Achieved FPS is measured separately and is
/// never guaranteed.
#[derive(Clone, Debug)]
pub struct RequestPacer {
    preset: QualityPreset,
    next_allowed_ms: Option<f64>,
}

impl RequestPacer {
    pub fn new(preset: QualityPreset) -> Self {
        RequestPacer {
            preset,
            next_allowed_ms: None,
        }
    }

    pub fn preset(&self) -> QualityPreset {
        self.preset
    }

    pub fn set_preset(&mut self, preset: QualityPreset) {
        self.preset = preset;
    }

    /// Milliseconds to wait from `now_ms` before the next request should be sent.
    pub fn delay_until_next_ms(&self, now_ms: f64) -> f64 {
        match self.next_allowed_ms {
            Some(t) if now_ms < t => t - now_ms,
            _ => 0.0,
        }
    }

    /// Record a request sent at `now_ms`; returns the actual scheduling time (never earlier
    /// than the previous allowed time) and sets the next allowed time.
    pub fn note_request(&mut self, now_ms: f64) -> f64 {
        let at = match self.next_allowed_ms {
            Some(t) if now_ms < t => t,
            _ => now_ms,
        };
        self.next_allowed_ms = Some(at + self.preset.interval_ms());
        at
    }

    /// Reset pacing (e.g. after reconnect or full-frame refresh).
    pub fn reset(&mut self) {
        self.next_allowed_ms = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_pixel_format_bytes() {
        let wire = PixelFormat::CANONICAL.to_wire();
        assert_eq!(
            wire,
            [32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]
        );
        let msg = canonical_set_pixel_format_message();
        assert_eq!(
            msg,
            [
                0, 0, 0, 0, // type + 3 zero padding
                32, 24, 0, 1, // bpp, depth, little-endian, true colour
                0, 255, 0, 255, 0, 255, // maxima 255 each
                16, 8, 0, // red shift 16, green 8, blue 0
                0, 0, 0 // pixel-format padding
            ]
        );
        assert_eq!(validate_set_pixel_format(&msg).unwrap(), PixelFormat::CANONICAL);
    }

    #[test]
    fn non_canonical_pixel_formats_are_rejected() {
        // Upstream noVNC shifts 0/8/16 (red/blue swapped) must be rejected.
        let mut upstream = canonical_set_pixel_format_message();
        upstream[14] = 0; // red shift 0
        upstream[16] = 16; // blue shift 16
        assert!(matches!(
            validate_set_pixel_format(&upstream),
            Err(RfbError::UnsupportedPixelFormat(_))
        ));
        // Non-zero message padding.
        let mut pad = canonical_set_pixel_format_message();
        pad[2] = 1;
        assert!(matches!(validate_set_pixel_format(&pad), Err(RfbError::UnsupportedPixelFormat(_))));
        // Non-zero pixel-format trailing padding.
        let mut trail = canonical_set_pixel_format_message();
        trail[19] = 1;
        assert!(matches!(validate_set_pixel_format(&trail), Err(RfbError::UnsupportedPixelFormat(_))));
        // Wrong length.
        assert!(matches!(
            validate_set_pixel_format(&[0u8; 19]),
            Err(RfbError::ProtocolError(_))
        ));
        // Big-endian or depth 32 or alpha shift changes.
        for (idx, val) in [(6usize, 1u8), (5, 32), (7, 0), (13, 1), (10, 200)] {
            let mut m = canonical_set_pixel_format_message();
            m[idx] = val;
            assert!(validate_set_pixel_format(&m).is_err(), "byte {idx} accepted");
        }
    }

    #[test]
    fn encoding_allowlist_blocks_continuous_updates_and_lossy_offers() {
        let message = build_set_encodings_message(&allowed_encoding_offer(false)).unwrap();
        let policy = RfbPolicy::new(RemoteAccess::Control, true, 1920, 1080);
        match validate_client_message(&message, &policy).unwrap() {
            ClientMessage::SetEncodings(list) => {
                assert_eq!(list, vec![0, 1, 5, 7, -223, -308, -312]);
            }
            other => panic!("unexpected {other:?}"),
        }
        // Forbidden encodings: Continuous Updates (-313), ZRLE (16), TRLE (15), TightPNG
        // (-260), TightJPEG capability, QualityLevel (-32..-23), CompressLevel (-256..-247).
        for forbidden in [-313i32, 16, 15, -260, -32, -23, -256, -247, 21, 50, 999] {
            let msg = build_set_encodings_message(&[0, forbidden]).unwrap();
            let err = validate_client_message(&msg, &policy).unwrap_err();
            assert_eq!(err.code(), "unsupported_encoding", "encoding {forbidden}: {err}");
        }
        // Empty SetEncodings rejected.
        let empty = [2u8, 0, 0, 0];
        assert!(validate_client_message(&empty, &policy).is_err());
        // Extended clipboard only when granted + enabled.
        let ext_msg = build_set_encodings_message(&[0, PSEUDO_ENCODING_EXTENDED_CLIPBOARD]).unwrap();
        assert!(validate_client_message(&ext_msg, &policy).is_err());
        let mut view_policy = RfbPolicy::new(RemoteAccess::View, false, 800, 600);
        view_policy.allow_extended_clipboard = true;
        assert!(validate_client_message(&ext_msg, &view_policy).is_err());
        let mut granted_policy = RfbPolicy::new(RemoteAccess::Control, true, 800, 600);
        granted_policy.allow_extended_clipboard = true;
        assert!(validate_client_message(&ext_msg, &granted_policy).is_ok());
    }

    fn fbur(incremental: bool, x: u16, y: u16, w: u16, h: u16) -> Vec<u8> {
        let mut m = vec![3u8, incremental as u8];
        m.extend_from_slice(&x.to_be_bytes());
        m.extend_from_slice(&y.to_be_bytes());
        m.extend_from_slice(&w.to_be_bytes());
        m.extend_from_slice(&h.to_be_bytes());
        m
    }

    #[test]
    fn view_only_rejects_input_and_clipboard_but_allows_view_and_fence() {
        let view = RfbPolicy::new(RemoteAccess::View, true, 800, 600);
        // SetPixelFormat, SetEncodings, incremental FBUR, Fence allowed.
        assert!(validate_client_message(&canonical_set_pixel_format_message(), &view).is_ok());
        assert!(validate_client_message(&fbur(true, 0, 0, 800, 600), &view).is_ok());
        let fence = [248u8, 0, 0, 0, 0, 0, 0, 1, 3, 1, 2, 3];
        assert!(validate_client_message(&fence, &view).is_ok());
        // KeyEvent (type 4, down, pad, keysym 'a').
        let key = [4u8, 1, 0, 0, 0, 0, 0, 0x61];
        assert_eq!(
            validate_client_message(&key, &view).unwrap_err().code(),
            "policy_violation"
        );
        // PointerEvent.
        let ptr = [5u8, 1, 0x00, 0x10, 0x00, 0x20];
        assert_eq!(
            validate_client_message(&ptr, &view).unwrap_err().code(),
            "policy_violation"
        );
        // ClientCutText (even though clipboard flag true, view-only forbids).
        let mut cut = vec![6u8, 0, 0, 0];
        cut.extend_from_slice(&2u32.to_be_bytes());
        cut.extend_from_slice(b"hi");
        assert_eq!(
            validate_client_message(&cut, &view).unwrap_err().code(),
            "policy_violation"
        );
        let control = RfbPolicy::new(RemoteAccess::Control, true, 800, 600);
        assert_eq!(
            validate_client_message(&key, &control).unwrap(),
            ClientMessage::KeyEvent { down: true, keysym: 0x61 }
        );
        assert_eq!(
            validate_client_message(&ptr, &control).unwrap(),
            ClientMessage::PointerEvent { button_mask: 1, x: 0x10, y: 0x20 }
        );
        match validate_client_message(&cut, &control).unwrap() {
            ClientMessage::ClientCutText { text } => assert_eq!(text, "hi"),
            other => panic!("unexpected {other:?}"),
        }
        // Clipboard denied under control.
        let no_clip = RfbPolicy::new(RemoteAccess::Control, false, 800, 600);
        assert_eq!(
            validate_client_message(&cut, &no_clip).unwrap_err().code(),
            "policy_violation"
        );
        // Deny grant rejects everything.
        let deny = RfbPolicy::new(RemoteAccess::Deny, false, 800, 600);
        assert_eq!(validate_client_message(&key, &deny).unwrap_err().code(), "policy_violation");
        assert_eq!(
            validate_client_message(&fbur(true, 0, 0, 800, 600), &deny).unwrap_err().code(),
            "policy_violation"
        );
    }

    #[test]
    fn hostile_and_malformed_messages_fail_closed() {
        let policy = RfbPolicy::new(RemoteAccess::Control, true, 800, 600);
        // EnableContinuousUpdates (150) is always rejected.
        let ecu = [150u8, 0, 0, 0, 0, 0, 0, 0, 0x03, 0x20, 0x04, 0x38];
        let err = validate_client_message(&ecu, &policy).unwrap_err();
        assert_eq!(err.code(), "forbidden_continuous_updates");
        assert_eq!(err.stable_state(), "unsupported_message");
        // Unknown message type.
        assert_eq!(
            validate_client_message(&[7u8, 0, 0, 0], &policy).unwrap_err().code(),
            "unsupported_message"
        );
        assert_eq!(
            validate_client_message(&[251u8, 0, 0, 0], &policy).unwrap_err().code(),
            "unsupported_message"
        );
        // FBUR out of bounds / zero size.
        assert_eq!(validate_client_message(&fbur(true, 0, 0, 801, 600), &policy).unwrap_err().code(), "protocol_error");
        assert_eq!(validate_client_message(&fbur(true, 0, 0, 0, 10), &policy).unwrap_err().code(), "protocol_error");
        assert_eq!(validate_client_message(&fbur(true, 500, 0, 301, 10), &policy).unwrap_err().code(), "protocol_error");
        // FBUR with incremental flag 2.
        let mut bad_inc = fbur(true, 0, 0, 10, 10);
        bad_inc[1] = 2;
        assert!(validate_client_message(&bad_inc, &policy).is_err());
        // PointerEvent out of bounds.
        let ptr_oob = [5u8, 0, 0x03, 0x20, 0x02, 0x58]; // x=800, y=600
        assert_eq!(validate_client_message(&ptr_oob, &policy).unwrap_err().code(), "protocol_error");
        // ClientCutText > 64 KiB / NUL / invalid UTF-8.
        let cut = |len: u32, body: &[u8]| -> Vec<u8> {
            let mut m = vec![6u8, 0, 0, 0];
            m.extend_from_slice(&len.to_be_bytes());
            m.extend_from_slice(body);
            m
        };
        let big = cut(MAX_CLIPBOARD_TEXT as u32 + 1, &[]);
        assert_eq!(validate_client_message(&big, &policy).unwrap_err().code(), "protocol_error");
        let nul = cut(3, &[b'a', 0, b'b']);
        assert_eq!(validate_client_message(&nul, &policy).unwrap_err().code(), "protocol_error");
        let bad_utf8 = cut(2, &[0xff, 0xfe]);
        assert_eq!(validate_client_message(&bad_utf8, &policy).unwrap_err().code(), "protocol_error");
        // ClientFence payload > 64 or missing bytes.
        let big_fence = [248u8, 0, 0, 0, 0, 0, 0, 1, 65];
        assert_eq!(validate_client_message(&big_fence, &policy).unwrap_err().code(), "protocol_error");
        // Non-zero padding on KeyEvent / ClientCutText / ClientFence.
        let mut key_pad = [4u8, 1, 0, 0, 0, 0, 0, 0x61];
        key_pad[2] = 1;
        assert!(validate_client_message(&key_pad, &policy).is_err());
        // Valid 64 KiB clipboard text is accepted.
        let max_text = cut(MAX_CLIPBOARD_TEXT as u32, &vec![b'x'; MAX_CLIPBOARD_TEXT]);
        assert!(validate_client_message(&max_text, &policy).is_ok());
    }

    #[test]
    fn client_validator_handles_fragmentation_and_multiple_messages() {
        let policy = RfbPolicy::new(RemoteAccess::Control, false, 640, 480);
        let mut stream = Vec::new();
        stream.extend_from_slice(&canonical_set_pixel_format_message());
        stream.extend_from_slice(&build_set_encodings_message(&allowed_encoding_offer(false)).unwrap());
        stream.extend_from_slice(&fbur(false, 0, 0, 640, 480));
        let mut v = RfbClientValidator::new(policy);
        let mut got = Vec::new();
        // Feed byte-by-byte: partial messages stay buffered until complete.
        for chunk in stream.chunks(1) {
            for (msg, raw) in v.feed(chunk).unwrap() {
                assert_eq!(raw.len(), if matches!(msg, ClientMessage::SetPixelFormat(_)) { 20 } else { raw.len() });
                got.push(msg);
            }
        }
        assert_eq!(got.len(), 3);
        assert!(v.saw_canonical_pixel_format());
        assert!(v.saw_encodings());
        assert!(matches!(got[0], ClientMessage::SetPixelFormat(PixelFormat::CANONICAL)));
        assert!(matches!(got[2], ClientMessage::FramebufferUpdateRequest { incremental: false, .. }));
        // A forbidden message following valid ones fails the feed closed.
        let mut v2 = RfbClientValidator::new(RfbPolicy::new(RemoteAccess::Control, true, 640, 480));
        let mut bad = canonical_set_pixel_format_message().to_vec();
        bad.extend_from_slice(&[150, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            v2.feed(&bad).unwrap_err().code(),
            "forbidden_continuous_updates"
        );
    }

    #[test]
    fn server_init_bounds() {
        let init = ServerInit {
            width: 1920,
            height: 1080,
            pixel_format: PixelFormat::CANONICAL,
            name: "work-pc".into(),
        };
        let bytes = encode_server_init(&init);
        let (parsed, used) = parse_server_init(&bytes).unwrap();
        assert_eq!(parsed, init);
        assert_eq!(used, bytes.len());
        // Incomplete -> NeedMoreData.
        assert_eq!(parse_server_init(&bytes[..bytes.len() - 1]).unwrap_err().code(), "need_more_data");
        // Zero dimensions rejected.
        let mut zero = bytes.clone();
        zero[0] = 0;
        zero[1] = 0;
        assert_eq!(parse_server_init(&zero).unwrap_err().code(), "protocol_error");
        // > 8192 rejected.
        let mut huge = bytes.clone();
        huge[0] = 0x20;
        huge[1] = 0x01; // 8193
        assert_eq!(parse_server_init(&huge).unwrap_err().code(), "protocol_error");
        // > 9,000,000 pixels (4000x3000 = 12M) rejected.
        let mut many = bytes.clone();
        many[0..2].copy_from_slice(&4000u16.to_be_bytes());
        many[2..4].copy_from_slice(&3000u16.to_be_bytes());
        assert_eq!(parse_server_init(&many).unwrap_err().code(), "protocol_error");
        // Declared name > 4096 is rejected without allocating/waiting for those bytes.
        let mut long_name = bytes[..24].to_vec();
        long_name[20..24].copy_from_slice(&(5_000_000u32).to_be_bytes());
        assert_eq!(parse_server_init(&long_name).unwrap_err().code(), "protocol_error");
        // Implausible pixel format (bpp 7) rejected.
        let mut bad_pf = bytes.clone();
        bad_pf[4] = 7;
        assert_eq!(parse_server_init(&bad_pf).unwrap_err().code(), "protocol_error");
    }

    #[test]
    fn pacing_matches_60_30_15_requested_updates_per_second() {
        for (preset, rate) in [
            (QualityPreset::Smooth, 60u32),
            (QualityPreset::Balanced, 30),
            (QualityPreset::Low, 15),
        ] {
            assert_eq!(preset.requested_updates_per_s(), rate);
            let mut pacer = RequestPacer::new(preset);
            // Simulate a client that sends a new incremental request as soon as allowed for
            // one second of virtual time.
            let mut now = 0.0f64;
            let mut sent = 0u32;
            let mut last = f64::NEG_INFINITY;
            while now < 1000.0 - 1e-6 {
                let delay = pacer.delay_until_next_ms(now);
                if delay > 0.0 {
                    now += delay;
                    if now >= 1000.0 - 1e-6 {
                        break;
                    }
                }
                let at = pacer.note_request(now);
                assert!(at + 1e-9 >= last, "requests must be paced");
                assert!(at + 1e-9 >= now);
                sent += 1;
                now = at;
                last = at;
            }
            assert_eq!(sent, rate, "preset {preset} sent {sent} requests in 1s");
            assert!((preset.interval_ms() - 1000.0 / rate as f64).abs() < 1e-9);
        }
    }
}

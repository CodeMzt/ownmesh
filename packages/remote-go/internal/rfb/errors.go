// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

// Error is a stable RFB engine error code. Messages never contain credentials,
// passphrases, clipboard text, or pixels.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Code + ": " + e.Message
	}
	return e.Code
}

func fail(code, msg string) *Error { return &Error{Code: code, Message: msg} }

// CodeOf returns the stable code of err ("" if not an *Error).
func CodeOf(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	return ""
}

// IsCode reports whether err carries the given code.
func IsCode(err error, code string) bool {
	return err != nil && CodeOf(err) == code
}

// Stable error codes.
const (
	ErrProtocolError           = "protocol_error"
	ErrHandshakeFailed         = "handshake_failed"
	ErrUnsupportedVersion      = "unsupported_version"
	ErrUnsupportedSecurityType = "unsupported_security_type"
	ErrAuthFailed              = "auth_failed"
	ErrAuthTooMany             = "auth_too_many"
	ErrAuthFailedUnknown       = "auth_failed_unknown"
	ErrInvalidPixelFormat      = "invalid_pixel_format"
	ErrUnsupportedPixelFormat  = "unsupported_pixel_format"
	ErrUnsupportedEncoding     = "unsupported_encoding"
	ErrUnsupportedMessage      = "unsupported_message"
	ErrFrameTooLarge           = "frame_too_large"
	ErrInvalidRectangle        = "invalid_rectangle"
	ErrDimensionsOutOfRange    = "dimensions_out_of_range"
	ErrTitleTooLong            = "title_too_long"
	ErrUnexpectedColourMap     = "unexpected_colour_map"
	ErrClipboardTooLarge       = "clipboard_too_large"
	ErrClipboardInvalid        = "clipboard_invalid"
	ErrUnsupportedClipFormat   = "unsupported_clipboard_format"
	ErrPolicyDenied            = "policy_denied"
	ErrInputPaused             = "input_paused"
	ErrUnsupportedTightFilter  = "unsupported_tight_filter"
	ErrUnsupportedTightSubenc  = "unsupported_tight_subencoding"
	ErrIO                      = "io_error"
	ErrNotConfigured           = "not_configured"
	ErrNotConnected            = "not_connected"
	ErrCredentialUnavailable   = "credential_unavailable"
)

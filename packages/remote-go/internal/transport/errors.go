// SPDX-License-Identifier: GPL-3.0-or-later

// Package transport implements the bounded remote-engine session manager and
// the pure-Go core behind the C ABI/JNI boundary: versioned JSON request and
// result envelopes, opaque handle+generation table (max 4 sessions), frame
// snapshot polling, callbacks, panic recovery, and borrowed file-descriptor
// ownership (the engine duplicates the caller fd for the call duration and
// never closes the caller's fd).
package transport

// Stable engine error codes.
const (
	CodeInvalidRequest   = "invalid_request"
	CodeInvalidJSON      = "invalid_json"
	CodeRequestTooLarge  = "request_too_large"
	CodeUnsupportedVer   = "unsupported_version"
	CodeUnknownOp        = "unknown_op"
	CodeInvalidParams    = "invalid_params"
	CodeInvalidHandle    = "invalid_handle"
	CodeHandleStale      = "handle_stale"
	CodeTooManySessions  = "too_many_sessions"
	CodeEngineDestroyed  = "engine_destroyed"
	CodeFDUnavailable    = "fd_unavailable"
	CodeFDNotRegular     = "fd_not_regular"
	CodeFDReadFailed     = "fd_read_failed"
	CodeCallbackRejected = "callback_rejected"
	CodeFrameUnavailable = "frame_not_available"
	CodeBufferTooSmall   = "buffer_too_small"
	CodeFrameInvalid     = "frame_invalid"
	CodeNotImplemented   = "not_implemented"
	CodeInternalError    = "internal_error"
	CodeResponseTooLarge = "response_too_large"
)

// Error is a stable engine error with optional code/message.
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

// CodeOf returns the stable code of err ("" if not an engine *Error).
func CodeOf(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	return ""
}

// IsCode reports whether err carries code.
func IsCode(err error, code string) bool {
	return err != nil && CodeOf(err) == code
}

// SPDX-License-Identifier: GPL-3.0-or-later

// Package transfer implements the client side of the host-owned
// `ownmesh-transfer` v1 framed binary RPC (contracts/protocol/transfer-framing.md):
// begin/resume/write/commit/abort/status, upload streaming with chunk/offset/
// hash validation and host-bound transfer ids. Clients never send temp paths
// or principals; the host owns opaque transfer ids and `.ownmesh-part-*` temps.
package transfer

// Stable error codes from contracts/protocol/transfer-framing.md plus local
// client codes.
const (
	CodeInvalidRequest           = "invalid_request"
	CodeUnsupportedVersion       = "unsupported_version"
	CodeFrameTooLarge            = "frame_too_large"
	CodeUnexpectedFrame          = "unexpected_frame"
	CodeFrameSequence            = "frame_sequence_error"
	CodeUnknownOp                = "unknown_op"
	CodeInvalidParams            = "invalid_params"
	CodeUnauthorizedBinding      = "unauthorized_binding"
	CodeTransferNotFound         = "transfer_not_found"
	CodeInvalidState             = "invalid_state"
	CodeOffsetMismatch           = "offset_mismatch"
	CodeSizeExceeded             = "size_exceeded"
	CodeChunkSizeUnsupported     = "chunk_size_unsupported"
	CodeSourceChanged            = "source_changed"
	CodeDestinationExists        = "destination_exists"
	CodeDigestMismatch           = "digest_mismatch"
	CodePathInvalid              = "path_invalid"
	CodeDirectoryCopyUnsupported = "directory_copy_unsupported"
	CodeNoSpace                  = "no_space"
	CodeIOError                  = "io_error"
	CodeReplayRejected           = "replay_rejected"
	// Client-local codes (never sent by the host).
	CodeInvalidResponse     = "invalid_response"
	CodePrefixMismatch      = "prefix_mismatch"
	CodeTransferClosed      = "client_closed"
	CodeTransferUnsupported = "transfer_unsupported"
)

// Error is a stable protocol error, either local or a host error response.
type Error struct {
	Code    string
	Message string
	Remote  bool
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Code + ": " + e.Message
	}
	return e.Code
}

func fail(code, msg string) *Error { return &Error{Code: code, Message: msg} }

func remoteErr(code, msg string) *Error {
	return &Error{Code: code, Message: msg, Remote: true}
}

// CodeOf returns the stable code of err ("" when not a transfer error).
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

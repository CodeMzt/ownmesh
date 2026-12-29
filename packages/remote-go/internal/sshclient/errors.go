// SPDX-License-Identifier: GPL-3.0-or-later

// Package sshclient implements the allowlisted SSH client transport to the
// managed host agent: publickey-only authentication with a keystore-backed
// P-256 signing callback, strict pinned host-key verification, and only the
// `sftp`, `ownmesh-rfb`, `ownmesh-transfer` subsystems plus the fixed
// `ownmesh-fileop-v1`, `ownmesh-clipboard-v1`, `ownmesh-rotate-v1` exec requests. Shell, arbitrary
// exec, direct-tcpip, listeners and all forwarding are absent.
package sshclient

// Error is a stable SSH client error code.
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

// CodeOf returns the stable code of err ("" if not an sshclient error).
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

// Stable error codes.
const (
	CodeInvalidConfig           = "invalid_config"
	CodeEndpointNotAllowed      = "endpoint_not_allowed"
	CodeUnsupportedHostKeyAlgo  = "unsupported_host_key_algorithm"
	CodeHostKeyMismatch         = "host_key_mismatch"
	CodeHostKeyAlgoDisallowed   = "host_key_algorithm_disallowed"
	CodeSSHDialFailed           = "ssh_dial_failed"
	CodeHandshakeTimeout        = "handshake_timeout"
	CodeSSHHandshakeFailed      = "ssh_handshake_failed"
	CodeSSHAuthFailed           = "ssh_auth_failed"
	CodeUnsupportedKeyAlgorithm = "unsupported_key_algorithm"
	CodeInvalidPublicKey        = "invalid_public_key"
	CodeSignFailed              = "sign_failed"
	CodeInvalidSignature        = "invalid_signature"
	CodeSubsystemNotAllowed     = "subsystem_not_allowed"
	CodeExecNotAllowed          = "exec_not_allowed"
	CodeChannelOpenFailed       = "channel_open_failed"
	CodeRequestFailed           = "request_failed"
	CodeChannelTypeNotAllowed   = "channel_type_not_allowed"
	CodeClientClosed            = "ssh_client_closed"
)

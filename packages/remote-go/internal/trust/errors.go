// SPDX-License-Identifier: GPL-3.0-or-later

// Package trust implements OwnMesh canonical JSON (rfc8785-style-v1), Ed25519
// document envelopes, signed inventory verification with the authority key
// state machine (G3-02 authenticated catch-up and permanent tombstones),
// bootstrap bundle/fingerprint/locator verification, target certificates,
// host-policy/password-ticket verification with persisted pin semantics, and
// the monotonic host-policy lease.
package trust

import (
	"errors"
	"fmt"
)

// Stable error codes. They are part of the engine's wire/result contract and
// are never localized in Go.
const (
	CodeInvalidJSON              = "invalid_json"
	CodeDuplicateKey             = "duplicate_key"
	CodeFloatNotAllowed          = "float_not_allowed"
	CodeIntegerOutOfRange        = "integer_out_of_range"
	CodeInvalidUTF8              = "invalid_utf8"
	CodeInvalidStringEscape      = "invalid_string_escape"
	CodeInvalidBase64URL         = "invalid_base64url"
	CodeInvalidField             = "invalid_field"
	CodeInvalidTimestamp         = "invalid_timestamp"
	CodeUnknownField             = "unknown_field"
	CodeMissingField             = "missing_field"
	CodeInvalidPayload           = "invalid_payload"
	CodeInvalidEnvelope          = "invalid_envelope"
	CodeMalformedSignature       = "malformed_signature"
	CodeDuplicateKid             = "duplicate_kid"
	CodeUnknownKid               = "unknown_kid"
	CodeSignatureVerification    = "signature_verification_failed"
	CodeNoPreExistingSigner      = "no_pre_existing_eligible_signer"
	CodeNoPinnedSignature        = "no_pinned_signature"
	CodeKeyBindingMismatch       = "key_binding_mismatch"
	CodeKeyStatusResurrection    = "key_status_resurrection"
	CodeForbiddenKeyTransition   = "forbidden_key_transition"
	CodeInvalidKey               = "invalid_key"
	CodeSubjectMismatch          = "subject_mismatch"
	CodeInventoryExpired         = "inventory_expired"
	CodeInventoryNotYetValid     = "inventory_not_yet_valid"
	CodeInventoryWindowExceeded  = "inventory_validation_window_exceeded"
	CodeSequenceRollback         = "sequence_rollback"
	CodeRevisionRollback         = "revision_rollback"
	CodeContentDigestMismatch    = "content_digest_mismatch"
	CodeInvalidCertificate       = "invalid_certificate"
	CodeCertificateExpired       = "certificate_expired"
	CodeCertificateSignerInvalid = "certificate_signer_ineligible"
	CodeCertificateRollback      = "certificate_revision_rollback"
	CodeNonceMismatch            = "nonce_mismatch"
	CodeTargetMismatch           = "target_mismatch"
	CodePolicyExpired            = "policy_expired"
	CodePolicyNotYetValid        = "policy_not_yet_valid"
	CodePolicyTTLInvalid         = "policy_ttl_invalid"
	CodePolicyRevisionRollback   = "policy_revision_rollback"
	CodeBundleInvalid            = "bundle_invalid"
	CodeBootstrapSignature       = "bootstrap_signature_invalid"
	CodeFingerprintMismatch      = "fingerprint_mismatch"
	CodeBindingMismatch          = "bootstrap_binding_mismatch"
	CodeLocatorTooLong           = "too_long"
	CodeLocatorNonASCII          = "non_ascii"
	CodeLocatorUnexpectedChar    = "unexpected_character"
	CodeLocatorBadPrefix         = "bad_prefix"
	CodeLocatorWrongParamOrder   = "wrong_param_order"
	CodeLocatorBadBootstrapID    = "bad_bootstrap_id"
	CodeLocatorBadFingerprint    = "bad_fingerprint"
	CodeLocatorBadPercent        = "bad_percent_encoding"
	CodeLocatorNonHTTPS          = "non_https_origin"
	CodeLocatorBadPortalOrigin   = "invalid_portal_origin"
)

// Error is a stable machine code with optional field/kid context. It never
// contains secret material.
type Error struct {
	Code    string
	Message string
	Field   string
	Kid     string
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message != "" {
		return e.Code + ": " + e.Message
	}
	return e.Code
}

// newError builds an *Error with a stable code.
func newError(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// withField attaches a field name.
func (e *Error) withField(field string) *Error {
	e.Field = field
	return e
}

// withKid attaches a kid.
func (e *Error) withKid(kid string) *Error {
	e.Kid = kid
	return e
}

// CodeOf returns the stable code of err, or "" when err is not a trust error.
func CodeOf(err error) string {
	if err == nil {
		return ""
	}
	var te *Error
	if errors.As(err, &te) {
		return te.Code
	}
	return ""
}

// IsCode reports whether err carries the given stable code.
func IsCode(err error, code string) bool {
	return err != nil && CodeOf(err) == code
}

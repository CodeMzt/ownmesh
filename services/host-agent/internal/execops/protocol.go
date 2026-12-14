// Package execops implements the host agent's fixed exec request handlers:
// ownmesh-fileop-v1, ownmesh-clipboard-v1, and ownmesh-rotate-v1. These are
// host-fixed commands; no shell or caller-supplied command line exists.
package execops

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"ownmesh/services/host-agent/internal/canonjson"
	"ownmesh/services/host-agent/internal/pathsafe"
)

// ErrObj is a stable error payload returned over the fixed exec channel.
type ErrObj struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *ErrObj) Error() string { return e.Code + ": " + e.Message }

func errObj(code, format string, args ...any) *ErrObj {
	return &ErrObj{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Response is the canonical JSON response written to the exec channel.
type Response struct {
	OK     bool           `json:"ok"`
	Result map[string]any `json:"result,omitempty"`
	Error  *ErrObj        `json:"error,omitempty"`
}

// Authorize is re-checked before each mutating request; nil means authorized.
type Authorize func() *ErrObj

// MaxRequestBytes bounds a fixed exec request payload.
const MaxRequestBytes = 256 * 1024

// ReadRequest reads at most MaxRequestBytes until EOF.
func ReadRequest(r io.Reader) ([]byte, *ErrObj) {
	data, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		return nil, errObj("io_error", "read request: %v", err)
	}
	if len(data) > MaxRequestBytes {
		return nil, errObj("invalid_request", "request exceeds %d bytes", MaxRequestBytes)
	}
	return data, nil
}

// DecodeRequest strictly decodes a JSON request object.
func DecodeRequest(data []byte, dst any) *ErrObj {
	if err := canonjson.DecodeStrict(data, dst); err != nil {
		if errors.Is(err, canonjson.ErrDuplicateKey) {
			return errObj("invalid_params", "duplicate field: %v", err)
		}
		if strings.Contains(err.Error(), "unknown field") {
			return errObj("invalid_params", "%v", err)
		}
		return errObj("invalid_request", "malformed request: %v", err)
	}
	return nil
}

// EncodeResponse returns the canonical JSON encoding of a response.
func EncodeResponse(result map[string]any, perr *ErrObj) []byte {
	resp := Response{OK: perr == nil, Result: result, Error: perr}
	if perr == nil && resp.Result == nil {
		resp.Result = map[string]any{}
	}
	out, err := canonjson.MarshalCanonical(resp)
	if err != nil {
		fallback, _ := json.Marshal(Response{OK: false, Error: errObj("io_error", "encode response failed")})
		return fallback
	}
	return out
}

func pathErr(err error) *ErrObj {
	var pe *pathsafe.Error
	if errors.As(err, &pe) {
		return &ErrObj{Code: pe.Code, Message: pe.Message}
	}
	return errObj("io_error", "%v", err)
}

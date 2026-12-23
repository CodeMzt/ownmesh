package transfer

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/canonjson"
)

// Authorizer is called before each transfer operation; it must return nil
// only when the caller's lease is valid and it holds an active grant
// permitting the operation for the current policy revision.
type Authorizer func() *ProtoError

// Server serves the ownmesh-transfer subsystem on one SSH channel.
type Server struct {
	m              *Manager
	rw             io.ReadWriteCloser
	caller         Caller
	authorize      Authorizer
	authorizeWrite Authorizer
	audit          *audit.Logger
	ownedDownloads map[string]struct{}
}

// NewServer creates a transfer subsystem server for one channel. When no
// separate write authorizer is installed via SetWriteAuthorizer, authorize
// gates all operations.
func NewServer(m *Manager, rw io.ReadWriteCloser, caller Caller, authorize Authorizer, log *audit.Logger) *Server {
	if log == nil {
		log = m.audit
	}
	return &Server{
		m: m, rw: rw, caller: caller, authorize: authorize, audit: log,
		ownedDownloads: make(map[string]struct{}),
	}
}

// SetWriteAuthorizer installs a stricter authorizer enforced on every
// non-download operation (all upload operations: begin, resume, write, commit,
// abort, status, and any unknown operation). When nil, those operations rely
// solely on the primary Authorizer passed to NewServer.
func (s *Server) SetWriteAuthorizer(authorize Authorizer) {
	s.authorizeWrite = authorize
}

func isDownloadOp(op string) bool {
	switch op {
	case "download_begin", "download_read", "download_close":
		return true
	default:
		return false
	}
}

func (s *Server) authorizeForOp(op string) *ProtoError {
	if s.authorize != nil {
		if pe := s.authorize(); pe != nil {
			return pe
		}
	}
	if !isDownloadOp(op) && s.authorizeWrite != nil {
		if pe := s.authorizeWrite(); pe != nil {
			return pe
		}
	}
	return nil
}

func (s *Server) closeOwnedDownloads() {
	for id := range s.ownedDownloads {
		s.m.closeDownloadIfOwner(s.caller, id)
		delete(s.ownedDownloads, id)
	}
}

type requestEnvelope struct {
	ID     int64           `json:"id"`
	Op     string          `json:"op"`
	Params json.RawMessage `json:"params"`
}

func (s *Server) sendResponse(id int64, result map[string]any) error {
	obj := map[string]any{"id": id, "ok": true, "result": result}
	payload, err := canonjson.MarshalCanonical(obj)
	if err != nil {
		return err
	}
	return WriteFrame(s.rw, FrameResponse, payload)
}

func (s *Server) sendError(id int64, pe *ProtoError) error {
	obj := map[string]any{
		"id": id, "ok": false,
		"error": map[string]any{"code": pe.Code, "message": pe.Message},
	}
	payload, err := canonjson.MarshalCanonical(obj)
	if err != nil {
		return err
	}
	return WriteFrame(s.rw, FrameResponse, payload)
}

func isJSONObject(raw []byte) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && t[0] == '{'
}

func decodeParams(raw json.RawMessage, dst any) *ProtoError {
	if len(raw) == 0 || !isJSONObject(raw) {
		return perr("invalid_params", "params must be a JSON object")
	}
	if err := canonjson.DecodeStrict(raw, dst); err != nil {
		return perr("invalid_params", "invalid params: %v", err)
	}
	return nil
}

type beginWire struct {
	DestRelDir    *string `json:"dest_rel_dir"`
	DestName      *string `json:"dest_name"`
	Size          *int64  `json:"size"`
	SourceMtimeNS *int64  `json:"source_mtime_ns"`
	ChunkSize     *int    `json:"chunk_size"`
}

type resumeWire struct {
	TransferID    *string `json:"transfer_id"`
	SourceSize    *int64  `json:"source_size"`
	SourceMtimeNS *int64  `json:"source_mtime_ns"`
}

type writeWire struct {
	TransferID *string `json:"transfer_id"`
	Offset     *int64  `json:"offset"`
	Length     *int64  `json:"length"`
}

type idWire struct {
	TransferID *string `json:"transfer_id"`
}

type downloadBeginWire struct {
	Path            *string `json:"path"`
	ChunkSize       *int    `json:"chunk_size"`
	RootHash        *string `json:"root_hash"`
	ExpectedSize    *int64  `json:"expected_size"`
	ExpectedMtimeNS *int64  `json:"expected_mtime_ns"`
	ComputeSHA256   *bool   `json:"compute_sha256"`
	ExpectedSHA256  *string `json:"expected_sha256"`
}

type downloadReadWire struct {
	TransferID *string `json:"transfer_id"`
	Offset     *int64  `json:"offset"`
	Length     *int64  `json:"length"`
}

// Serve processes framed requests until EOF, a framing violation, or a write
// error. Protocol violations that desynchronise the frame stream terminate
// the subsystem after an error response.
func (s *Server) Serve() {
	defer s.rw.Close()
	defer s.closeOwnedDownloads()
	expectedID := int64(1)
	for {
		typ, payload, pe, eof := ReadFrame(s.rw)
		if eof {
			return
		}
		if pe != nil {
			_ = s.sendError(expectedID, pe)
			s.audit.Log(audit.Event{Event: "transfer_protocol_error", Code: pe.Code, Principal: s.caller.Principal, Reason: pe.Message})
			return
		}
		if typ == FrameData {
			e := perr("unexpected_frame", "data frame without a preceding write request")
			_ = s.sendError(expectedID, e)
			s.audit.Log(audit.Event{Event: "transfer_protocol_error", Code: e.Code, Principal: s.caller.Principal})
			return
		}
		if typ != FrameRequest {
			e := perr("frame_sequence_error", "expected a request frame")
			_ = s.sendError(expectedID, e)
			return
		}
		env := requestEnvelope{}
		if err := canonjson.DecodeStrict(payload, &env); err != nil {
			msg := err.Error()
			code := "invalid_request"
			if strings.Contains(msg, "unknown field") {
				code = "invalid_request"
			}
			e := perr(code, "malformed request: %v", err)
			_ = s.sendError(expectedID, e)
			s.audit.Log(audit.Event{Event: "transfer_protocol_error", Code: code, Principal: s.caller.Principal, Reason: msg})
			return
		}
		if env.ID != expectedID {
			e := perr("frame_sequence_error", "request id %d does not equal expected id %d", env.ID, expectedID)
			_ = s.sendError(env.ID, e)
			s.audit.Log(audit.Event{Event: "transfer_protocol_error", Code: e.Code, Principal: s.caller.Principal})
			return
		}
		if !isJSONObject(env.Params) {
			e := perr("invalid_params", "params must be a JSON object")
			_ = s.sendError(env.ID, e)
			expectedID++
			continue
		}
		fatal := s.handleRequest(&env, expectedID)
		if fatal {
			return
		}
		expectedID++
	}
}

// handleRequest returns true when the subsystem must terminate.
func (s *Server) handleRequest(env *requestEnvelope, id int64) (fatal bool) {
	// Authorization is re-checked for every request against the verified lease
	// and per-operation grant capability (read or write for downloads; write
	// for all upload and non-download operations).
	if pe := s.authorizeForOp(env.Op); pe != nil {
		s.closeOwnedDownloads()
		if env.Op == "write" {
			// Consume the paired data frame mandated by the write wire format
			// so a still-open read-only channel does not desynchronize; never
			// forward or persist the payload.
			typ2, _, pe2, eof2 := ReadFrame(s.rw)
			_ = s.sendError(id, pe)
			s.audit.Log(audit.Event{Event: "transfer_denied", Code: pe.Code, Principal: s.caller.Principal, Reason: pe.Message})
			return eof2 || pe2 != nil || typ2 != FrameData
		}
		_ = s.sendError(id, pe)
		s.audit.Log(audit.Event{Event: "transfer_denied", Code: pe.Code, Principal: s.caller.Principal, Reason: pe.Message})
		return false
	}
	switch env.Op {
	case "begin":
		w := beginWire{}
		if pe := decodeParams(env.Params, &w); pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		if w.DestRelDir == nil || w.DestName == nil || w.Size == nil || w.SourceMtimeNS == nil || w.ChunkSize == nil {
			_ = s.sendError(id, perr("invalid_params", "begin requires dest_rel_dir, dest_name, size, source_mtime_ns, chunk_size"))
			return false
		}
		res, pe := s.m.Begin(s.caller, BeginParams{
			DestRelDir: *w.DestRelDir, DestName: *w.DestName, Size: *w.Size,
			SourceMtimeNS: *w.SourceMtimeNS, ChunkSize: *w.ChunkSize,
		})
		if pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		return s.sendResponse(id, res) != nil
	case "resume":
		w := resumeWire{}
		if pe := decodeParams(env.Params, &w); pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		if w.TransferID == nil || w.SourceSize == nil || w.SourceMtimeNS == nil {
			_ = s.sendError(id, perr("invalid_params", "resume requires transfer_id, source_size, source_mtime_ns"))
			return false
		}
		res, pe := s.m.Resume(s.caller, ResumeParams{TransferID: *w.TransferID, SourceSize: *w.SourceSize, SourceMtimeNS: *w.SourceMtimeNS})
		if pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		return s.sendResponse(id, res) != nil
	case "write":
		w := writeWire{}
		if pe := decodeParams(env.Params, &w); pe != nil {
			// Without valid params we cannot know whether a data frame follows;
			// the stream may be desynchronised, so terminate.
			_ = s.sendError(id, pe)
			return true
		}
		if w.TransferID == nil || w.Offset == nil || w.Length == nil {
			// A data frame is still expected after a write request that names
			// params.length; consume it if present to keep the framing sane,
			// then terminate because the request itself is malformed.
			typ2, _, pe2, eof2 := ReadFrame(s.rw)
			if !eof2 && (pe2 != nil || typ2 != FrameData) {
				_ = s.sendError(id, perr("unexpected_frame", "write request without data frame"))
				return true
			}
			_ = s.sendError(id, perr("invalid_params", "write requires transfer_id, offset, length"))
			return eof2
		}
		// Read exactly one data frame following the write request.
		typ2, data, pe2, eof2 := ReadFrame(s.rw)
		if eof2 {
			return true
		}
		if pe2 != nil {
			_ = s.sendError(id, pe2)
			s.audit.Log(audit.Event{Event: "transfer_protocol_error", Code: pe2.Code, Principal: s.caller.Principal, Reason: pe2.Message})
			return true
		}
		if typ2 != FrameData {
			e := perr("unexpected_frame", "write request must be followed by exactly one data frame")
			_ = s.sendError(id, e)
			s.audit.Log(audit.Event{Event: "transfer_protocol_error", Code: e.Code, Principal: s.caller.Principal})
			return true
		}
		if int64(len(data)) != *w.Length {
			e := perr("frame_sequence_error", "data frame length %d does not equal params.length %d", len(data), *w.Length)
			_ = s.sendError(id, e)
			s.audit.Log(audit.Event{Event: "transfer_protocol_error", Code: e.Code, Principal: s.caller.Principal})
			return true
		}
		res, pe := s.m.Write(s.caller, WriteParams{TransferID: *w.TransferID, Offset: *w.Offset, Length: *w.Length}, data)
		if pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		return s.sendResponse(id, res) != nil
	case "commit":
		w := idWire{}
		if pe := decodeParams(env.Params, &w); pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		if w.TransferID == nil {
			_ = s.sendError(id, perr("invalid_params", "commit requires transfer_id"))
			return false
		}
		res, pe := s.m.Commit(s.caller, CommitParams{TransferID: *w.TransferID})
		if pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		return s.sendResponse(id, res) != nil
	case "abort":
		w := idWire{}
		if pe := decodeParams(env.Params, &w); pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		if w.TransferID == nil {
			_ = s.sendError(id, perr("invalid_params", "abort requires transfer_id"))
			return false
		}
		res, pe := s.m.Abort(s.caller, AbortParams{TransferID: *w.TransferID})
		if pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		return s.sendResponse(id, res) != nil
	case "status":
		w := idWire{}
		if pe := decodeParams(env.Params, &w); pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		if w.TransferID == nil {
			_ = s.sendError(id, perr("invalid_params", "status requires transfer_id"))
			return false
		}
		res, pe := s.m.Status(s.caller, StatusParams{TransferID: *w.TransferID})
		if pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		return s.sendResponse(id, res) != nil
	case "download_begin":
		w := downloadBeginWire{}
		if pe := decodeParams(env.Params, &w); pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		if w.Path == nil || w.ChunkSize == nil {
			_ = s.sendError(id, perr("invalid_params", "download_begin requires path, chunk_size"))
			return false
		}
		compute := false
		if w.ComputeSHA256 != nil {
			compute = *w.ComputeSHA256
		}
		res, pe := s.m.DownloadBegin(s.caller, DownloadBeginParams{
			Path:            *w.Path,
			ChunkSize:       *w.ChunkSize,
			RootHash:        w.RootHash,
			ExpectedSize:    w.ExpectedSize,
			ExpectedMtimeNS: w.ExpectedMtimeNS,
			ComputeSHA256:   compute,
			ExpectedSHA256:  w.ExpectedSHA256,
		})
		if pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		if tid, ok := res["transfer_id"].(string); ok {
			s.ownedDownloads[tid] = struct{}{}
		}
		return s.sendResponse(id, res) != nil
	case "download_read":
		w := downloadReadWire{}
		if pe := decodeParams(env.Params, &w); pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		if w.TransferID == nil || w.Offset == nil || w.Length == nil {
			_ = s.sendError(id, perr("invalid_params", "download_read requires transfer_id, offset, length"))
			return false
		}
		res, data, pe := s.m.DownloadRead(s.caller, DownloadReadParams{
			TransferID: *w.TransferID,
			Offset:     *w.Offset,
			Length:     *w.Length,
		})
		if pe != nil {
			if pe.Code != "offset_mismatch" && pe.Code != "invalid_params" && pe.Code != "unauthorized_binding" && pe.Code != "transfer_not_found" {
				delete(s.ownedDownloads, *w.TransferID)
			}
			_ = s.sendError(id, pe)
			return false
		}
		if err := s.sendResponse(id, res); err != nil {
			return true
		}
		return WriteFrame(s.rw, FrameData, data) != nil
	case "download_close":
		w := idWire{}
		if pe := decodeParams(env.Params, &w); pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		if w.TransferID == nil {
			_ = s.sendError(id, perr("invalid_params", "download_close requires transfer_id"))
			return false
		}
		res, pe := s.m.DownloadClose(s.caller, DownloadCloseParams{TransferID: *w.TransferID})
		if pe != nil {
			_ = s.sendError(id, pe)
			return false
		}
		delete(s.ownedDownloads, *w.TransferID)
		return s.sendResponse(id, res) != nil
	default:
		_ = s.sendError(id, perr("unknown_op", "unknown operation %q", env.Op))
		return false
	}
}

// IsFatalWriteErr is a small helper for tests.
func IsFatalWriteErr(err error) bool { return err != nil && !errors.Is(err, io.EOF) }

package agent

import (
	"encoding/binary"
	"time"

	"golang.org/x/crypto/ssh"

	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/execops"
	"ownmesh/services/host-agent/internal/policy"
	"ownmesh/services/host-agent/internal/rfb"
	"ownmesh/services/host-agent/internal/sftp"
	"ownmesh/services/host-agent/internal/transfer"
)

// capabilityAllowed reports whether a grant permits a channel/exec kind.
func capabilityAllowed(kind string, g *policy.Grant) bool {
	if g == nil {
		return false
	}
	switch kind {
	case KindSFTP, KindTransfer:
		return g.Files == "read" || g.Files == "write"
	case KindFileOp:
		return g.Files == "write"
	case KindRFB:
		return g.Remote == "view" || g.Remote == "control"
	case KindClipboard:
		return g.Remote == "control" && g.Clipboard
	case KindRotate:
		return g.Remote == "control"
	default:
		return false
	}
}

func parseStringPayload(payload []byte) (string, bool) {
	if len(payload) < 4 {
		return "", false
	}
	n := binary.BigEndian.Uint32(payload[:4])
	if uint64(n) != uint64(len(payload)-4) {
		return "", false
	}
	return string(payload[4 : 4+int(n)]), true
}

// handleSessionChannel processes requests on one accepted "session" channel.
// Only allowlisted subsystem/exec requests are accepted; everything else is
// rejected before allocation. Exactly one subsystem or exec is served per
// session channel.
func (a *Agent) handleSessionChannel(ch ssh.Channel, reqs <-chan *ssh.Request, sessID, principal, pub string) {
	defer ch.Close()
	for req := range reqs {
		switch req.Type {
		case "subsystem":
			name, ok := parseStringPayload(req.Payload)
			if !ok {
				a.audit.Log(audit.Event{Event: "channel_denied", Code: "malformed_request", Principal: principal, Session: sessID, Reason: "subsystem"})
				_ = req.Reply(false, nil)
				return
			}
			switch name {
			case KindSFTP, KindTransfer, KindRFB:
			default:
				a.audit.Log(audit.Event{Event: "channel_denied", Code: "subsystem_denied", Principal: principal, Session: sessID, Reason: "unknown_subsystem"})
				_ = req.Reply(false, nil)
				continue
			}
			_, grant, gok := a.currentGrant(pub, principal)
			if !gok || !capabilityAllowed(name, grant) {
				a.audit.Log(audit.Event{Event: "channel_denied", Code: "capability_denied", Principal: principal, Session: sessID, Reason: name})
				_ = req.Reply(false, nil)
				return
			}
			if err := req.Reply(true, nil); err != nil {
				return
			}
			a.runSubsystem(ch, reqs, sessID, principal, pub, name)
			return

		case "exec":
			cmd, ok := parseStringPayload(req.Payload)
			allowed := cmd == KindFileOp || cmd == KindClipboard || cmd == KindRotate
			if !ok || !allowed {
				a.audit.Log(audit.Event{Event: "exec_denied", Code: "exec_denied", Principal: principal, Session: sessID, Reason: "unknown_exec"})
				_ = req.Reply(false, nil)
				return
			}
			_, grant, gok := a.currentGrant(pub, principal)
			if !gok || !capabilityAllowed(cmd, grant) {
				a.audit.Log(audit.Event{Event: "exec_denied", Code: "capability_denied", Principal: principal, Session: sessID, Reason: cmd})
				_ = req.Reply(false, nil)
				return
			}
			if err := req.Reply(true, nil); err != nil {
				return
			}
			a.runExec(ch, sessID, principal, pub, cmd)
			return

		case "shell":
			a.audit.Log(audit.Event{Event: "exec_denied", Code: "shell_denied", Principal: principal, Session: sessID, Reason: "shell"})
			_ = req.Reply(false, nil)
			return

		case "x11-req", "auth-agent-req@openssh.com":
			a.audit.Log(audit.Event{Event: "forwarding_denied", Code: "forwarding_denied", Principal: principal, Session: sessID, Reason: req.Type})
			_ = req.Reply(false, nil)
			continue

		default:
			a.audit.Log(audit.Event{Event: "channel_denied", Code: "request_denied", Principal: principal, Session: sessID, Reason: "unknown_request"})
			_ = req.Reply(false, nil)
			continue
		}
	}
}

func (a *Agent) newHandle(kind string, lease *policy.Lease, grant *policy.Grant, sessID, principal, pub string) *ChannelHandle {
	h := &ChannelHandle{
		ID: a.newChannelID(), Principal: principal, PublicKey: pub, Session: sessID, Kind: kind,
		Remote: grant.Remote, Files: grant.Files, Clipboard: grant.Clipboard,
		Revision: lease.PolicyRevision, revoked: make(chan struct{}),
	}
	return h
}

func (a *Agent) runSubsystem(ch ssh.Channel, reqs <-chan *ssh.Request, sessID, principal, pub, name string) {
	lease, grant, ok := a.currentGrant(pub, principal)
	if !ok || !capabilityAllowed(name, grant) {
		a.audit.Log(audit.Event{Event: "channel_denied", Code: "capability_denied", Principal: principal, Session: sessID, Reason: name})
		return
	}
	h := a.newHandle(name, lease, grant, sessID, principal, pub)
	h.SetCloseFn(func() { _ = ch.Close() })
	a.registry.Register(h)
	defer a.registry.Unregister(h.ID)
	a.audit.Log(audit.Event{Event: "channel_open", Code: "ok", Principal: principal, Session: sessID, Channel: h.ID, Remote: grant.Remote, Revision: lease.PolicyRevision, Detail: name})
	start := time.Now()
	switch name {
	case KindSFTP:
		auth := func() bool {
			_, g, ok := a.currentGrant(pub, principal)
			if !ok || !capabilityAllowed(KindSFTP, g) {
				return false
			}
			select {
			case <-h.Done():
				return false
			default:
				return true
			}
		}
		srv := &sftp.Server{Root: a.filesRoot, Authorize: auth, Audit: a.audit, Principal: principal, Channel: h.ID, MaxRead: a.cfg.MaxSFTPReadBytes}
		_ = srv.Serve(ch, ch)
	case KindTransfer:
		caller := transfer.Caller{Principal: principal, Device: a.cfg.TargetID}
		authRead := func() *transfer.ProtoError {
			select {
			case <-h.Done():
				return &transfer.ProtoError{Code: "unauthorized_binding", Message: "channel revoked"}
			default:
			}
			if _, g, ok := a.currentGrant(pub, principal); !ok || !capabilityAllowed(KindTransfer, g) {
				return &transfer.ProtoError{Code: "unauthorized_binding", Message: "files=read or files=write grant or verified lease unavailable"}
			}
			return nil
		}
		authWrite := func() *transfer.ProtoError {
			select {
			case <-h.Done():
				return &transfer.ProtoError{Code: "unauthorized_binding", Message: "channel revoked"}
			default:
			}
			_, g, ok := a.currentGrant(pub, principal)
			if !ok || !capabilityAllowed(KindTransfer, g) {
				return &transfer.ProtoError{Code: "unauthorized_binding", Message: "files=write grant or verified lease unavailable"}
			}
			if g.Files != "write" {
				return &transfer.ProtoError{Code: "permission_denied", Message: "files=write grant required"}
			}
			return nil
		}
		srv := transfer.NewServer(a.transfer, ch, caller, authRead, a.audit)
		srv.SetWriteAuthorizer(authWrite)
		srv.Serve()
	case KindRFB:
		// The request stream closes with the SSH channel or transport, even
		// when the RFB handshake is blocked reading the local backend and
		// cannot observe EOF on ch. Never steal bytes from the RFB stream.
		clientClosed, stop := make(chan struct{}), make(chan struct{})
		defer close(stop)
		go func() {
			for {
				select {
				case <-stop:
					return
				case req, ok := <-reqs:
					if !ok {
						close(clientClosed)
						return
					}
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
			}
		}()
		cfg := rfb.Config{
			Backend: a.cfg.VNCBackend, DialTimeout: 10 * time.Second, Audit: a.audit,
			TargetID: a.cfg.TargetID, Principal: principal, Session: sessID, Channel: h.ID,
			Initial:      rfb.Access{Remote: grant.Remote, Clipboard: grant.Clipboard, Revision: lease.PolicyRevision},
			Revoked:      h.Done(),
			ClientClosed: clientClosed,
			RevokeReason: h.RevokeReason,
			MaxClipboard: a.cfg.MaxClipboardBytes,
		}
		cfg.Current = func() (rfb.Access, bool) {
			l, g, ok := a.currentGrant(pub, principal)
			if !ok || !capabilityAllowed(KindRFB, g) {
				return rfb.Access{}, false
			}
			select {
			case <-h.Done():
				return rfb.Access{}, false
			default:
			}
			return rfb.Access{Remote: g.Remote, Clipboard: g.Clipboard, Revision: l.PolicyRevision}, true
		}
		rfb.RunGuard(ch, cfg)
	}
	a.audit.Log(audit.Event{Event: "channel_close", Code: "closed", Reason: h.RevokeReason(), Principal: principal, Session: sessID, Channel: h.ID, Detail: name, Bytes: int64(time.Since(start) / time.Second)})
}

func (a *Agent) runExec(ch ssh.Channel, sessID, principal, pub, cmd string) {
	lease, grant, ok := a.currentGrant(pub, principal)
	if !ok || !capabilityAllowed(cmd, grant) {
		a.audit.Log(audit.Event{Event: "exec_denied", Code: "capability_denied", Principal: principal, Session: sessID, Reason: cmd})
		return
	}
	h := a.newHandle(cmd, lease, grant, sessID, principal, pub)
	h.SetCloseFn(func() { _ = ch.Close() })
	a.registry.Register(h)
	defer a.registry.Unregister(h.ID)
	a.audit.Log(audit.Event{Event: "channel_open", Code: "ok", Principal: principal, Session: sessID, Channel: h.ID, Remote: grant.Remote, Revision: lease.PolicyRevision, Detail: cmd})

	authorize := func() *execops.ErrObj {
		_, g, ok := a.currentGrant(pub, principal)
		if !ok || !capabilityAllowed(cmd, g) {
			return &execops.ErrObj{Code: "unauthorized", Message: "grant or verified lease no longer permits this request"}
		}
		select {
		case <-h.Done():
			return &execops.ErrObj{Code: "policy_revoked", Message: "channel revoked"}
		default:
		}
		return nil
	}

	type readResult struct {
		data []byte
		pe   *execops.ErrObj
	}
	readCh := make(chan readResult, 1)
	go func() {
		d, pe := execops.ReadRequest(ch)
		readCh <- readResult{data: d, pe: pe}
	}()
	var data []byte
	var pe *execops.ErrObj
	select {
	case rr := <-readCh:
		data, pe = rr.data, rr.pe
	case <-h.Done():
		pe = &execops.ErrObj{Code: "policy_revoked", Message: "channel revoked"}
	}
	var result map[string]any
	if pe == nil {
		switch cmd {
		case KindFileOp:
			op := *a.fileOp
			op.Principal = principal
			op.Authorize = authorize
			result, pe = op.Handle(data)
		case KindClipboard:
			op := *a.clipboard
			op.Principal = principal
			op.Authorize = authorize
			op.Revoked = h.Done()
			result, pe = op.Handle(data)
		case KindRotate:
			result, pe = a.rotate.Handle(principal, authorize, data)
		}
	}
	resp := execops.EncodeResponse(result, pe)
	_, werr := ch.Write(append(resp, '\n'))
	status := uint32(0)
	code := "ok"
	if pe != nil {
		status = 1
		code = pe.Code
	}
	if werr != nil {
		status = 1
		code = "response_write_failed"
	}
	statusPayload := make([]byte, 4)
	binary.BigEndian.PutUint32(statusPayload, status)
	_, _ = ch.SendRequest("exit-status", false, statusPayload)
	_ = ch.CloseWrite()
	a.audit.Log(audit.Event{Event: "exec_finished", Code: code, Principal: principal, Session: sessID, Channel: h.ID, Detail: cmd})
}

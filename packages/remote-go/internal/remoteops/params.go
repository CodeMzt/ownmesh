// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"strings"

	"ownmesh/remote-go/internal/transport"
)

const (
	defaultRequestedFPS = 30
	defaultSSHPort      = 22380
)

type openParams struct {
	TargetID           string
	Host               string
	Port               int
	Transport          string
	SSHHostFingerprint string
	RemoteGrant        string
	Clipboard          bool
	RequestedFPS       int
	DesktopPassword    string
}

// parseOpenParams validates rfb.open params per the contract: known ignored
// legacy fields are accepted, unknown keys are rejected, whitelists are
// enforced and transport-specific host/port rules apply.
func parseOpenParams(params map[string]any) (*openParams, *transport.Error) {
	p := &openParams{Transport: "ssh", RequestedFPS: defaultRequestedFPS}
	for key, raw := range params {
		switch key {
		case "target_id":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("target_id must be a string")
			}
			p.TargetID = s
		case "host":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("host must be a string")
			}
			p.Host = s
		case "port":
			n, ok := raw.(int64)
			if !ok || n < 0 || n > 65535 {
				return nil, invalidParam("port must be an integer in 0..65535")
			}
			p.Port = int(n)
		case "transport":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("transport must be a string")
			}
			if s != "" {
				p.Transport = s
			}
		case "ssh_host_fingerprint":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("ssh_host_fingerprint must be a string")
			}
			p.SSHHostFingerprint = s
		case "remote_grant":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("remote_grant must be a string")
			}
			p.RemoteGrant = s
		case "clipboard":
			b, ok := raw.(bool)
			if !ok {
				return nil, invalidParam("clipboard must be a boolean")
			}
			p.Clipboard = b
		case "requested_fps":
			n, ok := raw.(int64)
			if !ok {
				return nil, invalidParam("requested_fps must be an integer")
			}
			switch n {
			case 15, 30, 60:
				p.RequestedFPS = int(n)
			default:
				return nil, invalidParam("requested_fps must be 15, 30 or 60")
			}
		case "desktop_password":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("desktop_password must be a string")
			}
			p.DesktopPassword = s
		case "certificate_revision", "certificate_id", "files_grant", "mode":
			// Explicitly accepted and ignored legacy/Android fields.
		default:
			return nil, invalidParam("unknown rfb.open parameter")
		}
	}
	if p.TargetID == "" {
		return nil, invalidParam("target_id is required")
	}
	if p.Host == "" {
		return nil, invalidParam("host is required")
	}
	if p.RemoteGrant != "view" && p.RemoteGrant != "control" {
		return nil, invalidParam("remote_grant must be view or control")
	}
	switch p.Transport {
	case "ssh":
		if p.Port != 0 && p.Port != defaultSSHPort {
			return nil, invalidParam("SSH port must be 0 or 22380")
		}
	case "tcp":
		if strings.TrimSpace(p.Host) != "127.0.0.1" || p.Host != "127.0.0.1" {
			return nil, invalidParam("tcp transport only allows host 127.0.0.1")
		}
		if p.Port < 1024 || p.Port > 65535 {
			return nil, invalidParam("tcp port must be within 1024..65535")
		}
	default:
		return nil, invalidParam("unsupported transport")
	}
	return p, nil
}

func invalidParam(msg string) *transport.Error {
	return &transport.Error{Code: transport.CodeInvalidRequest, Message: msg}
}

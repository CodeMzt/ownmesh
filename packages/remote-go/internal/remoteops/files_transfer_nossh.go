//go:build ownmesh_no_ssh

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"context"

	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/transport"
)

type transferState struct{}

type directoryStream struct{}

func (*directoryStream) closeIdle() {}

func (*transferState) close() {}

func extraErrorCode(error) *transport.Error { return nil }

func errSSHNotConfigured() *transport.Error {
	return &transport.Error{Code: rfb.ErrNotConfigured, Message: "real target SSH is not configured in this build"}
}

func (o *ops) filesList(context.Context, *transport.CallContext) (map[string]any, error) {
	return nil, errSSHNotConfigured()
}

func (o *ops) transferUploadBegin(context.Context, *transport.CallContext) (map[string]any, error) {
	return nil, errSSHNotConfigured()
}

func (o *ops) transferUploadResume(context.Context, *transport.CallContext) (map[string]any, error) {
	return nil, errSSHNotConfigured()
}

func (o *ops) transferUploadWrite(context.Context, *transport.CallContext) (map[string]any, error) {
	return nil, errSSHNotConfigured()
}

func (o *ops) transferUploadCommit(context.Context, *transport.CallContext) (map[string]any, error) {
	return nil, errSSHNotConfigured()
}

func (o *ops) transferUploadAbort(context.Context, *transport.CallContext) (map[string]any, error) {
	return nil, errSSHNotConfigured()
}

func (o *ops) transferUploadStatus(context.Context, *transport.CallContext) (map[string]any, error) {
	return nil, errSSHNotConfigured()
}

func (o *ops) transferDownloadBegin(context.Context, *transport.CallContext) (map[string]any, error) {
	return nil, errSSHNotConfigured()
}

func (o *ops) transferDownloadRead(context.Context, *transport.CallContext) (map[string]any, error) {
	return nil, errSSHNotConfigured()
}

func (o *ops) transferDownloadClose(context.Context, *transport.CallContext) (map[string]any, error) {
	return nil, errSSHNotConfigured()
}

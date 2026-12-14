package agent_test

import (
	"io"

	"ownmesh/services/host-agent/internal/transfer"
)

func transferWriteFrame(w io.Writer, typ uint8, payload []byte) error {
	return transfer.WriteFrame(w, typ, payload)
}

func transferReadFrame(r io.Reader) (uint8, []byte, *transfer.ProtoError, bool) {
	return transfer.ReadFrame(r)
}

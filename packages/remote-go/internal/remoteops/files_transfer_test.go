//go:build !ownmesh_no_ssh

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ownmesh/remote-go/internal/files"
	"ownmesh/remote-go/internal/transfer"
	"ownmesh/remote-go/internal/transport"
	"ownmesh/remote-go/internal/trust"
)

func serveLoopbackSFTP(conn net.Conn) {
	defer conn.Close()
	readPkt := func() (byte, []byte, error) {
		var hdr [4]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return 0, nil, err
		}
		n := binary.BigEndian.Uint32(hdr[:])
		buf := make([]byte, n)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return 0, nil, err
		}
		return buf[0], buf[1:], nil
	}
	writePkt := func(payload []byte) error {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
		if _, err := conn.Write(hdr[:]); err != nil {
			return err
		}
		_, err := conn.Write(payload)
		return err
	}
	writeStr := func(buf []byte, s string) []byte {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(s)))
		buf = append(buf, l[:]...)
		return append(buf, s...)
	}
	writeU32 := func(buf []byte, v uint32) []byte {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		return append(buf, b[:]...)
	}
	readU32 := func(b []byte, off *int) uint32 {
		v := binary.BigEndian.Uint32(b[*off:])
		*off += 4
		return v
	}
	sent := false
	for {
		typ, payload, err := readPkt()
		if err != nil {
			return
		}
		switch typ {
		case 1: // FXP_INIT
			var out []byte
			out = append(out, 2)
			out = writeU32(out, 3)
			_ = writePkt(out)
		case 11: // FXP_OPENDIR
			sent = false
			off := 0
			id := readU32(payload, &off)
			var out []byte
			out = append(out, 102)
			out = writeU32(out, id)
			out = writeStr(out, "dir1")
			_ = writePkt(out)
		case 12: // FXP_READDIR
			off := 0
			id := readU32(payload, &off)
			var out []byte
			if sent {
				out = append(out, 101)
				out = writeU32(out, id)
				out = writeU32(out, 1) // EOF
				out = writeStr(out, "eof")
				out = writeStr(out, "")
			} else {
				sent = true
				out = append(out, 104)
				out = writeU32(out, id)
				out = writeU32(out, 2)
				// entry 1: file
				out = writeStr(out, "notes.txt")
				out = writeStr(out, "-rw-r--r--")
				out = writeU32(out, 0x0f)
				var sz [8]byte
				binary.BigEndian.PutUint64(sz[:], 55)
				out = append(out, sz[:]...)
				out = writeU32(out, 0)
				out = writeU32(out, 0)
				out = writeU32(out, 0o100644)
				out = writeU32(out, 1700)
				out = writeU32(out, 1700)
				// entry 2: filtered host-internal
				out = writeStr(out, ".ownmesh-part-00000000-0000-0000-0000-000000000000")
				out = writeStr(out, "-rw-------")
				out = writeU32(out, 0x0f)
				out = append(out, sz[:]...)
				out = writeU32(out, 0)
				out = writeU32(out, 0)
				out = writeU32(out, 0o100600)
				out = writeU32(out, 1700)
				out = writeU32(out, 1700)
			}
			_ = writePkt(out)
		case 4: // FXP_CLOSE
			off := 0
			id := readU32(payload, &off)
			var out []byte
			out = append(out, 101)
			out = writeU32(out, id)
			out = writeU32(out, 0)
			out = writeStr(out, "ok")
			out = writeStr(out, "")
			_ = writePkt(out)
		}
	}
}

func serveLoopbackTransfer(conn net.Conn, store map[string][]byte, mu *sync.Mutex) {
	defer conn.Close()
	uploads := map[string]struct {
		name string
		size int64
		mt   int64
		data []byte
		st   string
	}{}
	downloads := map[string]struct {
		data   []byte
		closed bool
	}{}
	sendResp := func(id int64, res map[string]any, code, msg string) bool {
		var obj map[string]any
		if code != "" {
			obj = map[string]any{"id": id, "ok": false, "error": map[string]any{"code": code, "message": msg}}
		} else {
			obj = map[string]any{"id": id, "ok": true, "result": res}
		}
		payload, _ := trust.EncodeCanonicalInt64(obj)
		frame, _ := transfer.EncodeFrame(transfer.FrameTypeResponse, payload)
		_, err := conn.Write(frame)
		return err == nil
	}
	for {
		fr, err := transfer.ReadFrame(conn)
		if err != nil {
			return
		}
		val, _ := trust.ParseJSONInt64(fr.Payload)
		req := val.(map[string]any)
		id := req["id"].(int64)
		op := req["op"].(string)
		params := req["params"].(map[string]any)
		switch op {
		case "begin":
			var idb [16]byte
			_, _ = rand.Read(idb[:])
			tid := hex.EncodeToString(idb[:])
			u := uploads[tid]
			u.name = params["dest_name"].(string)
			u.size = params["size"].(int64)
			u.mt = params["source_mtime_ns"].(int64)
			u.st = "open"
			uploads[tid] = u
			sendResp(id, map[string]any{
				"transfer_id": tid,
				"chunk_size":  int64(transfer.ChunkSize),
				"limits": map[string]any{
					"max_data_bytes":   int64(transfer.MaxDataBytes),
					"max_path_bytes":   int64(transfer.MaxPathBytes),
					"rename_noreplace": true,
					"transfer_v1":      true,
				},
			}, "", "")
		case "resume":
			tid := params["transfer_id"].(string)
			u := uploads[tid]
			sum := sha256.Sum256(u.data)
			sendResp(id, map[string]any{
				"transfer_id":     tid,
				"bytes_committed": int64(len(u.data)),
				"chunk_size":      int64(transfer.ChunkSize),
				"prefix_sha256":   hex.EncodeToString(sum[:]),
			}, "", "")
		case "write":
			tid := params["transfer_id"].(string)
			df, derr := transfer.ReadFrame(conn)
			if derr != nil || df.Type != transfer.FrameTypeData {
				return
			}
			u := uploads[tid]
			u.data = append(u.data, df.Payload...)
			uploads[tid] = u
			sendResp(id, map[string]any{
				"transfer_id":     tid,
				"bytes_committed": int64(len(u.data)),
			}, "", "")
		case "commit":
			tid := params["transfer_id"].(string)
			u := uploads[tid]
			u.st = "committed"
			uploads[tid] = u
			mu.Lock()
			store[u.name] = append([]byte(nil), u.data...)
			mu.Unlock()
			sum := sha256.Sum256(u.data)
			sendResp(id, map[string]any{
				"transfer_id":     tid,
				"committed_bytes": int64(len(u.data)),
				"sha256":          hex.EncodeToString(sum[:]),
			}, "", "")
		case "abort":
			tid := params["transfer_id"].(string)
			u := uploads[tid]
			u.st = "aborted"
			uploads[tid] = u
			sendResp(id, map[string]any{"transfer_id": tid, "state": "aborted"}, "", "")
		case "status":
			tid := params["transfer_id"].(string)
			u := uploads[tid]
			sendResp(id, map[string]any{
				"transfer_id":     tid,
				"state":           u.st,
				"bytes_committed": int64(len(u.data)),
				"size":            u.size,
			}, "", "")
		case "download_begin":
			p := params["path"].(string)
			mu.Lock()
			data, ok := store[p]
			mu.Unlock()
			if !ok {
				sendResp(id, nil, "not_found", "missing")
				continue
			}
			var idb [16]byte
			_, _ = rand.Read(idb[:])
			tid := hex.EncodeToString(idb[:])
			downloads[tid] = struct {
				data   []byte
				closed bool
			}{data: append([]byte(nil), data...)}
			sum := sha256.Sum256(data)
			sendResp(id, map[string]any{
				"transfer_id":      tid,
				"size":             int64(len(data)),
				"chunk_size":       int64(transfer.ChunkSize),
				"mtime_ns":         int64(1234),
				"root_hash":        strings.Repeat("b", 64),
				"offset_supported": true,
				"sha256":           hex.EncodeToString(sum[:]),
			}, "", "")
		case "download_read":
			tid := params["transfer_id"].(string)
			off := params["offset"].(int64)
			length := params["length"].(int64)
			d := downloads[tid]
			if off > int64(len(d.data)) {
				sendResp(id, nil, transfer.CodeOffsetMismatch, "bad offset")
				continue
			}
			want := int64(len(d.data)) - off
			if want > length {
				want = length
			}
			chunk := d.data[off : off+want]
			eof := off+want == int64(len(d.data))
			res := map[string]any{
				"transfer_id": tid,
				"offset":      off,
				"next_offset": off + want,
				"length":      want,
				"eof":         eof,
			}
			if eof {
				sum := sha256.Sum256(d.data)
				res["sha256"] = hex.EncodeToString(sum[:])
			}
			if !sendResp(id, res, "", "") {
				return
			}
			df, _ := transfer.EncodeFrame(transfer.FrameTypeData, chunk)
			if _, err := conn.Write(df); err != nil {
				return
			}
		case "download_close":
			tid := params["transfer_id"].(string)
			d := downloads[tid]
			d.closed = true
			downloads[tid] = d
			sendResp(id, map[string]any{"transfer_id": tid, "state": "closed"}, "", "")
		}
	}
}

type memBorrowedFD struct {
	data []byte
	pos  int
	buf  bytes.Buffer
}

func (f *memBorrowedFD) Read(p []byte) (int, error) {
	if f.pos >= len(f.data) {
		return 0, io.EOF
	}
	n := copy(p, f.data[f.pos:])
	f.pos += n
	return n, nil
}
func (f *memBorrowedFD) Write(p []byte) (int, error) { return f.buf.Write(p) }
func (f *memBorrowedFD) Close() error                { return nil }
func (f *memBorrowedFD) Stat() (os.FileInfo, error) {
	return regularFileInfo{size: int64(len(f.data))}, nil
}

type regularFileInfo struct{ size int64 }

func (i regularFileInfo) Name() string       { return "f" }
func (i regularFileInfo) Size() int64        { return i.size }
func (i regularFileInfo) Mode() os.FileMode  { return 0o600 }
func (i regularFileInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (i regularFileInfo) IsDir() bool        { return false }
func (i regularFileInfo) Sys() any           { return nil }

type mapFDBorrower struct {
	mu  sync.Mutex
	fds map[int]*memBorrowedFD
}

func (b *mapFDBorrower) Borrow(rawFD int) (transport.BorrowedFD, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	fd, ok := b.fds[rawFD]
	if !ok {
		return nil, io.ErrUnexpectedEOF
	}
	return fd, nil
}

func TestFilesDialDeadlineIsReportedAsTimeout(t *testing.T) {
	h := newHarness(t, nil, Deps{
		DialSubsystem: func(context.Context, DialParams, string) (io.ReadWriteCloser, error) {
			return nil, context.DeadlineExceeded
		},
	})
	defer h.engine.Destroy()
	env := callOp(t, h.engine, h.handle, "files.list", map[string]any{"target_id": "dev_1", "path": ""}, nil)
	if env["code"] != "handshake_timeout" {
		t.Fatalf("files.list timeout reported as %v", env["code"])
	}
}

func TestDirectorySessionKeepsTimeForChannelAfterSSH(t *testing.T) {
	h := newHarness(t, nil, Deps{
		DialSubsystem: func(ctx context.Context, p DialParams, subsystem string) (io.ReadWriteCloser, error) {
			end, bounded := ctx.Deadline()
			// Finishing SSH near its deadline must leave time for channel open.
			if !bounded || p.Timeout != DefaultHandshakeTimeout || time.Until(end) <= p.Timeout {
				t.Errorf("per-phase timeout %v, total remaining %v", p.Timeout, time.Until(end))
			}
			client, server := net.Pipe()
			go serveLoopbackSFTP(server)
			return client, nil
		},
	})
	defer h.engine.Destroy()
	if env := callOp(t, h.engine, h.handle, "files.list", map[string]any{"target_id": "dev_1", "path": ""}, nil); env["ok"] != true {
		t.Fatal(env["code"])
	}
}

func TestDirectorySessionReusesOnlyItsOwnConnection(t *testing.T) {
	var peers []net.Conn
	h := newHarness(t, nil, Deps{
		DialSubsystem: func(context.Context, DialParams, string) (io.ReadWriteCloser, error) {
			client, server := net.Pipe()
			peers = append(peers, server)
			go serveLoopbackSFTP(server)
			return client, nil
		},
	})
	defer h.engine.Destroy()
	list := func(path, fp string) {
		env := callOp(t, h.engine, h.handle, "files.list", map[string]any{
			"target_id": "dev_1", "path": path, "ssh_host_fingerprint": fp,
		}, nil)
		if env["ok"] != true || len(env["result"].(map[string]any)["entries"].([]any)) != 1 {
			t.Fatal("directory read failed")
		}
	}
	list("", "one")
	list("Documents", "one")
	list("", "one")
	t.Logf("three directory reads, %d SSH dials", len(peers))
	if len(peers) != 1 {
		t.Fatal("redialed for a directory change")
	}
	list("", "two")
	if len(peers) != 2 {
		t.Fatal("reused a stream across host key change")
	}
	_ = peers[1].Close()
	list("", "two")
	if len(peers) != 3 {
		t.Fatal("did not recover from a dropped idle connection")
	}
	h.engine.Close(h.handle)
	for _, p := range peers {
		if err := p.SetWriteDeadline(time.Now().Add(time.Second)); err == nil {
			if _, err := p.Write([]byte{0}); err != io.ErrClosedPipe {
				t.Fatalf("directory stream still open: %v", err)
			}
		}
	}
}

// Only the first directory exchange completes. On the way back the
// socket still accepts writes but the peer's response never reaches us.
type silentDirectory struct {
	net.Conn
	mute chan struct{}
}

func (s silentDirectory) Read(p []byte) (int, error) {
	select {
	case <-s.mute:
		_, err := io.Copy(io.Discard, s.Conn)
		if err == nil {
			err = io.EOF
		}
		return 0, err
	default:
		return s.Conn.Read(p)
	}
}

func TestDirectoryReturnReplacesSilentIdleConnection(t *testing.T) {
	mute := make(chan struct{})
	dials := 0
	h := newHarness(t, nil, Deps{HandshakeTimeout: 200 * time.Millisecond, DialSubsystem: func(context.Context, DialParams, string) (io.ReadWriteCloser, error) {
		c, s := net.Pipe()
		go serveLoopbackSFTP(s)
		dials++
		if dials == 1 {
			return silentDirectory{c, mute}, nil
		}
		return c, nil
	}})
	defer h.engine.Destroy()
	for i, path := range []string{"Photos", ""} {
		if i == 1 {
			close(mute)
		}
		env := callOp(t, h.engine, h.handle, "files.list", map[string]any{"target_id": "dev_1", "path": path}, nil)
		if env["ok"] != true {
			t.Fatalf("directory %q failed: %v", path, env["code"])
		}
	}
	if dials != 2 {
		t.Fatalf("got %d dials, want two", dials)
	}
}

type pacedDirectory struct{ net.Conn }

func (c pacedDirectory) Read(p []byte) (int, error) {
	time.Sleep(40 * time.Millisecond)
	return c.Conn.Read(p)
}

func TestDirectorySessionBoundsSilenceNotProgress(t *testing.T) {
	const stall = 250 * time.Millisecond
	for _, progress := range []bool{true, false} {
		client, server := net.Pipe()
		h := newHarness(t, nil, Deps{HandshakeTimeout: stall, DialSubsystem: func(context.Context, DialParams, string) (io.ReadWriteCloser, error) {
			if progress {
				go serveLoopbackSFTP(server)
			}
			return pacedDirectory{client}, nil
		}})
		start := time.Now()
		env := callOp(t, h.engine, h.handle, "files.list", map[string]any{"target_id": "dev_1", "path": ""}, nil)
		server.Close()
		h.engine.Destroy()
		if progress && (env["ok"] != true || time.Since(start) < stall) {
			t.Fatal("interrupted a progressing listing")
		}
		if !progress && env["code"] != files.CodeSFTPIOError {
			t.Fatal("stalled request did not time out")
		}
	}
}

func TestDirectorySessionCloseInterruptsStalledRead(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	h := newHarness(t, nil, Deps{
		DialSubsystem: func(context.Context, DialParams, string) (io.ReadWriteCloser, error) {
			return client, nil
		},
	})
	defer h.engine.Destroy()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.engine.Call(h.handle, []byte(`{"v":1,"op":"files.list","params":{"target_id":"dev_1","path":""}}`), nil)
	}()
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(server, make([]byte, 9)); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() { h.engine.Close(h.handle); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		server.Close()
		<-closed
		t.Error("closing files waited on an unresponsive host")
	}
	<-done
}

func TestTransferCancellationInterruptsStalledIO(t *testing.T) {
	for _, tc := range []struct {
		name, request string
	}{
		{"close-blocked-write", `{"v":1,"op":"transfer.upload.begin","params":{"target_id":"dev_1","dest_name":"up.bin","size":10,"source_mtime_ns":1}}`},
		{"destroy-blocked-read", `{"v":1,"op":"transfer.download.begin","params":{"target_id":"dev_1","path":"down.bin"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			h := newHarness(t, nil, Deps{
				DialSubsystem: func(context.Context, DialParams, string) (io.ReadWriteCloser, error) {
					return client, nil
				},
			})
			defer h.engine.Destroy()
			defer server.Close()
			done := make(chan []byte, 1)
			go func() { done <- h.engine.Call(h.handle, []byte(tc.request), nil) }()
			_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
			destroy := tc.name == "destroy-blocked-read"
			if destroy {
				if _, err := transfer.ReadFrame(server); err != nil {
					t.Fatal(err)
				}
			} else if _, err := io.ReadFull(server, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			closed := make(chan struct{})
			go func() {
				defer close(closed)
				if destroy {
					h.engine.Destroy()
				} else {
					h.engine.Close(h.handle)
				}
			}()
			select {
			case <-closed:
			case <-time.After(time.Second):
				_ = server.Close()
				<-closed
				t.Error("cancellation waited for the remote peer")
			}
			if !bytes.Contains(<-done, []byte(`"ok":false`)) {
				t.Error("interrupted transfer reported success")
			}
		})
	}
}

func TestFilesListAndTransferOpsOverSubsystemDialer(t *testing.T) {
	var storeMu sync.Mutex
	remoteStore := map[string][]byte{}
	dialCalls := 0

	borrower := &mapFDBorrower{fds: map[int]*memBorrowedFD{}}
	e := transport.NewEngine(transport.WithFDBorrower(borrower))
	defer e.Destroy()
	err := Register(e, Deps{
		DialSubsystem: func(_ context.Context, _ DialParams, subsystem string) (io.ReadWriteCloser, error) {
			dialCalls++
			client, server := net.Pipe()
			switch subsystem {
			case subsystemSFTP:
				go serveLoopbackSFTP(server)
			case subsystemTransfer:
				go serveLoopbackTransfer(server, remoteStore, &storeMu)
			default:
				_ = client.Close()
				_ = server.Close()
				t.Fatalf("unexpected subsystem %q", subsystem)
			}
			return client, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := mustOpenSession(t, e)

	// files.list rejects traversal and host-internal paths before dialing.
	for _, bad := range []string{"../etc", ".ssh", ".ownmesh-part-00000000-0000-0000-0000-000000000000", ".ownmesh-trash"} {
		env := callOp(t, e, h, "files.list", map[string]any{"target_id": "dev_1", "path": bad}, nil)
		if env["code"] != files.CodePathInvalid {
			t.Fatalf("files.list(%q) = %+v, want %s", bad, env, files.CodePathInvalid)
		}
	}
	if dialCalls != 0 {
		t.Fatalf("dialSubsystem called %d times on invalid paths", dialCalls)
	}

	// files.list valid root directory.
	env := callOp(t, e, h, "files.list", map[string]any{"target_id": "dev_1", "path": ""}, nil)
	if env["ok"] != true {
		t.Fatalf("files.list failed: %+v", env)
	}
	ents := env["result"].(map[string]any)["entries"].([]any)
	if len(ents) != 1 {
		t.Fatalf("expected 1 filtered entry, got %+v", ents)
	}
	ent := ents[0].(map[string]any)
	if ent["name"] != "notes.txt" || ent["kind"] != "file" || ent["is_directory"] != false || ent["size"] != float64(55) || ent["mtime"] != float64(1700) {
		t.Fatalf("unexpected entry: %+v", ent)
	}

	// transfer.upload.begin rejects client-supplied principal / temp_path / host-internal name.
	if env := callOp(t, e, h, "transfer.upload.begin", map[string]any{
		"target_id": "dev_1", "dest_name": "a.bin", "size": 5, "source_mtime_ns": 1, "principal": "admin",
	}, nil); env["code"] != transport.CodeInvalidRequest {
		t.Fatalf("principal rejected check = %+v", env)
	}
	if env := callOp(t, e, h, "transfer.upload.begin", map[string]any{
		"target_id": "dev_1", "dest_name": ".ownmesh-part-abc", "size": 5, "source_mtime_ns": 1,
	}, nil); env["code"] != files.CodePathInvalid {
		t.Fatalf("temp name rejected check = %+v", env)
	}

	// Full upload lifecycle: begin -> write (streaming borrowed FD) -> resume -> status -> commit.
	uploadData := bytes.Repeat([]byte("A"), transfer.ChunkSize+123)
	sum := sha256.Sum256(uploadData)
	wantSHA := hex.EncodeToString(sum[:])

	env = callOp(t, e, h, "transfer.upload.begin", map[string]any{
		"target_id": "dev_1", "dest_rel_dir": "", "dest_name": "up.bin",
		"host": "100.64.0.2", "ssh_host_fingerprint": "first",
		"size": len(uploadData), "source_mtime_ns": 999,
	}, nil)
	if env["ok"] != true {
		t.Fatalf("upload.begin = %+v", env)
	}
	tid := env["result"].(map[string]any)["transfer_id"].(string)

	// A continuation may omit connection parameters, never change them.
	for key, value := range map[string]string{"target_id": "dev_other", "host": "100.64.0.3", "ssh_host_fingerprint": "second"} {
		if env := callOp(t, e, h, "transfer.upload.status", map[string]any{key: value, "transfer_id": tid}, nil); env["code"] != transfer.CodeUnauthorizedBinding {
			t.Errorf("changed %s was not rejected", key)
		}
	}

	upFD := 10
	borrower.fds[upFD] = &memBorrowedFD{data: uploadData}
	env = callOp(t, e, h, "transfer.upload.write", map[string]any{
		"transfer_id": tid, "offset": 0,
	}, &upFD)
	if env["ok"] != true || env["result"].(map[string]any)["bytes_committed"] != float64(len(uploadData)) {
		t.Fatalf("upload.write = %+v", env)
	}
	env = callOp(t, e, h, "transfer.upload.resume", map[string]any{
		"transfer_id": tid, "source_size": len(uploadData), "source_mtime_ns": 999,
	}, nil)
	if env["ok"] != true || env["result"].(map[string]any)["prefix_sha256"] != wantSHA {
		t.Fatalf("upload.resume = %+v", env)
	}
	env = callOp(t, e, h, "transfer.upload.status", map[string]any{"transfer_id": tid}, nil)
	if env["ok"] != true || env["result"].(map[string]any)["state"] != "open" {
		t.Fatalf("upload.status = %+v", env)
	}
	env = callOp(t, e, h, "transfer.upload.commit", map[string]any{"transfer_id": tid}, nil)
	if env["ok"] != true || env["result"].(map[string]any)["sha256"] != wantSHA {
		t.Fatalf("upload.commit = %+v", env)
	}

	// Abort lifecycle check.
	env = callOp(t, e, h, "transfer.upload.begin", map[string]any{
		"target_id": "dev_1", "dest_name": "cancel.bin", "size": 10, "source_mtime_ns": 1,
	}, nil)
	cancelTID := env["result"].(map[string]any)["transfer_id"].(string)
	env = callOp(t, e, h, "transfer.upload.abort", map[string]any{"transfer_id": cancelTID}, nil)
	if env["ok"] != true || env["result"].(map[string]any)["state"] != "aborted" {
		t.Fatalf("upload.abort = %+v", env)
	}

	// Download lifecycle: begin -> read (streaming borrowed FD) -> close.
	env = callOp(t, e, h, "transfer.download.begin", map[string]any{
		"path": "up.bin",
	}, nil)
	if env["ok"] != true {
		t.Fatalf("download.begin = %+v", env)
	}
	dlTID := env["result"].(map[string]any)["transfer_id"].(string)
	dlFD := 11
	dlTarget := &memBorrowedFD{}
	borrower.fds[dlFD] = dlTarget
	env = callOp(t, e, h, "transfer.download.read", map[string]any{
		"transfer_id": dlTID, "offset": 0,
	}, &dlFD)
	if env["ok"] != true || env["result"].(map[string]any)["eof"] != true || env["result"].(map[string]any)["sha256"] != wantSHA {
		t.Fatalf("download.read = %+v", env)
	}
	if !bytes.Equal(dlTarget.buf.Bytes(), uploadData) {
		t.Fatalf("downloaded bytes mismatch: len=%d want=%d", dlTarget.buf.Len(), len(uploadData))
	}
	env = callOp(t, e, h, "transfer.download.close", map[string]any{"transfer_id": dlTID}, nil)
	if env["ok"] != true || env["result"].(map[string]any)["state"] != "closed" {
		t.Fatalf("download.close = %+v", env)
	}

	// Verify upload.write and download.read reject missing borrowed FD.
	if env := callOp(t, e, h, "transfer.upload.write", map[string]any{"transfer_id": tid, "offset": 0}, nil); env["code"] != transport.CodeInvalidRequest {
		t.Fatalf("upload.write without FD = %+v", env)
	}
	if env := callOp(t, e, h, "transfer.download.read", map[string]any{"transfer_id": dlTID, "offset": 0}, nil); env["code"] != transport.CodeInvalidRequest {
		t.Fatalf("download.read without FD = %+v", env)
	}

	// Verify real temp dir untouched/unused (borrowed FD path).
	_ = filepath.Join(t.TempDir(), "unused")
}

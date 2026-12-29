// SPDX-License-Identifier: GPL-3.0-or-later

//go:build openharmony && ownmesh_huks && cgo

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"testing"

	"ownmesh/remote-go/internal/transfer"
	"ownmesh/remote-go/pkg/remote"
)

// A scripted subsystem exercises the actual transfer codec, session handlers
// and OS descriptor borrowing, without opening a socket or using a device key.
type fileTestStream struct {
	in, out bytes.Buffer
	closed  bool
}

func (s *fileTestStream) Read(p []byte) (int, error)  { return s.in.Read(p) }
func (s *fileTestStream) Write(p []byte) (int, error) { return s.out.Write(p) }
func (s *fileTestStream) Close() error                { s.closed = true; return nil }

func TestFileTransfer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		upload bool
		size   int
		want   string
	}{
		{"upload", true, transferChunk + 29, ""},
		{"download", false, transferChunk + 29, ""},
		{"empty upload", true, 0, ""},
		{"empty download", false, 0, ""},
		{"cancel upload", true, transferChunk + 1, "cancelled"},
		{"cancel download", false, transferChunk + 1, "cancelled"},
		{"bad upload checksum", true, 11, "digest_mismatch"},
		{"bad download checksum", false, 11, "digest_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, err := os.CreateTemp(t.TempDir(), "transfer")
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			data := make([]byte, tc.size)
			for i := range data {
				data[i] = byte(i % 251)
			}
			sum := fmt.Sprintf("%x", sha256.Sum256(data))
			if tc.want == "digest_mismatch" {
				sum = fmt.Sprintf("%064d", 0)
			}

			stream := &fileTestStream{}
			const id = "transfer_test_012345"
			counter := 0
			frame := func(kind byte, raw []byte) {
				b, err := transfer.EncodeFrame(kind, raw)
				if err != nil {
					t.Fatal(err)
				}
				stream.in.Write(b)
			}
			reply := func(format string, args ...any) {
				counter++
				raw := fmt.Sprintf(`{"id":%d,"ok":true,"result":{"transfer_id":"%s",%s}}`, counter, id, fmt.Sprintf(format, args...))
				frame(transfer.FrameTypeResponse, []byte(raw))
			}
			request := `{"target_id":"test","path":"file"}`
			if tc.upload {
				request = `{"target_id":"test","dest_rel_dir":"","dest_name":"file"}`
				if _, err := file.Write(data); err != nil {
					t.Fatal(err)
				}
				reply(`"chunk_size":65536,"limits":{"max_data_bytes":65536,"max_path_bytes":2048,"rename_noreplace":true,"transfer_v1":true}`)
			} else {
				reply(`"chunk_size":65536,"size":%d,"mtime_ns":1,"root_hash":"root","offset_supported":true`, len(data))
			}
			cancel := tc.want == "cancelled"
			for off := 0; off < len(data) || (!tc.upload && off == 0); off += transferChunk {
				end := min(len(data), off+transferChunk)
				if tc.upload {
					reply(`"bytes_committed":%d`, end)
				} else {
					reply(`"offset":%d,"next_offset":%d,"length":%d,"eof":%t,"sha256":"%s"`, off, end, end-off, end == len(data), sum)
					frame(transfer.FrameTypeData, data[off:end])
				}
				if cancel {
					break
				}
			}
			lastOp := "download_close"
			if !tc.upload {
				reply(`"state":"closed"`)
			} else if cancel {
				lastOp = "abort"
				reply(`"state":"aborted"`)
			} else {
				lastOp = "commit"
				reply(`"committed_bytes":%d,"sha256":"%s"`, len(data), sum)
			}

			eng := remote.NewEngine()
			err = remote.RegisterRemoteOps(eng, remote.RFBDeps{
				DialSubsystem: func(_ context.Context, p remote.RFBDialParams, name string) (io.ReadWriteCloser, error) {
					if name != "ownmesh-transfer" || p.TargetID != "test" {
						return nil, fmt.Errorf("wrong target")
					}
					return stream, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			checks := 0
			payload, code := runFileTransfer(eng, file, []byte(request), tc.upload, func(bool) bool {
				checks++
				return !cancel || checks < 3
			})
			if code != tc.want || !stream.closed {
				t.Fatalf("got code=%q closed=%v", code, stream.closed)
			}
			if code == "" && !bytes.Contains([]byte(payload), []byte(sum)) {
				t.Fatalf("missing digest %q", payload)
			}
			var sent bytes.Buffer
			var control struct {
				Op string `json:"op"`
			}
			for stream.out.Len() > 0 {
				f, err := transfer.ReadFrame(&stream.out)
				if err != nil {
					t.Fatal(err)
				}
				if f.Type == transfer.FrameTypeData {
					sent.Write(f.Payload)
				} else if err := json.Unmarshal(f.Payload, &control); err != nil {
					t.Fatal(err)
				}
			}
			if control.Op != lastOp {
				t.Fatalf("last op=%q, want %q", control.Op, lastOp)
			}
			got, err := os.ReadFile(file.Name())
			if err != nil {
				t.Fatal(err)
			}
			if tc.upload && !cancel && !bytes.Equal(sent.Bytes(), data) {
				t.Fatal("wrong uploaded content")
			}
			if !tc.upload && code != "" {
				data = nil
			}
			if !bytes.Equal(got, data) {
				t.Fatalf("wrong local content, %d bytes", len(got))
			}
		})
	}
}

func TestFileTransferRejectsExistingDestination(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "existing")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("keep"); err != nil {
		t.Fatal(err)
	}
	_, code := runFileTransfer(remote.NewEngine(), f, []byte(`{"path":"file"}`), false, func(bool) bool { return true })
	if stat, err := f.Stat(); code != "destination_exists" || err != nil || stat.Size() != 4 {
		t.Fatalf("existing file changed: %q", code)
	}
}

// The generic fd.hash operation stops at 64 MiB. Exercise a larger sparse
// source with a bounded-memory sink so this test does not require a large heap.
func TestFileTransferBeyondFDHashLimit(t *testing.T) {
	const size int64 = 64<<20 + 17
	file, err := os.CreateTemp(t.TempDir(), "large")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := file.Truncate(size); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte{0x7b}, size-1); err != nil {
		t.Fatal(err)
	}
	eng := remote.NewEngine()
	sink := sha256.New()
	var total int64
	for _, op := range []string{"begin", "write", "commit"} {
		if err := eng.RegisterOp("transfer.upload."+op, func(_ context.Context, call *remote.CallContext) (map[string]any, error) {
			out := map[string]any{"transfer_id": "test_large_012345"}
			switch op {
			case "write":
				n, err := io.CopyN(sink, call.FD, call.Params["length"].(int64))
				if err != nil {
					return nil, err
				}
				total += n
				out["bytes_committed"] = total
			case "commit":
				out["committed_bytes"] = total
				out["sha256"] = fmt.Sprintf("%x", sink.Sum(nil))
			}
			return out, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	_, code := runFileTransfer(eng, file, []byte(`{"dest_name":"large"}`), true, func(bool) bool { return true })
	if code != "" || total != size {
		t.Fatalf("got code=%q, bytes=%d", code, total)
	}
}

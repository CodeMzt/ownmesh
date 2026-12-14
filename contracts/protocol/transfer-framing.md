# `ownmesh-transfer` v1 — framed binary RPC

The design requires host-owned uploads/commit work over an allowlisted SSH subsystem
`ownmesh-transfer` with operations `begin`, `resume`, `write`, `commit`, `abort`, and
`status` (03 §7.2, §7.5; 02 §7.6). The design does not fix a byte-level frame layout, so
this document defines the minimal M0 layout. It is versioned as
`protocols.ownmesh_transfer.version = "v1"` in `contracts/version.json` and its limits are
frozen in [`limits.json`](limits.json).

## Frame layout

All integers are unsigned big-endian. A frame is an 8-byte header followed by
`payload_length` payload bytes:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       payload_length (u32)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   version=1   |  frame_type   |        reserved (=0)          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         payload ...                           |
```

- `payload_length` counts only the payload bytes after the header.
- `version` MUST be `1`; any other value is `unsupported_version`.
- `frame_type`: `1` = request (control JSON), `2` = response (control JSON), `3` = data.
- `reserved` MUST be zero; non-zero is `invalid_request`.
- Maximum payload: control JSON frames **16384 bytes**, data frames **65536 bytes**
  (`frame_too_large`). Larger writes are split into 65536-byte chunks.
- Payloads are not padded. There are no continuation frames.

A control JSON payload is a UTF-8 JSON object encoded with the canonical JSON rules in
[`README.md`](README.md), with no unknown fields:

```json
{"id": 1, "op": "begin", "params": {"chunk_size": 65536, "dest_name": "report.pdf", "dest_rel_dir": "Documents", "size": 1048576, "source_mtime_ns": 1767225600000000000}}
{"id": 1, "ok": true, "result": {"chunk_size": 65536, "limits": {"max_data_bytes": 65536, "max_path_bytes": 2048, "rename_noreplace": true, "transfer_v1": true}, "transfer_id": "6f1c0a9e4b2d47d8a3e5c7b9d1f30214"}}
{"id": 1, "ok": false, "error": {"code": "destination_exists", "message": "destination already exists"}}
```

- `id` starts at 1 per subsystem channel and strictly increases by 1 per request.
- One request is outstanding at a time; the host answers in order. Requests are
  idempotent only where stated (`status`, `abort` on an already-aborted record); a replayed
  `commit`/`abort` for a closed record is `replay_rejected`.
- The `principal` named in 03 §7.2 is **not** a wire parameter: the host binds every
  transfer to the authenticated SSH principal/device and its current verified signed policy
  lease. Client-supplied principals are never accepted.
- `write` is the only request followed by data: the client sends the `write` request frame,
  then exactly one data frame (`frame_type = 3`) carrying exactly `params.length` bytes,
  then waits for the response. `length` is 1–65536 and the data payload length MUST equal
  it. Other operations never send data frames.

## Operations

| `op` | `params` | `result` |
|---|---|---|
| `begin` | `{dest_rel_dir, dest_name, size, source_mtime_ns, chunk_size}` | `{transfer_id, chunk_size, limits:{max_data_bytes, max_path_bytes, rename_noreplace, transfer_v1}}` |
| `resume` | `{transfer_id, source_size, source_mtime_ns}` | `{transfer_id, bytes_committed, chunk_size, prefix_sha256}` |
| `write` | `{transfer_id, offset, length}` + one data frame | `{transfer_id, bytes_committed}` |
| `commit` | `{transfer_id}` | `{transfer_id, committed_bytes, sha256}` |
| `abort` | `{transfer_id}` | `{transfer_id, state:"aborted"}` |
| `status` | `{transfer_id}` | `{transfer_id, state:"open"\|"committed"\|"aborted"\|"expired", bytes_committed, size}` |

- `begin`: validates the relative destination path under the managed account root, requires
  an active `files=write` grant and verified lease, allocates an opaque 128-bit random
  `transfer_id` and a host-owned temp basename `.ownmesh-part-<uuid>` in the destination
  directory (`0600`, exclusive create), and persists a minimal host transfer record
  (`transfer_id`, principal/device binding, account, root hash, destination, temp basename,
  source metadata, expiry, state). `chunk_size` MUST equal 65536. The client never names a
  temp or trash path. No-overwrite: an existing destination fails with `destination_exists`.
- `resume`: accepted only from the same authenticated principal/device binding, root, and
  destination. Any other principal, device, root, temp, or transfer id fails closed with
  `unauthorized_binding` / `transfer_not_found` and no oracle.
- `write`: `offset` MUST equal the host-observed committed length; otherwise
  `offset_mismatch`. Data beyond `size` is `size_exceeded`.
- `commit`: host closes the temp, performs SHA-256 readback verification, re-checks source
  size/mtime, fsyncs where supported, and atomically renames with no-replace semantics.
  A concurrent destination or verification failure leaves the destination untouched and
  removes the temp. `commit` is single-use.
- `abort`: removes the temp and closes the record; it wins over a racing `commit` and the
  host MUST NOT rename after a successful abort.
- Legacy stock `sftp-server` endpoints do not implement this subsystem and advertise
  `transfer_v1=false` / `rename_noreplace=false`; their UI is read-only degraded mode.

Host transfer records move atomically `open → committed | aborted | expired`. Expired,
aborted, or committed records reject further `write`/`commit` with `invalid_state`.
The resume-journal schema shared by clients is
[`transfer-journal.schema.json`](transfer-journal.schema.json).

## Limits and stable error codes

- Fixed chunk size and maximum data payload: **65536 bytes**; journal chunk size 65536.
- Relative paths only, ≤ 2048 bytes, each segment ≤ 240 bytes; no symlinks/reparse points,
  hidden `.ownmesh-part-*` / `.ownmesh-trash*` names, or Windows-invalid names.
- Stable error `code` values: `invalid_request`, `unsupported_version`, `frame_too_large`,
  `unexpected_frame`, `frame_sequence_error`, `unknown_op`, `invalid_params`,
  `unauthorized_binding`, `transfer_not_found`, `invalid_state`, `offset_mismatch`,
  `size_exceeded`, `chunk_size_unsupported`, `source_changed`, `destination_exists`,
  `digest_mismatch`, `path_invalid`, `directory_copy_unsupported`, `no_space`, `io_error`,
  `replay_rejected`.

package stats

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// PushMessage is one NDJSON line of the optional auxiliary proxy-stats.sock
// protocol. egress-ctl hosts the socket (0660, peer UID 10002) and accepts:
//
//	{"type":"stats","protocol":"hy2","sample":{"at":...,"clock":...,"generation":"...","counters":{"hy2":{...}}}}
//	{"type":"stats","protocol":"socks","sample":{"at":...,"clock":...,"generation":"...","counters":{"socks":{...}}}}
//
// The primary stats path is egress-ctl polling the proxy loopback APIs; this
// socket is an optional auxiliary channel and is not required for metrics.
type PushMessage struct {
	Type     string  `json:"type"`     // must be "stats"
	Protocol string  `json:"protocol"` // "hy2" | "socks"
	Sample   *Sample `json:"sample"`
}

// MaxPushLineBytes bounds a single NDJSON line on proxy-stats.sock.
const MaxPushLineBytes = 1 << 20

// EncodePushMessage marshals a push message as one JSON line (with '\n').
func EncodePushMessage(msg PushMessage) ([]byte, error) {
	if err := validatePushMessage(&msg, MaxCounterKeys); err != nil {
		return nil, err
	}
	data, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	if len(data)+1 > MaxPushLineBytes {
		return nil, fmt.Errorf("stats: push message exceeds %d bytes", MaxPushLineBytes)
	}
	return append(data, '\n'), nil
}

func validatePushMessage(msg *PushMessage, maxKeys int) error {
	if msg.Type != "stats" {
		return fmt.Errorf("stats: unsupported message type %q", msg.Type)
	}
	if msg.Protocol != ProtoHY2 && msg.Protocol != ProtoSocks {
		return fmt.Errorf("stats: unsupported protocol %q", msg.Protocol)
	}
	if msg.Sample == nil {
		return errors.New("stats: missing sample")
	}
	if msg.Sample.At <= 0 {
		return errors.New("stats: sample.at must be positive")
	}
	if len(msg.Sample.Generation) > 128 {
		return errors.New("stats: sample.generation too long")
	}
	total := len(msg.Sample.Counters.HY2) + len(msg.Sample.Counters.Socks)
	if total > maxKeys {
		return fmt.Errorf("stats: too many counters (%d)", total)
	}
	return nil
}

// AuxStore keeps the latest auxiliary sample pushed per protocol.
type AuxStore struct {
	mu        sync.Mutex
	latest    map[string]Sample
	updates   uint64
	byProtocol map[string]uint64
}

// NewAuxStore returns an empty auxiliary store.
func NewAuxStore() *AuxStore {
	return &AuxStore{latest: map[string]Sample{}, byProtocol: map[string]uint64{}}
}

// ProtocolUpdates returns accepted message counts per protocol.
func (a *AuxStore) ProtocolUpdates() map[string]uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[string]uint64, len(a.byProtocol))
	for k, v := range a.byProtocol {
		out[k] = v
	}
	return out
}

// Apply validates and stores msg.
func (a *AuxStore) Apply(msg PushMessage) error {
	if err := validatePushMessage(&msg, MaxCounterKeys); err != nil {
		return err
	}
	cp := *msg.Sample
	cp.Counters = msg.Sample.Counters.Clone()
	a.mu.Lock()
	defer a.mu.Unlock()
	if prev, ok := a.latest[msg.Protocol]; ok && cp.At < prev.At {
		return fmt.Errorf("stats: stale sample.at %d < %d", cp.At, prev.At)
	}
	a.latest[msg.Protocol] = cp
	a.updates++
	a.byProtocol[msg.Protocol]++
	return nil
}

// Updates returns how many messages were accepted.
func (a *AuxStore) Updates() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.updates
}

// Counters returns the merged counters from all auxiliary samples.
func (a *AuxStore) Counters() Counters {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out Counters
	for proto, s := range a.latest {
		switch proto {
		case ProtoHY2:
			out.HY2 = s.Counters.Clone().HY2
		case ProtoSocks:
			out.Socks = s.Counters.Clone().Socks
		}
	}
	return out
}

// ReadPushLines reads NDJSON push messages from r and applies each to store
// until EOF or an error. Lines larger than MaxPushLineBytes are rejected.
func ReadPushLines(r io.Reader, store *AuxStore) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), MaxPushLineBytes)
	accepted := 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var msg PushMessage
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&msg); err != nil {
			return accepted, fmt.Errorf("stats: invalid push line: %w", err)
		}
		if err := store.Apply(msg); err != nil {
			return accepted, err
		}
		accepted++
	}
	if err := sc.Err(); err != nil {
		return accepted, fmt.Errorf("stats: read push stream: %w", err)
	}
	return accepted, nil
}
